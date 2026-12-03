//! Restart Manager: who holds a file (`write` feature).
//!
//! ENGINE_PLAN.md §7.3 and §7.6 step 2. An [`RmSession`] wraps `RmStartSession` / `RmEndSession`;
//! [`RmSession::register_files`] registers files only (`RmRegisterResources` with no processes and no
//! services), and [`RmSession::lockers`] lists the processes and services that hold them (`RmGetList`), so
//! the report can name them.
//!
//! File registration is for discovery. Only the graceful pass for an ordinary application uses a
//! separate Restart Manager shutdown session. Service stops go directly to the SCM.
//!
//! Restart Manager allows a limited number of sessions per machine (64); a session is ended when the
//! [`RmSession`] is dropped. An unelevated caller cannot see every process: such holders are then missing
//! from the list and [`LockerList::reboot_reasons`] has [`RebootReasons::PERMISSION_DENIED`] set.

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_FAIL_SHUTDOWN, ERROR_MORE_DATA, FILETIME};
use windows_sys::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_INVALID_TS_SESSION, RM_PROCESS_INFO, RM_UNIQUE_PROCESS,
    RmCancelCurrentTask, RmConsole, RmCritical, RmEndSession, RmExplorer, RmGetList, RmMainWindow,
    RmOtherWindow, RmRebootReasonCriticalProcess, RmRebootReasonCriticalService,
    RmRebootReasonDetectedSelf, RmRebootReasonPermissionDenied, RmRebootReasonSessionMismatch,
    RmRegisterResources, RmService, RmShutdown, RmStartSession, RmStatusShutdownMasked,
    RmStatusStopped, RmUnknownApp,
};
use windows_sys::core::PCWSTR;

use crate::os::{Win32Error, from_wide};
use crate::process::ProcessHandle;
use crate::reg::filetime_u64;
use crate::token::{INTEGRITY_MEDIUM, Token};

/// What kind of application holds a file (`RM_APP_TYPE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockerKind {
    /// `RmUnknownApp`: none of the kinds below.
    Unknown,
    /// `RmMainWindow`: a process with a top-level window.
    MainWindow,
    /// `RmOtherWindow`: a process with windows, but no main window.
    OtherWindow,
    /// `RmService`: a Windows service; [`Locker::service_name`] names it.
    Service,
    /// `RmExplorer`: Windows Explorer.
    Explorer,
    /// `RmConsole`: a console application.
    Console,
    /// `RmCritical`: a process Restart Manager will not shut down (a critical system process, or the
    /// calling process itself, which also sets [`RebootReasons::DETECTED_SELF`]).
    Critical,
    /// A value this version does not know.
    Other(i32),
}

impl LockerKind {
    /// The original Windows `RM_APP_TYPE` value for diagnostics.
    pub fn raw(self) -> i32 {
        match self {
            Self::Unknown => RmUnknownApp,
            Self::MainWindow => RmMainWindow,
            Self::OtherWindow => RmOtherWindow,
            Self::Service => RmService,
            Self::Explorer => RmExplorer,
            Self::Console => RmConsole,
            Self::Critical => RmCritical,
            Self::Other(raw) => raw,
        }
    }

    /// Whether Restart Manager can ask this application to close.
    pub fn can_ask(self) -> bool {
        matches!(self, Self::MainWindow | Self::OtherWindow | Self::Console)
    }

    fn from_raw(raw: i32) -> LockerKind {
        [
            (RmUnknownApp, LockerKind::Unknown),
            (RmMainWindow, LockerKind::MainWindow),
            (RmOtherWindow, LockerKind::OtherWindow),
            (RmService, LockerKind::Service),
            (RmExplorer, LockerKind::Explorer),
            (RmConsole, LockerKind::Console),
            (RmCritical, LockerKind::Critical),
        ]
        .into_iter()
        .find_map(|(value, kind)| (value == raw).then_some(kind))
        .unwrap_or(LockerKind::Other(raw))
    }
}

/// One process (or service) that holds a registered file (`RM_PROCESS_INFO`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locker {
    /// Process id.
    pub pid: u32,
    /// Process creation time (FILETIME ticks). With `pid` it identifies the process instance, so a
    /// reused pid is not mistaken for the same process.
    pub start_time: u64,
    /// Display name of the application (`strAppName`): a window title, the service display name or the
    /// executable name, as Restart Manager chooses.
    pub app_name: String,
    /// Service short name, for [`LockerKind::Service`].
    pub service_name: Option<String>,
    /// Application kind.
    pub kind: LockerKind,
    /// Whether Restart Manager could restart it after a shutdown (`bRestartable`).
    pub restartable: bool,
    /// Terminal Services session id, `None` when unknown (`RM_INVALID_TS_SESSION`).
    pub ts_session: Option<u32>,
    /// Restart Manager's `RM_APP_STATUS` bits.
    pub status: u32,
}

impl Locker {
    fn from_raw(info: &RM_PROCESS_INFO) -> Locker {
        let service = from_wide(&info.strServiceShortName);
        Locker {
            pid: info.Process.dwProcessId,
            start_time: filetime_u64(info.Process.ProcessStartTime),
            app_name: from_wide(&info.strAppName),
            service_name: (!service.is_empty()).then_some(service),
            kind: LockerKind::from_raw(info.ApplicationType),
            restartable: info.bRestartable != 0,
            ts_session: (info.TSSessionId != RM_INVALID_TS_SESSION as u32)
                .then_some(info.TSSessionId),
            status: info.AppStatus,
        }
    }

    /// Compares the identity bound to consent. Display names can change while a dialog is open.
    pub fn same_instance(&self, other: &Self) -> bool {
        self.pid == other.pid
            && self.start_time == other.start_time
            && self.ts_session == other.ts_session
            && self.service_name == other.service_name
    }
}

/// Why a reboot would be needed to free the registered files (`RM_REBOOT_REASON` bits).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RebootReasons(pub u32);

impl RebootReasons {
    /// `RmRebootReasonPermissionDenied`: the caller lacks rights to see or shut down some holder; the
    /// locker list may be incomplete.
    pub const PERMISSION_DENIED: u32 = RmRebootReasonPermissionDenied as u32;
    /// `RmRebootReasonSessionMismatch`: a holder runs in another Terminal Services session.
    pub const SESSION_MISMATCH: u32 = RmRebootReasonSessionMismatch as u32;
    /// `RmRebootReasonCriticalProcess`: a holder is a critical process.
    pub const CRITICAL_PROCESS: u32 = RmRebootReasonCriticalProcess as u32;
    /// `RmRebootReasonCriticalService`: a holder is a critical service.
    pub const CRITICAL_SERVICE: u32 = RmRebootReasonCriticalService as u32;
    /// `RmRebootReasonDetectedSelf`: the calling process itself holds a file.
    pub const DETECTED_SELF: u32 = RmRebootReasonDetectedSelf as u32;

    /// No reason: every holder could be shut down without a reboot.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether `bit` (one of the constants above) is set.
    pub fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
}

/// Result of [`RmSession::list`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockerList {
    /// Processes and services holding a registered file.
    pub lockers: Vec<Locker>,
    /// Why freeing them would need a reboot.
    pub reboot_reasons: RebootReasons,
}

/// Attempts at `RmGetList` when the list grows between the size query and the read.
const GET_LIST_ATTEMPTS: usize = 5;

/// A Restart Manager session, ended on drop.
#[derive(Debug)]
pub struct RmSession {
    handle: u32,
}

impl RmSession {
    /// Starts a session (`RmStartSession`). Fails with `ERROR_MAX_SESSIONS_REACHED` when the machine has
    /// too many open sessions.
    pub fn start() -> Result<RmSession, Win32Error> {
        let mut handle = 0u32;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        // SAFETY: valid out-pointers; `key` holds CCH_RM_SESSION_KEY + 1 characters as required.
        Win32Error::check(unsafe { RmStartSession(&mut handle, 0, key.as_mut_ptr()) })?;
        Ok(RmSession { handle })
    }

    /// Registers files (absolute paths, files only, not directories) with the session
    /// (`RmRegisterResources`). Registering is cumulative; an empty slice does nothing. A relative path
    /// or a path with an interior NUL is refused with `ERROR_INVALID_PARAMETER` before anything is
    /// registered.
    pub fn register_files<P: AsRef<Path>>(&mut self, paths: &[P]) -> Result<(), Win32Error> {
        self.register_files_before(paths, None)
    }

    /// Registers one block of files, refusing to begin the native call after `deadline`.
    pub fn register_files_before<P: AsRef<Path>>(
        &mut self,
        paths: &[P],
        deadline: Option<Instant>,
    ) -> Result<(), Win32Error> {
        check_discovery_deadline(deadline)?;
        if paths.is_empty() {
            return Ok(());
        }
        let mut wides = Vec::with_capacity(paths.len());
        for p in paths {
            let p = p.as_ref();
            if !p.is_absolute() {
                return Err(Win32Error::INVALID_PARAMETER);
            }
            let w: Vec<u16> = p.as_os_str().encode_wide().collect();
            if w.contains(&0) {
                return Err(Win32Error::INVALID_PARAMETER);
            }
            wides.push(
                w.into_iter()
                    .chain(std::iter::once(0))
                    .collect::<Vec<u16>>(),
            );
        }
        let ptrs: Vec<PCWSTR> = wides.iter().map(|w| w.as_ptr()).collect();
        let count = u32::try_from(ptrs.len()).map_err(|_| Win32Error::INVALID_PARAMETER)?;
        check_discovery_deadline(deadline)?;
        // SAFETY: `ptrs` holds `count` NUL-terminated strings that outlive the call; no processes and no
        // services are registered.
        Win32Error::check(unsafe {
            RmRegisterResources(
                self.handle,
                count,
                ptrs.as_ptr(),
                0,
                ptr::null(),
                0,
                ptr::null(),
            )
        })
    }

    /// The processes and services holding any registered file, with the reboot reasons (`RmGetList`).
    pub fn list(&self) -> Result<LockerList, Win32Error> {
        self.list_before(None)
    }

    /// Queries holders within a discovery deadline. A native call in progress can finish after
    /// the deadline. An expired query starts no further calls and returns no holder list.
    pub fn list_before(&self, deadline: Option<Instant>) -> Result<LockerList, Win32Error> {
        list_with(
            || check_discovery_deadline(deadline),
            |buf, needed, count, reasons| {
                // SAFETY: `buf` holds `count` entries (null when empty) and the out-pointers are valid.
                unsafe {
                    RmGetList(
                        self.handle,
                        needed,
                        count,
                        if buf.is_empty() {
                            ptr::null_mut()
                        } else {
                            buf.as_mut_ptr()
                        },
                        reasons,
                    )
                }
            },
        )
    }

    /// The processes and services holding any registered file (`RmGetList`), without the reboot reasons.
    pub fn lockers(&self) -> Result<Vec<Locker>, Win32Error> {
        self.list().map(|l| l.lockers)
    }

    fn register_holder(&mut self, holder: &Locker) -> Result<(), Win32Error> {
        let process = RM_UNIQUE_PROCESS {
            dwProcessId: holder.pid,
            ProcessStartTime: FILETIME {
                dwLowDateTime: holder.start_time as u32,
                dwHighDateTime: (holder.start_time >> 32) as u32,
            },
        };
        // SAFETY: live session and one readable process, with no files or service names.
        Win32Error::check(unsafe {
            RmRegisterResources(self.handle, 0, ptr::null(), 1, &process, 0, ptr::null())
        })
    }

    /// Ends the session (`RmEndSession`) and reports its result; dropping does the same silently.
    pub fn end(self) -> Result<(), Win32Error> {
        let handle = self.handle;
        std::mem::forget(self);
        // SAFETY: the session handle is live and, with `self` forgotten, ended exactly once.
        Win32Error::check(unsafe { RmEndSession(handle) })
    }
}

fn check_discovery_deadline(deadline: Option<Instant>) -> Result<(), Win32Error> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Err(Win32Error::TIMEOUT)
    } else {
        Ok(())
    }
}

fn list_with(
    mut check_deadline: impl FnMut() -> Result<(), Win32Error>,
    mut read: impl FnMut(&mut [RM_PROCESS_INFO], &mut u32, &mut u32, &mut u32) -> u32,
) -> Result<LockerList, Win32Error> {
    let mut capacity = 0u32;
    for _ in 0..GET_LIST_ATTEMPTS {
        check_deadline()?;
        let mut buf = vec![RM_PROCESS_INFO::default(); capacity as usize];
        let mut needed = 0u32;
        let mut count = capacity;
        let mut reasons = 0u32;
        check_deadline()?;
        let rc = read(&mut buf, &mut needed, &mut count, &mut reasons);
        check_deadline()?;
        if rc == ERROR_MORE_DATA {
            // The list grew (or this was the size query): retry with room to spare.
            capacity = needed.saturating_add(4);
            continue;
        }
        Win32Error::check(rc)?;
        let n = (count as usize).min(buf.len());
        return Ok(LockerList {
            lockers: buf[..n].iter().map(Locker::from_raw).collect(),
            reboot_reasons: RebootReasons(reasons),
        });
    }
    Err(Win32Error::MORE_DATA)
}

fn process_instance(holder: &Locker, force: bool) -> Result<ProcessHandle, &'static str> {
    let process = if force {
        ProcessHandle::open_for_termination(holder.pid)
    } else {
        ProcessHandle::open(holder.pid)
    }
    .map_err(|_| "The process could not be verified")?;
    if holder.start_time == 0
        || process.creation_time().ok() != Some(holder.start_time)
        || process.has_exited() != Ok(false)
    {
        return Err("The process identity could not be verified");
    }
    Ok(process)
}

fn own_medium(token: &Token, owner: &Token, session: u32) -> bool {
    let (Ok(sid), Ok(owner_sid), Ok(owner_session), Ok(elevated), Ok(integrity)) = (
        token.user_sid(),
        owner.user_sid(),
        owner.session_id(),
        token.elevated(),
        token.integrity_rid(),
    ) else {
        return false;
    };
    permitted_medium(
        &sid,
        session,
        elevated,
        integrity,
        &owner_sid,
        owner_session,
    )
}

fn permitted_medium(
    sid: &str,
    session: u32,
    elevated: bool,
    integrity: u32,
    owner: &str,
    owner_session: u32,
) -> bool {
    sid != "S-1-5-18"
        && sid == owner
        && session == owner_session
        && !elevated
        && integrity <= INTEGRITY_MEDIUM
}

/// Resolves the holder's session from the verified process token, and reports whether it belongs to
/// the broker's authenticated user and session at medium integrity or below. An unreadable identity
/// clears the session so the holder cannot be approved. Service session IDs from RM are not used.
pub fn identify_holder(holder: &mut Locker) -> bool {
    holder_context(holder, None).own_medium
}

/// Token facts used for authorization and for the broker's consent note. No account name or SID
/// is exposed to the client.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HolderContext {
    /// The broker user's own unelevated medium-or-lower process in the required session.
    pub own_medium: bool,
    /// The process runs as LocalSystem.
    pub system: bool,
    /// The process runs as an account other than the broker's user.
    pub other_user: bool,
    /// The process runs in a session other than the requesting client's session.
    pub other_session: bool,
}

/// Reads token facts for the PID and creation time supplied by Restart Manager.
pub fn holder_context(holder: &mut Locker, client_session: Option<u32>) -> HolderContext {
    holder.ts_session = None;
    let Some(token) = process_instance(holder, false)
        .ok()
        .and_then(|p| Token::of_process(&p).ok())
    else {
        return HolderContext::default();
    };
    let Ok(session) = token.session_id() else {
        return HolderContext::default();
    };
    holder.ts_session = Some(session);
    let owner = Token::current_process().ok();
    let sid = token.user_sid().ok();
    let owner_sid = owner.as_ref().and_then(|token| token.user_sid().ok());
    let system = sid.as_deref() == Some("S-1-5-18");
    let other_session = client_session.is_some_and(|client| client != session);
    HolderContext {
        own_medium: !other_session
            && owner
                .as_ref()
                .is_some_and(|owner| own_medium(&token, owner, session)),
        system,
        other_user: !system && sid.zip(owner_sid).is_some_and(|(sid, owner)| sid != owner),
        other_session,
    }
}

fn checked_process(
    holder: &Locker,
    force: bool,
    admin_tree: bool,
) -> Result<ProcessHandle, &'static str> {
    match holder.kind {
        LockerKind::Explorer => return Err("Windows Explorer is protected"),
        LockerKind::Critical => return Err("Windows marked this process as critical"),
        LockerKind::Other(_) => return Err("Windows reported an unknown application type"),
        _ => {}
    }
    if holder.pid == std::process::id() {
        return Err("Purge is protected");
    }
    let process = process_instance(holder, force)?;
    let token =
        Token::of_process(&process).map_err(|_| "The process token could not be verified")?;
    let session = token
        .session_id()
        .map_err(|_| "The Windows session could not be verified")?;
    if Some(session) != holder.ts_session {
        return Err("The process is no longer in its approved Windows session");
    }
    if !admin_tree
        && (holder.service_name.is_some()
            || !Token::current_process().is_ok_and(|owner| own_medium(&token, &owner, session)))
    {
        return Err("This holder needs a file in a folder writable only by administrators");
    }
    let image = protected_process(&process)?;
    if force {
        check_force_image(holder.kind, &image)?;
    }
    Ok(process)
}

fn check_force_image(kind: LockerKind, image: &Path) -> Result<(), &'static str> {
    check_force_target(
        kind,
        image,
        crate::known_folders::system_windows_dir,
        |path| std::fs::canonicalize(path).ok(),
    )
}

fn check_force_target(
    kind: LockerKind,
    image: &Path,
    windows_dir: impl FnOnce() -> Result<PathBuf, Win32Error>,
    canonical: impl Fn(&Path) -> Option<PathBuf>,
) -> Result<(), &'static str> {
    if !kind.can_ask() {
        return Err("Restart Manager could not ask this kind of program to close");
    }
    let image = canonical(image).ok_or("The executable location could not be verified")?;
    let windows = windows_dir()
        .ok()
        .and_then(|path| canonical(&path))
        .ok_or("The Windows folder could not be verified")?;
    if image.starts_with(&windows)
        || windows.components().count() <= image.components().count()
            && windows
                .components()
                .zip(image.components())
                .all(|(a, b)| a.as_os_str().eq_ignore_ascii_case(b.as_os_str()))
    {
        return Err("Purge cannot force a program in the Windows folder to close");
    }
    Ok(())
}

pub(crate) fn protected_process(process: &ProcessHandle) -> Result<PathBuf, &'static str> {
    if process.pid() == std::process::id() {
        return Err("Purge is protected");
    }
    let image = process
        .image_path()
        .map_err(|_| "The executable could not be verified")?;
    let name = image
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("The executable could not be verified")?;
    if [
        "purge.exe",
        "purge-ui.exe",
        "purge-broker.exe",
        "purge-engine.exe",
        "purge-mcp.exe",
    ]
    .iter()
    .any(|exe| name.eq_ignore_ascii_case(exe))
    {
        return Err("Purge is protected");
    }
    if name.eq_ignore_ascii_case("explorer.exe") {
        return Err("Windows Explorer is protected");
    }
    if process.is_critical() != Ok(false) {
        return Err("Windows process protection could not be ruled out");
    }
    Ok(image)
}

/// Why a holder cannot be offered for closure, after checking its live process and service facts.
pub fn shutdown_refusal(holder: &Locker) -> Option<String> {
    match (&holder.service_name, holder.kind) {
        (Some(name), LockerKind::Service) => crate::scm::stop::check_available(name).err(),
        (None, LockerKind::Service) | (Some(_), _) => {
            Some("The service could not be verified".into())
        }
        (None, _) => checked_process(holder, false, true)
            .err()
            .map(str::to_owned),
    }
}

/// What one bounded shutdown pass established about a holder.
#[derive(Debug, PartialEq, Eq)]
pub enum ShutdownResult {
    /// Windows confirmed the target stopped.
    Closed,
    /// Windows returned from asking this ordinary app to close, and it is still running.
    AskedStillRunning(String),
    /// There was no safe attempt, or its result could not be confirmed.
    Unconfirmed(String),
    /// Windows has not finished handling the request. Do not send a second request.
    Unresolved(String),
}

/// What Restart Manager returned from a completed graceful request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GracefulObservation {
    /// Raw `RmShutdown` error code, if the call failed.
    pub error: Option<u32>,
    /// `RM_APP_STATUS` bits after the request, if available for the verified holder.
    pub status: Option<u32>,
}

/// The closure result and the available Restart Manager observations.
pub type AppAttempt = (ShutdownResult, Option<GracefulObservation>);

/// Attempts to close a single consented app instance discovered by an independent file query.
/// Graceful closure registers its unique process. Forced closure uses the verified process handle.
pub fn shutdown_holder(
    holder: &Locker,
    force: bool,
    admin_tree: bool,
    deadline: Instant,
) -> AppAttempt {
    let run = || -> Result<AppAttempt, String> {
        if holder.service_name.is_some() || holder.kind == LockerKind::Service {
            return Err("A service requires a separate stop approval".into());
        }
        remaining(deadline)?;
        checked_process(holder, force, admin_tree)?;
        // Reject an ordinary-process target if RM now resolves it to a service, and reject
        // critical or expanded target lists before either application pass.
        let mut session = RmSession::start().map_err(rm_error)?;
        session.register_holder(holder).map_err(rm_error)?;
        let list = session.list_before(Some(deadline)).map_err(rm_error)?;
        let [target] = list.lockers.as_slice() else {
            return Err("Restart Manager did not resolve exactly one target".into());
        };
        let mut target = target.clone();
        identify_holder(&mut target);
        if !holder.same_instance(&target)
            || holder.kind != target.kind
            || !list.reboot_reasons.is_empty()
        {
            return Err("Restart Manager could not isolate the approved target".into());
        }
        let process = checked_process(&target, force, admin_tree)?;
        if force {
            before_dispatch(deadline, || process.terminate())?
                .map_err(|e| format!("Windows refused to end the process ({})", e.code()))?;
            return Ok((
                if process.wait_exit(Some(deadline.saturating_duration_since(Instant::now())))
                    == Ok(true)
                {
                    ShutdownResult::Closed
                } else {
                    ShutdownResult::Unresolved(
                        "Windows did not confirm the process exited before the deadline".into(),
                    )
                },
                None,
            ));
        }
        Ok(graceful(session, process, holder.clone(), deadline))
    };
    run().unwrap_or_else(|reason| (ShutdownResult::Unconfirmed(reason), None))
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err("The shutdown time limit was reached".into())
    } else {
        Ok(left)
    }
}

fn before_dispatch<T>(deadline: Instant, dispatch: impl FnOnce() -> T) -> Result<T, String> {
    remaining(deadline)?;
    Ok(dispatch())
}

#[derive(Default)]
enum CallState {
    #[default]
    Waiting,
    Entered,
    Cancelled,
}

#[derive(Default)]
struct StartGate(Mutex<CallState>);

impl StartGate {
    fn dispatch<T>(
        &self,
        deadline: Instant,
        verify: impl FnOnce() -> Result<(), String>,
        run: impl FnOnce() -> T,
    ) -> Result<T, String> {
        verify()?;
        let mut state = self.0.lock().unwrap();
        if !matches!(*state, CallState::Waiting) {
            return Err("Shutdown was cancelled before it started".into());
        }
        remaining(deadline)?;
        *state = CallState::Entered;
        // This is the final cancellation and deadline check. Windows supplies no atomic
        // start/cancel handshake. A scheduling gap between unlocking and entering Windows can
        // still delay the call. Holding the lock across RmShutdown would prevent cancellation.
        drop(state);
        Ok(run())
    }

    fn cancel(&self) -> bool {
        matches!(
            std::mem::replace(&mut *self.0.lock().unwrap(), CallState::Cancelled),
            CallState::Entered
        )
    }
}

static RM_BUSY: AtomicBool = AtomicBool::new(false);
const CANCEL_DRAIN: Duration = Duration::from_secs(2);

struct RmLease;

impl Drop for RmLease {
    fn drop(&mut self) {
        RM_BUSY.store(false, Ordering::Release);
    }
}

struct GracefulCall {
    session: RmSession,
    process: ProcessHandle,
    _lease: RmLease,
}

fn graceful(
    session: RmSession,
    process: ProcessHandle,
    holder: Locker,
    deadline: Instant,
) -> AppAttempt {
    let cutoff = deadline.checked_sub(CANCEL_DRAIN).unwrap_or(deadline);
    if let Err(reason) = remaining(cutoff) {
        return (ShutdownResult::Unconfirmed(reason), None);
    }
    if RM_BUSY.swap(true, Ordering::AcqRel) {
        return (
            ShutdownResult::Unconfirmed(
                "A previous Restart Manager call is still finishing".into(),
            ),
            None,
        );
    }
    let worker = Arc::new(GracefulCall {
        session,
        process,
        _lease: RmLease,
    });
    // Keep only a weak reference on the reply path. Even ending the session belongs to the
    // worker or canceller, so the final handle drop cannot block the RPC thread.
    let call = Arc::downgrade(&worker);
    let gate = Arc::new(StartGate::default());
    let worker_gate = Arc::clone(&gate);
    let (done, completed) = mpsc::sync_channel(1);
    if std::thread::Builder::new()
        .spawn(move || {
            let result = worker_gate.dispatch(
                cutoff,
                || {
                    if worker.process.has_exited() == Ok(false)
                        && worker.process.creation_time() == Ok(holder.start_time)
                    {
                        Ok(())
                    } else {
                        Err("The approved program instance is no longer running".into())
                    }
                },
                || {
                    // SAFETY: this session registered one verified ordinary process and no other resources.
                    Win32Error::check(unsafe { RmShutdown(worker.session.handle, 0, None) })
                },
            );
            let attempt = match result {
                Ok(answer) => graceful_outcome(
                    answer,
                    || {
                        worker.session.list_before(Some(deadline)).map(|list| {
                            list.lockers
                                .into_iter()
                                .find(|entry| {
                                    holder.pid == entry.pid
                                        && holder.start_time == entry.start_time
                                        && holder.kind == entry.kind
                                        && entry.service_name.is_none()
                                })
                                .map(|entry| entry.status)
                        })
                    },
                    || {
                        if worker.process.creation_time()? != holder.start_time {
                            return Err(Win32Error::INVALID_DATA);
                        }
                        worker.process.has_exited()
                    },
                    || {
                        protected_process(&worker.process)
                            .and_then(|image| check_force_image(holder.kind, &image))
                    },
                ),
                Err(reason) => (ShutdownResult::Unconfirmed(reason), None),
            };
            drop(worker);
            let _ = done.send(attempt);
        })
        .is_err()
    {
        return (
            ShutdownResult::Unconfirmed("Windows could not start the shutdown worker".into()),
            None,
        );
    }
    match completed.recv_timeout(cutoff.saturating_duration_since(Instant::now())) {
        Ok(result) => return result,
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            return (
                ShutdownResult::Unresolved(
                    "The Restart Manager worker exited without an answer".into(),
                ),
                None,
            );
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {}
    }
    if !gate.cancel() {
        return (
            ShutdownResult::Unconfirmed("Shutdown was cancelled before it started".into()),
            None,
        );
    }
    let (sent, cancelled) = mpsc::sync_channel(1);
    let spawned = std::thread::Builder::new()
        .spawn(move || {
            let result = call.upgrade().map(|canceller| {
                // SAFETY: a second thread in the same process can cancel this live session.
                Win32Error::check(unsafe { RmCancelCurrentTask(canceller.session.handle) })
            });
            let _ = sent.send(result);
        })
        .is_ok();
    // Windows offers a cancellation request, not a bounded join. The worker and canceller retain
    // the session, PID pin and one broker-wide slot until both calls have returned.
    let result = completed.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    let cancellation = match cancelled.try_recv() {
        Ok(Some(Ok(()))) => "Windows accepted the cancellation request".into(),
        Ok(Some(Err(error))) => format!("Windows rejected cancellation ({})", error.code()),
        Ok(None) => "The worker finished before cancellation could be requested".into(),
        Err(_) if !spawned => "Windows could not start the cancellation worker".into(),
        Err(_) => "Windows has not answered the cancellation request".into(),
    };
    let observation = result
        .as_ref()
        .ok()
        .and_then(|(_, observation)| *observation);
    (
        cancelled_outcome(result.map(|(outcome, _)| outcome), cancellation),
        observation,
    )
}

fn cancelled_outcome(
    result: Result<ShutdownResult, mpsc::RecvTimeoutError>,
    cancellation: String,
) -> ShutdownResult {
    match result {
        Ok(ShutdownResult::Closed) => ShutdownResult::Closed,
        Ok(ShutdownResult::AskedStillRunning(reason) | ShutdownResult::Unconfirmed(reason)) => {
            ShutdownResult::Unconfirmed(format!("{reason}. {cancellation}"))
        }
        _ => ShutdownResult::Unresolved(format!(
            "Restart Manager did not finish after its deadline. {cancellation}"
        )),
    }
}

fn graceful_outcome(
    answer: Result<(), Win32Error>,
    status: impl FnOnce() -> Result<Option<u32>, Win32Error>,
    exited: impl FnOnce() -> Result<bool, Win32Error>,
    escalation: impl FnOnce() -> Result<(), &'static str>,
) -> AppAttempt {
    let mut observation = GracefulObservation {
        error: answer.err().map(Win32Error::code),
        status: None,
    };
    let outcome = (|| {
        if let Err(error) = answer
            && error.code() != ERROR_FAIL_SHUTDOWN
        {
            return ShutdownResult::Unconfirmed(rm_error(error));
        }
        let status = match status() {
            Ok(status) => status,
            Err(error) => return ShutdownResult::Unconfirmed(rm_error(error)),
        };
        observation.status = status;
        let exited = exited();
        if status.is_some_and(|status| status & RmStatusStopped as u32 != 0)
            || (answer.is_ok() && exited == Ok(true))
        {
            ShutdownResult::Closed
        } else if exited == Ok(false)
            && status.is_some_and(|status| status & RmStatusShutdownMasked as u32 == 0)
        {
            // On Windows 11 build 26100 a hung window can return ERROR_FAIL_SHUTDOWN with
            // only RmStatusRunning set. The verified process and its force eligibility decide.
            match escalation() {
                Ok(()) => ShutdownResult::AskedStillRunning(
                    "The app did not exit after Restart Manager asked it to close".into(),
                ),
                Err(reason) => ShutdownResult::Unconfirmed(reason.into()),
            }
        } else {
            ShutdownResult::Unconfirmed(answer.err().map_or_else(
                || "Restart Manager could not confirm the app closed".into(),
                rm_error,
            ))
        }
    })();
    (outcome, Some(observation))
}

fn rm_error(error: Win32Error) -> String {
    format!("Restart Manager returned Windows error {}", error.code())
}

impl Drop for RmSession {
    fn drop(&mut self) {
        // SAFETY: the session handle is live and ended exactly once.
        unsafe { RmEndSession(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::fs::File;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn force_rejects_unaskable_kinds_and_canonical_windows_images() {
        let windows = || Ok(PathBuf::from(r"C:\Windows"));
        let alias = Path::new(r"C:\WIN~1\System32\program.exe");
        let canonical = |path: &Path| {
            Some(if path == alias {
                PathBuf::from(r"C:\Windows\System32\program.exe")
            } else {
                path.to_owned()
            })
        };
        assert!(
            check_force_target(
                LockerKind::Unknown,
                Path::new(r"C:\Vendor\tool.exe"),
                windows,
                canonical
            )
            .is_err()
        );
        assert!(check_force_target(LockerKind::Console, alias, windows, canonical).is_err());
        assert!(
            check_force_target(
                LockerKind::MainWindow,
                Path::new(r"C:\WindowsTools\app.exe"),
                windows,
                canonical
            )
            .is_ok()
        );
        assert!(check_force_target(LockerKind::MainWindow, alias, windows, |_| None).is_err());
    }

    #[test]
    fn over_the_shoulder_session_uses_the_brokers_account_for_same_user() {
        let desktop_user = "S-1-5-21-100-200-300-1001";
        let broker_user = "S-1-5-21-100-200-300-1002";
        assert!(!permitted_medium(
            desktop_user,
            5,
            false,
            INTEGRITY_MEDIUM,
            broker_user,
            5
        ));
        assert!(permitted_medium(
            broker_user,
            5,
            false,
            INTEGRITY_MEDIUM,
            broker_user,
            5
        ));
        assert!(!permitted_medium(
            broker_user,
            6,
            false,
            INTEGRITY_MEDIUM,
            broker_user,
            5
        ));
    }

    #[test]
    fn expired_discovery_starts_neither_a_list_read_nor_a_retry() {
        let expired = Cell::new(true);
        let reads = Cell::new(0);
        for (start_expired, expected_reads) in [(true, 0), (false, 1)] {
            expired.set(start_expired);
            reads.set(0);
            let result = list_with(
                || {
                    if expired.get() {
                        Err(Win32Error::TIMEOUT)
                    } else {
                        Ok(())
                    }
                },
                |_, needed, _, _| {
                    reads.set(reads.get() + 1);
                    *needed = 3;
                    expired.set(true);
                    ERROR_MORE_DATA
                },
            );
            assert_eq!(result, Err(Win32Error::TIMEOUT));
            assert_eq!(reads.get(), expected_reads);
        }
    }

    #[test]
    fn cancellation_before_worker_entry_prevents_the_windows_call() {
        let gate = StartGate::default();
        assert!(!gate.cancel());
        let outcome: Result<(), _> = gate.dispatch(
            Instant::now() + Duration::from_secs(1),
            || Ok(()),
            || panic!("cancelled worker called Windows"),
        );
        assert!(outcome.is_err());
    }

    #[test]
    fn cancellation_during_the_final_identity_check_prevents_dispatch() {
        let gate = StartGate::default();
        let deadline = Instant::now() + Duration::from_secs(10);
        std::thread::scope(|scope| {
            let (verifying, started) = mpsc::sync_channel(0);
            let (resume, resumed) = mpsc::sync_channel(0);
            let worker = scope.spawn(|| {
                gate.dispatch(
                    deadline,
                    move || {
                        verifying.send(()).unwrap();
                        resumed.recv().unwrap();
                        Ok(())
                    },
                    || panic!("cancelled worker entered Windows after verification"),
                )
            });
            started.recv().unwrap();
            assert!(!gate.cancel());
            resume.send(()).unwrap();
            let outcome: Result<(), _> = worker.join().unwrap();
            assert_eq!(
                outcome,
                Err("Shutdown was cancelled before it started".into())
            );
        });
    }

    #[test]
    fn an_entered_call_with_no_answer_after_cancellation_is_unresolved() {
        let gate = StartGate::default();
        let deadline = Instant::now() + Duration::from_secs(10);
        std::thread::scope(|scope| {
            let (entering, entered) = mpsc::sync_channel(0);
            let (resume, resumed) = mpsc::sync_channel(0);
            let worker = scope.spawn(|| {
                gate.dispatch(
                    deadline,
                    || Ok(()),
                    move || {
                        // Fake the scheduler pausing the worker after the gate and before the OS.
                        entering.send(()).unwrap();
                        resumed.recv().unwrap();
                    },
                )
            });
            entered.recv().unwrap();
            assert!(gate.cancel());
            assert!(matches!(
                cancelled_outcome(
                    Err(mpsc::RecvTimeoutError::Timeout),
                    "Cancellation returned".into()
                ),
                ShutdownResult::Unresolved(_)
            ));
            resume.send(()).unwrap();
            assert!(worker.join().unwrap().is_ok());
        });
    }

    #[test]
    fn expired_deadlines_block_both_process_dispatches() {
        let deadline = Instant::now();
        let graceful: Result<(), _> = StartGate::default().dispatch(
            deadline,
            || Ok(()),
            || panic!("expired graceful dispatch"),
        );
        let forced: Result<(), _> = before_dispatch(deadline, || panic!("expired forced dispatch"));
        assert!(graceful.is_err());
        assert!(forced.is_err());
    }

    #[test]
    fn only_a_returned_graceful_request_for_the_running_app_can_be_forced() {
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_SEM_TIMEOUT,
        };
        for error in [ERROR_CANCELLED, ERROR_SEM_TIMEOUT, ERROR_ACCESS_DENIED] {
            assert_eq!(
                graceful_outcome(
                    Err(Win32Error(error)),
                    || panic!("infrastructure failure inspected app status"),
                    || panic!("infrastructure failure inspected the process"),
                    || panic!("infrastructure failure checked eligibility"),
                ),
                (
                    ShutdownResult::Unconfirmed(rm_error(Win32Error(error))),
                    Some(GracefulObservation {
                        error: Some(error),
                        status: None
                    })
                )
            );
        }
        let (hung, _) = graceful_outcome(Ok(()), || Ok(Some(1)), || Ok(false), || Ok(()));
        assert!(matches!(hung, ShutdownResult::AskedStillRunning(_)));
        assert!(matches!(
            cancelled_outcome(Ok(hung), "Cancelled".into()),
            ShutdownResult::Unconfirmed(_)
        ));
        assert!(matches!(
            graceful_outcome(
                Ok(()),
                || Err(Win32Error(ERROR_SEM_TIMEOUT)),
                || Ok(false),
                || Ok(())
            )
            .0,
            ShutdownResult::Unconfirmed(_)
        ));
        assert!(matches!(
            graceful_outcome(
                Ok(()),
                || Ok(Some(RmStatusShutdownMasked as u32)),
                || Ok(false),
                || Ok(()),
            )
            .0,
            ShutdownResult::Unconfirmed(_)
        ));
    }

    #[test]
    fn error_351_with_running_status_escalates_only_eligible_live_windows_and_consoles() {
        let running = windows_sys::Win32::System::RestartManager::RmStatusRunning as u32;
        let windows = || Ok(PathBuf::from(r"C:\Windows"));
        let image = Path::new(r"C:\Vendor\app.exe");
        for (kind, path, exited, may_force) in [
            (LockerKind::MainWindow, image, Ok(false), true),
            (LockerKind::OtherWindow, image, Ok(false), true),
            (LockerKind::Console, image, Ok(false), true),
            (LockerKind::Unknown, image, Ok(false), false),
            (
                LockerKind::MainWindow,
                Path::new(r"C:\Windows\System32\app.exe"),
                Ok(false),
                false,
            ),
            (LockerKind::MainWindow, image, Ok(true), false),
            (
                LockerKind::MainWindow,
                image,
                Err(Win32Error::INVALID_DATA),
                false,
            ),
        ] {
            let (outcome, raw) = graceful_outcome(
                Err(Win32Error(ERROR_FAIL_SHUTDOWN)),
                || Ok(Some(running)),
                || exited,
                || check_force_target(kind, path, windows, |path| Some(path.to_owned())),
            );
            assert_eq!(
                matches!(outcome, ShutdownResult::AskedStillRunning(_)),
                may_force,
                "{kind:?} {path:?} {exited:?}"
            );
            assert_eq!(
                raw,
                Some(GracefulObservation {
                    error: Some(351),
                    status: Some(1)
                })
            );
        }
    }

    #[test]
    fn the_writable_tree_token_boundary_checks_account_session_elevation_and_integrity() {
        let me = "S-1-5-21-100-200-300-1001";
        let other = "S-1-5-21-100-200-300-1002";
        for (sid, session, elevated, integrity, expected) in [
            (me, 2, false, 0x1000, true),
            (me, 2, false, INTEGRITY_MEDIUM, true),
            (me, 2, true, INTEGRITY_MEDIUM, false),
            (me, 2, false, 0x3000, false),
            (other, 2, false, INTEGRITY_MEDIUM, false),
            (me, 3, false, INTEGRITY_MEDIUM, false),
            ("S-1-5-18", 2, false, INTEGRITY_MEDIUM, false),
        ] {
            assert_eq!(
                permitted_medium(sid, session, elevated, integrity, me, 2),
                expected
            );
        }
        assert!(!permitted_medium(
            "S-1-5-18",
            0,
            false,
            INTEGRITY_MEDIUM,
            "S-1-5-18",
            0
        ));
    }

    #[test]
    fn a_service_session_is_taken_from_the_verified_process_token() {
        let process = ProcessHandle::current().unwrap();
        let session = Token::of_process(&process).unwrap().session_id().unwrap();
        let mut report = Locker {
            pid: process.pid(),
            start_time: process.creation_time().unwrap(),
            app_name: "Sample".into(),
            service_name: Some("SampleService".into()),
            kind: LockerKind::Service,
            restartable: false,
            ts_session: None,
            status: 0,
        };
        identify_holder(&mut report);
        assert_eq!(report.ts_session, Some(session));
        report.start_time += 1;
        assert!(!identify_holder(&mut report));
        assert_eq!(report.ts_session, None);
    }

    /// A unique scratch directory under `std::env::temp_dir()`, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir()
                .join(format!("purge-win-rm-{tag}-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A child process (`ping`) whose standard output is `path`, so it holds the file open.
    struct Holder(Child);

    impl Holder {
        fn spawn(path: &Path) -> Holder {
            let file = File::create(path).unwrap();
            // The Command (and with it our copy of the handle) is dropped at the end of this
            // statement; only the child keeps the file open.
            let child = Command::new("ping")
                .args(["-n", "60", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(file)
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            Holder(child)
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn lockers_of(path: &Path) -> LockerList {
        let mut s = RmSession::start().unwrap();
        s.register_files(&[path]).unwrap();
        let list = s.list().unwrap();
        s.end().unwrap();
        list
    }

    #[test]
    fn kinds() {
        assert_eq!(LockerKind::from_raw(RmService), LockerKind::Service);
        assert_eq!(LockerKind::from_raw(RmConsole), LockerKind::Console);
        assert_eq!(LockerKind::from_raw(RmCritical), LockerKind::Critical);
        assert_eq!(LockerKind::from_raw(RmUnknownApp), LockerKind::Unknown);
        assert_eq!(LockerKind::from_raw(77), LockerKind::Other(77));
        let r = RebootReasons(RebootReasons::PERMISSION_DENIED | RebootReasons::DETECTED_SELF);
        assert!(r.has(RebootReasons::PERMISSION_DENIED));
        assert!(!r.has(RebootReasons::CRITICAL_SERVICE));
        assert!(!r.is_empty());
        assert!(RebootReasons::default().is_empty());
    }

    #[test]
    fn child_process_holding_a_file_is_named() {
        let dir = Scratch::new("child");
        let path = dir.0.join("held.txt");
        let mut holder = Holder::spawn(&path);
        let pid = holder.0.id();

        let list = lockers_of(&path);
        println!("lockers: {list:?}");
        let me = list
            .lockers
            .iter()
            .find(|l| l.pid == pid)
            .unwrap_or_else(|| panic!("child {pid} not reported: {list:?}"));
        assert!(me.start_time > 0);
        assert!(!me.app_name.is_empty());
        assert_eq!(me.service_name, None);
        assert_ne!(me.kind, LockerKind::Service);
        // This process no longer holds the file.
        assert!(list.lockers.iter().all(|l| l.pid != std::process::id()));

        // Once the child is gone, a new session no longer reports it.
        holder.0.kill().unwrap();
        holder.0.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let after = lockers_of(&path);
            if after.lockers.iter().all(|l| l.pid != pid) {
                break;
            }
            assert!(Instant::now() < deadline, "still reported: {after:?}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn own_handle_is_reported() {
        let dir = Scratch::new("self");
        let path = dir.0.join("mine.bin");
        let file = File::create(&path).unwrap();
        let mut s = RmSession::start().unwrap();
        s.register_files(&[&path]).unwrap();
        let list = s.list().unwrap();
        println!("lockers: {list:?}");
        assert!(
            list.lockers.iter().any(|l| l.pid == std::process::id()),
            "{list:?}"
        );
        drop(file);
        drop(s);
    }

    #[test]
    fn registration_rules() {
        let dir = Scratch::new("reg");
        let free = dir.0.join("free.txt");
        std::fs::write(&free, b"x").unwrap();

        let mut s = RmSession::start().unwrap();
        // Nothing registered: an empty list.
        s.register_files::<&Path>(&[]).unwrap();
        assert_eq!(s.list().unwrap(), LockerList::default());
        // Refused before anything is registered.
        assert_eq!(
            s.register_files(&[Path::new(r"relative\file.txt")]),
            Err(Win32Error::INVALID_PARAMETER)
        );
        let nul = PathBuf::from(format!("{}\0x", free.display()));
        assert_eq!(s.register_files(&[nul]), Err(Win32Error::INVALID_PARAMETER));
        // A closed file and a missing file: no holder from this process or its children.
        s.register_files(&[free.clone(), dir.0.join("missing.txt")])
            .unwrap();
        let list = s.list().unwrap();
        assert!(
            list.lockers.iter().all(|l| l.pid != std::process::id()),
            "{list:?}"
        );
        s.end().unwrap();
    }

    #[test]
    fn many_sessions_are_released() {
        // More sessions than the per-machine limit, one after another: each must be ended.
        for _ in 0..80 {
            let s = RmSession::start().unwrap();
            drop(s);
        }
    }
}
