//! The minimal uninstall runner (ENGINE_PLAN.md §4.4 "Launch and wait", "Exit codes"; §3.4 `uninstall`).
//!
//! [`run_uninstall`] runs one inventory entry's quiet uninstall command and records what happened as a
//! `purge.run/0` [`RunDoc`]. The sequence:
//!
//! 1. Resolve the quiet command ([`crate::quiet::quiet_command`]) and expand it with the interactive
//!    user's environment; when the caller passes [`RunRequest::command`], it is already the string
//!    that was shown and is run exactly as given, never expanded again.
//! 2. Record the Authenticode signer CN of the uninstaller exe, and the routing facts of §4.4
//!    ([`Routing`]: how the engine runs and whether the entry should run at medium integrity). The routing
//!    rule is **recorded, not enforced** in M1a: the CLI runs the command with its own token. An elevated
//!    start gets the machine environment plus the profile variables, never the engine's environment
//!    (review M3-R2 S4), and starts in the system directory, never in the uninstaller's own folder
//!    (`neutral_working_dir`); only when the system directory is not admin-only does it keep the
//!    engine's working directory, with a warning.
//! 3. List running processes whose image is under the app's roots. M1a does not close or terminate them
//!    (`WM_CLOSE` and termination need consent, M2/M3); they only appear in [`RunDoc::processes`].
//! 4. Start the command inside a Job object with breakaway disallowed, so NSIS/Inno copies re-launched from
//!    `%TEMP%` stay tracked.
//! 5. Wait, polling every [`RunOptions::poll`], until the job has no live process **and**
//!    `Global\_MSIExecute` is absent **and** the ARP key is gone, on [`RunOptions::quiet_polls`] (two)
//!    consecutive polls ([`WaitEnd::Settled`]). If the tree and MSI are idle but the ARP key stays for
//!    [`RunOptions::arp_grace`] (180 s), the wait gives up ([`WaitEnd::ArpStayed`]); that is not a
//!    timeout, and verify-gone will fail. When the root has already exited with a failure code (1603,
//!    1602, 1...), the grace is [`RunOptions::fail_grace`] (10 s): the uninstaller said it did not
//!    remove the program (M3 e2e chain: a failed MSI removal sat out the whole 180 s). After [`RunOptions::timeout`] (30 min) the wait ends with
//!    [`RunOutcome::TimedOut`] and **nothing is killed**: there is no kill-on-timeout behaviour, and the
//!    [`ProcessHost`] trait has no way to terminate anything.
//! 6. Map the root's exit code (§4.4 table, [`RunOutcome::from_exit_code`]): 0 success candidate, 1605
//!    already gone, 1641/3010 success with reboot, 1602 cancelled, anything else failed. A command that
//!    cannot be started is [`RunOutcome::Failed`] with no exit code.
//! 7. Run verify-gone ([`crate::verify_gone::check`]) and, when the caller passes the inventory taken
//!    before the run, list the co-removed entries ([`crate::verify_gone::disappeared`]).
//!
//! Process creation sits behind [`ProcessHost`], so the wait state machine is tested with a scripted fake;
//! [`LiveHost`] implements it over `purge-win`'s `run` feature. A probe that fails (job list, MSI mutex)
//! counts as "busy", so a broken probe can only make the wait longer, never end it early; the overall
//! timeout bounds it.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use purge_model::{
    FileTime, InventoryEntry, ProcessSeen, RunDoc, RunOutcome, RunSchema, WritableBy,
};
use purge_source::filesystem::FileSystemSource;
use purge_source::registry::RegistrySource;
use purge_source::system::SystemSource;
use purge_source::types::{ExistsState, REG_MULTI_SZ, RegData, SourceError};
use purge_win::env::{EnvMap, expand_with};
use purge_win::process::{self as winproc, JobProcess, SpawnOptions};
use serde::{Deserialize, Serialize};

use crate::quiet::{QuietCommand, QuietError, quiet_command};
use crate::verify_gone::{self, VerifyGoneCheck, VerifyTarget};

pub use purge_win::process::MSI_EXECUTE_MUTEX;

/// Identifies a job started by a [`ProcessHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JobId(pub u64);

/// What a started command runs with. `None` fields inherit the engine's own (the default).
#[derive(Debug, Clone, Copy, Default)]
pub struct SpawnContext<'a> {
    /// The full environment block; `None` inherits the engine's.
    pub environment: Option<&'a BTreeMap<String, String>>,
    /// The working directory; `None` inherits the engine's.
    pub current_dir: Option<&'a Path>,
}

/// What the runner needs from the machine to start and watch an uninstaller.
///
/// There is deliberately no method to terminate or close anything: M1a never kills an uninstaller or an
/// app process.
pub trait ProcessHost {
    /// Optional observation before the runner starts its clock for this command.
    fn before_spawn(&mut self) {}

    /// Optional observation when the runner has finished waiting for the command.
    fn after_wait(&mut self, _end: WaitEnd) {}

    /// Starts `command_line` (passed verbatim to `CreateProcessW`) inside a new Job object that does not
    /// allow breakaway, with `context`'s environment and working directory.
    fn spawn_in_job(&mut self, command_line: &str, context: SpawnContext<'_>) -> io::Result<JobId>;

    /// The ids of the processes currently alive in the job (the root included while it runs).
    fn job_active_pids(&mut self, job: JobId) -> io::Result<Vec<u32>>;

    /// The exit code of the job's root process, or `None` while it runs.
    fn job_exit_code(&mut self, job: JobId) -> io::Result<Option<u32>>;

    /// Name and image path of a running process; `None` when it is gone or cannot be read.
    fn process_info(&mut self, pid: u32) -> Option<ProcessSeen>;

    /// Every running process, with its image path where readable.
    fn running_processes(&mut self) -> io::Result<Vec<ProcessSeen>>;

    /// Whether a named mutex exists (for [`MSI_EXECUTE_MUTEX`]).
    fn mutex_exists(&mut self, name: &str) -> io::Result<bool>;

    /// The current time. Must not go backwards; the runner measures its timeouts with it.
    fn now(&self) -> FileTime;

    /// Waits for `d`.
    fn sleep(&mut self, d: Duration);
}

/// How long and how often the runner waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunOptions {
    /// Time between two polls.
    pub poll: Duration,
    /// Consecutive quiet polls (tree empty, MSI idle, ARP key gone) that end the wait. At least 1.
    pub quiet_polls: u32,
    /// How long the ARP key may stay after the tree and MSI went idle before the wait gives up.
    pub arp_grace: Duration,
    /// The same, when the root process has exited with a code that is not a success (anything but 0,
    /// 1605, 1641 and 3010): the uninstaller has said it did not remove the program, so the ARP key is
    /// not about to go. Never longer than `arp_grace`.
    pub fail_grace: Duration,
    /// Overall limit of the wait, from the start of the command. Nothing is killed when it elapses.
    pub timeout: Duration,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            poll: Duration::from_secs(1),
            quiet_polls: 2,
            arp_grace: Duration::from_secs(180),
            fail_grace: Duration::from_secs(10),
            timeout: Duration::from_secs(30 * 60),
        }
    }
}

/// The token the engine ran the uninstaller with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RanAs {
    /// An elevated (administrator) token.
    Elevated,
    /// A medium-integrity (standard user) token.
    Medium,
}

/// The §4.4 routing facts of one run. Recorded, not enforced, in M1a.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Routing {
    /// How the engine ran the command.
    pub ran_as: RanAs,
    /// The entry should run in the medium engine: it is a per-user entry (`HKU` key or user-writable key),
    /// or its uninstaller is not provably writable by administrators only, its directory included
    /// (`is_admin_only_executable`).
    pub should_run_medium: bool,
}

/// Why the wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WaitEnd {
    /// Tree empty, MSI idle and the ARP key gone on enough consecutive polls.
    Settled,
    /// Tree and MSI idle, but the ARP key stayed for the whole grace period.
    ArpStayed,
    /// The overall timeout elapsed.
    TimedOut,
    /// The command could not be started.
    NotStarted,
}

/// Progress of the post-exit ARP wait in [`run_uninstall_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitEvent {
    /// The uninstaller process tree and Windows Installer have been idle for `quiet_polls`
    /// consecutive polls while the ARP key is still present. The runner will wait up to `grace`
    /// for Windows to remove it.
    ArpGraceStarted {
        /// Maximum wait before giving up and proceeding to verify-gone.
        grace: Duration,
    },
    /// The process tree or Windows Installer became active again while in the post-exit grace
    /// wait, so the runner left grace and resumed waiting for the uninstaller. Callers must clear
    /// `in_grace` and discard any pending stop request.
    ArpGraceResumed,
    /// The wait loop left the post-exit ARP grace wait right before `wait()` returned (before
    /// post-wait verify-gone and reboot-pending detection). Callers must clear `in_grace` here so
    /// late `uninstall.stop_wait` requests cannot race with post-wait checks.
    ArpGraceLeft,
    /// The ARP key disappeared during the post-exit grace wait.
    ArpRemoved {
        /// Time spent waiting after the process tree and MSI went idle.
        waited: Duration,
    },
    /// The post-exit grace wait ended with the ARP key still present (grace elapsed or the caller
    /// ended the grace wait early).
    ArpGraceEnded {
        /// Time spent waiting after the process tree and MSI went idle.
        waited: Duration,
        /// The grace limit that was in effect.
        grace: Duration,
        /// True when the caller stopped the grace wait early.
        stopped_early: bool,
        /// True when the run created app-scoped reboot-pending removal work (new `RunOnce`/
        /// `RunOnceEx`, app-matched `PendingFileRenameOperations`, or product-matched MSI
        /// `InProgress`) or exited with a reboot-required code while the ARP key remained.
        pending_reboot: bool,
    },
}

#[derive(Debug, Default)]
struct GraceInner {
    generation: u64,
    active_run: Option<u64>,
    in_grace: bool,
    stop_requested_for: Option<u64>,
}

/// Generation-tagged coordination between an uninstall run and `uninstall.stop_wait`.
///
/// Every run acquires a [`GraceRunGuard`] with a fresh generation. Stop requests outside an
/// active grace wait or for an older generation return `false` and leave no flag behind; leaving
/// grace or dropping the guard (including on unwind) clears `in_grace` and discards any pending
/// stop request.
#[derive(Debug, Default)]
pub struct GraceControl {
    inner: Mutex<GraceInner>,
}

impl GraceControl {
    /// Starts a new uninstall run generation and returns an RAII guard that clears grace state on
    /// drop (including on panic).
    pub fn begin_run(&self) -> GraceRunGuard<'_> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.generation = g.generation.wrapping_add(1).max(1);
        let generation = g.generation;
        g.active_run = Some(generation);
        g.in_grace = false;
        g.stop_requested_for = None;
        GraceRunGuard {
            control: self,
            generation,
        }
    }

    /// Requests ending the current post-exit ARP grace wait early (`uninstall.stop_wait`).
    /// Returns `true` only while a run is actively in grace; otherwise returns `false` and leaves
    /// no flag behind.
    pub fn request_stop(&self) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(generation) = g.active_run
            && g.in_grace
        {
            g.stop_requested_for = Some(generation);
            true
        } else {
            false
        }
    }

    /// Requests ending the grace wait only if `generation` is the active run and currently in
    /// grace. Returns `false` and leaves no flag behind otherwise.
    pub fn request_stop_for(&self, generation: u64) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.active_run == Some(generation) && g.in_grace {
            g.stop_requested_for = Some(generation);
            true
        } else {
            false
        }
    }
}

/// RAII handle for one uninstall run's grace state in [`GraceControl`].
pub struct GraceRunGuard<'a> {
    control: &'a GraceControl,
    generation: u64,
}

impl GraceRunGuard<'_> {
    /// This run's generation tag.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Enters the post-exit ARP grace wait for this run, clearing any stale stop request.
    pub fn enter_grace(&self) {
        let mut g = self.control.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.active_run == Some(self.generation) {
            g.in_grace = true;
            g.stop_requested_for = None;
        }
    }

    /// Leaves the post-exit ARP grace wait for this run and discards any pending stop request.
    pub fn leave_grace(&self) {
        let mut g = self.control.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.active_run == Some(self.generation) {
            g.in_grace = false;
            g.stop_requested_for = None;
        }
    }

    /// True only while this run is in grace and received a stop request for this generation.
    pub fn should_stop(&self) -> bool {
        let g = self.control.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.active_run == Some(self.generation)
            && g.in_grace
            && g.stop_requested_for == Some(self.generation)
    }
}

impl Drop for GraceRunGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.control.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.active_run == Some(self.generation) {
            g.active_run = None;
            g.in_grace = false;
            g.stop_requested_for = None;
        }
    }
}

/// Optional callbacks for observing and ending the post-exit ARP grace wait early in
/// [`run_uninstall_with`].
#[derive(Default)]
pub struct RunHooks<'a> {
    /// Receives [`WaitEvent`] transitions during the post-exit ARP wait.
    pub on_wait: Option<&'a mut dyn FnMut(WaitEvent)>,
    /// Returns `true` to end the post-exit ARP grace wait early (`WaitEnd::ArpStayed`). Never
    /// checked while the uninstaller process tree or Windows Installer is still active.
    pub stop_grace: Option<&'a dyn Fn() -> bool>,
}

/// What to uninstall, and what the caller knows about the app.
#[derive(Debug, Clone, Copy)]
pub struct RunRequest<'a> {
    /// The inventory entry to uninstall.
    pub entry: &'a InventoryEntry,
    /// Canonical paths of the fingerprint's main exes (verify-gone).
    pub main_exes: &'a [String],
    /// The app's roots: running processes with an image below one of them are listed.
    pub roots: &'a [String],
    /// The inventory entries before the run; when given, entries that disappeared with the target are
    /// reported as co-removed.
    pub before: Option<&'a [InventoryEntry]>,
    /// The exact command to run instead of the entry's quiet uninstall command, already expanded by
    /// the caller. The engine's `uninstall.run_user` uses it to run the quiet or the interactive
    /// command that `uninstall.route` showed; `None` keeps the quiet-command rule of
    /// [`quiet_command`]. It is never expanded again.
    pub command: Option<&'a QuietCommand>,
}

/// Everything one run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    /// The `purge.run/0` document.
    pub doc: RunDoc,
    /// The command that was run, expanded.
    pub command: QuietCommand,
    /// The routing facts.
    pub routing: Routing,
    /// Why the wait ended.
    pub wait_end: WaitEnd,
    /// The verify-gone facts behind [`RunDoc::verify_gone`].
    pub verify: VerifyGoneCheck,
    /// True when the uninstaller reported success, the ARP entry stayed after the wait, and the
    /// run either exited with a reboot-required code or created reboot-pending removal work
    /// (`RunOnce`/`RunOnceEx`, app-related `PendingFileRenameOperations`, or MSI `InProgress`).
    pub pending_reboot: bool,
    /// Things that could not be read on the way (signer, environment, probes).
    pub warnings: Vec<String>,
}

/// Why nothing was run.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RunError {
    /// The entry has no usable quiet uninstall command.
    #[error("no quiet uninstall command: {0}")]
    NoQuietCommand(#[from] QuietError),
}

/// Collects warnings without repeating one.
#[derive(Default)]
struct Warnings(Vec<String>);

impl Warnings {
    fn push(&mut self, w: String) {
        if !self.0.contains(&w) {
            self.0.push(w);
        }
    }
}

/// Folds a path for prefix comparison: lower case, backslashes, no `\\?\` prefix, no trailing separator.
fn fold_path(p: &str) -> String {
    let p = p.replace('/', "\\");
    let p = p.strip_prefix(r"\\?\").unwrap_or(&p);
    p.trim_end_matches('\\').to_lowercase()
}

/// Whether `path` is `root` or lies below it (case-insensitive, whole segments).
fn is_under(path: &str, root: &str) -> bool {
    let (p, r) = (fold_path(path), fold_path(root));
    !r.is_empty()
        && p.strip_prefix(&r)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

/// Records processes once each (by pid and name).
#[derive(Default)]
struct Seen(Vec<ProcessSeen>);

impl Seen {
    fn has_pid(&self, pid: u32) -> bool {
        self.0.iter().any(|p| p.pid == pid)
    }

    fn add(&mut self, p: ProcessSeen) {
        if !self
            .0
            .iter()
            .any(|q| q.pid == p.pid && q.name.eq_ignore_ascii_case(&p.name))
        {
            self.0.push(p);
        }
    }
}

/// What the run observed on the way: processes and warnings.
#[derive(Default)]
struct Log {
    seen: Seen,
    warnings: Warnings,
}

fn elapsed(from: FileTime, to: FileTime) -> Duration {
    Duration::from_nanos(to.0.saturating_sub(from.0).saturating_mul(100))
}

/// Adds the running processes under `roots` to `seen`.
fn note_processes_under_roots(host: &mut dyn ProcessHost, roots: &[String], log: &mut Log) {
    if roots.is_empty() {
        return;
    }
    match host.running_processes() {
        Ok(list) => {
            for p in list {
                if p.path
                    .as_deref()
                    .is_some_and(|path| roots.iter().any(|r| is_under(path, r)))
                {
                    log.seen.add(p);
                }
            }
        }
        Err(e) => log
            .warnings
            .push(format!("cannot list running processes: {e}")),
    }
}

/// The result of the wait.
struct Waited {
    end: WaitEnd,
    t_end: FileTime,
    grace_started: Option<(FileTime, Duration)>,
    stopped_early: bool,
}

/// The wait state machine of step 5 (see the module documentation).
#[allow(clippy::too_many_arguments)]
fn wait(
    host: &mut dyn ProcessHost,
    reg: &dyn RegistrySource,
    arp_key: &str,
    job: JobId,
    t_start: FileTime,
    opts: &RunOptions,
    log: &mut Log,
    hooks: &mut RunHooks<'_>,
) -> Waited {
    let Log { seen, warnings } = log;
    let quiet_needed = opts.quiet_polls.max(1);
    let mut quiet_count = 0u32;
    let mut idle_since: Option<FileTime> = None;
    let mut idle_polls = 0u32;
    let mut grace_started: Option<(FileTime, Duration)> = None;
    loop {
        let now = host.now();

        let tree_idle = match host.job_active_pids(job) {
            Ok(pids) => {
                for &pid in &pids {
                    if !seen.has_pid(pid) {
                        seen.add(host.process_info(pid).unwrap_or(ProcessSeen {
                            pid,
                            name: String::new(),
                            path: None,
                            start: None,
                        }));
                    }
                }
                pids.is_empty()
            }
            Err(e) => {
                warnings.push(format!("cannot list the job's processes: {e}"));
                false
            }
        };
        let msi_idle = match host.mutex_exists(MSI_EXECUTE_MUTEX) {
            Ok(present) => !present,
            Err(e) => {
                warnings.push(format!("cannot probe {MSI_EXECUTE_MUTEX}: {e}"));
                false
            }
        };
        let arp = reg.key_exists(arp_key);
        let idle = tree_idle && msi_idle;

        if idle && arp == ExistsState::Absent {
            quiet_count += 1;
            if quiet_count >= quiet_needed {
                if let Some((since, _)) = grace_started {
                    if let Some(cb) = hooks.on_wait.as_deref_mut() {
                        cb(WaitEvent::ArpRemoved {
                            waited: elapsed(since, now),
                        });
                    }
                }
                return Waited {
                    end: WaitEnd::Settled,
                    t_end: now,
                    grace_started,
                    stopped_early: false,
                };
            }
        } else {
            quiet_count = 0;
        }

        if idle && arp != ExistsState::Absent {
            let since = *idle_since.get_or_insert(now);
            idle_polls += 1;
            // The root's code is only read once everything is idle: an exit code of a root whose
            // children still run says nothing about how the removal ends.
            let failed = matches!(
                host.job_exit_code(job),
                Ok(Some(code)) if !RunOutcome::from_exit_code(code).is_success()
            );
            let grace = if failed {
                opts.fail_grace.min(opts.arp_grace)
            } else {
                opts.arp_grace
            };
            if grace_started.is_none()
                && idle_polls >= quiet_needed
                && !grace.is_zero()
                && elapsed(since, now) < grace
            {
                grace_started = Some((since, grace));
                if let Some(cb) = hooks.on_wait.as_deref_mut() {
                    cb(WaitEvent::ArpGraceStarted { grace });
                }
            }
            if elapsed(since, now) >= grace {
                if grace_started.is_some()
                    && let Some(cb) = hooks.on_wait.as_deref_mut()
                {
                    cb(WaitEvent::ArpGraceLeft);
                }
                return Waited {
                    end: WaitEnd::ArpStayed,
                    t_end: now,
                    grace_started: grace_started.or(Some((since, grace))),
                    stopped_early: false,
                };
            }
            if grace_started.is_some() && hooks.stop_grace.is_some_and(|stop| stop()) {
                if let Some(cb) = hooks.on_wait.as_deref_mut() {
                    cb(WaitEvent::ArpGraceLeft);
                }
                return Waited {
                    end: WaitEnd::ArpStayed,
                    t_end: now,
                    grace_started,
                    stopped_early: true,
                };
            }
        } else {
            idle_since = None;
            idle_polls = 0;
            if !idle && grace_started.is_some() {
                grace_started = None;
                if let Some(cb) = hooks.on_wait.as_deref_mut() {
                    cb(WaitEvent::ArpGraceResumed);
                }
            }
        }

        if elapsed(t_start, now) >= opts.timeout {
            if grace_started.is_some()
                && let Some(cb) = hooks.on_wait.as_deref_mut()
            {
                cb(WaitEvent::ArpGraceLeft);
            }
            return Waited {
                end: WaitEnd::TimedOut,
                t_end: now,
                grace_started,
                stopped_early: false,
            };
        }
        host.sleep(opts.poll);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Reboot-pending removal check (read-only before/after comparison)
// ---------------------------------------------------------------------------------------------------------

const SESSION_MANAGER_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager";
const PFRO_VALUES: [&str; 2] = [
    "PendingFileRenameOperations",
    "PendingFileRenameOperations2",
];
const MSI_IN_PROGRESS_KEY: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress";

const HKLM_RUN_ONCE_KEYS: [&str; 2] = [
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
];
const HKLM_RUN_ONCE_EX_KEYS: [&str; 2] = [
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx",
];

type RegValueMap = BTreeMap<String, RegData>;
type RunOnceExSnapshot = (RegValueMap, BTreeMap<String, Option<RegValueMap>>);
type PfroPairs = Vec<(String, String)>;

/// Parses `PendingFileRenameOperations` raw UTF-16LE bytes into `(source, dest)` pairs.
/// Mirrors `purge-win::fs_write::scan_pairs`: `src NUL dst NUL` repeated, ended by an empty source;
/// `dst` may be empty (delete on reboot).
fn parse_pfro_pairs(bytes: &[u8]) -> Vec<(String, String)> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < units.len() {
        let Some(src_len) = units[i..].iter().position(|&c| c == 0) else {
            break;
        };
        if src_len == 0 {
            break;
        }
        let dst_start = i + src_len + 1;
        let Some(dst_len) = units
            .get(dst_start..)
            .and_then(|rest| rest.iter().position(|&c| c == 0))
        else {
            break;
        };
        let end = dst_start + dst_len + 1;
        out.push((
            String::from_utf16_lossy(&units[i..i + src_len]),
            String::from_utf16_lossy(&units[dst_start..dst_start + dst_len]),
        ));
        i = end;
    }
    out
}

fn read_pfro(reg: &dyn RegistrySource, name: &str) -> Option<Vec<(String, String)>> {
    match reg.value(SESSION_MANAGER_KEY, name) {
        Ok(data) if data.ty == REG_MULTI_SZ && !data.data_unknown => {
            Some(parse_pfro_pairs(&data.bytes))
        }
        Ok(_) => None,
        Err(SourceError::NotFound) => Some(Vec::new()),
        Err(_) => None,
    }
}

fn read_reg_values(reg: &dyn RegistrySource, key: &str) -> Option<RegValueMap> {
    match reg.values(key) {
        Ok(values) => {
            let mut map = BTreeMap::new();
            for v in values {
                if !v.data.data_unknown {
                    map.insert(v.name.to_ascii_lowercase(), v.data);
                }
            }
            Some(map)
        }
        Err(SourceError::NotFound) => Some(BTreeMap::new()),
        Err(_) => None,
    }
}

fn read_run_once_ex(reg: &dyn RegistrySource, root: &str) -> Option<RunOnceExSnapshot> {
    let vals = read_reg_values(reg, root)?;
    let subs = match reg.subkeys(root) {
        Ok(names) => {
            let mut map = BTreeMap::new();
            for sub in names {
                let full = format!(r"{root}\{sub}");
                map.insert(sub.to_ascii_lowercase(), read_reg_values(reg, &full));
            }
            map
        }
        Err(SourceError::NotFound) => BTreeMap::new(),
        Err(_) => return None,
    };
    Some((vals, subs))
}

fn is_service_sid(sid: &str) -> bool {
    matches!(
        sid.to_ascii_uppercase().as_str(),
        "S-1-5-18" | "S-1-5-19" | "S-1-5-20"
    )
}

/// Only the target entry's hive SID and the current interactive user's SID (never other loaded
/// users or well-known service SIDs).
fn collect_target_user_sids(sys: &dyn SystemSource, entry: &InventoryEntry) -> Vec<String> {
    let mut sids = Vec::new();
    let mut push = |sid: &str| {
        let trimmed = sid.trim();
        if !trimmed.is_empty()
            && !is_service_sid(trimmed)
            && !sids
                .iter()
                .any(|s: &String| s.eq_ignore_ascii_case(trimmed))
        {
            sids.push(trimmed.to_owned());
        }
    };
    if let Some(sid) = entry.hive_sid.as_deref() {
        push(sid);
    }
    if let Ok(sid) = sys.user_sid() {
        push(&sid);
    }
    sids
}

fn same_reg_data(a: &RegData, b: &RegData) -> bool {
    a.ty == b.ty && a.bytes == b.bytes
}

/// Strips NT / Win32 prefixes (`\??\`, `\\?\`, leading `!`) and normalises separators without
/// changing case, ready for `FileSystemSource::long_path`.
fn strip_pfro_prefix(raw: &str) -> String {
    let s = raw.trim();
    let s = s.strip_prefix('!').unwrap_or(s);
    let s = s
        .strip_prefix(r"\??\")
        .or_else(|| s.strip_prefix(r"\\?\"))
        .unwrap_or(s);
    s.replace('/', "\\").trim_end_matches('\\').to_owned()
}

/// Expands 8.3 short names using `fs.long_path`, walking up ancestors when the leaf no longer
/// exists so a shortened parent folder (like `C:\PROGRA~2\QIMAGE~1`) still resolves.
fn resolve_long_path(raw: &str, fs: &dyn FileSystemSource) -> String {
    let cleaned = strip_pfro_prefix(raw);
    if cleaned.is_empty() {
        return String::new();
    }
    if let Ok(long) = fs.long_path(&cleaned) {
        return fold_path(&long);
    }
    let mut cur = cleaned.as_str();
    while let Some((parent, _)) = cur.rsplit_once('\\') {
        if parent.len() <= 2 {
            break;
        }
        if let Ok(long_parent) = fs.long_path(parent) {
            let tail = &cleaned[parent.len()..];
            return fold_path(&format!("{}{tail}", long_parent.trim_end_matches('\\')));
        }
        cur = parent;
    }
    fold_path(&cleaned)
}

/// Standard shared roots, including the default profile layout. An application directory
/// beneath one of these roots can still be a clue.
fn is_standard_broad_dir(folded: &str) -> bool {
    if let Some(unc) = folded.strip_prefix(r"\\") {
        return unc.split('\\').count() <= 2;
    }
    let Some((drive, rest)) = folded.split_once(':') else {
        return false;
    };
    if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() {
        return false;
    }
    let path = rest.trim_start_matches('\\');
    if matches!(
        path,
        "" | "program files"
            | "program files (x86)"
            | "progra~1"
            | "progra~2"
            | r"program files\common files"
            | r"program files (x86)\common files"
            | "programdata"
            | "progra~3"
            | "users"
            | "windows"
    ) {
        return true;
    }
    path.strip_prefix(r"users\").is_some_and(|profile| {
        profile.split_once('\\').is_none_or(|(_, subpath)| {
            matches!(
                subpath,
                "appdata"
                    | r"appdata\local"
                    | r"appdata\roaming"
                    | r"appdata\locallow"
                    | r"appdata\local\temp"
            )
        })
    })
}

fn push_dir_aliases(dirs: &mut Vec<String>, raw: &str, fs: &dyn FileSystemSource) {
    for candidate in [fold_path(raw), resolve_long_path(raw, fs)] {
        if candidate.len() > 3 && !dirs.contains(&candidate) {
            dirs.push(candidate);
        }
    }
}

fn env_get<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    env.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
        .filter(|v| !v.trim().is_empty())
}

fn contains_boundary_token(haystack_low: &str, needle_low: &str) -> bool {
    if needle_low.is_empty() {
        return false;
    }
    let bytes = haystack_low.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0usize;
    while let Some(pos) = haystack_low[from..].find(needle_low) {
        let start = from + pos;
        let end = start + needle_low.len();
        let left_ok = start == 0 || !is_word(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_word(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// App-scoped path and identity clues for matching `PendingFileRenameOperations`, `RunOnce`/
/// `RunOnceEx`, and MSI `InProgress` entries created during this run.
struct AppRebootClues {
    dirs: Vec<String>,
    files: Vec<String>,
    broad_dirs: Vec<String>,
    excluded_dirs: Vec<String>,
    arp_key_path: String,
    arp_key_subpath: Option<String>,
    arp_uninstall_tail: String,
    product_code: Option<(String, String)>,
    msi_packages: Vec<String>,
}

impl AppRebootClues {
    fn from_run(
        entry: &InventoryEntry,
        roots: &[String],
        main_exes: &[String],
        command: &QuietCommand,
        fs: &dyn FileSystemSource,
        user_env: &BTreeMap<String, String>,
        machine_env: &BTreeMap<String, String>,
    ) -> Self {
        let mut broad_dirs = Vec::new();
        let mut push_broad = |raw: &str| push_dir_aliases(&mut broad_dirs, raw, fs);
        let mut excluded_dirs = Vec::new();
        let mut push_excluded = |raw: &str| push_dir_aliases(&mut excluded_dirs, raw, fs);

        let windows_dir = env_get(machine_env, "SYSTEMROOT")
            .or_else(|| env_get(user_env, "SYSTEMROOT"))
            .or_else(|| env_get(machine_env, "WINDIR"))
            .or_else(|| env_get(user_env, "WINDIR"))
            .unwrap_or(r"C:\Windows");
        push_excluded(windows_dir);

        let program_data = env_get(machine_env, "PROGRAMDATA")
            .or_else(|| env_get(user_env, "PROGRAMDATA"))
            .unwrap_or(r"C:\ProgramData");
        push_broad(program_data);
        let microsoft = format!(r"{}\Microsoft", program_data.trim_end_matches('\\'));
        push_broad(&microsoft);
        for subtree in [
            "Windows",
            "Windows Defender",
            "Windows Defender Advanced Threat Protection",
            "Crypto",
            "Protect",
        ] {
            push_excluded(&format!(r"{microsoft}\{subtree}"));
        }

        let pf = env_get(machine_env, "PROGRAMFILES")
            .or_else(|| env_get(user_env, "PROGRAMFILES"))
            .unwrap_or(r"C:\Program Files");
        push_broad(pf);
        push_excluded(&format!(r"{}\Windows Defender", pf.trim_end_matches('\\')));
        let pf86 = env_get(machine_env, "PROGRAMFILES(X86)")
            .or_else(|| env_get(user_env, "PROGRAMFILES(X86)"))
            .unwrap_or(r"C:\Program Files (x86)");
        push_broad(pf86);
        push_excluded(&format!(
            r"{}\Windows Defender",
            pf86.trim_end_matches('\\')
        ));

        for env in [user_env, machine_env] {
            for var in [
                "PROGRAMW6432",
                "COMMONPROGRAMFILES",
                "COMMONPROGRAMFILES(X86)",
                "COMMONPROGRAMW6432",
                "PUBLIC",
                "APPDATA",
                "LOCALAPPDATA",
            ] {
                if let Some(dir) = env_get(env, var) {
                    push_broad(dir);
                }
            }
            for var in ["TEMP", "TMP"] {
                if let Some(dir) = env_get(env, var) {
                    push_excluded(dir);
                }
            }
            if let Some(profile) = env_get(env, "USERPROFILE") {
                let profile = profile.trim_end_matches('\\');
                push_broad(profile);
                let appdata = format!(r"{profile}\AppData");
                push_broad(&appdata);
                for child in ["Local", "Roaming", "LocalLow"] {
                    push_broad(&format!(r"{appdata}\{child}"));
                }
                push_excluded(&format!(r"{appdata}\Local\Temp"));
            }
            if let Some(local) = env_get(env, "LOCALAPPDATA") {
                push_excluded(&format!(r"{}\Temp", local.trim_end_matches('\\')));
            }
        }

        let arp_key_path = entry.key_path.to_ascii_lowercase();
        let arp_key_subpath = arp_key_path
            .split_once('\\')
            .map(|(_, rest)| rest.to_owned())
            .filter(|s| !s.is_empty());
        let key_name = entry.program_id.key_name().trim().to_ascii_lowercase();
        let arp_uninstall_tail = format!(r"uninstall\{key_name}");

        let product_code = entry
            .product_code
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(|c| {
                let low = c.to_ascii_lowercase();
                let bare = low
                    .strip_prefix('{')
                    .and_then(|s| s.strip_suffix('}'))
                    .unwrap_or(&low)
                    .to_owned();
                let braced = format!("{{{bare}}}");
                (braced, bare)
            });

        let mut msi_packages = Vec::new();
        if let Some(pkg) = entry
            .msi
            .as_ref()
            .and_then(|m| m.local_package.as_deref())
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            for p in [fold_path(pkg), resolve_long_path(pkg, fs)] {
                if !p.is_empty() && !msi_packages.iter().any(|existing| existing == &p) {
                    msi_packages.push(p);
                }
            }
        }

        let mut clues = Self {
            dirs: Vec::new(),
            files: Vec::new(),
            broad_dirs,
            excluded_dirs,
            arp_key_path,
            arp_key_subpath,
            arp_uninstall_tail,
            product_code,
            msi_packages,
        };

        let no_known_roots = roots.is_empty()
            && entry
                .install_location
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty);

        for root in roots {
            clues.push_dir(root, fs);
        }
        if let Some(loc) = entry.install_location.as_deref() {
            clues.push_dir(loc, fs);
        }
        for exe in main_exes {
            clues.push_file(exe, fs, false);
        }
        if Path::new(&command.exe).is_absolute() {
            clues.push_file(&command.exe, fs, no_known_roots);
        }
        for token in split_arg_paths(&command.args) {
            clues.push_file(&token, fs, no_known_roots);
        }

        clues
    }

    fn is_excluded(&self, folded: &str) -> bool {
        folded.is_empty() || self.excluded_dirs.iter().any(|ex| is_under(folded, ex))
    }

    fn push_dir_raw(&mut self, folded: String) {
        if self.is_excluded(&folded)
            || is_standard_broad_dir(&folded)
            || self.broad_dirs.contains(&folded)
        {
            return;
        }
        if !self.dirs.iter().any(|d| d == &folded) {
            self.dirs.push(folded);
        }
    }

    fn push_dir(&mut self, dir: &str, fs: &dyn FileSystemSource) {
        let raw = fold_path(dir);
        let long = resolve_long_path(dir, fs);
        if self.is_excluded(&raw) || self.is_excluded(&long) {
            return;
        }
        self.push_dir_raw(raw);
        self.push_dir_raw(long);
    }

    fn push_file(&mut self, file: &str, fs: &dyn FileSystemSource, promote_uninstaller_dir: bool) {
        let raw = fold_path(file);
        let long = resolve_long_path(file, fs);
        if raw.is_empty() || self.is_excluded(&raw) || self.is_excluded(&long) {
            return;
        }
        for candidate in [&raw, &long] {
            if !candidate.is_empty() && !self.files.iter().any(|f| f == candidate) {
                self.files.push(candidate.clone());
            }
            if let Some((parent, _)) = candidate.rsplit_once('\\') {
                self.push_dir_raw(parent.to_owned());
                if promote_uninstaller_dir
                    && let Some((grandparent, leaf)) = parent.rsplit_once('\\')
                    && matches!(leaf, "uninstall" | "uninstaller")
                {
                    // `...\AcmeTool\uninstall\uninst.exe` -> `...\AcmeTool` when no
                    // InstallLocation or roots exist.
                    self.push_dir_raw(grandparent.to_owned());
                }
            }
        }
    }

    /// True only when `raw` resolves to a non-excluded path equal to one of this program's files
    /// or equal to / under one of this program's install directories. Never matches ancestors.
    fn matches_path(&self, raw: &str, fs: &dyn FileSystemSource) -> bool {
        let cleaned = strip_pfro_prefix(raw);
        if cleaned.is_empty() {
            return false;
        }
        let raw_folded = fold_path(&cleaned);
        let long_folded = resolve_long_path(&cleaned, fs);
        if self.is_excluded(&raw_folded) || self.is_excluded(&long_folded) {
            return false;
        }
        for candidate in [&raw_folded, &long_folded] {
            if self.dirs.iter().any(|d| is_under(candidate, d))
                || self.files.iter().any(|f| f == candidate)
            {
                return true;
            }
        }
        false
    }

    /// True only when a `RunOnce` / `RunOnceEx` command string names this program's files,
    /// install folders, uninstaller path, ARP registry path, or ProductCode.
    fn matches_runonce_command(
        &self,
        raw: &str,
        env: &BTreeMap<String, String>,
        fs: &dyn FileSystemSource,
    ) -> bool {
        let trimmed = raw.trim().trim_start_matches('|').trim();
        if trimmed.is_empty() {
            return false;
        }
        let map: EnvMap = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let expanded = expand_with(trimmed, &map);
        for text in [trimmed, expanded.as_str()] {
            for candidate in extract_command_paths(text) {
                if self.matches_path(&candidate, fs) {
                    return true;
                }
            }
            let low = text.to_ascii_lowercase().replace('/', "\\");
            if low.contains(&self.arp_key_path)
                || self
                    .arp_key_subpath
                    .as_deref()
                    .is_some_and(|sub| low.contains(sub))
            {
                return true;
            }
            if contains_boundary_token(&low, &self.arp_uninstall_tail) {
                return true;
            }
            if let Some((braced, bare)) = self.product_code.as_ref()
                && (low.contains(braced) || contains_boundary_token(&low, bare))
            {
                return true;
            }
        }
        false
    }

    /// True only when an MSI `InProgress` value names this product's `ProductCode` or package.
    fn matches_msi_in_progress(&self, raw: &str, fs: &dyn FileSystemSource) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let low = trimmed.to_ascii_lowercase();
        if let Some((braced, bare)) = self.product_code.as_ref()
            && (low.contains(braced) || contains_boundary_token(&low, bare))
        {
            return true;
        }
        if !self.msi_packages.is_empty() {
            let raw_folded = fold_path(trimmed);
            let long_folded = resolve_long_path(trimmed, fs);
            if self
                .msi_packages
                .iter()
                .any(|pkg| pkg == &raw_folded || pkg == &long_folded)
            {
                return true;
            }
        }
        false
    }
}

/// Extracts candidate Windows absolute paths (`X:\...`) from a `RunOnce`/`RunOnceEx` command line,
/// supporting quoted paths, unquoted paths with spaces, and flag-prefixed paths (`/f=C:\...`).
fn extract_command_paths(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |s: &str| {
        let cleaned = s.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | ']'));
        if cleaned.len() >= 3 && !out.iter().any(|existing| existing == cleaned) {
            out.push(cleaned.to_owned());
        }
    };
    let bytes = cmd.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let tail = &cmd[i..];
            // Quoted path: take up to the closing quote.
            if i > 0 && bytes[i - 1] == b'"' {
                if let Some(end) = tail.find('"') {
                    push(&tail[..end]);
                    continue;
                }
            }
            // Unquoted: stop before the next quote, or end of string; also try every whitespace
            // prefix (CreateProcessW rule) so unquoted paths with spaces and trailing flags match.
            let span = tail.split('"').next().unwrap_or(tail);
            push(span);
            for (idx, ch) in span.char_indices() {
                if ch.is_whitespace() && idx >= 3 {
                    push(&span[..idx]);
                }
            }
        }
    }
    out
}

/// Extracts tokens from a command's argument string that look like absolute Windows paths
/// (`X:\...`), handling double-quoted arguments with spaces.
fn split_arg_paths(args: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = args.trim();
    while !rest.is_empty() {
        let (tok, next) = if let Some(after_q) = rest.strip_prefix('"') {
            match after_q.find('"') {
                Some(end) => (&after_q[..end], after_q[end + 1..].trim_start()),
                None => (after_q, ""),
            }
        } else {
            match rest.find(|c: char| c.is_whitespace()) {
                Some(end) => (&rest[..end], rest[end..].trim_start()),
                None => (rest, ""),
            }
        };
        let bytes = tok.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            out.push(tok.to_owned());
        }
        rest = next;
    }
    out
}

/// Read-only before-run snapshot of Windows reboot-pending removal locations:
/// `RunOnce`, `RunOnceEx` (64-bit, WOW6432Node, HKLM and target/current user hives),
/// `PendingFileRenameOperations`, and MSI `InProgress` values.
struct RebootSnapshot {
    pfro: Vec<(&'static str, Option<PfroPairs>)>,
    run_once: Vec<(String, Option<RegValueMap>)>,
    run_once_ex: Vec<(String, Option<RunOnceExSnapshot>)>,
    msi_in_progress: Option<RegValueMap>,
}

impl RebootSnapshot {
    fn capture(reg: &dyn RegistrySource, sys: &dyn SystemSource, entry: &InventoryEntry) -> Self {
        let pfro = PFRO_VALUES
            .iter()
            .map(|&name| (name, read_pfro(reg, name)))
            .collect();

        let sids = collect_target_user_sids(sys, entry);
        let mut run_once_keys: Vec<String> =
            HKLM_RUN_ONCE_KEYS.iter().map(|&k| k.to_owned()).collect();
        let mut run_once_ex_keys: Vec<String> = HKLM_RUN_ONCE_EX_KEYS
            .iter()
            .map(|&k| k.to_owned())
            .collect();
        for sid in &sids {
            run_once_keys.push(format!(
                r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\RunOnce"
            ));
            run_once_keys.push(format!(
                r"HKU\{sid}\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
            ));
            run_once_ex_keys.push(format!(
                r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\RunOnceEx"
            ));
            run_once_ex_keys.push(format!(
                r"HKU\{sid}\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx"
            ));
        }

        let run_once = run_once_keys
            .into_iter()
            .map(|k| {
                let vals = read_reg_values(reg, &k);
                (k, vals)
            })
            .collect();
        let run_once_ex = run_once_ex_keys
            .into_iter()
            .map(|k| {
                let snap = read_run_once_ex(reg, &k);
                (k, snap)
            })
            .collect();

        let has_msi_identity = entry
            .product_code
            .as_deref()
            .is_some_and(|c| !c.trim().is_empty())
            || entry
                .msi
                .as_ref()
                .and_then(|m| m.local_package.as_deref())
                .is_some_and(|p| !p.trim().is_empty());
        let msi_in_progress = if has_msi_identity {
            read_reg_values(reg, MSI_IN_PROGRESS_KEY)
        } else {
            None
        };

        Self {
            pfro,
            run_once,
            run_once_ex,
            msi_in_progress,
        }
    }

    /// True only when the run created new app-scoped reboot-pending removal work.
    fn has_new_removal_work(
        &self,
        reg: &dyn RegistrySource,
        fs: &dyn FileSystemSource,
        env: &BTreeMap<String, String>,
        clues: &AppRebootClues,
    ) -> bool {
        let value_matches = |data: &RegData| {
            data.string()
                .is_some_and(|text| clues.matches_runonce_command(&text, env, fs))
        };

        // 1. New or changed app-scoped RunOnce entries.
        for (key, before) in &self.run_once {
            let Some(before_vals) = before.as_ref() else {
                continue;
            };
            let Some(after_vals) = read_reg_values(reg, key) else {
                continue;
            };
            for (name, after_data) in &after_vals {
                let changed = before_vals
                    .get(name)
                    .is_none_or(|prev| !same_reg_data(prev, after_data));
                if changed && value_matches(after_data) {
                    return true;
                }
            }
        }

        // 2. New or changed app-scoped RunOnceEx values (direct or inside subkeys).
        for (root, before) in &self.run_once_ex {
            let Some((before_vals, before_subs)) = before.as_ref() else {
                continue;
            };
            let Some((after_vals, after_subs)) = read_run_once_ex(reg, root) else {
                continue;
            };
            for (name, after_data) in &after_vals {
                let changed = before_vals
                    .get(name)
                    .is_none_or(|prev| !same_reg_data(prev, after_data));
                if changed && value_matches(after_data) {
                    return true;
                }
            }
            for (sub, after_sub_vals) in &after_subs {
                let Some(after_sub_vals) = after_sub_vals.as_ref() else {
                    continue;
                };
                match before_subs.get(sub) {
                    None => {
                        if after_sub_vals.values().any(&value_matches) {
                            return true;
                        }
                    }
                    Some(Some(before_sub_vals)) => {
                        for (name, after_data) in after_sub_vals {
                            let changed = before_sub_vals
                                .get(name)
                                .is_none_or(|prev| !same_reg_data(prev, after_data));
                            if changed && value_matches(after_data) {
                                return true;
                            }
                        }
                    }
                    Some(None) => {}
                }
            }
        }

        // 3. New PendingFileRenameOperations entries targeting the app's own dirs/files.
        for (name, before) in &self.pfro {
            let Some(before_pairs) = before.as_ref() else {
                continue;
            };
            let Some(after_pairs) = read_pfro(reg, name) else {
                continue;
            };
            let mut counts: HashMap<(String, String), usize> = HashMap::new();
            for (s, d) in before_pairs {
                *counts
                    .entry((s.to_ascii_lowercase(), d.to_ascii_lowercase()))
                    .or_insert(0) += 1;
            }
            for (src, dst) in &after_pairs {
                let key = (src.to_ascii_lowercase(), dst.to_ascii_lowercase());
                if let Some(count) = counts.get_mut(&key)
                    && *count > 0
                {
                    *count -= 1;
                    continue;
                }
                if clues.matches_path(src, fs) || (!dst.is_empty() && clues.matches_path(dst, fs)) {
                    return true;
                }
            }
        }

        // 4. MSI InProgress naming this product's ProductCode or LocalPackage.
        if let Some(before_vals) = self.msi_in_progress.as_ref()
            && let Some(after_vals) = read_reg_values(reg, MSI_IN_PROGRESS_KEY)
        {
            for (name, after_data) in &after_vals {
                let changed = before_vals
                    .get(name)
                    .is_none_or(|prev| !same_reg_data(prev, after_data));
                if changed
                    && after_data
                        .string()
                        .is_some_and(|s| clues.matches_msi_in_progress(&s, fs))
                {
                    return true;
                }
            }
        }

        false
    }
}

/// The routing facts of §4.4 for `entry` whose uninstaller is `exe`.
fn routing(
    entry: &InventoryEntry,
    exe: &str,
    fs: &dyn FileSystemSource,
    sys: &dyn SystemSource,
) -> Routing {
    let per_user = entry.hive_sid.is_some() || entry.writable_by == WritableBy::User;
    let exe_admin_only = matches!(fs.is_admin_only_executable(exe), Ok(true));
    Routing {
        ran_as: if sys.elevated() {
            RanAs::Elevated
        } else {
            RanAs::Medium
        },
        should_run_medium: per_user || !exe_admin_only,
    }
}

/// The environment an elevated uninstaller starts with: the machine block (Windows-derived values and
/// `HKLM\...\Session Manager\Environment`) plus the interactive user's profile variables. It never
/// carries a value from `HKCU\Environment`, so a medium process cannot choose `SystemRoot`, `PATH`,
/// `ComSpec`, `ProgramData` and the like through that key (review M3-R2 B1/S4).
///
/// The machine `PATH` keeps only the entries that are admin-only directories (`is_admin_only_writable`,
/// whose leaf mask also refuses "add file"), in their order: a bare name in a vendor script, or a DLL
/// the loader does not find earlier, must not resolve into a folder a standard user can write. A
/// user-writable, missing, relative, empty or unreadable entry is dropped (review M3-R2, third Fable
/// review). Only the environment is filtered; the command text stays the one shown (B1).
///
/// The broker also replaces its own environment with this block at start (`pin_machine_environment`).
pub fn uninstaller_environment(
    sys: &dyn SystemSource,
    fs: &dyn FileSystemSource,
) -> BTreeMap<String, String> {
    let mut env = sys.machine_env().unwrap_or_default();
    for (name, value) in env.iter_mut() {
        if name.eq_ignore_ascii_case("PATH") {
            *value = admin_only_path(value, fs);
        }
    }
    let user = sys.env().unwrap_or_default();
    let profile = sys
        .user_sid()
        .ok()
        .and_then(|sid| {
            sys.profiles()
                .ok()?
                .into_iter()
                .find(|p| p.sid.eq_ignore_ascii_case(&sid))
        })
        .map(|p| p.path)
        .or_else(|| user.get("USERPROFILE").cloned());
    if let Some(profile) = profile {
        let drive: String = profile.chars().take(2).collect();
        let tail: String = profile.chars().skip(2).collect();
        let user_name = profile.rsplit('\\').next().unwrap_or_default().to_owned();
        let local = format!(r"{profile}\AppData\Local");
        env.insert("USERPROFILE".into(), profile.clone());
        env.insert("HOMEDRIVE".into(), drive);
        env.insert("HOMEPATH".into(), tail);
        env.insert("APPDATA".into(), format!(r"{profile}\AppData\Roaming"));
        env.insert("LOCALAPPDATA".into(), local.clone());
        env.insert("TEMP".into(), format!(r"{local}\Temp"));
        env.insert("TMP".into(), format!(r"{local}\Temp"));
        if !user_name.is_empty() {
            env.insert("USERNAME".into(), user_name);
        }
    }
    env
}

/// The entries of the `;`-separated `path` that are admin-only directories, in their order. Quotes
/// around an entry are ignored for the check and kept in the result.
fn admin_only_path(path: &str, fs: &dyn FileSystemSource) -> String {
    path.split(';')
        .filter(|entry| {
            let dir = entry.trim().trim_matches('"');
            Path::new(dir).is_absolute() && fs.is_admin_only_writable(dir) == Ok(true)
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The working directory of an elevated uninstaller: `<SystemRoot>\System32`, with `SystemRoot` taken
/// from `env`, the machine environment the uninstaller is started with, when that is an admin-only
/// directory. `None` when it is not: the uninstaller then inherits the engine's working directory
/// (the broker's is its own install directory, `start::restrict_working_directory`).
///
/// Why the system directory and not the uninstaller's own folder (which 65347f2 chose for review
/// M3-R2 S4):
///
/// - A process holds its working directory open for as long as it lives. The uninstaller of a Burn
///   bundle is `<Package Cache>\{bundle}\<setup>.exe` and removes that folder at the end of its run;
///   started with the folder as working directory it cannot, schedules the removal for the next boot
///   (`PendingFileRenameOperations`) and leaves an empty `Package Cache\{bundle}` behind (VM runs
///   blx-m1b-vcredist and blx-m1b-python, 2026-11-22). The same holds for any uninstaller that
///   deletes the folder it lives in. The system directory is never inside what an uninstaller removes.
/// - S4 asks that the directory is not one a medium process chose and that nothing is resolved through
///   it. The system directory is named by `HKLM`, is admin-only (checked here) and is already searched
///   by `CreateProcess` for a bare name and by the DLL loader, so as working directory it adds no
///   place to either search. (A 32-bit uninstaller sees relative paths in it redirected to SysWOW64,
///   which is just as admin-only.)
/// - When the system directory is not admin-only the engine's own working directory is kept, with a
///   warning: the broker's is its install directory, an elevated CLI engine's is the admin's shell.
/// - An `UninstallString` names no working directory, so whoever starts it (Settings, Control Panel,
///   a deployment tool) starts it in a directory of its own choosing and an uninstaller cannot rely on
///   starting in its own folder; its own directory is searched for its DLLs whatever the working
///   directory is. No special case for an installer kind is kept.
fn neutral_working_dir(
    env: &BTreeMap<String, String>,
    fs: &dyn FileSystemSource,
) -> Option<String> {
    let root = env
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("SYSTEMROOT"))
        .map(|(_, value)| value.trim_end_matches('\\'))
        .filter(|root| !root.is_empty())?;
    let dir = format!(r"{root}\System32");
    (Path::new(&dir).is_absolute() && fs.is_admin_only_writable(&dir) == Ok(true)).then_some(dir)
}

/// Runs the quiet uninstall command of `req.entry` and waits for it (see the module documentation).
///
/// `reg`, `fs` and `sys` are read before and after the run (environment, signer, routing, the ARP key while
/// waiting, verify-gone); `host` starts and watches the process. Errors only when there is no command to
/// run; a command that cannot be started gives a report with [`RunOutcome::Failed`].
pub fn run_uninstall(
    host: &mut dyn ProcessHost,
    reg: &dyn RegistrySource,
    fs: &dyn FileSystemSource,
    sys: &dyn SystemSource,
    req: &RunRequest<'_>,
    opts: &RunOptions,
) -> Result<RunReport, RunError> {
    run_uninstall_with(host, reg, fs, sys, req, opts, &mut RunHooks::default())
}

/// [`run_uninstall`] with wait-phase observation and an early grace-wait stop signal ([`RunHooks`]).
pub fn run_uninstall_with(
    host: &mut dyn ProcessHost,
    reg: &dyn RegistrySource,
    fs: &dyn FileSystemSource,
    sys: &dyn SystemSource,
    req: &RunRequest<'_>,
    opts: &RunOptions,
    hooks: &mut RunHooks<'_>,
) -> Result<RunReport, RunError> {
    let entry = req.entry;
    let mut log = Log::default();

    let env: BTreeMap<String, String> = sys.env().unwrap_or_else(|e| {
        log.warnings
            .push(format!("cannot read the environment: {e}"));
        BTreeMap::new()
    });
    let command = match req.command {
        // The caller already expanded the command it showed (`prepare` or `uninstall.route`);
        // expanding it again here would run a different string than the one shown (review M3-R2 B1).
        Some(command) => command.clone(),
        None => quiet_command(entry)?.expand(&env),
    };
    let cmd = command.to_command_line();

    let signer = match fs.signer_cn(&command.exe) {
        Ok(cn) => cn,
        Err(e) => {
            log.warnings
                .push(format!("cannot read the signer of {}: {e}", command.exe));
            None
        }
    };
    let routing = routing(entry, &command.exe, fs, sys);

    note_processes_under_roots(host, req.roots, &mut log);

    // An elevated uninstaller must not inherit the broker's environment or working directory
    // (review M3-R2 S4). A medium run keeps the engine's own environment: that is the user's.
    let elevated = sys.elevated();
    let clean_environment = elevated.then(|| uninstaller_environment(sys, fs));
    // The working directory is the system directory, never the uninstaller's own folder
    // (`neutral_working_dir`).
    let working_dir = clean_environment
        .as_ref()
        .and_then(|env| neutral_working_dir(env, fs));
    if elevated && working_dir.is_none() {
        log.warnings.push(
            "the system directory is not known or not admin-only; the uninstaller starts in the \
             engine's working directory"
                .to_owned(),
        );
    }
    let spawn = SpawnContext {
        environment: clean_environment.as_ref(),
        current_dir: working_dir.as_deref().map(Path::new),
    };

    let machine_env = sys.machine_env().unwrap_or_default();
    let reboot_before = RebootSnapshot::capture(reg, sys, entry);
    let clues = AppRebootClues::from_run(
        entry,
        req.roots,
        req.main_exes,
        &command,
        fs,
        &env,
        clean_environment.as_ref().unwrap_or(&machine_env),
    );

    host.before_spawn();
    let t_start = host.now();
    let (waited, exit_code) = match host.spawn_in_job(&cmd, spawn) {
        Err(e) => {
            log.warnings
                .push(format!("cannot start the uninstaller: {e}"));
            (
                Waited {
                    end: WaitEnd::NotStarted,
                    t_end: host.now(),
                    grace_started: None,
                    stopped_early: false,
                },
                None,
            )
        }
        Ok(job) => {
            let waited = wait(
                host,
                reg,
                &entry.key_path,
                job,
                t_start,
                opts,
                &mut log,
                hooks,
            );
            let exit_code = match host.job_exit_code(job) {
                Ok(code) => code,
                Err(e) => {
                    log.warnings.push(format!("cannot read the exit code: {e}"));
                    None
                }
            };
            (waited, exit_code)
        }
    };
    let wait_end = waited.end;
    let t_end = waited.t_end;
    host.after_wait(wait_end);
    let outcome = match (wait_end, exit_code) {
        (WaitEnd::TimedOut, _) => RunOutcome::TimedOut,
        (WaitEnd::NotStarted, _) | (_, None) => RunOutcome::Failed,
        (_, Some(code)) => RunOutcome::from_exit_code(code),
    };

    note_processes_under_roots(host, req.roots, &mut log);

    let verify = verify_gone::check(
        reg,
        fs,
        sys,
        &VerifyTarget::from_entry(entry, req.main_exes),
    );
    let pending_reboot = outcome.is_success()
        && !verify.result.arp_gone
        && (outcome == RunOutcome::SuccessReboot
            || reboot_before.has_new_removal_work(
                reg,
                fs,
                clean_environment.as_ref().unwrap_or(&env),
                &clues,
            ));

    if wait_end == WaitEnd::ArpStayed
        && let Some((since, grace)) = waited.grace_started
        && let Some(cb) = hooks.on_wait.as_deref_mut()
    {
        cb(WaitEvent::ArpGraceEnded {
            waited: elapsed(since, t_end),
            grace,
            stopped_early: waited.stopped_early,
            pending_reboot,
        });
    }

    let co_removed = req
        .before
        .map(|before| verify_gone::disappeared(reg, before, &entry.program_id))
        .unwrap_or_default();

    Ok(RunReport {
        doc: RunDoc {
            schema: RunSchema,
            program_id: entry.program_id.clone(),
            cmd,
            signer,
            t_start,
            t_end,
            exit_code,
            outcome,
            verify_gone: verify.result,
            processes: log.seen.0,
            co_removed,
        },
        command,
        routing,
        wait_end,
        verify,
        pending_reboot,
        warnings: log.warnings.0,
    })
}

// ---------------------------------------------------------------------------------------------------------
// Live host
// ---------------------------------------------------------------------------------------------------------

/// [`ProcessHost`] over `purge-win` (feature `run`): `CreateProcessW` in a Job object without breakaway,
/// the job's process list, `OpenMutexW`, Toolhelp32 and `QueryFullProcessImageNameW`.
///
/// Jobs are never killed: they are created without `KILL_ON_JOB_CLOSE`, so dropping the host leaves any
/// process still running alone.
#[derive(Debug)]
pub struct LiveHost {
    jobs: HashMap<u64, JobProcess>,
    next: u64,
    base: FileTime,
    started: Instant,
    hide_console: bool,
}

impl Default for LiveHost {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveHost {
    /// A host whose clock starts at the current wall-clock time and then advances monotonically.
    /// Console windows of console-subsystem commands are hidden.
    pub fn new() -> Self {
        let since_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let ticks = u64::try_from(since_unix.as_nanos() / 100).unwrap_or(u64::MAX);
        Self {
            jobs: HashMap::new(),
            next: 1,
            base: FileTime(FileTime::from_unix_secs(0).0.saturating_add(ticks)),
            started: Instant::now(),
            hide_console: true,
        }
    }

    /// Whether console-subsystem commands start without a console window (`CREATE_NO_WINDOW`).
    pub fn with_hidden_console(mut self, hide: bool) -> Self {
        self.hide_console = hide;
        self
    }

    /// The id and creation time of this job's root, even if it already exited. Both facts
    /// come from the job's own process, with no PID lookup or change to how it was started.
    pub fn job_root(&self, job: JobId) -> Option<(u32, FileTime)> {
        let process = self.job(job).ok()?;
        Some((process.pid(), FileTime(process.creation_time().ok()?)))
    }

    fn job(&self, job: JobId) -> io::Result<&JobProcess> {
        self.jobs
            .get(&job.0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown job"))
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl ProcessHost for LiveHost {
    fn spawn_in_job(&mut self, command_line: &str, context: SpawnContext<'_>) -> io::Result<JobId> {
        let process = JobProcess::spawn(
            command_line,
            &SpawnOptions {
                current_dir: context.current_dir,
                environment: context.environment,
                hide_console: self.hide_console,
                kill_on_drop: false,
            },
        )?;
        let id = self.next;
        self.next += 1;
        self.jobs.insert(id, process);
        Ok(JobId(id))
    }

    fn job_active_pids(&mut self, job: JobId) -> io::Result<Vec<u32>> {
        self.job(job)?.process_ids()
    }

    fn job_exit_code(&mut self, job: JobId) -> io::Result<Option<u32>> {
        self.job(job)?.exit_code()
    }

    fn process_info(&mut self, pid: u32) -> Option<ProcessSeen> {
        let path = winproc::process_image_path(pid).ok().flatten();
        let name = match &path {
            Some(p) => file_name(p),
            None => {
                winproc::snapshot_processes()
                    .ok()?
                    .into_iter()
                    .find(|e| e.pid == pid)?
                    .exe_file
            }
        };
        Some(ProcessSeen {
            pid,
            name,
            path: path.map(|p| p.to_string_lossy().into_owned()),
            start: None,
        })
    }

    fn running_processes(&mut self) -> io::Result<Vec<ProcessSeen>> {
        Ok(winproc::snapshot_processes()?
            .into_iter()
            .map(|e| ProcessSeen {
                pid: e.pid,
                path: winproc::process_image_path(e.pid)
                    .ok()
                    .flatten()
                    .map(|p| p.to_string_lossy().into_owned()),
                name: e.exe_file,
                start: None,
            })
            .collect())
    }

    fn mutex_exists(&mut self, name: &str) -> io::Result<bool> {
        winproc::mutex_exists(name)
    }

    fn now(&self) -> FileTime {
        let ticks = u64::try_from(self.started.elapsed().as_nanos() / 100).unwrap_or(u64::MAX);
        FileTime(self.base.0.saturating_add(ticks))
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify_gone::tests::entry;
    use purge_model::{InstallerKind, View};
    use purge_source::fixture::Fixture;
    use purge_source::types::{KeyInfo, RegData, RegValue, SourceError, SourceResult};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// FileTime of the fake clock's zero.
    const BASE: u64 = 134_000_000_000_000_000;
    /// Ticks (100 ns) per millisecond, the unit of [`FileTime`].
    const TICKS_PER_MS: u64 = 10_000;

    fn secs(s: u64) -> u64 {
        s * 1000
    }

    /// A process of the scripted job: alive in `[start, end)` (milliseconds; `None` = forever).
    #[derive(Clone)]
    struct FakeProc {
        pid: u32,
        name: &'static str,
        start: u64,
        end: Option<u64>,
    }

    impl FakeProc {
        fn alive(&self, t: u64) -> bool {
            self.start <= t && self.end.is_none_or(|e| t < e)
        }
    }

    /// The environment and working directory of one spawn.
    type SpawnRecord = (Option<BTreeMap<String, String>>, Option<std::path::PathBuf>);

    /// A scripted host: the first process is the root; time only moves in `sleep`.
    struct FakeHost {
        clock: Arc<AtomicU64>,
        procs: Vec<FakeProc>,
        root_exit: u32,
        spawn_fails: bool,
        /// `[start, end)` intervals in which `Global\_MSIExecute` exists.
        msi: Vec<(u64, u64)>,
        running: Vec<ProcessSeen>,
        spawned: Vec<String>,
        /// The environment and working directory of each spawn.
        spawn_contexts: Vec<SpawnRecord>,
        polls: u32,
    }

    impl FakeHost {
        fn new(clock: &Arc<AtomicU64>, procs: Vec<FakeProc>, root_exit: u32) -> Self {
            Self {
                clock: clock.clone(),
                procs,
                root_exit,
                spawn_fails: false,
                msi: Vec::new(),
                running: Vec::new(),
                spawned: Vec::new(),
                spawn_contexts: Vec::new(),
                polls: 0,
            }
        }

        fn t(&self) -> u64 {
            self.clock.load(Ordering::SeqCst)
        }
    }

    impl ProcessHost for FakeHost {
        fn spawn_in_job(
            &mut self,
            command_line: &str,
            context: SpawnContext<'_>,
        ) -> io::Result<JobId> {
            self.spawned.push(command_line.to_owned());
            self.spawn_contexts.push((
                context.environment.cloned(),
                context.current_dir.map(Path::to_path_buf),
            ));
            if self.spawn_fails {
                return Err(io::Error::from_raw_os_error(2));
            }
            Ok(JobId(1))
        }

        fn job_active_pids(&mut self, job: JobId) -> io::Result<Vec<u32>> {
            assert_eq!(job, JobId(1));
            self.polls += 1;
            let t = self.t();
            Ok(self
                .procs
                .iter()
                .filter(|p| p.alive(t))
                .map(|p| p.pid)
                .collect())
        }

        fn job_exit_code(&mut self, _: JobId) -> io::Result<Option<u32>> {
            let t = self.t();
            Ok((!self.procs[0].alive(t)).then_some(self.root_exit))
        }

        fn process_info(&mut self, pid: u32) -> Option<ProcessSeen> {
            let p = self.procs.iter().find(|p| p.pid == pid)?;
            Some(ProcessSeen {
                pid,
                name: p.name.into(),
                path: Some(format!(r"C:\Users\u\AppData\Local\Temp\{}", p.name)),
                start: None,
            })
        }

        fn running_processes(&mut self) -> io::Result<Vec<ProcessSeen>> {
            Ok(self.running.clone())
        }

        fn mutex_exists(&mut self, name: &str) -> io::Result<bool> {
            assert_eq!(name, r"Global\_MSIExecute");
            let t = self.t();
            Ok(self.msi.iter().any(|&(a, b)| a <= t && t < b))
        }

        fn now(&self) -> FileTime {
            FileTime(BASE + self.t() * TICKS_PER_MS)
        }

        fn sleep(&mut self, d: Duration) {
            self.clock
                .fetch_add(u64::try_from(d.as_millis()).unwrap(), Ordering::SeqCst);
        }
    }

    /// A registry whose listed keys disappear at scripted times on the shared clock.
    struct ScriptedReg<'a> {
        inner: &'a Fixture,
        clock: Arc<AtomicU64>,
        gone_at: Vec<(String, Option<u64>)>,
    }

    impl ScriptedReg<'_> {
        fn gone(&self, key: &str) -> bool {
            let t = self.clock.load(Ordering::SeqCst);
            self.gone_at
                .iter()
                .any(|(k, at)| k.eq_ignore_ascii_case(key) && at.is_some_and(|at| t >= at))
        }
    }

    impl RegistrySource for ScriptedReg<'_> {
        fn key_info(&self, key: &str) -> SourceResult<KeyInfo> {
            if self.gone(key) {
                return Err(SourceError::NotFound);
            }
            self.inner.key_info(key)
        }
        fn subkeys(&self, key: &str) -> SourceResult<Vec<String>> {
            self.inner.subkeys(key)
        }
        fn values(&self, key: &str) -> SourceResult<Vec<RegValue>> {
            self.inner.values(key)
        }
        fn value(&self, key: &str, name: &str) -> SourceResult<RegData> {
            self.inner.value(key, name)
        }
        fn loaded_user_sids(&self) -> SourceResult<Vec<String>> {
            self.inner.loaded_user_sids()
        }
        fn current_control_set(&self) -> SourceResult<u32> {
            self.inner.current_control_set()
        }
    }

    const UNINS: &str = r"C:\Program Files\App\unins000.exe";

    fn inno_entry() -> InventoryEntry {
        let mut e = entry(View::K64, "App_is1", InstallerKind::Inno);
        e.uninstall_string = Some(format!("\"{UNINS}\""));
        e
    }

    /// A machine with the entry's ARP key and the uninstaller (signed, admin-only).
    fn machine(e: &InventoryEntry) -> Fixture {
        let mut f = Fixture::new();
        f.add_key(&e.key_path);
        f.add_file(UNINS, 100);
        f.set_signer(UNINS, "App Vendor Ltd");
        f.set_admin_only_roots(vec![r"C:\Program Files".into()]);
        f
    }

    struct Case {
        clock: Arc<AtomicU64>,
        host: FakeHost,
        fixture: Fixture,
        entry: InventoryEntry,
        arp_gone_at: Option<u64>,
        opts: RunOptions,
    }

    impl Case {
        /// Root `unins000.exe` alive for `root_ms`, exit code `code`, ARP key gone at `arp_gone_at`.
        fn new(root_ms: u64, code: u32, arp_gone_at: Option<u64>) -> Self {
            let clock = Arc::new(AtomicU64::new(0));
            let entry = inno_entry();
            Self {
                host: FakeHost::new(
                    &clock,
                    vec![FakeProc {
                        pid: 100,
                        name: "unins000.exe",
                        start: 0,
                        end: Some(root_ms),
                    }],
                    code,
                ),
                fixture: machine(&entry),
                clock,
                entry,
                arp_gone_at,
                opts: RunOptions::default(),
            }
        }

        fn run_with(
            &mut self,
            before: Option<&[InventoryEntry]>,
            extra_gone: &[(String, u64)],
        ) -> RunReport {
            let mut gone_at = vec![(self.entry.key_path.clone(), self.arp_gone_at)];
            gone_at.extend(extra_gone.iter().map(|(k, t)| (k.clone(), Some(*t))));
            let reg = ScriptedReg {
                inner: &self.fixture,
                clock: self.clock.clone(),
                gone_at,
            };
            let roots = [r"C:\Program Files\App".to_string()];
            let exes = [r"C:\Program Files\App\app.exe".to_string()];
            let req = RunRequest {
                entry: &self.entry,
                main_exes: &exes,
                roots: &roots,
                before,
                command: None,
            };
            run_uninstall(
                &mut self.host,
                &reg,
                &self.fixture,
                &self.fixture,
                &req,
                &self.opts,
            )
            .unwrap()
        }

        fn run(&mut self) -> RunReport {
            self.run_with(None, &[])
        }
    }

    fn ms_since_start(r: &RunReport) -> u64 {
        (r.doc.t_end.0 - r.doc.t_start.0) / TICKS_PER_MS
    }

    #[test]
    fn exit_codes_map_to_outcomes() {
        for (code, outcome) in [
            (0, RunOutcome::Success),
            (1605, RunOutcome::AlreadyGone),
            (1641, RunOutcome::SuccessReboot),
            (3010, RunOutcome::SuccessReboot),
            (1602, RunOutcome::Cancelled),
            (1603, RunOutcome::Failed),
            (1, RunOutcome::Failed),
        ] {
            let mut c = Case::new(secs(2), code, Some(secs(1)));
            let r = c.run();
            assert_eq!(r.doc.outcome, outcome, "{code}");
            assert_eq!(r.doc.exit_code, Some(code));
            assert_eq!(r.wait_end, WaitEnd::Settled);
            // Polls at 0,1,2,3 s: quiet at 2 and 3.
            assert_eq!(ms_since_start(&r), secs(3), "{code}");
            assert!(r.doc.verify_gone.is_passed(), "{code}");
        }
    }

    #[test]
    fn records_command_signer_and_routing() {
        let mut c = Case::new(secs(1), 0, Some(0));
        let r = c.run();
        let expected = format!("\"{UNINS}\" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART");
        assert_eq!(r.doc.cmd, expected);
        assert_eq!(c.host.spawned, vec![expected]);
        assert_eq!(r.doc.signer.as_deref(), Some("App Vendor Ltd"));
        assert_eq!(r.doc.program_id, c.entry.program_id);
        assert_eq!(r.doc.t_start, FileTime(BASE));
        assert_eq!(
            r.routing,
            Routing {
                ran_as: RanAs::Medium,
                should_run_medium: false
            }
        );
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        // The routing serialises with the documented spelling.
        assert_eq!(
            serde_json::to_value(r.routing).unwrap(),
            serde_json::json!({"ran_as": "medium", "should_run_medium": false})
        );

        // A per-user entry, an elevated engine, and an uninstaller in a user-writable folder.
        let mut c = Case::new(secs(1), 0, Some(0));
        c.fixture.system_mut().elevated = true;
        let r = c.run();
        assert_eq!(r.routing.ran_as, RanAs::Elevated);
        assert!(!r.routing.should_run_medium);
        let mut c = Case::new(secs(1), 0, Some(0));
        c.entry.writable_by = WritableBy::User;
        assert!(c.run().routing.should_run_medium);
        let mut c = Case::new(secs(1), 0, Some(0));
        c.fixture
            .set_admin_only_writable(r"C:\Program Files\App", false);
        assert!(c.run().routing.should_run_medium);
    }

    #[test]
    fn a_given_command_is_run_exactly_as_frozen() {
        let mut c = Case::new(secs(1), 0, Some(0));
        c.fixture.system_mut().env.insert(
            "X".into(),
            r"C:\Users\tester\AppData\Local\planted.exe".into(),
        );
        let frozen = QuietCommand {
            exe: UNINS.into(),
            args: "%X% /S".into(),
            generated: false,
            kind: InstallerKind::Inno,
        };
        let roots = [r"C:\Program Files\App".to_string()];
        let exes = [r"C:\Program Files\App\app.exe".to_string()];
        let req = RunRequest {
            entry: &c.entry,
            main_exes: &exes,
            roots: &roots,
            before: None,
            command: Some(&frozen),
        };
        let report = run_uninstall(
            &mut c.host,
            &c.fixture,
            &c.fixture,
            &c.fixture,
            &req,
            &c.opts,
        )
        .unwrap();
        let expected = format!("\"{UNINS}\" %X% /S");
        assert_eq!(c.host.spawned, vec![expected.clone()]);
        assert_eq!(report.doc.cmd, expected, "the shown command is the one run");
    }

    #[test]
    fn the_live_machine_path_keeps_the_expanded_system32() {
        // `%SystemRoot%\system32` in the registry's PATH arrives expanded and survives the filter.
        use purge_source::live::{LiveFileSystem, LiveSystem};
        let env = LiveSystem::new().machine_env().unwrap();
        let path = env.get("PATH").expect("a machine PATH");
        let system32 = format!(r"{}\system32", env.get("SYSTEMROOT").expect("SystemRoot"));
        let has_system32 = |p: &str| {
            p.split(';')
                .any(|e| e.trim_end_matches('\\').eq_ignore_ascii_case(&system32))
        };
        assert!(has_system32(path), "{path}");
        let kept = admin_only_path(path, &LiveFileSystem::new());
        assert!(has_system32(&kept), "{kept}");
        assert!(!kept.contains('%'), "{kept}");
    }

    #[test]
    fn an_elevated_run_gets_the_machine_environment_and_the_system_directory() {
        let mut c = Case::new(secs(1), 0, Some(0));
        c.fixture.add_dir(r"C:\Windows\system32");
        c.fixture
            .add_dir(r"C:\Windows\System32\WindowsPowerShell\v1.0");
        c.fixture.add_dir(r"C:\Tools\bin");
        c.fixture.add_dir(r"C:\Program Files\Vendor\bin");
        c.fixture
            .set_admin_only_roots(vec![r"C:\Program Files".into(), r"C:\Windows".into()]);
        let facts = c.fixture.system_mut();
        facts.elevated = true;
        // An admin-only dir, a user-writable dir, a missing dir, an empty entry, a relative entry and a
        // quoted admin-only dir: only the admin-only ones survive, in their order.
        facts.machine_env = [
            (
                "PATH",
                r#"C:\Windows\system32;C:\Tools\bin;;C:\Missing\bin;bin;"C:\Program Files\Vendor\bin";C:\Windows;C:\WINDOWS\System32\WindowsPowerShell\v1.0\"#,
            ),
            ("PROGRAMDATA", r"C:\ProgramData"),
            ("COMSPEC", r"C:\Windows\system32\cmd.exe"),
            ("SYSTEMROOT", r"C:\Windows"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        facts.env = [
            ("PATH", r"C:\Users\tester\bin"),
            ("PROGRAMDATA", r"C:\Users\tester\planted"),
            ("SYSTEMROOT", r"C:\Users\tester\planted"),
            ("USERPROFILE", r"C:\Users\tester"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let frozen = QuietCommand {
            exe: UNINS.into(),
            args: "/S".into(),
            generated: false,
            kind: InstallerKind::Inno,
        };
        let roots = [r"C:\Program Files\App".to_string()];
        let exes = [r"C:\Program Files\App\app.exe".to_string()];
        let req = RunRequest {
            entry: &c.entry,
            main_exes: &exes,
            roots: &roots,
            before: None,
            command: Some(&frozen),
        };
        run_uninstall(
            &mut c.host,
            &c.fixture,
            &c.fixture,
            &c.fixture,
            &req,
            &c.opts,
        )
        .unwrap();
        let (environment, current_dir) = c.host.spawn_contexts.first().expect("a spawn");
        let environment = environment.as_ref().expect("a clean environment");
        assert_eq!(
            environment.get("PATH").map(String::as_str),
            Some(
                r#"C:\Windows\system32;"C:\Program Files\Vendor\bin";C:\Windows;C:\WINDOWS\System32\WindowsPowerShell\v1.0\"#
            ),
            "the user's PATH was inherited, or a writable or missing machine PATH entry kept"
        );
        assert_eq!(
            environment.get("PROGRAMDATA").map(String::as_str),
            Some(r"C:\ProgramData"),
            "a planted PROGRAMDATA was inherited"
        );
        assert_eq!(
            environment.get("USERPROFILE").map(String::as_str),
            Some(r"C:\Users\tester")
        );
        assert_eq!(
            current_dir.as_deref(),
            Some(std::path::Path::new(r"C:\Windows\System32")),
            "the working directory is the machine's system directory, not the uninstaller's own \
             and not one the user's environment names"
        );
    }

    /// The spawn context of an elevated run of `exe` on a machine whose machine environment names
    /// `system_root`, and the run's warnings.
    fn elevated_spawn(exe: &str, system_root: Option<&str>) -> (SpawnRecord, Vec<String>) {
        let mut c = Case::new(secs(1), 0, Some(0));
        c.fixture.add_dir(r"C:\Windows\System32");
        c.fixture.add_dir(r"C:\Users\tester\System32");
        c.fixture.add_file(exe, 100);
        c.fixture
            .set_admin_only_roots(vec![r"C:\ProgramData".into(), r"C:\Windows".into()]);
        let facts = c.fixture.system_mut();
        facts.elevated = true;
        facts.machine_env = [("COMSPEC", r"C:\Windows\system32\cmd.exe")]
            .into_iter()
            .chain(system_root.map(|root| ("SystemRoot", root)))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let frozen = QuietCommand {
            exe: exe.into(),
            args: "/uninstall /quiet".into(),
            generated: false,
            kind: InstallerKind::Inno,
        };
        let req = RunRequest {
            entry: &c.entry,
            main_exes: &[],
            roots: &[],
            before: None,
            command: Some(&frozen),
        };
        let report = run_uninstall(
            &mut c.host,
            &c.fixture,
            &c.fixture,
            &c.fixture,
            &req,
            &c.opts,
        )
        .unwrap();
        (
            c.host.spawn_contexts.first().expect("a spawn").clone(),
            report.warnings,
        )
    }

    /// A Burn bundle's uninstaller lives in the folder it removes (`Package Cache\{bundle}`). Started
    /// with that folder as working directory it cannot remove it (VM runs blx-m1b-vcredist and
    /// blx-m1b-python). An elevated run starts in the system directory instead, wherever the
    /// uninstaller is.
    #[test]
    fn an_elevated_run_never_starts_in_the_uninstaller_folder() {
        for exe in [
            r"C:\ProgramData\Package Cache\{d8bbe9f9-7c5b-42c6-b715-9ee898a2e515}\VC_redist.x64.exe",
            r"C:\Users\tester\AppData\Local\Package Cache\{e9b7c837-1e5d-4f56-9d8e-0c4b0f9d0b0a}\python-3.12.8-amd64.exe",
            UNINS,
        ] {
            let ((_, current_dir), warnings) = elevated_spawn(exe, Some(r"C:\Windows\"));
            let dir = current_dir.unwrap_or_else(|| panic!("{exe}: no working directory"));
            assert_eq!(dir, std::path::Path::new(r"C:\Windows\System32"), "{exe}");
            // Not the uninstaller's folder and not a folder above it (the drive root aside).
            for folder in std::path::Path::new(exe).ancestors().skip(1) {
                assert!(
                    folder.parent().is_none() || !dir.starts_with(folder),
                    "{exe}: starts in {}",
                    dir.display()
                );
            }
            assert!(
                !warnings.iter().any(|w| w.contains("working directory")),
                "{warnings:?}"
            );
        }
    }

    /// Without a system directory that is known and admin-only the run inherits the engine's working
    /// directory and says so; it never falls back to the uninstaller's folder or to a directory a
    /// user can write.
    #[test]
    fn an_elevated_run_without_a_trusted_system_directory_inherits_and_warns() {
        let exe = r"C:\ProgramData\Package Cache\{d8bbe9f9-7c5b-42c6-b715-9ee898a2e515}\VC_redist.x64.exe";
        for system_root in [
            None,
            Some(""),
            Some(r"C:\Users\tester"),
            Some(r"C:\Missing"),
            Some("Windows"),
        ] {
            let ((environment, current_dir), warnings) = elevated_spawn(exe, system_root);
            assert!(environment.is_some(), "{system_root:?}");
            assert_eq!(current_dir, None, "{system_root:?}");
            assert!(
                warnings.iter().any(|w| w.contains("working directory")),
                "{system_root:?}: {warnings:?}"
            );
        }
    }

    /// A medium run keeps the engine's environment and working directory: both are the user's.
    #[test]
    fn a_medium_run_inherits_the_working_directory() {
        let mut c = Case::new(secs(1), 0, Some(0));
        c.run();
        assert_eq!(c.host.spawn_contexts, vec![(None, None)]);
    }

    #[test]
    fn nsis_relaunch_child_is_awaited() {
        let mut c = Case::new(secs(1), 0, Some(secs(15)));
        // The NSIS stub exits at 1 s; its copy in %TEMP% runs inside the job until 20 s.
        c.host.procs.push(FakeProc {
            pid: 101,
            name: "Au_.exe",
            start: 500,
            end: Some(secs(20)),
        });
        let r = c.run();
        assert_eq!(r.wait_end, WaitEnd::Settled);
        assert_eq!(r.doc.outcome, RunOutcome::Success);
        assert_eq!(r.doc.exit_code, Some(0));
        assert_eq!(ms_since_start(&r), secs(21));
        let names: Vec<&str> = r.doc.processes.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["unins000.exe", "Au_.exe"]);
        assert!(r.doc.verify_gone.is_passed());
    }

    #[test]
    fn msi_mutex_delays_completion() {
        let mut c = Case::new(secs(2), 0, Some(secs(5)));
        c.host.msi = vec![(0, secs(30))];
        let r = c.run();
        assert_eq!(r.wait_end, WaitEnd::Settled);
        assert_eq!(ms_since_start(&r), secs(31));
        assert_eq!(r.doc.outcome, RunOutcome::Success);
    }

    #[test]
    fn two_consecutive_quiet_polls_are_needed() {
        let mut c = Case::new(secs(1), 0, Some(secs(1)));
        // Quiet at 1 s, busy at 2 s (an MSI transaction), quiet again at 3 and 4 s.
        c.host.msi = vec![(secs(2), secs(3))];
        let r = c.run();
        assert_eq!(ms_since_start(&r), secs(4));

        let mut c = Case::new(secs(1), 0, Some(secs(1)));
        c.opts.quiet_polls = 3;
        assert_eq!(ms_since_start(&c.run()), secs(3));
        let mut c = Case::new(secs(1), 0, Some(secs(1)));
        c.opts.quiet_polls = 0; // treated as 1
        assert_eq!(ms_since_start(&c.run()), secs(1));
    }

    #[test]
    fn a_failed_root_ends_the_wait_after_the_short_grace() {
        for code in [1603u32, 1602, 1, 2] {
            let mut c = Case::new(secs(2), code, None);
            let r = c.run();
            assert_eq!(r.wait_end, WaitEnd::ArpStayed, "{code}");
            // Idle from 2 s; a failure code ends the wait 10 s later, not 180 s.
            assert_eq!(ms_since_start(&r), secs(12), "{code}");
            assert_eq!(r.doc.exit_code, Some(code));
            assert!(!r.doc.outcome.is_success());
        }
        // Success codes keep the full grace: the ARP key of a reboot-pending removal may still go.
        for code in [0u32, 1605, 1641, 3010] {
            let mut c = Case::new(secs(2), code, None);
            assert_eq!(ms_since_start(&c.run()), secs(182), "{code}");
        }
        // A failed root whose key does go in time still settles normally.
        let mut c = Case::new(secs(2), 1603, Some(secs(5)));
        let r = c.run();
        assert_eq!(r.wait_end, WaitEnd::Settled);
        assert_eq!(ms_since_start(&r), secs(6));
        // fail_grace is never longer than arp_grace.
        let mut c = Case::new(secs(2), 1603, None);
        c.opts.arp_grace = Duration::from_secs(4);
        c.opts.fail_grace = Duration::from_secs(60);
        assert_eq!(ms_since_start(&c.run()), secs(6));
    }

    #[test]
    fn arp_key_staying_ends_after_the_idle_grace() {
        let mut c = Case::new(secs(2), 0, None);
        let r = c.run();
        assert_eq!(r.wait_end, WaitEnd::ArpStayed);
        // Idle from 2 s; given up 180 s later. Not a timeout.
        assert_eq!(ms_since_start(&r), secs(182));
        assert_eq!(r.doc.outcome, RunOutcome::Success);
        assert_eq!(r.doc.exit_code, Some(0));
        assert!(!r.doc.verify_gone.passed && !r.doc.verify_gone.is_passed());
        assert!(!r.doc.verify_gone.arp_gone);
        assert_eq!(r.verify.arp, ExistsState::Present);

        // The grace restarts when the tree or MSI becomes busy again.
        let mut c = Case::new(secs(2), 0, None);
        c.host.msi = vec![(secs(100), secs(101))];
        assert_eq!(ms_since_start(&c.run()), secs(281));
    }

    #[test]
    fn timeout_kills_nothing_and_reports_timed_out() {
        let mut c = Case::new(u64::MAX, 0, None);
        c.host.procs[0].end = None;
        let r = c.run();
        assert_eq!(r.wait_end, WaitEnd::TimedOut);
        assert_eq!(r.doc.outcome, RunOutcome::TimedOut);
        assert_eq!(r.doc.exit_code, None);
        assert_eq!(ms_since_start(&r), secs(30 * 60));
        assert!(!r.doc.verify_gone.is_passed());
        // The root is still alive in the fake job: nothing terminated it.
        assert_eq!(c.host.job_active_pids(JobId(1)).unwrap(), vec![100]);

        // The root exited but its child keeps running: still a timeout, the root's code is kept.
        let mut c = Case::new(secs(1), 0, Some(secs(1)));
        c.opts.timeout = Duration::from_secs(60);
        c.host.procs.push(FakeProc {
            pid: 101,
            name: "child.exe",
            start: 0,
            end: None,
        });
        let r = c.run();
        assert_eq!(r.doc.outcome, RunOutcome::TimedOut);
        assert_eq!(r.doc.exit_code, Some(0));
        assert_eq!(ms_since_start(&r), secs(60));
    }

    #[test]
    fn spawn_failure_is_failed_without_exit_code() {
        let mut c = Case::new(secs(1), 0, None);
        c.host.spawn_fails = true;
        let r = c.run();
        assert_eq!(r.wait_end, WaitEnd::NotStarted);
        assert_eq!(r.doc.outcome, RunOutcome::Failed);
        assert_eq!(r.doc.exit_code, None);
        assert_eq!(c.host.polls, 0);
        assert!(!r.doc.verify_gone.is_passed());
        assert!(r.warnings.iter().any(|w| w.contains("cannot start")));
    }

    #[test]
    fn no_quiet_command_runs_nothing() {
        let mut c = Case::new(secs(1), 0, None);
        c.entry = entry(View::K64, "Mystery", InstallerKind::Unknown);
        c.entry.uninstall_string = Some(r"C:\Mystery\remove.exe".into());
        let reg = &c.fixture;
        let req = RunRequest {
            entry: &c.entry,
            main_exes: &[],
            roots: &[],
            before: None,
            command: None,
        };
        let err = run_uninstall(&mut c.host, reg, reg, reg, &req, &c.opts).unwrap_err();
        assert!(matches!(
            err,
            RunError::NoQuietCommand(QuietError::NoQuietForm(InstallerKind::Unknown))
        ));
        assert!(c.host.spawned.is_empty());
    }

    #[test]
    fn running_processes_under_roots_are_listed() {
        let mut c = Case::new(secs(1), 0, Some(0));
        let app = |pid, path: &str| ProcessSeen {
            pid,
            name: Path::new(path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into(),
            path: Some(path.into()),
            start: None,
        };
        c.host.running = vec![
            app(7, r"C:\PROGRAM FILES\APP\app.exe"),
            app(8, r"C:\Program Files\AppOther\other.exe"),
            app(9, r"\\?\C:\Program Files\App\bin\helper.exe"),
            ProcessSeen {
                pid: 10,
                name: "System".into(),
                path: None,
                start: None,
            },
        ];
        let r = c.run();
        let pids: Vec<u32> = r.doc.processes.iter().map(|p| p.pid).collect();
        // Listed once each (before and after the run), then the uninstaller tree.
        assert_eq!(pids, [7, 9, 100]);
    }

    #[test]
    fn co_removed_entries_are_reported() {
        let mut c = Case::new(secs(2), 0, Some(secs(1)));
        let firefox = c.entry.clone();
        let mms = entry(View::K32, "MozillaMaintenanceService", InstallerKind::Nsis);
        let tb = entry(View::K64, "Mozilla Thunderbird", InstallerKind::Nsis);
        c.fixture.add_key(&mms.key_path);
        c.fixture.add_key(&tb.key_path);
        let before = vec![firefox, mms.clone(), tb];
        let r = c.run_with(Some(&before), &[(mms.key_path.clone(), secs(2))]);
        assert_eq!(r.doc.co_removed, vec![mms.program_id]);
        assert!(r.doc.verify_gone.is_passed());
    }

    #[test]
    fn path_prefix() {
        assert!(is_under(r"C:\App\x.exe", r"c:\app"));
        assert!(is_under(r"C:\App", r"C:\App\"));
        assert!(is_under(r"\\?\C:\App\x.exe", r"C:\App"));
        assert!(is_under("C:/App/x.exe", r"C:\App"));
        assert!(!is_under(r"C:\Apple\x.exe", r"C:\App"));
        assert!(!is_under(r"C:\x.exe", ""));
    }

    /// Live smoke test (harmless): a fake "uninstaller" that only exits with 1605 runs through the Live host.
    #[test]
    fn live_host_runs_a_harmless_command() {
        let mut e = entry(
            View::K64,
            "PurgeRunnerSmokeTest-7f3c",
            InstallerKind::Unknown,
        );
        e.quiet_uninstall_string = Some("cmd /c exit 1605".into());
        let f = Fixture::new(); // no ARP key: already gone
        let mut host = LiveHost::new();
        let opts = RunOptions {
            poll: Duration::from_millis(50),
            timeout: Duration::from_secs(120),
            ..RunOptions::default()
        };
        let req = RunRequest {
            entry: &e,
            main_exes: &[],
            roots: &[],
            before: None,
            command: None,
        };
        let r = run_uninstall(&mut host, &f, &f, &f, &req, &opts).unwrap();
        assert_eq!(r.doc.cmd, "cmd /c exit 1605");
        assert_eq!(r.wait_end, WaitEnd::Settled, "{:?}", r.warnings);
        assert_eq!(r.doc.exit_code, Some(1605));
        assert_eq!(r.doc.outcome, RunOutcome::AlreadyGone);
        assert!(r.doc.t_end >= r.doc.t_start);
        // The wall clock is roughly now (within a day).
        let now = FileTime::from_unix_secs(
            i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            )
            .unwrap(),
        );
        assert!(r.doc.t_start.0.abs_diff(now.0) < 86_400 * 10_000_000);
    }

    /// A registry backed by `before` until `switch_at` on `clock`, then by `after` (with optional
    /// ARP key disappearance at `arp_gone_at`). Models registry entries an uninstaller writes
    /// while it runs.
    struct SwitchingReg<'a> {
        before: &'a Fixture,
        after: &'a Fixture,
        clock: Arc<AtomicU64>,
        switch_at: u64,
        arp_key: String,
        arp_gone_at: Option<u64>,
    }

    impl<'a> SwitchingReg<'a> {
        fn active(&self) -> &'a Fixture {
            if self.clock.load(Ordering::SeqCst) >= self.switch_at {
                self.after
            } else {
                self.before
            }
        }

        fn is_arp_gone(&self, key: &str) -> bool {
            let t = self.clock.load(Ordering::SeqCst);
            key.eq_ignore_ascii_case(&self.arp_key) && self.arp_gone_at.is_some_and(|at| t >= at)
        }
    }

    impl RegistrySource for SwitchingReg<'_> {
        fn key_info(&self, key: &str) -> SourceResult<KeyInfo> {
            if self.is_arp_gone(key) {
                return Err(SourceError::NotFound);
            }
            self.active().key_info(key)
        }
        fn subkeys(&self, key: &str) -> SourceResult<Vec<String>> {
            self.active().subkeys(key)
        }
        fn values(&self, key: &str) -> SourceResult<Vec<RegValue>> {
            self.active().values(key)
        }
        fn value(&self, key: &str, name: &str) -> SourceResult<RegData> {
            self.active().value(key, name)
        }
        fn loaded_user_sids(&self) -> SourceResult<Vec<String>> {
            self.active().loaded_user_sids()
        }
        fn current_control_set(&self) -> SourceResult<u32> {
            self.active().current_control_set()
        }
    }

    fn pfro_multi_sz(pairs: &[(&str, &str)]) -> RegData {
        let mut units = Vec::new();
        for (src, dst) in pairs {
            units.extend(src.encode_utf16());
            units.push(0);
            units.extend(dst.encode_utf16());
            units.push(0);
        }
        units.push(0);
        let bytes: Vec<u8> = units.into_iter().flat_map(u16::to_le_bytes).collect();
        RegData::new(REG_MULTI_SZ, bytes)
    }

    #[test]
    fn arp_grace_emits_start_and_removed_events_once() {
        // Root exits at 2 s; ARP stays until 10 s (settled on 2nd quiet poll at 11 s).
        let mut c = Case::new(secs(2), 0, Some(secs(10)));
        let reg = ScriptedReg {
            inner: &c.fixture,
            clock: c.clock.clone(),
            gone_at: vec![(c.entry.key_path.clone(), c.arp_gone_at)],
        };
        let roots = [r"C:\Program Files\App".to_string()];
        let exes = [r"C:\Program Files\App\app.exe".to_string()];
        let req = RunRequest {
            entry: &c.entry,
            main_exes: &exes,
            roots: &roots,
            before: None,
            command: None,
        };
        let mut events = Vec::new();
        let mut on_wait = |ev| events.push(ev);
        let mut hooks = RunHooks {
            on_wait: Some(&mut on_wait),
            stop_grace: None,
        };
        let report = run_uninstall_with(
            &mut c.host,
            &reg,
            &c.fixture,
            &c.fixture,
            &req,
            &c.opts,
            &mut hooks,
        )
        .unwrap();
        assert_eq!(report.wait_end, WaitEnd::Settled);
        assert!(!report.pending_reboot);
        assert_eq!(
            events,
            vec![
                WaitEvent::ArpGraceStarted {
                    grace: Duration::from_secs(180),
                },
                WaitEvent::ArpRemoved {
                    waited: Duration::from_secs(9),
                },
            ]
        );

        // When ARP is gone before the root exits, no grace wait events are emitted.
        let mut c = Case::new(secs(2), 0, Some(secs(1)));
        let reg = ScriptedReg {
            inner: &c.fixture,
            clock: c.clock.clone(),
            gone_at: vec![(c.entry.key_path.clone(), c.arp_gone_at)],
        };
        let mut events = Vec::new();
        let mut on_wait = |ev| events.push(ev);
        let mut hooks = RunHooks {
            on_wait: Some(&mut on_wait),
            stop_grace: None,
        };
        let report = run_uninstall_with(
            &mut c.host,
            &reg,
            &c.fixture,
            &c.fixture,
            &req,
            &c.opts,
            &mut hooks,
        )
        .unwrap();
        assert_eq!(report.wait_end, WaitEnd::Settled);
        assert!(events.is_empty(), "{events:?}");
    }

    #[test]
    fn stop_waiting_ends_grace_early_with_arp_stayed_and_never_stops_active_process() {
        use std::sync::atomic::AtomicBool;

        // Root runs for 5 s; stop_grace is already true at t=0, yet the runner MUST NOT stop
        // while the process is active. Once idle at 5 s, grace starts and stops early at 10 s.
        let mut c = Case::new(secs(5), 0, None);
        let clock = c.clock.clone();
        let stop_flag = AtomicBool::new(true);
        let reg = ScriptedReg {
            inner: &c.fixture,
            clock: c.clock.clone(),
            gone_at: vec![(c.entry.key_path.clone(), None)],
        };
        let roots = [r"C:\Program Files\App".to_string()];
        let exes = [r"C:\Program Files\App\app.exe".to_string()];
        let req = RunRequest {
            entry: &c.entry,
            main_exes: &exes,
            roots: &roots,
            before: None,
            command: None,
        };
        let mut events = Vec::new();
        let mut on_wait = |ev| {
            events.push(ev);
            // Only stop after 5 s of waiting (at t = 10 s), proving the active-process polls
            // at t=0..4 ignored stop_flag=true before clearing it here.
            if matches!(ev, WaitEvent::ArpGraceStarted { .. }) {
                stop_flag.store(false, Ordering::SeqCst);
            }
        };
        let stop_grace =
            || stop_flag.load(Ordering::SeqCst) || clock.load(Ordering::SeqCst) >= secs(10);
        let mut hooks = RunHooks {
            on_wait: Some(&mut on_wait),
            stop_grace: Some(&stop_grace),
        };
        let report = run_uninstall_with(
            &mut c.host,
            &reg,
            &c.fixture,
            &c.fixture,
            &req,
            &c.opts,
            &mut hooks,
        )
        .unwrap();
        assert_eq!(report.wait_end, WaitEnd::ArpStayed);
        assert_eq!(ms_since_start(&report), secs(10));
        assert_eq!(report.doc.outcome, RunOutcome::Success);
        assert!(!report.doc.verify_gone.is_passed());
        assert!(!report.pending_reboot);
        assert_eq!(
            events,
            vec![
                WaitEvent::ArpGraceStarted {
                    grace: Duration::from_secs(180),
                },
                WaitEvent::ArpGraceLeft,
                WaitEvent::ArpGraceEnded {
                    waited: Duration::from_secs(5),
                    grace: Duration::from_secs(180),
                    stopped_early: true,
                    pending_reboot: false,
                },
            ]
        );
    }

    #[test]
    fn reboot_pending_detected_from_new_runonce_runonceex_and_pfro() {
        const SID: &str = "S-1-5-21-1-2-3-1001";
        let wise_exe = r"C:\PROGRA~2\Qimage-U\UNWISE.EXE";
        let wise_cmd = QuietCommand {
            exe: wise_exe.into(),
            args: r"C:\PROGRA~2\Qimage-U\INSTALL.LOG".into(),
            generated: false,
            kind: InstallerKind::Unknown,
        };

        let run_case = |before_setup: &dyn Fn(&mut Fixture),
                        after_setup: &dyn Fn(&mut Fixture),
                        code: u32|
         -> (RunReport, Vec<WaitEvent>) {
            let mut c = Case::new(secs(2), code, None);
            c.entry = entry(View::K32, "Qimage Ultimate", InstallerKind::Unknown);
            c.entry.display_name = "Qimage Ultimate".into();
            c.entry.install_location = Some(r"C:\Program Files (x86)\Qimage-U".into());
            c.entry.uninstall_string =
                Some(format!(r"{wise_exe} C:\PROGRA~2\Qimage-U\INSTALL.LOG"));
            let mut before = Fixture::new();
            before.add_key(&c.entry.key_path);
            before.add_file(wise_exe, 100);
            before.add_key(&format!(r"HKU\{SID}"));
            before.system_mut().user_sid = Some(SID.into());
            before_setup(&mut before);
            let mut after = before.clone();
            after_setup(&mut after);
            let reg = SwitchingReg {
                before: &before,
                after: &after,
                clock: c.clock.clone(),
                switch_at: secs(1),
                arp_key: c.entry.key_path.clone(),
                arp_gone_at: None,
            };
            let roots = [r"C:\Program Files (x86)\Qimage-U".to_string()];
            let exes = [r"C:\Program Files (x86)\Qimage-U\Qimage.exe".to_string()];
            let req = RunRequest {
                entry: &c.entry,
                main_exes: &exes,
                roots: &roots,
                before: None,
                command: Some(&wise_cmd),
            };
            let mut events = Vec::new();
            let mut on_wait = |ev| events.push(ev);
            let mut hooks = RunHooks {
                on_wait: Some(&mut on_wait),
                stop_grace: None,
            };
            let report = run_uninstall_with(
                &mut c.host,
                &reg,
                &before,
                &before,
                &req,
                &c.opts,
                &mut hooks,
            )
            .unwrap();
            (report, events)
        };

        // 1. No new reboot-pending work -> pending_reboot is false.
        let (r, evs) = run_case(&|_| {}, &|_| {}, 0);
        assert_eq!(r.wait_end, WaitEnd::ArpStayed);
        assert!(!r.pending_reboot);
        assert_eq!(
            evs.last(),
            Some(&WaitEvent::ArpGraceEnded {
                waited: Duration::from_secs(180),
                grace: Duration::from_secs(180),
                stopped_early: false,
                pending_reboot: false,
            })
        );

        // 2. New WOW6432Node RunOnce value created during run -> pending_reboot is true.
        let (r, evs) = run_case(
            &|_| {},
            &|f| {
                f.set_value(
                    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                    "WiseUninst",
                    RegData::from_sz(r"C:\PROGRA~2\Qimage-U\UNWISE.EXE /Z"),
                );
            },
            0,
        );
        assert!(r.pending_reboot);
        assert_eq!(
            evs.last(),
            Some(&WaitEvent::ArpGraceEnded {
                waited: Duration::from_secs(180),
                grace: Duration::from_secs(180),
                stopped_early: false,
                pending_reboot: true,
            })
        );

        // 3. New RunOnceEx subkey created during run -> pending_reboot is true.
        let (r, _) = run_case(
            &|_| {},
            &|f| {
                f.set_value(
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001",
                    "1",
                    RegData::from_sz(
                        r#"reg delete "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Qimage Ultimate" /f"#,
                    ),
                );
            },
            0,
        );
        assert!(r.pending_reboot);

        // 4. New per-user HKU RunOnce value created during run -> pending_reboot is true.
        let (r, _) = run_case(
            &|_| {},
            &|f| {
                f.set_value(
                    &format!(r"HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                    "FinishRemove",
                    RegData::from_sz(r"cmd /c rmdir /s /q C:\PROGRA~2\Qimage-U"),
                );
            },
            0,
        );
        assert!(r.pending_reboot);

        // 5. New PendingFileRenameOperations targeting the app (8.3 Wise path) -> pending_reboot is true.
        let (r, _) = run_case(
            &|f| {
                f.set_value(
                    SESSION_MANAGER_KEY,
                    "PendingFileRenameOperations",
                    pfro_multi_sz(&[(r"\??\C:\Windows\Temp\preexisting.tmp", "")]),
                );
            },
            &|f| {
                f.set_value(
                    SESSION_MANAGER_KEY,
                    "PendingFileRenameOperations",
                    pfro_multi_sz(&[
                        (r"\??\C:\Windows\Temp\preexisting.tmp", ""),
                        (r"\??\C:\PROGRA~2\Qimage-U\UNWISE.EXE", ""),
                    ]),
                );
            },
            0,
        );
        assert!(r.pending_reboot);

        // 6. Pre-existing RunOnce & PFRO entries (already present before spawn) -> NOT pending_reboot.
        let (r, _) = run_case(
            &|f| {
                f.set_value(
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    "OldEntry",
                    RegData::from_sz(r"C:\Other\old.exe"),
                );
                f.set_value(
                    SESSION_MANAGER_KEY,
                    "PendingFileRenameOperations",
                    pfro_multi_sz(&[(r"\??\C:\PROGRA~2\Qimage-U\old.dll", "")]),
                );
            },
            &|_| {},
            0,
        );
        assert!(!r.pending_reboot);

        // 7. Unrelated new PendingFileRenameOperations entry -> NOT pending_reboot.
        let (r, _) = run_case(
            &|_| {},
            &|f| {
                f.set_value(
                    SESSION_MANAGER_KEY,
                    "PendingFileRenameOperations",
                    pfro_multi_sz(&[(r"\??\C:\Windows\Temp\defender_update.tmp", "")]),
                );
            },
            0,
        );
        assert!(!r.pending_reboot);

        // 8. Exit code 3010 (SuccessReboot) with ARP still present -> pending_reboot is true.
        let (r, _) = run_case(&|_| {}, &|_| {}, 3010);
        assert!(r.pending_reboot);

        // 9. Failed exit code (1603) even with a new RunOnce entry -> pending_reboot is false.
        let (r, _) = run_case(
            &|_| {},
            &|f| {
                f.set_value(
                    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    "Anything",
                    RegData::from_sz(r"C:\PROGRA~2\Qimage-U\UNWISE.EXE"),
                );
            },
            1603,
        );
        assert!(!r.pending_reboot);
    }

    /// H1: RunOnce/RunOnceEx entries must be app-scoped and HKU limited to target/current user.
    #[test]
    fn h1_runonce_detection_is_app_scoped_and_ignores_other_hives() {
        const USER_SID: &str = "S-1-5-21-1-2-3-1001";
        const OTHER_SID: &str = "S-1-5-21-1-2-3-2002";
        const PRODUCT_CODE: &str = "{11111111-2222-3333-4444-555555555555}";

        let run_case = |after_setup: &dyn Fn(&mut Fixture)| -> RunReport {
            let mut c = Case::new(secs(2), 0, None);
            c.entry = entry(View::K64, "Qimage Ultimate", InstallerKind::Msi);
            c.entry.display_name = "Qimage Ultimate".into();
            c.entry.product_code = Some(PRODUCT_CODE.into());
            c.entry.install_location = Some(r"C:\Program Files (x86)\Qimage Ultimate".into());
            let mut before = Fixture::new();
            before.add_key(&c.entry.key_path);
            before.add_file(r"C:\Program Files (x86)\Qimage Ultimate\UNWISE.EXE", 100);
            before.add_key(&format!(r"HKU\{USER_SID}"));
            before.add_key(&format!(r"HKU\{OTHER_SID}"));
            before.add_key(r"HKU\S-1-5-18");
            before.system_mut().user_sid = Some(USER_SID.into());
            let mut after = before.clone();
            after_setup(&mut after);
            let reg = SwitchingReg {
                before: &before,
                after: &after,
                clock: c.clock.clone(),
                switch_at: secs(1),
                arp_key: c.entry.key_path.clone(),
                arp_gone_at: None,
            };
            let cmd = QuietCommand {
                exe: r"C:\Program Files (x86)\Qimage Ultimate\UNWISE.EXE".into(),
                args: String::new(),
                generated: false,
                kind: InstallerKind::Msi,
            };
            let roots = [r"C:\Program Files (x86)\Qimage Ultimate".to_string()];
            let req = RunRequest {
                entry: &c.entry,
                main_exes: &[],
                roots: &roots,
                before: None,
                command: Some(&cmd),
            };
            run_uninstall(&mut c.host, &reg, &before, &before, &req, &c.opts).unwrap()
        };

        // Unrelated RunOnce value -> NOT pending reboot (failed on 2e7f11fc).
        let r = run_case(&|f| {
            f.set_value(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "OneDriveSetup",
                RegData::from_sz(
                    r"C:\Users\u\AppData\Local\Microsoft\OneDrive\OneDrive.exe /update",
                ),
            );
        });
        assert!(
            !r.pending_reboot,
            "unrelated RunOnce must not trigger pending_reboot"
        );

        // Unrelated RunOnceEx subkey -> NOT pending reboot (failed on 2e7f11fc).
        let r = run_case(&|f| {
            f.set_value(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001",
                "1",
                RegData::from_sz(r"||C:\OtherVendor\OtherTool\cleanup.exe"),
            );
        });
        assert!(
            !r.pending_reboot,
            "unrelated RunOnceEx subkey must not trigger pending_reboot"
        );

        // Another loaded user's HKU RunOnce and a service hive (S-1-5-18) are ignored even if they
        // mention the app (failed on 2e7f11fc).
        let r = run_case(&|f| {
            f.set_value(
                &format!(r"HKU\{OTHER_SID}\Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                "OtherUser",
                RegData::from_sz(r"C:\Program Files (x86)\Qimage Ultimate\UNWISE.EXE /Z"),
            );
            f.set_value(
                r"HKU\S-1-5-18\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                "SystemHive",
                RegData::from_sz(r"C:\Program Files (x86)\Qimage Ultimate\UNWISE.EXE /Z"),
            );
        });
        assert!(
            !r.pending_reboot,
            "other user hives and service SIDs must not be checked"
        );

        // App-scoped RunOnce naming ProductCode -> pending reboot.
        let r = run_case(&|f| {
            f.set_value(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                "FinishMsi",
                RegData::from_sz(&format!("msiexec.exe /x {PRODUCT_CODE} /qn")),
            );
        });
        assert!(r.pending_reboot, "RunOnce naming ProductCode must match");

        // App-scoped RunOnceEx with `||` prefix and unquoted spaces -> pending reboot.
        let r = run_case(&|f| {
            f.set_value(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001",
                "1",
                RegData::from_sz(r"||C:\Program Files (x86)\Qimage Ultimate\UNWISE.EXE /Z"),
            );
        });
        assert!(r.pending_reboot, "RunOnceEx naming app exe must match");
    }

    #[test]
    fn reboot_path_clues_accept_app_folders_and_reject_shared_roots() {
        let mut app = entry(View::K64, "AcmeTool", InstallerKind::Unknown);
        let fs = Fixture::new();
        let command = QuietCommand {
            exe: "msiexec.exe".into(),
            args: String::new(),
            generated: false,
            kind: InstallerKind::Unknown,
        };
        let env = BTreeMap::from([
            ("USERPROFILE".into(), r"D:\Profiles\tester".into()),
            (
                "LOCALAPPDATA".into(),
                r"D:\Profiles\tester\AppData\Local".into(),
            ),
            ("TEMP".into(), r"D:\Scratch".into()),
        ]);
        for (dir, expected) in [
            (r"C:\Program Files\AcmeTool\App", true),
            (r"C:\Program Files\AcmeTool\bin", true),
            (r"C:\Program Files\AcmeTool\Temp", true),
            (r"D:\Profiles\tester\AppData\Local\AcmeTool\data", true),
            (r"C:\ProgramData\Microsoft\AcmeTool", true),
            (r"C:\", false),
            (r"C:\Program Files (x86)", false),
            (r"C:\ProgramData", false),
            (r"C:\ProgramData\Microsoft", false),
            (r"C:\Users", false),
            (r"D:\Profiles\tester", false),
            (r"D:\Profiles\tester\AppData", false),
            (r"D:\Profiles\tester\AppData\Local", false),
            (r"D:\Scratch", false),
            (r"C:\Windows", false),
            (r"C:\ProgramData\Microsoft\Windows\AcmeTool", false),
            (r"C:\ProgramData\Microsoft\Windows Defender\AcmeTool", false),
            (
                r"C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\AcmeTool",
                false,
            ),
        ] {
            app.install_location = Some(dir.into());
            let clues = AppRebootClues::from_run(&app, &[], &[], &command, &fs, &env, &env);
            let file = format!(r"\??\{}\pending.dll", dir.trim_end_matches('\\'));
            assert_eq!(clues.matches_path(&file, &fs), expected, "{dir}");
        }
    }

    #[test]
    fn runonce_requires_a_qualified_arp_key_reference() {
        let app = entry(View::K64, "Update", InstallerKind::Unknown);
        let fs = Fixture::new();
        let command = QuietCommand {
            exe: "msiexec.exe".into(),
            args: String::new(),
            generated: false,
            kind: InstallerKind::Unknown,
        };
        let env = BTreeMap::new();
        let clues = AppRebootClues::from_run(&app, &[], &[], &command, &fs, &env, &env);
        assert!(!clues.matches_runonce_command("EdgeUpdate.exe /update", &env, &fs));
        assert!(clues.matches_runonce_command(r"cleanup.exe uninstall\Update", &env, &fs));
        assert!(clues.matches_runonce_command(&format!("cleanup.exe {}", app.key_path), &env, &fs));
    }

    /// H2: PFRO expands 8.3 short paths, promotes dedicated uninstaller folders when no roots
    /// exist, never matches ancestors, excluded OS/temp/Defender locations, or loose segments.
    #[test]
    fn h2_pfro_expands_short_paths_promotes_generic_leaf_and_blocks_false_positives() {
        // 1. Long folder name in ARP + 8.3 short name in PFRO (fails on 2e7f11fc).
        let mut c = Case::new(secs(2), 0, None);
        c.entry = entry(View::K32, "Qimage Ultimate", InstallerKind::Unknown);
        c.entry.display_name = "Qimage Ultimate".into();
        c.entry.install_location = Some(r"C:\Program Files (x86)\Qimage Ultimate".into());
        let long_exe = r"C:\Program Files (x86)\Qimage Ultimate\UNWISE.EXE";
        let mut before = Fixture::new();
        before.add_key(&c.entry.key_path);
        before.add_dir(r"C:\Program Files (x86)");
        before.set_short_name(r"C:\Program Files (x86)", "PROGRA~2");
        before.add_dir(r"C:\Program Files (x86)\Qimage Ultimate");
        before.set_short_name(r"C:\Program Files (x86)\Qimage Ultimate", "QIMAGE~1");
        before.add_file(long_exe, 100);
        before
            .system_mut()
            .env
            .insert("TEMP".into(), r"C:\Users\tester\AppData\Local\Temp".into());
        let mut after = before.clone();
        after.set_value(
            SESSION_MANAGER_KEY,
            "PendingFileRenameOperations",
            pfro_multi_sz(&[(r"\??\C:\PROGRA~2\QIMAGE~1\UNWISE.EXE", "")]),
        );
        let reg = SwitchingReg {
            before: &before,
            after: &after,
            clock: c.clock.clone(),
            switch_at: secs(1),
            arp_key: c.entry.key_path.clone(),
            arp_gone_at: None,
        };
        let cmd = QuietCommand {
            exe: long_exe.into(),
            args: String::new(),
            generated: false,
            kind: InstallerKind::Unknown,
        };
        let roots = [r"C:\Program Files (x86)\Qimage Ultimate".to_string()];
        let exes = [r"C:\Program Files (x86)\Qimage Ultimate\Qimage.exe".to_string()];
        let req = RunRequest {
            entry: &c.entry,
            main_exes: &exes,
            roots: &roots,
            before: None,
            command: Some(&cmd),
        };
        let r = run_uninstall(&mut c.host, &reg, &before, &before, &req, &c.opts).unwrap();
        assert!(
            r.pending_reboot,
            "8.3 PFRO path must expand via long_path and match ARP long folder"
        );

        // 2. False positives must all be rejected (failed on 2e7f11fc):
        //    - ancestor of tracked file (`C:\Program Files (x86)`)
        //    - %TEMP% containing the app's name
        //    - WinSxS / Windows Defender, or an untracked ProgramData\Microsoft folder with the app's name
        //    - unrelated drive/folder sharing a segment name
        for bad_pfro in [
            r"\??\C:\Program Files (x86)",
            r"\??\C:\Users\tester\AppData\Local\Temp\Qimage Ultimate\tmp.dll",
            r"\??\C:\Windows\WinSxS\Qimage Ultimate\x.dll",
            r"\??\C:\ProgramData\Microsoft\Qimage Ultimate\cache.dat",
            r"\??\C:\ProgramData\Microsoft\Windows Defender\Scans\Qimage Ultimate\s.tmp",
            r"\??\D:\Backups\Qimage Ultimate\notes.txt",
        ] {
            let mut c = Case::new(secs(2), 0, None);
            c.entry = entry(View::K32, "Qimage Ultimate", InstallerKind::Unknown);
            c.entry.display_name = "Qimage Ultimate".into();
            c.entry.install_location = Some(r"C:\Program Files (x86)\Qimage Ultimate".into());
            let mut after = before.clone();
            after.set_value(
                SESSION_MANAGER_KEY,
                "PendingFileRenameOperations",
                pfro_multi_sz(&[(bad_pfro, "")]),
            );
            let reg = SwitchingReg {
                before: &before,
                after: &after,
                clock: c.clock.clone(),
                switch_at: secs(1),
                arp_key: c.entry.key_path.clone(),
                arp_gone_at: None,
            };
            let req = RunRequest {
                entry: &c.entry,
                main_exes: &exes,
                roots: &roots,
                before: None,
                command: Some(&cmd),
            };
            let r = run_uninstall(&mut c.host, &reg, &before, &before, &req, &c.opts).unwrap();
            assert!(!r.pending_reboot, "must not match PFRO entry {bad_pfro}");
        }

        // 3. Dedicated uninstaller folder (`...\AcmeTool\uninstall\uninst.exe`) with NO InstallLocation
        //    and NO roots promotes `AcmeTool` as a dir clue (failed on 2e7f11fc).
        let mut c = Case::new(secs(2), 0, None);
        c.entry = entry(View::K64, "AcmeTool", InstallerKind::Unknown);
        c.entry.display_name = "AcmeTool".into();
        c.entry.install_location = None;
        let acme_uninst = r"C:\Program Files\AcmeTool\uninstall\uninst.exe";
        let mut acme_before = Fixture::new();
        acme_before.add_key(&c.entry.key_path);
        acme_before.add_file(acme_uninst, 100);
        let mut acme_after = acme_before.clone();
        acme_after.set_value(
            SESSION_MANAGER_KEY,
            "PendingFileRenameOperations",
            pfro_multi_sz(&[(r"\??\C:\Program Files\AcmeTool\core.dll", "")]),
        );
        let reg = SwitchingReg {
            before: &acme_before,
            after: &acme_after,
            clock: c.clock.clone(),
            switch_at: secs(1),
            arp_key: c.entry.key_path.clone(),
            arp_gone_at: None,
        };
        let acme_cmd = QuietCommand {
            exe: acme_uninst.into(),
            args: String::new(),
            generated: false,
            kind: InstallerKind::Unknown,
        };
        let req = RunRequest {
            entry: &c.entry,
            main_exes: &[],
            roots: &[],
            before: None,
            command: Some(&acme_cmd),
        };
        let r =
            run_uninstall(&mut c.host, &reg, &acme_before, &acme_before, &req, &c.opts).unwrap();
        assert!(
            r.pending_reboot,
            "dedicated uninstaller folder should promote AcmeTool parent dir clue"
        );
    }

    /// H3: Grace requires `quiet_polls` consecutive idle polls, leaves grace on re-activity
    /// discarding pending stops, clears `in_grace` before verify/detection, and binds stops to the
    /// active run generation with RAII panic cleanup.
    #[test]
    fn h3_grace_requires_quiet_polls_resumes_on_activity_and_generation_guards_stops() {
        // 1. Single idle poll at t=2s followed by MSI activity at t=3s must NOT emit
        //    ArpGraceStarted or honour stop_grace (failed on 2e7f11fc).
        let mut c = Case::new(secs(2), 0, Some(secs(5)));
        c.opts.quiet_polls = 2;
        c.host.msi = vec![(secs(3), secs(4))]; // idle at 2s (1 poll), busy at 3s, idle at 4s, ARP gone at 5s
        let reg = ScriptedReg {
            inner: &c.fixture,
            clock: c.clock.clone(),
            gone_at: vec![(c.entry.key_path.clone(), Some(secs(5)))],
        };
        let req = RunRequest {
            entry: &c.entry,
            main_exes: &[],
            roots: &[],
            before: None,
            command: None,
        };
        let mut events = Vec::new();
        let mut on_wait = |ev| events.push(ev);
        let always_stop = || true;
        let mut hooks = RunHooks {
            on_wait: Some(&mut on_wait),
            stop_grace: Some(&always_stop),
        };
        let report = run_uninstall_with(
            &mut c.host,
            &reg,
            &c.fixture,
            &c.fixture,
            &req,
            &c.opts,
            &mut hooks,
        )
        .unwrap();
        assert_eq!(report.wait_end, WaitEnd::Settled);
        assert!(
            events.is_empty(),
            "single idle poll before activity must not enter grace or accept stop: {events:?}"
        );

        // 2. Entering grace after 2 idle polls, then MSI becomes active again: emits
        //    ArpGraceResumed, clears in_grace and discards pending stop.
        let mut c = Case::new(secs(2), 0, None);
        c.opts.quiet_polls = 2;
        c.opts.arp_grace = Duration::from_secs(20);
        // Idle at 2s, 3s (enters grace at 3s!), busy at 5s..6s (resumes!), idle again at 6s, 7s (re-enters grace!).
        c.host.msi = vec![(secs(5), secs(6))];
        let reg = ScriptedReg {
            inner: &c.fixture,
            clock: c.clock.clone(),
            gone_at: vec![(c.entry.key_path.clone(), None)],
        };
        let control = GraceControl::default();
        let guard = control.begin_run();
        let mut events = Vec::new();
        let mut saw_resume = false;
        let mut on_wait = |ev| {
            events.push(ev);
            match ev {
                WaitEvent::ArpGraceStarted { .. } => {
                    guard.enter_grace();
                    // On the second grace entry (after resume), verify no stale stop survived,
                    // then stop cleanly.
                    if saw_resume {
                        assert!(!guard.should_stop(), "stale stop must have been discarded");
                        assert!(control.request_stop());
                    }
                }
                WaitEvent::ArpGraceResumed => {
                    saw_resume = true;
                    // Even if a stop raced right before resume, leaving grace discards it.
                    let _ = control.request_stop();
                    guard.leave_grace();
                    assert!(!guard.should_stop());
                    assert!(!control.request_stop());
                }
                WaitEvent::ArpGraceLeft
                | WaitEvent::ArpRemoved { .. }
                | WaitEvent::ArpGraceEnded { .. } => {
                    guard.leave_grace();
                }
            }
        };
        let stop_grace = || guard.should_stop();
        let mut hooks = RunHooks {
            on_wait: Some(&mut on_wait),
            stop_grace: Some(&stop_grace),
        };
        let report = run_uninstall_with(
            &mut c.host,
            &reg,
            &c.fixture,
            &c.fixture,
            &req,
            &c.opts,
            &mut hooks,
        )
        .unwrap();
        assert_eq!(report.wait_end, WaitEnd::ArpStayed);
        assert!(saw_resume);
        assert!(
            matches!(
                events.as_slice(),
                [
                    WaitEvent::ArpGraceStarted { .. },
                    WaitEvent::ArpGraceResumed,
                    WaitEvent::ArpGraceStarted { .. },
                    WaitEvent::ArpGraceLeft,
                    WaitEvent::ArpGraceEnded {
                        stopped_early: true,
                        ..
                    },
                ]
            ),
            "unexpected event sequence: {events:?}"
        );
        drop(guard);

        // 3. Generation binding & RAII panic cleanup.
        let g1 = control.begin_run();
        let gen1 = g1.generation();
        assert!(!control.request_stop(), "outside grace returns false");
        g1.enter_grace();
        assert!(!control.request_stop_for(gen1.wrapping_sub(1)));
        // Simulate panic while in grace: RAII drop must clear in_grace and pending stop.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = g1;
            let _ = control.request_stop_for(gen1);
            panic!("simulated runner panic");
        }));
        assert!(
            !control.request_stop(),
            "panic unwind must clear in_grace via RAII guard"
        );
        let g2 = control.begin_run();
        assert_ne!(g2.generation(), gen1);
        g2.enter_grace();
        assert!(!g2.should_stop(), "new run generation starts clean");
        assert!(
            !control.request_stop_for(gen1),
            "stale generation stop is refused and leaves no flag"
        );
        assert!(!g2.should_stop());
    }

    /// M2: MSI InProgress counts only when naming this product's ProductCode or LocalPackage.
    #[test]
    fn m2_msi_in_progress_requires_matching_product_code_or_package() {
        const OUR_CODE: &str = "{11111111-2222-3333-4444-555555555555}";
        const OTHER_CODE: &str = "{99999999-8888-7777-6666-555555555555}";
        const OUR_PKG: &str = r"C:\Windows\Installer\ourpkg.msi";

        let run_case = |after_setup: &dyn Fn(&mut Fixture)| -> RunReport {
            let mut c = Case::new(secs(2), 0, None);
            c.entry = entry(View::K64, OUR_CODE, InstallerKind::Msi);
            c.entry.product_code = Some(OUR_CODE.into());
            c.entry.msi = Some(purge_model::MsiInfo {
                context: purge_model::MsiContext::Machine,
                local_package: Some(OUR_PKG.into()),
                install_date: None,
            });
            let mut before = Fixture::new();
            before.add_key(&c.entry.key_path);
            let mut after = before.clone();
            after_setup(&mut after);
            let reg = SwitchingReg {
                before: &before,
                after: &after,
                clock: c.clock.clone(),
                switch_at: secs(1),
                arp_key: c.entry.key_path.clone(),
                arp_gone_at: None,
            };
            let cmd = QuietCommand {
                exe: r"C:\Windows\System32\msiexec.exe".into(),
                args: format!("/x {OUR_CODE} /qn"),
                generated: true,
                kind: InstallerKind::Msi,
            };
            let req = RunRequest {
                entry: &c.entry,
                main_exes: &[],
                roots: &[],
                before: None,
                command: Some(&cmd),
            };
            run_uninstall(&mut c.host, &reg, &before, &before, &req, &c.opts).unwrap()
        };

        // Empty InProgress key or another product's code -> NOT pending reboot (failed on 2e7f11fc).
        let r = run_case(&|f| {
            f.add_key(MSI_IN_PROGRESS_KEY);
        });
        assert!(!r.pending_reboot, "empty InProgress must not match");

        let r = run_case(&|f| {
            f.set_value(
                MSI_IN_PROGRESS_KEY,
                "ProductCode",
                RegData::from_sz(OTHER_CODE),
            );
        });
        assert!(
            !r.pending_reboot,
            "unrelated MSI ProductCode must not match"
        );

        // Matching ProductCode -> pending reboot.
        let r = run_case(&|f| {
            f.set_value(
                MSI_IN_PROGRESS_KEY,
                "ProductCode",
                RegData::from_sz(OUR_CODE),
            );
        });
        assert!(r.pending_reboot, "matching MSI ProductCode must match");

        // Matching LocalPackage -> pending reboot.
        let r = run_case(&|f| {
            f.set_value(
                MSI_IN_PROGRESS_KEY,
                "LocalPackage",
                RegData::from_sz(OUR_PKG),
            );
        });
        assert!(r.pending_reboot, "matching MSI LocalPackage must match");
    }
}
