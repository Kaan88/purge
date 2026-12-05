//! Forced removal (M4 F1 and F2, docs/M4_PLAN.md package M4-FORCE-UI): a listed program removed
//! without running its uninstaller, or a folder (a portable app) with no uninstall entry at all.
//!
//! - [`ForceDialog`] is the dialog's state: the mandatory tick box, the arm delay, and for a folder
//!   the path's first check (a local drive path, `/` read as `\`) before anything is sent.
//! - [`ForceController`] runs it beside the [`super::UninstallController`]: the broker's launch,
//!   then `uninstall.prepare` and `leftovers.scan {session_id, forced: true}` for a program, or
//!   `leftovers.scan {path}` for a folder. It has no step that runs anything: it never asks for
//!   [`PipelineRequest::Run`], [`PipelineRequest::RunUser`] or [`PipelineRequest::Observed`].
//!
//! The broker decides the mode (a session that never ran, and a folder, scan `Forced` whatever the
//! client sends); the outcome handed to the Leftovers page says `Forced` too, so that page never
//! starts a tick even if a broker answered otherwise (I4).

use std::cell::Cell;
use std::time::{Duration, Instant};

use purge_model::{ProgramId, ScanMode, View};
use purge_rpc::error::{ErrorData, NOT_AVAILABLE_YET};
use purge_rpc::methods::{
    FolderPath, PrepareResult, Progress, RestorePoint, ScanResult, UninstallSessionId,
};

use super::strings;
use super::uninstall::{
    ForcedRemoval, PipelineRequest, StepState, UninstallNotice, UninstallOutcome, UninstallStep,
    record_phase_text,
};
use super::{CallError, LaunchResult, LaunchState, NoticeKind, UninstallTarget};

/// What a forced removal is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForceTarget {
    /// A listed program: recorded, its uninstaller not run.
    Program {
        /// The program.
        target: UninstallTarget,
        /// Windows Installer lists it: the Leftovers page says its registration is kept.
        msi: bool,
    },
    /// A folder, scanned with no uninstall session.
    Folder {
        /// The folder.
        path: FolderPath,
    },
}

impl ForceTarget {
    /// The name the pages show: the program's, or the folder's last part.
    pub fn name(&self) -> String {
        match self {
            ForceTarget::Program { target, .. } => target.program_name.clone(),
            ForceTarget::Folder { path } => folder_name(path),
        }
    }

    /// The target the Uninstall and Leftovers pages hold. A folder has no program id, so it gets
    /// [`folder_placeholder`], which is never sent to the broker (the window sends a folder's
    /// re-scan as `leftovers.scan {path}`).
    pub fn uninstall_target(&self) -> UninstallTarget {
        match self {
            ForceTarget::Program { target, .. } => target.clone(),
            ForceTarget::Folder { path } => {
                UninstallTarget::new(folder_placeholder(), folder_name(path))
            }
        }
    }

    fn removal(&self) -> ForcedRemoval {
        match self {
            ForceTarget::Program { msi, .. } => ForcedRemoval::Program { msi: *msi },
            ForceTarget::Folder { path } => ForcedRemoval::Folder(path.clone()),
        }
    }
}

/// The folder's last part ("Notepad2" for `D:\PortableApps\Notepad2`), or the path itself for a
/// drive root.
pub fn folder_name(path: &FolderPath) -> String {
    let folder = path.as_str().trim_end_matches('\\');
    match folder.rsplit('\\').next() {
        Some(last) if !last.is_empty() && !last.ends_with(':') => last.to_owned(),
        _ => path.as_str().to_owned(),
    }
}

/// The program id the pages hold for a folder's forced removal. A folder is no Uninstall entry
/// (`ProgramId` has only that form until M4-FORCE-ENGINE adds one), so this stands in for it on
/// the UI side only: the force flow sends no request with it, and the window turns a Leftovers
/// re-scan of it into `leftovers.scan {path}`.
pub fn folder_placeholder() -> ProgramId {
    ProgramId::machine(View::K64, "|purge|forced-folder|")
        .unwrap_or_else(|e| unreachable!("the placeholder key name is valid: {e}"))
}

/// The first check of the folder field, before anything is sent: trims it, drops quotes around
/// it, reads `/` as `\` (the wire's [`FolderPath`] takes a local drive path only), and parses it.
/// The broker's own checks come after this one.
pub fn parse_folder(text: &str) -> Result<FolderPath, &'static str> {
    let t = text.trim();
    let t = t
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(t)
        .trim();
    if t.is_empty() {
        return Err(strings::FORCE_PATH_EMPTY);
    }
    let t = t.replace('/', "\\");
    t.parse::<FolderPath>()
        .map_err(|_| strings::FORCE_PATH_NOT_LOCAL)
}

/// Which force-remove dialog is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForceDialogKind {
    /// "Force remove <name>?" from the Programs page's details pane (or the bar of an uninstall
    /// whose uninstaller cannot run).
    Program {
        /// The program.
        target: UninstallTarget,
        /// Windows Installer lists it.
        msi: bool,
        /// How the user reached this review.
        intent: ForceProgramIntent,
    },
    /// "Force remove a folder" from the Programs toolbar.
    Folder,
}

/// The copy for a program's forced-scan review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForceProgramIntent {
    /// The Programs menu's Force remove action.
    Remove,
    /// The Assistant panel's scan for leftovers.
    ScanForLeftovers,
}

/// The force-remove dialog: the mandatory tick box, which its primary button waits for, and the
/// arm delay after the dialog was first drawn (a click meant for what was under it lands nowhere).
/// For a folder, the field's error: the first check's sentence or the broker's refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForceDialog {
    kind: ForceDialogKind,
    understood: bool,
    error: Option<String>,
    start_text: String,
    arm_delay: Duration,
    opened: Cell<Option<Instant>>,
}

impl ForceDialog {
    /// The dialog for a program.
    pub fn program(
        target: UninstallTarget,
        msi: bool,
        intent: ForceProgramIntent,
        arm_delay: Duration,
    ) -> Self {
        Self::new(
            ForceDialogKind::Program {
                target,
                msi,
                intent,
            },
            arm_delay,
        )
    }

    /// The folder dialog, empty.
    pub fn folder(arm_delay: Duration) -> Self {
        Self::new(ForceDialogKind::Folder, arm_delay)
    }

    /// The folder dialog with `path` in its field (a dropped target's folder to scan).
    pub fn folder_at(path: impl Into<String>, arm_delay: Duration) -> Self {
        let mut d = Self::folder(arm_delay);
        d.start_text = path.into();
        d
    }

    /// The folder dialog again after the broker refused `path`: the path back in the field and
    /// the broker's words under it. The tick box starts empty again.
    pub fn refused(
        path: impl Into<String>,
        message: impl Into<String>,
        arm_delay: Duration,
    ) -> Self {
        let mut d = Self::folder(arm_delay);
        d.start_text = path.into();
        d.error = Some(message.into());
        d
    }

    fn new(kind: ForceDialogKind, arm_delay: Duration) -> Self {
        Self {
            kind,
            understood: false,
            error: None,
            start_text: String::new(),
            arm_delay,
            opened: Cell::new(None),
        }
    }

    /// Which dialog.
    pub fn kind(&self) -> &ForceDialogKind {
        &self.kind
    }

    /// True for the folder dialog.
    pub fn is_folder(&self) -> bool {
        self.kind == ForceDialogKind::Folder
    }

    /// The title (`DialogTitle`).
    pub fn title(&self) -> String {
        match &self.kind {
            ForceDialogKind::Program {
                target,
                intent: ForceProgramIntent::ScanForLeftovers,
                ..
            } => {
                format!("Scan for leftovers from {}?", target.program_name)
            }
            ForceDialogKind::Program { target, .. } => strings::force_title(&target.program_name),
            ForceDialogKind::Folder => strings::FORCE_FOLDER_TITLE.to_owned(),
        }
    }

    /// What happens (`DialogText`).
    pub fn text(&self) -> &'static str {
        match self.kind {
            ForceDialogKind::Program {
                intent: ForceProgramIntent::ScanForLeftovers,
                ..
            } => strings::FORCE_ASSIST_SCAN_TEXT,
            ForceDialogKind::Program { .. } => strings::FORCE_TEXT,
            ForceDialogKind::Folder => strings::FORCE_FOLDER_TEXT,
        }
    }

    /// The confirmed action starts the same read-only scan for either program intent.
    pub fn primary_label(&self) -> &'static str {
        match self.kind {
            ForceDialogKind::Program {
                intent: ForceProgramIntent::ScanForLeftovers,
                ..
            } => "Start scan",
            _ => strings::FORCE_PRIMARY,
        }
    }

    /// The text the folder field starts with (empty, or the refused path).
    pub fn start_text(&self) -> &str {
        &self.start_text
    }

    /// The field's error (`ForcePathError`), if any.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// The tick box (`ForceUnderstandBox`).
    pub fn understood(&self) -> bool {
        self.understood
    }

    /// The tick box was pressed.
    pub fn toggle_understood(&mut self) {
        self.understood = !self.understood;
    }

    /// The folder field's text changed: its error has been read.
    pub fn path_edited(&mut self) {
        self.error = None;
    }

    /// The dialog is drawn at `now`: the time it was first drawn.
    pub fn drawn(&self, now: Instant) -> Instant {
        let at = self.opened.get().unwrap_or(now);
        self.opened.set(Some(at));
        at
    }

    /// Another dialog covers it: it waits its delay again when it shows.
    pub fn covered(&self) {
        self.opened.set(None);
    }

    /// Whether the arm delay has passed since it was first drawn; never before it was drawn.
    pub fn armed(&self, now: Instant) -> bool {
        self.opened
            .get()
            .is_some_and(|at| now.saturating_duration_since(at) >= self.arm_delay)
    }

    /// Whether "Force remove" can be pressed: the box is ticked and the delay has passed.
    pub fn primary_enabled(&self, now: Instant) -> bool {
        self.understood && self.armed(now)
    }

    /// "Force remove" at `now`, with the folder field's `path_text`: what to remove, or `None`
    /// when the button cannot fire yet or the folder fails the first check (its sentence is then
    /// the field's error, and nothing is sent).
    pub fn confirm(&mut self, now: Instant, path_text: &str) -> Option<ForceTarget> {
        if !self.primary_enabled(now) {
            return None;
        }
        match &self.kind {
            ForceDialogKind::Program { target, msi, .. } => Some(ForceTarget::Program {
                target: target.clone(),
                msi: *msi,
            }),
            ForceDialogKind::Folder => match parse_folder(path_text) {
                Ok(path) => Some(ForceTarget::Folder { path }),
                Err(why) => {
                    self.error = Some(why.to_owned());
                    None
                }
            },
        }
    }
}

/// One row of a forced removal's stepper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForceRow {
    /// The uninstall step it stands in for (a folder's two rows: Record and FindLeftovers).
    pub step: UninstallStep,
    /// Its title.
    pub title: &'static str,
    /// Its short name (D2's strip).
    pub short: &'static str,
    /// Its state.
    pub state: StepState,
    /// Its detail line.
    pub detail: Option<String>,
}

/// The call the forced removal waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waiting {
    Launch,
    Prepare,
    Scan,
}

/// A forced removal of one program or one folder at a time.
#[derive(Debug, Clone, Default)]
pub struct ForceController {
    target: Option<ForceTarget>,
    rows: Vec<ForceRow>,
    notices: Vec<UninstallNotice>,
    session: Option<UninstallSessionId>,
    launch_state: Option<LaunchState>,
    completed: Option<UninstallOutcome>,
    serial: u64,
    busy: bool,
    has_broker: bool,
    // This run had the broker link at some point (the page's route chip says "Administrator"
    // also once the link went to the Leftovers page with the scan).
    linked: bool,
    detached: bool,
    waiting: Option<Waiting>,
    // The restore point its cleanup asks for (M4 F7); `None`: only for high-risk changes.
    restore_point: Option<RestorePoint>,
}

impl ForceController {
    /// A controller with nothing started.
    pub fn new() -> Self {
        Self::default()
    }

    // ---- state ------------------------------------------------------------------------------------

    /// The restore point its cleanup asks for.
    pub fn restore_point(&self) -> RestorePoint {
        self.restore_point.unwrap_or(RestorePoint::HighRisk)
    }

    /// Takes the setting's restore point (a forced removal has no box of its own).
    pub fn set_restore_point(&mut self, restore_point: RestorePoint) {
        self.restore_point = Some(restore_point);
    }

    /// What it removes; `None` before the first [`Self::begin`].
    pub fn target(&self) -> Option<&ForceTarget> {
        self.target.as_ref()
    }

    /// The stepper's rows.
    pub fn rows(&self) -> &[ForceRow] {
        &self.rows
    }

    /// Every bar of this run, newest last.
    pub fn notices(&self) -> &[UninstallNotice] {
        &self.notices
    }

    /// How the broker's start went, once it was asked.
    pub fn launch_state(&self) -> Option<LaunchState> {
        self.launch_state
    }

    /// The scan once it is in.
    pub fn completed_outcome(&self) -> Option<&UninstallOutcome> {
        self.completed.as_ref()
    }

    /// True while a step runs.
    pub fn is_busy(&self) -> bool {
        self.busy
    }

    /// Whether it holds the broker link (the UI holds the link itself).
    pub fn has_broker(&self) -> bool {
        self.has_broker
    }

    /// Whether this run reached the administrator part (it may have handed the link on since).
    pub fn linked(&self) -> bool {
        self.linked || self.has_broker
    }

    /// Whether the scan is in.
    pub fn ready(&self) -> bool {
        self.completed.is_some()
    }

    // ---- actions ----------------------------------------------------------------------------------

    /// Starts the forced removal of `target`; `has_broker`: the page hands over the broker link the
    /// uninstall held. Ignored while one runs.
    pub fn begin(&mut self, target: ForceTarget, has_broker: bool) -> Vec<PipelineRequest> {
        if self.busy {
            return vec![];
        }
        self.reset(target);
        self.has_broker = has_broker;
        self.linked = has_broker;
        self.detached = false;
        self.busy = true;
        let mut out = vec![];
        self.gather(&mut out);
        out
    }

    /// A bar's "Try again" or "Retry": the same removal again, from where it stopped.
    pub fn retry(&mut self) -> Vec<PipelineRequest> {
        let Some(target) = self.target.clone() else {
            return vec![];
        };
        if self.busy {
            return vec![];
        }
        let has = self.has_broker;
        let session = self.session;
        self.reset(target);
        self.has_broker = has;
        self.linked = has;
        self.session = session;
        self.busy = true;
        let mut out = vec![];
        self.gather(&mut out);
        out
    }

    /// A bar's "Start over": a dead link is closed and a fresh one is launched.
    pub fn start_over(&mut self) -> Vec<PipelineRequest> {
        let Some(target) = self.target.clone() else {
            return vec![];
        };
        if self.busy {
            return vec![];
        }
        let mut out = self.drop_broker();
        self.reset(target);
        self.busy = true;
        self.gather(&mut out);
        out
    }

    /// Hands the live broker to the Leftovers page: true when there was one.
    pub fn take_broker(&mut self) -> bool {
        self.detached = true;
        std::mem::take(&mut self.has_broker)
    }

    /// Lets the page move the broker link to the uninstall: true when this held it.
    pub fn release_broker(&mut self) -> bool {
        self.detached = false;
        std::mem::take(&mut self.has_broker)
    }

    /// The window ended this run's broker session: it holds none from now on. An idle run that
    /// still had work gets a bar that offers "Start over".
    pub fn on_broker_ended(&mut self) {
        let had = std::mem::take(&mut self.has_broker);
        if had && !self.busy && self.target.is_some() && self.completed.is_none() {
            self.session = None;
            self.notices.retain(|n| !n.can_retry);
            self.add_notice(
                UninstallNotice::new(
                    NoticeKind::Error,
                    strings::BROKER_ENDED_TITLE,
                    format!(
                        "{}{}",
                        strings::BROKER_ENDED_IDLE,
                        strings::BROKER_ENDED_TAIL
                    ),
                )
                .with_start_over(),
            );
        }
    }

    /// The page goes away: ends the broker unless it was handed over.
    pub fn close(&mut self) -> Vec<PipelineRequest> {
        if self.detached {
            return vec![];
        }
        self.drop_broker()
    }

    // ---- answers ----------------------------------------------------------------------------------

    /// The broker's start: as for an uninstall (a cancelled prompt is a choice, not a failure).
    pub fn on_launch(&mut self, launch: LaunchResult) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Launch) {
            return vec![];
        }
        self.waiting = None;
        self.launch_state = Some(launch.state);
        let mut out = vec![];
        match launch.state {
            LaunchState::Started => {
                self.has_broker = true;
                self.linked = true;
                self.gather(&mut out);
                return out;
            }
            LaunchState::Cancelled => {
                self.set_row(
                    0,
                    StepState::Pending,
                    Some(strings::NOT_STARTED_NO_PERMISSION.into()),
                );
                self.add_notice(
                    UninstallNotice::new(
                        NoticeKind::Info,
                        strings::NOT_GIVEN_TITLE,
                        if launch.declined_explanation {
                            strings::NOT_GIVEN_NOT_NOW
                        } else {
                            strings::NOT_GIVEN_PROMPT_CANCELLED
                        },
                    )
                    .with_retry(),
                );
                out.push(PipelineRequest::AdminPromptCancelled {
                    declined: launch.declined_explanation,
                });
            }
            LaunchState::NotAdministrator => {
                self.set_row(
                    0,
                    StepState::Failed,
                    Some(strings::ADMIN_ACCOUNT_NEEDED.into()),
                );
                self.add_notice(UninstallNotice::new(
                    NoticeKind::Error,
                    strings::NOT_ADMIN_TITLE,
                    launch.message,
                ));
            }
            LaunchState::CannotStart | LaunchState::Failed => {
                self.set_row(
                    0,
                    StepState::Failed,
                    Some(strings::BROKER_DID_NOT_START.into()),
                );
                let message = match launch.exit_code {
                    Some(code) => format!("{} (exit code {code})", launch.message),
                    None => launch.message,
                };
                self.add_notice(
                    UninstallNotice::new(NoticeKind::Error, strings::CANNOT_START_TITLE, message)
                        .with_start_over(),
                );
            }
        }
        self.end();
        out
    }

    /// A `*.progress` notification of the call in flight.
    pub fn on_progress(&mut self, progress: &Progress) {
        match (self.waiting, &self.target) {
            (Some(Waiting::Prepare), _) => self.set_row(
                0,
                StepState::Active,
                Some(record_phase_text(Some(&progress.phase)).into()),
            ),
            (Some(Waiting::Scan), Some(ForceTarget::Program { .. })) => {
                self.set_row(3, StepState::Active, Some(progress.phase.clone()));
            }
            // A folder's scan: its first phase reads the folder, the rest find the leftovers.
            (Some(Waiting::Scan), Some(ForceTarget::Folder { .. })) => {
                if progress.done == 0 {
                    self.set_row(0, StepState::Active, Some(progress.phase.clone()));
                } else {
                    if self.rows[0].state == StepState::Active {
                        self.set_row(0, StepState::Done, None);
                    }
                    self.set_row(1, StepState::Active, Some(progress.phase.clone()));
                }
            }
            _ => {}
        }
    }

    /// The answer of `uninstall.prepare` (a program only).
    pub fn on_prepare(&mut self, result: Result<PrepareResult, CallError>) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Prepare) {
            return vec![];
        }
        self.waiting = None;
        let program = match result {
            Err(e) => return self.fail(e),
            Ok(r) => match r.programs.into_iter().next() {
                Some(p) => p,
                None => {
                    return self.fail(CallError::Other(strings::NO_PROGRAM_RECORDED.into()));
                }
            },
        };
        let mut out = vec![];
        if !program.uninstaller.is_present() {
            // Nothing to run anyway; the Programs page learns why its Uninstall cannot work.
            out.push(PipelineRequest::UninstallerState {
                program_id: program.program_id.clone(),
                state: program.uninstaller,
            });
        }
        self.session = Some(program.session_id);
        self.set_row(0, StepState::Done, Some(strings::RECORDED_BROKER.into()));
        self.gather(&mut out);
        out
    }

    /// The answer of `leftovers.scan` (either form).
    pub fn on_scan(&mut self, result: Result<ScanResult, CallError>) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Scan) {
            return vec![];
        }
        self.waiting = None;
        let Some(target) = self.target.clone() else {
            self.end();
            return vec![];
        };
        let scan = match result {
            Ok(s) => s,
            Err(e) => {
                if let ForceTarget::Folder { path } = &target {
                    return self.folder_failed(path.as_str().to_owned(), e);
                }
                return self.fail(e);
            }
        };
        let counts = counts_text(&scan);
        match &target {
            ForceTarget::Program { .. } => {
                self.set_row(3, StepState::Done, Some(counts));
                self.set_row(4, StepState::Done, Some(strings::READY_FOR_REVIEW.into()));
            }
            ForceTarget::Folder { .. } => {
                if self.rows[0].state != StepState::Done {
                    self.set_row(0, StepState::Done, None);
                }
                self.set_row(1, StepState::Done, Some(counts));
            }
        }
        let mut handed = target.uninstall_target();
        if let (ForceTarget::Folder { .. }, Some(name)) = (&target, scan.app_name.as_deref())
            && !name.is_empty()
        {
            handed.program_name = name.to_owned();
        }
        self.serial += 1;
        let outcome = UninstallOutcome {
            target: handed,
            session_id: match target {
                ForceTarget::Program { .. } => self.session,
                ForceTarget::Folder { .. } => None,
            },
            scan_id: scan.scan_id,
            // I4: the broker scans a forced removal `Forced`; the page is told so whatever the
            // answer said, so it never starts a tick.
            mode: ScanMode::Forced,
            quiet: false,
            restore_point: self.restore_point(),
            serial: self.serial,
            // A forced removal runs no uninstaller: nothing is watched.
            trace: None,
            forced_removal: Some(target.removal()),
        };
        self.completed = Some(outcome.clone());
        self.end();
        vec![PipelineRequest::Completed(outcome)]
    }

    // ---- the flow ---------------------------------------------------------------------------------

    fn gather(&mut self, out: &mut Vec<PipelineRequest>) {
        let Some(target) = self.target.clone() else {
            self.end();
            return;
        };
        if !self.has_broker {
            self.set_row(0, StepState::Active, Some(strings::STARTING_BROKER.into()));
            self.waiting = Some(Waiting::Launch);
            out.push(PipelineRequest::Launch);
            return;
        }
        match target {
            ForceTarget::Program { target, .. } => match self.session {
                None => {
                    self.set_row(0, StepState::Active, Some(record_phase_text(None).into()));
                    self.waiting = Some(Waiting::Prepare);
                    out.push(PipelineRequest::Prepare {
                        program_id: target.program_id,
                    });
                }
                Some(session_id) => {
                    if self.rows[0].state != StepState::Done {
                        self.set_row(0, StepState::Done, Some(strings::RECORDED_BROKER.into()));
                    }
                    self.set_row(1, StepState::Skipped, Some(strings::FORCE_NOT_RUN.into()));
                    self.set_row(
                        2,
                        StepState::Skipped,
                        Some(strings::FORCE_NOT_CHECKED.into()),
                    );
                    self.set_row(
                        3,
                        StepState::Active,
                        Some(strings::LOOKING_FOR_LEFTOVERS.into()),
                    );
                    self.waiting = Some(Waiting::Scan);
                    // Forced, and the broker scans a session that never ran `Forced` anyway.
                    out.push(PipelineRequest::Scan {
                        session_id,
                        forced: true,
                    });
                }
            },
            ForceTarget::Folder { path } => {
                self.set_row(0, StepState::Active, Some(strings::FOLDER_CHECKING.into()));
                self.waiting = Some(Waiting::Scan);
                out.push(PipelineRequest::ScanPath { path });
            }
        }
    }

    /// A folder's scan failed: a refusal goes back to the dialog in the broker's words, and the
    /// "not available yet" answer of a broker without the engine side is said as such.
    fn folder_failed(&mut self, path: String, e: CallError) -> Vec<PipelineRequest> {
        let words = runtime_words(&e).to_owned();
        if let Some(ErrorData::Runtime {
            refused: Some(refused),
            ..
        }) = e.data()
        {
            let message = if words.trim().is_empty() || words == "runtime" {
                strings::refusal_text(refused)
            } else {
                words
            };
            self.set_row(
                0,
                StepState::Warning,
                Some(strings::folder_refused_step(&message)),
            );
            self.add_notice(UninstallNotice::new(
                NoticeKind::Warning,
                strings::FOLDER_REFUSED_TITLE,
                message.clone(),
            ));
            self.end();
            return vec![PipelineRequest::PathRefused { path, message }];
        }
        if e.kind() == Some("runtime") && words.contains(NOT_AVAILABLE_YET) {
            self.set_row(
                0,
                StepState::Pending,
                Some(strings::FOLDER_NOT_AVAILABLE_STEP.into()),
            );
            self.add_notice(UninstallNotice::new(
                NoticeKind::Info,
                strings::NOT_AVAILABLE_TITLE,
                words,
            ));
            self.end();
            return vec![];
        }
        self.fail(e)
    }

    fn fail(&mut self, error: CallError) -> Vec<PipelineRequest> {
        match error {
            CallError::Cancelled => self.add_notice(UninstallNotice::new(
                NoticeKind::Info,
                strings::STOPPED_TITLE,
                strings::STOPPED_MESSAGE,
            )),
            CallError::Link { message, .. } => {
                self.fail_active();
                self.add_notice(
                    UninstallNotice::new(
                        NoticeKind::Error,
                        strings::BROKER_ENDED_TITLE,
                        format!("{message}{}", strings::BROKER_ENDED_TAIL),
                    )
                    .with_start_over(),
                );
            }
            e @ CallError::Rpc(_) => {
                self.fail_active();
                let words = runtime_words(&e).to_owned();
                self.add_notice(
                    UninstallNotice::new(NoticeKind::Error, strings::REFUSED_TITLE, words)
                        .with_start_over(),
                );
            }
            CallError::Other(message) => {
                self.fail_active();
                self.add_notice(
                    UninstallNotice::new(NoticeKind::Error, strings::WENT_WRONG_TITLE, message)
                        .with_start_over(),
                );
            }
        }
        self.end();
        vec![]
    }

    fn fail_active(&mut self) {
        for row in &mut self.rows {
            if row.state == StepState::Active {
                row.state = StepState::Failed;
                row.detail = None;
            }
        }
    }

    fn reset(&mut self, target: ForceTarget) {
        self.rows = match &target {
            ForceTarget::Program { .. } => UninstallStep::ALL
                .iter()
                .zip(strings::FORCE_STEP_TITLES)
                .zip(strings::FORCE_STEP_SHORT)
                .map(|((&step, title), short)| row(step, title, short))
                .collect(),
            ForceTarget::Folder { .. } => [UninstallStep::Record, UninstallStep::FindLeftovers]
                .iter()
                .zip(strings::FOLDER_STEP_TITLES)
                .zip(strings::FOLDER_STEP_SHORT)
                .map(|((&step, title), short)| row(step, title, short))
                .collect(),
        };
        self.target = Some(target);
        self.notices.clear();
        self.session = None;
        self.linked = false;
        self.launch_state = None;
        self.completed = None;
        self.waiting = None;
    }

    fn set_row(&mut self, k: usize, state: StepState, detail: Option<String>) {
        if let Some(row) = self.rows.get_mut(k) {
            row.state = state;
            row.detail = detail;
        }
    }

    fn add_notice(&mut self, notice: UninstallNotice) {
        if self
            .notices
            .iter()
            .any(|n| n.kind == notice.kind && n.title == notice.title)
        {
            return;
        }
        self.notices.push(notice);
    }

    fn end(&mut self) {
        self.busy = false;
        self.waiting = None;
    }

    fn drop_broker(&mut self) -> Vec<PipelineRequest> {
        self.detached = false;
        self.session = None;
        if std::mem::take(&mut self.has_broker) {
            vec![PipelineRequest::CloseBroker]
        } else {
            vec![]
        }
    }
}

/// An error answer's words: a runtime error's own message (its top-level message is only its
/// kind), else the answer's message.
fn runtime_words(e: &CallError) -> &str {
    match e.data() {
        Some(ErrorData::Runtime { message, .. }) if !message.trim().is_empty() => message,
        _ => e.message(),
    }
}

fn row(step: UninstallStep, title: &'static str, short: &'static str) -> ForceRow {
    ForceRow {
        step,
        title,
        short,
        state: StepState::Pending,
        detail: None,
    }
}

fn counts_text(scan: &ScanResult) -> String {
    let c = &scan.counts;
    format!(
        "{} leftovers (forced) · {} pre-selected",
        c.safe + c.likely + c.weak + c.blocked,
        c.preselected
    )
}

#[cfg(test)]
mod tests;
