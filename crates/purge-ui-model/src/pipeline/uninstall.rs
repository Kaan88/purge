//! The Uninstall pipeline's view model (the port of `UninstallController` in
//! `ui/Purge.Client/Pipeline/UninstallPipeline.cs`, M3-UI-S2): launch the broker on the click, prepare,
//! confirm, run the program's own uninstaller on its route, check it is gone, scan, then hand the scan to
//! the leftovers page.
//!
//! The WinUI controller was one `async` method per action; here each `await` is a state, each call a
//! [`PipelineRequest`], and each answer an `on_*` method. The UI holds the broker link the launch made
//! and the medium engine; the model only knows whether it has a broker ([`UninstallController::has_broker`]).

use std::collections::HashMap;

use purge_model::{RunOutcome, ScanMode};
use purge_rpc::error::{ErrorData, ErrorObject};
use purge_rpc::methods::FolderPath;
use purge_rpc::methods::{
    ObservedResult, PrepareResult, Prepared, Progress, RestorePoint, Route, RouteInfo, RunResult,
    RunUserResult, RunningProcess, ScanResult, StopWaitResult, UninstallSessionId,
    UninstallerState, WatchResult, WatchState,
};

use super::strings;
use super::watch::WatchStatus;
use super::{CallError, LaunchResult, LaunchState, NoticeKind, UninstallTarget};
use crate::level::{self, LevelBar};

/// The five steps of the Uninstall pipeline page (M3_DESIGN.md §10, "Uninstall pipeline").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UninstallStep {
    /// `uninstall.prepare`: the broker records what the program registered.
    Record,
    /// The program's own uninstaller, in the broker or at the user's level.
    Run,
    /// Verify-gone: the broker's own check that the program left.
    CheckGone,
    /// `leftovers.scan` over the session.
    FindLeftovers,
    /// The scan is in; the leftovers page takes over.
    Ready,
}

impl UninstallStep {
    /// The five steps in the order the page lists them.
    pub const ALL: [UninstallStep; 5] = [
        UninstallStep::Record,
        UninstallStep::Run,
        UninstallStep::CheckGone,
        UninstallStep::FindLeftovers,
        UninstallStep::Ready,
    ];
}

/// Where a line of the run's log comes from (DESIGN_1_0 step 3: the log is time-ordered with its
/// source and its gaps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSource {
    /// Purge itself: the record, the check, the scan.
    Purge,
    /// Windows: the security prompt for the run.
    Windows,
    /// The program's own uninstaller, as the broker or the engine reports it.
    Uninstaller,
    /// Purge's watch of the uninstaller (M5).
    Watch,
}

impl LogSource {
    /// The source as the log names it.
    pub fn word(self) -> &'static str {
        match self {
            LogSource::Purge => "Purge",
            LogSource::Windows => "Windows",
            LogSource::Uninstaller => "Uninstaller",
            LogSource::Watch => "Watch",
        }
    }
}

/// One line of the run's log ("What it is doing"): what the pipeline was told, in the order it was
/// told. The UI stamps the time it first shows a line; nothing here is made up (per-file events
/// are not delivered, so the log says what each step reports, and the watch's own summary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// Where it comes from.
    pub source: LogSource,
    /// What happened.
    pub text: String,
    /// A gap: a line that says what was not seen (the watch off, dropped events).
    pub gap: bool,
}

/// What happens once the uninstaller has run and the broker has checked (docs/M4_PLAN.md F7,
/// "After uninstalling").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AfterUninstall {
    /// The leftover scan starts at once.
    #[default]
    Scan,
    /// The page shows the uninstall's result with "Find leftovers"; no scan is asked for until the
    /// user does.
    Ask,
}

/// Where a run's choices start (docs/M4_PLAN.md F7): the Settings page's values. Each is only a
/// start; the confirm dialog and the page change it for the run on screen, and the next run starts
/// from these again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartValues {
    /// The quiet switch, for a program that has a quiet command.
    pub quiet: bool,
    /// The restore-point box.
    pub restore_point: RestorePoint,
    /// Scan at once, or ask first.
    pub after_uninstall: AfterUninstall,
    /// M5, the switch "Watch what the uninstaller changes" (on by default): off, `uninstall.run`
    /// says `watch: false` and the medium route sends no `uninstall.watch`. `None` while this
    /// build's broker does not watch (the switch is absent): nothing is asked and nothing said.
    pub watch: Option<bool>,
}

impl Default for StartValues {
    fn default() -> Self {
        Self {
            quiet: true,
            restore_point: RestorePoint::HighRisk,
            after_uninstall: AfterUninstall::Scan,
            watch: Some(true),
        }
    }
}

impl StartValues {
    /// The restore point of a cleanup that has no box to change it in (a forced removal, a scan of
    /// a program removed outside Purge): the setting may add a restore point there ("Always"),
    /// never take the default one away.
    pub fn restore_point_without_box(&self) -> RestorePoint {
        match self.restore_point {
            RestorePoint::Always => RestorePoint::Always,
            RestorePoint::Off | RestorePoint::HighRisk => RestorePoint::HighRisk,
        }
    }
}

/// How one step of the stepper stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum StepState {
    /// Not reached.
    #[default]
    Pending,
    /// Running now.
    Active,
    /// Done.
    Done,
    /// Done with a caveat, or a choice that stopped it.
    Warning,
    /// Failed.
    Failed,
    /// Not done on purpose: a forced removal does not run the program's uninstaller (M4 F1), so
    /// that step and the check after it are skipped, never failed.
    Skipped,
}

/// One bar the page shows: the cancelled prompt, an exit code with the forced cleanup and Retry, still
/// installed, a restart, or a link that ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallNotice {
    /// Its severity; an [`NoticeKind::Error`] one blocks the run.
    pub kind: NoticeKind,
    /// The title.
    pub title: String,
    /// The message.
    pub message: String,
    /// The uninstaller's exit code, when it gave one.
    pub exit_code: Option<u32>,
    /// The bar offers Retry ("Try again" on an informational bar).
    pub can_retry: bool,
    /// The bar offers "Run forced cleanup".
    pub can_force: bool,
    /// The bar offers "Start over".
    pub can_start_over: bool,
    /// The bar offers "Force remove…": the program has no uninstaller that can run (M4 F1). It
    /// opens the force-remove dialog, whose tick box the user still has to tick.
    pub can_force_remove: bool,
    /// The bar offers "Find leftovers": the uninstaller has run and the scan waits for the user
    /// ([`AfterUninstall::Ask`]). Such a bar cannot be closed: it holds the only such button.
    pub can_find: bool,
    /// The bar offers "Restart normally": the engine refused the run because Purge was started as
    /// administrator (UI-LEVEL, [`crate::level`]). The window starts Purge again at the user's level.
    pub can_restart_normally: bool,
}

impl UninstallNotice {
    /// A bar without actions.
    pub fn new(kind: NoticeKind, title: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            kind,
            title: title.into(),
            message: message.into(),
            exit_code: None,
            can_retry: false,
            can_force: false,
            can_start_over: false,
            can_force_remove: false,
            can_find: false,
            can_restart_normally: false,
        }
    }

    fn retry(mut self) -> Self {
        self.can_retry = true;
        self
    }

    fn start_over(mut self) -> Self {
        self.can_start_over = true;
        self
    }

    /// The same bar with "Try again" (the forced removal's bars, [`super::force`]).
    pub(crate) fn with_retry(self) -> Self {
        self.retry()
    }

    /// The same bar with "Start over".
    pub(crate) fn with_start_over(self) -> Self {
        self.start_over()
    }

    fn code(mut self, exit_code: Option<u32>) -> Self {
        self.exit_code = exit_code;
        self
    }
}

/// The answer the leftovers page needs after the pipeline ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallOutcome {
    /// The program.
    pub target: UninstallTarget,
    /// The uninstall session; `None` for a folder's forced removal, which has none (M4 F2).
    pub session_id: Option<UninstallSessionId>,
    /// The scan.
    pub scan_id: purge_rpc::methods::ScanId,
    /// The mode the broker scanned in.
    pub mode: ScanMode,
    /// Whether the uninstaller ran quietly.
    pub quiet: bool,
    /// The restore-point choice carried to the leftovers page's `plan.execute`.
    pub restore_point: RestorePoint,
    /// Counts each outcome of a controller, so a page can tell a new scan from the one it holds (the
    /// WinUI page compared object references).
    pub serial: u64,
    /// Set when the user chose a forced removal (M4 F1, F2): the Leftovers page says so in its
    /// forced bar, and a folder's re-scan is a folder scan again.
    pub forced_removal: Option<ForcedRemoval>,
    /// M5: how the watch of the uninstaller went; the Leftovers page warns when it had gaps or did
    /// not run ([`super::watch::incomplete_bar`]). `None` when nothing was watched or said.
    pub trace: Option<purge_model::TraceSummary>,
}

/// What a forced removal the user chose was of (M4 F1, F2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForcedRemoval {
    /// A listed program whose uninstaller was not run. `msi`: Windows Installer still lists it,
    /// so the Leftovers page says that its registration is kept.
    Program {
        /// Windows Installer still lists the program.
        msi: bool,
    },
    /// A folder (a portable app), scanned with no uninstall session.
    Folder(FolderPath),
}

impl UninstallOutcome {
    /// True for the forced scan after a failed or unverified uninstall: nothing starts ticked.
    pub fn forced(&self) -> bool {
        self.mode == ScanMode::Forced
    }
}

/// The confirm dialog's content: the steps, the exact command and its signer, the quiet choice and the
/// restore-point choice. The command is the one that will run, taken from the process that runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallConfirmation {
    /// The program.
    pub target: UninstallTarget,
    /// "Purge will:" and these, numbered.
    pub steps: Vec<String>,
    /// The command for the current quiet choice.
    pub command: String,
    /// The interactive command (the one that runs with quiet off). The WinUI dialog kept only the
    /// selected one, so switching quiet off in the dialog still showed the quiet command; the
    /// dialog shows this one then ([`super::page::ConfirmDialog::command_for`]).
    pub interactive_command: String,
    /// The quiet command, when there is one.
    pub quiet_command: Option<String>,
    /// The uninstaller's signer.
    pub signer: Option<String>,
    /// Whether a quiet command exists.
    pub quiet_available: bool,
    /// The quiet choice.
    pub quiet: bool,
    /// The restore-point choice.
    pub restore_point: RestorePoint,
    /// Processes of the program that run now.
    pub running: Vec<RunningProcess>,
}

/// How the confirm dialog was answered: go on, stop, or check the running processes again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UninstallAnswer {
    /// Uninstall.
    pub proceed: bool,
    /// The quiet choice in the dialog.
    pub quiet: bool,
    /// The restore-point choice in the dialog.
    pub restore_point: RestorePoint,
    /// "Check again".
    pub recheck: bool,
}

impl UninstallAnswer {
    /// "Uninstall" or "Not now".
    pub fn new(proceed: bool, quiet: bool, restore_point: RestorePoint) -> Self {
        Self {
            proceed,
            quiet,
            restore_point,
            recheck: false,
        }
    }

    /// "Check again".
    pub fn recheck(quiet: bool, restore_point: RestorePoint) -> Self {
        Self {
            proceed: false,
            quiet,
            restore_point,
            recheck: true,
        }
    }
}

/// What the pipeline asks the UI to do. Each call request gets exactly one answer through its `on_*`
/// method; the others are told and need none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineRequest {
    /// Start the elevated broker (the first-elevation explanation and the UAC prompt happen there); answer
    /// with [`UninstallController::on_launch`].
    Launch,
    /// `uninstall.prepare {program_ids: [program_id]}` over the broker; `prepare.progress` goes to
    /// [`UninstallController::on_progress`]; answer with [`UninstallController::on_prepare`].
    Prepare {
        /// The program.
        program_id: purge_model::ProgramId,
    },
    /// `uninstall.route {program_id}` on the medium engine; answer with [`UninstallController::on_route`].
    Route {
        /// The program.
        program_id: purge_model::ProgramId,
    },
    /// Show the confirm dialog; answer with [`UninstallController::answer`].
    Confirm(UninstallConfirmation),
    /// `uninstall.run` over the broker (let the broker's window come to the front first); `consent.shown`
    /// goes to [`UninstallController::on_consent_shown`], `uninstall.progress` to
    /// [`UninstallController::on_progress`]; answer with [`UninstallController::on_run`].
    Run {
        /// The session of the prepare.
        session_id: UninstallSessionId,
        /// Run the quiet command.
        quiet: bool,
        /// Shown in the broker's dialog and carried to the cleanup.
        restore_point: RestorePoint,
        /// M5: the broker watches the run (the Settings switch).
        watch: bool,
    },
    /// M5, medium route: `uninstall.watch {session_id}` over the broker, after the confirmation and
    /// before `uninstall.run_user`; answer with [`UninstallController::on_watch`]. Its answer never
    /// stops the run.
    Watch {
        /// The session of the prepare.
        session_id: UninstallSessionId,
    },
    /// `uninstall.run_user {program_id, quiet}` on the medium engine; answer with
    /// [`UninstallController::on_run_user`].
    RunUser {
        /// The program.
        program_id: purge_model::ProgramId,
        /// Run the quiet command.
        quiet: bool,
    },
    /// `uninstall.stop_wait`: end the post-exit ARP grace wait early on the route running the
    /// uninstaller (`Route::Broker` or `Route::Medium`). Never cancels or kills the uninstaller.
    StopWait {
        /// Which side runs the uninstaller.
        route: Route,
    },
    /// `uninstall.observed {session_id, outcome}` over the broker; answer with
    /// [`UninstallController::on_observed`].
    Observed {
        /// The session.
        session_id: UninstallSessionId,
        /// The engine's report of the run.
        outcome: Option<RunOutcome>,
    },
    /// `leftovers.scan {session_id, forced}` over the broker; `scan.progress` goes to
    /// [`UninstallController::on_progress`]; answer with [`UninstallController::on_scan`].
    Scan {
        /// The session.
        session_id: UninstallSessionId,
        /// The forced mode: nothing pre-selected.
        forced: bool,
    },
    /// `leftovers.scan {path}` over the broker: a folder's forced removal (M4 F2, only from
    /// [`super::force::ForceController`]); `scan.progress` goes to its `on_progress`, the answer to
    /// its `on_scan`.
    ScanPath {
        /// The folder.
        path: FolderPath,
    },
    /// The broker refused the folder of a [`PipelineRequest::ScanPath`] (M4 F2): the window opens
    /// the folder dialog again with `path` in its field and `message`, the broker's words, under it.
    /// Nothing was scanned, and nothing more is sent for it.
    PathRefused {
        /// The folder as it was sent.
        path: String,
        /// Why, in the broker's words.
        message: String,
    },
    /// `uninstall.prepare` said the program's uninstaller cannot run (M4 F1): the Programs page
    /// disables its Uninstall for it with the reason.
    UninstallerState {
        /// The program.
        program_id: purge_model::ProgramId,
        /// What the broker found.
        state: UninstallerState,
    },
    /// End the broker link the UI holds.
    CloseBroker,
    /// The user said No at the Windows prompt, or "Not now" at Purge's explanation (`declined`).
    AdminPromptCancelled {
        /// "Not now" at Purge's explanation.
        declined: bool,
    },
    /// The uninstaller ran and the broker checked the program, before the leftover scan. `removed` is
    /// true when the uninstaller succeeded and the broker confirmed the program gone: Purge removed it, so
    /// the Programs page drops it and the engine forgets it. When `pending_reboot` is true (and not
    /// `removed`), the Programs page marks the entry "Removal finishes after restart" until it disappears.
    /// Either way the list is read again.
    RunEnded {
        /// The program.
        target: UninstallTarget,
        /// Purge removed it.
        removed: bool,
        /// The ARP entry stayed because the uninstaller finishes its removal after a restart.
        pending_reboot: bool,
    },
    /// The scan is in ([`UninstallController::completed_outcome`]); the page hands it to the leftovers page.
    Completed(UninstallOutcome),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryStage {
    None,
    Run,
    Scan,
}

/// The call the pipeline waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Waiting {
    Launch,
    Prepare,
    Route,
    Confirm,
    Run,
    Watch,
    RunUser { watch_attempted: bool },
    Observed { run: RunUserResult },
    ObserveFailedRun { error: CallError },
    Scan,
}

/// Which side a failed call was on: the bars name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Broker,
    Engine,
}

/// The Uninstall pipeline of one program at a time.
#[derive(Debug, Clone)]
pub struct UninstallController {
    steps: HashMap<UninstallStep, (StepState, Option<String>)>,
    notices: Vec<UninstallNotice>,
    target: Option<UninstallTarget>,
    current_step: UninstallStep,
    active_step: Option<UninstallStep>,
    launch_state: Option<LaunchState>,
    route_text: Option<&'static str>,
    command: Option<String>,
    quiet_command: Option<String>,
    signer: Option<String>,
    running: Vec<RunningProcess>,
    quiet_available: bool,
    quiet: bool,
    restore_point: RestorePoint,
    completed: Option<UninstallOutcome>,
    serial: u64,
    prepared: Option<Prepared>,
    retry: RetryStage,
    force: bool,
    start: StartValues,
    /// [`AfterUninstall::Ask`]: the scan the user has not asked for yet, with its forced mode.
    asking: Option<bool>,
    busy: bool,
    has_broker: bool,
    detached: bool,
    waiting: Option<Waiting>,
    /// The broker's `uninstall.run` was asked and nothing of it has reported yet: its security
    /// prompt is up (or about to be) and the uninstaller has not started.
    prompt_open: bool,
    /// Post-exit ARP grace wait: `Some(grace_secs)` after the uninstaller process tree exited while
    /// the ARP entry stayed, until the wait ends or the run completes.
    arp_wait_secs: Option<u64>,
    /// True once the user clicked "Stop waiting" during the current ARP grace wait (re-enabled if
    /// `uninstall.stop_wait` fails or answers `stopped: false`).
    stop_wait_sent: bool,
    /// Short plain line shown in the waiting banner when `uninstall.stop_wait` could not stop the
    /// wait and the wait continues.
    stop_wait_note: Option<&'static str>,
    /// M5: the watch of the run on screen.
    watch: WatchStatus,
    /// The run's log, oldest first ([`UninstallController::log`]).
    log: Vec<LogEntry>,
}

impl Default for UninstallController {
    fn default() -> Self {
        Self::new()
    }
}

impl UninstallController {
    /// A controller with nothing started.
    pub fn new() -> Self {
        Self {
            steps: UninstallStep::ALL
                .iter()
                .map(|&s| (s, (StepState::Pending, None)))
                .collect(),
            notices: vec![],
            target: None,
            current_step: UninstallStep::Record,
            active_step: None,
            launch_state: None,
            route_text: None,
            command: None,
            quiet_command: None,
            signer: None,
            running: vec![],
            quiet_available: false,
            quiet: false,
            restore_point: RestorePoint::HighRisk,
            completed: None,
            serial: 0,
            prepared: None,
            retry: RetryStage::None,
            force: false,
            start: StartValues::default(),
            asking: None,
            busy: false,
            has_broker: false,
            detached: false,
            waiting: None,
            prompt_open: false,
            arp_wait_secs: None,
            stop_wait_sent: false,
            stop_wait_note: None,
            watch: WatchStatus::Unknown,
            log: Vec::new(),
        }
    }

    // ---- state ------------------------------------------------------------------------------------

    /// The run's log, oldest first: each step's report as it changed, the security prompt's
    /// answer, the bars, and the watch's summary. Cleared when a new program starts.
    pub fn log(&self) -> &[LogEntry] {
        &self.log
    }

    fn log_line(&mut self, source: LogSource, text: String, gap: bool) {
        if text.is_empty() || self.log.last().is_some_and(|l| l.text == text) {
            return;
        }
        self.log.push(LogEntry { source, text, gap });
    }

    /// M5: how the watch of the run stands; its [`WatchStatus::text`] is the Run step's watch line
    /// (`TraceStatusText`).
    pub fn watch(&self) -> WatchStatus {
        self.watch
    }

    /// The program; `None` before the first [`Self::begin`].
    pub fn target(&self) -> Option<&UninstallTarget> {
        self.target.as_ref()
    }

    /// The step the stepper marks as current (the active or the last finished one).
    pub fn current_step(&self) -> UninstallStep {
        self.current_step
    }

    /// How the broker's start went, once it was asked.
    pub fn launch_state(&self) -> Option<LaunchState> {
        self.launch_state
    }

    /// "Administrator" or "This user's level", once the route is known.
    pub fn route_text(&self) -> Option<&'static str> {
        self.route_text
    }

    /// The command for the current quiet choice: the one the run will use.
    pub fn selected_command(&self) -> Option<&str> {
        if self.quiet && self.quiet_available {
            self.quiet_command.as_deref()
        } else {
            self.command.as_deref()
        }
    }

    /// How many installation entries the record step read (files and folders, registry keys and
    /// values, services, tasks and rules), once it has; from the broker's fingerprint summary.
    pub fn recorded_entries(&self) -> Option<u64> {
        let f = &self.prepared.as_ref()?.fingerprint_summary;
        Some(u64::from(f.files) + u64::from(f.registry) + u64::from(f.objects))
    }

    /// The interactive command, once recorded.
    pub fn command(&self) -> Option<&str> {
        self.command.as_deref()
    }

    /// The quiet command.
    pub fn quiet_command(&self) -> Option<&str> {
        self.quiet_command.as_deref()
    }

    /// The uninstaller's signer.
    pub fn signer(&self) -> Option<&str> {
        self.signer.as_deref()
    }

    /// Processes of the program that run now.
    pub fn running(&self) -> &[RunningProcess] {
        &self.running
    }

    /// Whether a quiet command exists.
    pub fn quiet_available(&self) -> bool {
        self.quiet_available
    }

    /// The quiet choice.
    pub fn quiet(&self) -> bool {
        self.quiet
    }

    /// The restore-point choice carried to the leftovers page's `plan.execute`.
    pub fn restore_point(&self) -> RestorePoint {
        self.restore_point
    }

    /// Where the next run's choices start.
    pub fn start_values(&self) -> StartValues {
        self.start
    }

    /// Takes the Settings page's start values. A run on the page keeps its own choices; with none
    /// yet, the page's restore-point box shows the new start.
    pub fn set_start_values(&mut self, start: StartValues) {
        self.start = start;
        if self.target.is_none() {
            self.restore_point = start.restore_point;
        }
    }

    /// True while the uninstaller has run and the scan waits for "Find leftovers".
    pub fn is_asking(&self) -> bool {
        self.asking.is_some()
    }

    /// Every bar of this run, newest last; an [`NoticeKind::Error`] one blocks the run.
    pub fn notices(&self) -> &[UninstallNotice] {
        &self.notices
    }

    /// The scan and its ids once the pipeline ended; `None` before.
    pub fn completed_outcome(&self) -> Option<&UninstallOutcome> {
        self.completed.as_ref()
    }

    /// Whether the controller holds a broker link (the UI holds the link itself).
    pub fn has_broker(&self) -> bool {
        self.has_broker
    }

    /// True while a step runs (from an action until its last answer is in).
    pub fn is_busy(&self) -> bool {
        self.busy
    }

    /// True while the run waits for the Purge security prompt: `uninstall.run` was asked and
    /// nothing of the uninstaller has started (no progress yet). The page shows the run as the
    /// user's turn, with no elapsed time and no moving bar.
    pub fn awaiting_prompt(&self) -> bool {
        self.prompt_open && self.waiting == Some(Waiting::Run)
    }

    /// Maximum seconds Purge is waiting for Windows to remove the program from the installed list
    /// after its uninstaller exited; `None` while the uninstaller is still running or at any other
    /// stage.
    pub fn arp_wait_secs(&self) -> Option<u64> {
        matches!(self.waiting, Some(Waiting::Run | Waiting::RunUser { .. }))
            .then_some(self.arp_wait_secs)
            .flatten()
    }

    /// True once the user clicked "Stop waiting" during the post-exit ARP grace wait.
    pub fn is_stopping_wait(&self) -> bool {
        self.arp_wait_secs().is_some() && self.stop_wait_sent
    }

    /// Plain status note when `uninstall.stop_wait` could not stop the wait and the wait
    /// continues; `None` outside the grace wait or when no stop failed.
    pub fn stop_wait_note(&self) -> Option<&'static str> {
        self.arp_wait_secs().and(self.stop_wait_note)
    }

    /// True while the confirm dialog is open.
    pub fn is_confirming(&self) -> bool {
        self.waiting == Some(Waiting::Confirm)
    }

    /// The page's guide line before anything ran.
    pub fn guide_text(&self) -> &'static str {
        strings::GUIDE
    }

    /// The state of `step`.
    pub fn state_of(&self, step: UninstallStep) -> StepState {
        self.steps[&step].0
    }

    /// The detail line of `step`.
    pub fn detail_of(&self, step: UninstallStep) -> Option<&str> {
        self.steps[&step].1.as_deref()
    }

    // ---- actions ----------------------------------------------------------------------------------

    /// Starts the pipeline for one program. A second call while one runs is ignored.
    pub fn begin(&mut self, target: UninstallTarget) -> Vec<PipelineRequest> {
        if self.busy {
            return vec![];
        }
        self.busy = true;
        self.reset(target);
        let mut out = vec![];
        self.gather(&mut out);
        out
    }

    /// The confirm dialog's answer. A "check again" re-reads the commands and the running processes and
    /// asks again; "not now" stops with nothing changed.
    pub fn answer(&mut self, answer: UninstallAnswer) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Confirm) {
            return vec![];
        }
        self.waiting = None;
        let mut out = vec![];
        if answer.recheck {
            // Re-read both sides: a process may have closed and the command may differ now.
            self.prepared = None;
            self.clear_steps();
            self.set_step(UninstallStep::Record, StepState::Pending, None);
            self.gather(&mut out);
            return out;
        }
        if !answer.proceed {
            self.add_notice(UninstallNotice::new(
                NoticeKind::Info,
                strings::CANCELLED_TITLE,
                strings::CANCELLED_MESSAGE,
            ));
            self.current_step = UninstallStep::Run;
            self.end();
            return out;
        }
        self.quiet = answer.quiet && self.quiet_available;
        self.restore_point = answer.restore_point;
        self.run_stage(&mut out);
        out
    }

    /// The Retry of a bar: the run again, the scan again, or the whole preparation again.
    pub fn retry(&mut self) -> Vec<PipelineRequest> {
        if self.busy {
            return vec![];
        }
        self.busy = true;
        self.clear_errors();
        self.stage_rerun();
        let mut out = vec![];
        match self.retry {
            RetryStage::Run => {
                self.retry = RetryStage::None;
                self.run_stage(&mut out);
            }
            RetryStage::Scan => {
                self.retry = RetryStage::None;
                let force = self.force;
                self.find_leftovers(force, &mut out);
            }
            RetryStage::None => self.restart(&mut out),
        }
        out
    }

    /// The safety-net choices of the page before the confirmation is answered.
    pub fn set_choice(&mut self, quiet: bool, restore_point: RestorePoint) {
        // Once the uninstaller has run, only the cleanup's choice is left to change.
        if self.quiet_available && self.asking.is_none() {
            self.quiet = quiet;
        }
        self.restore_point = restore_point;
    }

    /// The running-process line's Retry: re-reads the commands and the processes that hold the program,
    /// then asks again. At the confirm dialog it answers it with a recheck; later it records the program
    /// again.
    pub fn recheck(&mut self) -> Vec<PipelineRequest> {
        if self.waiting == Some(Waiting::Confirm) {
            return self.answer(UninstallAnswer::recheck(self.quiet, self.restore_point));
        }
        // After the uninstaller has run there is nothing left to check before it, and a new record
        // would lose the scan that waits for the user.
        if self.target.is_none() || self.prepared.is_none() || self.busy || self.asking.is_some() {
            return vec![];
        }
        self.busy = true;
        self.stage_rerun();
        self.prepared = None;
        self.clear_steps();
        self.set_step(UninstallStep::Record, StepState::Pending, None);
        let mut out = vec![];
        self.gather(&mut out);
        out
    }

    /// "Find leftovers" ([`AfterUninstall::Ask`]): the scan the run would have made at once.
    pub fn find(&mut self) -> Vec<PipelineRequest> {
        if self.busy {
            return vec![];
        }
        let Some(forced) = self.asking.take() else {
            return vec![];
        };
        self.busy = true;
        self.notices.retain(|n| !n.can_find);
        self.clear_errors();
        self.stage_rerun();
        let mut out = vec![];
        self.find_leftovers(forced, &mut out);
        out
    }

    /// "Run forced cleanup": scan this session in the forced mode with nothing pre-selected.
    pub fn force(&mut self) -> Vec<PipelineRequest> {
        if self.busy {
            return vec![];
        }
        self.busy = true;
        self.clear_errors();
        self.stage_rerun();
        self.force = true;
        self.retry = RetryStage::None;
        if matches!(
            self.state_of(UninstallStep::CheckGone),
            StepState::Pending | StepState::Active
        ) {
            // A broker-route run that failed never carried a verify-gone. The scan is forced either way.
            self.set_step(
                UninstallStep::CheckGone,
                StepState::Warning,
                Some(strings::NOT_CHECKED_FAILED.into()),
            );
        }
        let mut out = vec![];
        self.find_leftovers(true, &mut out);
        out
    }

    /// "Stop waiting": asks the broker or engine to end the post-exit ARP grace wait early so the
    /// run continues to Checked gone right away (ArpStayed path; never cancels or kills the
    /// uninstaller). Confirmation is logged only once the server answers `stopped: true`
    /// ([`Self::on_stop_wait`]).
    pub fn stop_waiting(&mut self) -> Vec<PipelineRequest> {
        if self.arp_wait_secs().is_none() || self.stop_wait_sent {
            return vec![];
        }
        let route = match self.waiting {
            Some(Waiting::Run) => Route::Broker,
            Some(Waiting::RunUser { .. }) => Route::Medium,
            _ => return vec![],
        };
        self.stop_wait_sent = true;
        self.stop_wait_note = None;
        vec![PipelineRequest::StopWait { route }]
    }

    /// The answer of `uninstall.stop_wait`. Logs "Stopped waiting" only when confirmed
    /// (`stopped: true`); on `stopped: false` or an error (send failure, Busy, older server
    /// without the method), re-enables the button and explains that the wait continues.
    pub fn on_stop_wait(&mut self, result: Result<StopWaitResult, CallError>) {
        if self.arp_wait_secs().is_none() {
            return;
        }
        match result {
            Ok(StopWaitResult { stopped: true }) => {
                self.stop_wait_sent = true;
                self.stop_wait_note = None;
                self.log_line(
                    LogSource::Purge,
                    strings::LOG_STOP_WAITING.to_owned(),
                    false,
                );
            }
            Ok(StopWaitResult { stopped: false }) | Err(_) => {
                self.stop_wait_sent = false;
                self.stop_wait_note = Some(strings::STOP_WAIT_CONTINUED);
                self.log_line(
                    LogSource::Purge,
                    strings::STOP_WAIT_CONTINUED.to_owned(),
                    false,
                );
            }
        }
    }

    /// Starts again from the broker: a dead link is closed and a fresh one is launched (UAC again).
    pub fn start_over(&mut self) -> Vec<PipelineRequest> {
        if self.busy {
            return vec![];
        }
        self.busy = true;
        self.clear_errors();
        let mut out = vec![];
        self.restart(&mut out);
        out
    }

    /// Hands the live broker to the leftovers page: true when there was one. The controller no longer
    /// closes it.
    pub fn take_broker(&mut self) -> bool {
        self.detached = true;
        std::mem::take(&mut self.has_broker)
    }

    /// The window ended this controller's broker session (another page took the administrator
    /// part, or its link ended): it holds no broker from now on, so the next step that needs one
    /// starts it again or says the link has ended. While a call is in flight its own answer says
    /// so; an idle run that still had work (a prepared record, a failed run whose forced cleanup
    /// was still possible) gets a bar that offers "Start over".
    pub fn on_broker_ended(&mut self) {
        let had = std::mem::take(&mut self.has_broker);
        if had && let Some(forced) = self.asking.take() {
            // The scan that waited went with the session. A program that is gone cannot be run
            // through again, so only one with parts left is offered "Start over".
            self.notices.retain(|n| !n.can_find);
            let mut notice = UninstallNotice::new(
                NoticeKind::Error,
                strings::BROKER_ENDED_TITLE,
                strings::ENDED_BEFORE_LEFTOVERS,
            );
            notice.can_start_over = forced;
            self.add_notice(notice);
            return;
        }
        if had && !self.busy && self.target.is_some() && self.completed.is_none() {
            self.retry = RetryStage::None;
            self.notices.retain(|n| !n.can_retry && !n.can_force);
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
                .start_over(),
            );
        }
    }

    /// The window could not send `uninstall.run_user` because the administrator part is no longer
    /// running: the medium route needs the broker's observation afterwards, so nothing is run.
    pub fn on_run_user_without_broker(&mut self) -> Vec<PipelineRequest> {
        if !matches!(self.waiting, Some(Waiting::RunUser { .. })) {
            return vec![];
        }
        self.waiting = None;
        self.has_broker = false;
        self.take_trace(None);
        self.fail(
            CallError::link(strings::BROKER_NOT_RUNNING, true),
            Side::Broker,
        )
    }

    /// The page goes away: ends the broker unless it was handed over.
    pub fn close(&mut self) -> Vec<PipelineRequest> {
        if self.detached {
            return vec![];
        }
        self.drop_broker()
    }

    // ---- answers ----------------------------------------------------------------------------------

    /// The broker's start. With [`LaunchState::Started`] the UI holds the live link.
    pub fn on_launch(&mut self, launch: LaunchResult) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Launch) {
            return vec![];
        }
        self.waiting = None;
        self.launch_state = Some(launch.state);
        let mut out = vec![];
        match launch.state {
            LaunchState::Started => {
                self.log_line(
                    LogSource::Windows,
                    strings::LOG_ELEVATION_APPROVED.to_owned(),
                    false,
                );
                self.has_broker = true;
                self.gather(&mut out);
                return out;
            }
            LaunchState::Cancelled => {
                // "Not now" at the explanation and No at the Windows prompt both end here: the words fit
                // either. It is a choice, not a failure: the step stays "not started" (no red cross), and
                // the bar offers to try again.
                self.set_step(
                    UninstallStep::Record,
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
                    .retry(),
                );
                out.push(PipelineRequest::AdminPromptCancelled {
                    declined: launch.declined_explanation,
                });
            }
            LaunchState::NotAdministrator => {
                self.set_step(
                    UninstallStep::Record,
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
                self.set_step(
                    UninstallStep::Record,
                    StepState::Failed,
                    Some(strings::BROKER_DID_NOT_START.into()),
                );
                self.add_notice(
                    UninstallNotice::new(
                        NoticeKind::Error,
                        strings::CANNOT_START_TITLE,
                        exit_text(&launch.message, launch.exit_code),
                    )
                    .code(launch.exit_code)
                    .start_over(),
                );
            }
        }
        self.end();
        out
    }

    /// A `*.progress` notification of the call in flight: the active step's line.
    pub fn on_progress(&mut self, progress: &Progress) {
        let step = match self.waiting {
            Some(Waiting::Prepare) => {
                self.set_step(
                    UninstallStep::Record,
                    StepState::Active,
                    Some(record_phase_text(Some(&progress.phase)).into()),
                );
                return;
            }
            Some(Waiting::Run | Waiting::Watch | Waiting::RunUser { .. }) => {
                // The broker reports only once the prompt was approved: the uninstaller starts.
                self.prompt_open = false;
                if progress.phase == Progress::PHASE_WATCHING {
                    // M5: the broker's word that it watches; the watch line says it, the step's
                    // own line stays.
                    self.watch = WatchStatus::Watching;
                    self.log_watch();
                    return;
                }
                if let Some(secs) = progress.grace_wait_secs {
                    if secs > 0 {
                        self.arp_wait_secs = Some(secs);
                        self.stop_wait_sent = false;
                        self.stop_wait_note = None;
                    } else {
                        self.arp_wait_secs = None;
                        self.stop_wait_sent = false;
                        self.stop_wait_note = None;
                    }
                }
                UninstallStep::Run
            }
            Some(Waiting::Scan) => UninstallStep::FindLeftovers,
            _ => return,
        };
        self.set_step(step, StepState::Active, Some(progress.phase.clone()));
    }

    /// `consent.shown`: the broker's dialog is up; `code` is the one in its footer.
    pub fn on_consent_shown(&mut self, code: &str) {
        if self.waiting == Some(Waiting::Run) {
            self.set_step(
                UninstallStep::Run,
                StepState::Active,
                Some(strings::consent_shown(code)),
            );
        }
    }

    /// The answer of `uninstall.prepare`.
    pub fn on_prepare(&mut self, result: Result<PrepareResult, CallError>) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Prepare) {
            return vec![];
        }
        self.waiting = None;
        let mut out = vec![];
        let program = match result {
            Err(e) => return self.fail(e, Side::Broker),
            Ok(r) => match r.programs.into_iter().next() {
                Some(p) => p,
                None => {
                    return self.fail(
                        CallError::Other(strings::NO_PROGRAM_RECORDED.into()),
                        Side::Broker,
                    );
                }
            },
        };
        if !program.uninstaller.is_present() {
            return self.no_uninstaller(program);
        }
        self.command = Some(program.command.clone());
        self.quiet_command = program.quiet_command.clone();
        self.signer = program.signer.clone();
        self.running = program.running.clone();
        self.route_text = Some(if program.route == Route::Broker {
            strings::ROUTE_ADMIN
        } else {
            strings::ROUTE_USER
        });
        let medium = program.route == Route::Medium;
        let program_id = program.program_id.clone();
        self.prepared = Some(program);
        if medium {
            // The command shown must be the one the medium engine will run: its own inventory, its own rules.
            self.waiting = Some(Waiting::Route);
            out.push(PipelineRequest::Route { program_id });
            return out;
        }
        self.finish_prepare(&mut out);
        out
    }

    /// The answer of `uninstall.route` (medium route only).
    pub fn on_route(&mut self, result: Result<RouteInfo, CallError>) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Route) {
            return vec![];
        }
        self.waiting = None;
        let info = match result {
            Ok(info) => info,
            Err(e) => return self.fail(e, Side::Engine),
        };
        let mut out = vec![];
        if info.route != Route::Medium {
            self.set_step(
                UninstallStep::Record,
                StepState::Failed,
                Some(strings::ROUTES_DISAGREE.into()),
            );
            self.fail_wrong_route(info.route);
            self.prepared = None;
            self.end();
            return out;
        }
        self.command = Some(info.command);
        self.quiet_command = info.quiet_command;
        self.signer = info.signer;
        self.running = info.running;
        self.route_text = Some(strings::ROUTE_USER);
        self.finish_prepare(&mut out);
        out
    }

    /// The answer of `uninstall.run` (broker route).
    pub fn on_run(&mut self, result: Result<RunResult, CallError>) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Run) {
            return vec![];
        }
        self.waiting = None;
        self.arp_wait_secs = None;
        self.stop_wait_sent = false;
        self.stop_wait_note = None;
        let mut out = vec![];
        let result = match result {
            Ok(r) => r,
            Err(e) => {
                match (e.kind(), e.data()) {
                    (Some("consent_declined"), _) => {
                        self.set_step(
                            UninstallStep::Run,
                            StepState::Warning,
                            Some(strings::DECLINED_STEP.into()),
                        );
                        self.retry = RetryStage::Run;
                        self.add_notice(
                            UninstallNotice::new(
                                NoticeKind::Info,
                                strings::DECLINED_TITLE,
                                strings::DECLINED_MESSAGE,
                            )
                            .retry(),
                        );
                    }
                    (Some("uninstall_failed"), data) => {
                        let code = match data {
                            Some(ErrorData::UninstallFailed { exit_code, .. }) => *exit_code,
                            _ => None,
                        };
                        let detail = exit_detail(code, self.quiet);
                        self.set_step(UninstallStep::Run, StepState::Failed, Some(detail));
                        self.on_uninstall_failed(code);
                    }
                    (Some("wrong_route"), data) => {
                        let route = match data {
                            Some(ErrorData::WrongRoute { route }) => *route,
                            _ => Route::Medium,
                        };
                        self.set_step(
                            UninstallStep::Run,
                            StepState::Failed,
                            Some(strings::WRONG_PART_STEP.into()),
                        );
                        self.fail_wrong_route(route);
                    }
                    _ => return self.fail(e, Side::Broker),
                }
                // Nothing ran, or it failed: no watch to report.
                self.watch = WatchStatus::Unknown;
                self.end();
                return out;
            }
        };
        self.take_trace(result.trace);
        let detail = exit_detail(result.exit_code, self.quiet);
        self.set_step(UninstallStep::Run, StepState::Done, Some(detail));
        let gone = result.verify_gone.is_passed();
        let reboot_code =
            result.outcome == RunOutcome::SuccessReboot || result.exit_code == Some(3010);
        let pending_reboot = !gone && (result.pending_reboot || reboot_code);
        self.check_gone(gone, pending_reboot, &mut out);
        if gone && reboot_code {
            self.add_notice(restart_notice());
        }
        self.after_run(!gone, &mut out);
        out
    }

    /// M5: the answer of `uninstall.watch` (medium route). The run goes on whatever it says (T1): a
    /// refusal or an error is only the watch line, "Not watched: …". A link that ended stops the run
    /// as it would at `uninstall.run_user`, because the broker's observation afterwards needs it.
    pub fn on_watch(&mut self, result: Result<WatchResult, CallError>) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Watch) {
            return vec![];
        }
        self.waiting = None;
        self.watch = match result {
            Ok(WatchResult {
                state: WatchState::Watching,
                ..
            }) => WatchStatus::Watching,
            Ok(WatchResult { reason, .. }) => {
                WatchStatus::Reported(purge_model::TraceSummary::not_watched(
                    reason.unwrap_or(purge_model::TraceReason::Failed),
                ))
            }
            Err(e) if e.is_link() => {
                self.watch = WatchStatus::Unknown;
                return self.fail(e, Side::Broker);
            }
            // A broker before M5 answers "not implemented"; any other error is a failed watch.
            Err(_) => WatchStatus::Reported(purge_model::TraceSummary::not_watched(
                purge_model::TraceReason::Failed,
            )),
        };
        self.log_watch();
        let mut out = vec![];
        self.run_user_stage(&mut out, true);
        out
    }

    /// The answer of `uninstall.run_user` (medium route).
    pub fn on_run_user(
        &mut self,
        result: Result<RunUserResult, CallError>,
    ) -> Vec<PipelineRequest> {
        let Some(Waiting::RunUser { watch_attempted }) = self.waiting else {
            return vec![];
        };
        self.waiting = None;
        self.arp_wait_secs = None;
        self.stop_wait_sent = false;
        self.stop_wait_note = None;
        let result = match result {
            Ok(r) => r,
            Err(error) => {
                if watch_attempted && let Some(prepared) = &self.prepared {
                    // Even an error replying to uninstall.watch could follow a successful start.
                    self.waiting = Some(Waiting::ObserveFailedRun { error });
                    return vec![PipelineRequest::Observed {
                        session_id: prepared.session_id,
                        outcome: Some(RunOutcome::Failed),
                    }];
                }
                return self.fail_run_user(error);
            }
        };
        let failed = is_failed(result.outcome);
        let detail = exit_detail(result.exit_code, self.quiet);
        self.set_step(
            UninstallStep::Run,
            if failed {
                StepState::Failed
            } else {
                StepState::Done
            },
            Some(detail),
        );
        // The order of design 3.2: run_user, then the broker's own observation. It is the broker that
        // decides. The engine's report travels with it, so a failed or cancelled run is forced even if it
        // left nothing.
        let Some(session_id) = self.prepared.as_ref().map(|p| p.session_id) else {
            self.end();
            return vec![];
        };
        let outcome = Some(result.outcome);
        self.waiting = Some(Waiting::Observed { run: result });
        vec![PipelineRequest::Observed {
            session_id,
            outcome,
        }]
    }

    fn fail_run_user(&mut self, error: CallError) -> Vec<PipelineRequest> {
        if error.kind() == Some("wrong_route") {
            self.fail_wrong_route(Route::Broker);
            self.end();
            return vec![];
        }
        self.fail(error, Side::Engine)
    }

    /// The answer of `uninstall.observed` (medium route).
    pub fn on_observed(
        &mut self,
        result: Result<ObservedResult, CallError>,
    ) -> Vec<PipelineRequest> {
        if let Some(Waiting::ObserveFailedRun { error }) = self.waiting.clone() {
            self.take_trace(result.ok().and_then(|observed| observed.trace));
            return self.fail_run_user(error);
        }
        let Some(Waiting::Observed { run }) = self.waiting.clone() else {
            return vec![];
        };
        self.waiting = None;
        let observed = match result {
            Ok(o) => o,
            Err(e) => {
                self.watch = WatchStatus::Unknown;
                return self.fail(e, Side::Broker);
            }
        };
        self.take_trace(observed.trace);
        let mut out = vec![];
        let failed = is_failed(run.outcome);
        let gone = observed.verify_gone.is_passed();
        let reboot_code = run.outcome == RunOutcome::SuccessReboot || run.exit_code == Some(3010);
        let pending_reboot = !failed && !gone && (run.pending_reboot || reboot_code);
        if let Some(target) = self.target.clone() {
            out.push(PipelineRequest::RunEnded {
                target,
                removed: gone && !failed,
                pending_reboot,
            });
        }
        self.mark_gone(gone, pending_reboot);
        if failed {
            self.on_uninstall_failed(run.exit_code);
            self.end();
            return out;
        }
        if gone && reboot_code {
            self.add_notice(restart_notice());
        }
        self.after_run(!gone, &mut out);
        out
    }

    /// The answer of `leftovers.scan`.
    pub fn on_scan(&mut self, result: Result<ScanResult, CallError>) -> Vec<PipelineRequest> {
        if self.waiting != Some(Waiting::Scan) {
            return vec![];
        }
        self.waiting = None;
        let scan = match result {
            Ok(s) => s,
            Err(e) => {
                self.retry = RetryStage::Scan;
                return self.fail(e, Side::Broker);
            }
        };
        let (Some(target), Some(session_id)) = (
            self.target.clone(),
            self.prepared.as_ref().map(|p| p.session_id),
        ) else {
            self.end();
            return vec![];
        };
        self.set_step(
            UninstallStep::FindLeftovers,
            StepState::Done,
            Some(counts_text(&scan)),
        );
        self.set_step(
            UninstallStep::Ready,
            StepState::Done,
            Some(strings::READY_FOR_REVIEW.into()),
        );
        self.current_step = UninstallStep::Ready;
        self.serial += 1;
        let outcome = UninstallOutcome {
            target,
            session_id: Some(session_id),
            scan_id: scan.scan_id,
            mode: scan.mode,
            quiet: self.quiet,
            restore_point: self.restore_point,
            serial: self.serial,
            forced_removal: None,
            trace: self.watch.summary(),
        };
        self.completed = Some(outcome.clone());
        self.retry = RetryStage::None;
        self.end();
        vec![PipelineRequest::Completed(outcome)]
    }

    /// The broker recorded the program but says its uninstaller cannot run (M4 F1): nothing is
    /// confirmed or run. The bar says why and offers "Force remove…" (the dialog with its tick box,
    /// never a removal by itself); the Programs page learns the reason.
    fn no_uninstaller(&mut self, program: Prepared) -> Vec<PipelineRequest> {
        let reason = strings::no_uninstaller_reason(program.uninstaller);
        self.set_step(
            UninstallStep::Record,
            StepState::Done,
            Some(strings::RECORDED_BROKER.into()),
        );
        self.set_step(UninstallStep::Run, StepState::Warning, Some(reason.into()));
        self.current_step = UninstallStep::Run;
        let mut notice = UninstallNotice::new(
            NoticeKind::Warning,
            strings::NO_UNINSTALLER_TITLE,
            format!("{reason} {}", strings::NO_UNINSTALLER_TAIL),
        );
        notice.can_force_remove = true;
        self.add_notice(notice);
        let out = vec![PipelineRequest::UninstallerState {
            program_id: program.program_id.clone(),
            state: program.uninstaller,
        }];
        self.prepared = Some(program);
        self.end();
        out
    }

    /// Lets the page move the broker link to the forced removal (one session, one page): true when
    /// this controller held it. It neither closes the link nor holds it from now on.
    pub fn release_broker(&mut self) -> bool {
        self.detached = false;
        std::mem::take(&mut self.has_broker)
    }

    /// The page gives this controller the broker link the forced removal held.
    pub fn adopt_broker(&mut self) {
        self.has_broker = true;
        self.detached = false;
    }

    // ---- the flow ---------------------------------------------------------------------------------

    /// `GatherAndConfirmAsync` up to its next wait: the broker, the record, then the confirm dialog.
    fn gather(&mut self, out: &mut Vec<PipelineRequest>) {
        if !self.has_broker {
            self.set_step(
                UninstallStep::Record,
                StepState::Active,
                Some(strings::STARTING_BROKER.into()),
            );
            self.waiting = Some(Waiting::Launch);
            out.push(PipelineRequest::Launch);
            return;
        }
        if self.prepared.is_none() || self.state_of(UninstallStep::Record) != StepState::Done {
            let Some(target) = &self.target else {
                self.end();
                return;
            };
            let program_id = target.program_id.clone();
            self.set_step(
                UninstallStep::Record,
                StepState::Active,
                Some(record_phase_text(None).into()),
            );
            self.waiting = Some(Waiting::Prepare);
            out.push(PipelineRequest::Prepare { program_id });
            return;
        }
        let Some(target) = self.target.clone() else {
            self.end();
            return;
        };
        self.waiting = Some(Waiting::Confirm);
        out.push(PipelineRequest::Confirm(self.build_confirmation(target)));
    }

    fn finish_prepare(&mut self, out: &mut Vec<PipelineRequest>) {
        if let Some(n) = self.recorded_entries() {
            self.log_line(LogSource::Purge, strings::log_recorded(n), false);
        }
        self.quiet_available = self.quiet_command.as_deref().is_some_and(|q| !q.is_empty());
        self.quiet = self.quiet_available && self.start.quiet;
        let medium = self
            .prepared
            .as_ref()
            .is_some_and(|p| p.route == Route::Medium);
        self.set_step(
            UninstallStep::Record,
            StepState::Done,
            Some(if medium {
                strings::RECORDED_MEDIUM.into()
            } else {
                strings::RECORDED_BROKER.into()
            }),
        );
        self.set_step(UninstallStep::Run, StepState::Pending, None);
        self.current_step = UninstallStep::Run;
        self.gather(out);
    }

    fn build_confirmation(&self, target: UninstallTarget) -> UninstallConfirmation {
        let medium = self
            .prepared
            .as_ref()
            .is_some_and(|p| p.route == Route::Medium);
        UninstallConfirmation {
            target,
            steps: strings::confirm_steps(medium),
            command: self.selected_command().unwrap_or_default().to_owned(),
            interactive_command: self.command().unwrap_or_default().to_owned(),
            quiet_command: self.quiet_command.clone(),
            signer: self.signer.clone(),
            quiet_available: self.quiet_available,
            quiet: self.quiet && self.quiet_available,
            restore_point: self.restore_point,
            running: self.running.clone(),
        }
    }

    fn run_stage(&mut self, out: &mut Vec<PipelineRequest>) {
        let Some(prepared) = &self.prepared else {
            self.end();
            return;
        };
        let session_id = prepared.session_id;
        let medium = prepared.route == Route::Medium;
        self.current_step = UninstallStep::Run;
        self.arp_wait_secs = None;
        self.stop_wait_sent = false;
        self.stop_wait_note = None;
        // M5: until the broker says otherwise, the run is watched when the switch is on.
        self.watch = match self.start.watch {
            Some(true) => WatchStatus::Watching,
            Some(false) => WatchStatus::Off,
            None => WatchStatus::Unknown,
        };
        self.log_watch();
        if medium {
            if self.target.is_none() {
                self.end();
                return;
            }
            self.set_step(
                UninstallStep::Run,
                StepState::Active,
                Some(if self.quiet {
                    strings::RUNNING_QUIET.into()
                } else {
                    strings::RUNNING.into()
                }),
            );
            if !self.has_broker {
                // The broker observes the run afterwards (design 3.2): without it nothing runs.
                self.watch = WatchStatus::Unknown;
                self.fail(
                    CallError::link(strings::BROKER_NOT_RUNNING, true),
                    Side::Broker,
                );
                return;
            }
            if self.start.watch == Some(true) {
                // M5: the broker starts watching before the uninstaller starts; its answer only
                // changes the watch line (`on_watch`).
                self.waiting = Some(Waiting::Watch);
                out.push(PipelineRequest::Watch { session_id });
                return;
            }
            self.run_user_stage(out, false);
        } else {
            // The broker asks its own dialog before it starts anything: wait for it, and say nothing has run.
            self.set_step(
                UninstallStep::Run,
                StepState::Active,
                Some(strings::WAITING_FOR_PROMPT.into()),
            );
            self.waiting = Some(Waiting::Run);
            self.prompt_open = true;
            out.push(PipelineRequest::Run {
                session_id,
                quiet: self.quiet,
                restore_point: self.restore_point,
                // Not served: the default, which a broker that does not watch ignores.
                watch: self.start.watch != Some(false),
            });
        }
    }

    /// The medium route's `uninstall.run_user`, after the watch was asked for (or not, the switch
    /// being off).
    fn run_user_stage(&mut self, out: &mut Vec<PipelineRequest>, watch_attempted: bool) {
        let Some(target) = &self.target else {
            self.end();
            return;
        };
        let program_id = target.program_id.clone();
        self.waiting = Some(Waiting::RunUser { watch_attempted });
        out.push(PipelineRequest::RunUser {
            program_id,
            quiet: self.quiet,
        });
    }

    /// M5: the broker's summary of the watch, from the run's result. A broker that says nothing
    /// (one before M5) leaves no watch line, unless the switch was off.
    fn take_trace(&mut self, trace: Option<purge_model::TraceSummary>) {
        self.watch = match (trace, self.watch) {
            (Some(summary), _) => WatchStatus::Reported(summary),
            (None, WatchStatus::Off) => WatchStatus::Off,
            // A refusal of `uninstall.watch` stays what it said.
            (None, reported @ WatchStatus::Reported(_)) => reported,
            (None, _) => WatchStatus::Unknown,
        };
        self.log_watch();
    }

    /// The watch's summary as a log line; a gap when the watch was off or missed events.
    fn log_watch(&mut self) {
        let gap = match &self.watch {
            WatchStatus::Off => true,
            WatchStatus::Reported(summary) => {
                summary.has_gaps() || summary.state != purge_model::TraceState::Watched
            }
            WatchStatus::Unknown | WatchStatus::Watching => false,
        };
        if let Some(text) = self.watch.text() {
            self.log_line(LogSource::Watch, text, gap);
        }
    }

    fn check_gone(&mut self, gone: bool, pending_reboot: bool, out: &mut Vec<PipelineRequest>) {
        if let Some(target) = self.target.clone() {
            out.push(PipelineRequest::RunEnded {
                target,
                removed: gone,
                pending_reboot: pending_reboot && !gone,
            });
        }
        self.mark_gone(gone, pending_reboot);
    }

    fn mark_gone(&mut self, gone: bool, pending_reboot: bool) {
        self.set_step(
            UninstallStep::CheckGone,
            if gone {
                StepState::Done
            } else {
                StepState::Warning
            },
            Some(if gone {
                strings::CONFIRMED_GONE.into()
            } else if pending_reboot {
                strings::PARTS_REMAIN_REBOOT.into()
            } else {
                strings::PARTS_REMAIN.into()
            }),
        );
        if !gone {
            if pending_reboot {
                self.add_notice(UninstallNotice::new(
                    NoticeKind::Info,
                    strings::REBOOT_FINISHES_TITLE,
                    strings::REBOOT_FINISHES_MESSAGE,
                ));
            } else {
                self.add_notice(UninstallNotice::new(
                    NoticeKind::Warning,
                    strings::STILL_INSTALLED_TITLE,
                    strings::STILL_INSTALLED_MESSAGE,
                ));
            }
        }
    }

    /// The uninstaller ran and was checked: scan now, or wait for "Find leftovers".
    fn after_run(&mut self, forced: bool, out: &mut Vec<PipelineRequest>) {
        match self.start.after_uninstall {
            AfterUninstall::Scan => self.find_leftovers(forced, out),
            AfterUninstall::Ask => {
                self.force = forced;
                self.asking = Some(forced);
                self.set_step(
                    UninstallStep::FindLeftovers,
                    StepState::Pending,
                    Some(strings::WAITS_FOR_FIND.into()),
                );
                self.current_step = UninstallStep::FindLeftovers;
                let mut notice = UninstallNotice::new(
                    NoticeKind::Info,
                    strings::ASK_TITLE,
                    strings::ASK_MESSAGE,
                );
                notice.can_find = true;
                self.add_notice(notice);
                self.end();
            }
        }
    }

    fn find_leftovers(&mut self, forced: bool, out: &mut Vec<PipelineRequest>) {
        let Some(prepared) = &self.prepared else {
            self.end();
            return;
        };
        let session_id = prepared.session_id;
        self.force = forced;
        self.set_step(
            UninstallStep::FindLeftovers,
            StepState::Active,
            Some(strings::LOOKING_FOR_LEFTOVERS.into()),
        );
        self.current_step = UninstallStep::FindLeftovers;
        self.waiting = Some(Waiting::Scan);
        out.push(PipelineRequest::Scan { session_id, forced });
    }

    fn on_uninstall_failed(&mut self, exit_code: Option<u32>) {
        self.retry = RetryStage::Run;
        let mut notice = UninstallNotice::new(
            NoticeKind::Error,
            strings::UNINSTALLER_FAILED_TITLE,
            strings::uninstaller_failed(exit_code),
        )
        .code(exit_code)
        .retry();
        notice.can_force = true;
        self.add_notice(notice);
    }

    fn fail_wrong_route(&mut self, route: Route) {
        self.retry = RetryStage::None;
        self.fail_running_step();
        self.add_notice(UninstallNotice::new(
            NoticeKind::Error,
            strings::WRONG_PART_TITLE,
            strings::wrong_part(route == Route::Broker),
        ));
    }

    /// The `catch` blocks of the WinUI `GuardAsync`: a bar for the error, then the run ends.
    fn fail(&mut self, error: CallError, side: Side) -> Vec<PipelineRequest> {
        match error {
            CallError::Cancelled => {
                self.add_notice(UninstallNotice::new(
                    NoticeKind::Info,
                    strings::STOPPED_TITLE,
                    strings::STOPPED_MESSAGE,
                ));
            }
            CallError::Link { message, .. } => {
                self.fail_running_step();
                let notice = match side {
                    Side::Broker => UninstallNotice::new(
                        NoticeKind::Error,
                        strings::BROKER_ENDED_TITLE,
                        format!("{message}{}", strings::BROKER_ENDED_TAIL),
                    ),
                    Side::Engine => UninstallNotice::new(
                        NoticeKind::Error,
                        strings::ENGINE_ENDED_TITLE,
                        format!("{message}{}", strings::ENGINE_ENDED_TAIL),
                    ),
                };
                self.add_notice(notice.start_over());
                self.retry = RetryStage::None;
            }
            // UI-LEVEL: the engine's level rule refused the run. Its reason, never its message (which
            // names SIDs), says what the bar says; "Restart normally" where a restart helps, and no
            // "Start over", which would only meet the same refusal.
            CallError::Rpc(ErrorObject {
                data:
                    Some(ErrorData::Runtime {
                        level: Some(refusal),
                        ..
                    }),
                ..
            }) if side == Side::Engine => {
                self.fail_running_step();
                let bar = LevelBar::from_refusal(refusal);
                let mut notice = UninstallNotice::new(
                    NoticeKind::Error,
                    level::text::NOT_RUN_TITLE,
                    bar.message(),
                );
                notice.can_restart_normally = bar.can_restart();
                self.add_notice(notice);
                self.retry = RetryStage::None;
            }
            CallError::Rpc(e) => {
                self.fail_running_step();
                let notice = match side {
                    Side::Broker => {
                        let code = match &e.data {
                            Some(ErrorData::UninstallFailed { exit_code, .. }) => *exit_code,
                            _ => None,
                        };
                        UninstallNotice::new(NoticeKind::Error, strings::REFUSED_TITLE, e.message)
                            .code(code)
                    }
                    Side::Engine => UninstallNotice::new(
                        NoticeKind::Error,
                        strings::ENGINE_REFUSED_TITLE,
                        e.message,
                    ),
                };
                self.add_notice(notice.start_over());
                self.retry = RetryStage::None;
            }
            CallError::Other(message) => {
                self.fail_running_step();
                self.add_notice(
                    UninstallNotice::new(NoticeKind::Error, strings::WENT_WRONG_TITLE, message)
                        .start_over(),
                );
                self.retry = RetryStage::None;
            }
        }
        self.end();
        vec![]
    }

    fn restart(&mut self, out: &mut Vec<PipelineRequest>) {
        out.extend(self.drop_broker());
        let Some(target) = self.target.clone() else {
            self.end();
            return;
        };
        self.reset(target);
        self.gather(out);
    }

    /// A stage runs again (Retry, Check again, Run forced cleanup): the scan from before is no longer this
    /// run's, so [`Self::completed_outcome`] is cleared until the new scan is in. A page that holds the old
    /// scan for the leftovers page must not hand it over (with the broker this run is using) meanwhile.
    fn stage_rerun(&mut self) {
        self.completed = None;
    }

    fn end(&mut self) {
        self.busy = false;
        self.waiting = None;
        self.arp_wait_secs = None;
        self.stop_wait_sent = false;
        self.stop_wait_note = None;
    }

    fn fail_running_step(&mut self) {
        if let Some(step) = self.active_step {
            self.set_step(step, StepState::Failed, None);
        }
    }

    fn reset(&mut self, target: UninstallTarget) {
        self.target = Some(target);
        self.prepared = None;
        self.force = false;
        self.asking = None;
        self.restore_point = self.start.restore_point;
        self.retry = RetryStage::None;
        self.waiting = None;
        self.arp_wait_secs = None;
        self.stop_wait_sent = false;
        self.stop_wait_note = None;
        self.active_step = None;
        self.notices.clear();
        self.command = None;
        self.quiet_command = None;
        self.signer = None;
        self.running.clear();
        self.quiet_available = false;
        self.quiet = false;
        self.route_text = None;
        self.launch_state = None;
        self.completed = None;
        self.watch = WatchStatus::Unknown;
        self.current_step = UninstallStep::Record;
        self.log.clear();
        self.clear_steps();
        self.set_step(UninstallStep::Record, StepState::Pending, None);
    }

    fn clear_steps(&mut self) {
        for step in UninstallStep::ALL {
            self.steps.insert(step, (StepState::Pending, None));
        }
    }

    fn set_step(&mut self, step: UninstallStep, state: StepState, detail: Option<String>) {
        if state != StepState::Pending || detail.is_some() {
            let source = if step == UninstallStep::Run {
                LogSource::Uninstaller
            } else {
                LogSource::Purge
            };
            let title = strings::STEP_TITLES[UninstallStep::ALL
                .iter()
                .position(|s| *s == step)
                .unwrap_or(0)];
            let text = match &detail {
                Some(d) if !d.is_empty() => format!("{title}: {d}"),
                _ => format!("{title}: {}", strings::step_state_word(state)),
            };
            self.log_line(source, text, false);
        }
        self.steps.insert(step, (state, detail));
        if state == StepState::Active {
            self.active_step = Some(step);
        } else if self.active_step == Some(step) {
            self.active_step = None;
        }
        if matches!(state, StepState::Active | StepState::Done) {
            self.current_step = step;
        }
    }

    fn add_notice(&mut self, notice: UninstallNotice) {
        let line = if notice.message.is_empty() {
            notice.title.clone()
        } else {
            format!("{} {}", notice.title, notice.message)
        };
        self.log_line(LogSource::Purge, line, false);
        if self
            .notices
            .iter()
            .any(|n| n.kind == notice.kind && n.title == notice.title)
        {
            return;
        }
        self.notices.push(notice);
    }

    /// A stage runs again: the error bars go, and so does any bar that offered a retry (the
    /// declined prompt's "Try again"), which the run now under way has answered.
    fn clear_errors(&mut self) {
        self.notices
            .retain(|n| n.kind != NoticeKind::Error && !n.can_retry);
    }

    fn drop_broker(&mut self) -> Vec<PipelineRequest> {
        self.detached = false;
        if std::mem::take(&mut self.has_broker) {
            vec![PipelineRequest::CloseBroker]
        } else {
            vec![]
        }
    }
}

fn is_failed(outcome: RunOutcome) -> bool {
    matches!(
        outcome,
        RunOutcome::Failed | RunOutcome::TimedOut | RunOutcome::Cancelled
    )
}

/// The Record step's line for one broker harvest phase. The phases are the engine's own log lines; the
/// longest is the snapshot of the PC taken before the uninstaller runs (about 10 to 20 seconds on a full
/// PC, the same for any program), so it says what it is for and how long it takes instead of sitting on a
/// technical line (user feedback: the first step "takes too long").
pub fn record_phase_text(phase: Option<&str>) -> &'static str {
    let Some(phase) = phase else {
        return strings::PHASE_RECORDING;
    };
    if phase.starts_with("harvest: reading roots") {
        strings::PHASE_SNAPSHOT
    } else if phase.starts_with("loading the baseline") || phase.starts_with("baseline view") {
        strings::PHASE_BASELINE
    } else if phase.starts_with("harvest: reading the inventory")
        || phase.contains(" entries; target ")
    {
        strings::PHASE_FINDING
    } else {
        strings::PHASE_RECORDING
    }
}

fn restart_notice() -> UninstallNotice {
    UninstallNotice::new(
        NoticeKind::Info,
        strings::RESTART_TITLE,
        strings::RESTART_MESSAGE,
    )
}

fn exit_detail(exit_code: Option<u32>, quiet: bool) -> String {
    let code = exit_code.map_or_else(|| "unknown".to_owned(), |c| c.to_string());
    format!(
        "Finished, exit code {code}{}",
        if quiet { " · quiet mode" } else { "" }
    )
}

fn counts_text(scan: &ScanResult) -> String {
    let c = &scan.counts;
    format!(
        "{} leftovers ({}) · {} pre-selected",
        c.safe + c.likely + c.weak + c.blocked,
        if scan.mode == ScanMode::Forced {
            "forced"
        } else {
            "post"
        },
        c.preselected
    )
}

fn exit_text(message: &str, exit_code: Option<u32>) -> String {
    match exit_code {
        Some(code) => format!("{message} (exit code {code})"),
        None => message.to_owned(),
    }
}

#[cfg(test)]
mod tests;
