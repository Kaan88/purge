//! "Programs Purge has recorded" (docs/M4_PLAN.md F3, package M4-EXT-UI): the Settings card
//! `CardRecords` with "Record now", and the one-time bar on the Programs page that points at it.
//!
//! Purge can look for the leftovers of a program removed outside it only from what it recorded of
//! the program before (the stored fingerprint, `leftovers.scan {program_id}`, mode `External`).
//! `fingerprints.refresh` records every program of the broker's own inventory into its admin-only
//! store; `fingerprints.state` counts them. Both need the elevated broker, so "Record now" shows the
//! Windows prompt (through the first-elevation explanation) and the card's line before a run comes
//! from the medium probe of the store by file name ([`RecordsModel::new`]): no prompt is ever shown
//! to fill it. After a run the line is the broker's own count, with the date of its last record.
//!
//! The model holds no broker. It asks for one ([`RecordsCall::Launch`]), for the two calls over it,
//! for a `$/cancel` and for its end, and the UI answers each.
//!
//! **Before the engine side.** A broker without M4-PREHARVEST answers both methods with a runtime
//! error that says "not available yet in this version": the card says so in a bar and in its line,
//! never a silent no-op (§3.4).
//!
//! **The one-time bar** ([`RecordsModel::programs_bar`]) shows on the Programs page until the user
//! chose "Record now" (from it or from the card) or closed it, once per install: the UI keeps
//! [`RecordsModel::bar_seen`] in its settings file.
//!
//! The automatic recording (F3's `RecordAutoSwitch`, M4-PREHARVEST step 2) is not built in the
//! broker yet, so the card has no switch for it (§3.4: absent, not disabled).

use purge_model::{ProgramId, ScanMode};
use purge_rpc::error::{ErrorData, NOT_AVAILABLE_YET};
use purge_rpc::methods::{FingerprintState, Progress, RefreshFailure, RefreshResult, Warning};

use crate::CallError;
use crate::broker_link::BrokerLaunch;
use crate::info_bar::{InfoBar, Severity};
use crate::leftovers::text as leftovers_text;
use crate::local_time::Clock;

/// Every user-visible string of the card and the bar.
pub mod text {
    /// The card's title.
    pub const CARD_TITLE: &str = "Programs Purge has recorded";
    /// What recording is for, under the title.
    pub const CARD_DETAIL: &str = "Purge can find the leftovers of a program removed outside it only if it recorded the program first. \
         Recording asks for administrator permission once, reads what each program registered and changes nothing on the PC.";
    /// The button.
    pub const RECORD_NOW: &str = "Record now";
    /// The button while a run goes on.
    pub const CANCEL: &str = "Cancel";

    /// The state line before anything was counted.
    pub const NOT_COUNTED: &str = "Purge has not counted its records yet.";
    /// The state line when the broker cannot record yet.
    pub const STATE_NOT_AVAILABLE: &str = "Recording is not available yet in this version.";

    /// "142 of 151 programs recorded", with " · last on 28 Nov" when the date is known.
    pub fn state_line(recorded: u32, programs: u32, last: Option<&str>) -> String {
        let noun = if programs == 1 { "program" } else { "programs" };
        match last {
            Some(day) => format!("{recorded} of {programs} {noun} recorded \u{b7} last on {day}"),
            None => format!("{recorded} of {programs} {noun} recorded"),
        }
    }

    /// The progress line while the Windows prompt is up.
    pub const WAITING_PROMPT: &str = "Waiting for administrator permission…";
    /// The progress line before the broker's first progress.
    pub const STARTING: &str = "Starting to record…";
    /// The progress line after Cancel.
    pub const STOPPING: &str = "Stopping…";
    /// The progress line while the count is read after a run.
    pub const READING: &str = "Counting Purge's records…";

    /// The bar after a run.
    pub fn recorded_title(recorded: u32) -> String {
        match recorded {
            0 => "Nothing new to record.".into(),
            1 => "Recorded 1 program.".into(),
            n => format!("Recorded {n} programs."),
        }
    }

    /// The bar's message after a run: what else happened.
    pub fn recorded_message(unchanged: u32, failed: usize, removed: u32) -> String {
        let mut parts = Vec::new();
        if unchanged > 0 {
            parts.push(if unchanged == 1 {
                "1 was recorded already and had not changed.".to_owned()
            } else {
                format!("{unchanged} were recorded already and had not changed.")
            });
        }
        if failed > 0 {
            parts.push(if failed == 1 {
                "1 could not be recorded; it is listed below.".to_owned()
            } else {
                format!("{failed} could not be recorded; they are listed below.")
            });
        }
        if removed > 0 {
            parts.push(if removed == 1 {
                "1 old record of a program long gone was removed.".to_owned()
            } else {
                format!("{removed} old records of programs long gone were removed.")
            });
        }
        parts.join(" ")
    }

    /// The bar after Cancel.
    pub const STOPPED_TITLE: &str = "Recording stopped.";
    /// Its message.
    pub const STOPPED_MESSAGE: &str =
        "What was recorded before the stop is kept. Record now goes on from there.";

    /// The bar when no Windows prompt was answered with yes.
    pub const NOT_RECORDED_TITLE: &str = "Not recorded.";
    /// "Not now" at Purge's explanation.
    pub const NOT_NOW_MESSAGE: &str = "You chose Not now, so no Windows prompt was shown.";
    /// No at the Windows prompt.
    pub const PROMPT_CANCELLED_MESSAGE: &str = "You cancelled the Windows prompt.";
    /// The broker did not start.
    pub const CANNOT_START_TITLE: &str = "The administrator part could not start.";
    /// The broker ended during a run.
    pub const ENDED_TITLE: &str = "The administrator part ended.";
    /// After [`ENDED_TITLE`].
    pub const ENDED_TAIL: &str = " What was recorded before is kept; you can record again.";
    /// Any other failure.
    pub const FAILED_TITLE: &str = "Recording failed.";
    /// The broker has no recording yet.
    pub const NOT_AVAILABLE_TITLE: &str = "Not available yet.";

    /// Over the failed programs.
    pub fn failed_header(n: usize) -> String {
        format!("Not recorded ({n})")
    }

    /// One failed program.
    pub fn failed_line(name: &str, reason: &str) -> String {
        format!("{name}: {reason}")
    }

    /// The line under the failed programs that are not listed.
    pub fn failed_more(n: usize) -> String {
        format!("and {n} more")
    }

    /// Over what the run as a whole met (`RefreshResult::warnings`).
    pub fn warnings_header(n: usize) -> String {
        format!("Notes of the run ({n})")
    }

    /// The one-time bar on the Programs page.
    pub const PROGRAMS_BAR: &str = "Purge can find leftovers of a program removed outside it only if it recorded the program first.";
}

/// What the records model asks the UI to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordsCall {
    /// Start the elevated broker for the card (the first-elevation explanation and the Windows
    /// prompt happen there); answer with [`RecordsModel::on_launch`].
    Launch,
    /// `fingerprints.refresh {}` over it; feed `refresh.progress` to [`RecordsModel::on_progress`]
    /// and answer with [`RecordsModel::on_refreshed`].
    Refresh,
    /// `fingerprints.state` over it; answer with [`RecordsModel::on_state`].
    State,
    /// `$/cancel` of the refresh; its answer comes back as [`CallError::Cancelled`].
    Cancel,
    /// End the broker: the run is over.
    CloseBroker,
}

/// The button of the one-time bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordsAction {
    /// "Record now".
    RecordNow,
}

/// Where a run stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordsPhase {
    /// Nothing runs: "Record now" is offered.
    Idle,
    /// The broker is asked for (the explanation or the Windows prompt is up).
    Starting,
    /// `fingerprints.refresh` runs.
    Recording,
    /// Cancel was asked; the refresh's answer is awaited.
    Stopping,
    /// `fingerprints.state` after the run.
    Reading,
}

/// The progress of the run, as the broker's last `refresh.progress` said it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Step {
    phase: String,
    done: u64,
    total: Option<u64>,
}

/// How many failed programs the card lists by name.
pub const MAX_FAILED_SHOWN: usize = 5;

/// The card's model.
pub struct RecordsModel {
    probe: Box<dyn Fn(&ProgramId) -> bool>,
    phase: RecordsPhase,
    /// The broker's own count, from the last `fingerprints.state`.
    state: Option<FingerprintState>,
    /// The probe's count before any run: (recorded, programs).
    probed: Option<(u32, u32)>,
    step: Option<Step>,
    failed: Vec<RefreshFailure>,
    /// What the last run as a whole met (`RefreshResult::warnings`).
    warnings: Vec<Warning>,
    notice: Option<InfoBar<RecordsAction>>,
    /// The broker's words when it cannot record yet.
    unavailable: Option<String>,
    bar_seen: bool,
}

impl std::fmt::Debug for RecordsModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordsModel")
            .field("phase", &self.phase)
            .field("state", &self.state)
            .field("probed", &self.probed)
            .field("failed", &self.failed.len())
            .field("warnings", &self.warnings.len())
            .field("unavailable", &self.unavailable)
            .field("bar_seen", &self.bar_seen)
            .finish_non_exhaustive()
    }
}

impl RecordsModel {
    /// A card with no run yet. `probe` is the fingerprint-store probe of the removed-program check
    /// (false only when Purge surely stored no record of the id; `purge-client` has it), and
    /// `bar_seen` whether the one-time bar was dealt with in an earlier run.
    pub fn new(probe: impl Fn(&ProgramId) -> bool + 'static, bar_seen: bool) -> Self {
        Self {
            probe: Box::new(probe),
            phase: RecordsPhase::Idle,
            state: None,
            probed: None,
            step: None,
            failed: Vec::new(),
            warnings: Vec::new(),
            notice: None,
            unavailable: None,
            bar_seen,
        }
    }

    // ---- what the card shows ----------------------------------------------------------------

    /// Where the run stands.
    pub fn phase(&self) -> RecordsPhase {
        self.phase
    }

    /// True while a run holds (or waits for) the broker.
    pub fn is_busy(&self) -> bool {
        self.phase != RecordsPhase::Idle
    }

    /// Whether "Record now" can be clicked.
    pub fn can_record(&self) -> bool {
        self.phase == RecordsPhase::Idle
    }

    /// Whether Cancel shows (in place of "Record now").
    pub fn can_cancel(&self) -> bool {
        self.phase == RecordsPhase::Recording
    }

    /// `RecordStateText`: how many programs have a record, and since when.
    pub fn state_line(&self, clock: &Clock) -> String {
        if self.unavailable.is_some() {
            return text::STATE_NOT_AVAILABLE.into();
        }
        if let Some(s) = &self.state {
            let day = s.last.map(|t| {
                let l = clock.local(t);
                format!("{} {}", l.day, l.short_month())
            });
            return text::state_line(s.recorded, s.programs, day.as_deref());
        }
        match self.probed {
            Some((recorded, programs)) => text::state_line(recorded, programs, None),
            None => text::NOT_COUNTED.into(),
        }
    }

    /// `RecordProgressText` while a run goes on: "Recording 37 of 151: <name>" as the broker says
    /// it, or what is awaited.
    pub fn progress_text(&self) -> Option<String> {
        match self.phase {
            RecordsPhase::Idle => None,
            RecordsPhase::Starting => Some(text::WAITING_PROMPT.into()),
            RecordsPhase::Recording => Some(
                self.step
                    .as_ref()
                    .map(|s| s.phase.clone())
                    .filter(|p| !p.trim().is_empty())
                    .unwrap_or_else(|| text::STARTING.into()),
            ),
            RecordsPhase::Stopping => Some(text::STOPPING.into()),
            RecordsPhase::Reading => Some(text::READING.into()),
        }
    }

    /// How far the run is, 0 to 1, when the broker said how many programs it records.
    pub fn progress_fraction(&self) -> Option<f32> {
        if !matches!(self.phase, RecordsPhase::Recording | RecordsPhase::Stopping) {
            return None;
        }
        let s = self.step.as_ref()?;
        let total = s.total.filter(|t| *t > 0)?;
        Some((s.done as f32 / total as f32).clamp(0.0, 1.0))
    }

    /// The programs the last run could not record.
    pub fn failed(&self) -> &[RefreshFailure] {
        &self.failed
    }

    /// The failed programs' lines as the card lists them: at most [`MAX_FAILED_SHOWN`], then
    /// "and N more".
    pub fn failed_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .failed
            .iter()
            .take(MAX_FAILED_SHOWN)
            .map(|f| text::failed_line(&f.program.name, &f.reason))
            .collect();
        if self.failed.len() > MAX_FAILED_SHOWN {
            lines.push(text::failed_more(self.failed.len() - MAX_FAILED_SHOWN));
        }
        lines
    }

    /// What the last run as a whole met (the broker's `refresh_run` warnings: the shared walk
    /// passing its memory cap, the inventory, the baseline).
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    /// The run's warnings as the card lists them: at most [`MAX_FAILED_SHOWN`], then "and N more".
    pub fn warning_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .warnings
            .iter()
            .take(MAX_FAILED_SHOWN)
            .map(|w| w.message.clone())
            .collect();
        if self.warnings.len() > MAX_FAILED_SHOWN {
            lines.push(text::failed_more(self.warnings.len() - MAX_FAILED_SHOWN));
        }
        lines
    }

    /// The card's bar for the last run, if any.
    pub fn notice(&self) -> Option<&InfoBar<RecordsAction>> {
        self.notice.as_ref()
    }

    /// The bar's close button.
    pub fn close_notice(&mut self) {
        self.notice = None;
    }

    /// Whether the broker said it cannot record yet.
    pub fn unavailable(&self) -> bool {
        self.unavailable.is_some()
    }

    // ---- the one-time bar -------------------------------------------------------------------

    /// Whether the one-time bar was dealt with ("Record now" or its close): the UI keeps it.
    pub fn bar_seen(&self) -> bool {
        self.bar_seen
    }

    /// The one-time bar of the Programs page, until it was dealt with.
    pub fn programs_bar(&self) -> Option<InfoBar<RecordsAction>> {
        (!self.bar_seen).then(|| {
            InfoBar::new(Severity::Informational, "", text::PROGRAMS_BAR, true)
                .with_action(RecordsAction::RecordNow)
        })
    }

    /// The one-time bar's close button: it never shows again.
    pub fn close_programs_bar(&mut self) {
        self.bar_seen = true;
    }

    /// The one-time bar's button.
    pub fn programs_bar_action(&mut self, action: RecordsAction) -> Vec<RecordsCall> {
        match action {
            RecordsAction::RecordNow => self.record_now(),
        }
    }

    // ---- inputs -----------------------------------------------------------------------------

    /// The programs the window lists now: the card's line before a run counts those the probe
    /// finds a record of. After a run the broker's own count stands.
    pub fn on_inventory<'a>(&mut self, programs: impl IntoIterator<Item = &'a ProgramId>) {
        let mut all = 0u32;
        let mut recorded = 0u32;
        for id in programs {
            all = all.saturating_add(1);
            if (self.probe)(id) {
                recorded = recorded.saturating_add(1);
            }
        }
        self.probed = Some((recorded, all));
    }

    /// "Record now": the broker first. It also deals with the one-time bar.
    pub fn record_now(&mut self) -> Vec<RecordsCall> {
        self.bar_seen = true;
        if self.phase != RecordsPhase::Idle {
            return vec![];
        }
        self.phase = RecordsPhase::Starting;
        self.step = None;
        self.notice = None;
        vec![RecordsCall::Launch]
    }

    /// The broker's start. With a started one the UI holds the link for the card.
    pub fn on_launch(&mut self, launch: BrokerLaunch) -> Vec<RecordsCall> {
        if self.phase != RecordsPhase::Starting {
            return vec![];
        }
        if launch.started {
            self.phase = RecordsPhase::Recording;
            self.failed.clear();
            self.warnings.clear();
            return vec![RecordsCall::Refresh];
        }
        self.phase = RecordsPhase::Idle;
        self.notice = Some(if launch.cancelled {
            let message = if launch.declined_explanation {
                text::NOT_NOW_MESSAGE.to_owned()
            } else if launch.message.trim().is_empty() {
                text::PROMPT_CANCELLED_MESSAGE.to_owned()
            } else {
                launch.message
            };
            InfoBar::new(
                Severity::Informational,
                text::NOT_RECORDED_TITLE,
                message,
                true,
            )
        } else {
            InfoBar::new(
                Severity::Error,
                text::CANNOT_START_TITLE,
                launch.message,
                true,
            )
        });
        vec![]
    }

    /// A `refresh.progress` of the run.
    pub fn on_progress(&mut self, progress: &Progress) {
        if self.phase == RecordsPhase::Recording {
            self.step = Some(Step {
                phase: progress.phase.clone(),
                done: progress.done,
                total: progress.total,
            });
        }
    }

    /// Cancel: the broker's `$/cancel`. What it recorded before stays recorded.
    pub fn cancel(&mut self) -> Vec<RecordsCall> {
        if self.phase != RecordsPhase::Recording {
            return vec![];
        }
        self.phase = RecordsPhase::Stopping;
        vec![RecordsCall::Cancel]
    }

    /// The answer of `fingerprints.refresh`.
    pub fn on_refreshed(&mut self, result: Result<RefreshResult, CallError>) -> Vec<RecordsCall> {
        if !matches!(self.phase, RecordsPhase::Recording | RecordsPhase::Stopping) {
            return vec![];
        }
        self.step = None;
        match result {
            Ok(r) if r.cancelled => {
                self.failed = r.failed;
                self.warnings = r.warnings;
                self.notice = Some(stopped_bar());
                self.read_state()
            }
            Ok(r) => {
                let severity = if r.failed.is_empty() && r.warnings.is_empty() {
                    Severity::Success
                } else {
                    Severity::Warning
                };
                self.notice = Some(InfoBar::new(
                    severity,
                    text::recorded_title(r.recorded),
                    text::recorded_message(r.unchanged, r.failed.len(), r.removed),
                    true,
                ));
                self.failed = r.failed;
                self.warnings = r.warnings;
                self.read_state()
            }
            Err(CallError::Cancelled) => {
                self.notice = Some(stopped_bar());
                self.read_state()
            }
            Err(e) => self.fail(e),
        }
    }

    /// The answer of `fingerprints.state`: the card's line from then on.
    pub fn on_state(&mut self, result: Result<FingerprintState, CallError>) -> Vec<RecordsCall> {
        if self.phase != RecordsPhase::Reading {
            return vec![];
        }
        self.phase = RecordsPhase::Idle;
        match result {
            Ok(state) => {
                self.state = Some(state);
                vec![RecordsCall::CloseBroker]
            }
            // The link is gone: nothing to close.
            Err(CallError::Link { .. }) => vec![],
            // A count that failed keeps the line it had; the bar of the run stays.
            Err(_) => vec![RecordsCall::CloseBroker],
        }
    }

    /// The card's broker link ended (or was taken for another page) during a run.
    pub fn on_broker_ended(&mut self) {
        if matches!(
            self.phase,
            RecordsPhase::Recording | RecordsPhase::Stopping | RecordsPhase::Reading
        ) {
            self.phase = RecordsPhase::Idle;
            self.step = None;
            self.notice = Some(InfoBar::new(
                Severity::Error,
                text::ENDED_TITLE,
                text::ENDED_TAIL.trim_start(),
                true,
            ));
        }
    }

    // ---- internals --------------------------------------------------------------------------

    fn read_state(&mut self) -> Vec<RecordsCall> {
        self.phase = RecordsPhase::Reading;
        vec![RecordsCall::State]
    }

    fn fail(&mut self, error: CallError) -> Vec<RecordsCall> {
        self.phase = RecordsPhase::Idle;
        if let Some(words) = not_available(&error) {
            self.unavailable = Some(words.clone());
            self.notice = Some(InfoBar::new(
                Severity::Informational,
                text::NOT_AVAILABLE_TITLE,
                words,
                true,
            ));
            return vec![RecordsCall::CloseBroker];
        }
        match error {
            CallError::Link { message, .. } => {
                self.notice = Some(InfoBar::new(
                    Severity::Error,
                    text::ENDED_TITLE,
                    format!("{message}{}", text::ENDED_TAIL),
                    true,
                ));
                vec![]
            }
            other => {
                self.notice = Some(InfoBar::new(
                    Severity::Error,
                    text::FAILED_TITLE,
                    other.message().to_owned(),
                    true,
                ));
                vec![RecordsCall::CloseBroker]
            }
        }
    }
}

fn stopped_bar() -> InfoBar<RecordsAction> {
    InfoBar::new(
        Severity::Informational,
        text::STOPPED_TITLE,
        text::STOPPED_MESSAGE,
        true,
    )
}

/// The broker's words when it answered that recording is not available yet in this version.
fn not_available(e: &CallError) -> Option<String> {
    if e.kind() != Some("runtime") {
        return None;
    }
    let words = match e.data() {
        Some(ErrorData::Runtime { message, .. }) if !message.trim().is_empty() => message.as_str(),
        _ => e.message(),
    };
    words.contains(NOT_AVAILABLE_YET).then(|| words.to_owned())
}

/// The Leftovers page's bar for a scan from Purge's record of a program removed outside it
/// (F3), by the mode of the scan the page shows: "Removed outside Purge. This list comes from …".
/// `None` for any other scan.
pub fn external_bar<A>(mode: Option<ScanMode>) -> Option<InfoBar<A>> {
    // The wire has no date of the record a scan came from yet; the bar says it without one.
    (mode == Some(ScanMode::External)).then(|| {
        InfoBar::new(
            Severity::Informational,
            leftovers_text::BAR_EXTERNAL_TITLE,
            leftovers_text::bar_external_text(None),
            true,
        )
    })
}

#[cfg(test)]
mod tests;
