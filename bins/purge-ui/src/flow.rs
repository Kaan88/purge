//! The uninstall flow's window state (UI-FLOW): the Uninstall page (`purge_ui_model::pipeline`'s
//! [`UninstallPage`]), the Leftovers page ([`LeftoversModel`]), the confirm dialog the pipeline
//! asks for, and the first-elevation explanation every broker launch goes through.
//!
//! The models decide; this holds them, the requests they made that `link` has still to send
//! ([`Flow::out`], [`Flow::lout`]), and what is open over the page. The actions the screens'
//! controls stand for are the `Model::flow_*` methods at the end, so `app` only maps an id to one.

use std::cell::Cell;
use std::collections::VecDeque;
use std::time::Instant;

use purge_rpc::methods::{FolderPath, ScanId};
use purge_rpc::methods::{ItemKind, RestorePoint};
use purge_ui_model::leftovers::{
    ItemLabel, LeftoversAction, LeftoversCall, LeftoversModel, LeftoversOptions,
};
use purge_ui_model::pipeline::force::ForceProgramIntent;
use purge_ui_model::pipeline::page::{BarAction, BarClose, ConfirmButton, ConfirmDialog};
use purge_ui_model::pipeline::{
    ForceDialog, ForcedRemoval, PageRequest, UninstallConfirmation, UninstallPage, UninstallTarget,
};
use purge_ui_model::registry_label::RegistryLabel;

use crate::link::Owner;
use crate::model::{Dest, Mode, Model, Page};
use crate::screens::ARM_DELAY;
use purge_ui_model::programs::{ProgramCommand, ProgramsRequest};

/// When a dialog was first drawn, kept with the dialog itself (review N5): a dialog made anew (a
/// confirmation that replaces the one open) starts unopened, and one never drawn is never armed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opened(Cell<Option<Instant>>);

impl Opened {
    /// The dialog is drawn at `now`: the time it was first drawn.
    pub fn drawn(&self, now: Instant) -> Instant {
        let at = self.0.get().unwrap_or(now);
        self.0.set(Some(at));
        at
    }

    /// The dialog is not shown (another covers it): it waits its delay again when it is.
    pub fn reset(&self) {
        self.0.set(None);
    }

    /// Whether [`ARM_DELAY`] has passed at `now` since the dialog was first drawn; never for a
    /// dialog not drawn yet.
    pub fn armed(&self, now: Instant) -> bool {
        self.0
            .get()
            .is_some_and(|at| now.saturating_duration_since(at) >= ARM_DELAY)
    }
}

/// The confirm dialog while it is open: the model's content and its controls' positions.
#[derive(Debug, Clone)]
pub struct Confirm {
    pub dialog: ConfirmDialog,
    pub quiet_on: bool,
    pub restore_point: RestorePoint,
    /// When it was first drawn: its Uninstall waits [`ARM_DELAY`] after that.
    pub opened: Opened,
}

impl Confirm {
    pub fn new(confirmation: UninstallConfirmation) -> Confirm {
        let dialog = ConfirmDialog::new(confirmation);
        Confirm {
            quiet_on: dialog.quiet_on,
            restore_point: dialog.restore_point,
            dialog,
            opened: Opened::default(),
        }
    }

    /// The command line the dialog shows for the switch's position now.
    pub fn command(&self) -> &str {
        self.dialog.command_for(self.quiet_on)
    }
}

/// The first-elevation explanation (the port of `Shell/ElevationPrompts.cs`): shown before the
/// first Windows prompt of this run, whichever page asks for the broker. The pages that ask while
/// it is open wait their turn; the answer of each goes back to it through `link`.
#[derive(Debug, Default)]
pub struct Elevation {
    /// Shown and answered with Continue in this run (as the WinUI app kept it).
    pub explained: bool,
    /// The pages waiting for it, the shown one first, each with whether its launch only reads
    /// (the WinUI `LaunchIsReadOnly`: History's reads, never its restore or rollback).
    pub asking: VecDeque<(Owner, bool)>,
    /// The answers `link` has still to act on: Continue (true) or "Not now".
    pub answers: Vec<(Owner, bool)>,
}

impl Elevation {
    /// `owner` asks for the broker, for a launch that only reads (`read_only`) or not: true when
    /// it may launch now (explained already). A page that asks again while it waits keeps the
    /// words of a change once any of its asks was one.
    pub fn ask(&mut self, owner: Owner, read_only: bool) -> bool {
        if self.explained {
            return true;
        }
        match self.asking.iter_mut().find(|(o, _)| *o == owner) {
            Some((_, ro)) => *ro &= read_only,
            None => self.asking.push_back((owner, read_only)),
        }
        false
    }

    /// The page the dialog is open for.
    pub fn showing(&self) -> Option<Owner> {
        self.asking.front().map(|(o, _)| *o)
    }

    /// Whether the launch the dialog is open for only reads: its second paragraph says so.
    pub fn showing_read_only(&self) -> bool {
        self.asking.front().is_some_and(|(_, ro)| *ro)
    }

    /// The dialog's answer. After a Continue, the pages still waiting go on too: the explanation
    /// has been read.
    pub fn answer(&mut self, go: bool) {
        let Some((owner, _)) = self.asking.pop_front() else {
            return;
        };
        self.answers.push((owner, go));
        if go {
            self.explained = true;
            self.answers
                .extend(self.asking.drain(..).map(|(o, _)| (o, true)));
        }
    }
}

/// The question before one page's launch ends the broker session another page still holds work
/// in (S1). The hub holds one session where the WinUI app gave each page its own broker, so
/// the user decides: "End it" closes the holder's session and the launch goes on; "Not now"
/// leaves it and the asking page says the administrator part is in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Takeover {
    /// The page that asked for the broker.
    pub asking: Owner,
    /// The page whose session would end.
    pub holder: Owner,
    /// What the holder would lose, in a sentence.
    pub what: String,
    /// When it was first drawn: its "End it" waits [`ARM_DELAY`] after that.
    pub opened: Opened,
}

/// The two pages of the flow and what lies over them.
pub struct Flow {
    pub page: UninstallPage,
    /// The Uninstall page's requests `link` has still to send.
    pub out: Vec<PageRequest>,
    pub confirm: Option<Confirm>,
    /// The pipeline bars the user closed ([`BarClose::Hide`]), by title, until the page is
    /// left.
    pub hidden: Vec<String>,
    pub leftovers: LeftoversModel,
    /// The Leftovers page's calls `link` has still to send.
    pub lout: Vec<LeftoversCall>,
    /// The Leftovers bars the user closed, by title and message.
    pub closed_bars: Vec<(String, String)>,
    pub elevation: Elevation,
    /// The question before a launch ends another page's work, while it is open.
    pub takeover: Option<Takeover>,
    /// Its answer, which `link` has still to act on: "End it" (true) or "Not now".
    pub takeover_answer: Option<(Takeover, bool)>,
    /// The force-remove dialog (M4 F1, F2), while it is open.
    pub force: Option<ForceDialog>,
    /// The forced removal whose scan the Leftovers page shows, if it shows one: its bars say so,
    /// and a folder's re-scan goes out as a folder scan (`link::flow`).
    pub forced_shown: Option<ForcedShown>,
    /// M5-UI: the scan the pipeline handed over and how the watch of its uninstaller went; the
    /// Leftovers page warns while it shows that scan and the watch was incomplete.
    pub watch_shown: Option<(ScanId, purge_model::TraceSummary)>,
    /// True while the Uninstall page is showing a stored-fingerprint scan from the removed-program
    /// check (`Owner::Removed` -> `link::flow::show_stored`) rather than a run of `page`.
    pub external_shown: bool,
}

/// A forced removal's scan on the Leftovers page (M4 F1, F2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForcedShown {
    /// The scan the page was given.
    pub scan_id: ScanId,
    /// What was removed.
    pub removal: ForcedRemoval,
    /// The program's name (or the folder's).
    pub name: String,
}

impl ForcedShown {
    /// The folder, for a folder's forced removal.
    pub fn folder(&self) -> Option<&FolderPath> {
        match &self.removal {
            ForcedRemoval::Folder(path) => Some(path),
            ForcedRemoval::Program { .. } => None,
        }
    }
}

/// `RegistryLabel` as the Leftovers model's describer (registry rows in words).
fn describe(path: &str, kind: ItemKind, sid: Option<&str>) -> Option<ItemLabel> {
    RegistryLabel::describe(path, kind, sid).map(|l| ItemLabel {
        title: l.title,
        location: l.location,
    })
}

impl Flow {
    pub fn new() -> Flow {
        Flow {
            page: UninstallPage::new(),
            out: Vec::new(),
            confirm: None,
            hidden: Vec::new(),
            leftovers: LeftoversModel::new(Flow::options()),
            lout: Vec::new(),
            closed_bars: Vec::new(),
            elevation: Elevation::default(),
            takeover: None,
            takeover_answer: None,
            force: None,
            forced_shown: None,
            watch_shown: None,
            external_shown: false,
        }
    }

    pub fn options() -> LeftoversOptions {
        LeftoversOptions {
            current_user_sid: None,
            can_relaunch: true,
            describe_label: Some(describe),
            // The window hands the saved rules over at start (`PurgeApp::new`).
            keep: purge_ui_model::keep::KeepList::default(),
        }
    }

    pub fn take(&mut self, requests: Vec<PageRequest>) {
        self.out.extend(requests);
    }

    pub fn ltake(&mut self, calls: Vec<LeftoversCall>) {
        self.lout.extend(calls);
    }

    /// Something is open over the page: the confirmation, the explanation or the takeover
    /// question.
    pub fn dialog_open(&self) -> bool {
        self.confirm.is_some()
            || self.elevation.showing().is_some()
            || self.takeover.is_some()
            || self.force.is_some()
    }

    /// Whether the Uninstall page is currently showing a standalone leftovers review (a
    /// stored-fingerprint scan from the removed-program check, or a scan loaded directly with no
    /// uninstall target) rather than a run of `page`.
    ///
    /// Once an external review ends (`Empty`) while an incomplete pipeline run is waiting
    /// (`target().is_some() && !ready()`), this yields back to that run so its stepper and
    /// Retry / Start over / Find leftovers bars remain reachable; a fresh process (`target().is_none()`)
    /// keeps the skipped/ended card instead of falling back to the idle card.
    pub fn showing_external(&self) -> bool {
        let empty = self.leftovers.phase() == purge_ui_model::leftovers::LeftoversPhase::Empty;
        !self.page.is_busy()
            && if self.page.target().is_none() {
                self.external_shown || !empty
            } else {
                self.external_shown && (!empty || self.page.ready())
            }
    }
}

impl Default for Flow {
    fn default() -> Self {
        Self::new()
    }
}

// ---- the actions of the controls --------------------------------------------------------------

impl Model {
    /// The confirm dialog closed with `button`.
    pub fn flow_confirm(&mut self, button: ConfirmButton) {
        let Some(c) = self.flow.confirm.take() else {
            return;
        };
        if button == ConfirmButton::Uninstall && !c.dialog.can_uninstall(c.quiet_on) {
            // The dialog says the command is not known: it stays open.
            self.flow.confirm = Some(c);
            return;
        }
        let answer = c.dialog.answer(button, c.quiet_on, c.restore_point);
        let env = self.flow_env();
        let r = self.flow.page.answer(answer, env);
        self.flow.take(r);
    }

    /// The quiet switch: the dialog's while it is open, else the page's.
    pub fn flow_quiet(&mut self) {
        if let Some(c) = &mut self.flow.confirm {
            if c.dialog.quiet_enabled {
                c.quiet_on = !c.quiet_on;
            }
            return;
        }
        let v = self.flow.page.view(self.flow_env());
        if v.quiet_enabled {
            self.flow.page.set_quiet(!v.quiet_on);
        }
    }

    /// The restore-point box (its index: Off, high-risk only, always).
    pub fn flow_restore_point(&mut self, i: usize) {
        let rp = match i {
            0 => RestorePoint::Off,
            2 => RestorePoint::Always,
            _ => RestorePoint::HighRisk,
        };
        if let Some(c) = &mut self.flow.confirm {
            c.restore_point = rp;
            return;
        }
        if self.flow.page.view(self.flow_env()).restore_enabled {
            self.flow.page.set_restore_point(rp);
        }
    }

    /// The restore-point box's index now.
    pub fn flow_restore_index(&self) -> usize {
        let rp = match &self.flow.confirm {
            Some(c) => c.restore_point,
            None if self.flow.page.is_forcing() => {
                self.flow.page.force_controller().restore_point()
            }
            None => self.flow.page.controller().restore_point(),
        };
        match rp {
            RestorePoint::Off => 0,
            RestorePoint::HighRisk => 1,
            RestorePoint::Always => 2,
        }
    }

    /// The button that does `action` on the Uninstall page's bar `bar`; nothing when that bar
    /// has no such button any more.
    pub fn flow_bar(&mut self, bar: usize, action: BarAction) {
        let env = self.flow_env();
        let bars = self.flow_bars();
        let Some(b) = bars
            .get(bar)
            .and_then(|b| b.buttons.iter().find(|b| b.action == action))
        else {
            return;
        };
        if !b.enabled {
            return;
        }
        if b.action == BarAction::ForceRemove {
            // The dialog with its tick box, for the program on the page: never a removal by itself.
            if let Some(target) = self.flow.page.target() {
                let msi = self.programs.page.row(&target.program_id).is_some_and(|r| {
                    r.entry().entry.installer_kind == purge_model::InstallerKind::Msi
                });
                let _ = self.open_force_program(target, msi, ForceProgramIntent::Remove);
            }
            return;
        }
        let p = &mut self.flow.page;
        let r = match b.action {
            BarAction::Force => p.force(env),
            BarAction::Retry => p.retry(env),
            BarAction::StartOver => p.start_over(env),
            BarAction::ShowHeld => p.show_held(env),
            BarAction::ShowHanded => p.show_handed(),
            BarAction::FindLeftovers => p.find(env),
            BarAction::ForceRemove => return,
            // UI-LEVEL: the window restarts Purge itself (`PurgeApp::restart_normally`).
            BarAction::RestartNormally => return,
        };
        if !r.is_empty() {
            self.flow.external_shown = false;
        }
        self.flow.hidden.clear();
        self.flow.take(r);
    }

    /// The close button of the Uninstall page's bar `bar`.
    pub fn flow_close_bar(&mut self, bar: usize) {
        let bars = self.flow_bars();
        let Some(b) = bars.get(bar) else { return };
        match b.close {
            BarClose::No => {}
            BarClose::Hide => self.flow.hidden.push(b.title.clone()),
            BarClose::Handed => self.flow.page.dismiss_handed(),
            BarClose::Dropped => self.flow.page.dismiss_dropped(),
        }
    }

    /// The Uninstall page's bars the user has not closed.
    pub fn flow_bars(&self) -> Vec<purge_ui_model::pipeline::page::Bar> {
        let mut bars = self.flow.page.view(self.flow_env()).bars;
        bars.retain(|b| !(b.close == BarClose::Hide && self.flow.hidden.contains(&b.title)));
        bars
    }

    /// "Uninstall next" of the Next card.
    pub fn flow_next(&mut self) {
        // What this program came to, for its Done row in the Queue card: only when this queued
        // program actually reached its own (non-external) leftovers review, never from a stale
        // external review still sitting in `leftovers` after a cancelled or failed run.
        let l = &self.flow.leftovers;
        if !self.flow.external_shown
            && self.flow.page.ready()
            && l.scan()
                .is_none_or(|scan| scan.mode != purge_model::ScanMode::External)
        {
            let note = match l.phase() {
                purge_ui_model::leftovers::LeftoversPhase::Result => {
                    l.result_title_text().to_owned()
                }
                // The move was interrupted: never "Finished" or "Nothing moved".
                purge_ui_model::leftovers::LeftoversPhase::Interrupted => {
                    purge_ui_model::pipeline::stages::REVIEW_INTERRUPTED.to_owned()
                }
                _ if l.review_skipped() => {
                    purge_ui_model::leftovers::text::SKIPPED_TITLE.to_owned()
                }
                _ => purge_ui_model::pipeline::queue::DONE_DETAIL.to_owned(),
            };
            self.flow.page.note_outcome(note);
        }
        let env = self.flow_env();
        let r = self.flow.page.uninstall_next(env);
        if !r.is_empty() {
            self.flow.external_shown = false;
        }
        self.flow.take(r);
    }

    /// "Skip" of the Next card.
    pub fn flow_skip(&mut self) {
        let r = self.flow.page.skip_next();
        self.flow.take(r);
    }

    /// "Check again" of the running card.
    pub fn flow_recheck(&mut self) {
        let env = self.flow_env();
        let r = self.flow.page.recheck(env);
        if !r.is_empty() {
            self.flow.external_shown = false;
        }
        self.flow.take(r);
    }

    /// "Stop waiting": ends the post-exit ARP grace wait early so the run checks what is left.
    pub fn flow_stop_waiting(&mut self) {
        let env = self.flow_env();
        let r = self.flow.page.stop_waiting(env);
        self.flow.take(r);
    }

    /// The first-elevation explanation's Continue (true) or "Not now".
    pub fn flow_elevation(&mut self, go: bool) {
        self.flow.elevation.answer(go);
    }

    /// The takeover question's "End it" (true) or "Not now".
    pub fn flow_takeover(&mut self, end_it: bool) {
        if let Some(t) = self.flow.takeover.take() {
            self.flow.takeover_answer = Some((t, end_it));
        }
    }

    /// A bar action of the Leftovers page.
    pub fn flow_leftovers_action(&mut self, action: LeftoversAction) {
        match action {
            LeftoversAction::ScanAgain => {
                let r = self.flow.leftovers.rescan();
                self.flow.ltake(r);
            }
            LeftoversAction::ShowHeldScan => {
                let env = self.flow_env();
                let r = self.flow.page.show_held(env);
                self.flow.take(r);
            }
            LeftoversAction::GoToUninstall => self.page = Page::Pipeline,
        }
    }

    /// The Leftovers page's bars, as it shows them now (the closed ones left out).
    pub fn flow_leftovers_bars(&self) -> Vec<purge_ui_model::info_bar::InfoBar<LeftoversAction>> {
        let held = self.flow.page.held_program();
        // The next program waiting is the Uninstall page's Next card ("Uninstall {name}", Skip),
        // drawn above the review and the receipt on this same page: no bar sends there too.
        let mut bars = self.flow.leftovers.bars(held.as_deref(), None);
        if let Some(shown) = self.forced_on_leftovers() {
            force_bars(&mut bars, shown);
        }
        // M5-UI: the watch of the uninstaller had gaps or did not run.
        if let (Some((scan_id, trace)), Some(scan)) =
            (&self.flow.watch_shown, self.flow.leftovers.scan())
            && scan.scan_id == *scan_id
            && let Some(bar) = purge_ui_model::pipeline::watch::incomplete_bar(Some(trace))
        {
            bars.push(bar);
        }
        // M4-EXT-UI: a scan from Purge's record of a program removed outside it says so.
        if self.flow.leftovers.phase() == purge_ui_model::leftovers::LeftoversPhase::Review
            && let Some(bar) =
                purge_ui_model::records::external_bar(self.flow.leftovers.scan().map(|s| s.mode))
        {
            bars.push(bar);
        }
        bars.retain(|b| {
            !(b.closable
                && self
                    .flow
                    .closed_bars
                    .iter()
                    .any(|(t, m)| *t == b.title && *m == b.message))
        });
        bars
    }

    /// The action button of the Leftovers page's bar `k`.
    pub fn flow_lbar(&mut self, k: usize) {
        if let Some(action) = self.flow_leftovers_bars().get(k).and_then(|b| b.action) {
            self.flow_leftovers_action(action);
        }
    }

    /// The close button of the Leftovers page's bar `k`: it stays closed while it says the same.
    pub fn flow_close_lbar(&mut self, k: usize) {
        if let Some(b) = self.flow_leftovers_bars().get(k).filter(|b| b.closable) {
            let seen = (b.title.clone(), b.message.clone());
            self.flow.closed_bars.push(seen);
        }
    }

    /// The page changed from `from`: the Uninstall page forgets the bars closed on it, and a scan
    /// the Uninstall page holds goes to the review once the user left the place that shows it.
    pub fn flow_left(&mut self, from: Page) {
        if from == Page::Pipeline {
            self.flow.hidden.clear();
        }
        if left_review(from, self.page) {
            let env = self.flow_env();
            let r = self.flow.page.on_leftovers_left(env);
            self.flow.take(r);
        }
    }
}

/// Whether going from `from` to `to` leaves the leftovers review. In 1.0 the review is the
/// Uninstall page's last step, so it is on screen on the whole Uninstall place (`Model::flow_env`),
/// and leaving that place is what lets a held scan go on to it (and the queue after it).
fn left_review(from: Page, to: Page) -> bool {
    from.dest() == Dest::Uninstall && to.dest() != Dest::Uninstall
}

/// The Leftovers page's bars for a forced removal the user chose (M4 F1, F2): the forced bar says
/// it was the user's choice, and a program Windows Installer still lists gets a second bar that
/// says its registration is kept.
fn force_bars(
    bars: &mut Vec<purge_ui_model::info_bar::InfoBar<LeftoversAction>>,
    shown: &ForcedShown,
) {
    use purge_ui_model::info_bar::{InfoBar, Severity};
    use purge_ui_model::leftovers::text;
    let Some(at) = bars.iter().position(|b| b.title == text::BAR_FORCED_TITLE) else {
        return;
    };
    bars[at].message = text::BAR_FORCED_CHOSEN_TEXT.to_owned();
    if shown.removal == (ForcedRemoval::Program { msi: true }) {
        bars.insert(
            at + 1,
            InfoBar::new(Severity::Warning, "", text::bar_msi_kept(&shown.name), true),
        );
    }
}

// ---- forced removal (M4 F1, F2) ----------------------------------------------------------------

/// What "Force remove…" says when nothing is picked, and while a step runs.
pub const FORCE_SELECT_FIRST: &str = "Select a program first.";

impl Model {
    /// The forced removal the Leftovers page shows now, if its scan is one.
    pub fn forced_on_leftovers(&self) -> Option<&ForcedShown> {
        let shown = self.flow.forced_shown.as_ref()?;
        let scan = self.flow.leftovers.scan()?;
        (scan.scan_id == shown.scan_id).then_some(shown)
    }

    /// "Force remove…" of the details pane: the dialog for its program. `Err` with the sentence
    /// to say when it cannot open.
    pub fn ask_force_remove(&mut self) -> Result<(), String> {
        self.ask_force_program(ForceProgramIntent::Remove)
    }

    pub fn ask_force_program(&mut self, intent: ForceProgramIntent) -> Result<(), String> {
        match &self.mode {
            Mode::Sample => match self.programs.page.force_target() {
                Some((target, msi)) if intent == ForceProgramIntent::ScanForLeftovers => {
                    self.programs.take(vec![ProgramsRequest::ForceRemove {
                        target,
                        msi,
                        intent,
                    }]);
                    Ok(())
                }
                Some((target, msi)) => self.open_force_program(target, msi, intent),
                None => Err(FORCE_SELECT_FIRST.into()),
            },
            Mode::Starting | Mode::Fallback(_) => {
                Err(self.mode.refusal().unwrap_or_default().to_owned())
            }
            Mode::Live => {
                self.programs.command(ProgramCommand::ForceRemove(intent));
                Ok(())
            }
        }
    }

    /// "Force remove a folder…": the folder dialog.
    pub fn ask_force_folder(&mut self) -> Result<(), String> {
        match &self.mode {
            Mode::Sample => self.open_force_folder(),
            Mode::Starting | Mode::Fallback(_) => {
                Err(self.mode.refusal().unwrap_or_default().to_owned())
            }
            Mode::Live => {
                self.programs.command(ProgramCommand::ForceFolder);
                Ok(())
            }
        }
    }

    /// Opens the force-remove dialog for a program (`ProgramsRequest::ForceRemove`, or the bar
    /// of an uninstall whose uninstaller cannot run).
    pub fn open_force_program(
        &mut self,
        target: UninstallTarget,
        msi: bool,
        intent: ForceProgramIntent,
    ) -> Result<(), String> {
        self.open_force(ForceDialog::program(target, msi, intent, ARM_DELAY))
    }

    /// Opens the folder dialog (`ProgramsRequest::ForceFolder`).
    pub fn open_force_folder(&mut self) -> Result<(), String> {
        self.open_force(ForceDialog::folder(ARM_DELAY))
    }

    /// The folder dialog of a forced scan with `path` in its field: the dropped-target sheet's
    /// "Review scan target…" (Programs step 3). Its box and its button wait as ever; the scan
    /// opens with nothing ticked.
    pub fn ask_force_folder_at(&mut self, path: &str) -> Result<(), String> {
        match &self.mode {
            Mode::Starting | Mode::Fallback(_) => {
                Err(self.mode.refusal().unwrap_or_default().to_owned())
            }
            Mode::Live if !self.programs.view.commands.force_enabled => Err(self
                .programs
                .view
                .commands
                .details_uninstall_tooltip
                .unwrap_or_default()
                .to_owned()),
            Mode::Sample | Mode::Live => self.open_force(ForceDialog::folder_at(path, ARM_DELAY)),
        }
    }

    fn open_force(&mut self, dialog: ForceDialog) -> Result<(), String> {
        if self.flow.page.is_busy() {
            return Err(crate::model::STILL_RUNNING.into());
        }
        if self.flow.dialog_open() {
            return Err(String::new());
        }
        self.flow.force = Some(dialog);
        Ok(())
    }

    /// The tick box of the open force-remove dialog.
    pub fn flow_force_toggle(&mut self) {
        if let Some(d) = &mut self.flow.force {
            d.toggle_understood();
        }
    }

    /// "Not now", Esc: the dialog closes and nothing starts.
    pub fn flow_force_close(&mut self) {
        self.flow.force = None;
    }

    /// The folder field's text changed: its error goes.
    pub fn flow_force_edited(&mut self) {
        if let Some(d) = &mut self.flow.force {
            d.path_edited();
        }
    }

    /// "Force remove" at `now` with the folder field's `path`: the forced removal starts on the
    /// Uninstall page. False when the dialog stays open (not ticked, not armed, or a folder that
    /// fails the first check, whose sentence is then under the field).
    pub fn flow_force_confirm(&mut self, now: Instant, path: &str) -> bool {
        let Some(d) = &mut self.flow.force else {
            return false;
        };
        let Some(target) = d.confirm(now, path) else {
            return false;
        };
        let env = self.flow_env();
        let r = self.flow.page.begin_force(target, env);
        if r.is_empty() {
            return false;
        }
        self.flow.external_shown = false;
        self.flow.force = None;
        self.flow.take(r);
        self.page = Page::Pipeline;
        true
    }

    /// The broker refused the folder (`PipelineRequest::PathRefused`): the folder dialog opens
    /// again with the path and the broker's words.
    pub fn flow_force_refused(&mut self, path: String, message: String) {
        if self.flow.dialog_open() {
            return;
        }
        self.flow.force = Some(ForceDialog::refused(path, message, ARM_DELAY));
    }

    /// Whether the open force-remove dialog is the folder one.
    pub fn force_folder_open(&self) -> bool {
        self.flow.force.as_ref().is_some_and(ForceDialog::is_folder)
    }

    /// The title of the open force-remove dialog.
    pub fn force_title(&self) -> Option<String> {
        self.flow.force.as_ref().map(ForceDialog::title)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_explanation_is_asked_once_and_its_continue_lets_the_waiting_pages_go() {
        let mut e = Elevation::default();
        assert!(!e.ask(Owner::Pipeline, false));
        assert!(!e.ask(Owner::Removed, false));
        assert!(!e.ask(Owner::Pipeline, false), "asked once");
        assert_eq!(e.showing(), Some(Owner::Pipeline));
        e.answer(true);
        assert_eq!(
            e.answers,
            vec![(Owner::Pipeline, true), (Owner::Removed, true)]
        );
        assert!(e.showing().is_none());
        assert!(e.ask(Owner::Leftovers, false), "explained: no dialog again");
    }

    #[test]
    fn not_now_answers_only_the_page_it_was_shown_for() {
        let mut e = Elevation::default();
        e.ask(Owner::Removed, false);
        e.ask(Owner::Pipeline, false);
        e.answer(false);
        assert_eq!(e.answers, vec![(Owner::Removed, false)]);
        assert_eq!(e.showing(), Some(Owner::Pipeline), "the next one is asked");
        assert!(!e.explained);
    }

    #[test]
    fn the_explanation_says_only_reads_for_a_read_and_never_for_a_change() {
        let mut e = Elevation::default();
        e.ask(Owner::History, true);
        assert!(e.showing_read_only(), "History's read");
        e.ask(Owner::History, false);
        assert!(
            !e.showing_read_only(),
            "a restore asked meanwhile: the words of a change"
        );
        let mut e = Elevation::default();
        e.ask(Owner::History, false);
        assert!(!e.showing_read_only(), "History's restore or rollback");
    }

    /// Review N5: the delay runs from the dialog's own first drawing, by the clock: one never
    /// drawn is never armed, and a covered one waits again.
    #[test]
    fn a_dialog_is_armed_only_its_delay_after_it_was_first_drawn() {
        let t0 = Instant::now();
        let opened = Opened::default();
        assert!(!opened.armed(t0 + ARM_DELAY * 10), "never drawn");
        assert_eq!(opened.drawn(t0), t0);
        assert_eq!(opened.drawn(t0 + ARM_DELAY), t0, "the first drawing counts");
        assert!(!opened.armed(t0 + ARM_DELAY / 2));
        assert!(opened.armed(t0 + ARM_DELAY));
        opened.reset();
        assert!(!opened.armed(t0 + ARM_DELAY * 2));
        let t1 = t0 + ARM_DELAY * 2;
        opened.drawn(t1);
        assert!(!opened.armed(t1 + ARM_DELAY / 2));
        assert!(opened.armed(t1 + ARM_DELAY));
    }

    /// Review round 3: the review is on screen on the whole Uninstall place, so leaving that
    /// place (from either of its pages) is what hands a held scan on; moving inside it is not.
    #[test]
    fn leaving_the_uninstall_place_leaves_the_review() {
        for from in [Page::Pipeline, Page::Leftovers] {
            for to in [
                Page::Programs,
                Page::History,
                Page::Quarantine,
                Page::Settings,
            ] {
                assert!(left_review(from, to), "{from:?} -> {to:?}");
            }
        }
        assert!(!left_review(Page::Pipeline, Page::Leftovers));
        assert!(!left_review(Page::Leftovers, Page::Pipeline));
        assert!(!left_review(Page::Programs, Page::Settings));
        assert!(!left_review(Page::History, Page::Pipeline));
    }

    #[test]
    fn registry_rows_are_described_in_words() {
        let label = describe(r"HKLM\SOFTWARE\Vendor\App", ItemKind::RegistryKey, None);
        assert!(label.is_some());
        assert!(describe(r"C:\x", ItemKind::Folder, None).is_none());
    }
}
