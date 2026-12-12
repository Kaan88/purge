//! The uninstall flow's half of the link (UI-FLOW): the Uninstall page's pipeline requests, the
//! Leftovers page's calls, the broker launches behind the first-elevation explanation, and the
//! hand-overs of the one broker session between the pages.
//!
//! - **Launches.** Every page that needs the broker asks [`Link::launch_for`]. Before the first
//!   Windows prompt of the run the explanation shows ([`crate::flow::Elevation`]); its "Not now"
//!   answers the page as a declined launch, so its bar does not claim a cancelled prompt. Nothing
//!   launches before the startup has answered, nor after the engine failed (`Mode::refusal`).
//!   With `--sample` the session is the [`SampleBroker`], with no prompt at all.
//! - **One session, several pages (UI-REVIEW1 S1).** The WinUI app gave each page its own broker;
//!   the hub holds one. A session another page holds is ended first only when that page has no
//!   work in it ([`Use`]). While that page runs a step the launch is refused with a sentence
//!   naming the page. While it holds work without running anything (a leftovers review, an
//!   uninstall that is prepared or failed with its forced cleanup still possible) the user is
//!   asked first ([`crate::flow::Takeover`]): "End it" ends that work and the launch goes on,
//!   "Not now" leaves it and the asking page says the administrator part is in use.
//! - **Hand-overs.** The pipeline's session goes to the Leftovers page with its scan
//!   (`PageRequest::ShowLeftovers { with_broker }`), as the removed-program check's does
//!   (`ProgramsRequest::OpenLeftovers`).

use std::collections::HashMap;
use std::sync::Arc;

use purge_client::{Answer, Broker, ClientError};
use purge_model::ProgramId;
use purge_rpc::methods::{
    CandidateRef, ConsentShown, LeftoversScanParams, NonEmpty, ObservedParams, PipeCall,
    ProgramParams, ProgramsParams, Progress, RunParams, RunUserParams, ScanPathParams,
    ScanSessionParams, StdioCall, WatchParams,
};
use purge_ui_model::CallError;
use purge_ui_model::broker_link::BrokerLaunch;
use purge_ui_model::leftovers::{LeftoversCall, LeftoversPhase, LeftoversRequest};
use purge_ui_model::pipeline::{
    LaunchResult, LaunchState, PageRequest, PipelineRequest, StoredScanOutcome,
};
use purge_ui_model::programs::page::BrokerUsers;

use super::{Link, Owner, Pending, failure, in_use, no_session};
use crate::flow::{Confirm, Takeover};
use crate::model::{Mode, Model, Page};
use crate::sample_broker::{Pace, SampleBroker, SampleProgram};

/// What a flow call in flight is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    Prepare,
    Route,
    Run,
    RunUser,
    StopWait,
    /// `uninstall.watch` (M5, medium route).
    Watch,
    Observed,
    /// The pipeline's own scan.
    Scan,
    /// A scan the Leftovers page asked for (a re-scan).
    LeftoversScan,
    Candidates,
    Explain(CandidateRef),
    Plan,
    Execute,
    Undo,
    RetryHeld,
}

/// What the session's holder does with it, when another page asks for the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Use {
    /// Nothing: the session may be ended for the other page.
    Idle,
    /// A step runs (a call in flight, a change applied): the other page's launch is refused.
    Busy,
    /// Work waits in it, as this sentence names it: the user is asked before it ends.
    Work(String),
}

/// What the flow last told the other pages, so each change is told once.
#[derive(Debug, Default)]
pub struct Seen {
    users: BrokerUsers,
    changing: bool,
    /// The page shown when the pump last ran: leaving the Uninstall or the Leftovers page tells
    /// the flow.
    page: Option<Page>,
    /// How fast the sample broker answers (the tests take a quicker one).
    pace: Option<Pace>,
}

impl Link {
    /// Sends what the Uninstall and Leftovers pages asked for and acts on the explanation's
    /// answers. True when anything was done.
    pub(super) fn flow_pump(&mut self, model: &mut Model) -> bool {
        let mut busy = false;
        if let Some(from) = self.flow.page.replace(model.page)
            && from != model.page
        {
            model.flow_left(from);
        }
        if let Some((t, end_it)) = model.flow.takeover_answer.take() {
            busy = true;
            self.takeover_answered(model, t, end_it);
        }
        for (owner, go) in std::mem::take(&mut model.flow.elevation.answers) {
            busy = true;
            if go {
                self.launch_now(model, owner);
            } else {
                // "Not now": no Windows prompt was shown.
                let declined = LaunchResult {
                    declined_explanation: true,
                    ..LaunchResult::of(LaunchState::Cancelled, "")
                };
                self.on_launched(model, owner, Ok(declined));
            }
        }
        for r in std::mem::take(&mut model.flow.out) {
            busy = true;
            self.page_request(model, r);
        }
        for c in std::mem::take(&mut model.flow.lout) {
            busy = true;
            self.leftovers_call(model, c);
        }
        // The Leftovers page started or ended a change: a held scan may go there now.
        let changing = model.flow.leftovers.is_changing();
        if changing != self.flow.changing {
            self.flow.changing = changing;
            let env = model.flow_env();
            let r = model.flow.page.on_leftovers_changing_changed(env);
            model.flow.take(r);
            busy = true;
        }
        // The Programs page's removed-program check waits while the broker is in use.
        let users = BrokerUsers {
            uninstall_busy: model.flow.page.is_busy(),
            leftovers_changing: changing,
        };
        if users != self.flow.users {
            self.flow.users = users;
            let r = model.programs.page.set_broker_users(users);
            model.programs.take(r);
            busy = true;
        }
        busy
    }

    // ---- launches ----------------------------------------------------------------------------

    /// `owner` needs the broker: the explanation first (once a run), then the launch.
    /// `read_only`: the launch only reads (History's reads), and the explanation says so.
    pub(super) fn launch_for(&mut self, model: &mut Model, owner: Owner, read_only: bool) {
        if let Some(refusal) = self.mode.refusal() {
            // Not started yet, or the engine failed: nothing is launched, not even the sample's.
            let message = refusal.to_owned();
            return self.refuse_launch(model, owner, message);
        }
        if self.broker.session(owner).is_some() {
            return self.on_launched(model, owner, Ok(LaunchResult::started()));
        }
        if model.flow.elevation.ask(owner, read_only) {
            self.launch_now(model, owner);
        }
    }

    fn refuse_launch(&mut self, model: &mut Model, owner: Owner, message: String) {
        self.on_launched(
            model,
            owner,
            Ok(LaunchResult::of(LaunchState::CannotStart, message)),
        );
    }

    /// What `owner` does with its session, for another page that asks for the broker.
    fn use_of(model: &Model, owner: Owner) -> Use {
        let name = |n: &str| {
            if n.is_empty() {
                "the program".to_owned()
            } else {
                n.to_owned()
            }
        };
        match owner {
            Owner::Removed if model.programs.page.check_running() => Use::Busy,
            Owner::Pipeline if model.flow.page.is_busy() => Use::Busy,
            Owner::Pipeline if model.flow.page.holds_broker_work() => {
                Use::Work(model.flow.page.work_name())
            }
            Owner::Leftovers => {
                let l = &model.flow.leftovers;
                match l.phase() {
                    LeftoversPhase::Scanning | LeftoversPhase::Waiting => Use::Busy,
                    LeftoversPhase::Review => Use::Work(format!(
                        "the leftovers review of {}",
                        name(l.program_name())
                    )),
                    _ => Use::Idle,
                }
            }
            // UI-PAGES2: a restore, recovery or purge in flight keeps the session.
            Owner::History if model.history.page.busy() => Use::Busy,
            Owner::Vault if model.quarantine.page.busy() => Use::Busy,
            // M4-EXT-UI: a recording run keeps the session until it has counted.
            Owner::Records if model.records.page.is_busy() => Use::Busy,
            _ => Use::Idle,
        }
    }

    fn launch_now(&mut self, model: &mut Model, owner: Owner) {
        // Another page's session whose link ended is dropped, and that page told.
        if let Some(dead) = self.broker.drop_dead().filter(|o| *o != owner) {
            self.flow_broker_closed(model, dead);
        }
        if let Some(other) = self.broker.holder().filter(|o| *o != owner) {
            match Self::use_of(model, other) {
                Use::Busy => {
                    let message = format!("{} Try again when it has finished.", in_use(other));
                    return self.refuse_launch(model, owner, message);
                }
                Use::Work(what) => {
                    if model.flow.takeover.is_some() {
                        // One question at a time: the second page is told plainly.
                        return self.refuse_launch(model, owner, in_use(other));
                    }
                    model.flow.takeover = Some(Takeover {
                        asking: owner,
                        holder: other,
                        what,
                        opened: Default::default(),
                    });
                    return;
                }
                Use::Idle => {
                    self.broker.close(other);
                    self.flow_broker_closed(model, other);
                }
            }
        }
        if self.mode == Mode::Sample {
            // Sample data: the made-up administrator part, no Windows prompt.
            let programs: HashMap<ProgramId, SampleProgram> = model
                .programs
                .all
                .iter()
                .map(|p| {
                    // M4: what the sample's inventory says of the entry (the window's sample rows
                    // carry no command and no folder): the broker answers `no_command` for one
                    // that registers none, and refuses a folder in its install folder. For the
                    // others it makes a command up as before.
                    let entry = purge_client::sample::sample_entry(&p.id);
                    let program = SampleProgram {
                        name: p.name.clone(),
                        location: p.location.clone(),
                        uninstall: p.uninstall.clone(),
                        quiet: p.quiet,
                        no_command: entry.as_ref().is_some_and(|e| e.uninstall_string.is_none()),
                        root: entry.and_then(|e| e.install_location).unwrap_or_default(),
                    };
                    (p.id.clone(), program)
                })
                .collect();
            let session: Arc<dyn Broker> = Arc::new(SampleBroker::new(
                self.sink.clone(),
                programs,
                self.flow.pace.unwrap_or_default(),
            ));
            self.broker.adopt(owner, session);
            return self.on_launched(model, owner, Ok(LaunchResult::started()));
        }
        if let Err(message) = self.broker.launch(owner, self.sink.clone()) {
            self.on_launched(
                model,
                owner,
                Ok(LaunchResult::of(LaunchState::CannotStart, message)),
            );
        }
    }

    /// How `owner`'s launch ended (`Err(Cancelled)`: Purge stopped it).
    pub(super) fn on_launched(
        &mut self,
        model: &mut Model,
        owner: Owner,
        answer: Result<LaunchResult, CallError>,
    ) {
        match owner {
            Owner::Removed => {
                let pr = &mut model.programs;
                let r = pr.page.on_check_launch(answer);
                pr.take(r);
            }
            Owner::Pipeline => {
                let launch =
                    answer.unwrap_or_else(|_| LaunchResult::of(LaunchState::Cancelled, ""));
                let env = model.flow_env();
                let r = model.flow.page.on_launch(launch, env);
                model.flow.take(r);
            }
            Owner::Leftovers => {
                let launch = match answer {
                    Ok(l) => match l.state {
                        LaunchState::Started => BrokerLaunch::started(),
                        LaunchState::Cancelled if l.declined_explanation => {
                            BrokerLaunch::declined()
                        }
                        LaunchState::Cancelled => BrokerLaunch::cancelled(l.message),
                        _ => BrokerLaunch::failed(l.message),
                    },
                    Err(_) => BrokerLaunch::cancelled(""),
                };
                let r = model.flow.leftovers.on_relaunch(launch);
                model.flow.ltake(r);
            }
            // UI-PAGES2: the History and Quarantine pages (link/pages2.rs).
            Owner::History | Owner::Vault | Owner::Records => {
                self.pages_launched(model, owner, answer)
            }
        }
    }

    /// The takeover question was answered: "End it" ends the holder's work and the launch goes
    /// on (asked again: the holder may have started a step meanwhile); "Not now" refuses it.
    fn takeover_answered(&mut self, model: &mut Model, t: Takeover, end_it: bool) {
        if !end_it {
            // The holder may have ended meanwhile (its broker died): then nothing is "still
            // there", and nothing stands in the way of asking again.
            let message = match self.broker.holder() {
                Some(h) if h == t.holder => format!(
                    "{} Nothing was ended: {} is still there.",
                    in_use(t.holder),
                    t.what
                ),
                // Another page took the session meanwhile (review N10): it has not ended, so
                // trying again now asks about that page's work instead.
                Some(other) => format!(
                    "Nothing was ended or started. {} Try again when it has finished.",
                    in_use(other)
                ),
                None => format!(
                    "Nothing was started. The administrator part {} used has ended \
                     meanwhile, so you can try again now.",
                    t.what
                ),
            };
            return self.refuse_launch(model, t.asking, message);
        }
        if self.broker.holder() == Some(t.holder) && Self::use_of(model, t.holder) != Use::Busy {
            self.broker.close(t.holder);
            self.flow_broker_closed(model, t.holder);
        }
        self.launch_now(model, t.asking);
    }

    /// `owner`'s broker link ended (or was ended for another page): its page holds no session
    /// from then on.
    pub(super) fn flow_broker_closed(&mut self, model: &mut Model, owner: Owner) {
        match owner {
            Owner::Leftovers => model.flow.leftovers.on_link_ended(),
            Owner::Pipeline => model.flow.page.on_broker_ended(),
            _ => {}
        }
        // UI-PAGES2.
        self.pages_broker_closed(model, owner);
    }

    // ---- the Uninstall page -------------------------------------------------------------------

    fn page_request(&mut self, model: &mut Model, request: PageRequest) {
        match request {
            PageRequest::Pipeline(p) => self.pipeline_request(model, p),
            PageRequest::ShowLeftovers {
                outcome,
                navigate,
                with_broker,
            } => {
                // A forced removal's scan: the Leftovers page's bars say so, and a folder's
                // re-scan goes out as a folder scan again (`leftovers_call`).
                model.flow.forced_shown =
                    outcome
                        .forced_removal
                        .clone()
                        .map(|removal| crate::flow::ForcedShown {
                            scan_id: outcome.scan_id,
                            removal,
                            name: outcome.target.program_name.clone(),
                        });
                // M5-UI: the watch of its uninstaller, for the Leftovers page's bar.
                model.flow.watch_shown = outcome.trace.map(|trace| (outcome.scan_id, trace));
                let request = LeftoversRequest {
                    program_id: outcome.target.program_id.clone(),
                    program_name: outcome.target.program_name.clone(),
                    session_id: outcome.session_id,
                    scan_id: outcome.scan_id,
                    mode: outcome.mode,
                    restore_point: outcome.restore_point,
                    quiet: outcome.quiet,
                    broker: (with_broker && self.broker.session(Owner::Pipeline).is_some())
                        .then_some(()),
                };
                self.show(model, request, Owner::Pipeline, navigate);
            }
            // The rail and the Leftovers page's lines read the page each time they are drawn.
            PageRequest::HeldScanChanged | PageRequest::BrokerUsersChanged => {}
            PageRequest::NavigateLeftovers => model.page = leftovers_page(),
            PageRequest::NavigatePrograms => model.page = Page::Programs,
        }
    }

    /// Shows `request` on the Leftovers page with `from`'s session, which that page holds from
    /// then on. A page that applies a change refuses it: the session ends.
    fn show(&mut self, model: &mut Model, request: LeftoversRequest, from: Owner, navigate: bool) {
        let with = request.broker.is_some();
        match model.flow.leftovers.try_show(request) {
            Ok(shown) => {
                model.flow.external_shown = from == Owner::Removed;
                if from == Owner::Removed {
                    model.flow.forced_shown = None;
                    model.flow.watch_shown = None;
                }
                // M4 F7: each scan starts with the setting's weak matches; the page's own button
                // changes them from there, and showing them ticks nothing.
                model.flow.leftovers.set_show_weak(model.prefs.show_weak);
                // `with` means `from` holds the session (the requests check it), so the page
                // holds none of its own: the hub keeps one session.
                if with {
                    self.broker.hand_over(from, Owner::Leftovers);
                } else {
                    // The page is offline now: a session it still held idles for nothing.
                    self.broker.close(Owner::Leftovers);
                }
                model.flow.closed_bars.clear();
                model.flow.ltake(shown.calls);
                if navigate {
                    model.page = leftovers_page();
                }
            }
            // Refused while a change runs: `from`'s session ends, and its page is told.
            Err(_) => {
                self.broker.close(from);
                self.flow_broker_closed(model, from);
            }
        }
    }

    /// The removed-program check's scan, with its session.
    pub(super) fn show_stored(&mut self, model: &mut Model, outcome: StoredScanOutcome) {
        let program_name = if outcome.program_name.is_empty() {
            outcome.scan.app_name.unwrap_or_default()
        } else {
            outcome.program_name
        };
        let request = LeftoversRequest {
            program_id: outcome.program_id,
            program_name,
            session_id: None,
            scan_id: outcome.scan.scan_id,
            mode: outcome.scan.mode,
            // No box to change it in: the setting can only add a restore point here.
            restore_point: model
                .prefs
                .start_values(model.sample())
                .restore_point_without_box(),
            quiet: false,
            broker: self.broker.session(Owner::Removed).is_some().then_some(()),
        };
        self.show(model, request, Owner::Removed, true);
    }

    fn broker_call(&mut self, owner: Owner, call: PipeCall, what: Call) -> bool {
        let Some(session) = self.broker.session(owner).cloned() else {
            return false;
        };
        let id = session.request(call);
        self.pending.insert(id, Pending::Flow(what));
        true
    }

    fn pipeline_request(&mut self, model: &mut Model, request: PipelineRequest) {
        let env = model.flow_env();
        let page = &mut model.flow.page;
        let r = match request {
            PipelineRequest::Launch => return self.launch_for(model, Owner::Pipeline, false),
            PipelineRequest::Prepare { program_id } => {
                let Some(program_ids) = NonEmpty::new(vec![program_id]) else {
                    return;
                };
                let call = PipeCall::UninstallPrepare(ProgramsParams { program_ids });
                if self.broker_call(Owner::Pipeline, call, Call::Prepare) {
                    return;
                }
                page.on_prepare(Err(no_session()), env)
            }
            PipelineRequest::Route { program_id } => {
                let call = StdioCall::UninstallRoute(ProgramParams { program_id });
                if self.engine_call(call, Pending::Flow(Call::Route)).is_some() {
                    return;
                }
                page.on_route(Err(no_engine()), env)
            }
            PipelineRequest::Confirm(c) => {
                model.flow.confirm = Some(Confirm::new(c));
                return;
            }
            PipelineRequest::Run {
                session_id,
                quiet,
                restore_point,
                watch,
            } => {
                let call = PipeCall::UninstallRun(RunParams {
                    session_id,
                    quiet,
                    restore_point: Some(restore_point),
                    watch,
                });
                if self.broker_call(Owner::Pipeline, call, Call::Run) {
                    return;
                }
                page.on_run(Err(no_session()), env)
            }
            PipelineRequest::Watch { session_id } => {
                let call = PipeCall::UninstallWatch(WatchParams { session_id });
                if self.broker_call(Owner::Pipeline, call, Call::Watch) {
                    return;
                }
                page.on_watch(Err(no_session()), env)
            }
            PipelineRequest::RunUser { program_id, quiet } => {
                // The broker observes the run afterwards (design 3.2): without its session the
                // run never starts.
                if self.broker.session(Owner::Pipeline).is_none() {
                    let r = page.on_run_user_without_broker(env);
                    model.flow.take(r);
                    return;
                }
                let call = StdioCall::UninstallRunUser(RunUserParams { program_id, quiet });
                if self
                    .engine_call(call, Pending::Flow(Call::RunUser))
                    .is_some()
                {
                    return;
                }
                page.on_run_user(Err(no_engine()), env)
            }
            PipelineRequest::StopWait { route } => {
                match route {
                    purge_rpc::methods::Route::Broker => {
                        if !self.broker_call(
                            Owner::Pipeline,
                            PipeCall::UninstallStopWait(purge_rpc::methods::NoParams {}),
                            Call::StopWait,
                        ) {
                            page.on_stop_wait(Err(no_session()));
                        }
                    }
                    purge_rpc::methods::Route::Medium => {
                        if self
                            .engine_call(
                                StdioCall::UninstallStopWait(purge_rpc::methods::NoParams {}),
                                Pending::Flow(Call::StopWait),
                            )
                            .is_none()
                        {
                            page.on_stop_wait(Err(no_engine()));
                        }
                    }
                }
                return;
            }
            PipelineRequest::Observed {
                session_id,
                outcome,
            } => {
                let call = PipeCall::UninstallObserved(ObservedParams {
                    session_id,
                    outcome,
                });
                if self.broker_call(Owner::Pipeline, call, Call::Observed) {
                    return;
                }
                page.on_observed(Err(no_session()), env)
            }
            PipelineRequest::Scan { session_id, forced } => {
                let call =
                    PipeCall::LeftoversScan(LeftoversScanParams::Session(ScanSessionParams {
                        session_id,
                        forced,
                        other_profiles: model.prefs.scan_other_profiles(),
                    }));
                if self.broker_call(Owner::Pipeline, call, Call::Scan) {
                    return;
                }
                page.on_scan(Err(no_session()), env)
            }
            // M4 F2: a folder's forced removal. The broker checks the folder before it reads it.
            PipelineRequest::ScanPath { path } => {
                let call = PipeCall::LeftoversScan(LeftoversScanParams::Path(ScanPathParams {
                    path,
                    other_profiles: model.prefs.scan_other_profiles(),
                }));
                if self.broker_call(Owner::Pipeline, call, Call::Scan) {
                    return;
                }
                page.on_scan(Err(no_session()), env)
            }
            PipelineRequest::PathRefused { path, message } => {
                model.flow_force_refused(path, message);
                return;
            }
            PipelineRequest::UninstallerState { program_id, state } => {
                let pr = &mut model.programs;
                pr.page.on_uninstaller_state(&program_id, state);
                pr.sync();
                return;
            }
            PipelineRequest::CloseBroker => {
                self.broker.close(Owner::Pipeline);
                return;
            }
            // The page shows the bar; the window has nothing to undo.
            PipelineRequest::AdminPromptCancelled { .. } => return,
            PipelineRequest::RunEnded {
                target,
                removed,
                pending_reboot,
            } => {
                let pr = &mut model.programs;
                if pending_reboot && !removed {
                    pr.page.mark_pending_reboot(&target.program_id);
                    pr.sync();
                }
                if self.mode == Mode::Live {
                    let r = pr.page.on_uninstall_run_ended(&target.program_id, removed);
                    pr.take(r);
                } else if removed
                    && !pending_reboot
                    && let Some(at) = pr.index_of(&target.program_id)
                {
                    // The sample engine keeps its list: the row is marked removed as the real
                    // list would drop it.
                    pr.pretend_removed(at);
                }
                return;
            }
            // The page hands a completed scan over itself (`ShowLeftovers`).
            PipelineRequest::Completed(_) => return,
        };
        model.flow.take(r);
    }

    // ---- the Leftovers page -------------------------------------------------------------------

    fn leftovers_call(&mut self, model: &mut Model, call: LeftoversCall) {
        // A folder's forced removal has no program id: the page holds a placeholder, and its
        // re-scan by that id is the folder's scan again (M4 F2). The placeholder never goes out.
        let folder = model
            .forced_on_leftovers()
            .and_then(|f| f.folder().cloned());
        let other_profiles = model.prefs.scan_other_profiles();
        let l = &mut model.flow.leftovers;
        let (pipe, what) = match call {
            LeftoversCall::Scan(LeftoversScanParams::Stored(p))
                if p.program_id == purge_ui_model::pipeline::force::folder_placeholder() =>
            {
                let Some(path) = folder else {
                    let r = l.on_scan(Err(CallError::Other(
                        "This folder's scan can no longer be repeated here.".into(),
                    )));
                    model.flow.ltake(r);
                    return;
                };
                let params = LeftoversScanParams::Path(ScanPathParams {
                    path,
                    other_profiles,
                });
                (PipeCall::LeftoversScan(params), Call::LeftoversScan)
            }
            LeftoversCall::Scan(mut p) => {
                // A re-scan asks as the first scan did.
                match &mut p {
                    LeftoversScanParams::Session(s) => s.other_profiles = other_profiles,
                    LeftoversScanParams::Stored(s) => s.other_profiles = other_profiles,
                    LeftoversScanParams::Path(s) => s.other_profiles = other_profiles,
                }
                (PipeCall::LeftoversScan(p), Call::LeftoversScan)
            }
            LeftoversCall::Candidates(p) => (PipeCall::ScanCandidates(p), Call::Candidates),
            LeftoversCall::Explain(p) => {
                let id = p.candidate_id;
                (PipeCall::CandidateExplain(p), Call::Explain(id))
            }
            LeftoversCall::CreatePlan(p) => (PipeCall::PlanCreate(p), Call::Plan),
            LeftoversCall::Execute(p) => (PipeCall::PlanExecute(p), Call::Execute),
            LeftoversCall::Undo(p) => (PipeCall::UndoRun(p), Call::Undo),
            LeftoversCall::RetryHeld(p) => (PipeCall::JournalRetryHeld(p), Call::RetryHeld),
            LeftoversCall::AllowForeground => {
                if let Some(s) = self.broker.session(Owner::Leftovers) {
                    s.allow_foreground();
                }
                return;
            }
            LeftoversCall::Relaunch => {
                l.set_broker_live(false);
                // The model asks only when its link is unusable (ended, closing or refused) and
                // nothing of its own is in flight: let the old session go, so the launch starts a
                // new broker instead of answering "started" with the closing one (Fable S1).
                self.broker.close(Owner::Leftovers);
                return self.launch_for(model, Owner::Leftovers, false);
            }
            LeftoversCall::OpenHistory => {
                if let Some(result) = l.result() {
                    let session = result.session.clone();
                    model.history.page.select_when_loaded(&session);
                    model.history.open_cleanup = Some(session);
                }
                model.page = Page::History;
                return;
            }
        };
        if !self.broker_call(Owner::Leftovers, pipe, what) {
            // Never sent: the page says the link has ended, never "moved".
            self.flow_reply(
                model,
                what,
                Err(ClientError::Link {
                    reason: "The administrator part is not running.".into(),
                    not_sent: true,
                }),
            );
        }
    }

    // ---- answers ------------------------------------------------------------------------------

    pub(super) fn flow_reply(
        &mut self,
        model: &mut Model,
        what: Call,
        result: Result<Answer, ClientError>,
    ) {
        let env = model.flow_env();
        let page = &mut model.flow.page;
        let l = &mut model.flow.leftovers;
        match (what, result) {
            (Call::Prepare, Ok(Answer::Prepare(p))) => {
                let r = page.on_prepare(Ok(p), env);
                model.flow.take(r);
            }
            (Call::Prepare, r) => {
                let r = page.on_prepare(Err(failure(r)), env);
                model.flow.take(r);
            }
            (Call::Route, Ok(Answer::Route(p))) => {
                let r = page.on_route(Ok(p), env);
                model.flow.take(r);
            }
            (Call::Route, r) => {
                let r = page.on_route(Err(failure(r)), env);
                model.flow.take(r);
            }
            (Call::Run, Ok(Answer::Run(p))) => {
                let r = page.on_run(Ok(p), env);
                model.flow.take(r);
            }
            (Call::Run, r) => {
                let r = page.on_run(Err(failure(r)), env);
                model.flow.take(r);
            }
            (Call::RunUser, Ok(Answer::RunUser(p))) => {
                let r = page.on_run_user(Ok(p), env);
                model.flow.take(r);
            }
            (Call::RunUser, r) => {
                let r = page.on_run_user(Err(failure(r)), env);
                model.flow.take(r);
            }
            (Call::StopWait, Ok(Answer::StopWait(r))) => page.on_stop_wait(Ok(r)),
            (Call::StopWait, r) => page.on_stop_wait(Err(failure(r))),
            (Call::Watch, Ok(Answer::Watch(p))) => {
                let r = page.on_watch(Ok(p), env);
                model.flow.take(r);
            }
            (Call::Watch, r) => {
                let r = page.on_watch(Err(failure(r)), env);
                model.flow.take(r);
            }
            (Call::Observed, Ok(Answer::Observed(p))) => {
                let r = page.on_observed(Ok(p), env);
                model.flow.take(r);
            }
            (Call::Observed, r) => {
                let r = page.on_observed(Err(failure(r)), env);
                model.flow.take(r);
            }
            (Call::Scan, Ok(Answer::Scan(p))) => {
                let r = page.on_scan(Ok(p), env);
                model.flow.take(r);
            }
            (Call::Scan, r) => {
                let r = page.on_scan(Err(failure(r)), env);
                model.flow.take(r);
            }
            (Call::LeftoversScan, r) => {
                let answer = match r {
                    Ok(Answer::Scan(s)) => Ok(s),
                    r => Err(failure(r)),
                };
                // A forced removal's re-scan is still that forced removal.
                if let Ok(s) = &answer
                    && model.forced_on_leftovers().is_some()
                    && let Some(shown) = &mut model.flow.forced_shown
                {
                    shown.scan_id = s.scan_id;
                }
                let r = model.flow.leftovers.on_scan(answer);
                model.flow.ltake(r);
            }
            (Call::Candidates, r) => {
                let r = l.on_candidates(match r {
                    Ok(Answer::Candidates(c)) => Ok(c),
                    r => Err(failure(r)),
                });
                model.flow.ltake(r);
            }
            (Call::Explain(id), r) => l.on_explain(
                &id,
                match r {
                    Ok(Answer::Explanation(e)) => Ok(e),
                    r => Err(failure(r)),
                },
            ),
            (Call::Plan, r) => {
                let r = l.on_plan_created(match r {
                    Ok(Answer::Plan(p)) => Ok(p),
                    r => Err(failure(r)),
                });
                model.flow.ltake(r);
            }
            (Call::Execute, r) => l.on_executed(match r {
                Ok(Answer::Exec(e)) => Ok(e),
                r => Err(failure(r)),
            }),
            (Call::Undo, r) => {
                let r = l.on_undone(match r {
                    Ok(Answer::Undo(u)) => Ok(u),
                    r => Err(failure(r)),
                });
                model.flow.ltake(r);
            }
            (Call::RetryHeld, r) => {
                let r = l.on_retried(match r {
                    Ok(Answer::Outcome(o)) => Ok(o),
                    r => Err(failure(r)),
                });
                model.flow.ltake(r);
            }
        }
    }

    pub(super) fn flow_progress(&mut self, model: &mut Model, what: Call, progress: &Progress) {
        match what {
            Call::Prepare | Call::Run | Call::RunUser | Call::Scan => {
                model.flow.page.on_progress(progress)
            }
            Call::LeftoversScan | Call::Execute | Call::Undo => {
                let r = model.flow.leftovers.on_progress(progress);
                model.flow.ltake(r);
            }
            _ => {}
        }
    }

    pub(super) fn flow_consent(&mut self, model: &mut Model, what: Call, shown: &ConsentShown) {
        match what {
            Call::Run => model.flow.page.on_consent_shown(&shown.code.to_string()),
            Call::Execute | Call::Undo | Call::RetryHeld => {
                model.flow.leftovers.on_consent_shown(shown)
            }
            _ => {}
        }
    }
}

/// Where the leftovers review is drawn: the Uninstall page's last step (`ui::Look::flow`).
fn leftovers_page() -> Page {
    Page::Pipeline
}

fn no_engine() -> CallError {
    CallError::link("Purge's engine is not running.", true)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use mdshared_ui::keys::Mods;
    use purge_rpc::methods::RestorePoint;
    use purge_ui_model::leftovers::LeftoversPhase;
    use purge_ui_model::pipeline::page::ConfirmButton;

    use super::*;
    use crate::link::Source;
    use crate::model::tests::sample_programs;
    use crate::prefs::Prefs;

    /// Pumps until `done`, for at most 10 s.
    fn until(link: &mut Link, model: &mut Model, what: &str, done: impl Fn(&Model) -> bool) {
        let t0 = Instant::now();
        while !done(model) {
            assert!(t0.elapsed() < Duration::from_secs(10), "waited for {what}");
            link.pump(model);
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// The sample started, with the made-up broker answering at once, and `name` selected.
    fn started(name: &str) -> (Link, Model) {
        let mut link = Link::new(|| {});
        link.flow.pace = Some(Pace {
            step: Duration::from_millis(5),
            prompt: Duration::from_millis(10),
        });
        let mut model = Model::new(Prefs::default(), sample_programs(), true);
        model.programs = crate::model::Programs::new(crate::model::tests::clock(), |_| false);
        link.start(&Source::Sample { bench_rows: 0 });
        until(&mut link, &mut model, "the sample list", |m| {
            m.programs.loaded
        });
        model.programs.set_query(name);
        model.programs.click(0, Mods::default());
        (link, model)
    }

    #[test]
    fn the_sample_walks_from_the_explanation_to_put_back_all() {
        let (mut link, mut model) = started("firefox");
        assert!(model.ask_uninstall(false).is_ok());
        until(&mut link, &mut model, "the explanation", |m| {
            m.flow.elevation.showing() == Some(Owner::Pipeline)
        });
        assert!(
            model.flow.confirm.is_none(),
            "nothing is read before Continue"
        );
        model.flow_elevation(true);
        until(&mut link, &mut model, "the confirmation", |m| {
            m.flow.confirm.is_some()
        });

        // The dialog's command follows its quiet switch (the WinUI dialog kept the quiet one).
        let c = model.flow.confirm.as_ref().unwrap();
        assert!(c.dialog.quiet_enabled && c.quiet_on);
        let quiet = c.command().to_owned();
        assert!(quiet.ends_with(" /S"), "{quiet}");
        model.flow_quiet();
        let c = model.flow.confirm.as_ref().unwrap();
        assert!(!c.quiet_on);
        assert_eq!(format!("{} /S", c.command()), quiet);
        model.flow_quiet();

        model.flow_confirm(ConfirmButton::Uninstall);
        until(&mut link, &mut model, "the review", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Review
        });
        assert!(!model.flow.page.is_busy());
        let ticked = model.flow.leftovers.selected_count();
        assert!(ticked > 0);
        let r = model.flow.leftovers.click_move();
        model.flow.ltake(r);
        until(&mut link, &mut model, "the holder choice", |m| {
            m.flow.leftovers.locker_offers().is_some()
        });
        let offer = &model.flow.leftovers.locker_offers().unwrap()[0];
        assert_eq!(offer.locker.name, crate::sample_broker::SAMPLE_HOLDER);
        let held = crate::sample_broker::HELD_SAMPLE_ITEM.parse().unwrap();
        assert_eq!(
            model.flow.leftovers.item(&held).unwrap().kind,
            purge_rpc::methods::ItemKind::File
        );
        let r = model.flow.leftovers.choose_lockers(false);
        model.flow.ltake(r);
        until(&mut link, &mut model, "the result", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Result
        });
        let result = model.flow.leftovers.result().unwrap();
        assert_eq!(result.counts.pending_reboot, 1);
        assert!(result.locker_actions.is_empty());
        assert_eq!(
            model.flow.leftovers.result_title_text(),
            "Cleanup partly finished"
        );
        let r = model.flow.leftovers.click_undo_all();
        model.flow.ltake(r);
        until(&mut link, &mut model, "put back", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Undone
        });
        assert!(
            model.flow.elevation.showing().is_none(),
            "explained once: the undo's launch asks nothing"
        );
    }

    /// `name` uninstalled on the sample up to the leftovers review, which holds the session.
    fn at_review(name: &str) -> (Link, Model) {
        let (mut link, mut model) = started(name);
        assert!(model.ask_uninstall(false).is_ok());
        until(&mut link, &mut model, "the explanation", |m| {
            m.flow.elevation.showing().is_some()
        });
        model.flow_elevation(true);
        until(&mut link, &mut model, "the confirmation", |m| {
            m.flow.confirm.is_some()
        });
        model.flow_confirm(ConfirmButton::Uninstall);
        until(&mut link, &mut model, "the review", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Review
        });
        assert_eq!(link.broker.holder(), Some(Owner::Leftovers));
        (link, model)
    }

    /// History, loaded, asks for its broker to show the selected cleanup's items.
    fn history_asks(link: &mut Link, model: &mut Model) {
        model.page = Page::History;
        until(link, model, "History's list", |m| {
            !m.history.page.sessions().is_empty()
        });
        let r = model.history.page.show_items();
        model.history.take(r);
        link.pump(model);
    }

    #[test]
    fn a_launch_asks_before_it_ends_a_leftovers_review_and_not_now_keeps_it() {
        let (mut link, mut model) = at_review("firefox");
        history_asks(&mut link, &mut model);
        let t = model.flow.takeover.clone().expect("the question");
        assert_eq!((t.asking, t.holder), (Owner::History, Owner::Leftovers));
        assert!(t.what.contains("leftovers review"), "{}", t.what);
        assert!(model.flow.dialog_open());

        model.flow_takeover(false);
        link.pump(&mut model);
        assert_eq!(link.broker.holder(), Some(Owner::Leftovers), "kept");
        assert_eq!(model.flow.leftovers.phase(), LeftoversPhase::Review);
        let error = model.history.page.action_error().unwrap_or_default();
        assert!(
            error.contains("in use by the Leftovers page") && !error.contains("Leftovers)"),
            "{error}"
        );
    }

    /// Review N10: "Not now" after another page took the session meanwhile names that page; it
    /// never says the administrator part has ended.
    #[test]
    fn not_now_after_another_page_took_the_session_names_that_page() {
        let (mut link, mut model) = at_review("firefox");
        history_asks(&mut link, &mut model);
        assert!(model.flow.takeover.is_some());
        let session: Arc<dyn Broker> = Arc::new(SampleBroker::new(
            link.sink.clone(),
            HashMap::new(),
            Pace::default(),
        ));
        link.broker.adopt(Owner::Vault, session);
        assert_eq!(link.broker.holder(), Some(Owner::Vault));

        model.flow_takeover(false);
        link.pump(&mut model);
        let error = model.history.page.action_error().unwrap_or_default();
        assert!(error.contains(&in_use(Owner::Vault)), "{error}");
        assert!(error.contains("Nothing was ended or started"), "{error}");
        assert!(!error.contains("has ended"), "{error}");
        assert_eq!(link.broker.holder(), Some(Owner::Vault), "left alone");
    }

    #[test]
    fn end_it_ends_the_review_and_the_launch_goes_on() {
        let (mut link, mut model) = at_review("firefox");
        history_asks(&mut link, &mut model);
        assert!(model.flow.takeover.is_some());
        model.flow_takeover(true);
        until(&mut link, &mut model, "History's items", |m| {
            m.history.page.items().is_some()
        });
        assert_eq!(link.broker.holder(), Some(Owner::History));
        let l = &model.flow.leftovers;
        assert!(!l.broker_is_live());
        // Review SF2: the review is over, and nothing offers it as if it were live.
        assert_eq!(l.phase(), LeftoversPhase::Empty);
        assert!(!l.can_move());
        assert_eq!(l.waiting_for_review(), 0);
        // (The sidebar carries no review count in 1.0: the phase above is what said it.)
        let (title, text) = l.empty_panel().expect("the ended panel");
        assert_eq!(title, "The administrator part ended");
        assert!(
            text.contains(l.program_name()) && text.contains("Nothing was moved"),
            "{text}"
        );
    }

    #[test]
    fn an_idle_uninstall_with_a_prepared_record_is_asked_for_too() {
        let (mut link, mut model) = started("firefox");
        assert!(model.ask_uninstall(false).is_ok());
        until(&mut link, &mut model, "the explanation", |m| {
            m.flow.elevation.showing().is_some()
        });
        model.flow_elevation(true);
        until(&mut link, &mut model, "the confirmation", |m| {
            m.flow.confirm.is_some()
        });
        model.flow_confirm(ConfirmButton::NotNow);
        link.pump(&mut model);
        assert!(model.flow.page.holds_broker_work());
        history_asks(&mut link, &mut model);
        let t = model.flow.takeover.clone().expect("the question");
        assert_eq!(t.holder, Owner::Pipeline);
        assert!(t.what.contains("uninstall of"), "{}", t.what);

        model.flow_takeover(true);
        until(&mut link, &mut model, "History's items", |m| {
            m.history.page.items().is_some()
        });
        assert!(
            !model.flow.page.holds_broker_work(),
            "the Uninstall page knows its session ended"
        );
        assert!(
            model
                .flow_bars()
                .iter()
                .any(|b| b.title == purge_ui_model::pipeline::strings::BROKER_ENDED_TITLE),
            "and says so"
        );
    }

    // ---- M4-SETTINGS ----

    /// `name` selected, with the settings `prefs` in force, up to the confirm dialog.
    fn at_confirmation(name: &str, prefs: Prefs) -> (Link, Model) {
        let (mut link, mut model) = started(name);
        model.prefs = prefs;
        model
            .flow
            .page
            .set_start_values(prefs.start_values(model.sample()));
        assert!(model.ask_uninstall(false).is_ok());
        until(&mut link, &mut model, "the explanation", |m| {
            m.flow.elevation.showing().is_some()
        });
        model.flow_elevation(true);
        until(&mut link, &mut model, "the confirmation", |m| {
            m.flow.confirm.is_some()
        });
        (link, model)
    }

    #[test]
    fn the_start_values_reach_the_confirm_dialog_and_the_leftovers_page() {
        let prefs = Prefs {
            prefer_quiet: false,
            restore_point: RestorePoint::Always,
            show_weak: true,
            ..Prefs::default()
        };
        let (mut link, mut model) = at_confirmation("firefox", prefs);
        let c = model.flow.confirm.as_ref().unwrap();
        assert!(c.dialog.quiet_enabled && !c.quiet_on, "quiet starts off");
        assert_eq!(c.restore_point, RestorePoint::Always);
        assert_eq!(model.flow_restore_index(), 2);
        model.flow_confirm(ConfirmButton::Uninstall);
        until(&mut link, &mut model, "the review", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Review
        });
        assert_eq!(model.flow.leftovers.restore_point(), RestorePoint::Always);
        assert!(model.flow.leftovers.show_weak());
        // The page's own button still changes it.
        model.flow.leftovers.toggle_weak();
        assert!(!model.flow.leftovers.show_weak());
    }

    #[test]
    fn the_start_values_are_changed_for_one_run_only() {
        let prefs = Prefs {
            prefer_quiet: false,
            restore_point: RestorePoint::Off,
            ..Prefs::default()
        };
        let (mut link, mut model) = at_confirmation("firefox", prefs);
        // Overridden in this run's dialog.
        model.flow_quiet();
        model.flow_restore_point(2);
        model.flow_confirm(ConfirmButton::Uninstall);
        until(&mut link, &mut model, "the review", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Review
        });
        assert!(model.flow.page.controller().quiet());
        assert_eq!(model.flow.leftovers.restore_point(), RestorePoint::Always);
        assert!(!model.flow.leftovers.show_weak(), "the default");
        // The next run starts from the setting again.
        model.programs.set_query("7-zip");
        model.programs.click(0, Mods::default());
        model.page = Page::Programs;
        assert!(model.ask_uninstall(false).is_ok());
        until(
            &mut link,
            &mut model,
            "the takeover or the confirmation",
            |m| m.flow.confirm.is_some() || m.flow.takeover.is_some(),
        );
        if model.flow.takeover.is_some() {
            model.flow_takeover(true);
            until(&mut link, &mut model, "the confirmation", |m| {
                m.flow.confirm.is_some()
            });
        }
        let c = model.flow.confirm.as_ref().unwrap();
        assert!(!c.quiet_on);
        assert_eq!(c.restore_point, RestorePoint::Off);
    }

    #[test]
    fn ask_waits_for_find_leftovers_and_then_shows_the_review() {
        let prefs = Prefs {
            after_uninstall: purge_ui_model::pipeline::AfterUninstall::Ask,
            ..Prefs::default()
        };
        let (mut link, mut model) = at_confirmation("firefox", prefs);
        model.flow_confirm(ConfirmButton::Uninstall);
        until(&mut link, &mut model, "the question", |m| {
            m.flow.page.controller().is_asking()
        });
        assert!(!model.flow.page.is_busy());
        assert_eq!(model.flow.leftovers.phase(), LeftoversPhase::Empty);
        assert!(
            model.flow.page.holds_broker_work(),
            "the session waits for the scan"
        );
        let bars = model.flow_bars();
        let (k, action) = bars
            .iter()
            .enumerate()
            .find_map(|(k, b)| {
                b.buttons
                    .iter()
                    .find(|b| b.action == purge_ui_model::pipeline::page::BarAction::FindLeftovers)
                    .map(|b| (k, b.action))
            })
            .expect("the Find leftovers button");
        model.flow_bar(k, action);
        until(&mut link, &mut model, "the review", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Review
        });
    }

    #[test]
    fn nothing_launches_before_the_startup_has_answered() {
        let mut link = Link::new(|| {});
        let mut model = Model::new(Prefs::default(), sample_programs(), false);
        assert_eq!(link.mode, Mode::Starting);
        assert_eq!(
            model.ask_uninstall(false),
            Err(crate::model::STILL_STARTING.to_owned())
        );
        let r = model.flow.leftovers.rescan();
        model.flow.ltake(r);
        link.launch_for(&mut model, Owner::Leftovers, false);
        link.pump(&mut model);
        assert!(link.broker.holder().is_none(), "no sample broker either");
        assert!(model.flow.elevation.showing().is_none());
    }

    #[test]
    fn after_an_engine_failure_nothing_pretends_to_uninstall() {
        let mut link = Link::new(|| {});
        let mut model = Model::new(Prefs::default(), sample_programs(), false);
        model.programs = crate::model::Programs::new(crate::model::tests::clock(), |_| false);
        link.start(&Source::Engine(std::path::PathBuf::from(
            r"Z:
o\such\purge-engine.exe",
        )));
        until(&mut link, &mut model, "the fallback", |m| {
            m.mode != Mode::Starting
        });
        let Mode::Fallback(notice) = model.mode.clone() else {
            panic!("the fallback, not {:?}", model.mode)
        };
        model.programs.set_query("firefox");
        model.programs.click(0, Mods::default());
        assert_eq!(model.ask_uninstall(false), Err(notice.clone()));
        assert_eq!(
            model.page,
            Page::Programs,
            "the Uninstall page is not opened"
        );
        link.launch_for(&mut model, Owner::Pipeline, false);
        link.pump(&mut model);
        assert!(link.broker.holder().is_none(), "no made-up broker");
    }

    #[test]
    fn not_now_on_the_explanation_starts_nothing_and_says_so() {
        let (mut link, mut model) = started("7-zip");
        assert!(model.ask_uninstall(false).is_ok());
        until(&mut link, &mut model, "the explanation", |m| {
            m.flow.elevation.showing().is_some()
        });
        model.flow_elevation(false);
        until(&mut link, &mut model, "the bar", |m| {
            !m.flow_bars().is_empty()
        });
        assert!(link.broker.holder().is_none(), "no broker was started");
        assert!(model.flow.confirm.is_none() && !model.flow.page.is_busy());
        assert!(!model.flow.elevation.explained);
    }

    /// The sample started with the removed-program fingerprint probe wired, as `--sample` runs it.
    fn started_with_records() -> (Link, Model) {
        let mut link = Link::new(|| {});
        link.flow.pace = Some(Pace {
            step: Duration::from_millis(5),
            prompt: Duration::from_millis(10),
        });
        let mut model = Model::new(Prefs::default(), sample_programs(), true);
        model.programs = crate::model::Programs::new(
            crate::model::tests::clock(),
            purge_client::sample::sample_has_record,
        );
        let r = model.programs.page.on_first_frame();
        model.programs.take(r);
        link.start(&Source::Sample { bench_rows: 0 });
        until(
            &mut link,
            &mut model,
            "the sample list and removed group",
            |m| m.programs.loaded && m.programs.view.removed.is_some(),
        );
        (link, model)
    }

    fn run_removed_check(link: &mut Link, model: &mut Model, program_id: &ProgramId) {
        let before = model.flow.leftovers.scan_generation();
        let r = model.programs.page.check_removed(program_id);
        model.programs.take(r);
        link.pump(model);
        let ready = |m: &Model| {
            m.flow.leftovers.phase() == LeftoversPhase::Review
                && m.flow.leftovers.scan_generation() != before
                && m.flow
                    .leftovers
                    .scan()
                    .is_some_and(|s| s.mode == purge_model::ScanMode::External)
        };
        until(link, model, "the external review or broker dialog", |m| {
            m.flow.elevation.showing().is_some() || m.flow.takeover.is_some() || ready(m)
        });
        if model.flow.elevation.showing().is_some() {
            model.flow_elevation(true);
            link.pump(model);
        }
        until(link, model, "takeover or external review", |m| {
            m.flow.takeover.is_some() || ready(m)
        });
        if model.flow.takeover.is_some() {
            model.flow_takeover(true);
            link.pump(model);
        }
        until(link, model, "the external review", ready);
    }

    #[test]
    fn removed_review_in_fresh_process_stages_header_and_follows_through_to_undone() {
        use crate::model::Dest;
        use crate::screens::{leftovers, page_status, pipeline};
        use crate::view::View;

        let (mut link, mut model) = started_with_records();
        let view = View::new();
        assert!(
            model.flow.page.target().is_none(),
            "fresh process: no target"
        );
        assert!(!model.flow.showing_external());
        assert_eq!(pipeline::stage(&model), 0, "idle before any check");
        assert_eq!(page_status(&model, Dest::Uninstall), "Nothing is running");

        let notion = purge_client::sample::sample_removed()[0].program_id.clone();
        run_removed_check(&mut link, &mut model, &notion);

        assert_eq!(model.page, Page::Pipeline);
        assert!(
            model.flow.page.target().is_none(),
            "still no uninstall target"
        );
        let pv = model.flow.page.view(model.flow_env());
        let n = pv.steps.len();
        assert_eq!(pipeline::stage(&model), n + 1, "at review, never idle");
        assert!(model.flow.showing_external());
        assert_eq!(
            page_status(&model, Dest::Uninstall),
            "Notion \u{b7} External scan"
        );

        let (title, subtitle, initial, tile) = leftovers::header_content(&model, &view, &pv);
        assert_eq!(title, "Leftovers of Notion");
        assert!(subtitle.contains("External scan"), "{subtitle}");
        assert_eq!(initial, "N");
        assert_eq!(tile, purge_ui_model::programs::row::tile_for("Notion"));
        assert!(
            model
                .flow_leftovers_bars()
                .iter()
                .any(|b| b.title == purge_ui_model::leftovers::text::BAR_EXTERNAL_TITLE),
            "the external review bar stays"
        );

        // Move -> Waiting (security prompt) -> Receipt -> Put back all, all with no uninstall target.
        let r = model.flow.leftovers.click_move();
        model.flow.ltake(r);
        link.pump(&mut model);
        assert_eq!(model.flow.leftovers.phase(), LeftoversPhase::Waiting);
        assert!(model.flow.page.target().is_none());
        assert_eq!(pipeline::stage(&model), n + 1);
        let (title, _, initial, _) = leftovers::header_content(&model, &view, &pv);
        assert_eq!(title, "Leftovers of Notion");
        assert_eq!(initial, "N");

        until(&mut link, &mut model, "the receipt", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Result
        });
        assert!(model.flow.page.target().is_none());
        assert_eq!(pipeline::stage(&model), n + 2, "at result");
        let (title, subtitle, initial, _) = leftovers::header_content(&model, &view, &pv);
        assert_eq!(title, "Uninstall");
        assert_eq!(subtitle, "Cleanup result \u{b7} Notion");
        assert_eq!(initial, "N");

        let r = model.flow.leftovers.click_undo_all();
        model.flow.ltake(r);
        until(&mut link, &mut model, "put back", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Undone
        });
        assert!(model.flow.page.target().is_none());
        assert_eq!(pipeline::stage(&model), n + 2, "at undone receipt");

        // Holder choice (locker_offers) in a fresh process with no uninstall target.
        let (mut link_h, mut model_h) = started_with_records();
        let firefox = model_h
            .programs
            .all
            .iter()
            .find(|p| p.name.contains("Firefox"))
            .map(|p| purge_rpc::methods::ProgramRef {
                program_id: p.id.clone(),
                name: p.name.clone(),
            })
            .expect("sample Firefox");
        let mut removed_programs = crate::model::Programs::new(
            crate::model::tests::clock(),
            purge_client::sample::sample_has_record,
        );
        let entries: Vec<_> = model_h
            .programs
            .page
            .rows()
            .iter()
            .map(|row| row.entry().clone())
            .collect();
        let r = removed_programs.page.on_list(Ok(entries));
        removed_programs.take(r);
        let r = removed_programs
            .page
            .on_changes(Some(purge_rpc::methods::InventoryChanges {
                disappeared: vec![firefox.clone()],
                appeared: vec![],
            }));
        removed_programs.take(r);
        let r = removed_programs.page.on_first_frame();
        removed_programs.take(r);
        model_h.programs = removed_programs;
        run_removed_check(&mut link_h, &mut model_h, &firefox.program_id);
        let held = crate::sample_broker::HELD_SAMPLE_ITEM.parse().unwrap();
        model_h.flow.leftovers.set_checked(&held, true);
        let r = model_h.flow.leftovers.click_move();
        model_h.flow.ltake(r);
        until(&mut link_h, &mut model_h, "holder choice", |m| {
            m.flow.leftovers.locker_offers().is_some()
        });
        assert!(model_h.flow.page.target().is_none());
        let pv_h = model_h.flow.page.view(model_h.flow_env());
        assert_eq!(pipeline::stage(&model_h), pv_h.steps.len() + 1);
        let (title, subtitle, _, _) = leftovers::header_content(&model_h, &view, &pv_h);
        assert_eq!(title, format!("Leftovers of {}", firefox.name));
        assert_eq!(subtitle, purge_ui_model::leftovers::text::LOCKER_SUBTITLE);

        assert!(model_h.flow.leftovers.back_to_review());
        assert_eq!(model_h.flow.leftovers.phase(), LeftoversPhase::Review);
        let r = model_h.flow.leftovers.click_move();
        model_h.flow.ltake(r);
        until(&mut link_h, &mut model_h, "holder choice again", |m| {
            m.flow.leftovers.locker_offers().is_some()
        });
        let r = model_h.flow.leftovers.choose_lockers(false);
        model_h.flow.ltake(r);
        until(&mut link_h, &mut model_h, "holder receipt", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Result
        });
        assert!(model_h.flow.page.target().is_none());
        assert_eq!(pipeline::stage(&model_h), pv_h.steps.len() + 2);
    }

    #[test]
    fn removed_review_scanning_skip_and_ended_stay_off_idle_card() {
        use crate::screens::{leftovers, pipeline};
        use crate::view::View;
        use purge_model::BaselineTrust;
        use purge_rpc::methods::{BandCounts, ScanId, ScanResult};

        let (mut link, mut model) = started_with_records();
        let view = View::new();
        let notion = purge_client::sample::sample_removed()[0].program_id.clone();

        // Rescan / Scanning phase with no target stays off the idle card.
        run_removed_check(&mut link, &mut model, &notion);
        let r = model.flow.leftovers.rescan();
        model.flow.ltake(r);
        assert_eq!(model.flow.leftovers.phase(), LeftoversPhase::Scanning);
        let pv = model.flow.page.view(model.flow_env());
        let n = pv.steps.len();
        assert_eq!(pipeline::stage(&model), n + 1);
        assert!(model.flow.showing_external());
        let (title, subtitle, initial, _) = leftovers::header_content(&model, &view, &pv);
        assert_eq!(title, "Leftovers of Notion");
        assert!(subtitle.contains("Scanning"), "{subtitle}");
        assert_eq!(initial, "N");

        until(&mut link, &mut model, "rescan review", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Review
        });

        // Skip review -> Empty(Skipped), still off the idle card; status strip uses leftovers subtitle.
        assert!(model.flow.leftovers.skip_review());
        assert_eq!(model.flow.leftovers.phase(), LeftoversPhase::Empty);
        assert!(model.flow.leftovers.review_skipped());
        assert!(model.flow.showing_external());
        assert_eq!(pipeline::stage(&model), n + 3, "at end (skipped card)");
        assert_eq!(
            crate::screens::page_status(&model, crate::model::Dest::Uninstall),
            model.flow.leftovers.subtitle()
        );

        // Broker ended during review -> Empty(Ended), still off the idle card.
        let (mut link2, mut model2) = started_with_records();
        run_removed_check(&mut link2, &mut model2, &notion);
        link2.broker.close(Owner::Leftovers);
        link2.flow_broker_closed(&mut model2, Owner::Leftovers);
        assert_eq!(model2.flow.leftovers.phase(), LeftoversPhase::Empty);
        assert_eq!(
            model2.flow.leftovers.empty_panel().map(|(t, _)| t),
            Some(purge_ui_model::leftovers::text::LINK_GONE_TITLE)
        );
        assert!(model2.flow.showing_external());
        assert_eq!(pipeline::stage(&model2), n + 3, "at end (link-ended card)");
        assert_eq!(
            crate::screens::page_status(&model2, crate::model::Dest::Uninstall),
            model2.flow.leftovers.subtitle()
        );

        // Stored scan arriving without a live broker and empty program_name -> falls back to
        // scan.app_name ("Notion") for the header, stays off the idle card.
        let (mut link3, mut model3) = started_with_records();
        link3.show_stored(
            &mut model3,
            StoredScanOutcome {
                program_id: notion,
                program_name: String::new(),
                scan: ScanResult {
                    scan_id: ScanId::from_bits(7),
                    mode: purge_model::ScanMode::External,
                    counts: BandCounts {
                        safe: 0,
                        likely: 0,
                        weak: 0,
                        blocked: 0,
                        preselected: 0,
                    },
                    baseline_trust: BaselineTrust::Exact,
                    warnings: vec![],
                    timings: None,
                    program_id: None,
                    app_name: Some("Notion".into()),
                },
            },
        );
        assert_eq!(model3.page, Page::Pipeline);
        assert_eq!(model3.flow.leftovers.phase(), LeftoversPhase::Empty);
        assert!(model3.flow.showing_external());
        assert_eq!(pipeline::stage(&model3), n + 3);
        let pv3 = model3.flow.page.view(model3.flow_env());
        let (title3, subtitle3, initial3, tile3) = leftovers::header_content(&model3, &view, &pv3);
        assert_eq!(title3, "Uninstall");
        assert_eq!(subtitle3, "Cleanup result \u{b7} Notion");
        assert_eq!(initial3, "N");
        assert_eq!(tile3, purge_ui_model::programs::row::tile_for("Notion"));
        assert_eq!(
            crate::screens::page_status(&model3, crate::model::Dest::Uninstall),
            model3.flow.leftovers.subtitle()
        );
    }

    #[test]
    fn removed_review_overrides_incomplete_or_completed_uninstall_and_clears_stale_state() {
        use crate::model::Dest;
        use crate::screens::{leftovers, page_status, pipeline};
        use crate::view::View;

        // 1. After a cancelled/incomplete uninstall (target is Some, !ready, !busy):
        let (mut link, mut model) = started_with_records();
        let view = View::new();
        model.programs.set_query("firefox");
        model.programs.click(0, Mods::default());
        assert!(model.ask_uninstall(false).is_ok());
        until(&mut link, &mut model, "explanation", |m| {
            m.flow.elevation.showing().is_some()
        });
        model.flow_elevation(true);
        until(&mut link, &mut model, "confirmation", |m| {
            m.flow.confirm.is_some()
        });
        model.flow_confirm(ConfirmButton::NotNow);
        link.pump(&mut model);
        assert!(model.flow.page.target().is_some());
        assert!(!model.flow.page.ready());
        assert!(!model.flow.page.is_busy());

        // Now run removed-program review for Notion: must show Notion's review, not Firefox's run.
        let notion = purge_client::sample::sample_removed()[0].program_id.clone();
        run_removed_check(&mut link, &mut model, &notion);
        let pv = model.flow.page.view(model.flow_env());
        let n = pv.steps.len();
        assert_eq!(
            pipeline::stage(&model),
            n + 1,
            "external review overrides incomplete uninstall"
        );
        assert!(model.flow.showing_external());
        let (title, subtitle, initial, tile) = leftovers::header_content(&model, &view, &pv);
        assert_eq!(title, "Leftovers of Notion");
        assert!(subtitle.contains("External scan"), "{subtitle}");
        assert_eq!(initial, "N");
        assert_eq!(tile, purge_ui_model::programs::row::tile_for("Notion"));
        assert_eq!(
            page_status(&model, Dest::Uninstall),
            "Notion \u{b7} External scan"
        );

        // 2. Starting a normal uninstall afterwards (even cancelled at confirm) clears external_shown.
        model.page = Page::Programs;
        model.programs.set_query("7-zip");
        model.programs.click(0, Mods::default());
        assert!(model.ask_uninstall(false).is_ok());
        assert!(!model.flow.external_shown);
        until(&mut link, &mut model, "takeover", |m| {
            m.flow.takeover.is_some()
        });
        model.flow_takeover(true);
        until(&mut link, &mut model, "7-zip confirm", |m| {
            m.flow.confirm.is_some()
        });
        model.flow_confirm(ConfirmButton::NotNow);
        link.pump(&mut model);
        assert!(!model.flow.showing_external());
        let pv = model.flow.page.view(model.flow_env());
        assert!(
            pipeline::stage(&model) <= pv.steps.len(),
            "cancelled normal uninstall stays on its run view, not the old external review"
        );

        // 2b. Starting a forced removal after a real external review clears external_shown.
        let (mut link_f, mut model_f) = started_with_records();
        run_removed_check(&mut link_f, &mut model_f, &notion);
        assert!(model_f.flow.external_shown);
        assert!(model_f.flow.showing_external());
        model_f.page = Page::Programs;
        model_f.programs.set_query("7-zip");
        model_f.programs.click(0, Mods::default());
        assert!(model_f.ask_force_remove().is_ok());
        model_f.flow_force_toggle();
        let opened = Instant::now();
        model_f.flow.force.as_ref().unwrap().drawn(opened);
        let armed = opened + crate::screens::ARM_DELAY + Duration::from_millis(50);
        assert!(model_f.flow_force_confirm(armed, ""));
        assert!(!model_f.flow.external_shown);
        assert!(!model_f.flow.showing_external());

        // 3. Stale forced_shown / watch_shown from an earlier scan are cleared by show_stored.
        let (mut link2, mut model2) = started_with_records();
        let scan_id = purge_rpc::methods::ScanId::from_bits(1);
        model2.flow.forced_shown = Some(crate::flow::ForcedShown {
            scan_id,
            removal: purge_ui_model::pipeline::ForcedRemoval::Program { msi: true },
            name: "OldApp".into(),
        });
        model2.flow.watch_shown = Some((
            scan_id,
            purge_model::TraceSummary::not_watched(purge_model::TraceReason::StartRefused),
        ));
        run_removed_check(&mut link2, &mut model2, &notion);
        assert!(model2.flow.forced_shown.is_none());
        assert!(model2.flow.watch_shown.is_none());
        assert!(model2.forced_on_leftovers().is_none());
        assert!(
            model2
                .flow_leftovers_bars()
                .iter()
                .all(|b| b.title == purge_ui_model::leftovers::text::BAR_EXTERNAL_TITLE),
            "only the external bar, never stale forced/watch bars: {:?}",
            model2.flow_leftovers_bars()
        );
    }

    #[test]
    fn removed_review_then_second_review_and_batch_queue_next() {
        use crate::screens::{leftovers, pipeline};
        use crate::view::View;
        use purge_rpc::methods::{InventoryChanges, ProgramRef};
        use purge_ui_model::pipeline::queue::QueueState;

        let (mut link, mut model) = started_with_records();
        let view = View::new();

        // Start a 2-program batch [Firefox, 7-Zip], finish Firefox, leave 7-Zip queued.
        let targets: Vec<_> = ["firefox", "7-zip"]
            .into_iter()
            .map(|q| {
                model.programs.set_query(q);
                model.programs.click(0, Mods::default());
                model.programs.page.shown_target().unwrap()
            })
            .collect();
        assert!(model.open_uninstall(targets));
        until(&mut link, &mut model, "explanation", |m| {
            m.flow.elevation.showing().is_some()
        });
        model.flow_elevation(true);
        until(&mut link, &mut model, "confirm firefox", |m| {
            m.flow.confirm.is_some()
        });
        model.flow_confirm(ConfirmButton::Uninstall);
        until(&mut link, &mut model, "firefox review", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Review
        });
        assert!(model.flow.page.queued_next().is_some());

        // Run a first external review (Notion) while 7-Zip is still queued, then skip Notion.
        let notion = purge_client::sample::sample_removed()[0].program_id.clone();
        run_removed_check(&mut link, &mut model, &notion);
        let pv = model.flow.page.view(model.flow_env());
        let (title, _, initial, _) = leftovers::header_content(&model, &view, &pv);
        assert_eq!(title, "Leftovers of Notion");
        assert_eq!(initial, "N");
        assert!(model.flow.showing_external());
        assert!(model.flow.leftovers.skip_review());

        // Run a second external review (another recorded program) before resuming the batch.
        let second = ProgramRef {
            program_id: "HKU:S-1-5-21-0-0-0-1001|64|Obsidian".parse().unwrap(),
            name: "Obsidian".into(),
        };
        let mut fresh_programs = crate::model::Programs::new(
            crate::model::tests::clock(),
            purge_client::sample::sample_has_record,
        );
        let entries: Vec<_> = model
            .programs
            .page
            .rows()
            .iter()
            .map(|row| row.entry().clone())
            .collect();
        let r = fresh_programs.page.on_list(Ok(entries));
        fresh_programs.take(r);
        let r = fresh_programs.page.on_changes(Some(InventoryChanges {
            disappeared: vec![second.clone()],
            appeared: vec![],
        }));
        fresh_programs.take(r);
        let r = fresh_programs.page.on_first_frame();
        fresh_programs.take(r);
        model.programs = fresh_programs;
        run_removed_check(&mut link, &mut model, &second.program_id);
        let pv = model.flow.page.view(model.flow_env());
        let (title, _, initial, _) = leftovers::header_content(&model, &view, &pv);
        assert_eq!(title, "Leftovers of Obsidian");
        assert_eq!(initial, "O");
        assert!(model.flow.leftovers.skip_review());

        // Advancing the batch clears external_shown and does NOT stamp Obsidian's Skip onto Firefox.
        model.flow_next();
        assert!(!model.flow.external_shown);
        assert!(!model.flow.showing_external());
        let rows = model.flow.page.queue_rows();
        assert_eq!(rows[0].state, QueueState::Done);
        assert_ne!(
            rows[0].detail,
            purge_ui_model::leftovers::text::SKIPPED_TITLE,
            "external review outcome must not be stamped onto the queued program"
        );
        assert!(pipeline::stage(&model) <= model.flow.page.view(model.flow_env()).steps.len());
    }

    #[test]
    fn removed_review_stale_skipped_outcome_never_stamps_cancelled_batch_program() {
        use purge_ui_model::pipeline::queue::QueueState;

        let (mut link, mut model) = started_with_records();
        let notion = purge_client::sample::sample_removed()[0].program_id.clone();
        run_removed_check(&mut link, &mut model, &notion);
        assert!(model.flow.leftovers.skip_review());
        assert!(model.flow.leftovers.review_skipped());

        // Start a 2-program batch [Firefox, 7-Zip]; open_uninstall clears external_shown while
        // the skipped external review remains in `flow.leftovers`.
        let targets: Vec<_> = ["firefox", "7-zip"]
            .into_iter()
            .map(|q| {
                model.programs.set_query(q);
                model.programs.click(0, Mods::default());
                model.programs.page.shown_target().unwrap()
            })
            .collect();
        assert!(model.open_uninstall(targets));
        assert!(!model.flow.external_shown);
        until(&mut link, &mut model, "confirm firefox", |m| {
            m.flow.confirm.is_some()
        });
        model.flow_confirm(ConfirmButton::NotNow);
        link.pump(&mut model);
        assert!(!model.flow.page.ready());

        // Advancing to 7-Zip must NOT stamp Notion's stale "Review skipped" onto Firefox.
        model.flow_next();
        let rows = model.flow.page.queue_rows();
        assert_eq!(rows[0].state, QueueState::Done);
        assert_ne!(
            rows[0].detail,
            purge_ui_model::leftovers::text::SKIPPED_TITLE,
            "cancelled batch program must not inherit stale external Review skipped"
        );
    }

    #[test]
    fn removed_review_ending_returns_to_incomplete_uninstall_run() {
        use crate::model::Dest;
        use crate::screens::{page_status, pipeline};

        let cancelled_firefox = || {
            let (mut link, mut model) = started_with_records();
            model.programs.set_query("firefox");
            model.programs.click(0, Mods::default());
            assert!(model.ask_uninstall(false).is_ok());
            until(&mut link, &mut model, "explanation", |m| {
                m.flow.elevation.showing().is_some()
            });
            model.flow_elevation(true);
            until(&mut link, &mut model, "confirm", |m| {
                m.flow.confirm.is_some()
            });
            model.flow_confirm(ConfirmButton::NotNow);
            link.pump(&mut model);
            assert!(model.flow.page.target().is_some() && !model.flow.page.ready());
            (link, model)
        };

        let notion = purge_client::sample::sample_removed()[0].program_id.clone();

        // 1. Skipping the external review returns Uninstall to the incomplete run.
        let (mut link, mut model) = cancelled_firefox();
        run_removed_check(&mut link, &mut model, &notion);
        let pv = model.flow.page.view(model.flow_env());
        let n = pv.steps.len();
        assert_eq!(pipeline::stage(&model), n + 1);
        assert!(model.flow.leftovers.skip_review());
        assert!(!model.flow.showing_external());
        assert!(
            pipeline::stage(&model) <= n,
            "skipped external review returns to the incomplete run's stepper"
        );
        assert_eq!(page_status(&model, Dest::Uninstall), pv.subtitle);
        assert!(
            model
                .flow_bars()
                .iter()
                .any(|b| b.title == purge_ui_model::pipeline::strings::CANCELLED_TITLE),
            "incomplete run's bar is reachable again"
        );

        // 2. The broker link ending during the external review also returns to the incomplete run.
        let (mut link2, mut model2) = cancelled_firefox();
        run_removed_check(&mut link2, &mut model2, &notion);
        assert_eq!(pipeline::stage(&model2), n + 1);
        link2.broker.close(Owner::Leftovers);
        link2.flow_broker_closed(&mut model2, Owner::Leftovers);
        assert_eq!(model2.flow.leftovers.phase(), LeftoversPhase::Empty);
        assert!(!model2.flow.showing_external());
        assert!(
            pipeline::stage(&model2) <= n,
            "ended external review returns to the incomplete run's stepper"
        );
    }

    #[test]
    fn removed_review_result_restore_point_never_stamps_pipeline_run() {
        use crate::screens::pipeline;
        use crate::view::View;
        use purge_model::exec::session::RestorePointOutcome;
        use purge_rpc::methods::{InventoryChanges, ProgramRef};

        let (mut link, mut model) = started_with_records();
        let mut view = View::new();

        // Start and cancel a Firefox uninstall so `v.run.program` matches Firefox's name.
        model.programs.set_query("firefox");
        model.programs.click(0, Mods::default());
        let firefox = model.programs.page.shown_target().expect("Firefox target");
        assert!(model.ask_uninstall(false).is_ok());
        until(&mut link, &mut model, "explanation", |m| {
            m.flow.elevation.showing().is_some()
        });
        model.flow_elevation(true);
        until(&mut link, &mut model, "confirm", |m| {
            m.flow.confirm.is_some()
        });
        model.flow_confirm(ConfirmButton::NotNow);
        link.pump(&mut model);
        pipeline::stamp_now(&model, &mut view);
        assert_eq!(view.run.program, firefox.program_name);
        assert!(view.run.restore_at.is_none());

        // Run a real external review of the same-named program and execute to Result (which
        // creates RestorePointOutcome::Created in the sample fixture).
        let mut removed_programs = crate::model::Programs::new(
            crate::model::tests::clock(),
            purge_client::sample::sample_has_record,
        );
        let entries: Vec<_> = model
            .programs
            .page
            .rows()
            .iter()
            .map(|row| row.entry().clone())
            .collect();
        let r = removed_programs.page.on_list(Ok(entries));
        removed_programs.take(r);
        let r = removed_programs.page.on_changes(Some(InventoryChanges {
            disappeared: vec![ProgramRef {
                program_id: firefox.program_id.clone(),
                name: firefox.program_name.clone(),
            }],
            appeared: vec![],
        }));
        removed_programs.take(r);
        let r = removed_programs.page.on_first_frame();
        removed_programs.take(r);
        model.programs = removed_programs;

        run_removed_check(&mut link, &mut model, &firefox.program_id);
        let r = model.flow.leftovers.click_move();
        model.flow.ltake(r);
        until(&mut link, &mut model, "lockers or external result", |m| {
            m.flow.leftovers.locker_offers().is_some()
                || m.flow.leftovers.phase() == LeftoversPhase::Result
        });
        if model.flow.leftovers.locker_offers().is_some() {
            let r = model.flow.leftovers.choose_lockers(false);
            model.flow.ltake(r);
        }
        until(&mut link, &mut model, "external result", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Result
        });
        assert_eq!(model.flow.leftovers.program_name(), view.run.program);
        assert!(matches!(
            model.flow.leftovers.restore_outcome(),
            Some(RestorePointOutcome::Created { .. })
        ));

        // stamp_now must ignore the external result's restore point (both while external_shown is
        // true and even if external_shown were cleared while the external scan stays in leftovers).
        pipeline::stamp_now(&model, &mut view);
        assert!(
            view.run.restore_at.is_none(),
            "external result must not stamp restore_at on pipeline run"
        );
        model.flow.external_shown = false;
        pipeline::stamp_now(&model, &mut view);
        assert!(
            view.run.restore_at.is_none(),
            "ScanMode::External guard must still block restore_at stamping"
        );
    }

    /// M1: send failures or `stopped: false` replies from `uninstall.stop_wait` re-enable "Stop
    /// waiting" and show the plain wait-continues note instead of silently leaving the button stuck.
    #[test]
    fn m1_stop_wait_reply_error_and_false_reenable_button_with_note() {
        let (mut link, mut model) = started("firefox");
        assert!(model.ask_uninstall(false).is_ok());
        until(&mut link, &mut model, "explanation", |m| {
            m.flow.elevation.showing() == Some(Owner::Pipeline)
        });
        model.flow_elevation(true);
        until(&mut link, &mut model, "confirm", |m| {
            m.flow.confirm.is_some()
        });
        crate::sample_broker::WAIT_ARP_GRACE.store(true, std::sync::atomic::Ordering::Relaxed);
        model.flow_confirm(ConfirmButton::Uninstall);
        until(&mut link, &mut model, "arp grace wait", |m| {
            m.flow.page.controller().arp_wait_secs() == Some(180)
        });

        // Simulate a failed reply (e.g. older broker without uninstall.stop_wait).
        model.flow_stop_waiting();
        assert!(model.flow.page.controller().is_stopping_wait());
        model.flow.out.clear();
        link.flow_reply(
            &mut model,
            Call::StopWait,
            Err(ClientError::NotAvailable("not available".into())),
        );
        let pv = model.flow.page.view(model.flow_env());
        assert!(!pv.stopping_wait, "button re-enabled on stop_wait error");
        assert_eq!(
            pv.stop_wait_note,
            Some(purge_ui_model::pipeline::strings::STOP_WAIT_CONTINUED)
        );

        // Now send the real StopWait -> SampleBroker answers stopped: true and finishes the run.
        model.flow_stop_waiting();
        until(&mut link, &mut model, "review after confirmed stop", |m| {
            m.flow.leftovers.phase() == LeftoversPhase::Review
        });
        assert!(
            model
                .flow
                .page
                .controller()
                .log()
                .iter()
                .any(|l| l.text == purge_ui_model::pipeline::strings::LOG_STOP_WAITING)
        );
    }
}
