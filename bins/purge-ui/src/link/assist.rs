//! The assistant I/O stays in the medium window. Only an approved, still-current draft can be sent.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

use purge_assist::{Assistant, Cancel, FailState, Failure, Outbox, OutboxEntry, Prepared};
use purge_model::agent::{ProbeVerdict, plain_text};
use purge_rpc::methods::{CandidateRow, CandidatesParams, PageLimit};
use purge_ui_model::assist::{
    AssistPane, AssistRequest, AssistSettings, Card, Endpoint, EndpointId, FailReason, Reach,
    Ready, Task, TestOutcome, text,
};
use purge_ui_model::leftovers::LeftoversPhase;
use sha2::{Digest, Sha256};

use super::{Link, Owner};
use crate::model::{Model, Page};
use purge_client::{Answer, CallId, ClientError, Wake};
use purge_rpc::methods::{PipeCall, ScanId};

pub enum Dialog {
    Consent(String),
    Preview { service: String, body: String },
    Test { service: String, ready: Ready },
    Outbox,
    ClearOutbox,
}

pub struct AssistantUi {
    pub settings: AssistSettings,
    pub pane: AssistPane,
    pub open: bool,
    pub requests: VecDeque<AssistRequest>,
    pub dialog: Option<Dialog>,
    pub editing: Option<EndpointId>,
    pub service_menu: bool,
    pub models: Vec<String>,
    pub testing: bool,
    pub refreshing: bool,
    pub message: Option<String>,
    pub entries: Vec<OutboxEntry>,
    pub entry: Option<usize>,
    pub probe_lines: HashMap<usize, String>,
    pub scroll_to_settings: bool,
    pub outbox: Option<Arc<Outbox>>,
    pub sample: bool,
}

impl AssistantUi {
    pub fn new(sample: bool) -> Self {
        let path = if sample {
            use std::sync::atomic::{AtomicU32, Ordering};
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
            let time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |time| time.as_millis());
            let name = format!(
                "Purge-assistant-sample-{}-{time}-{nonce}.jsonl",
                std::process::id()
            );
            Some(std::env::temp_dir().join(name))
        } else {
            std::env::var_os("LOCALAPPDATA")
                .filter(|path| !path.is_empty())
                .map(|path| Outbox::default_path(&PathBuf::from(path)))
        };
        Self {
            settings: AssistSettings::new(),
            pane: AssistPane::new(),
            open: false,
            requests: VecDeque::new(),
            dialog: None,
            editing: None,
            service_menu: false,
            models: Vec::new(),
            testing: false,
            refreshing: false,
            message: None,
            entries: Vec::new(),
            entry: None,
            probe_lines: HashMap::new(),
            scroll_to_settings: false,
            outbox: path.map(|path| Arc::new(Outbox::new(path))),
            sample,
        }
    }

    pub fn show_outbox(&mut self) {
        self.entry = None;
        self.entries.clear();
        self.message = None;
        match self.outbox.as_deref().map(Outbox::entries) {
            Some(Ok(entries)) => self.entries = entries,
            _ => self.message = Some("Purge could not read the assistant outbox.".into()),
        }
        self.dialog = Some(Dialog::Outbox);
    }

    pub fn ready(&self) -> Option<Ready> {
        self.settings.ready()
    }
}

impl Drop for AssistantUi {
    fn drop(&mut self) {
        if self.sample
            && let Some(outbox) = &self.outbox
        {
            let _ = outbox.clear();
        }
    }
}

/// Credential names bind the saved id to its destination, even across concurrent windows.
pub fn credential(endpoint: &Endpoint) -> String {
    let address = format!("{:?}:{}", endpoint.kind, endpoint.consent_key());
    purge_assist::key_name(&format!("{}-{:x}", endpoint.id.0, Sha256::digest(address)))
}

fn provider(
    endpoint: &Endpoint,
    reach: Reach,
    sample: bool,
    outbox: Arc<Outbox>,
    listing: bool,
) -> Result<Assistant, Failure> {
    use purge_assist::{CliKind, FakeReply, FakeScript, ProviderConfig};
    use purge_ui_model::assist::ProviderKind;

    let assistant = if sample {
        let mut script = FakeScript::sample()
            .model(if endpoint.model.is_empty() {
                "fake-model"
            } else {
                &endpoint.model
            })
            .on(purge_assist::TaskKind::Ask, FakeReply::Offline);
        if reach == Reach::Online {
            script = script.online(&endpoint.consent_key());
        }
        Assistant::new(ProviderConfig::Fake(script), outbox)?
    } else {
        let key = || -> Result<_, Failure> {
            if endpoint.has_key {
                // A missing saved key is a failure, including for services with optional keys.
                return purge_assist::read_key(&credential(endpoint))
                    .map_err(|e| Failure::Config(e.to_string()))?
                    .map(Some)
                    .ok_or(Failure::KeyMissing);
            }
            Ok(None)
        };
        let address = || {
            endpoint
                .address
                .parse::<purge_assist::Endpoint>()
                .map_err(|e| Failure::Config(e.to_string()))
        };
        let model = if listing && endpoint.model.is_empty() {
            "choose-after-listing".to_owned()
        } else {
            endpoint.model.clone()
        };
        let config = match endpoint.kind {
            ProviderKind::Ollama => ProviderConfig::Ollama {
                endpoint: address()?,
                model,
            },
            ProviderKind::Anthropic => ProviderConfig::Anthropic {
                endpoint: address()?,
                model,
                key: key()?.ok_or(Failure::KeyMissing)?,
                effort: purge_assist::Effort::default(),
            },
            ProviderKind::OpenAiCompatible => ProviderConfig::OpenAi {
                name: endpoint.name.clone(),
                endpoint: address()?,
                model,
                key: key()?,
                form: if endpoint.preset == Some(purge_ui_model::assist::Preset::DeepSeek) {
                    purge_assist::AnswerForm::JsonObject
                } else {
                    purge_assist::AnswerForm::JsonSchema
                },
            },
            ProviderKind::ClaudeCli | ProviderKind::CodexCli => ProviderConfig::Cli {
                kind: if endpoint.kind == ProviderKind::ClaudeCli {
                    CliKind::Claude
                } else {
                    CliKind::Codex
                },
                exe: PathBuf::from(&endpoint.address),
                model: Some(model),
            },
        };
        Assistant::new(config, outbox)?
    };
    if assistant.leaves_pc() != (reach == Reach::Online) {
        return Err(Failure::Config(
            "This model can send data off this PC. Use a model that runs locally or an online service you have allowed.".into(),
        ));
    }
    Ok(assistant)
}

struct Draft {
    assistant: Assistant,
    prepared: Prepared,
    ready: Ready,
    task: Task,
}

#[derive(Clone, Copy)]
enum BrokerWork {
    View,
    Annotate(u32),
    Probes(u32),
    Page(u32),
}

enum Completed {
    Answer(purge_assist::Outcome),
    Test(Result<(u64, Vec<String>), Failure>),
}

struct Flight {
    id: CallId,
    cancel: Cancel,
    ready: Ready,
    test: bool,
    service: String,
}

pub(super) struct Work {
    scan: Option<(ScanId, u64)>,
    broker: Option<(CallId, BrokerWork)>,
    rows: Vec<CandidateRow>,
    draft: Option<Draft>,
    flight: Option<Flight>,
    tx: Sender<(CallId, Completed)>,
    rx: Receiver<(CallId, Completed)>,
    wake: Wake,
}

impl Work {
    pub(super) fn new(wake: Wake) -> Self {
        let (tx, rx) = channel();
        Self {
            scan: None,
            broker: None,
            rows: Vec::new(),
            draft: None,
            flight: None,
            tx,
            rx,
            wake,
        }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl Work {
    fn cancel(&mut self) {
        if let Some(flight) = self.flight.take() {
            flight.cancel.cancel();
        }
    }

    fn spawn(
        &mut self,
        ready: Ready,
        service: String,
        test: bool,
        run: impl FnOnce(&Cancel) -> Completed + Send + 'static,
    ) -> Result<(), Failure> {
        let id = CallId::next();
        let cancel = Cancel::new();
        let flight = Flight {
            id,
            cancel: cancel.clone(),
            ready,
            test,
            service,
        };
        let tx = self.tx.clone();
        let wake = self.wake.clone();
        std::thread::Builder::new()
            .name("purge-assistant".into())
            .spawn(move || {
                let result = run(&cancel);
                let _ = tx.send((id, result));
                wake();
            })
            .map_err(|_| Failure::Config("Purge could not start the assistant request.".into()))?;
        self.flight = Some(flight);
        Ok(())
    }
}

pub fn test_ready(settings: &AssistSettings) -> Option<Ready> {
    use purge_ui_model::assist::AssistMode;
    let endpoint = settings.active()?;
    let reach = endpoint.reach();
    let mode = match reach {
        Reach::ThisPc => AssistMode::Local,
        _ => AssistMode::Online,
    };
    (settings.mode() == mode
        && settings.has_consent(endpoint.id)
        && endpoint.address_problem().is_none())
    .then(|| Ready {
        endpoint: Some(endpoint.clone()),
        reach,
        preview: true,
    })
}

fn pane_failure(error: Failure, service: &str) -> Option<FailReason> {
    Some(match error.state() {
        FailState::Offline => FailReason::Offline {
            address: service.to_owned(),
        },
        FailState::KeyRefused => FailReason::KeyRefused,
        FailState::Declined => FailReason::Declined,
        FailState::BadAnswer => FailReason::BadAnswer,
        FailState::Busy => FailReason::Busy,
        FailState::TooLarge => FailReason::TooLarge,
        FailState::Cancelled => return None,
        FailState::Setup => FailReason::Setup(error.to_string()),
        FailState::Error => FailReason::Error(error.to_string()),
    })
}

impl Link {
    pub(super) fn assist_pump(&mut self, model: &mut Model) -> bool {
        let leftovers = &model.flow.leftovers;
        let scan = leftovers
            .scan()
            .zip(self.broker.session(Owner::Leftovers))
            .filter(|_| leftovers.phase() == LeftoversPhase::Review)
            .map(|(scan, broker)| (scan.scan_id, broker.session()));
        let a = &mut model.assist;
        let mut changed = false;
        if self.assist.scan != scan {
            self.assist.scan = scan;
            self.assist.broker = None;
            self.assist.rows.clear();
            self.assist.draft = None;
            if self.assist.flight.as_ref().is_some_and(|f| !f.test) {
                self.assist.cancel();
            }
            a.open = false;
            a.requests.clear();
            a.probe_lines.clear();
            if matches!(a.dialog, Some(Dialog::Preview { .. })) {
                a.dialog = None;
            }
            a.pane = AssistPane::new();
            if let Some((scan, _)) = scan {
                a.pane.show_scan(scan);
            }
            changed = true;
        }
        if self.assist.flight.as_ref().is_some_and(|f| {
            let current = if f.test {
                test_ready(&a.settings)
            } else {
                a.ready()
            };
            current.as_ref() != Some(&f.ready)
        }) {
            let test = self.assist.flight.as_ref().is_some_and(|f| f.test);
            self.assist.cancel();
            if test {
                a.testing = false;
            } else {
                a.pane.on_failure(None);
            }
            changed = true;
        }
        while let Ok((id, result)) = self.assist.rx.try_recv() {
            if self.assist.flight.as_ref().is_none_or(|f| f.id != id) {
                continue;
            }
            let Some(flight) = self.assist.flight.take() else {
                continue;
            };
            match result {
                Completed::Answer(result) => match result {
                    Ok(answer) => a.requests.extend(a.pane.on_outcome(Ok(answer.out))),
                    Err(error) => a.pane.on_failure(pane_failure(error, &flight.service)),
                },
                Completed::Test(result) => {
                    a.testing = false;
                    if let Some(endpoint) = flight.ready.endpoint {
                        match result {
                            Ok((millis, models)) => {
                                a.models = models;
                                a.settings
                                    .on_test(endpoint.id, TestOutcome::Answered { millis });
                            }
                            Err(error) => {
                                a.message = pane_failure(error, &flight.service).map(|e| e.text())
                            }
                        }
                    }
                }
            }
            changed = true;
        }
        while let Some(request) = model.assist.requests.pop_front() {
            self.assist_request(model, request);
            changed = true;
        }
        let refreshing = self.assist_refreshing();
        changed |= model.assist.refreshing != refreshing;
        model.assist.refreshing = refreshing;
        changed
    }

    fn assist_request(&mut self, model: &mut Model, request: AssistRequest) {
        let a = &mut model.assist;
        match request {
            AssistRequest::GetView(p) => {
                if !self.assist_call(PipeCall::AgentView(p), BrokerWork::View) {
                    a.pane.on_failure(Some(FailReason::Setup(
                        "The leftover scan is no longer open.".into(),
                    )));
                }
            }
            AssistRequest::Prepare { task } => {
                let draft =
                    (|| {
                        let ready = a.ready().ok_or_else(|| {
                            Failure::Config("Choose a service in Settings.".into())
                        })?;
                        let endpoint = ready.endpoint.as_ref().ok_or_else(|| {
                            Failure::Config("Choose a service in Settings.".into())
                        })?;
                        let outbox = a.outbox.clone().ok_or_else(|| {
                            Failure::Outbox("Local AppData is unavailable".into())
                        })?;
                        let assistant = provider(endpoint, ready.reach, a.sample, outbox, false)?;
                        let view = &a
                            .pane
                            .view()
                            .ok_or_else(|| Failure::BadView("the scan changed".into()))?
                            .view;
                        let job = match &task {
                            Task::Review => purge_assist::Task::Review,
                            Task::Look => purge_assist::Task::Look,
                            Task::Explain { id } => purge_assist::Task::Explain { id: *id },
                            Task::Ask { question } => purge_assist::Task::Ask {
                                question: question.clone(),
                            },
                        };
                        let prepared = assistant.prepare(&job, view)?;
                        Ok::<_, Failure>(Draft {
                            assistant,
                            prepared,
                            ready,
                            task,
                        })
                    })();
                match draft {
                    Ok(draft) => {
                        a.requests.extend(
                            a.pane
                                .on_prepared_for_preview(draft.prepared.text(), &a.settings),
                        );
                        self.assist.draft = Some(draft);
                    }
                    Err(e) => a.pane.on_failure(pane_failure(e, "")),
                }
            }
            AssistRequest::ShowPreview { text } => {
                if let Some(draft) = &self.assist.draft {
                    a.dialog = Some(Dialog::Preview {
                        service: draft.prepared.service().to_owned(),
                        body: text,
                    });
                }
            }
            AssistRequest::Send { task, text } => {
                let draft = self.assist.draft.take().filter(|d| {
                    d.task == task
                        && d.prepared.text() == text
                        && a.ready().as_ref() == Some(&d.ready)
                        && a.pane.view().is_some_and(|view| {
                            d.prepared.scan() == (view.view.scan_id.as_str(), view.view.rev)
                        })
                });
                if let Some(draft) = draft.filter(|_| self.assist.flight.is_none()) {
                    let service = draft.prepared.service().to_owned();
                    if let Err(e) = self
                        .assist
                        .spawn(draft.ready, service, false, move |cancel| {
                            Completed::Answer(draft.assistant.send(&draft.prepared, cancel))
                        })
                    {
                        a.pane.on_failure(pane_failure(e, ""));
                    }
                } else {
                    a.pane.on_failure(Some(FailReason::Setup(
                        "The request changed. Open a fresh preview.".into(),
                    )));
                }
            }
            AssistRequest::Stop => {
                if self.assist.flight.as_ref().is_some_and(|f| !f.test) {
                    self.assist.cancel();
                }
                if let Some((_, BrokerWork::View)) = self.assist.broker {
                    self.assist.broker = None;
                }
                self.assist.draft = None;
            }
            AssistRequest::Annotate(p) => {
                let rev = p.rev;
                if !self.assist_call(PipeCall::AgentAnnotate(p), BrokerWork::Annotate(rev)) {
                    a.pane.on_annotated(Err("Scan closed".into()));
                }
            }
            AssistRequest::SubmitProbes(p) => {
                let rev = p.rev;
                if !self.assist_call(PipeCall::AgentProbesSubmit(p), BrokerWork::Probes(rev)) {
                    a.pane.on_probes(Err("Scan closed".into()));
                }
            }
            AssistRequest::Untick { id } => {
                let unticked = model.flow.leftovers.assist_untick(&id);
                a.pane.on_untick(&id, unticked);
            }
            AssistRequest::UndoUntick { id } => {
                model.flow.leftovers.assist_undo_untick(&id);
            }
            AssistRequest::OpenSettings => {
                model.page = Page::Settings;
                a.scroll_to_settings = true;
            }
        }
    }

    fn assist_call(&mut self, request: PipeCall, work: BrokerWork) -> bool {
        if self.assist.broker.is_some() {
            return false;
        }
        let Some(broker) = self.broker.session(Owner::Leftovers) else {
            return false;
        };
        self.assist.broker = Some((broker.request(request), work));
        true
    }

    pub(super) fn assist_reply(
        &mut self,
        model: &mut Model,
        call: CallId,
        result: Result<Answer, ClientError>,
    ) -> Option<Result<Answer, ClientError>> {
        let Some((id, work)) = self.assist.broker else {
            return Some(result);
        };
        if id != call {
            return Some(result);
        }
        self.assist.broker = None;
        let a = &mut model.assist;
        let current = model.flow.leftovers.phase() == LeftoversPhase::Review
            && model
                .flow
                .leftovers
                .scan()
                .zip(self.broker.session(Owner::Leftovers))
                .is_some_and(|(scan, broker)| {
                    self.assist.scan == Some((scan.scan_id, broker.session()))
                });
        if !current {
            return None;
        }
        let refresh = match (work, result) {
            (BrokerWork::View, Ok(Answer::AgentView(view))) => {
                a.requests.extend(a.pane.on_view(Ok(view)));
                false
            }
            (BrokerWork::View, _) => {
                a.pane.on_failure(Some(FailReason::Setup(
                    "The administrator part could not describe this scan for the assistant.".into(),
                )));
                false
            }
            (BrokerWork::Annotate(rev), Ok(Answer::AgentAnnotated(result))) => {
                let refresh = result.rev != rev;
                a.pane.on_annotated(Ok(result));
                refresh
            }
            (BrokerWork::Probes(rev), Ok(Answer::AgentProbes(result))) => {
                let answers = result.verdicts.into_iter().map(|o| {
                    match &o.verdict {
                        ProbeVerdict::Candidate { id } => {
                            if let Ok(id) = id.0.parse() { a.pane.mark_suggested(id); }
                        }
                        ProbeVerdict::Rejected { rule_id, app } => {
                            if let Some(index) = a.pane.cards().iter().rposition(|card| {
                                matches!(card, Card::Suggestion { probe_id, verdict: purge_ui_model::assist::SuggestionVerdict::Checking, .. } if *probe_id == o.probe_id)
                            }) {
                                let line = app.as_ref().map_or_else(|| text::suggestion_refused(rule_id.as_str()),
                                    |app| format!("Refused: still used by {}", plain_text(&app.text, 260).0));
                                a.probe_lines.insert(index, line);
                            }
                        }
                        ProbeVerdict::Duplicate { .. } => {}
                    }
                    (o.probe_id, o.verdict.answer())
                }).collect();
                a.pane.on_probes(Ok((result.rev, answers)));
                result.rev != rev
            }
            (BrokerWork::Annotate(_), _) => {
                a.pane.on_annotated(Err("Opinions not applied".into()));
                false
            }
            (BrokerWork::Probes(_), _) => {
                a.pane.on_probes(Err("Suggestions not checked".into()));
                false
            }
            (BrokerWork::Page(offset), Ok(Answer::Candidates(page))) if page.offset == offset => {
                let next =
                    offset.saturating_add(u32::try_from(page.items.len()).unwrap_or(u32::MAX));
                self.assist.rows.extend(page.items);
                if next >= page.total {
                    model
                        .flow
                        .leftovers
                        .assist_refresh(std::mem::take(&mut self.assist.rows), a.pane.marks());
                } else if next == offset || !self.assist_page(next) {
                    Self::assist_reload_failed(a);
                }
                false
            }
            (BrokerWork::Page(_), _) => {
                Self::assist_reload_failed(a);
                false
            }
        };
        if refresh {
            self.assist.rows.clear();
            if !self.assist_page(0) {
                Self::assist_reload_failed(a);
            }
        }
        None
    }

    fn assist_page(&mut self, offset: u32) -> bool {
        let (Some((scan_id, _)), Some(limit)) = (self.assist.scan, PageLimit::new(500)) else {
            return false;
        };
        self.assist_call(
            PipeCall::ScanCandidates(CandidatesParams {
                scan_id,
                offset,
                limit,
            }),
            BrokerWork::Page(offset),
        )
    }

    fn assist_reload_failed(a: &mut AssistantUi) {
        a.pane.on_failure(Some(FailReason::Error(
            "Purge could not refresh the leftover list. Check again to see the current list."
                .into(),
        )));
    }

    pub(crate) fn assist_refreshing(&self) -> bool {
        matches!(
            self.assist.broker,
            Some((
                _,
                BrokerWork::Annotate(_) | BrokerWork::Probes(_) | BrokerWork::Page(_)
            ))
        )
    }

    pub(crate) fn discard_assist_preview(&mut self) {
        self.assist.draft = None;
    }

    pub(crate) fn stop_assist_test(&mut self, a: &mut AssistantUi) {
        if self.assist.flight.as_ref().is_some_and(|f| f.test) {
            self.assist.cancel();
            a.testing = false;
        }
    }

    pub(crate) fn start_assist_test(&mut self, a: &mut AssistantUi, ready: Ready) {
        if self.assist.flight.is_some() || test_ready(&a.settings).as_ref() != Some(&ready) {
            return;
        }
        let (Some(endpoint), Some(outbox)) = (&ready.endpoint, a.outbox.clone()) else {
            return;
        };
        let start = provider(endpoint, ready.reach, a.sample, outbox, true).and_then(|assistant| {
            self.assist
                .spawn(ready, assistant.service(), true, move |cancel| {
                    let started = std::time::Instant::now();
                    Completed::Test(
                        assistant
                            .models(cancel)
                            .map(|models| (started.elapsed().as_millis() as u64, models)),
                    )
                })
        });
        match start {
            Ok(()) => {
                a.testing = true;
                a.message = None;
                a.models.clear();
            }
            Err(e) => a.message = pane_failure(e, "").map(|e| e.text()),
        }
    }
}
