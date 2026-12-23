//! The assistant I/O stays in the medium window. Only an approved, still-current draft can be sent.

mod outside;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::mpsc::{Receiver, Sender, channel};

use purge_assist::{
    Assistant, Cancel, ClaudeRefusal, Failure, Outbox, OutboxEntry, Prepared, Secret,
};
use purge_model::agent::{ProbeVerdict, plain_text};
use purge_rpc::methods::{CandidateRow, CandidatesParams, PageLimit};
use purge_ui_model::assist::settings::ServiceSettingsIdentity;
use purge_ui_model::assist::{
    AssistPane, AssistRequest, AssistSettings, Card, Endpoint, EndpointId, FailReason, PaneState,
    ProviderKind, Reach, Ready, Task, text,
};
use purge_ui_model::leftovers::LeftoversPhase;
use sha2::{Digest, Sha256};

use super::{Link, Owner, Pending, flow};
use crate::flow::Opened;
use crate::model::Model;
use purge_client::{Answer, CallId, ClientError, Wake};
use purge_rpc::methods::{PipeCall, ScanId};

pub enum Dialog {
    Consent(Destination),
    OutsideConsent(Opened),
    ShareScan {
        app: String,
        body: Arc<str>,
        opened: Opened,
    },
    Preview {
        destination: Destination,
        body: String,
        summary: PreviewSummary,
    },
    ProviderPicker,
    LoadModels {
        destination: Destination,
        request: CatalogueRequest,
    },
    RemoveService {
        endpoint: Endpoint,
        active: bool,
    },
    Test {
        destination: Destination,
        ready: Ready,
        generation: u64,
    },
    Outbox,
    Answer {
        index: usize,
        scan: Option<(ScanId, u64)>,
    },
    ClearOutbox,
    ResetSettings(crate::prefs::ResetTarget, Opened),
    Shutdown(Opened),
}

pub struct PreviewSummary {
    pub task: String,
    pub question: Option<String>,
    pub included: String,
    pub reach: Reach,
    pub model: String,
}

pub struct RequestResult {
    pub task: String,
    pub question: Option<String>,
    pub service: String,
    pub destination: String,
    pub model: String,
    pub time: String,
    pub stage: RequestStage,
    pub cards: std::ops::Range<usize>,
    pub retry: Option<Task>,
    pub attempt: Arc<OnceLock<String>>,
}

pub enum RequestStage {
    Preparing,
    Waiting,
    Answered,
    Stopped,
    Failed(FailReason),
}

pub struct Destination {
    pub name: String,
    pub address: String,
    /// Present for CLIs only: their model is passed as an argument rather than in the body.
    pub cli_model: Option<String>,
    pub opened: Opened,
    pub has_key: bool,
}

impl Destination {
    pub fn for_catalogue(endpoint: &Endpoint) -> Self {
        use purge_assist::CatalogueRoute;
        let suffix = match endpoint.kind {
            ProviderKind::Ollama => CatalogueRoute::Ollama.path(),
            ProviderKind::Anthropic => CatalogueRoute::Anthropic.path(),
            ProviderKind::OpenAiCompatible => CatalogueRoute::OpenAi.path(),
            ProviderKind::ClaudeCli | ProviderKind::CodexCli => return Self::new(endpoint, None),
        };
        let address = endpoint
            .address
            .parse::<purge_assist::Endpoint>()
            .map_or_else(
                |_| endpoint.consent_key(),
                |endpoint| format!("{endpoint}{suffix}"),
            );
        Self::new(endpoint, Some(&address))
    }

    pub fn new(endpoint: &Endpoint, address: Option<&str>) -> Self {
        let name = match endpoint.kind {
            ProviderKind::ClaudeCli => text::CLAUDE_CLI.to_owned(),
            ProviderKind::CodexCli => text::CODEX_CLI.to_owned(),
            _ => endpoint.name.clone(),
        };
        let cli = endpoint.kind.is_cli();
        Self {
            name,
            address: if cli {
                endpoint.address.clone()
            } else {
                address.map_or_else(|| endpoint.consent_key(), str::to_owned)
            },
            cli_model: cli.then(|| {
                if endpoint.model.is_empty() {
                    text::DEFAULT_MODEL.to_owned()
                } else {
                    endpoint.model.clone()
                }
            }),
            opened: Opened::default(),
            has_key: endpoint.kind.takes_key() && endpoint.has_key,
        }
    }
}

impl Dialog {
    pub fn opened(&self) -> Option<&Opened> {
        match self {
            Self::OutsideConsent(opened)
            | Self::ShareScan { opened, .. }
            | Self::ResetSettings(_, opened)
            | Self::Shutdown(opened) => Some(opened),
            _ => self.destination().map(|destination| &destination.opened),
        }
    }

    pub fn destination(&self) -> Option<&Destination> {
        match self {
            Self::Consent(destination)
            | Self::Preview { destination, .. }
            | Self::LoadModels { destination, .. }
            | Self::Test { destination, .. } => Some(destination),
            _ => None,
        }
    }
}

enum ServiceTarget {
    New,
    Saved(ServiceSettingsIdentity),
    Removed,
}

pub struct ServiceEditor {
    pub original: Endpoint,
    target: ServiceTarget,
    pub conflicted: bool,
    pub destination: String,
    remove_key: Option<Endpoint>,
    removal_reset: bool,
    key_needs_reentry: bool,
}

pub type DraftKey = (EndpointId, Secret);

pub struct CatalogueRequest {
    pub endpoint: Endpoint,
    pub key: Option<Secret>,
    pub generation: u64,
}

pub struct ServiceSave {
    pub generation: u64,
    pub close_editor: bool,
    pub reset: bool,
    pub result: Receiver<Result<SavedServices, ServiceSaveError>>,
}

pub struct SavedServices {
    pub settings: AssistSettings,
    pub cleanup_pending: bool,
}

impl From<AssistSettings> for SavedServices {
    fn from(settings: AssistSettings) -> Self {
        Self {
            settings,
            cleanup_pending: false,
        }
    }
}

pub enum ServiceSaveError {
    Stale(Box<AssistSettings>),
    FailedAfterPublish(&'static str, Box<AssistSettings>),
    Unreadable(crate::prefs::ResetTarget, &'static str),
    Failed(&'static str),
}

impl ServiceEditor {
    pub fn new(original: Endpoint, identity: Option<ServiceSettingsIdentity>) -> Self {
        Self {
            destination: original.consent_key(),
            original,
            target: identity.map_or(ServiceTarget::New, ServiceTarget::Saved),
            conflicted: false,
            remove_key: None,
            removal_reset: false,
            key_needs_reentry: false,
        }
    }

    pub fn stored_endpoint<'a>(&self, settings: &'a AssistSettings) -> Option<&'a Endpoint> {
        let ServiceTarget::Saved(identity) = &self.target else {
            return None;
        };
        if !settings.continues_service_history(identity) {
            return None;
        }
        settings.endpoint(self.original.id).filter(|endpoint| {
            endpoint.kind == self.original.kind && endpoint.preset == self.original.preset
        })
    }

    fn rebase(&mut self, settings: &AssistSettings) {
        let stored = self.stored_endpoint(settings);
        if matches!(self.target, ServiceTarget::Saved(_)) {
            self.target = if stored.is_some() {
                ServiceTarget::Saved(settings.service_identity())
            } else {
                ServiceTarget::Removed
            };
        }
        if self.remove_key.as_ref().is_some_and(|selected| {
            !stored.is_some_and(|saved| {
                saved.has_key
                    && saved.consent_key() == selected.consent_key()
                    && saved.credential_id == selected.credential_id
                    && saved.key_generation == selected.key_generation
            })
        }) {
            self.remove_key = None;
            self.removal_reset = true;
        }
        self.conflicted = true;
    }

    pub fn removes_key(&self) -> bool {
        self.remove_key.is_some()
    }

    pub fn toggle_key_removal(&mut self, settings: &AssistSettings) {
        if self.remove_key.take().is_none() {
            self.remove_key = self
                .stored_endpoint(settings)
                .filter(|e| e.has_key && e.consent_key() == self.destination)
                .cloned();
        }
        self.removal_reset = false;
        self.key_needs_reentry = false;
    }

    pub fn cancel_key_removal(&mut self) {
        self.remove_key = None;
        self.removal_reset = false;
    }

    pub fn key_removal_notice(&self, settings: &AssistSettings) -> Option<&'static str> {
        self.removal_reset.then(|| {
            if self.stored_endpoint(settings).is_some_and(|e| {
                e.has_key && e.credential_id.is_some() && e.consent_key() == self.destination
            }) {
                text::DRAFT_KEY_REMOVAL_RESET
            } else {
                text::DRAFT_KEY_REMOVAL_NOT_APPLIED
            }
        })
    }

    pub fn key_cleared(&mut self) {
        self.key_needs_reentry = true;
    }

    pub fn key_entered(&mut self) {
        self.key_needs_reentry = false;
        self.cancel_key_removal();
    }

    pub fn conflict_notice(&self) -> Option<&'static str> {
        self.conflicted.then_some({
            if matches!(self.target, ServiceTarget::Removed) {
                text::DRAFT_SERVICE_REMOVED
            } else {
                text::DRAFT_SETTINGS_CHANGED
            }
        })
    }

    pub fn conflict_action(&self) -> Option<&'static str> {
        self.conflicted.then(|| {
            if matches!(self.target, ServiceTarget::Removed) {
                "Save as new"
            } else if self.original.kind == ProviderKind::Anthropic && self.removes_key() {
                "Save changes"
            } else {
                "Reapply and use"
            }
        })
    }

    pub fn key_notice(&self) -> Option<&'static str> {
        self.key_needs_reentry.then_some(text::DRAFT_KEY_REENTER)
    }
}

#[derive(Default)]
pub enum Catalogue {
    #[default]
    Idle,
    Loading,
    Loaded(Vec<String>),
    Failed(String),
}

pub struct AssistantUi {
    pub settings: AssistSettings,
    pub settings_unreadable: bool,
    pub settings_unavailable: Option<&'static str>,
    pub reset_target: Option<crate::prefs::ResetTarget>,
    pub settings_reloaded: bool,
    pub pane: AssistPane,
    pub open: bool,
    pub requests: VecDeque<AssistRequest>,
    pub dialog: Option<Dialog>,
    pub editor: Option<ServiceEditor>,
    pub catalogue: Catalogue,
    pub pending_settings: Option<(AssistSettings, Option<DraftKey>)>,
    pub editor_generation: u64,
    pub saving: bool,
    pub history_loading: bool,
    pub history_message: Option<&'static str>,
    pub history_job: Option<Receiver<Result<Vec<OutboxEntry>, &'static str>>>,
    pub history_clear: Option<Receiver<Result<Vec<OutboxEntry>, &'static str>>>,
    pub service_save: Option<ServiceSave>,
    pub persisted: Option<crate::prefs::Store>,
    pub results: Vec<RequestResult>,
    active_request: Option<usize>,
    pub evidence_return: Option<crate::ui::Id>,
    pub history_attempt: Option<String>,
    pub mcp_last_share: Option<String>,
    pub evidence_tab: bool,
    pub item_question: Option<purge_rpc::methods::CandidateRef>,
    pub program_question: bool,
    pub program_preview: bool,
    pub scan_opened: Option<String>,
    pub testing: bool,
    pub refreshing: bool,
    pub can_stop_probe: bool,
    pub open_settings: bool,
    pub message: Option<String>,
    pub entries: Vec<OutboxEntry>,
    pub entry: Option<usize>,
    pub probe_lines: HashMap<usize, String>,
    pub suggested_items: HashMap<usize, purge_rpc::methods::CandidateRef>,
    pub scroll_to_settings: bool,
    pub outbox: Option<Arc<Outbox>>,
    pub sample: bool,
    pub mcp_connected: bool,
    pub mcp_unavailable: bool,
}

impl AssistantUi {
    fn start_result(&mut self, task: Task, program: &str) {
        if self.active_request.is_some() {
            return;
        }
        let Some(endpoint) = self.settings.active() else {
            return;
        };
        let destination = Destination::new(endpoint, None);
        let (label, question) = match &task {
            Task::Review => ("Review uncertain items", None),
            Task::Look => ("Suggest places to check", None),
            Task::Explain { .. } => ("Explain an item", None),
            Task::Ask { question, .. } => ("Question", Some(question.clone())),
        };
        let first = self.pane.cards().len();
        self.active_request = Some(self.results.len());
        self.results.push(RequestResult {
            task: format!("{label} · {program}"),
            question,
            service: destination.name,
            destination: destination.address,
            model: destination
                .cli_model
                .unwrap_or_else(|| endpoint.model.clone()),
            time: crate::clock::now().today().d_mmm_yyyy_hh_mm(),
            stage: RequestStage::Preparing,
            cards: first..first,
            retry: Some(task),
            attempt: Arc::default(),
        });
    }

    pub fn discard_request(&mut self) {
        if let Some(index) = self.active_request.take() {
            self.results.remove(index);
        }
    }

    fn finish_request(&mut self, stage: RequestStage) {
        if let Some(index) = self.active_request.take() {
            let result = &mut self.results[index];
            result.stage = stage;
            result.cards.end = self.pane.cards().len();
        }
    }

    fn outside_result(&mut self, first: usize, task: &str, attempt: Option<String>) {
        let end = self.pane.cards().len();
        if first < end {
            self.results.push(RequestResult {
                task: task.into(),
                question: None,
                service: "Outside client".into(),
                destination: String::new(),
                model: String::new(),
                time: crate::clock::now().today().d_mmm_yyyy_hh_mm(),
                stage: RequestStage::Answered,
                cards: first..end,
                retry: None,
                attempt: Arc::new(attempt.map_or_else(OnceLock::new, OnceLock::from)),
            });
        }
    }
    pub fn new(sample: bool) -> Self {
        let outbox = sample.then(Outbox::memory);
        Self {
            settings: AssistSettings::new(),
            settings_unreadable: false,
            settings_unavailable: None,
            reset_target: None,
            settings_reloaded: false,
            pane: AssistPane::new(),
            open: false,
            requests: VecDeque::new(),
            dialog: None,
            editor: None,
            catalogue: Catalogue::Idle,
            pending_settings: None,
            editor_generation: 0,
            saving: false,
            history_loading: false,
            history_message: None,
            history_job: None,
            history_clear: None,
            service_save: None,
            persisted: None,
            results: Vec::new(),
            active_request: None,
            evidence_return: None,
            history_attempt: None,
            mcp_last_share: None,
            evidence_tab: false,
            item_question: None,
            program_question: false,
            program_preview: false,
            scan_opened: None,
            testing: false,
            refreshing: false,
            can_stop_probe: false,
            open_settings: false,
            message: None,
            entries: Vec::new(),
            entry: None,
            probe_lines: HashMap::new(),
            suggested_items: HashMap::new(),
            scroll_to_settings: false,
            outbox: outbox.map(Arc::new),
            sample,
            mcp_connected: false,
            mcp_unavailable: false,
        }
    }

    pub fn ready(&self) -> Option<Ready> {
        self.settings.ready()
    }

    pub fn shutdown_prompt(&self) -> bool {
        matches!(self.dialog, Some(Dialog::Shutdown(_)))
    }
}

/// Credential names bind the saved id to its destination, even across concurrent windows.
pub fn credential(endpoint: &Endpoint) -> String {
    if let Some(id) = &endpoint.credential_id {
        return purge_assist::key_name(id);
    }
    let address = format!("{:?}:{}", endpoint.kind, endpoint.consent_key());
    purge_assist::key_name(&format!(
        "{}-{}",
        endpoint.id.0,
        purge_model::exec::op::Sha256Hex::from(<[u8; 32]>::from(Sha256::digest(address)))
    ))
}

enum KeySource {
    Preview,
    Saved,
    Draft(Secret),
}

enum SavedApproval<'a> {
    Request(&'a Ready),
    Test(&'a Ready),
    Catalogue(&'a Endpoint),
}

struct DiskSettings {
    lease: crate::prefs::AssistantLease,
    settings: AssistSettings,
}

impl DiskSettings {
    fn read(store: &crate::prefs::Store) -> std::io::Result<Self> {
        let lease = store.assistant_lock(false)?;
        let settings = lease.read()?;
        lease.check_current()?;
        Ok(Self { lease, settings })
    }
}

fn settings_check_failure(error: &std::io::Error) -> Failure {
    if error.kind() == std::io::ErrorKind::TimedOut {
        Failure::SettingsBusy
    } else {
        Failure::ApprovalChanged
    }
}

impl AssistantUi {
    pub(crate) fn note_settings_failure(&mut self, error: &std::io::Error) {
        if let Some(target) = crate::prefs::ResetTarget::from_error(error) {
            self.note_unreadable_settings(target.clone());
        } else {
            let message = crate::prefs::AssistantFolderUnavailable::from_error(error).map_or(
                text::SETTINGS_DIRECTORY_UNAVAILABLE,
                crate::prefs::AssistantFolderUnavailable::message,
            );
            self.note_folder_failure(message);
        }
    }

    pub(crate) fn note_unreadable_settings(&mut self, target: crate::prefs::ResetTarget) {
        self.settings_unreadable = true;
        self.settings_unavailable = None;
        self.reset_target = Some(target);
        self.message = None;
    }

    pub(crate) fn note_folder_failure(&mut self, message: &'static str) {
        self.settings_unreadable = false;
        self.settings_unavailable = Some(message);
        self.reset_target = None;
        self.message = Some(message.into());
    }

    pub(crate) fn clear_settings_failure(&mut self) {
        self.settings_unreadable = false;
        self.settings_unavailable = None;
        self.reset_target = None;
    }

    pub(crate) fn open_reset_dialog(&mut self) -> bool {
        let Some(target) = self.reset_target.clone() else {
            return false;
        };
        self.dialog = Some(Dialog::ResetSettings(target, Default::default()));
        true
    }

    pub(crate) fn use_assistant_folder(&mut self, root: Arc<crate::prefs::AssistantRoot>) {
        self.outbox = Some(Arc::new(Outbox::with_files(
            "outbox.jsonl",
            purge_assist::MAX_OUTBOX_BYTES,
            root,
        )));
    }

    pub(crate) fn accept_disk_settings(&mut self, settings: &AssistSettings) {
        if self.settings.same_revision(settings) {
            self.clear_settings_failure();
        } else {
            self.service_settings_changed(settings.clone());
        }
    }

    pub(crate) fn service_settings_changed(&mut self, settings: AssistSettings) {
        self.settings = settings;
        self.clear_settings_failure();
        self.settings_reloaded = true;
        self.pending_settings = None;
        if !self.shutdown_prompt() {
            self.dialog = None;
        }
        self.editor_generation = self.editor_generation.wrapping_add(1);
        if let Some(editor) = &mut self.editor {
            editor.rebase(&self.settings);
            self.message = None;
        } else {
            self.message = Some(text::SETTINGS_CHANGED_ELSEWHERE.into());
        }
    }
}

struct Verified<T> {
    result: Result<T, Failure>,
    disk: Option<DiskSettings>,
    settings_error: Option<std::io::Error>,
}

impl<T> Verified<T> {
    fn local(result: Result<T, Failure>) -> Self {
        Self {
            result,
            disk: None,
            settings_error: None,
        }
    }

    fn accept(
        self,
        a: &mut AssistantUi,
        approval: Option<SavedApproval<'_>>,
    ) -> (Result<T, Failure>, Option<DiskSettings>) {
        if let Some(error) = self.settings_error {
            a.note_settings_failure(&error);
        }
        let matches = match (&self.disk, approval) {
            (Some(disk), Some(approval)) => {
                a.accept_disk_settings(&disk.settings);
                approval.matches(&a.settings)
            }
            _ => true,
        };
        (
            if matches {
                self.result
            } else {
                Err(Failure::ApprovalChanged)
            },
            self.disk,
        )
    }
}

impl SavedApproval<'_> {
    fn lock(
        &self,
        store: Option<&crate::prefs::Store>,
    ) -> Result<Option<crate::prefs::AssistantLease>, Failure> {
        let Some(store) = store else { return Ok(None) };
        let disk = DiskSettings::read(store).map_err(|error| settings_check_failure(&error))?;
        if !self.matches(&disk.settings) {
            return Err(Failure::ApprovalChanged);
        }
        Ok(Some(disk.lease))
    }

    fn matches(&self, settings: &AssistSettings) -> bool {
        match self {
            Self::Request(ready) => settings.ready().as_ref() == Some(*ready),
            Self::Test(ready) => test_ready(settings).as_ref() == Some(*ready),
            Self::Catalogue(draft) => settings.endpoint(draft.id).is_some_and(|saved| {
                saved.has_key
                    && saved.key_generation == draft.key_generation
                    && saved.credential_id == draft.credential_id
                    && saved.kind == draft.kind
                    && saved.consent_key() == draft.consent_key()
            }),
        }
    }

    fn complete<T>(
        &self,
        store: Option<&crate::prefs::Store>,
        result: Result<T, Failure>,
    ) -> Verified<T> {
        let Some(store) = store else {
            return Verified::local(result);
        };
        match DiskSettings::read(store) {
            Ok(disk) => {
                let result = if self.matches(&disk.settings) {
                    result
                } else {
                    Err(Failure::ApprovalChanged)
                };
                Verified {
                    result,
                    disk: Some(disk),
                    settings_error: None,
                }
            }
            Err(error) => Verified {
                result: Err(settings_check_failure(&error)),
                disk: None,
                settings_error: (error.kind() != std::io::ErrorKind::TimedOut).then_some(error),
            },
        }
    }
}

fn provider(
    endpoint: &Endpoint,
    reach: Reach,
    sample: bool,
    outbox: Arc<Outbox>,
    listing: bool,
    source: KeySource,
) -> Result<Assistant, Failure> {
    use purge_assist::{CliKind, FakeReply, FakeScript, ProviderConfig};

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
            match source {
                KeySource::Preview => return Ok(None),
                KeySource::Draft(key) => return Ok(Some(key)),
                KeySource::Saved => {}
            }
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
        let model = if listing {
            if endpoint.kind.is_cli() {
                String::new()
            } else {
                "choose-after-listing".to_owned()
            }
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
                key: key()?,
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
        return Err(Failure::Config(text::FAILED_CONFIG.into()));
    }
    Ok(assistant)
}

struct Draft {
    prepared: Prepared,
    ready: Ready,
    task: Task,
}

#[derive(Clone, Copy)]
enum BrokerWork {
    View,
    OutsideView,
    RefreshForProbes {
        rev: u32,
        reload: bool,
    },
    Annotate(u32),
    Probes {
        rev: u32,
        stopping: bool,
        reload: bool,
    },
    Page(u32),
}

enum Completed {
    Answer(Verified<purge_assist::Answer>),
    Test(Verified<u64>),
}

struct Flight {
    id: CallId,
    cancel: Cancel,
    ready: Ready,
    generation: Option<u64>,
    service: String,
}

pub(super) struct Work {
    scan: Option<(ScanId, u64)>,
    scan_generation: Option<u64>,
    broker: Option<(CallId, BrokerWork)>,
    rows: Vec<CandidateRow>,
    draft: Option<Draft>,
    flight: Option<Flight>,
    catalogue: Option<CatalogueFlight>,
    tx: Sender<(CallId, Completed)>,
    rx: Receiver<(CallId, Completed)>,
    wake: Wake,
    outside: outside::Outside,
    queued_probes: Option<QueuedProbes>,
}

fn catalogue_recovery(mut message: String, native_ollama: bool) -> String {
    if native_ollama {
        message.push_str(" Start Ollama at that address, then refresh models.");
    }
    message
}

struct CatalogueFlight {
    cancel: Cancel,
    result: Receiver<Verified<Vec<String>>>,
    saved: Option<Endpoint>,
    address: String,
    native_ollama: bool,
    generation: u64,
}

struct QueuedProbes {
    params: purge_rpc::assist::ProbesParams,
    connection: Option<u64>,
}

impl Work {
    pub(super) fn new(wake: Wake) -> Self {
        let (tx, rx) = channel();
        Self {
            scan: None,
            scan_generation: None,
            broker: None,
            rows: Vec::new(),
            draft: None,
            flight: None,
            catalogue: None,
            tx,
            rx,
            outside: outside::Outside::with_wake(wake.clone()),
            wake,
            queued_probes: None,
        }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        self.cancel();
        self.cancel_catalogue();
    }
}

impl Work {
    fn cancel_catalogue(&mut self) {
        if let Some(flight) = self.catalogue.take() {
            flight.cancel.cancel();
        }
    }
    fn cancel(&mut self) {
        if let Some(flight) = self.flight.take() {
            flight.cancel.cancel();
        }
    }

    fn spawn(
        &mut self,
        ready: Ready,
        service: String,
        generation: Option<u64>,
        run: impl FnOnce(&Cancel) -> Completed + Send + 'static,
    ) -> Result<(), Failure> {
        let id = CallId::next();
        let cancel = Cancel::new();
        let flight = Flight {
            id,
            cancel: cancel.clone(),
            ready,
            generation,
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
            .map_err(|_| Failure::Config(text::FAILED_CONFIG.into()))?;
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
    })
}

fn pane_failure(error: Failure, service: &str) -> Option<FailReason> {
    Some(match error {
        Failure::Offline {
            service: address, ..
        } => FailReason::Offline {
            address: if service.is_empty() {
                address
            } else {
                service.to_owned()
            },
        },
        Failure::TimedOut => FailReason::Offline {
            address: service.to_owned(),
        },
        Failure::Tls { .. } => FailReason::Error(text::FAILED_TLS.into()),
        Failure::KeyMissing => FailReason::Setup(text::FAILED_KEY_MISSING.into()),
        Failure::KeyRefused => FailReason::KeyRefused,
        Failure::Declined => FailReason::Declined,
        Failure::BadAnswer(_) => FailReason::BadAnswer,
        Failure::Busy { .. } => FailReason::Busy,
        Failure::TooLarge => FailReason::TooLarge,
        Failure::Cancelled => return None,
        Failure::Redirected { .. } => FailReason::Error(text::FAILED_REDIRECT.into()),
        Failure::Service { status, message } => FailReason::Service {
            status,
            message: plain_text(&message, 200).0,
        },
        Failure::Config(_) => FailReason::Setup(text::FAILED_CONFIG.into()),
        Failure::ApprovalChanged => FailReason::Setup(text::FAILED_DRAFT_CHANGED.into()),
        Failure::SettingsBusy => FailReason::Setup(text::SETTINGS_READ_BUSY.into()),
        Failure::BadView(_) => FailReason::Setup(text::FAILED_VIEW.into()),
        Failure::Outbox(message) if message.ends_with(text::SETTINGS_DIRECTORY_REPLACED) => {
            FailReason::Setup(text::SETTINGS_DIRECTORY_REPLACED.into())
        }
        Failure::Outbox(message) if message.ends_with(text::SETTINGS_DIRECTORY_UNAVAILABLE) => {
            FailReason::Setup(text::SETTINGS_DIRECTORY_UNAVAILABLE.into())
        }
        Failure::Outbox(_) => FailReason::Setup(text::FAILED_OUTBOX.into()),
        Failure::OutboxOutcome(_) => FailReason::Setup(text::FAILED_OUTBOX_OUTCOME.into()),
        Failure::CliMissing { .. } => FailReason::Setup(text::FAILED_CLI_MISSING.into()),
        Failure::CliRefused(_) => FailReason::Setup(text::FAILED_CLI_REFUSED.into()),
        Failure::CodexFeatureOn(name) => {
            FailReason::Setup(text::failed_codex_feature_on(&name).into())
        }
        Failure::CodexFeatureUnverified(name) => {
            FailReason::Setup(text::failed_codex_feature_unverified(&name).into())
        }
        Failure::ToolUse(name) => FailReason::Error(text::failed_claude_tool_call(&name).into()),
        Failure::ClaudeRefused(reason) => {
            let message = match reason {
                ClaudeRefusal::ToolsNotListed => text::failed_claude(text::CLAUDE_TOOLS_NOT_LISTED),
                ClaudeRefusal::ToolOffered(name) => text::failed_claude_tool_offered(&name),
                ClaudeRefusal::McpServersNotListed => {
                    text::failed_claude(text::CLAUDE_MCP_NOT_LISTED)
                }
                ClaudeRefusal::McpServer(name) => text::failed_claude_mcp(&name),
                ClaudeRefusal::SkillsNotReadable => {
                    text::failed_claude(text::CLAUDE_SKILLS_NOT_READABLE)
                }
                ClaudeRefusal::Skill(name) => text::failed_claude_skill(&name),
                ClaudeRefusal::PluginsNotReadable => {
                    text::failed_claude(text::CLAUDE_PLUGINS_NOT_READABLE)
                }
                ClaudeRefusal::Plugin(name) => text::failed_claude_plugin(&name),
                ClaudeRefusal::Hook(name) => text::failed_claude_hook(&name),
                ClaudeRefusal::ToolIdMissing => {
                    text::failed_cli_during_run(text::CLAUDE_TOOL_ID_MISSING)
                }
                ClaudeRefusal::UnexpectedInput => {
                    text::failed_cli_during_run(text::CLAUDE_UNEXPECTED_INPUT)
                }
                ClaudeRefusal::UnexpectedToolResult => {
                    text::failed_cli_during_run(text::CLAUDE_UNEXPECTED_TOOL_RESULT)
                }
            };
            FailReason::Error(message.into())
        }
        Failure::CodexItem(name) => FailReason::Error(text::failed_codex_item(&name).into()),
        Failure::CliFailed(_) => FailReason::Error(text::FAILED_CLI.into()),
    })
}

impl Link {
    pub(crate) fn quiesce_assist(&mut self, a: &mut AssistantUi) {
        let active = self.assist.flight.is_some();
        self.assist.cancel();
        self.assist.cancel_catalogue();
        (self.assist.tx, self.assist.rx) = channel();
        self.assist.draft = None;
        self.assist.outside.stop(a);
        a.requests.clear();
        a.testing = false;
        a.catalogue = Catalogue::Idle;
        if active {
            a.pane.on_failure(None);
        }
    }

    pub(super) fn assist_pump(&mut self, model: &mut Model) -> bool {
        if model.assist.saving {
            return false;
        }
        let leftovers = &model.flow.leftovers;
        let scan = leftovers
            .scan()
            .zip(self.broker.session(Owner::Leftovers))
            .filter(|_| leftovers.phase() == LeftoversPhase::Review)
            .map(|(scan, broker)| (scan.scan_id, broker.session()));
        let generation = leftovers.scan_generation();
        let a = &mut model.assist;
        let mut changed = false;
        if self.assist.scan != scan || self.assist.scan_generation != generation {
            self.assist.scan = scan;
            self.assist.scan_generation = generation;
            self.assist.broker = None;
            self.assist.queued_probes = None;
            self.assist.outside.reset(a);
            self.assist.rows.clear();
            self.assist.draft = None;
            if self
                .assist
                .flight
                .as_ref()
                .is_some_and(|f| f.generation.is_none())
            {
                self.assist.cancel();
            }
            a.open = false;
            a.evidence_tab = false;
            a.item_question = None;
            a.program_question = false;
            a.program_preview = false;
            a.scan_opened = scan.map(|_| crate::clock::now().today().d_mmm_hh_mm());
            a.requests.clear();
            a.probe_lines.clear();
            a.suggested_items.clear();
            a.results.clear();
            a.active_request = None;
            a.evidence_return = None;
            if matches!(
                a.dialog,
                Some(Dialog::Preview { .. } | Dialog::Answer { .. })
            ) {
                a.dialog = None;
            }
            a.pane = AssistPane::new();
            if let Some((scan, _)) = scan {
                a.pane.show_scan(scan);
            }
            changed = true;
        }
        if self.assist.flight.as_ref().is_some_and(|f| {
            let current = if f.generation.is_some() {
                test_ready(&a.settings)
            } else {
                a.ready()
            };
            current.as_ref() != Some(&f.ready)
                || f.generation
                    .is_some_and(|generation| generation != a.editor_generation)
        }) {
            let test = self
                .assist
                .flight
                .as_ref()
                .is_some_and(|f| f.generation.is_some());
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
                Completed::Answer(result) => {
                    let (result, _guard) =
                        result.accept(a, Some(SavedApproval::Request(&flight.ready)));
                    match result {
                        Ok(answer) => {
                            let cut = answer
                                .dropped
                                .iter()
                                .any(|d| d.part == "answer" && d.why == purge_assist::DropWhy::Cut);
                            let dropped = answer.dropped.len() - usize::from(cut);
                            a.requests.extend(a.pane.on_outcome(Ok(answer.out)));
                            if cut {
                                a.pane.report_notice(text::ANSWER_LIMIT);
                            }
                            a.pane.report_dropped(dropped);
                            if answer.history_warning {
                                a.pane.report_notice(text::ANSWER_HISTORY_WARNING);
                            }
                            let stage = match a.pane.state(&a.settings) {
                                PaneState::Failed(reason) => RequestStage::Failed(reason),
                                _ => RequestStage::Answered,
                            };
                            a.finish_request(stage);
                        }
                        Err(error) => a.pane.on_failure(pane_failure(error, &flight.service)),
                    }
                }
                Completed::Test(result) => {
                    a.testing = false;
                    if flight.generation != Some(a.editor_generation) || a.editor.is_some() {
                        continue;
                    }
                    let (result, _guard) =
                        result.accept(a, Some(SavedApproval::Test(&flight.ready)));
                    match result {
                        Ok(millis) => {
                            a.message =
                                Some(if flight.ready.endpoint.is_some_and(|e| e.kind.is_cli()) {
                                    text::executable_checked(millis)
                                } else {
                                    text::test_answered(millis)
                                });
                        }
                        Err(error) => {
                            a.message = pane_failure(error, &flight.service).map(|e| e.text())
                        }
                    }
                }
            }
            changed = true;
        }
        if let Some(flight) = &self.assist.catalogue {
            use std::sync::mpsc::TryRecvError;
            let result = match flight.result.try_recv() {
                Ok(result) => Some(result),
                Err(TryRecvError::Disconnected) => Some(Verified::local(Err(Failure::Cancelled))),
                Err(TryRecvError::Empty) => None,
            };
            if let Some(result) = result {
                if flight.generation == a.editor_generation {
                    let (result, _guard) =
                        result.accept(a, flight.saved.as_ref().map(SavedApproval::Catalogue));
                    a.catalogue = match result {
                        Ok(mut models) => {
                            models.retain(|model| {
                                !model.is_empty()
                                    && model.chars().count() <= purge_model::MAX_MODEL_CHARS
                                    && !model.chars().any(|c| {
                                        c.is_whitespace() || purge_model::agent::is_hidden_char(c)
                                    })
                            });
                            models.sort_unstable();
                            models.dedup();
                            Catalogue::Loaded(models)
                        }
                        Err(Failure::TimedOut) => Catalogue::Failed(catalogue_recovery(
                            text::catalogue_timeout(&flight.address),
                            flight.native_ollama,
                        )),
                        Err(Failure::Offline { .. }) => Catalogue::Failed(catalogue_recovery(
                            text::failed_offline(&flight.address),
                            flight.native_ollama,
                        )),
                        Err(error) => Catalogue::Failed(
                            pane_failure(error, &flight.address)
                                .map_or_else(|| text::CATALOGUE_STOPPED.into(), |e| e.text()),
                        ),
                    };
                }
                self.assist.catalogue = None;
                changed = true;
            }
        }
        changed |= self.pump_outside(model);
        while let Some(request) = model.assist.requests.pop_front() {
            self.assist_request(model, request);
            changed = true;
        }
        let refreshing = self.assist_refreshing();
        changed |= model.assist.refreshing != refreshing;
        model.assist.refreshing = refreshing;
        let can_stop_probe = matches!(
            self.assist.broker,
            Some((
                _,
                BrokerWork::Probes {
                    stopping: false,
                    ..
                }
            ))
        );
        changed |= model.assist.can_stop_probe != can_stop_probe;
        model.assist.can_stop_probe = can_stop_probe;
        let a = &mut model.assist;
        if a.active_request.is_some() {
            match a.pane.state(&a.settings) {
                PaneState::Failed(reason) => a.finish_request(RequestStage::Failed(reason)),
                PaneState::Idle | PaneState::NotSetUp => a.finish_request(RequestStage::Stopped),
                _ => {}
            }
        }
        changed
    }

    fn assist_request(&mut self, model: &mut Model, request: AssistRequest) {
        let a = &mut model.assist;
        match request {
            AssistRequest::GetView(p) => {
                if let Some(task) = a.pane.preparing_task().cloned() {
                    a.start_result(task, model.flow.leftovers.program_name());
                }
                if !self.assist_call(PipeCall::AgentView(p), BrokerWork::View) {
                    a.pane
                        .on_failure(Some(FailReason::Setup(text::FAILED_SCAN_CLOSED.into())));
                }
            }
            AssistRequest::Prepare { task } => {
                a.start_result(task.clone(), model.flow.leftovers.program_name());
                let draft = (|| {
                    let ready = a
                        .ready()
                        .ok_or_else(|| Failure::Config("Choose a service in Settings.".into()))?;
                    let endpoint = ready
                        .endpoint
                        .as_ref()
                        .ok_or_else(|| Failure::Config("Choose a service in Settings.".into()))?;
                    let outbox = a
                        .outbox
                        .clone()
                        .ok_or_else(|| Failure::Outbox("Local AppData is unavailable".into()))?;
                    let assistant = provider(
                        endpoint,
                        ready.reach,
                        a.sample,
                        outbox,
                        false,
                        KeySource::Preview,
                    )?;
                    let view = &a
                        .pane
                        .view()
                        .ok_or_else(|| Failure::BadView("the scan changed".into()))?
                        .view;
                    let view_id = |item| {
                        a.pane.view_id(item).ok_or_else(|| {
                            Failure::BadView("the item is outside the shared scan".into())
                        })
                    };
                    let job = match &task {
                        Task::Review => purge_assist::Task::Review,
                        Task::Look => purge_assist::Task::Look,
                        Task::Explain { item } => {
                            purge_assist::Task::Explain { id: view_id(item)? }
                        }
                        Task::Ask { question, item } => purge_assist::Task::Ask {
                            question: match item {
                                Some(item) => format!("About item {}: {question}", view_id(item)?),
                                None => question.clone(),
                            },
                        },
                    };
                    let prepared = assistant.prepare(&job, view)?;
                    Ok::<_, Failure>(Draft {
                        prepared,
                        ready,
                        task,
                    })
                })();
                match draft {
                    Ok(draft) => {
                        a.requests
                            .extend(a.pane.on_prepared(draft.prepared.text(), &a.settings));
                        self.assist.draft = Some(draft);
                    }
                    Err(e) => {
                        let address = a.settings.active().map_or("", |e| e.address.as_str());
                        a.pane.on_failure(pane_failure(e, address));
                    }
                }
            }
            AssistRequest::ShowPreview { text } => {
                if let Some(draft) = &self.assist.draft
                    && let Some(endpoint) = &draft.ready.endpoint
                    && let Some(view) = a.pane.view()
                {
                    let task = match draft.prepared.task() {
                        purge_assist::Task::Review => "Review uncertain items".into(),
                        purge_assist::Task::Look => "Suggest places to check".into(),
                        purge_assist::Task::Explain { id } => view.view.item(*id).map_or_else(
                            || "Explain an item · shares this scan".into(),
                            |item| format!("Explain {} · shares this scan", item.place.render()),
                        ),
                        purge_assist::Task::Ask { .. } => (match &draft.task {
                            Task::Ask { item: Some(id), .. } => model.flow.leftovers.item(id),
                            _ => None,
                        })
                        .map_or_else(
                            || "Question · shares this scan".into(),
                            |item| {
                                format!("Question about {} · shares this scan", item.display_name)
                            },
                        ),
                    };
                    let question = match draft.prepared.task() {
                        purge_assist::Task::Ask { question } => Some(question.clone()),
                        _ => None,
                    };
                    if let Some(index) = a.active_request {
                        let result = &mut a.results[index];
                        result.task = task.clone();
                        result.destination = draft.prepared.service().to_owned();
                        if !draft.prepared.model().is_empty() {
                            result.model = draft.prepared.model().to_owned();
                        }
                    }
                    a.dialog = Some(Dialog::Preview {
                        destination: Destination::new(
                            endpoint,
                            (!a.sample).then_some(draft.prepared.service()),
                        ),
                        body: text,
                        summary: PreviewSummary {
                            task,
                            question,
                            included: format!(
                                "{} · {} candidate records · {} protected records · {} omitted",
                                view.view.app.name,
                                view.view.items.len(),
                                view.view.kept.len(),
                                view.view.omitted
                            ),
                            reach: draft.ready.reach,
                            model: draft.prepared.model().to_owned(),
                        },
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
                if let Some(draft) = draft.filter(|_| self.assist.flight.is_none() && !a.saving)
                    && let Some(outbox) = a.outbox.clone()
                {
                    let service = draft.prepared.service().to_owned();
                    let sample = a.sample;
                    let store = a.persisted.clone();
                    let ready = draft.ready.clone();
                    let attempt = a.active_request.map(|index| {
                        let result = &mut a.results[index];
                        result.stage = RequestStage::Waiting;
                        result.attempt.clone()
                    });
                    if let Err(e) =
                        self.assist
                            .spawn(draft.ready, service.clone(), None, move |cancel| {
                                let approval = SavedApproval::Request(&ready);
                                let result = (|| {
                                    let scope = approval.lock(store.as_ref())?;
                                    let endpoint =
                                        ready.endpoint.as_ref().ok_or(Failure::KeyMissing)?;
                                    let assistant = provider(
                                        endpoint,
                                        ready.reach,
                                        sample,
                                        outbox,
                                        false,
                                        KeySource::Saved,
                                    )?;
                                    drop(scope);
                                    assistant.send_guarded_recorded(
                                        &draft.prepared,
                                        cancel,
                                        || approval.lock(store.as_ref()),
                                        |id| {
                                            if let Some(attempt) = attempt {
                                                let _ = attempt.set(id.to_owned());
                                            }
                                        },
                                    )
                                })();
                                Completed::Answer(approval.complete(store.as_ref(), result))
                            })
                    {
                        a.pane.on_failure(pane_failure(e, &service));
                    }
                } else {
                    a.pane
                        .on_failure(Some(FailReason::Setup(text::FAILED_DRAFT_CHANGED.into())));
                }
            }
            AssistRequest::Stop => {
                a.finish_request(RequestStage::Stopped);
                if self
                    .assist
                    .flight
                    .as_ref()
                    .is_some_and(|f| f.generation.is_none())
                {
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
                    self.assist.outside.fail_proposal();
                }
            }
            AssistRequest::SubmitProbes(p) => {
                if matches!(self.assist.broker, Some((_, BrokerWork::Annotate(_)))) {
                    self.assist.queued_probes = Some(QueuedProbes {
                        params: p,
                        connection: self.assist.outside.submission_connection(),
                    });
                    return;
                }
                let rev = p.rev;
                if !self.assist_call(
                    PipeCall::AgentProbesSubmit(p),
                    BrokerWork::Probes {
                        rev,
                        stopping: false,
                        reload: false,
                    },
                ) {
                    a.pane.on_probes(Err("Scan closed".into()));
                    self.assist.outside.fail_proposal();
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
                a.open_settings = true;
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
                        && self.assist.scan_generation == model.flow.leftovers.scan_generation()
                });
        if !current {
            return None;
        }
        if matches!(work, BrokerWork::OutsideView) {
            self.outside_view_reply(model, result);
            return None;
        }
        // Translate broker-private ids and refusal details while the submitting view is still
        // available. This reply belongs only to the pending outside request.
        self.assist
            .outside
            .proposal_reply(a, work, &result, self.assist.queued_probes.is_some());
        let refresh = match (work, result) {
            (BrokerWork::View, Ok(Answer::AgentView(view))) => {
                a.requests.extend(a.pane.on_view(Ok(view)));
                false
            }
            (BrokerWork::View, _) => {
                a.pane
                    .on_failure(Some(FailReason::Setup(text::FAILED_SCAN_VIEW.into())));
                false
            }
            (BrokerWork::Annotate(rev), Ok(Answer::AgentAnnotated(result))) => {
                let refresh = result.rev != rev;
                let next_rev = result.rev;
                a.pane.on_annotated(Ok(result));
                if self.assist.queued_probes.is_some() {
                    if let Some((scan_id, _)) = self.assist.scan
                        && a.ready().is_some_and(|r| r.reach == Reach::OutsideClient)
                        && self.assist_call(
                            PipeCall::AgentView(purge_rpc::assist::AgentViewParams { scan_id }),
                            BrokerWork::RefreshForProbes {
                                rev: next_rev,
                                reload: refresh,
                            },
                        )
                    {
                        return None;
                    }
                    self.fail_queued_probes(a);
                }
                refresh
            }
            (BrokerWork::RefreshForProbes { rev, reload }, Ok(Answer::AgentView(view))) => {
                if let Some(queued) = self.assist.queued_probes.take() {
                    let mut probes = queued.params;
                    probes.rev = rev;
                    if view.view.rev == rev
                        && a.ready().is_some_and(|r| r.reach == Reach::OutsideClient)
                        && queued.connection.is_none_or(|connection| {
                            self.assist.outside.submission_current(connection)
                        })
                        && a.pane.set_outside_view(view)
                        && self.assist_call(
                            PipeCall::AgentProbesSubmit(probes),
                            BrokerWork::Probes {
                                rev,
                                stopping: false,
                                reload,
                            },
                        )
                    {
                        return None;
                    }
                    a.pane.on_probes(Err(text::FAILED_SCAN_VIEW.into()));
                    self.assist.outside.finish_annotation(a);
                }
                true
            }
            (BrokerWork::RefreshForProbes { .. }, _) => {
                self.fail_queued_probes(a);
                true
            }
            (BrokerWork::Probes { rev, reload, .. }, Ok(Answer::AgentProbes(result))) => {
                let answers = result.verdicts.into_iter().map(|o| {
                    let index = a.pane.cards().iter().rposition(|card| {
                        matches!(card, Card::Suggestion { probe_id, verdict: purge_ui_model::assist::SuggestionVerdict::Checking, .. } if *probe_id == o.probe_id)
                    });
                    match &o.verdict {
                        ProbeVerdict::Candidate { id } => {
                            if let Ok(id) = id.0.parse() {
                                a.pane.mark_suggested(id);
                                if let Some(index) = index {
                                    a.suggested_items.insert(index, id);
                                }
                            }
                        }
                        ProbeVerdict::Rejected { rule_id, app } => {
                            if let Some(index) = index {
                                let line = app.as_ref().map_or_else(|| text::suggestion_refused(rule_id.as_str()),
                                    |app| text::suggestion_other_app(&plain_text(&app.text, 260).0));
                                a.probe_lines.insert(index, line);
                            }
                        }
                        ProbeVerdict::Duplicate { .. } => {}
                    }
                    (o.probe_id, o.verdict.answer())
                }).collect();
                a.pane.on_probes(Ok((result.rev, answers)));
                reload || result.rev != rev
            }
            (BrokerWork::Annotate(_), _) => {
                a.pane.on_annotated(Err("Opinions not applied".into()));
                self.fail_queued_probes(a);
                false
            }
            (BrokerWork::Probes { stopping: true, .. }, _) => {
                a.pane.on_probes_stopped();
                true
            }
            (BrokerWork::Probes { reload, .. }, _) => {
                a.pane.on_probes(Err("Suggestions not checked".into()));
                reload
            }
            (BrokerWork::Page(offset), Ok(Answer::Candidates(page))) if page.offset == offset => {
                let next =
                    offset.saturating_add(u32::try_from(page.items.len()).unwrap_or(u32::MAX));
                self.assist.rows.extend(page.items);
                if next >= page.total {
                    model.flow.lout.retain(|call| {
                        !matches!(call, purge_ui_model::leftovers::LeftoversCall::Explain(_))
                    });
                    let leftovers = &mut model.flow.leftovers;
                    for row in &self.assist.rows {
                        if leftovers.item(&row.candidate_id).is_none() {
                            a.pane.mark_suggested(row.candidate_id);
                        }
                    }
                    // Explanations requested before this snapshot may still be in flight.
                    self.pending
                        .retain(|_, work| !matches!(work, Pending::Flow(flow::Call::Explain(_))));
                    leftovers.assist_refresh(std::mem::take(&mut self.assist.rows), a.pane.marks());
                    if let Some(id) = leftovers.selected().copied() {
                        let calls = leftovers.select(id);
                        model.flow.ltake(calls);
                    }
                } else if next == offset || !self.assist_page(next) {
                    Self::assist_reload_failed(a);
                }
                false
            }
            (BrokerWork::Page(_), _) => {
                Self::assist_reload_failed(a);
                false
            }
            (BrokerWork::OutsideView, _) => false,
        };
        if refresh {
            self.assist.rows.clear();
            if !self.assist_page(0) {
                Self::assist_reload_failed(a);
            }
        }
        None
    }

    fn fail_queued_probes(&mut self, a: &mut AssistantUi) {
        if self.assist.queued_probes.take().is_some() {
            a.pane.on_probes(Err(text::FAILED_SCAN_VIEW.into()));
            self.assist.outside.finish_annotation(a);
        }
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
        a.pane
            .on_failure(Some(FailReason::Error(text::FAILED_REFRESH.into())));
    }

    pub(crate) fn assist_refreshing(&self) -> bool {
        matches!(
            self.assist.broker,
            Some((
                _,
                BrokerWork::Annotate(_)
                    | BrokerWork::Probes { .. }
                    | BrokerWork::Page(_)
                    | BrokerWork::RefreshForProbes { .. }
            ))
        )
    }

    pub(crate) fn stop_assist_probe(&mut self) {
        if let Some((call, BrokerWork::Probes { stopping, .. })) = &mut self.assist.broker
            && !*stopping
            && let Some(broker) = self.broker.session(Owner::Leftovers)
        {
            *stopping = true;
            broker.stop_probe(*call);
        }
    }

    pub(crate) fn discard_assist_preview(&mut self) {
        self.assist.draft = None;
    }

    pub(crate) fn cancel_catalogue(&mut self) {
        self.assist.cancel_catalogue();
    }

    pub(crate) fn load_catalogue(&mut self, a: &mut AssistantUi, request: CatalogueRequest) {
        let CatalogueRequest {
            endpoint,
            key,
            generation,
        } = request;
        if generation != a.editor_generation {
            return;
        }
        self.assist.cancel_catalogue();
        if self.assist.flight.is_some() {
            a.catalogue = Catalogue::Failed(text::CATALOGUE_BUSY.into());
            return;
        }
        let Some(outbox) = a.outbox.clone() else {
            a.catalogue = Catalogue::Failed(text::FAILED_OUTBOX.into());
            return;
        };
        let (tx, result) = channel();
        let cancel = Cancel::new();
        let stop = cancel.clone();
        let wake = self.assist.wake.clone();
        let address = endpoint.address.clone();
        let native_ollama = endpoint.kind == ProviderKind::Ollama;
        let sample = a.sample || self.scripted;
        let store = a
            .persisted
            .clone()
            .filter(|_| endpoint.has_key && key.is_none());
        let saved = store.as_ref().map(|_| endpoint.clone());
        let thread = std::thread::Builder::new()
            .name("purge-model-catalogue".into())
            .spawn(move || {
                let approval = SavedApproval::Catalogue(&endpoint);
                let models = if sample && !endpoint.kind.is_cli() {
                    Verified::local(crate::sample_broker::model_catalogue(&endpoint.address))
                } else {
                    let result = (|| {
                        let scope = approval.lock(store.as_ref())?;
                        let source = key.map_or(KeySource::Saved, KeySource::Draft);
                        let assistant =
                            provider(&endpoint, endpoint.reach(), sample, outbox, true, source)?;
                        drop(scope);
                        // CLI discovery can start several processes for compatibility and model checks.
                        let seconds = if endpoint.kind.is_cli() { 45 } else { 12 };
                        assistant
                            .with_time_limit(std::time::Duration::from_secs(seconds))
                            .models_guarded(&stop, || approval.lock(store.as_ref()))
                    })();
                    approval.complete(store.as_ref(), result)
                };
                let _ = tx.send(models);
                wake();
            });
        if thread.is_ok() {
            self.assist.catalogue = Some(CatalogueFlight {
                cancel,
                result,
                saved,
                address,
                native_ollama,
                generation,
            });
            a.catalogue = Catalogue::Loading;
        } else {
            a.catalogue = Catalogue::Failed(text::CATALOGUE_START_FAILED.into());
        }
    }

    pub(crate) fn stop_assist_test(&mut self, a: &mut AssistantUi) {
        if self
            .assist
            .flight
            .as_ref()
            .is_some_and(|f| f.generation.is_some())
        {
            self.assist.cancel();
            a.testing = false;
        }
    }

    pub(crate) fn start_assist_test(&mut self, a: &mut AssistantUi, ready: Ready, generation: u64) {
        if self.assist.flight.is_some()
            || self.assist.catalogue.is_some()
            || test_ready(&a.settings).as_ref() != Some(&ready)
            || generation != a.editor_generation
        {
            return;
        }
        let Some(endpoint) = ready.endpoint.clone() else {
            return;
        };
        let Some(outbox) = a.outbox.clone() else {
            a.message = Some(text::FAILED_OUTBOX.into());
            return;
        };
        let address = endpoint.address.clone();
        let sample = a.sample || self.scripted;
        let reach = ready.reach;
        let store = a.persisted.clone();
        let expected = ready.clone();
        let start = self
            .assist
            .spawn(ready, address.clone(), Some(generation), move |cancel| {
                let started = std::time::Instant::now();
                let approval = SavedApproval::Test(&expected);
                let result = (|| {
                    let scope = approval.lock(store.as_ref())?;
                    let assistant =
                        provider(&endpoint, reach, sample, outbox, true, KeySource::Saved)?;
                    drop(scope);
                    assistant
                        .models_guarded(cancel, || approval.lock(store.as_ref()))
                        .map(|_| started.elapsed().as_millis() as u64)
                })();
                Completed::Test(approval.complete(store.as_ref(), result))
            });
        match start {
            Ok(()) => {
                a.testing = true;
                a.message = None;
            }
            Err(e) => a.message = pane_failure(e, &address).map(|e| e.text()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_closes_when_the_same_scan_id_is_loaded_again() {
        use purge_client::Sink;
        use purge_model::ScanMode;

        let (tx, _rx) = channel();
        let sample = Arc::new(crate::sample_broker::SampleBroker::new(
            Sink::new(tx, Arc::new(|| {})),
            HashMap::new(),
            Default::default(),
        ));
        let mut link = Link::new(|| {});
        link.broker.adopt(Owner::Leftovers, sample);
        let mut model = Model::new(
            crate::prefs::Prefs::default(),
            crate::model::tests::sample_programs(),
            true,
        );
        let scan_id = ScanId::from_bits(42);
        let load_scan = |model: &mut Model| {
            model
                .flow
                .leftovers
                .show_scan(scan_id, ScanMode::Forced, "Sample", None);
            model
                .flow
                .leftovers
                .on_candidates(Ok(purge_rpc::methods::CandidatesPage {
                    total: 0,
                    offset: 0,
                    items: Vec::new(),
                }));
        };
        load_scan(&mut model);
        link.assist_pump(&mut model);
        let scan = link.assist.scan.expect("the link adopted the first scan");
        let first = model.flow.leftovers.scan_identity().unwrap();
        model.assist.dialog = Some(Dialog::Answer {
            index: 0,
            scan: Some(first),
        });
        link.assist_pump(&mut model);
        assert!(matches!(model.assist.dialog, Some(Dialog::Answer { .. })));

        load_scan(&mut model);
        let next = model.flow.leftovers.scan_identity().unwrap();
        assert_eq!(first.0, next.0);
        assert_ne!(first.1, next.1);
        link.assist_pump(&mut model);

        assert_eq!(
            link.assist.scan,
            Some(scan),
            "the ScanId and broker session were reused"
        );
        assert!(
            model.assist.dialog.is_none(),
            "the old answer remained open"
        );
    }

    #[test]
    fn a_service_save_conflict_preserves_the_shutdown_prompt() {
        let mut a = AssistantUi::new(true);
        a.dialog = Some(Dialog::Shutdown(Default::default()));
        a.pending_settings = Some((a.settings.clone(), None));
        let mut latest = a.settings.clone();
        latest.advance_revision();

        a.service_settings_changed(latest);

        assert!(a.shutdown_prompt());
        assert!(a.pending_settings.is_none());
    }

    #[test]
    fn a_failed_dispatch_refreshes_the_window_and_allows_a_fresh_preview() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let store = crate::prefs::Store::at(profile.outbox().with_file_name("ui-settings.ini"));
        let mut settings = AssistSettings::new();
        let id = settings.add_custom("Local", "http://localhost:1234/v1", "old");
        settings.select(id);
        let old = settings.ready().unwrap();
        let mut a = AssistantUi::new(true);
        a.settings = settings.clone();

        settings.set_model(id, "new");
        settings.advance_revision();
        {
            let _writer = store.assistant_lock(true).unwrap();
            store.save_assistant(&settings).unwrap();
        }
        let approval = SavedApproval::Request(&old);
        let result = approval.complete(Some(&store), approval.lock(Some(&store)));
        let (result, guard) = result.accept(&mut a, Some(approval));
        assert!(matches!(result, Err(Failure::ApprovalChanged)));
        assert!(a.settings_reloaded);
        assert_eq!(a.settings, store.read_assistant().unwrap());
        assert!(
            matches!(store.assistant_lock_for(true, std::time::Duration::ZERO), Err(error) if error.kind() == std::io::ErrorKind::TimedOut)
        );
        drop(guard);
        let fresh = a.ready().unwrap();
        assert!(SavedApproval::Request(&fresh).lock(Some(&store)).is_ok());
    }

    #[test]
    fn replacing_a_key_invalidates_approved_send_and_catalogues() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let store = crate::prefs::Store::at(profile.outbox().with_file_name("ui-settings.ini"));
        let mut settings = AssistSettings::new();
        let id = settings.add_custom("Local", "http://localhost:1234/v1", "model");
        settings.on_key_stored(id);
        settings.select(id);
        {
            let _writer = store.assistant_lock(true).unwrap();
            store.save_assistant(&settings).unwrap();
        }
        let ready = settings.ready().unwrap();
        let endpoint = ready.endpoint.as_ref().unwrap();
        let send = SavedApproval::Request(&ready);
        let catalogue = SavedApproval::Catalogue(endpoint);
        assert!(send.lock(Some(&store)).is_ok());
        assert!(catalogue.lock(Some(&store)).is_ok());

        settings.on_key_stored(id);
        assert!(settings.endpoint(id).unwrap().has_key);
        {
            let _writer = store.assistant_lock(true).unwrap();
            store.save_assistant(&settings).unwrap();
        }
        assert!(matches!(
            send.lock(Some(&store)),
            Err(Failure::ApprovalChanged)
        ));
        assert!(matches!(
            catalogue.lock(Some(&store)),
            Err(Failure::ApprovalChanged)
        ));
    }

    #[test]
    fn outside_probes_follow_annotation_at_the_new_revision() {
        use purge_client::{Broker, ClientEvent, Sink};
        use purge_model::agent::{AssistOut, AssistOutSchema, ProbeDoc, ProbeSchema};
        use purge_model::{AdviceDoc, AdviceItem, AdviceReason, AdviceSchema, AdviceVerdict};
        use purge_rpc::assist::{AgentViewParams, ProbesParams};
        use purge_rpc::methods::{LeftoversScanParams, ScanSessionParams};
        use purge_ui_model::assist::{AssistMode, SuggestionVerdict};
        use std::time::Duration;

        let (tx, rx) = channel();
        let sample = Arc::new(crate::sample_broker::SampleBroker::new(
            Sink::new(tx, Arc::new(|| {})),
            HashMap::new(),
            crate::sample_broker::Pace {
                step: Duration::ZERO,
                prompt: Duration::ZERO,
            },
        ));
        let reply = |call| loop {
            if let ClientEvent::Reply { call: id, result } =
                rx.recv_timeout(Duration::from_secs(3)).unwrap()
            {
                assert_eq!(id, call);
                break result;
            }
        };
        let Answer::Scan(scan) = reply(sample.request(PipeCall::LeftoversScan(
            LeftoversScanParams::Session(ScanSessionParams {
                session_id: "u-0123456789abcdef".parse().unwrap(),
                forced: true,
                other_profiles: false,
            }),
        )))
        .unwrap() else {
            panic!("sample scan")
        };
        let scan_id = scan.scan_id;
        let Answer::Candidates(page) =
            reply(sample.request(PipeCall::ScanCandidates(CandidatesParams {
                scan_id,
                offset: 0,
                limit: PageLimit::new(500).unwrap(),
            })))
            .unwrap()
        else {
            panic!("sample candidates")
        };
        let Answer::AgentView(view) =
            reply(sample.request(PipeCall::AgentView(AgentViewParams { scan_id }))).unwrap()
        else {
            panic!("sample view")
        };
        let mut link = Link::new(|| {});
        let mut model = Model::new(
            crate::prefs::Prefs::default(),
            crate::model::tests::sample_programs(),
            true,
        );
        model
            .flow
            .leftovers
            .show_scan(scan_id, scan.mode, scan.app_name.unwrap_or_default(), None);
        model.flow.leftovers.on_candidates(Ok(page));
        model.assist.settings.set_mode(AssistMode::OutsideClient);
        model.assist.settings.on_consent(true);
        link.broker.adopt(Owner::Leftovers, sample);
        link.assist_pump(&mut model);
        let rev = view.view.rev;
        assert!(model.assist.pane.set_outside_view(view));

        let probes: ProbesParams = serde_json::from_str(include_str!(
            "../../../../crates/purge-rpc/fixtures/pipe.agent.probes_submit.params.json"
        ))
        .unwrap();
        let answer = AssistOut {
            schema: AssistOutSchema,
            advice: Some(AdviceDoc {
                schema: AdviceSchema,
                scan_id: scan_id.to_string(),
                model: "Outside client".into(),
                items: vec![AdviceItem {
                    id: "i1".into(),
                    item_fp: String::new(),
                    verdict: AdviceVerdict::Unknown,
                    confidence: 0.5,
                    reason: AdviceReason::AnotherApp,
                    note: String::new(),
                }],
            }),
            probes: Some(ProbeDoc {
                schema: ProbeSchema,
                scan_id: scan_id.to_string(),
                model: "Outside client".into(),
                probes: probes.probes.as_slice().to_vec(),
            }),
            flags: Vec::new(),
            answer: None,
        };
        let a = &mut model.assist;
        a.requests.extend(a.pane.on_outside(&a.settings, &answer));
        link.assist_pump(&mut model);
        let (call, BrokerWork::Annotate(_)) = link.assist.broker.unwrap() else {
            panic!("annotation first")
        };
        assert_eq!(link.assist.queued_probes.as_ref().unwrap().params.rev, rev);
        link.assist_reply(&mut model, call, reply(call));
        let (call, BrokerWork::RefreshForProbes { rev: next, .. }) = link.assist.broker.unwrap()
        else {
            panic!("read the new view between proposals")
        };
        assert_eq!(next, rev + 1);
        link.assist_reply(&mut model, call, reply(call));
        let (call, BrokerWork::Probes { rev: next, .. }) = link.assist.broker.unwrap() else {
            panic!("submit the queued probes")
        };
        assert_eq!(next, rev + 1);
        link.assist_reply(&mut model, call, reply(call));
        assert!(matches!(link.assist.broker, Some((_, BrokerWork::Page(0)))));
        assert!(!model.assist.pane.broker_busy());
        assert!(model.assist.pane.cards().iter().any(|card| matches!(
            card,
            Card::Suggestion {
                verdict: SuggestionVerdict::Refused,
                ..
            }
        )));
    }

    #[test]
    fn claude_refusals_explain_the_event_that_stopped_the_run() {
        for (failure, sentence) in [
            (
                Failure::ClaudeRefused(ClaudeRefusal::Plugin("switch-handover".into())),
                "Claude started with a plugin Purge doesn't allow (switch-handover).",
            ),
            (
                Failure::ClaudeRefused(ClaudeRefusal::McpServer("test-server".into())),
                "Claude listed an MCP server Purge doesn't allow (test-server).",
            ),
            (
                Failure::ClaudeRefused(ClaudeRefusal::Skill("deploy".into())),
                "Claude started with a skill Purge doesn't allow (deploy).",
            ),
            (
                Failure::ClaudeRefused(ClaudeRefusal::ToolOffered("Bash".into())),
                "Claude offered a tool Purge doesn't allow (Bash).",
            ),
            (
                Failure::ClaudeRefused(ClaudeRefusal::ToolsNotListed),
                "Claude did not list its tools at startup.",
            ),
            (
                Failure::ClaudeRefused(ClaudeRefusal::Hook("SessionStart".into())),
                "Claude reported running a hook (SessionStart).",
            ),
        ] {
            assert_eq!(
                pane_failure(failure, "").unwrap().text(),
                format!(
                    "{sentence} Purge stopped the run and discarded any answer. Claude may already have received the request."
                )
            );
        }
    }

    #[test]
    fn mid_run_refusals_say_the_request_had_already_been_sent() {
        for (failure, sentence) in [
            (
                Failure::ToolUse("Bash".into()),
                "Claude tried to use a tool Purge doesn't allow (Bash).",
            ),
            (
                Failure::ClaudeRefused(ClaudeRefusal::ToolIdMissing),
                "Claude reported a tool call without an ID.",
            ),
            (
                Failure::ClaudeRefused(ClaudeRefusal::UnexpectedInput),
                "Claude reported unexpected input.",
            ),
            (
                Failure::ClaudeRefused(ClaudeRefusal::UnexpectedToolResult),
                "Claude reported a user event that did not match an expected tool result.",
            ),
            (
                Failure::CodexItem("command_execution".into()),
                "Codex reported an activity Purge doesn't allow (command_execution).",
            ),
        ] {
            assert_eq!(
                pane_failure(failure, "").unwrap().text(),
                format!(
                    "{sentence} Purge stopped the run and discarded any answer. The request had already been sent."
                )
            );
        }
    }

    #[test]
    fn codex_precheck_names_the_feature_and_says_nothing_was_sent() {
        for (failure, expected) in [
            (
                Failure::CodexFeatureOn("shell_tool".into()),
                "Codex keeps a feature on that Purge can't turn off (shell_tool). Nothing was sent.",
            ),
            (
                Failure::CodexFeatureUnverified("code_mode_host".into()),
                "Purge couldn't verify that Codex turned off a feature (code_mode_host). Nothing was sent.",
            ),
        ] {
            let reason = pane_failure(failure, "").unwrap();
            assert!(matches!(reason, FailReason::Setup(_)));
            assert_eq!(reason.text(), expected);
        }
    }

    #[test]
    fn failures_attribute_remote_text_and_distinguish_missing_keys() {
        let service_error = Failure::Service {
            status: 502,
            message: "A\u{202e} reply".into(),
        };
        assert_eq!(
            pane_failure(service_error, "").unwrap().text(),
            "The service could not handle the request (HTTP 502).\nThe service said: A reply"
        );
        assert_ne!(
            pane_failure(Failure::KeyMissing, ""),
            pane_failure(Failure::KeyRefused, "")
        );
        assert!(
            !pane_failure(Failure::TimedOut, "")
                .unwrap()
                .text()
                .contains("from .")
        );
    }

    /// The name finds a key saved earlier: another spelling of the same hash would lose the key.
    #[test]
    fn a_credential_without_a_slot_is_named_as_it_always_was() {
        let mut settings = AssistSettings::new();
        let id = settings.add_cli(ProviderKind::ClaudeCli).unwrap();
        settings.set_address(id, r"C:\Tools\My Claude\claude.exe");
        let mut endpoint = settings.endpoint(id).unwrap().clone();
        endpoint.credential_id = None;
        assert_eq!(
            credential(&endpoint),
            purge_assist::key_name(&format!(
                "{}-9ac83123f5e8a1bb3e50c59771c9f27d9d62cfd89d48ff2bc9ee7ce6af7cf126",
                id.0
            ))
        );
    }

    #[test]
    fn command_line_destinations_name_the_program_path_and_model() {
        let mut settings = AssistSettings::new();
        let id = settings.add_cli(ProviderKind::ClaudeCli).unwrap();
        let path = r"C:\Tools\My Claude\claude.exe";
        settings.set_address(id, path);
        settings.set_model(id, "example-model");
        let endpoint = settings.endpoint(id).unwrap();
        let mut ui = AssistantUi::new(true);
        ui.dialog = Some(Dialog::Preview {
            destination: Destination::new(endpoint, Some(&endpoint.consent_key())),
            body: "example body".into(),
            summary: PreviewSummary {
                task: "Review uncertain items".into(),
                question: None,
                included: "Example scan".into(),
                reach: Reach::Online,
                model: "example-model".into(),
            },
        });
        assert_eq!(
            crate::screens::assist::dialog_title(&ui),
            "Send this to Claude command line?"
        );
        let destination = ui.dialog.as_ref().and_then(Dialog::destination).unwrap();
        assert_eq!(destination.address, path);
        assert_eq!(destination.cli_model.as_deref(), Some("example-model"));
    }
}
