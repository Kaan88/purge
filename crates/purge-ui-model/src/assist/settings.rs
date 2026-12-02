//! The Settings card "Assistant" (docs/M6_PLAN.md §1.1, §1.2, and the user decisions of 2026-11-28):
//! the mode, the saved services (presets, custom endpoints, Anthropic, the Claude and Codex command
//! lines), the consent per service address and the preview switch.
//!
//! The model holds no key: it only knows whether one is saved, and asks the UI to store or remove it
//! ([`SettingsEffect::StoreKey`], [`SettingsEffect::RemoveKey`]); the UI hands the field's text to
//! Credential Manager directly. A key never follows its endpoint to another address: changing the
//! address removes the key and the consent.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::text;

/// The assistant's mode (§1.1). Off by default; while it is Off nothing of the assistant shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum AssistMode {
    /// No assistant.
    #[default]
    Off,
    /// A model server on this PC.
    Local,
    /// An online service, or a command-line client that sends to one.
    Online,
    /// An AI program the user runs, through `purge-mcp.exe`.
    OutsideClient,
}

/// Where requests go: the pane's privacy chip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reach {
    /// A server on this PC: nothing leaves it.
    ThisPc,
    /// An online service (a command-line client included: it sends to its service).
    Online,
    /// An outside client over the bridge.
    OutsideClient,
}

impl Reach {
    /// The chip's text.
    pub fn chip(self) -> &'static str {
        match self {
            Reach::ThisPc => text::CHIP_LOCAL,
            Reach::Online => text::CHIP_ONLINE,
            Reach::OutsideClient => text::CHIP_CLIENT,
        }
    }
}

/// What kind of provider an endpoint is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProviderKind {
    /// Ollama's own API.
    Ollama,
    /// Any server that speaks the OpenAI chat API.
    OpenAiCompatible,
    /// Anthropic's API.
    Anthropic,
    /// The user's installed `claude` command line, run with no tools.
    ClaudeCli,
    /// The user's installed `codex` command line, run with no tools.
    CodexCli,
}

impl ProviderKind {
    /// Whether it is a command-line client (its address is a program's path; no key, its own login).
    pub fn is_cli(self) -> bool {
        matches!(self, ProviderKind::ClaudeCli | ProviderKind::CodexCli)
    }

    /// Whether it may have a key in Credential Manager.
    pub fn takes_key(self) -> bool {
        matches!(
            self,
            ProviderKind::OpenAiCompatible | ProviderKind::Anthropic
        )
    }
}

/// A built-in OpenAI-compatible preset (or Ollama's own API).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Preset {
    /// Ollama on this PC.
    Ollama,
    /// LM Studio on this PC.
    LmStudio,
    /// OpenAI.
    OpenAi,
    /// OpenRouter.
    OpenRouter,
    /// Groq.
    Groq,
    /// Together AI.
    Together,
    /// Mistral AI.
    Mistral,
    /// DeepSeek.
    DeepSeek,
    /// xAI.
    Xai,
    /// Google Gemini's OpenAI-compatible endpoint.
    Gemini,
}

impl Preset {
    /// Every preset, in the order the service box lists them.
    pub const ALL: [Preset; 10] = [
        Preset::Ollama,
        Preset::LmStudio,
        Preset::OpenAi,
        Preset::OpenRouter,
        Preset::Groq,
        Preset::Together,
        Preset::Mistral,
        Preset::DeepSeek,
        Preset::Xai,
        Preset::Gemini,
    ];

    /// Its name in the service box.
    pub fn name(self) -> &'static str {
        match self {
            Preset::Ollama => "Ollama",
            Preset::LmStudio => "LM Studio",
            Preset::OpenAi => "OpenAI",
            Preset::OpenRouter => "OpenRouter",
            Preset::Groq => "Groq",
            Preset::Together => "Together AI",
            Preset::Mistral => "Mistral AI",
            Preset::DeepSeek => "DeepSeek",
            Preset::Xai => "xAI",
            Preset::Gemini => "Google Gemini",
        }
    }

    /// Its base address.
    pub fn address(self) -> &'static str {
        match self {
            Preset::Ollama => DEFAULT_LOCAL_ADDRESS,
            Preset::LmStudio => "http://127.0.0.1:1234/v1",
            Preset::OpenAi => "https://api.openai.com/v1",
            Preset::OpenRouter => "https://openrouter.ai/api/v1",
            Preset::Groq => "https://api.groq.com/openai/v1",
            Preset::Together => "https://api.together.xyz/v1",
            Preset::Mistral => "https://api.mistral.ai/v1",
            Preset::DeepSeek => "https://api.deepseek.com/v1",
            Preset::Xai => "https://api.x.ai/v1",
            Preset::Gemini => "https://generativelanguage.googleapis.com/v1beta/openai",
        }
    }

    /// The provider kind it uses.
    pub fn kind(self) -> ProviderKind {
        match self {
            Preset::Ollama => ProviderKind::Ollama,
            _ => ProviderKind::OpenAiCompatible,
        }
    }
}

/// Ollama's default address.
pub const DEFAULT_LOCAL_ADDRESS: &str = "http://127.0.0.1:11434";
/// Anthropic's API.
pub const ANTHROPIC_ADDRESS: &str = "https://api.anthropic.com";
/// The one model id fixed in code: Anthropic's default (§1.1).
pub const DEFAULT_ANTHROPIC_MODEL: &str = "claude-opus-5-5";
/// Most characters of a name, an address or a model id.
pub const MAX_FIELD_CHARS: usize = 512;

/// A saved endpoint's number, unique in one settings file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EndpointId(pub u32);

/// A saved service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Its number.
    pub id: EndpointId,
    /// Its name in the service box.
    pub name: String,
    /// What it is.
    pub kind: ProviderKind,
    /// The preset it was made from, if any.
    pub preset: Option<Preset>,
    /// Its base address, or for a command-line client the program's full path.
    pub address: String,
    /// The model id.
    pub model: String,
    /// Whether a key is saved for it in Credential Manager.
    pub has_key: bool,
}

impl Endpoint {
    /// Where its requests go. A command-line client sends to its service, so it is Online; an address
    /// that is not this PC is Online.
    pub fn reach(&self) -> Reach {
        if !self.kind.is_cli() && is_local_address(&self.address) {
            Reach::ThisPc
        } else {
            Reach::Online
        }
    }

    /// What its consent is given for: the normalised address (or the program's path), so a changed
    /// address needs a new consent.
    pub fn consent_key(&self) -> String {
        if self.kind.is_cli() {
            let kind = match self.kind {
                ProviderKind::ClaudeCli => "claude",
                _ => "codex",
            };
            format!("cli:{kind}:{}", self.address.trim().to_lowercase())
        } else {
            normalise_address(&self.address)
        }
    }

    /// Why the address cannot be used, or `None`.
    pub fn address_problem(&self) -> Option<&'static str> {
        address_problem(self.kind, &self.address)
    }
}

/// The address in one spelling: lower-case scheme and host, no trailing `/`.
pub fn normalise_address(address: &str) -> String {
    let address = address.trim().trim_end_matches('/');
    match address.find("://") {
        Some(i) => {
            let (scheme, rest) = address.split_at(i + 3);
            let host_end = rest.find('/').unwrap_or(rest.len());
            format!(
                "{}{}{}",
                scheme.to_lowercase(),
                rest[..host_end].to_lowercase(),
                &rest[host_end..]
            )
        }
        None => address.to_lowercase(),
    }
}

/// What follows `http://` or `https://` (either case), or `None` for another scheme.
fn after_scheme(address: &str) -> Option<&str> {
    let address = address.trim();
    let head = address.get(..8).unwrap_or(address).to_ascii_lowercase();
    if head.starts_with("http://") {
        Some(&address[7..])
    } else if head.starts_with("https://") {
        Some(&address[8..])
    } else {
        None
    }
}

/// The host of an `http(s)://` address, without brackets or port, lower case; `None` when there is
/// none, or when the address carries a user name or password.
fn host_of(address: &str) -> Option<String> {
    let rest = after_scheme(address)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return None;
    }
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// Whether an address is this PC: `127.0.0.1`, `::1` or `localhost` (§1.1). Anything else counts as
/// an online service.
pub fn is_local_address(address: &str) -> bool {
    matches!(
        host_of(address).as_deref(),
        Some("127.0.0.1" | "::1" | "localhost")
    )
}

/// Why `address` cannot be used for `kind`, or `None`.
pub fn address_problem(kind: ProviderKind, address: &str) -> Option<&'static str> {
    let address = address.trim();
    if address.is_empty() {
        return Some(if kind.is_cli() {
            text::CLI_PATH_RELATIVE
        } else {
            text::ADDRESS_EMPTY
        });
    }
    if address.chars().count() > MAX_FIELD_CHARS || address.chars().any(char::is_control) {
        return Some(text::ADDRESS_SCHEME);
    }
    if kind.is_cli() {
        let b = address.as_bytes();
        let absolute = b.len() > 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/');
        if !absolute {
            return Some(text::CLI_PATH_RELATIVE);
        }
        if !address.to_lowercase().ends_with(".exe") {
            return Some(text::CLI_PATH_EXE);
        }
        return None;
    }
    let Some(rest) = after_scheme(address) else {
        return Some(text::ADDRESS_SCHEME);
    };
    let plain = address.to_ascii_lowercase().starts_with("http://");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Some(text::ADDRESS_CREDENTIALS);
    }
    if host_of(address).is_none() {
        return Some(text::ADDRESS_HOST);
    }
    if plain && !is_local_address(address) {
        return Some(text::ADDRESS_PLAIN_ONLINE);
    }
    None
}

/// What the card asks the UI to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsEffect {
    /// Open the consent dialog for this service ([`text::consent_title`]); answer with
    /// [`AssistSettings::on_consent`].
    AskConsent {
        /// The service's name.
        service: String,
    },
    /// Store the key field's text for this endpoint in Credential Manager, then clear the field.
    StoreKey(EndpointId),
    /// Remove this endpoint's key from Credential Manager.
    RemoveKey(EndpointId),
    /// Run "Test" for this endpoint; answer with [`AssistSettings::on_test`].
    Test(EndpointId),
    /// Look for the command line on PATH once and show the path for the user to confirm; answer with
    /// [`AssistSettings::on_found`].
    FindCli(ProviderKind),
    /// Write the settings file.
    Save,
}

/// The result of "Test".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestOutcome {
    /// The service answered.
    Answered {
        /// How long it took.
        millis: u64,
    },
    /// Nothing answered at the address.
    NoAnswer,
    /// The key was refused.
    KeyRefused,
    /// The command line is not at its path.
    CliMissing,
    /// The command line cannot be held to no tools.
    CliNoTools,
}

/// What the pane may use now: the active endpoint, with its consent and preview settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    /// The endpoint (`None` for the outside client).
    pub endpoint: Option<Endpoint>,
    /// Where requests go.
    pub reach: Reach,
    /// Whether every request is shown before it is sent.
    pub preview: bool,
}

/// A mode change waiting for the consent dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingConsent {
    mode: AssistMode,
    endpoint: Option<EndpointId>,
    address: Option<String>,
}

/// The Settings card's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AssistSettings {
    mode: AssistMode,
    endpoints: Vec<Endpoint>,
    active: Option<EndpointId>,
    consents: BTreeSet<String>,
    client_consent: bool,
    preview: bool,
    next_id: u32,
    #[serde(skip)]
    pending: Option<PendingConsent>,
    #[serde(skip)]
    test_text: Option<String>,
}

impl Default for AssistSettings {
    fn default() -> Self {
        Self::new()
    }
}

impl AssistSettings {
    /// Off, no service saved, the preview switch on.
    pub fn new() -> Self {
        Self {
            mode: AssistMode::Off,
            endpoints: Vec::new(),
            active: None,
            consents: BTreeSet::new(),
            client_consent: false,
            preview: true,
            next_id: 1,
            pending: None,
            test_text: None,
        }
    }

    /// The mode.
    pub fn mode(&self) -> AssistMode {
        self.mode
    }

    /// The saved services.
    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    /// One saved service.
    pub fn endpoint(&self, id: EndpointId) -> Option<&Endpoint> {
        self.endpoints.iter().find(|e| e.id == id)
    }

    /// The service in use.
    pub fn active(&self) -> Option<&Endpoint> {
        self.active.and_then(|id| self.endpoint(id))
    }

    /// Whether this service's address has its consent.
    pub fn has_consent(&self, id: EndpointId) -> bool {
        self.endpoint(id)
            .is_some_and(|e| e.reach() == Reach::ThisPc || self.consents.contains(&e.consent_key()))
    }

    /// The preview switch as the user set it (it applies to online services only).
    pub fn preview_switch(&self) -> bool {
        self.preview
    }

    /// The line under "Test".
    pub fn test_text(&self) -> Option<&str> {
        self.test_text.as_deref()
    }

    /// Whether the consent dialog is up.
    pub fn consent_pending(&self) -> bool {
        self.pending.is_some()
    }

    /// The endpoint shown in the outstanding consent dialog.
    pub fn consent_endpoint(&self) -> Option<&Endpoint> {
        self.endpoint(self.pending.as_ref()?.endpoint?)
    }

    fn push(&mut self, endpoint: Endpoint) -> EndpointId {
        let id = endpoint.id;
        self.endpoints.push(endpoint);
        id
    }

    fn take_id(&mut self) -> EndpointId {
        let id = EndpointId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    /// Adds a preset.
    pub fn add_preset(&mut self, preset: Preset) -> EndpointId {
        let id = self.take_id();
        self.push(Endpoint {
            id,
            name: preset.name().into(),
            kind: preset.kind(),
            preset: Some(preset),
            address: preset.address().into(),
            model: String::new(),
            has_key: false,
        })
    }

    /// Adds Anthropic's API, with the default model.
    pub fn add_anthropic(&mut self) -> EndpointId {
        let id = self.take_id();
        self.push(Endpoint {
            id,
            name: "Anthropic".into(),
            kind: ProviderKind::Anthropic,
            preset: None,
            address: ANTHROPIC_ADDRESS.into(),
            model: DEFAULT_ANTHROPIC_MODEL.into(),
            has_key: false,
        })
    }

    /// Adds a custom OpenAI-compatible endpoint. Its own key and its own consent.
    pub fn add_custom(&mut self, name: &str, address: &str, model: &str) -> EndpointId {
        let id = self.take_id();
        self.push(Endpoint {
            id,
            name: clip(name),
            kind: ProviderKind::OpenAiCompatible,
            preset: None,
            address: clip(address),
            model: clip(model),
            has_key: false,
        })
    }

    /// Adds a command-line client with no path yet; "Find" or the field gives it one.
    pub fn add_cli(&mut self, kind: ProviderKind) -> Option<EndpointId> {
        if !kind.is_cli() {
            return None;
        }
        let id = self.take_id();
        let name = match kind {
            ProviderKind::ClaudeCli => "Claude command line",
            _ => "Codex command line",
        };
        Some(self.push(Endpoint {
            id,
            name: name.into(),
            kind,
            preset: None,
            address: String::new(),
            model: String::new(),
            has_key: false,
        }))
    }

    /// "Find" for a command line.
    pub fn find_cli(&self, id: EndpointId) -> Option<SettingsEffect> {
        let e = self.endpoint(id)?;
        e.kind.is_cli().then_some(SettingsEffect::FindCli(e.kind))
    }

    /// The path "Find" found, shown in the field for the user to confirm with [`Self::set_address`].
    /// Nothing is changed here: a path is never taken without the user.
    pub fn on_found(&self, path: Option<&str>) -> Option<String> {
        path.map(clip)
    }

    /// Changes an endpoint's address (or program path). A different address drops the endpoint's
    /// consent and its key, and turns the assistant Off if it was in use.
    pub fn set_address(&mut self, id: EndpointId, address: &str) -> Vec<SettingsEffect> {
        let mut out = Vec::new();
        let in_use = self.active == Some(id) && self.mode != AssistMode::Off;
        let Some(e) = self.endpoints.iter_mut().find(|e| e.id == id) else {
            return out;
        };
        let address = clip(address);
        let old = e.consent_key();
        let mut changed = e.clone();
        changed.address = address;
        if changed.consent_key() == old {
            e.address = changed.address;
            return vec![SettingsEffect::Save];
        }
        *e = changed;
        self.consents.remove(&old);
        if e.has_key {
            e.has_key = false;
            out.push(SettingsEffect::RemoveKey(id));
        }
        if in_use {
            self.mode = AssistMode::Off;
        }
        self.test_text = None;
        out.push(SettingsEffect::Save);
        out
    }

    /// Changes an endpoint's model.
    pub fn set_model(&mut self, id: EndpointId, model: &str) -> Vec<SettingsEffect> {
        match self.endpoints.iter_mut().find(|e| e.id == id) {
            Some(e) => {
                e.model = clip(model);
                vec![SettingsEffect::Save]
            }
            None => Vec::new(),
        }
    }

    /// Renames an endpoint.
    pub fn set_name(&mut self, id: EndpointId, name: &str) -> Vec<SettingsEffect> {
        match self.endpoints.iter_mut().find(|e| e.id == id) {
            Some(e) => {
                e.name = clip(name);
                vec![SettingsEffect::Save]
            }
            None => Vec::new(),
        }
    }

    /// "Save" next to the key field.
    pub fn save_key(&mut self, id: EndpointId) -> Vec<SettingsEffect> {
        match self.endpoints.iter().find(|e| e.id == id) {
            Some(e) if e.kind.takes_key() => vec![SettingsEffect::StoreKey(id)],
            _ => Vec::new(),
        }
    }

    /// Credential Manager stored the key.
    pub fn on_key_stored(&mut self, id: EndpointId) {
        if let Some(e) = self.endpoints.iter_mut().find(|e| e.id == id) {
            e.has_key = true;
        }
    }

    /// "Remove" next to the key field.
    pub fn remove_key(&mut self, id: EndpointId) -> Vec<SettingsEffect> {
        match self.endpoints.iter_mut().find(|e| e.id == id) {
            Some(e) if e.has_key => {
                e.has_key = false;
                vec![SettingsEffect::RemoveKey(id), SettingsEffect::Save]
            }
            _ => Vec::new(),
        }
    }

    /// Removes a saved service, its key and its consent.
    pub fn remove_endpoint(&mut self, id: EndpointId) -> Vec<SettingsEffect> {
        let Some(i) = self.endpoints.iter().position(|e| e.id == id) else {
            return Vec::new();
        };
        let e = self.endpoints.remove(i);
        self.consents.remove(&e.consent_key());
        let mut out = Vec::new();
        if e.has_key {
            out.push(SettingsEffect::RemoveKey(id));
        }
        if self.active == Some(id) {
            self.active = None;
            if matches!(self.mode, AssistMode::Local | AssistMode::Online) {
                self.mode = AssistMode::Off;
            }
        }
        out.push(SettingsEffect::Save);
        out
    }

    /// Chooses the service in use. An online one without consent opens the consent dialog first.
    pub fn select(&mut self, id: EndpointId) -> Vec<SettingsEffect> {
        let Some(e) = self.endpoint(id) else {
            return Vec::new();
        };
        let mode = match e.reach() {
            Reach::ThisPc => AssistMode::Local,
            _ => AssistMode::Online,
        };
        self.change(mode, Some(id))
    }

    /// One of the mode buttons.
    pub fn set_mode(&mut self, mode: AssistMode) -> Vec<SettingsEffect> {
        match mode {
            AssistMode::Off => {
                self.pending = None;
                self.mode = AssistMode::Off;
                vec![SettingsEffect::Save]
            }
            AssistMode::OutsideClient => self.change(mode, None),
            AssistMode::Local | AssistMode::Online => {
                let want = if mode == AssistMode::Local {
                    Reach::ThisPc
                } else {
                    Reach::Online
                };
                let id = match self.active() {
                    Some(e) if e.reach() == want => Some(e.id),
                    _ => self
                        .endpoints
                        .iter()
                        .find(|e| e.reach() == want)
                        .map(|e| e.id),
                };
                let id = match (id, mode) {
                    (Some(id), _) => id,
                    (None, AssistMode::Local) => self.add_preset(Preset::Ollama),
                    (None, _) => {
                        self.test_text = Some(text::NO_ONLINE_SERVICE.into());
                        return Vec::new();
                    }
                };
                self.change(mode, Some(id))
            }
        }
    }

    fn change(&mut self, mode: AssistMode, endpoint: Option<EndpointId>) -> Vec<SettingsEffect> {
        let consented = match mode {
            AssistMode::OutsideClient => self.client_consent,
            _ => endpoint.is_some_and(|id| self.has_consent(id)),
        };
        if consented {
            self.pending = None;
            self.mode = mode;
            if endpoint.is_some() {
                self.active = endpoint;
            }
            return vec![SettingsEffect::Save];
        }
        let target = endpoint.and_then(|id| self.endpoint(id));
        let service = match target {
            Some(e) => e.name.clone(),
            None => text::MODE_CLIENT.to_lowercase(),
        };
        self.pending = Some(PendingConsent {
            mode,
            endpoint,
            address: target.map(Endpoint::consent_key),
        });
        vec![SettingsEffect::AskConsent { service }]
    }

    /// The consent dialog's answer. "Allow" records the consent for that address and applies the
    /// change; "Not now" leaves everything as it was.
    pub fn on_consent(&mut self, allowed: bool) -> Vec<SettingsEffect> {
        let Some(pending) = self.pending.take() else {
            return Vec::new();
        };
        if !allowed {
            return Vec::new();
        }
        match pending.mode {
            AssistMode::OutsideClient => self.client_consent = true,
            _ => {
                let Some(e) = pending.endpoint.and_then(|id| self.endpoint(id)) else {
                    return Vec::new();
                };
                let key = e.consent_key();
                if pending.address.as_ref() != Some(&key) {
                    return Vec::new();
                }
                self.consents.insert(key);
            }
        }
        self.change(pending.mode, pending.endpoint)
    }

    /// The preview switch. It applies to online services; local requests are never previewed.
    pub fn set_preview(&mut self, on: bool) -> Vec<SettingsEffect> {
        self.preview = on;
        vec![SettingsEffect::Save]
    }

    /// "Test".
    pub fn test(&mut self) -> Vec<SettingsEffect> {
        match self.active {
            Some(id) => {
                self.test_text = None;
                vec![SettingsEffect::Test(id)]
            }
            None => Vec::new(),
        }
    }

    /// The test's result.
    pub fn on_test(&mut self, id: EndpointId, outcome: TestOutcome) {
        let Some(e) = self.endpoint(id) else {
            return;
        };
        self.test_text = Some(match outcome {
            TestOutcome::Answered { millis } => text::test_answered(millis),
            TestOutcome::NoAnswer => text::test_no_answer(&e.address),
            TestOutcome::KeyRefused => text::TEST_KEY_REFUSED.into(),
            TestOutcome::CliMissing => text::TEST_CLI_MISSING.into(),
            TestOutcome::CliNoTools => text::TEST_CLI_NO_TOOLS.into(),
        });
    }

    /// What the pane may use now, or `None` (the pane shows `not_set_up`): a mode other than Off, and
    /// for Local and Online an active service whose address works, whose consent is given (online),
    /// whose key is saved when its kind needs one online, and that is of the mode's reach.
    pub fn ready(&self) -> Option<Ready> {
        match self.mode {
            AssistMode::Off => None,
            AssistMode::OutsideClient => self.client_consent.then_some(Ready {
                endpoint: None,
                reach: Reach::OutsideClient,
                preview: false,
            }),
            AssistMode::Local | AssistMode::Online => {
                let e = self.active()?;
                let reach = e.reach();
                let fits = matches!(
                    (self.mode, reach),
                    (AssistMode::Local, Reach::ThisPc) | (AssistMode::Online, Reach::Online)
                );
                let key_ok = reach == Reach::ThisPc
                    || !matches!(e.kind, ProviderKind::Anthropic)
                    || e.has_key;
                let ok = fits
                    && e.address_problem().is_none()
                    && self.has_consent(e.id)
                    && key_ok
                    && (e.kind.is_cli() || !e.model.trim().is_empty());
                ok.then(|| Ready {
                    endpoint: Some(e.clone()),
                    reach,
                    preview: reach == Reach::Online && self.preview,
                })
            }
        }
    }
}

fn clip(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| !purge_model::agent::is_hidden_char(*c))
        .take(MAX_FIELD_CHARS)
        .collect()
}
