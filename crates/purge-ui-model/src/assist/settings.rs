//! The Settings card "Assistant" (docs/M6_PLAN.md §1.1, §1.2, and the user decisions of 2026-11-28):
//! the mode, the saved services (presets, custom endpoints, Anthropic, the Claude and Codex command
//! lines) and consent per service address.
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
    /// The saved key version. Older settings with a saved key start at zero.
    #[serde(default)]
    pub key_generation: u64,
    /// The immutable credential slot. Older services use their original credential name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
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

    /// Why the selected model cannot be used with this service.
    pub fn model_problem(&self) -> Option<&'static str> {
        let model = self.model.trim();
        if model.is_empty() {
            return (!self.kind.is_cli()).then_some("Enter a model ID or load models.");
        }
        if model.chars().count() > purge_model::MAX_MODEL_CHARS
            || model.starts_with('-')
            || model
                .chars()
                .any(|c| c.is_whitespace() || purge_model::agent::is_hidden_char(c))
        {
            return Some("Enter a model ID without spaces or a leading dash.");
        }
        if self.kind == ProviderKind::Ollama
            && model.rsplit_once(':').is_some_and(|(_, tag)| {
                let tag = tag.to_ascii_lowercase();
                tag == "cloud" || tag.ends_with("-cloud")
            })
        {
            return Some("Choose an Ollama model that runs on this PC.");
        }
        None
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
    if kind == ProviderKind::Ollama && !is_local_address(address) {
        return Some("Use a loopback address for Ollama's native API.");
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
    /// Look for the command line on PATH once and show the path for the user to confirm; answer with
    /// [`AssistSettings::on_found`].
    FindCli(ProviderKind),
    /// Write the settings file.
    Save,
}

/// What the pane may use now: the active endpoint, with its consent settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ready {
    /// The endpoint (`None` for the outside client).
    pub endpoint: Option<Endpoint>,
    /// Where requests go.
    pub reach: Reach,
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
    revision: u64,
    outside_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_profile: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_binding: Option<String>,
    #[serde(skip)]
    disk_digest: Option<[u8; 32]>,
    #[serde(skip)]
    directory_binding: Option<String>,
    mode: AssistMode,
    endpoints: Vec<Endpoint>,
    active: Option<EndpointId>,
    consents: BTreeSet<String>,
    client_consent: bool,
    next_id: u32,
    #[serde(skip)]
    pending: Option<PendingConsent>,
}

/// The settings history in which an editor's service ID was assigned.
#[derive(Clone)]
pub struct ServiceSettingsIdentity {
    epoch: Option<u64>,
    profile: Option<u64>,
    binding: Option<String>,
    directory: Option<String>,
    revision: u64,
    digest: Option<[u8; 32]>,
}

/// A connection belongs to one enablement period in one settings profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutsideEpoch {
    generation: u64,
    profile: Option<u64>,
    binding: Option<String>,
    directory: Option<String>,
    ownerless_digest: Option<[u8; 32]>,
}

impl Default for AssistSettings {
    fn default() -> Self {
        Self::new()
    }
}

/// The scoped slot name below the Credential Manager Assistant prefix.
pub fn credential_slot_prefix(profile: u64) -> String {
    format!("profile-{profile:016x}/slot-")
}

impl AssistSettings {
    /// Off, with no service saved.
    pub fn new() -> Self {
        Self {
            revision: 0,
            outside_generation: 0,
            service_epoch: None,
            credential_profile: None,
            credential_binding: None,
            disk_digest: None,
            directory_binding: None,
            mode: AssistMode::Off,
            endpoints: Vec::new(),
            active: None,
            consents: BTreeSet::new(),
            client_consent: false,
            next_id: 1,
            pending: None,
        }
    }

    /// The on-disk revision this snapshot was read from.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Advances this snapshot for an atomic write.
    pub fn advance_revision(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    /// Identifies an uninterrupted period of outside-client enablement.
    pub fn outside_generation(&self) -> u64 {
        self.outside_generation
    }

    /// Identifies the current outside-client enablement and its settings owner.
    pub fn outside_epoch(&self) -> OutsideEpoch {
        OutsideEpoch {
            generation: self.outside_generation,
            profile: self.credential_profile,
            binding: self.credential_binding.clone(),
            directory: self.directory_binding.clone(),
            ownerless_digest: self
                .credential_profile
                .is_none()
                .then_some(self.disk_digest)
                .flatten(),
        }
    }

    /// Records the namespace and revision of the service IDs the editor can use.
    pub fn service_identity(&self) -> ServiceSettingsIdentity {
        ServiceSettingsIdentity {
            epoch: self.service_epoch,
            profile: self.credential_profile,
            binding: self.credential_binding.clone(),
            directory: self.directory_binding.clone(),
            revision: self.revision,
            digest: self.disk_digest,
        }
    }

    /// A newer revision can still refer to the same service IDs within this history.
    pub fn continues_service_history(&self, identity: &ServiceSettingsIdentity) -> bool {
        self.service_epoch == identity.epoch
            && self.credential_profile == identity.profile
            && self.credential_binding == identity.binding
            && self.directory_binding == identity.directory
            && (self.revision > identity.revision
                || self.revision == identity.revision && self.disk_digest == identity.digest)
    }

    /// The disk identity required for an edit to remain current.
    pub fn same_revision(&self, other: &Self) -> bool {
        self.revision == other.revision
            && self.service_epoch == other.service_epoch
            && self.credential_profile == other.credential_profile
            && self.credential_binding == other.credential_binding
            && self.disk_digest == other.disk_digest
            && self.directory_binding == other.directory_binding
    }

    /// Records the exact saved snapshot and limits key use to the resolved directory's slots.
    pub fn mark_persisted(&mut self, digest: [u8; 32], directory: &str) {
        self.disk_digest = Some(digest);
        self.directory_binding = Some(directory.to_owned());
        self.restrict_credential_slots(directory);
    }

    /// Records the directory checked when there was no settings file yet.
    pub fn mark_absent(&mut self, directory: &str) {
        self.directory_binding = Some(directory.to_owned());
    }

    /// The owner can only use or reconcile slots at the root that published it.
    pub fn credential_profile(&self, binding: &str) -> Option<u64> {
        self.credential_profile
            .filter(|_| self.credential_binding.as_deref() == Some(binding))
    }

    /// Carries the same owner through settings changes, including Reset.
    pub fn set_credential_profile(&mut self, id: u64, binding: String) {
        self.credential_profile = Some(id);
        self.credential_binding = Some(binding);
    }

    /// Keep the slot reference so the editor can explain why the key needs re-entry.
    /// Services with the original unscoped credential name remain readable.
    pub fn restrict_credential_slots(&mut self, binding: &str) {
        let prefix = self.credential_profile(binding).map(credential_slot_prefix);
        for endpoint in &mut self.endpoints {
            if endpoint.credential_id.as_ref().is_some_and(|slot| {
                prefix
                    .as_ref()
                    .is_none_or(|prefix| !slot.starts_with(prefix))
            }) {
                endpoint.has_key = false;
            }
        }
    }

    /// A reset starts a fresh settings and bridge epoch.
    pub fn reset_at(revision: u64) -> Self {
        Self {
            revision,
            outside_generation: revision,
            service_epoch: Some(revision),
            ..Self::new()
        }
    }

    /// Binds a replacement key to its new, never reused storage slot.
    pub fn set_credential_id(&mut self, id: EndpointId, slot: String) {
        if let Some(endpoint) = self.endpoints.iter_mut().find(|endpoint| endpoint.id == id) {
            endpoint.credential_id = Some(slot);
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

    /// Require a fresh grant when an editor changes a service to this destination.
    pub fn revoke_consent(&mut self, endpoint: &Endpoint) {
        self.consents.remove(&endpoint.consent_key());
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
            key_generation: 0,
            credential_id: None,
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
            key_generation: 0,
            credential_id: None,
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
            key_generation: 0,
            credential_id: None,
        })
    }

    /// Adds a command-line client with no path yet; "Find" or the field gives it one.
    pub fn add_cli(&mut self, kind: ProviderKind) -> Option<EndpointId> {
        if !kind.is_cli() {
            return None;
        }
        let id = self.take_id();
        let name = match kind {
            ProviderKind::ClaudeCli => text::CLAUDE_CLI,
            _ => text::CODEX_CLI,
        };
        Some(self.push(Endpoint {
            id,
            name: name.into(),
            kind,
            preset: None,
            address: String::new(),
            model: String::new(),
            has_key: false,
            key_generation: 0,
            credential_id: None,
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
        if e.has_key {
            e.has_key = false;
            e.credential_id = None;
            e.key_generation = e.key_generation.wrapping_add(1);
            out.push(SettingsEffect::RemoveKey(id));
        }
        if in_use {
            self.apply_mode(AssistMode::Off);
        }
        if !self.endpoints.iter().any(|e| e.consent_key() == old) {
            self.consents.remove(&old);
        }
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
            e.key_generation = e.key_generation.wrapping_add(1);
        }
    }

    /// "Remove" next to the key field.
    pub fn remove_key(&mut self, id: EndpointId) -> Vec<SettingsEffect> {
        match self.endpoints.iter_mut().find(|e| e.id == id) {
            Some(e) if e.has_key => {
                e.has_key = false;
                e.credential_id = None;
                e.key_generation = e.key_generation.wrapping_add(1);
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
        let key = e.consent_key();
        if !self.endpoints.iter().any(|e| e.consent_key() == key) {
            self.consents.remove(&key);
        }
        let mut out = Vec::new();
        if e.has_key {
            out.push(SettingsEffect::RemoveKey(id));
        }
        if self.active == Some(id) {
            self.active = None;
            if matches!(self.mode, AssistMode::Local | AssistMode::Online) {
                self.apply_mode(AssistMode::Off);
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
                self.apply_mode(AssistMode::Off);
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
                    (None, _) => return Vec::new(),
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
            self.apply_mode(mode);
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

    fn apply_mode(&mut self, mode: AssistMode) {
        if (self.mode == AssistMode::OutsideClient) != (mode == AssistMode::OutsideClient) {
            self.outside_generation = self.outside_generation.wrapping_add(1);
        }
        self.mode = mode;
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

    /// What the pane may use now, or `None` (the pane shows `not_set_up`): a mode other than Off, and
    /// for Local and Online an active service whose address works, whose consent is given (online),
    /// whose key is saved when its kind needs one online, and that is of the mode's reach.
    pub fn ready(&self) -> Option<Ready> {
        match self.mode {
            AssistMode::Off => None,
            AssistMode::OutsideClient => self.client_consent.then_some(Ready {
                endpoint: None,
                reach: Reach::OutsideClient,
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
                    && e.model_problem().is_none();
                ok.then(|| Ready {
                    endpoint: Some(e.clone()),
                    reach,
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
