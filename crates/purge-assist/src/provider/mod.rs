//! The providers (docs/M6_PLAN.md §2.5 and its "User decisions" of 2026-11-28): Ollama, any
//! OpenAI-compatible server (presets and custom endpoints), Anthropic's API, the Claude and Codex
//! CLIs, and a scripted fake.
//!
//! A provider is chosen by a [`ProviderConfig`] and built inside [`crate::Assistant`]; the trait is
//! private, so nothing outside the crate can send a request around the outbox (A8: one public entry).

mod anthropic;
pub(crate) mod cli;
mod fake;
mod ollama;
mod openai;

use std::fmt;
use std::path::PathBuf;
use std::time::Instant;

use serde_json::Value;

use crate::cred::Secret;
use crate::http::{Endpoint, Response};
use crate::prompt::Prompt;
use crate::task::{Cancel, Failure, plain_line};

pub use anthropic::{ANTHROPIC_BASE, ANTHROPIC_VERSION, DEFAULT_ANTHROPIC_MODEL, Effort};
pub use cli::{CliKind, find_on_path};
pub use fake::{FakeReply, FakeScript};
pub use openai::{AnswerForm, KeyUse, PRESETS, Preset};

/// Most model names a list keeps.
pub const MAX_MODELS: usize = 500;

/// Which provider the assistant uses, with what it needs. Built by the UI from its settings; the key
/// is read from Credential Manager (`cred::read_key`) just before.
pub enum ProviderConfig {
    /// Ollama's own API on this PC (`POST /api/chat`, models from `GET /api/tags`).
    Ollama {
        /// The server; must be on this PC.
        endpoint: Endpoint,
        /// The model.
        model: String,
    },
    /// Any server that speaks the OpenAI chat API (`POST <base>/chat/completions`, models from
    /// `GET <base>/models`): a preset or a custom endpoint.
    OpenAi {
        /// The saved endpoint's name (consent and the key are per saved endpoint).
        name: String,
        /// The base address, with its version path (`https://api.openai.com/v1`).
        endpoint: Endpoint,
        /// The model.
        model: String,
        /// The key, sent as `Authorization: Bearer` when there is one.
        key: Option<Secret>,
        /// How the answer's form is asked for.
        form: AnswerForm,
    },
    /// Anthropic's Messages API with the user's own key.
    Anthropic {
        /// The base address ([`ANTHROPIC_BASE`]; another one only in tests).
        endpoint: Endpoint,
        /// The model ([`DEFAULT_ANTHROPIC_MODEL`] unless the user picked another).
        model: String,
        /// The key, sent as `x-api-key`. An unkeyed provider can only prepare requests.
        key: Option<Secret>,
        /// The effort, always sent.
        effort: Effort,
    },
    /// The user's Claude or Codex CLI, run by Purge.exe without tools.
    Cli {
        /// Which CLI.
        kind: CliKind,
        /// The program, as the settings name it (never looked up again).
        exe: PathBuf,
        /// The model, or the CLI's own default.
        model: Option<String>,
    },
    /// Scripted answers (tests and `Purge.exe --sample`).
    Fake(FakeScript),
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProviderConfig::Ollama { endpoint, model } => f
                .debug_struct("Ollama")
                .field("endpoint", endpoint)
                .field("model", model)
                .finish(),
            ProviderConfig::OpenAi {
                name,
                endpoint,
                model,
                key,
                form,
            } => f
                .debug_struct("OpenAi")
                .field("name", name)
                .field("endpoint", endpoint)
                .field("model", model)
                .field("key", &key.as_ref().map(|_| "<hidden>"))
                .field("form", form)
                .finish(),
            ProviderConfig::Anthropic {
                endpoint,
                model,
                effort,
                ..
            } => f
                .debug_struct("Anthropic")
                .field("endpoint", endpoint)
                .field("model", model)
                .field("key", &"<hidden>")
                .field("effort", effort)
                .finish(),
            ProviderConfig::Cli { kind, exe, model } => f
                .debug_struct("Cli")
                .field("kind", kind)
                .field("exe", exe)
                .field("model", model)
                .finish(),
            ProviderConfig::Fake(script) => f.debug_tuple("Fake").field(script).finish(),
        }
    }
}

/// The deadline and stop token of one call.
pub(crate) struct Run<'a> {
    pub cancel: &'a Cancel,
    pub deadline: Instant,
}

/// One provider. Private: [`crate::Assistant`] is the only caller, and it writes the outbox before
/// [`Provider::send`].
pub(crate) trait Provider: Send + Sync + fmt::Debug {
    fn key(&self) -> Option<&Secret> {
        None
    }
    /// The address consent and the outbox name (`https://api.anthropic.com`, `cli:claude:<path>`).
    fn service(&self) -> String;
    /// The model's name ("default" when a CLI picks its own).
    fn model(&self) -> String;
    /// Whether a request leaves this PC.
    fn leaves_pc(&self) -> bool;
    /// The exact text that will be sent for `prompt` (the HTTP body, or a CLI's standard input).
    fn body(&self, prompt: &Prompt) -> Result<String, Failure>;
    /// Sends `body` (as [`Provider::body`] made it) and returns the model's answer text.
    fn send(&self, body: &str, run: &Run<'_>) -> Result<String, Failure>;
    /// The models the service offers.
    fn models(&self, run: &Run<'_>) -> Result<Vec<String>, Failure>;
}

/// Builds the provider for `config`.
pub(crate) fn build(config: ProviderConfig) -> Result<Box<dyn Provider>, Failure> {
    Ok(match config {
        ProviderConfig::Ollama { endpoint, model } => {
            if !endpoint.is_local() {
                return Err(Failure::Config(
                    "Ollama's own API is used on this PC only; for a server elsewhere use \
                     OpenAI-compatible"
                        .into(),
                ));
            }
            Box::new(ollama::Ollama {
                endpoint,
                model: model_text(&model)?,
            })
        }
        ProviderConfig::OpenAi {
            name: _,
            endpoint,
            model,
            key,
            form,
        } => Box::new(openai::OpenAi {
            endpoint,
            model: model_text(&model)?,
            key,
            form,
        }),
        ProviderConfig::Anthropic {
            endpoint,
            model,
            key,
            effort,
        } => Box::new(anthropic::Anthropic {
            endpoint,
            model: model_text(&model)?,
            key,
            effort,
        }),
        ProviderConfig::Cli { kind, exe, model } => {
            let model = match model {
                Some(m) if !m.trim().is_empty() => Some(model_text(&m)?),
                _ => None,
            };
            Box::new(cli::Cli::new(kind, exe, model)?)
        }
        ProviderConfig::Fake(script) => Box::new(script),
    })
}

/// A model name as it is sent: non-empty, at most `MAX_MODEL_CHARS` characters, no hidden character,
/// no whitespace inside.
pub(crate) fn model_text(model: &str) -> Result<String, Failure> {
    let m = model.trim();
    if m.is_empty() {
        return Err(Failure::Config("no model is chosen".into()));
    }
    if m.chars().count() > purge_model::MAX_MODEL_CHARS
        || m.chars()
            .any(|c| c.is_whitespace() || purge_model::agent::is_hidden_char(c))
    {
        return Err(Failure::Config("the model name cannot be used".into()));
    }
    if m.starts_with('-') {
        // A CLI would read it as a flag.
        return Err(Failure::Config(
            "a model name cannot start with a dash".into(),
        ));
    }
    Ok(m.to_owned())
}

/// Whether an Ollama model runs on Ollama's own servers (a `cloud` tag such as `gpt-oss:120b-cloud`
/// or `deepseek:cloud`): then even a server on this PC sends the request out.
pub(crate) fn ollama_cloud(model: &str) -> bool {
    model.rsplit_once(':').is_some_and(|(_, tag)| {
        let tag = tag.to_ascii_lowercase();
        tag == "cloud" || tag.ends_with("-cloud")
    })
}

/// Model names from a service's list: plain, unique, sorted, capped.
pub(crate) fn model_list(names: impl Iterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = names
        .filter_map(|n| model_text(&n).ok())
        .take(MAX_MODELS)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The service's own error message in a JSON error body (`{"error": {"message": …}}`,
/// `{"error": "…"}`, `{"message": …}`), plain, cut, with the key scrubbed out.
pub(crate) fn error_message(body: &[u8], key: Option<&Secret>) -> String {
    let text = String::from_utf8_lossy(&body[..body.len().min(64 * 1024)]);
    let from_json = serde_json::from_str::<Value>(&text).ok().and_then(|v| {
        let e = v.get("error").unwrap_or(&v);
        e.get("message")
            .and_then(Value::as_str)
            .or_else(|| e.as_str())
            .map(str::to_owned)
    });
    let raw = from_json.unwrap_or_else(|| text.into_owned());
    // Hidden characters go first (a key echoed with a zero-width character inside must still
    // match), then the key, then the cut (which cannot leave part of a key that is already gone).
    let plain = plain_line(&raw, usize::MAX);
    let plain = match key {
        Some(k) => k.scrub(&plain),
        None => plain,
    };
    plain_line(&plain, 200)
}

/// The failure for an HTTP status that is not success (2xx).
pub(crate) fn status_failure(resp: &Response, key: Option<&Secret>) -> Failure {
    let status = resp.status;
    match status {
        300..=399 => Failure::Redirected { status },
        401 | 403 => Failure::KeyRefused,
        413 => Failure::TooLarge,
        429 | 503 | 529 => Failure::Busy { status },
        _ => Failure::Service {
            status,
            message: error_message(&resp.body, key),
        },
    }
}

/// The body of a successful answer as JSON.
pub(crate) fn json_body(resp: &Response) -> Result<Value, Failure> {
    serde_json::from_slice(&resp.body)
        .map_err(|_| Failure::BadAnswer("the service's answer is not JSON".into()))
}

/// Whether `resp` is a success; otherwise its failure.
pub(crate) fn ok(resp: Response, key: Option<&Secret>) -> Result<Response, Failure> {
    if (200..300).contains(&resp.status) {
        Ok(resp)
    } else {
        Err(status_failure(&resp, key))
    }
}
