//! Anthropic's Messages API with the user's own key: `POST /v1/messages` with headers `x-api-key` and
//! `anthropic-version`, models from `GET /v1/models`. Request shapes from the `claude-api` skill's
//! `curl/examples.md` and `shared/tool-use-concepts.md` (docs/M6_PLAN.md §2.5):
//!
//! - structured outputs through `output_config.format` (`{"type": "json_schema", "schema": …}`); no
//!   forced `tool_choice` and no sampling parameters (current models refuse both, and API version
//!   `2026-10-21` refuses sampling parameters on every model); `output_config.effort` always set
//!   (Claude Opus 5.5 defaults to `medium`, so it is never left implicit); not streamed, `max_tokens`
//!   16,000; thinking left to the model's default (adaptive);
//! - `stop_reason` is read before the content: `refusal` → [`Failure::Declined`], `max_tokens` →
//!   [`Failure::BadAnswer`]; only `text` blocks are read (thinking and fallback blocks are skipped);
//! - on the one default model, the skill's refusal advice is followed: server-side fallbacks
//!   (`fallbacks: "default"` with beta `server-side-fallback-2026-07-01`), which re-run a declined
//!   request on a fallback model inside the same call. Other models are sent without it (not every
//!   model takes it, and no model id other than the default is named in code).

use serde_json::{Value, json};

use super::{Provider, Run, json_body, model_list, ok};
use crate::cred::Secret;
use crate::http::{self, Endpoint, Method, Request, Value as Header};
use crate::prompt::{Prompt, answer_schema};
use crate::task::Failure;

/// Anthropic's API.
pub const ANTHROPIC_BASE: &str = "https://api.anthropic.com";
/// The API version sent.
pub const ANTHROPIC_VERSION: &str = "2026-10-21";
/// The model used unless the user picks another (the one model id named in code).
pub const DEFAULT_ANTHROPIC_MODEL: &str = "claude-opus-5-5";
/// The beta that turns on server-side refusal fallbacks.
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
/// `max_tokens` of a request (not streamed).
const MAX_TOKENS: u32 = 16_000;

/// How much the model thinks (`output_config.effort`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Effort {
    /// `low`.
    Low,
    /// `medium`, the default.
    #[default]
    Medium,
    /// `high`.
    High,
}

impl Effort {
    fn name(self) -> &'static str {
        match self {
            Effort::Low => "low",
            Effort::Medium => "medium",
            Effort::High => "high",
        }
    }
}

#[derive(Debug)]
pub(crate) struct Anthropic {
    pub endpoint: Endpoint,
    pub model: String,
    pub key: Secret,
    pub effort: Effort,
}

impl Anthropic {
    fn fallbacks(&self) -> bool {
        self.model == DEFAULT_ANTHROPIC_MODEL
    }
}

impl Provider for Anthropic {
    fn service(&self) -> String {
        self.endpoint.address()
    }

    fn model(&self) -> String {
        self.model.clone()
    }

    fn leaves_pc(&self) -> bool {
        !self.endpoint.is_local()
    }

    fn body(&self, prompt: &Prompt) -> Result<String, Failure> {
        let mut body = json!({
            "model": self.model,
            "max_tokens": MAX_TOKENS,
            "system": prompt.system,
            "messages": [ { "role": "user", "content": prompt.user } ],
            "output_config": {
                "effort": self.effort.name(),
                "format": { "type": "json_schema", "schema": answer_schema() },
            },
        });
        if self.fallbacks()
            && let Some(obj) = body.as_object_mut()
        {
            obj.insert("fallbacks".into(), json!("default"));
        }
        Ok(body.to_string())
    }

    fn send(&self, body: &str, run: &Run<'_>) -> Result<String, Failure> {
        let mut headers = vec![
            ("Content-Type", Header::Plain("application/json")),
            (
                "x-api-key",
                Header::Key {
                    prefix: "",
                    key: &self.key,
                },
            ),
            ("anthropic-version", Header::Plain(ANTHROPIC_VERSION)),
        ];
        if self.fallbacks() {
            headers.push(("anthropic-beta", Header::Plain(FALLBACK_BETA)));
        }
        let resp = http::send(
            &Request {
                method: Method::Post,
                endpoint: &self.endpoint,
                path: "/v1/messages",
                headers: &headers,
                body: body.as_bytes(),
            },
            run.cancel,
            run.deadline,
        )?;
        let value = json_body(&ok(resp, Some(&self.key))?)?;
        match value.get("stop_reason").and_then(Value::as_str) {
            Some("refusal") => return Err(Failure::Declined),
            Some("max_tokens") => return Err(Failure::BadAnswer("the answer was cut off".into())),
            Some("end_turn" | "stop_sequence") => {}
            Some(_) => {
                return Err(Failure::BadAnswer(
                    "the answer stopped for a reason Purge does not know".into(),
                ));
            }
            None => return Err(Failure::BadAnswer("the answer has no stop reason".into())),
        }
        let blocks = value
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| Failure::BadAnswer("the answer has no content".into()))?;
        let text: String = blocks
            .iter()
            .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect();
        if text.is_empty() {
            return Err(Failure::BadAnswer("the answer has no text".into()));
        }
        if self.key.echoed_in_answer(&text) {
            return Err(Failure::BadAnswer("the service echoed its API key".into()));
        }
        Ok(text)
    }

    fn models(&self, run: &Run<'_>) -> Result<Vec<String>, Failure> {
        let headers = [
            (
                "x-api-key",
                Header::Key {
                    prefix: "",
                    key: &self.key,
                },
            ),
            ("anthropic-version", Header::Plain(ANTHROPIC_VERSION)),
        ];
        let resp = http::send(
            &Request {
                method: Method::Get,
                endpoint: &self.endpoint,
                path: "/v1/models?limit=1000",
                headers: &headers,
                body: &[],
            },
            run.cancel,
            run.deadline,
        )?;
        let value = json_body(&ok(resp, Some(&self.key))?)?;
        let list = value
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| Failure::BadAnswer("the model list has no data".into()))?;
        Ok(model_list(list.iter().filter_map(|m| {
            let id = m.get("id")?.as_str()?;
            (!id.contains(self.key.expose())).then(|| id.to_owned())
        })))
    }
}
