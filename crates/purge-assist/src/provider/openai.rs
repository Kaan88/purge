//! Any server that speaks the OpenAI chat API: `POST <base>/chat/completions` with the answer's schema
//! as `response_format` (or `json_object`, or nothing, per [`AnswerForm`]); models from
//! `GET <base>/models`; `Authorization: Bearer <key>` when a key is set. The built-in [`PRESETS`]
//! (the user's decision of 2026-11-28) give a base address each; the user adds the model, and may add
//! any number of custom endpoints, each with its own key and its own consent.

use serde_json::{Value, json};

use super::{Provider, Run, json_body, model_list, ok};
use crate::cred::Secret;
use crate::http::{self, Endpoint, Method, Request, Value as Header};
use crate::prompt::{Prompt, SCHEMA_NAME, answer_schema};
use crate::task::Failure;

/// How the answer's form is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnswerForm {
    /// `response_format: {type: "json_schema", json_schema: {strict: true, schema}}`.
    JsonSchema,
    /// `response_format: {type: "json_object"}` (servers without schemas; the instruction carries the
    /// form, the checker enforces it).
    JsonObject,
    /// No `response_format` (servers that refuse it).
    Plain,
}

/// Whether a preset's service needs a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyUse {
    /// The service refuses requests without one.
    Required,
    /// A local server: none is needed, one may be set.
    Optional,
}

/// A built-in OpenAI-compatible service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Preset {
    /// A stable id (`openai`, `groq`, ...), for settings and the key's name.
    pub id: &'static str,
    /// The name shown.
    pub name: &'static str,
    /// The base address, with its version path.
    pub base: &'static str,
    /// Whether it needs a key.
    pub key: KeyUse,
    /// How the answer's form is asked for by default.
    pub form: AnswerForm,
}

impl Preset {
    /// The base address as an [`Endpoint`].
    ///
    /// # Errors
    ///
    /// Never for the built-in presets (a test reads every one).
    pub fn endpoint(&self) -> Result<Endpoint, crate::http::EndpointError> {
        self.base.parse()
    }

    /// Whether the service is on this PC.
    pub fn is_local(&self) -> bool {
        self.endpoint().is_ok_and(|e| e.is_local())
    }
}

/// The built-in presets. Base addresses only: model ids are never fixed in code (docs/M6_PLAN.md
/// §2.5); the user fills the model or picks it from the service's list.
pub const PRESETS: [Preset; 10] = [
    Preset {
        id: "openai",
        name: "OpenAI",
        base: "https://api.openai.com/v1",
        key: KeyUse::Required,
        form: AnswerForm::JsonSchema,
    },
    Preset {
        id: "openrouter",
        name: "OpenRouter",
        base: "https://openrouter.ai/api/v1",
        key: KeyUse::Required,
        form: AnswerForm::JsonSchema,
    },
    Preset {
        id: "groq",
        name: "Groq",
        base: "https://api.groq.com/openai/v1",
        key: KeyUse::Required,
        form: AnswerForm::JsonSchema,
    },
    Preset {
        id: "together",
        name: "Together AI",
        base: "https://api.together.xyz/v1",
        key: KeyUse::Required,
        form: AnswerForm::JsonSchema,
    },
    Preset {
        id: "mistral",
        name: "Mistral",
        base: "https://api.mistral.ai/v1",
        key: KeyUse::Required,
        form: AnswerForm::JsonSchema,
    },
    Preset {
        id: "deepseek",
        name: "DeepSeek",
        base: "https://api.deepseek.com/v1",
        key: KeyUse::Required,
        // DeepSeek takes `json_object`, not schemas.
        form: AnswerForm::JsonObject,
    },
    Preset {
        id: "xai",
        name: "xAI",
        base: "https://api.x.ai/v1",
        key: KeyUse::Required,
        form: AnswerForm::JsonSchema,
    },
    Preset {
        id: "gemini",
        name: "Google Gemini",
        base: "https://generativelanguage.googleapis.com/v1beta/openai",
        key: KeyUse::Required,
        form: AnswerForm::JsonSchema,
    },
    Preset {
        id: "ollama",
        name: "Ollama (this PC)",
        base: "http://127.0.0.1:11434/v1",
        key: KeyUse::Optional,
        form: AnswerForm::JsonSchema,
    },
    Preset {
        id: "lmstudio",
        name: "LM Studio (this PC)",
        base: "http://127.0.0.1:1234/v1",
        key: KeyUse::Optional,
        form: AnswerForm::JsonSchema,
    },
];

#[derive(Debug)]
pub(crate) struct OpenAi {
    pub endpoint: Endpoint,
    pub model: String,
    pub key: Option<Secret>,
    pub form: AnswerForm,
}

impl OpenAi {
    fn headers(&self, json: bool) -> Vec<(&'static str, Header<'_>)> {
        let mut headers = Vec::new();
        if json {
            headers.push(("Content-Type", Header::Plain("application/json")));
        }
        if let Some(key) = &self.key {
            headers.push((
                "Authorization",
                Header::Key {
                    prefix: "Bearer ",
                    key,
                },
            ));
        }
        headers
    }
}

impl Provider for OpenAi {
    fn service(&self) -> String {
        self.endpoint.address()
    }

    fn model(&self) -> String {
        self.model.clone()
    }

    fn leaves_pc(&self) -> bool {
        // Ollama's OpenAI-compatible endpoint on this PC still sends a cloud model out.
        !self.endpoint.is_local() || super::ollama_cloud(&self.model)
    }

    fn body(&self, prompt: &Prompt) -> Result<String, Failure> {
        let mut body = json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": prompt.system },
                { "role": "user", "content": prompt.user },
            ],
        });
        let format = match self.form {
            AnswerForm::JsonSchema => Some(json!({
                "type": "json_schema",
                "json_schema": { "name": SCHEMA_NAME, "strict": true, "schema": answer_schema() },
            })),
            AnswerForm::JsonObject => Some(json!({ "type": "json_object" })),
            AnswerForm::Plain => None,
        };
        if let (Some(format), Some(obj)) = (format, body.as_object_mut()) {
            obj.insert("response_format".into(), format);
        }
        Ok(body.to_string())
    }

    fn send(&self, body: &str, run: &Run<'_>) -> Result<String, Failure> {
        let headers = self.headers(true);
        let resp = http::send(
            &Request {
                method: Method::Post,
                endpoint: &self.endpoint,
                path: "/chat/completions",
                headers: &headers,
                body: body.as_bytes(),
            },
            run.cancel,
            run.deadline,
        )?;
        let value = json_body(&ok(resp, self.key.as_ref())?)?;
        let choice = value
            .pointer("/choices/0")
            .ok_or_else(|| Failure::BadAnswer("the answer has no choice".into()))?;
        let message = choice.get("message");
        if message
            .and_then(|m| m.get("refusal"))
            .is_some_and(|r| !r.is_null())
        {
            return Err(Failure::Declined);
        }
        match choice.get("finish_reason").and_then(Value::as_str) {
            Some("content_filter") => return Err(Failure::Declined),
            Some("length") => return Err(Failure::BadAnswer("the answer was cut off".into())),
            _ => {}
        }
        let content = message
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .ok_or_else(|| Failure::BadAnswer("the answer has no content".into()))?;
        if self
            .key
            .as_ref()
            .is_some_and(|key| key.echoed_in_answer(content))
        {
            return Err(Failure::BadAnswer("the service echoed its API key".into()));
        }
        Ok(content.to_owned())
    }

    fn models(&self, run: &Run<'_>) -> Result<Vec<String>, Failure> {
        let headers = self.headers(false);
        let resp = http::send(
            &Request {
                method: Method::Get,
                endpoint: &self.endpoint,
                path: "/models",
                headers: &headers,
                body: &[],
            },
            run.cancel,
            run.deadline,
        )?;
        let value = json_body(&ok(resp, self.key.as_ref())?)?;
        let list = value
            .get("data")
            .and_then(Value::as_array)
            .ok_or_else(|| Failure::BadAnswer("the model list has no data".into()))?;
        Ok(model_list(list.iter().filter_map(|m| {
            let id = m.get("id")?.as_str()?;
            self.key
                .as_ref()
                .is_none_or(|key| !id.contains(key.expose()))
                .then(|| id.to_owned())
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_is_a_usable_address_and_the_local_ones_are_local() {
        let mut ids = std::collections::BTreeSet::new();
        for p in PRESETS {
            let e = p.endpoint().unwrap_or_else(|e| panic!("{}: {e}", p.id));
            assert!(ids.insert(p.id), "{} twice", p.id);
            assert_eq!(e.address(), p.base, "{}", p.id);
            assert_eq!(p.is_local(), p.key == KeyUse::Optional, "{}", p.id);
            assert!(e.is_secure() || e.is_local(), "{}", p.id);
        }
        for id in [
            "openai",
            "openrouter",
            "groq",
            "together",
            "mistral",
            "deepseek",
            "xai",
            "gemini",
            "ollama",
            "lmstudio",
        ] {
            assert!(ids.contains(id), "{id} missing");
        }
    }
}
