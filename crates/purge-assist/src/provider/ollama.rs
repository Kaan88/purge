//! Ollama's own API on this PC: `POST /api/chat` with `stream: false` and the answer's schema as
//! `format`; models from `GET /api/tags`. No key, no proxy, plain HTTP to this PC only.

use serde_json::{Value, json};

use super::{Provider, Run, json_body, model_list, ok};
use crate::http::{self, Endpoint, Method, Request, Value as Header};
use crate::prompt::{Prompt, answer_schema};
use crate::task::Failure;

#[derive(Debug)]
pub(crate) struct Ollama {
    pub endpoint: Endpoint,
    pub model: String,
}

impl Provider for Ollama {
    fn service(&self) -> String {
        self.endpoint.address()
    }

    fn model(&self) -> String {
        self.model.clone()
    }

    fn leaves_pc(&self) -> bool {
        super::ollama_cloud(&self.model)
    }

    fn body(&self, prompt: &Prompt) -> Result<String, Failure> {
        let body = json!({
            "model": self.model,
            "stream": false,
            "format": answer_schema(),
            "messages": [
                { "role": "system", "content": prompt.system },
                { "role": "user", "content": prompt.user },
            ],
        });
        Ok(body.to_string())
    }

    fn send(&self, body: &str, run: &Run<'_>) -> Result<String, Failure> {
        let headers = [("Content-Type", Header::Plain("application/json"))];
        let resp = http::send(
            &Request {
                method: Method::Post,
                endpoint: &self.endpoint,
                path: "/api/chat",
                headers: &headers,
                body: body.as_bytes(),
            },
            run.cancel,
            run.deadline,
        )?;
        let value = json_body(&ok(resp, None)?)?;
        if value.get("done_reason").and_then(Value::as_str) == Some("length") {
            return Err(Failure::BadAnswer("the answer was cut off".into()));
        }
        value
            .pointer("/message/content")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Failure::BadAnswer("the answer has no message".into()))
    }

    fn models(&self, run: &Run<'_>) -> Result<Vec<String>, Failure> {
        let resp = http::send(
            &Request {
                method: Method::Get,
                endpoint: &self.endpoint,
                path: crate::CatalogueRoute::Ollama.path(),
                headers: &[],
                body: &[],
            },
            run.cancel,
            run.deadline,
        )?;
        let value = json_body(&ok(resp, None)?)?;
        let list = value
            .get("models")
            .and_then(Value::as_array)
            .ok_or_else(|| Failure::BadAnswer("the model list has no models".into()))?;
        Ok(model_list(list.iter().filter_map(|m| {
            m.get("name")
                .or_else(|| m.get("model"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })))
    }
}
