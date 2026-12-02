//! Scripted answers (docs/M6_PLAN.md §2.5): for the tests (hostile answers included) and for
//! `Purge.exe --sample`, whose scripted walk must not touch a network. It goes through the same
//! outbox, check and failure paths as a real provider.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use super::{Provider, Run};
use crate::prompt::Prompt;
use crate::task::{Failure, TaskKind};

/// What the fake answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeReply {
    /// This text, as a model's answer (checked like any other).
    Text(String),
    /// Wait (stoppable), then the reply.
    Delay(Duration, Box<FakeReply>),
    /// `offline`.
    Offline,
    /// `key_refused`.
    KeyRefused,
    /// `declined`.
    Declined,
    /// `busy`.
    Busy,
}

/// A scripted provider: one reply per task kind (or a default), a model list, and a record of every
/// text it was sent.
#[derive(Debug, Clone)]
pub struct FakeScript {
    service: String,
    model: String,
    online: bool,
    replies: BTreeMap<TaskKind, FakeReply>,
    fallback: FakeReply,
    models: Vec<String>,
    sent: Arc<Mutex<Vec<String>>>,
}

impl Default for FakeScript {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeScript {
    /// A fake on this PC (`fake:local`, model `fake-model`) that answers every task with an empty
    /// answer.
    pub fn new() -> Self {
        Self {
            service: "fake:local".into(),
            model: "fake-model".into(),
            online: false,
            replies: BTreeMap::new(),
            fallback: FakeReply::Text(
                r#"{"opinions":[],"places":[],"warnings":[],"answer":null}"#.into(),
            ),
            models: vec!["fake-model".into(), "fake-model-large".into()],
            sent: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// The same fake, standing for an online service at `service` (consent, preview).
    pub fn online(mut self, service: &str) -> Self {
        self.service = service.to_owned();
        self.online = true;
        self
    }

    /// The model's name.
    pub fn model(mut self, model: &str) -> Self {
        self.model = model.to_owned();
        self
    }

    /// The reply to `kind`.
    pub fn on(mut self, kind: TaskKind, reply: FakeReply) -> Self {
        self.replies.insert(kind, reply);
        self
    }

    /// The reply to every kind without its own.
    pub fn otherwise(mut self, reply: FakeReply) -> Self {
        self.fallback = reply;
        self
    }

    /// The texts sent so far, oldest first (shared between clones).
    pub fn sent(&self) -> Vec<String> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Canned answers for `Purge.exe --sample`, about a view whose first items are `i1` and `i2`: a
    /// review with an opinion each way and a warning on `i2`, two places to look, an explanation and an
    /// answer.
    pub fn sample() -> Self {
        Self::new()
            .on(
                TaskKind::Review,
                FakeReply::Text(
                    r#"{"opinions":[{"id":"i1","verdict":"app","reason":"name_match","confidence":85},{"id":"i2","verdict":"windows","reason":"windows_component","confidence":60}],"places":[],"warnings":[{"id":"i2","reason":"shared"}],"answer":null}"#
                        .into(),
                ),
            )
            .on(
                TaskKind::Look,
                FakeReply::Text(
                    r#"{"opinions":[],"places":[{"kind":"dir","base":"%LOCALAPPDATA%","rest":["SampleApp","Cache"],"reason":"cache"},{"kind":"dir","base":"%APPDATA%","rest":["Thunderbird"],"reason":"other"}],"warnings":[],"answer":null}"#
                        .into(),
                ),
            )
            .on(
                TaskKind::Explain,
                FakeReply::Text(
                    r#"{"opinions":[],"places":[],"warnings":[],"answer":"This folder holds the program's settings. It is named after the program and was written while the program was installed."}"#
                        .into(),
                ),
            )
            .on(
                TaskKind::Ask,
                FakeReply::Text(
                    r#"{"opinions":[],"places":[],"warnings":[],"answer":"The kept items are used by another program, so Purge leaves them."}"#
                        .into(),
                ),
            )
    }

    fn reply_for(&self, body: &str) -> FakeReply {
        // The task is named on the message's first line ("Request: review (…)"); the body is JSON for
        // HTTP-shaped fakes, so look for the words anywhere.
        for kind in [
            TaskKind::Review,
            TaskKind::Look,
            TaskKind::Explain,
            TaskKind::Ask,
        ] {
            if body.contains(&format!("Request: {} (", kind.name())) {
                return self
                    .replies
                    .get(&kind)
                    .cloned()
                    .unwrap_or_else(|| self.fallback.clone());
            }
        }
        self.fallback.clone()
    }
}

fn play(reply: FakeReply, service: &str, run: &Run<'_>) -> Result<String, Failure> {
    match reply {
        FakeReply::Text(text) => Ok(text),
        FakeReply::Delay(wait, then) => {
            let until = std::time::Instant::now() + wait;
            while std::time::Instant::now() < until {
                if let Some(stopped) = run.cancel.failure() {
                    return Err(stopped);
                }
                if std::time::Instant::now() >= run.deadline {
                    return Err(Failure::TimedOut);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            play(*then, service, run)
        }
        FakeReply::Offline => Err(Failure::Offline {
            service: service.to_owned(),
            detail: "the connection was refused".into(),
        }),
        FakeReply::KeyRefused => Err(Failure::KeyRefused),
        FakeReply::Declined => Err(Failure::Declined),
        FakeReply::Busy => Err(Failure::Busy { status: 429 }),
    }
}

impl Provider for FakeScript {
    fn service(&self) -> String {
        self.service.clone()
    }

    fn model(&self) -> String {
        self.model.clone()
    }

    fn leaves_pc(&self) -> bool {
        self.online
    }

    fn body(&self, prompt: &Prompt) -> Result<String, Failure> {
        Ok(format!("{}\n\n{}", prompt.system, prompt.user))
    }

    fn send(&self, body: &str, run: &Run<'_>) -> Result<String, Failure> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(body.to_owned());
        play(self.reply_for(body), &self.service, run)
    }

    fn models(&self, _run: &Run<'_>) -> Result<Vec<String>, Failure> {
        Ok(self.models.clone())
    }
}
