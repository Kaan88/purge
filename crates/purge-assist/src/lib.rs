//! The assistant (docs/M6_PLAN.md §2.5 and its "User decisions" of 2026-11-28): provider adapters,
//! the fixed instruction texts, the strict check of an answer and the outbox. Linked by `purge-ui` only
//! (`xtask check-deps` rule 7).
//!
//! Its public API takes a [`purge_model::agent::AgentView`] and nothing else from the machine, and
//! gives back a checked [`purge_model::agent::AssistOut`] (in an [`Answer`]) or a [`Failure`].
//!
//! # One way out (invariant A8)
//!
//! [`Assistant`] is the only way to send anything. [`Assistant::prepare`] builds the exact text of a
//! request (what the preview shows); [`Assistant::send`] writes exactly that text to the [`Outbox`]
//! and only then sends exactly that text, byte for byte; if the outbox cannot be written, nothing is
//! sent and no connection is made. The provider trait is private. Requests happen only when the UI
//! calls; there is no background request of any kind.
//!
//! # The key (invariant A9)
//!
//! A key is read from Credential Manager ([`read_key`]) into a [`Secret`] that has no `Display`, no
//! `Serialize` and a `Debug` that hides it. It goes into one header of a request to the host the
//! provider was built with and nowhere else: not into the outbox (which records bodies only), not
//! into a [`Failure`] (service messages are scrubbed of it), not into any `Debug` output. WinHTTP never
//! follows a redirect, so the key cannot be carried to another host; `http` is refused for any host
//! but this PC.
//!
//! # The answer (invariant A10)
//!
//! [`check_answer`] reads the model's text as untrusted: see the `check` module.
//!
//! # Modules
//!
//! `task` (tasks, "Stop", failures), `prompt` (instruction texts, schema), `check`, `provider`
//! (Ollama, OpenAI-compatible, Anthropic, the CLIs, the fake), `http` (WinHTTP; `unsafe`), `cred`
//! (Credential Manager; `unsafe`), `outbox`. The CLI provider also holds a little `unsafe` for its
//! job object.

mod check;
mod cred;
mod http;
mod outbox;
mod prompt;
mod provider;
mod task;
#[cfg(test)]
mod testdata;

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use purge_model::agent::AgentView;

pub use check::{Answer, DropWhy, Dropped, check_answer};
pub use cred::{
    CredError, KEY_PREFIX, MAX_KEY_CHARS, Secret, key_name, key_names, key_namespace, read_key,
    remove_key, save_key,
};
pub use http::{Endpoint, EndpointError, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};

/// The catalogue route for an HTTP assistant protocol.
pub enum CatalogueRoute {
    /// Ollama's installed tags.
    Ollama,
    /// Anthropic's models.
    Anthropic,
    /// An OpenAI-compatible service's models.
    OpenAi,
}

impl CatalogueRoute {
    /// The suffix appended to the configured service address for the GET request.
    pub fn path(self) -> &'static str {
        match self {
            Self::Ollama => "/api/tags",
            Self::Anthropic => "/v1/models?limit=1000",
            Self::OpenAi => "/models",
        }
    }
}
pub use outbox::{Delivery, MAX_OUTBOX_BYTES, Outbox, OutboxEntry, OutboxError, OutboxFiles};
pub use prompt::PROMPT_VERSION;
pub use provider::{
    ANTHROPIC_BASE, ANTHROPIC_VERSION, AnswerForm, CliKind, DEFAULT_ANTHROPIC_MODEL, Effort,
    FakeReply, FakeScript, KeyUse, MAX_MODELS, PRESETS, Preset, ProviderConfig, find_on_path,
};
pub use task::{Cancel, ClaudeRefusal, FailState, Failure, MAX_QUESTION_CHARS, Task, TaskKind};

use provider::{Provider, Run};
use task::StopReason;

/// The longest a request may take (docs/M6_PLAN.md §2.5).
pub const MAX_REQUEST_TIME: Duration = Duration::from_secs(5 * 60);

/// What [`Assistant::send`] gives back.
pub type Outcome = Result<Answer, Failure>;

/// The assistant for one provider configuration.
#[derive(Debug)]
pub struct Assistant {
    provider: Box<dyn Provider>,
    outbox: Arc<Outbox>,
    limit: Duration,
}

/// A request, built and not yet sent: its exact text is what the preview shows and what
/// [`Assistant::send`] writes to the outbox and sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    service: String,
    model: String,
    task: Task,
    view: AgentView,
    text: String,
}

impl Prepared {
    /// The exact text that will be sent.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Its size in bytes.
    pub fn len(&self) -> usize {
        self.text.len()
    }

    /// Whether the text is empty (never, for a built request).
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// The service it is for (consent is per service address).
    pub fn service(&self) -> &str {
        &self.service
    }

    /// The model it is for.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The task.
    pub fn task(&self) -> &Task {
        &self.task
    }

    /// The scan and revision the request is about.
    pub fn scan(&self) -> (&str, u32) {
        (&self.view.scan_id, self.view.rev)
    }
}

impl Assistant {
    /// The assistant for `config`, writing to `outbox`.
    ///
    /// # Errors
    ///
    /// The configuration cannot be used (an empty or odd model name, Ollama's own API on another
    /// host, a CLI path that is not a full path to an `.exe`).
    pub fn new(config: ProviderConfig, outbox: impl Into<Arc<Outbox>>) -> Result<Self, Failure> {
        Ok(Self {
            provider: provider::build(config)?,
            outbox: outbox.into(),
            limit: MAX_REQUEST_TIME,
        })
    }

    /// The same assistant with a shorter time limit per request (never longer than
    /// [`MAX_REQUEST_TIME`]).
    pub fn with_time_limit(mut self, limit: Duration) -> Self {
        self.limit = limit.min(MAX_REQUEST_TIME);
        self
    }

    /// The service's address, the key consent is given for.
    pub fn service(&self) -> String {
        self.provider.service()
    }

    /// The model.
    pub fn model(&self) -> String {
        self.provider.model()
    }

    /// Whether a request leaves this PC (the chip "On this PC" / "Online"; consent and the preview).
    pub fn leaves_pc(&self) -> bool {
        self.provider.leaves_pc()
    }

    /// The outbox.
    pub fn outbox(&self) -> &Outbox {
        &self.outbox
    }

    /// Builds the request for `task` about `view`. Nothing is sent and nothing is written.
    ///
    /// # Errors
    ///
    /// The view breaks its own rules, the task names an item the view does not have, the question
    /// cannot be sent, or the request is larger than [`MAX_REQUEST_BYTES`].
    pub fn prepare(&self, task: &Task, view: &AgentView) -> Result<Prepared, Failure> {
        let prompt = prompt::build(task, view)?;
        let text = self.provider.body(&prompt)?;
        if text.len() > MAX_REQUEST_BYTES {
            return Err(Failure::TooLarge);
        }
        let task = match task {
            Task::Ask { question } => Task::Ask {
                question: prompt::clean_question(question)?,
            },
            other => other.clone(),
        };
        Ok(Prepared {
            service: self.provider.service(),
            model: self.provider.model(),
            task,
            view: view.clone(),
            text,
        })
    }

    /// Sends a prepared request: the outbox first, then exactly [`Prepared::text`], then the strict
    /// check of the answer against the view it was prepared from. `cancel` stops it ("Stop"); the time
    /// limit stops it too. Use a new [`Cancel`] for each request.
    pub fn send(&self, prepared: &Prepared, cancel: &Cancel) -> Outcome {
        self.send_guarded(prepared, cancel, || Ok(()))
    }

    /// Like `send`, acquiring a caller's configuration guard after the history write.
    /// The guard remains held until transport returns.
    pub fn send_guarded<G>(
        &self,
        prepared: &Prepared,
        cancel: &Cancel,
        guard: impl FnOnce() -> Result<G, Failure>,
    ) -> Outcome {
        self.send_guarded_recorded(prepared, cancel, guard, |_| {})
    }

    /// Report the exact history attempt once it has been recorded, before transport.
    pub fn send_guarded_recorded<G>(
        &self,
        prepared: &Prepared,
        cancel: &Cancel,
        guard: impl FnOnce() -> Result<G, Failure>,
        recorded: impl FnOnce(&str),
    ) -> Outcome {
        if prepared.service != self.provider.service() || prepared.model != self.provider.model() {
            return Err(Failure::Config(
                "the request was prepared for another service or model".into(),
            ));
        }
        if let Some(stopped) = cancel.failure() {
            return Err(stopped);
        }
        let attempt = self
            .outbox
            .begin(OutboxEntry {
                time: outbox::utc_now(),
                service: prepared.service.clone(),
                model: prepared.model.clone(),
                kind: prepared.task.kind().name().to_owned(),
                body: prepared.text.clone(),
                attempt: None,
                outcome: None,
            })
            .map_err(|e| Failure::Outbox(e.to_string()))?;
        recorded(&attempt);
        let entered_transport = std::cell::Cell::new(false);
        let started = Instant::now();
        let mut result = self
            .with_limit(cancel, |run| {
                let _approval = guard()?;
                if let Some(stopped) = cancel.failure() {
                    return Err(stopped);
                }
                entered_transport.set(true);
                self.provider.send(&prepared.text, run)
            })
            .and_then(|text| {
                check::checked_for_display(
                    &text,
                    &prepared.view,
                    &prepared.task,
                    &prepared.model,
                    self.provider.key(),
                )
            })
            .map(|mut answer| {
                answer.elapsed = started.elapsed();
                answer
            });
        let delivery = if entered_transport.get() {
            Delivery::of(&result)
        } else {
            Delivery::NotSent
        };
        if self.outbox.complete(attempt, delivery).is_err()
            && let Ok(answer) = &mut result
        {
            answer.history_warning = true;
        }
        result
    }

    /// [`Assistant::prepare`] and [`Assistant::send`] in one (no preview).
    pub fn run(&self, task: &Task, view: &AgentView, cancel: &Cancel) -> Outcome {
        let prepared = self.prepare(task, view)?;
        self.send(&prepared, cancel)
    }

    /// The service's model list or, for a compatible CLI without a usable catalogue, documented
    /// suggestions. Written to the outbox like any request (kind `models`, no body).
    ///
    /// # Errors
    ///
    /// As for [`Assistant::send`].
    pub fn models(&self, cancel: &Cancel) -> Result<Vec<String>, Failure> {
        self.models_guarded(cancel, || Ok(()))
    }

    /// Like `models`, acquiring a caller's configuration guard immediately before transport.
    pub fn models_guarded<G>(
        &self,
        cancel: &Cancel,
        guard: impl FnOnce() -> Result<G, Failure>,
    ) -> Result<Vec<String>, Failure> {
        if let Some(stopped) = cancel.failure() {
            return Err(stopped);
        }
        let attempt = self
            .outbox
            .begin(OutboxEntry {
                time: outbox::utc_now(),
                service: self.provider.service(),
                model: self.provider.model(),
                kind: "models".into(),
                body: String::new(),
                attempt: None,
                outcome: None,
            })
            .map_err(|e| Failure::Outbox(e.to_string()))?;
        let result = self.with_limit(cancel, |run| {
            let _approval = guard()?;
            if let Some(stopped) = cancel.failure() {
                return Err(stopped);
            }
            self.provider.models(run)
        });
        self.outbox
            .complete(attempt, Delivery::of(&result))
            .map_err(|e| Failure::OutboxOutcome(e.to_string()))?;
        result
    }

    /// "Test": asks for the model list and says how long the answer took.
    ///
    /// # Errors
    ///
    /// As for [`Assistant::models`].
    pub fn test(&self, cancel: &Cancel) -> Result<Duration, Failure> {
        let started = Instant::now();
        self.models(cancel)?;
        Ok(started.elapsed())
    }

    /// Runs `f` with this assistant's time limit: a watchdog stops `cancel` when the limit passes.
    fn with_limit<T>(
        &self,
        cancel: &Cancel,
        f: impl FnOnce(&Run<'_>) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let deadline = Instant::now() + self.limit;
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let watch = {
            let done = done.clone();
            let cancel = cancel.clone();
            let limit = self.limit;
            std::thread::Builder::new()
                .name("purge-assist-limit".into())
                .spawn(move || {
                    let (lock, cv) = &*done;
                    let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    let (guard, _) = cv
                        .wait_timeout_while(guard, limit, |finished| !*finished)
                        .unwrap_or_else(PoisonError::into_inner);
                    if !*guard {
                        drop(guard);
                        cancel.stop(StopReason::Deadline);
                    }
                })
                .map_err(|e| Failure::Config(format!("no thread for the time limit: {e}")))?
        };
        let out = f(&Run { cancel, deadline });
        {
            let (lock, cv) = &*done;
            *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
            cv.notify_all();
        }
        let _ = watch.join();
        match out {
            Err(e) => Err(cancel.failure().unwrap_or(e)),
            Ok(v) => Ok(v),
        }
    }
}

#[cfg(test)]
mod tests;
