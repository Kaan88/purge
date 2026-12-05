//! What the user asks for ([`Task`]), how a request is stopped ([`Cancel`]) and how one fails
//! ([`Failure`]).

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use purge_model::agent::ViewId;

/// Most characters of the user's own question ([`Task::Ask`]).
pub const MAX_QUESTION_CHARS: usize = 1_000;

/// One request to the assistant (docs/M6_PLAN.md §1.2). None of them removes or ticks anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// "Review unproven items": opinions on items and warnings about ticked ones.
    Review,
    /// "Suggest places to look": places the engine then examines with its own rules.
    Look,
    /// "Ask about this item": an explanation of one item, and at most an opinion and a warning on it.
    Explain {
        /// The item, in the view the request is about.
        id: ViewId,
    },
    /// The question field: the user's own words, answered in the pane.
    Ask {
        /// The question, at most [`MAX_QUESTION_CHARS`] characters.
        question: String,
    },
}

impl Task {
    /// The task's kind.
    pub fn kind(&self) -> TaskKind {
        match self {
            Task::Review => TaskKind::Review,
            Task::Look => TaskKind::Look,
            Task::Explain { .. } => TaskKind::Explain,
            Task::Ask { .. } => TaskKind::Ask,
        }
    }
}

/// A [`Task`] without its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TaskKind {
    /// [`Task::Review`].
    Review,
    /// [`Task::Look`].
    Look,
    /// [`Task::Explain`].
    Explain,
    /// [`Task::Ask`].
    Ask,
}

impl TaskKind {
    /// The kind's name in the request text and the outbox.
    pub fn name(self) -> &'static str {
        match self {
            TaskKind::Review => "review",
            TaskKind::Look => "look",
            TaskKind::Explain => "explain",
            TaskKind::Ask => "ask",
        }
    }
}

// -----------------------------------------------------------------------------------------------------------
// Stopping a request
// -----------------------------------------------------------------------------------------------------------

/// Why a request was stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopReason {
    /// The user pressed "Stop".
    User,
    /// The request ran past its time limit.
    Deadline,
}

type Stopper = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct CancelState {
    reason: Option<StopReason>,
    stopper: Option<Stopper>,
}

/// "Stop" for one request: [`Cancel::cancel`] from any thread aborts the request in flight (it closes
/// the WinHTTP request handle, or ends a CLI's whole process tree) and the request returns
/// [`Failure::Cancelled`]. A token is for one request: the time limit marks the token it ran with.
#[derive(Clone, Default)]
pub struct Cancel {
    inner: Arc<Mutex<CancelState>>,
}

impl fmt::Debug for Cancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cancel")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl Cancel {
    /// A token that is not cancelled.
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, CancelState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stops the request: whatever is in flight is aborted, and nothing is started after this.
    pub fn cancel(&self) {
        self.stop(StopReason::User);
    }

    /// Whether the request was stopped (by the user or by its time limit).
    pub fn is_cancelled(&self) -> bool {
        self.state().reason.is_some()
    }

    /// Stops with `reason`; the first reason wins.
    pub(crate) fn stop(&self, reason: StopReason) {
        let stopper = {
            let mut state = self.state();
            state.reason.get_or_insert(reason);
            state.stopper.take()
        };
        if let Some(stop) = stopper {
            stop();
        }
    }

    /// Why the request was stopped, if it was.
    pub(crate) fn reason(&self) -> Option<StopReason> {
        self.state().reason
    }

    /// Installs what aborts the work in flight. When the token is already stopped, `stop` runs at once
    /// and `false` is returned.
    pub(crate) fn arm(&self, stop: impl FnOnce() + Send + 'static) -> bool {
        let mut state = self.state();
        if state.reason.is_some() {
            drop(state);
            stop();
            return false;
        }
        state.stopper = Some(Box::new(stop));
        true
    }

    /// Removes the installed abort without running it (the work ended on its own).
    pub(crate) fn disarm(&self) {
        let stopper = self.state().stopper.take();
        drop(stopper);
    }

    /// The failure for a stopped request.
    pub(crate) fn failure(&self) -> Option<Failure> {
        self.reason().map(|r| match r {
            StopReason::User => Failure::Cancelled,
            StopReason::Deadline => Failure::TimedOut,
        })
    }
}

// -----------------------------------------------------------------------------------------------------------
// Failures
// -----------------------------------------------------------------------------------------------------------

/// The pane's failure states (docs/M6_PLAN.md §1.2) a [`Failure`] falls under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailState {
    /// `offline`: no answer from the service (no connection, a time limit, a TLS failure).
    Offline,
    /// `key_refused`: the service refused the key, or a key is missing.
    KeyRefused,
    /// `declined`: the service declined to answer.
    Declined,
    /// `bad_answer`: the answer did not fit the form and was dropped.
    BadAnswer,
    /// `busy`: the service is overloaded or rate-limited.
    Busy,
    /// `too_large`: the request is larger than Purge or the service takes.
    TooLarge,
    /// The user stopped the request.
    Cancelled,
    /// Purge refused to send: the settings, the outbox or the CLI cannot be used as they are.
    Setup,
    /// Any other error of the service or the CLI.
    Error,
}

/// What made Purge stop Claude while watching its output.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClaudeRefusal {
    /// The `init` event omitted its tool list or the CLI answered before reporting it.
    #[error("Claude did not list its tools before answering")]
    ToolsNotListed,
    /// An unapproved tool was offered at startup.
    #[error("Claude offered the tool {0}")]
    ToolOffered(String),
    /// The `init` event did not include an MCP server list.
    #[error("Claude did not list its MCP servers")]
    McpServersNotListed,
    /// The `init` event included an MCP server.
    #[error("Claude reported the MCP server {0}")]
    McpServer(String),
    /// The skill list was present but malformed.
    #[error("Claude reported its skills in an unknown form")]
    SkillsNotReadable,
    /// The `init` event included a skill.
    #[error("Claude loaded the skill {0}")]
    Skill(String),
    /// The plugin list was present but malformed.
    #[error("Claude reported its plugins in an unknown form")]
    PluginsNotReadable,
    /// The `init` event included a plugin other than a built-in one.
    #[error("Claude loaded the plugin {0}")]
    Plugin(String),
    /// Claude reported a hook event.
    #[error("Claude reported the hook {0}")]
    Hook(String),
    /// A structured-output call lacked the ID needed to match its result.
    #[error("Claude called a tool without an ID")]
    ToolIdMissing,
    /// Claude reported an empty user event.
    #[error("Claude reported unexpected input")]
    UnexpectedInput,
    /// A user event did not match the result of a permitted tool call.
    #[error("Claude reported an unexpected tool result")]
    UnexpectedToolResult,
}

/// Why a request produced no answer. Its text never holds the key: every text that came from a
/// service is cut, made plain and has the key scrubbed out before it is put here.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    /// No connection to the service.
    #[error("no answer from {service}: {detail}")]
    Offline {
        /// The service's address.
        service: String,
        /// What failed.
        detail: String,
    },
    /// The service's certificate or TLS handshake was not accepted (checks are never relaxed).
    #[error("the secure connection to {service} failed (certificate or TLS)")]
    Tls {
        /// The service's address.
        service: String,
    },
    /// The request ran past its time limit.
    #[error("the request ran past its time limit")]
    TimedOut,
    /// The user stopped the request.
    #[error("the request was stopped")]
    Cancelled,
    /// The service refused the key (401 or 403).
    #[error("the service refused the key")]
    KeyRefused,
    /// The provider needs a key and none is stored.
    #[error("no key is stored for this service")]
    KeyMissing,
    /// The service declined to answer (a refusal or a content filter).
    #[error("the service declined to answer")]
    Declined,
    /// The answer did not fit the form, was cut off or was too large; nothing of it is used.
    #[error("the answer did not fit the form: {0}")]
    BadAnswer(String),
    /// The service is overloaded or rate-limited.
    #[error("the service is busy (HTTP {status})")]
    Busy {
        /// The HTTP status.
        status: u16,
    },
    /// The request is larger than Purge or the service takes.
    #[error("the request is too large")]
    TooLarge,
    /// The service answered with a redirect, which is never followed (a key must not follow it).
    #[error("the service answered with a redirect (HTTP {status}), which Purge does not follow")]
    Redirected {
        /// The HTTP status.
        status: u16,
    },
    /// Any other HTTP error.
    #[error("the service answered HTTP {status}: {message}")]
    Service {
        /// The HTTP status.
        status: u16,
        /// The service's own message, cut and plain.
        message: String,
    },
    /// The settings cannot be used (a model name, an address, a request for another view).
    #[error("the assistant's settings cannot be used: {0}")]
    Config(String),
    /// The saved configuration or credential changed after the user saw the preview.
    #[error("the approved assistant configuration changed")]
    ApprovalChanged,
    /// Another window holds the assistant settings lock.
    #[error("assistant settings could not be checked while another window is updating them")]
    SettingsBusy,
    /// The view cannot be sent (it breaks its own caps or forms).
    #[error("the scan's description cannot be sent: {0}")]
    BadView(String),
    /// The outbox could not be written, so nothing was sent.
    #[error("the outbox could not be written, so nothing was sent: {0}")]
    Outbox(String),
    /// The attempt was made, but its outcome could not be saved in the outbox.
    #[error("the request was attempted, but the outbox outcome could not be saved: {0}")]
    OutboxOutcome(String),
    /// The CLI is not at the path the settings name.
    #[error("the program {path} was not found")]
    CliMissing {
        /// The path from the settings.
        path: String,
    },
    /// Purge refuses to run the CLI: it cannot be held to "no tools", or the file is not a program.
    #[error("Purge will not run this CLI: {0}")]
    CliRefused(String),
    /// Codex left a disallowed feature enabled during the check.
    #[error("Codex kept the feature {0} on during the check")]
    CodexFeatureOn(String),
    /// Codex did not report a required feature as live and off during the check.
    #[error("Codex did not verify that the feature {0} was off")]
    CodexFeatureUnverified(String),
    /// Claude reported a disallowed tool call.
    #[error("Claude reported a call to the tool {0}")]
    ToolUse(String),
    /// Claude reported an unapproved customization or an invalid stream event.
    #[error(transparent)]
    ClaudeRefused(ClaudeRefusal),
    /// Codex reported an item outside the allowed kinds.
    #[error("Codex reported an unapproved item ({0})")]
    CodexItem(String),
    /// The CLI failed (it could not start, ended with an error, or is not logged in).
    #[error("the CLI failed: {0}")]
    CliFailed(String),
}

impl Failure {
    /// The pane state this failure shows as.
    pub fn state(&self) -> FailState {
        match self {
            Failure::Offline { .. } | Failure::Tls { .. } | Failure::TimedOut => FailState::Offline,
            Failure::Cancelled => FailState::Cancelled,
            Failure::KeyRefused | Failure::KeyMissing => FailState::KeyRefused,
            Failure::Declined => FailState::Declined,
            Failure::BadAnswer(_) => FailState::BadAnswer,
            Failure::Busy { .. } => FailState::Busy,
            Failure::TooLarge => FailState::TooLarge,
            Failure::Config(_)
            | Failure::ApprovalChanged
            | Failure::SettingsBusy
            | Failure::BadView(_)
            | Failure::Outbox(_)
            | Failure::OutboxOutcome(_)
            | Failure::CliMissing { .. }
            | Failure::CliRefused(_)
            | Failure::CodexFeatureOn(_)
            | Failure::CodexFeatureUnverified(_) => FailState::Setup,
            Failure::Redirected { .. }
            | Failure::Service { .. }
            | Failure::ToolUse(_)
            | Failure::ClaudeRefused(_)
            | Failure::CodexItem(_)
            | Failure::CliFailed(_) => FailState::Error,
        }
    }
}

/// A text from outside (a service's error message, a CLI's error line) as a [`Failure`] may hold it:
/// hidden characters dropped, whitespace runs made one space, cut to `max` characters.
pub(crate) fn plain_line(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut space = false;
    for c in text.chars() {
        if c.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if purge_model::agent::is_hidden_char(c) {
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
    }
    if out.chars().count() > max {
        out = out.chars().take(max).collect();
        out.push('\u{2026}');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn cancel_runs_the_stopper_once_and_remembers_the_first_reason() {
        let cancel = Cancel::new();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        assert!(cancel.arm(move || flag.store(true, Ordering::SeqCst)));
        cancel.stop(StopReason::Deadline);
        cancel.cancel();
        assert!(ran.load(Ordering::SeqCst));
        assert_eq!(cancel.failure(), Some(Failure::TimedOut));
    }

    #[test]
    fn arming_a_stopped_token_stops_at_once() {
        let cancel = Cancel::new();
        cancel.cancel();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        assert!(!cancel.arm(move || flag.store(true, Ordering::SeqCst)));
        assert!(ran.load(Ordering::SeqCst));
        assert_eq!(cancel.failure(), Some(Failure::Cancelled));
    }

    #[test]
    fn disarm_drops_the_stopper_without_running_it() {
        let cancel = Cancel::new();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        cancel.arm(move || flag.store(true, Ordering::SeqCst));
        cancel.disarm();
        cancel.cancel();
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[test]
    fn plain_line_drops_hidden_characters_and_cuts() {
        assert_eq!(
            plain_line("a\u{202E}b\r\n\tc  d", 100),
            "ab c d".to_string()
        );
        assert_eq!(plain_line("abcdef", 3), "abc\u{2026}");
    }
}
