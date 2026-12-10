//! The assistant's pane on the Leftovers page and its Settings card (docs/M6_PLAN.md §1, §2.6): plain
//! state machines like the other models. Events in (a button, the agent view arrived, the
//! assistant's outcome arrived, a broker result arrived), requests out ([`AssistRequest`]).
//!
//! The rules it is built around:
//!
//! - **No request ticks an item** (A3). A warning asks the UI to untick ([`AssistRequest::Untick`]);
//!   "Tick again" ([`AssistRequest::UndoUntick`]) only restores what the same warning unticked, once.
//! - **Nothing is sent without consent, and what is sent is what was shown** (A8, the model's half).
//!   [`AssistRequest::Send`] is emitted only while [`AssistSettings::ready`] holds (a mode other than
//!   Off, the service's consent for its address), and, when the preview is on, only from the preview's
//!   "Send", with exactly the text the preview showed.
//! - The model's words are shown only in the pane, as plain text under the label that says Purge has
//!   not checked them; a note on an item is one of the fixed sentences of [`text::advice_line`] and
//!   [`text::flag_line`], and on a Likely or user-data item only one that argues for keeping (§1.4).
//! - The pane never holds a key, and never sends anything on its own: every request follows a click.

pub mod cards;
pub mod settings;
pub mod text;

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use purge_model::agent::{AssistOut, Flag, FlagReason, ProbeAnswer, ViewId, is_hidden_char};
use purge_model::{AdviceReason, AdviceVerdict, Band, Category};
use purge_rpc::assist::{
    AdviceRef, AgentViewParams, AgentViewResult, AnnotateParams, AnnotateResult, Bounded,
    MAX_ANNOTATE_CALLS, MAX_PROBE_CALLS, Percent, ProbeList, ProbesParams,
};
use purge_rpc::methods::{CandidateRef, ScanId};

pub use cards::{Card, SuggestionVerdict, WarningState};
pub use settings::{
    AssistMode, AssistSettings, Endpoint, EndpointId, Preset, ProviderKind, Reach, Ready,
    SettingsEffect,
};

/// Most characters of a typed question.
pub const MAX_QUESTION_CHARS: usize = 500;

fn question_text(question: &str) -> String {
    question
        .trim()
        .chars()
        .filter(|&c| c == '\n' || !is_hidden_char(c))
        .take(MAX_QUESTION_CHARS)
        .collect()
}

/// What the user asked the assistant to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// "Review unproven items".
    Review,
    /// "Suggest places to look".
    Look,
    /// "Ask about this item".
    Explain {
        /// The item in the review.
        item: CandidateRef,
    },
    /// A typed question.
    Ask {
        /// The question, plain text.
        question: String,
        /// The item in the review for an item-scoped question.
        item: Option<CandidateRef>,
    },
}

/// Why a request failed (§1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailReason {
    /// Nothing answered at the address.
    Offline {
        /// The address.
        address: String,
    },
    /// The service refused the key.
    KeyRefused,
    /// The service declined to answer.
    Declined,
    /// The answer did not fit the form and was dropped.
    BadAnswer,
    /// The service is busy.
    Busy,
    /// The request is too large for the service.
    TooLarge,
    /// Purge could not use the configured service or local outbox.
    Setup(std::borrow::Cow<'static, str>),
    /// The request failed for another reason.
    Error(std::borrow::Cow<'static, str>),
    /// An HTTP error with a separately attributed message from the service.
    Service {
        /// The HTTP status.
        status: u16,
        /// The service's plain, key-scrubbed text.
        message: String,
    },
}

impl FailReason {
    /// The pane's line.
    pub fn text(&self) -> String {
        match self {
            FailReason::Offline { address } => text::failed_offline(address),
            FailReason::KeyRefused => text::FAILED_KEY_REFUSED.into(),
            FailReason::Declined => text::FAILED_DECLINED.into(),
            FailReason::BadAnswer => text::FAILED_BAD_ANSWER.into(),
            FailReason::Busy => text::FAILED_BUSY.into(),
            FailReason::TooLarge => text::FAILED_TOO_LARGE.into(),
            FailReason::Setup(message) | FailReason::Error(message) => message.to_string(),
            FailReason::Service { status, message } => text::failed_service(*status, message),
        }
    }
}

/// The pane's state (§1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaneState {
    /// The mode is Off, or the service is not usable: a link to Settings.
    NotSetUp,
    /// Ready for a click.
    Idle,
    /// The preview of one request is up.
    Preview,
    /// A request is on its way ("Stop" is offered).
    Waiting,
    /// The last request is done.
    Done,
    /// The last request failed.
    Failed(FailReason),
}

/// What the pane asks the UI to do. There is no request that ticks an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssistRequest {
    /// `agent.view` for the scan; answer with [`AssistPane::on_view`].
    GetView(AgentViewParams),
    /// Build the request text of `task` over the view for the active service (`purge-assist`); answer
    /// with [`AssistPane::on_prepared`].
    Prepare {
        /// The task.
        task: Task,
    },
    /// Show the preview of exactly this text; answer with [`AssistPane::preview_send`] or
    /// [`AssistPane::preview_cancel`].
    ShowPreview {
        /// The request text.
        text: String,
    },
    /// Send exactly this text to the active service (the outbox first); answer with
    /// [`AssistPane::on_outcome`].
    Send {
        /// The task.
        task: Task,
        /// The request text, as built and (with the preview on) as shown.
        text: String,
    },
    /// Stop the request on its way.
    Stop,
    /// `agent.annotate`; answer with [`AssistPane::on_annotated`].
    Annotate(AnnotateParams),
    /// `agent.probes_submit`; answer with [`AssistPane::on_probes`].
    SubmitProbes(ProbesParams),
    /// Untick this item if it is ticked (the Leftovers page's `assist_untick`); answer with
    /// [`AssistPane::on_untick`].
    Untick {
        /// The item.
        id: CandidateRef,
    },
    /// "Tick again": restore the tick this pane's warning removed (the Leftovers page's
    /// `assist_undo_untick`, which ticks only an item its own untick record holds).
    UndoUntick {
        /// The item.
        id: CandidateRef,
    },
    /// Open Settings at the Assistant card.
    OpenSettings,
}

/// What the assistant said about one item, for its row and its details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AssistMark {
    /// The opinion the broker applied.
    pub advice: Option<(AdviceVerdict, AdviceReason)>,
    /// The warning about it.
    pub flag: Option<FlagReason>,
    /// The engine added it from a suggestion.
    pub suggested: bool,
}

impl AssistMark {
    /// Whether the row shows the "AI" mini-badge.
    pub fn badge(&self) -> bool {
        self.advice.is_some() || self.flag.is_some() || self.suggested
    }

    /// The details line (`DAssistNote`, §1.4): a fixed sentence, never the model's words. On a Likely
    /// or user-data item only a line that argues for keeping.
    pub fn note(&self, band: Band, category: Category, user_data: bool) -> Option<&'static str> {
        let guarded = band == Band::Likely || category == Category::UserData || user_data;
        if let Some(reason) = self.flag {
            return Some(text::flag_line(reason));
        }
        if let Some((verdict, reason)) = self.advice {
            let (line, keeps) = text::advice_line(verdict, reason);
            if keeps || !guarded {
                return Some(line);
            }
        }
        if self.suggested {
            return Some(text::SUGGESTED_LINE);
        }
        None
    }
}

/// The answer of one request, as the UI got it from `purge-assist` (already checked: parts that broke
/// a rule were dropped there).
pub type Outcome = Result<AssistOut, FailReason>;

/// A request on its way.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pending {
    /// Waiting for the view, then the request text.
    View(Task),
    /// Waiting for the view, then "Ask about this item" for this candidate.
    ViewFor(CandidateRef),
    InspectItem,
    /// Waiting for the request text.
    Prepare(Task),
    /// The preview of this request is up.
    Preview(Task, String),
    /// Waiting for the assistant's answer.
    Answer(Task),
}

/// The pane.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AssistPane {
    scan: Option<ScanId>,
    view: Option<AgentViewResult>,
    state: Option<PaneState>,
    pending: Option<Pending>,
    cards: Vec<Card>,
    marks: HashMap<CandidateRef, AssistMark>,
    sent_advice: HashMap<CandidateRef, (AdviceVerdict, AdviceReason)>,
    opinion_card: Option<usize>,
    annotate_calls: u32,
    probe_calls: u32,
    open_broker_calls: u32,
}

impl AssistPane {
    /// A pane with no scan.
    pub fn new() -> Self {
        Self::default()
    }

    /// The state, as `settings` allows it now: a pane whose service is no longer usable shows
    /// `not_set_up` unless a request is under way.
    pub fn state(&self, settings: &AssistSettings) -> PaneState {
        match &self.state {
            Some(state @ (PaneState::Waiting | PaneState::Preview)) => state.clone(),
            _ if settings.ready().is_none() => PaneState::NotSetUp,
            Some(state) => state.clone(),
            None => PaneState::Idle,
        }
    }

    /// The pane's line for its state.
    pub fn state_text(&self, settings: &AssistSettings) -> String {
        match self.state(settings) {
            PaneState::NotSetUp => text::NOT_SET_UP.into(),
            PaneState::Idle => text::IDLE.into(),
            PaneState::Preview => text::PREVIEW_UP.into(),
            PaneState::Waiting => match self.pending {
                Some(Pending::Answer(_)) => text::WAITING.into(),
                Some(_) => text::PREPARING.into(),
                None => text::WAITING_ENGINE.into(),
            },
            PaneState::Done => text::DONE.into(),
            PaneState::Failed(reason) => reason.text(),
        }
    }

    /// A request whose shareable view is being fetched.
    pub fn preparing_task(&self) -> Option<&Task> {
        match &self.pending {
            Some(Pending::View(task)) => Some(task),
            _ => None,
        }
    }

    /// The head line and chip.
    pub fn head(settings: &AssistSettings) -> (&'static str, Option<&'static str>) {
        (text::PANE_HEAD, settings.ready().map(|r| r.reach.chip()))
    }

    /// The cards, oldest first.
    pub fn cards(&self) -> &[Card] {
        &self.cards
    }

    /// What the assistant said about an item.
    pub fn mark(&self, id: &CandidateRef) -> Option<&AssistMark> {
        self.marks.get(id)
    }

    /// Every item's mark, for the Leftovers page.
    pub fn marks(&self) -> &HashMap<CandidateRef, AssistMark> {
        &self.marks
    }

    /// The view the pane holds, if any.
    pub fn view(&self) -> Option<&AgentViewResult> {
        self.view.as_ref()
    }

    /// Install a fresh broker view for outside proposals, retaining cards and request limits.
    pub fn set_outside_view(&mut self, view: AgentViewResult) -> bool {
        if self
            .scan
            .is_none_or(|scan| scan.to_string() != view.view.scan_id)
            || view.refs.len() != view.view.items.len() + view.view.kept.len()
        {
            return false;
        }
        self.view = Some(view);
        true
    }

    /// Whether the toggle "Assistant" shows on the Leftovers header: a mode other than Off and a scan.
    pub fn toggle_visible(&self, settings: &AssistSettings) -> bool {
        settings.mode() != AssistMode::Off && self.scan.is_some()
    }

    /// A new scan is shown: everything of the last one is dropped.
    pub fn show_scan(&mut self, scan: ScanId) {
        *self = Self {
            scan: Some(scan),
            ..Self::default()
        };
    }

    fn busy(&self) -> bool {
        self.pending.is_some() || self.open_broker_calls != 0
    }

    /// A proposal has been handed to the broker and is settling.
    pub fn broker_busy(&self) -> bool {
        self.open_broker_calls != 0
    }

    /// "Review unproven items".
    pub fn review(&mut self, settings: &AssistSettings) -> Vec<AssistRequest> {
        self.start(Pending::Prepare(Task::Review), settings)
    }

    /// "Suggest places to look".
    pub fn look(&mut self, settings: &AssistSettings) -> Vec<AssistRequest> {
        if self.probe_calls >= MAX_PROBE_CALLS {
            self.cards.push(Card::Notice(text::LIMIT_REACHED));
            return Vec::new();
        }
        self.start(Pending::Prepare(Task::Look), settings)
    }

    /// "Ask about this item". Before the pane holds a view it asks for one first; an item the view
    /// does not hold (over its caps) sends nothing.
    pub fn ask_about(
        &mut self,
        id: &CandidateRef,
        settings: &AssistSettings,
    ) -> Vec<AssistRequest> {
        if self.view.is_none() {
            return self.start(Pending::ViewFor(*id), settings);
        }
        match self.view_id(id) {
            Some(_) => self.start(Pending::Prepare(Task::Explain { item: *id }), settings),
            None => Vec::new(),
        }
    }

    /// Load the shared view so the UI can disclose whether the selected item is included.
    pub fn check_item(&mut self, settings: &AssistSettings) -> Vec<AssistRequest> {
        if self.view.is_some() {
            return Vec::new();
        }
        self.start(Pending::InspectItem, settings)
    }

    /// Ask a typed question about an item already confirmed to be in the shared scan.
    pub fn ask_item_question(
        &mut self,
        id: &CandidateRef,
        question: &str,
        settings: &AssistSettings,
    ) -> Vec<AssistRequest> {
        if self.view_id(id).is_none() {
            return Vec::new();
        }
        if question.trim().is_empty() {
            return self.start(Pending::Prepare(Task::Explain { item: *id }), settings);
        }
        let question = question_text(question);
        self.start(
            Pending::Prepare(Task::Ask {
                question,
                item: Some(*id),
            }),
            settings,
        )
    }

    /// "Ask" with a typed question. Hidden characters are removed and the question is cut; an empty
    /// one sends nothing.
    pub fn ask(&mut self, question: &str, settings: &AssistSettings) -> Vec<AssistRequest> {
        let question = question_text(question);
        if question.trim().is_empty() {
            return Vec::new();
        }
        self.start(
            Pending::Prepare(Task::Ask {
                question,
                item: None,
            }),
            settings,
        )
    }

    /// The view id of a candidate in the view the pane holds.
    /// The ID a selected candidate has in the bounded shared view, if included.
    pub fn view_id(&self, id: &CandidateRef) -> Option<ViewId> {
        let view = self.view.as_ref()?;
        let i = view.refs.iter().position(|r| r == id)?;
        ViewId::new(u16::try_from(i + 1).ok()?)
    }

    /// The candidate of a view id.
    fn candidate(&self, id: ViewId) -> Option<CandidateRef> {
        self.view.as_ref()?.refs.get(id.index()).copied()
    }

    /// The place of a view id, as the view writes it.
    fn place(&self, id: ViewId) -> String {
        self.view
            .as_ref()
            .and_then(|v| v.view.item(id))
            .map(|i| i.place.render())
            .unwrap_or_default()
    }

    /// Starts `next` (a [`Pending::Prepare`] or [`Pending::ViewFor`]): nothing while a request is
    /// under way, Settings when the service is not usable (or is the outside client, whose requests
    /// come over the bridge), the view first when the pane has none.
    fn start(&mut self, next: Pending, settings: &AssistSettings) -> Vec<AssistRequest> {
        if self.busy() {
            return Vec::new();
        }
        let Some(scan) = self.scan else {
            return Vec::new();
        };
        match settings.ready() {
            None => {
                self.state = Some(PaneState::NotSetUp);
                return vec![AssistRequest::OpenSettings];
            }
            Some(ready) if ready.reach == Reach::OutsideClient => return Vec::new(),
            Some(_) => {}
        }
        self.state = Some(PaneState::Waiting);
        match next {
            Pending::Prepare(task) if self.view.is_some() => {
                self.pending = Some(Pending::Prepare(task.clone()));
                vec![AssistRequest::Prepare { task }]
            }
            Pending::Prepare(task) => {
                self.pending = Some(Pending::View(task));
                vec![AssistRequest::GetView(AgentViewParams { scan_id: scan })]
            }
            other => {
                self.pending = Some(other);
                vec![AssistRequest::GetView(AgentViewParams { scan_id: scan })]
            }
        }
    }

    /// `agent.view` answered. An error, or a view of another scan, fails the request.
    pub fn on_view(&mut self, result: Result<AgentViewResult, String>) -> Vec<AssistRequest> {
        let wanted = match self.pending.clone() {
            Some(Pending::View(task)) => Some(task),
            Some(Pending::ViewFor(_) | Pending::InspectItem) => None,
            _ => return Vec::new(),
        };
        let scan = self.scan.map(|s| s.to_string());
        match result {
            Ok(view)
                if Some(&view.view.scan_id) == scan.as_ref()
                    && view.refs.len() == view.view.items.len() + view.view.kept.len() =>
            {
                self.view = Some(view);
                let task = match (wanted, self.pending.clone()) {
                    (Some(task), _) => Some(task),
                    (None, Some(Pending::ViewFor(id))) => {
                        self.view_id(&id).map(|_| Task::Explain { item: id })
                    }
                    _ => None,
                };
                match task {
                    Some(task) => {
                        self.pending = Some(Pending::Prepare(task.clone()));
                        vec![AssistRequest::Prepare { task }]
                    }
                    None => {
                        self.pending = None;
                        self.state = Some(PaneState::Idle);
                        Vec::new()
                    }
                }
            }
            _ => {
                self.pending = None;
                self.state = Some(PaneState::Failed(FailReason::BadAnswer));
                Vec::new()
            }
        }
    }

    /// The request text is built. Show it before sending, if the settings still allow it.
    pub fn on_prepared(&mut self, request: &str, settings: &AssistSettings) -> Vec<AssistRequest> {
        let Some(Pending::Prepare(task)) = self.pending.clone() else {
            return Vec::new();
        };
        if settings
            .ready()
            .is_none_or(|ready| ready.reach == Reach::OutsideClient)
        {
            self.pending = None;
            self.state = Some(PaneState::NotSetUp);
            return Vec::new();
        }
        self.pending = Some(Pending::Preview(task, request.to_owned()));
        self.state = Some(PaneState::Preview);
        vec![AssistRequest::ShowPreview {
            text: request.to_owned(),
        }]
    }

    /// The preview's "Send": exactly the text it showed, if the settings still allow it.
    pub fn preview_send(&mut self, settings: &AssistSettings) -> Vec<AssistRequest> {
        let Some(Pending::Preview(task, shown)) = self.pending.clone() else {
            return Vec::new();
        };
        if settings
            .ready()
            .is_none_or(|ready| ready.reach == Reach::OutsideClient)
        {
            self.pending = None;
            self.state = Some(PaneState::NotSetUp);
            return Vec::new();
        }
        self.pending = Some(Pending::Answer(task.clone()));
        self.state = Some(PaneState::Waiting);
        vec![AssistRequest::Send { task, text: shown }]
    }

    /// The preview's "Don't send".
    pub fn preview_cancel(&mut self) {
        if let Some(Pending::Preview(..)) = self.pending {
            self.pending = None;
            self.state = Some(PaneState::Idle);
        }
    }

    /// The request could not be built, or its provider stopped before returning an answer.
    pub fn on_failure(&mut self, reason: Option<FailReason>) {
        self.pending = None;
        self.state = Some(reason.map_or(PaneState::Idle, PaneState::Failed));
    }

    /// "Stop".
    pub fn stop(&mut self) -> Vec<AssistRequest> {
        match self.pending {
            Some(
                Pending::Answer(_)
                | Pending::View(_)
                | Pending::ViewFor(_)
                | Pending::InspectItem
                | Pending::Prepare(_),
            ) => {
                self.pending = None;
                self.state = Some(PaneState::Idle);
                vec![AssistRequest::Stop]
            }
            _ => Vec::new(),
        }
    }

    /// The assistant's answer arrived (checked by `purge-assist`). Opinions go to the broker, places
    /// to the engine, warnings to the Leftovers page as unticks, the answer to a card.
    pub fn on_outcome(&mut self, outcome: Outcome) -> Vec<AssistRequest> {
        let Some(Pending::Answer(_)) = self.pending else {
            return Vec::new();
        };
        self.pending = None;
        let out = match outcome {
            Err(reason) => {
                self.state = Some(PaneState::Failed(reason));
                return Vec::new();
            }
            Ok(out) => out,
        };
        let mut requests = Vec::new();
        let (Some(scan), Some(rev)) = (self.scan, self.view.as_ref().map(|v| v.view.rev)) else {
            self.state = Some(PaneState::Failed(FailReason::BadAnswer));
            return requests;
        };
        if let Some(advice) = &out.advice {
            requests.extend(self.take_advice(scan, rev, advice));
        }
        if let Some(probes) = &out.probes {
            requests.extend(self.take_probes(scan, rev, &probes.probes));
        }
        for flag in &out.flags {
            requests.extend(self.take_flag(flag));
        }
        if let Some(answer) = &out.answer {
            self.cards.push(Card::answer(answer));
        }
        self.state = Some(PaneState::Done);
        requests
    }

    /// Count parts of the provider answer that did not pass validation.
    pub fn report_dropped(&mut self, count: usize) {
        if count != 0 && self.state == Some(PaneState::Done) {
            self.cards.push(Card::Dropped(count));
        }
    }

    /// Shows a local warning alongside the accepted result.
    pub fn report_notice(&mut self, message: &'static str) {
        self.cards.push(Card::Notice(message));
    }

    fn take_advice(
        &mut self,
        scan: ScanId,
        rev: u32,
        advice: &purge_model::AdviceDoc,
    ) -> Vec<AssistRequest> {
        let mut refs = Vec::new();
        let mut card = Card::Opinion {
            windows: Vec::new(),
            app: Vec::new(),
            other_app: Vec::new(),
            unsure: Vec::new(),
            dropped: 0,
            moved_down: 0,
            settled: false,
        };
        for item in &advice.items {
            let Some(id) = item
                .id
                .parse::<ViewId>()
                .ok()
                .and_then(|v| self.candidate(v))
            else {
                continue;
            };
            if refs.iter().any(|r: &AdviceRef| r.id == id) {
                continue;
            }
            let Some(confidence) = percent(item.confidence) else {
                continue;
            };
            refs.push(AdviceRef {
                id,
                verdict: item.verdict,
                reason: item.reason,
                confidence,
            });
            if let Card::Opinion {
                windows,
                app,
                other_app,
                unsure,
                ..
            } = &mut card
            {
                match (item.verdict, item.reason) {
                    (AdviceVerdict::Windows, _) => windows.push(id),
                    (AdviceVerdict::App, AdviceReason::AnotherApp) => other_app.push(id),
                    (AdviceVerdict::App, _) => app.push(id),
                    (AdviceVerdict::Unknown, _) => unsure.push(id),
                }
            }
            self.sent_advice.insert(id, (item.verdict, item.reason));
        }
        let Some(advice) = Bounded::new(refs) else {
            return Vec::new();
        };
        if self.annotate_calls >= MAX_ANNOTATE_CALLS {
            self.cards.push(Card::Notice(text::LIMIT_REACHED));
            return Vec::new();
        }
        self.annotate_calls += 1;
        self.open_broker_calls += 1;
        self.opinion_card = Some(self.cards.len());
        self.cards.push(card);
        vec![AssistRequest::Annotate(AnnotateParams {
            scan_id: scan,
            rev,
            advice,
        })]
    }

    fn take_probes(
        &mut self,
        scan: ScanId,
        rev: u32,
        probes: &[purge_model::agent::Probe],
    ) -> Vec<AssistRequest> {
        let Some(list) = ProbeList::new(probes.to_vec()) else {
            return Vec::new();
        };
        if self.probe_calls >= MAX_PROBE_CALLS {
            self.cards.push(Card::Notice(text::LIMIT_REACHED));
            return Vec::new();
        }
        self.probe_calls += 1;
        self.open_broker_calls += 1;
        for probe in probes {
            self.cards.push(Card::Suggestion {
                probe_id: probe.id,
                place: probe.render(),
                verdict: SuggestionVerdict::Checking,
            });
        }
        vec![AssistRequest::SubmitProbes(ProbesParams {
            scan_id: scan,
            rev,
            probes: list,
        })]
    }

    fn take_flag(&mut self, flag: &Flag) -> Vec<AssistRequest> {
        let Some(id) = self.candidate(flag.id) else {
            return Vec::new();
        };
        if self
            .cards
            .iter()
            .any(|c| matches!(c, Card::Warning { id: other, .. } if *other == id))
        {
            return Vec::new();
        }
        self.cards.push(Card::Warning {
            id,
            place: self.place(flag.id),
            reason: flag.reason,
            state: WarningState::Pending,
        });
        self.marks.entry(id).or_default().flag = Some(flag.reason);
        vec![AssistRequest::Untick { id }]
    }

    /// The Leftovers page answered an untick: `unticked` is whether the item was ticked and now is not.
    pub fn on_untick(&mut self, id: &CandidateRef, unticked: bool) {
        for card in &mut self.cards {
            if let Card::Warning {
                id: card_id, state, ..
            } = card
                && card_id == id
                && *state == WarningState::Pending
            {
                *state = if unticked {
                    WarningState::Unticked
                } else {
                    WarningState::NotTicked
                };
            }
        }
    }

    /// "Tick again" on card `n`: only a warning that unticked its item, and only once.
    pub fn tick_again(&mut self, n: usize) -> Vec<AssistRequest> {
        match self.cards.get_mut(n) {
            Some(Card::Warning { id, state, .. }) if *state == WarningState::Unticked => {
                *state = WarningState::TickedAgain;
                vec![AssistRequest::UndoUntick { id: *id }]
            }
            _ => Vec::new(),
        }
    }

    /// `agent.annotate` answered. The applied opinions become notes; a moved revision drops the view
    /// (the next request asks for it again, and the Leftovers page reloads the candidates).
    pub fn on_annotated(&mut self, result: Result<AnnotateResult, String>) {
        self.open_broker_calls = self.open_broker_calls.saturating_sub(1);
        let card = self.opinion_card.and_then(|i| self.cards.get_mut(i));
        match result {
            Ok(result) => {
                for id in &result.applied {
                    if let Some(advice) = self.sent_advice.get(id) {
                        self.marks.entry(*id).or_default().advice = Some(*advice);
                    }
                }
                if let Some(Card::Opinion {
                    dropped,
                    moved_down,
                    settled,
                    ..
                }) = card
                {
                    *dropped = result.dropped.len();
                    *moved_down = result.changed.len();
                    *settled = true;
                }
                self.refresh(result.rev);
            }
            Err(_) => {
                if let Some(Card::Opinion {
                    windows,
                    app,
                    other_app,
                    unsure,
                    dropped,
                    settled,
                    ..
                }) = card
                {
                    *dropped = windows.len() + app.len() + other_app.len() + unsure.len();
                    *settled = true;
                }
            }
        }
    }

    /// `agent.probes_submit` answered.
    pub fn on_probes(&mut self, result: Result<(u32, Vec<(u8, ProbeAnswer)>), String>) {
        self.open_broker_calls = self.open_broker_calls.saturating_sub(1);
        if let Ok((rev, answers)) = result {
            for (id, answer) in answers {
                let verdict = match answer {
                    ProbeAnswer::Added => SuggestionVerdict::Added,
                    ProbeAnswer::Duplicate => SuggestionVerdict::Duplicate,
                    ProbeAnswer::Refused => SuggestionVerdict::Refused,
                };
                self.set_suggestion(id, verdict);
            }
            self.refresh(rev);
        }
        self.finish_suggestions(SuggestionVerdict::NotChecked);
    }

    /// A stopped check has no verdicts; the next request must use a fresh view.
    pub fn on_probes_stopped(&mut self) {
        self.open_broker_calls = self.open_broker_calls.saturating_sub(1);
        self.view = None;
        self.finish_suggestions(SuggestionVerdict::Stopped);
        self.state = Some(PaneState::Idle);
    }

    fn finish_suggestions(&mut self, finish: SuggestionVerdict) {
        for card in &mut self.cards {
            if let Card::Suggestion { verdict, .. } = card
                && *verdict == SuggestionVerdict::Checking
            {
                *verdict = finish.clone();
            }
        }
    }

    /// Mark a candidate joined by the broker. The verdict itself carries no candidate or rule.
    pub fn mark_suggested(&mut self, id: CandidateRef) {
        self.marks.entry(id).or_default().suggested = true;
    }

    fn set_suggestion(&mut self, probe_id: u8, new: SuggestionVerdict) {
        if let Some(Card::Suggestion { verdict, .. }) = self.cards.iter_mut().rev().find(|c| {
            matches!(c, Card::Suggestion { probe_id: p, verdict: SuggestionVerdict::Checking, .. } if *p == probe_id)
        }) {
            *verdict = new;
        }
    }

    /// Opinions, places and warnings from the outside client (`bridge.*`, M6-MCP), already in the
    /// view's ids: the same paths as the built-in assistant's answer, without a request of the pane's.
    pub fn on_outside(&mut self, settings: &AssistSettings, out: &AssistOut) -> Vec<AssistRequest> {
        if self.busy()
            || settings
                .ready()
                .is_none_or(|ready| ready.reach != Reach::OutsideClient)
        {
            return Vec::new();
        }
        self.pending = Some(Pending::Answer(Task::Review));
        self.on_outcome(Ok(out.clone()))
    }

    /// The scan's revision moved: the view the pane holds is stale.
    fn refresh(&mut self, rev: u32) {
        if self.view.as_ref().is_some_and(|v| v.view.rev != rev) {
            self.view = None;
        }
    }
}

/// A confidence of 0.0 to 1.0 in whole percent; `None` for a value outside it (NaN included).
fn percent(confidence: f64) -> Option<Percent> {
    if !(0.0..=1.0).contains(&confidence) {
        return None;
    }
    // In 0..=100 after the check above.
    Percent::new((confidence * 100.0).round() as u8)
}
