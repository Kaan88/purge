//! The pane's cards (docs/M6_PLAN.md §1.2): opinions, suggestions, warnings and answers. Each card is
//! one text for the rig (`AssistCard_n`) plus its buttons; none removes or ticks anything ("Tick
//! again" only restores what the same warning unticked).

use purge_model::agent::{FlagReason, plain_text};
use purge_rpc::methods::CandidateRef;

use super::text;

/// Most lines of an answer card, and most characters of each.
pub const MAX_ANSWER_LINES: usize = 40;
/// Most characters of one line of an answer card.
pub const MAX_ANSWER_LINE_CHARS: usize = 400;

/// What the engine made of one suggestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuggestionVerdict {
    /// Not answered yet.
    Checking,
    /// The engine found its own evidence; the new candidate is unticked.
    Added,
    /// The scan already lists the place.
    Duplicate,
    /// The broker declined to add it.
    Refused,
    /// The broker did not take the suggestions (an error, or the scan's limit).
    NotChecked,
    /// The user stopped the check before the broker returned verdicts.
    Stopped,
}

/// Where a warning stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningState {
    /// The UI has not answered the untick yet.
    Pending,
    /// The item was ticked and is now unticked; "Tick again" is offered.
    Unticked,
    /// The item was not ticked; nothing changed.
    NotTicked,
    /// "Tick again" restored the tick.
    TickedAgain,
}

/// One card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Card {
    /// The opinions of one answer, counted by verdict, with the items as links.
    Opinion {
        /// Items that look like parts of Windows.
        windows: Vec<CandidateRef>,
        /// Items that look like the app's.
        app: Vec<CandidateRef>,
        /// Items that look like another program's.
        other_app: Vec<CandidateRef>,
        /// Items the assistant is not sure about.
        unsure: Vec<CandidateRef>,
        /// Opinions the broker did not apply.
        dropped: usize,
        /// Items whose band went down.
        moved_down: usize,
        /// Whether the broker has answered.
        settled: bool,
    },
    /// A place to look, and the engine's verdict.
    Suggestion {
        /// The probe's number.
        probe_id: u8,
        /// The place as the assistant wrote it (`%APPDATA%\Foo`).
        place: String,
        /// The verdict.
        verdict: SuggestionVerdict,
    },
    /// A warning about a ticked item.
    Warning {
        /// The item.
        id: CandidateRef,
        /// Its place as the view writes it.
        place: String,
        /// Why.
        reason: FlagReason,
        /// What happened.
        state: WarningState,
    },
    /// The assistant's words, as plain text.
    Answer {
        /// The lines, hidden characters removed, each cut.
        lines: Vec<String>,
        /// Whether anything was cut.
        truncated: bool,
    },
    /// One of Purge's own lines (a limit reached).
    Notice(&'static str),
    /// Parts of a provider answer that did not pass validation.
    Dropped(usize),
}

impl Card {
    /// The answer card of `answer`: split into lines, hidden characters removed, cut.
    pub fn answer(answer: &str) -> Self {
        let mut truncated = false;
        let mut lines = Vec::new();
        for line in answer.lines() {
            if lines.len() == MAX_ANSWER_LINES {
                truncated = true;
                break;
            }
            let (line, cut) = plain_text(line, MAX_ANSWER_LINE_CHARS);
            truncated |= cut;
            lines.push(line);
        }
        Card::Answer { lines, truncated }
    }

    /// The card's text, one string for the rig.
    pub fn text(&self) -> String {
        match self {
            Card::Opinion {
                windows,
                app,
                other_app,
                unsure,
                dropped,
                moved_down,
                ..
            } => {
                let mut parts = Vec::new();
                if !windows.is_empty() {
                    parts.push(text::opinion_windows(windows.len()));
                }
                if !app.is_empty() {
                    parts.push(text::opinion_app(app.len()));
                }
                if !other_app.is_empty() {
                    parts.push(text::opinion_other_app(other_app.len()));
                }
                if !unsure.is_empty() {
                    parts.push(text::opinion_unsure(unsure.len()));
                }
                if *moved_down > 0 {
                    parts.push(text::moved_down(*moved_down));
                }
                if *dropped > 0 {
                    parts.push(text::opinion_dropped(*dropped));
                }
                parts.join("\n")
            }
            Card::Suggestion { place, verdict, .. } => {
                let verdict = match verdict {
                    SuggestionVerdict::Checking => text::SUGGESTION_CHECKING.to_owned(),
                    SuggestionVerdict::Added => text::SUGGESTION_ADDED.to_owned(),
                    SuggestionVerdict::Duplicate => text::SUGGESTION_DUPLICATE.to_owned(),
                    SuggestionVerdict::Refused => text::SUGGESTION_REFUSED.to_owned(),
                    SuggestionVerdict::NotChecked => text::SUGGESTION_NOT_CHECKED.to_owned(),
                    SuggestionVerdict::Stopped => text::SUGGESTION_STOPPED.to_owned(),
                };
                text::suggestion(place, &verdict)
            }
            Card::Warning {
                place,
                reason,
                state,
                ..
            } => match state {
                WarningState::NotTicked => text::warning_kept(place, *reason),
                WarningState::TickedAgain => {
                    format!(
                        "{}\n{}",
                        text::warning_unticked(place, *reason),
                        text::TICKED_AGAIN
                    )
                }
                WarningState::Pending | WarningState::Unticked => {
                    text::warning_unticked(place, *reason)
                }
            },
            Card::Answer { lines, .. } => format!("{}\n{}", text::ANSWER_LABEL, lines.join("\n")),
            Card::Notice(line) => (*line).to_owned(),
            Card::Dropped(count) => text::parts_dropped(*count),
        }
    }

    /// Whether the card offers "Tick again".
    pub fn can_tick_again(&self) -> bool {
        matches!(
            self,
            Card::Warning {
                state: WarningState::Unticked,
                ..
            }
        )
    }
}
