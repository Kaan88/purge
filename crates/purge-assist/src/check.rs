//! The strict check of a model's answer (docs/M6_PLAN.md §2.5; invariant A10).
//!
//! The model's text is untrusted. It is read as JSON of the prompt's answer schema, part by part and
//! element by element: an unknown member, a value of the wrong form, an id that is not in the view, an
//! id twice, a part the task did not ask for, or anything over a cap is **dropped and counted**
//! ([`Dropped`]); the rest is built into a [`purge_model::agent::AssistOut`] that passes its own
//! `validate`. Nothing parseable at all is [`Failure::BadAnswer`].
//!
//! What the model controls is narrow by construction: an opinion is a view id, a verdict, a reason and
//! a whole percent (its `note` is left empty, so its words never reach the broker or the details pane);
//! a place is a [`ProbeBase`] and checked [`PlaceSegment`]s, numbered here; a warning is a view id of
//! an offered item and a reason; the answer is plain text (control and direction characters removed,
//! line breaks kept), at most [`MAX_ANSWER_CHARS`] characters, shown only in the assistant's pane.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use purge_model::agent::{
    AgentView, AssistOut, AssistOutSchema, Flag, FlagReason, MAX_ANSWER_CHARS, MAX_FLAGS,
    MAX_PROBES, PlaceSegment, Probe, ProbeBase, ProbeDoc, ProbeKind, ProbeReason, ProbeSchema,
    ViewId, is_hidden_char,
};
use purge_model::{
    AdviceDoc, AdviceItem, AdviceReason, AdviceSchema, AdviceVerdict, MAX_ADVICE_ITEMS,
    MAX_MODEL_CHARS,
};
use serde::Deserialize;
use serde_json::Value;

use crate::http::MAX_RESPONSE_BYTES;
use crate::task::{Failure, Task, TaskKind};

/// Why a part of an answer was dropped. Every reason is a fixed text of Purge's own: none carries
/// the model's words (a member name, an id, a parser message), so a drop list can be shown or logged
/// as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropWhy {
    /// A member the answer's form does not have.
    UnknownMember,
    /// A part the task did not ask for (places in a review, opinions in a question).
    NotAsked,
    /// The element does not fit its form (a wrong type, an unknown enum, a bad place segment, a
    /// confidence outside 0 to 100).
    Form(&'static str),
    /// An id that is not in the view.
    UnknownId,
    /// For "Ask about this item": about another item.
    OtherItem,
    /// A protected (kept) item was warned about: it is never ticked.
    Protected,
    /// The same id or place twice.
    Repeated,
    /// Over the part's cap; `index` is the first element left out.
    TooMany,
    /// The answer text was cut to its cap.
    Cut,
}

impl fmt::Display for DropWhy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DropWhy::UnknownMember => f.write_str("a member the answer has no place for"),
            DropWhy::NotAsked => f.write_str("not asked for"),
            DropWhy::Form(why) => write!(f, "wrong form: {why}"),
            DropWhy::UnknownId => f.write_str("an id that is not in the view"),
            DropWhy::OtherItem => f.write_str("about another item"),
            DropWhy::Protected => f.write_str("a protected item"),
            DropWhy::Repeated => f.write_str("repeated"),
            DropWhy::TooMany => f.write_str("over the cap"),
            DropWhy::Cut => f.write_str("cut to its cap"),
        }
    }
}

/// One dropped part of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dropped {
    /// `opinions`, `places`, `warnings`, `answer`, or the answer itself (`answer object`).
    pub part: &'static str,
    /// The element's position in its list, when it is one.
    pub index: Option<usize>,
    /// Why.
    pub why: DropWhy,
}

/// A checked answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// What the UI's assistant model receives.
    pub out: AssistOut,
    /// What was dropped, in order.
    pub dropped: Vec<Dropped>,
    /// How long the request took (zero when checked on its own).
    pub elapsed: Duration,
    /// The answer arrived, but its terminal outcome could not be written to history.
    pub history_warning: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpinionWire {
    id: String,
    verdict: AdviceVerdict,
    reason: AdviceReason,
    confidence: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlaceWire {
    kind: ProbeKind,
    base: ProbeBase,
    rest: Vec<PlaceSegment>,
    reason: ProbeReason,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WarningWire {
    id: String,
    reason: FlagReason,
}

/// The parts each task may answer with.
fn asked(kind: TaskKind, part: &str) -> bool {
    matches!(
        (kind, part),
        (TaskKind::Review, "opinions" | "warnings")
            | (TaskKind::Look, "places")
            | (TaskKind::Explain, "opinions" | "warnings" | "answer")
            | (TaskKind::Ask, "warnings" | "answer")
    )
}

/// A short form of a serde error, without echoing the model's text at length.
/// A fixed reason for a parser error (its own message quotes the model's words).
fn form(e: &serde_json::Error) -> &'static str {
    let text = e.to_string();
    if text.starts_with("unknown field") {
        "an unknown field"
    } else if text.starts_with("missing field") {
        "a missing field"
    } else if text.starts_with("unknown variant") {
        "a value outside its list"
    } else if text.starts_with("invalid type") {
        "a value of the wrong type"
    } else if text.starts_with("invalid value") || text.starts_with("invalid length") {
        "a value that does not fit its form"
    } else {
        "a wrong form"
    }
}

/// The model's name as the documents carry it: plain, cut, never empty.
fn model_name(model: &str) -> String {
    let name = crate::task::plain_line(model, MAX_MODEL_CHARS - 1);
    if name.trim().is_empty() {
        "unknown".to_owned()
    } else {
        name
    }
}

/// The answer text as the pane shows it: control and direction characters removed (line breaks kept,
/// tabs made spaces), trimmed, cut to [`MAX_ANSWER_CHARS`]; `None` when nothing is left.
fn normalise_answer(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .map(|c| if c == '\t' || c == '\r' { ' ' } else { c })
        .filter(|c| *c == '\n' || !is_hidden_char(*c))
        .collect()
}

fn bounded_answer(cleaned: &str) -> (Option<String>, bool) {
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return (None, false);
    }
    let count = cleaned.chars().count();
    if count > MAX_ANSWER_CHARS {
        (Some(cleaned.chars().take(MAX_ANSWER_CHARS).collect()), true)
    } else {
        (Some(cleaned.to_owned()), false)
    }
}

/// Removes one Markdown code fence around the whole text, which models without a schema feature like
/// to add.
fn strip_fence(text: &str) -> &str {
    let t = text.trim();
    if let Some(rest) = t.strip_prefix("```")
        && let Some(body) = rest.strip_suffix("```")
    {
        // Drop the info string (`json`) on the opening line.
        return body.split_once('\n').map_or(body, |(_, b)| b).trim();
    }
    t
}

/// Checks a model's answer `text` to `task` about `view`; `model` names the model in the documents.
///
/// # Errors
///
/// [`Failure::BadAnswer`] when the text is over [`MAX_RESPONSE_BYTES`], not JSON, not an object, or
/// holds none of the answer's members.
pub fn check_answer(
    text: &str,
    view: &AgentView,
    task: &Task,
    model: &str,
) -> Result<Answer, Failure> {
    checked_for_display(text, view, task, model, None)
}

/// Apply the same parser, including fences, and inspect normalized display values.
pub(crate) fn checked_for_display(
    text: &str,
    view: &AgentView,
    task: &Task,
    model: &str,
    key: Option<&crate::Secret>,
) -> Result<Answer, Failure> {
    let key = key.map(crate::Secret::expose);
    if text.len() > MAX_RESPONSE_BYTES {
        return Err(Failure::BadAnswer("the answer is too large".into()));
    }
    let value: Value = serde_json::from_str(strip_fence(text))
        .map_err(|e| Failure::BadAnswer(format!("not JSON ({})", form(&e))))?;
    let Value::Object(members) = value else {
        return Err(Failure::BadAnswer("not a JSON object".into()));
    };
    let kind = task.kind();
    let only = match task {
        Task::Explain { id } => Some(*id),
        _ => None,
    };
    let mut dropped = Vec::new();
    let mut known = 0usize;
    let model = model_name(model);

    let mut advice_items: Vec<AdviceItem> = Vec::new();
    let mut probes: Vec<Probe> = Vec::new();
    let mut flags: Vec<Flag> = Vec::new();
    let mut answer: Option<String> = None;

    for (name, value) in members {
        let part: &'static str = match name.as_str() {
            "opinions" => "opinions",
            "places" => "places",
            "warnings" => "warnings",
            "answer" => "answer",
            _ => {
                dropped.push(Dropped {
                    part: "answer object",
                    index: None,
                    why: DropWhy::UnknownMember,
                });
                continue;
            }
        };
        known += 1;
        if part == "answer" {
            match value {
                Value::Null => {}
                Value::String(s) if asked(kind, part) => {
                    let cleaned = normalise_answer(&s);
                    if key.is_some_and(|key| cleaned.contains(key)) {
                        return Err(key_echo());
                    }
                    let (text, cut) = bounded_answer(&cleaned);
                    answer = text;
                    if cut {
                        dropped.push(Dropped {
                            part,
                            index: None,
                            why: DropWhy::Cut,
                        });
                    }
                }
                Value::String(s) if s.trim().is_empty() => {}
                Value::String(_) => dropped.push(Dropped {
                    part,
                    index: None,
                    why: DropWhy::NotAsked,
                }),
                _ => dropped.push(Dropped {
                    part,
                    index: None,
                    why: DropWhy::Form("not text"),
                }),
            }
            continue;
        }
        let list = match value {
            Value::Array(list) => list,
            Value::Null => continue,
            _ => {
                dropped.push(Dropped {
                    part,
                    index: None,
                    why: DropWhy::Form("not a list"),
                });
                continue;
            }
        };
        if !asked(kind, part) {
            if !list.is_empty() {
                dropped.push(Dropped {
                    part,
                    index: None,
                    why: DropWhy::NotAsked,
                });
            }
            continue;
        }
        let cap = match part {
            "opinions" => MAX_ADVICE_ITEMS.min(view.items.len() + view.kept.len()),
            "places" => MAX_PROBES,
            _ => MAX_FLAGS,
        };
        let mut seen_ids: BTreeSet<ViewId> = BTreeSet::new();
        let mut seen_places: BTreeSet<String> = BTreeSet::new();
        for (index, mut element) in list.into_iter().enumerate() {
            fold_enum_case(&mut element);
            let accepted = match part {
                "opinions" => advice_items.len(),
                "places" => probes.len(),
                _ => flags.len(),
            };
            if accepted >= cap {
                dropped.push(Dropped {
                    part,
                    index: Some(index),
                    why: DropWhy::TooMany,
                });
                break;
            }
            let lost = |why| Dropped {
                part,
                index: Some(index),
                why,
            };
            match part {
                "opinions" => {
                    let wire: OpinionWire = match serde_json::from_value(element) {
                        Ok(w) => w,
                        Err(e) => {
                            dropped.push(lost(DropWhy::Form(form(&e))));
                            continue;
                        }
                    };
                    let id = match bound_id(&wire.id, view) {
                        Ok(id) => id,
                        Err(why) => {
                            dropped.push(lost(why));
                            continue;
                        }
                    };
                    if only.is_some_and(|o| o != id) {
                        dropped.push(lost(DropWhy::OtherItem));
                        continue;
                    }
                    if wire.confidence > 100 {
                        dropped.push(lost(DropWhy::Form("confidence over 100")));
                        continue;
                    }
                    if !seen_ids.insert(id) || (only.is_some() && !advice_items.is_empty()) {
                        dropped.push(lost(DropWhy::Repeated));
                        continue;
                    }
                    advice_items.push(AdviceItem {
                        id: id.to_string(),
                        item_fp: String::new(),
                        verdict: wire.verdict,
                        confidence: f64::from(wire.confidence) / 100.0,
                        reason: wire.reason,
                        note: String::new(),
                    });
                }
                "places" => {
                    let wire: PlaceWire = match serde_json::from_value(element) {
                        Ok(w) => w,
                        Err(e) => {
                            dropped.push(lost(DropWhy::Form(form(&e))));
                            continue;
                        }
                    };
                    let probe = Probe {
                        id: u8::try_from(probes.len() + 1).unwrap_or(u8::MAX),
                        kind: wire.kind,
                        base: wire.base,
                        rest: wire.rest,
                        reason: wire.reason,
                    };
                    if probe.check().is_err() {
                        dropped.push(lost(DropWhy::Form(
                            "a place outside its base or with a bad part",
                        )));
                        continue;
                    }
                    let key = format!("{:?}|{}", probe.kind, probe.render().to_lowercase());
                    if !seen_places.insert(key) {
                        dropped.push(lost(DropWhy::Repeated));
                        continue;
                    }
                    probes.push(probe);
                }
                _ => {
                    let wire: WarningWire = match serde_json::from_value(element) {
                        Ok(w) => w,
                        Err(e) => {
                            dropped.push(lost(DropWhy::Form(form(&e))));
                            continue;
                        }
                    };
                    let id = match bound_id(&wire.id, view) {
                        Ok(id) => id,
                        Err(why) => {
                            dropped.push(lost(why));
                            continue;
                        }
                    };
                    if only.is_some_and(|o| o != id) {
                        dropped.push(lost(DropWhy::OtherItem));
                        continue;
                    }
                    if id.index() >= view.items.len() {
                        dropped.push(lost(DropWhy::Protected));
                        continue;
                    }
                    if !seen_ids.insert(id) || (only.is_some() && !flags.is_empty()) {
                        dropped.push(lost(DropWhy::Repeated));
                        continue;
                    }
                    flags.push(Flag {
                        id,
                        reason: wire.reason,
                    });
                }
            }
        }
    }
    if known == 0 {
        return Err(Failure::BadAnswer(
            "the answer has none of its members".into(),
        ));
    }
    let out = AssistOut {
        schema: AssistOutSchema,
        advice: (!advice_items.is_empty()).then(|| AdviceDoc {
            schema: AdviceSchema,
            scan_id: view.scan_id.clone(),
            model: model.clone(),
            items: advice_items,
        }),
        probes: (!probes.is_empty()).then(|| ProbeDoc {
            schema: ProbeSchema,
            scan_id: view.scan_id.clone(),
            model: model.clone(),
            probes,
        }),
        flags,
        answer,
    };
    // The last guard: whatever was built here passes the contract's own check.
    out.validate()
        .map_err(|_| Failure::BadAnswer("the checked answer breaks the contract's rules".into()))?;
    if let Some(key) = key
        && out
            .probes
            .as_ref()
            .is_some_and(|doc| doc.probes.iter().any(|probe| probe.render().contains(key)))
    {
        return Err(key_echo());
    }
    Ok(Answer {
        out,
        dropped,
        elapsed: Duration::ZERO,
        history_warning: false,
    })
}

fn key_echo() -> Failure {
    Failure::BadAnswer("the service echoed its API key".into())
}

/// Enum members in lower case: structured output does not guarantee an enum value's case, and every
/// enum of the answer form is lower case.
fn fold_enum_case(element: &mut Value) {
    if let Some(object) = element.as_object_mut() {
        for key in ["verdict", "reason", "kind"] {
            if let Some(Value::String(text)) = object.get_mut(key) {
                text.make_ascii_lowercase();
            }
        }
    }
}

/// The view id `text` names, when the view has it.
fn bound_id(text: &str, view: &AgentView) -> Result<ViewId, DropWhy> {
    let unknown = || DropWhy::UnknownId;
    let id: ViewId = text.parse().map_err(|_| unknown())?;
    view.item(id).map(|_| id).ok_or_else(unknown)
}

#[cfg(test)]
mod tests;
