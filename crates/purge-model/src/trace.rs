//! What Purge saw an uninstaller do while it watched it (docs/M5_PLAN.md §2.4, §2.6): the trace document
//! `purge.trace/1` ([`TraceDoc`]) that the broker stores in the fingerprint, and the counts the UI shows
//! ([`TraceSummary`]). **Types only** (package M5-CONTRACT): `purge-trace` reduces an event stream to a
//! [`TraceDoc`], the broker stores it, `X-TRACE` reads it.
//!
//! # What a trace holds, and what it never holds
//!
//! - `created`: files, directories and keys the watched processes created (a rename's new name counts).
//! - `cleared`: the **direct** parent of something the watched processes removed, with how many of its
//!   direct children went. Never an ancestor further up.
//! - Counts: events lost by Windows (`lost`), processes watched, foreign children left out, events of an
//!   unknown layout (`unparsed`), names that could not be mapped (`unresolved`), entries over the cap
//!   (`omitted`).
//!
//! There is no field for value data, file contents, reads or anything of a process outside the watched
//! tree (T2): the types cannot carry them. Every target is a [`TraceTarget`]: a path or a registry key,
//! never a value.
//!
//! # Reading one back
//!
//! The broker writes the document into its admin-only store, but a reader still checks it:
//! [`TraceDoc::validate`] refuses a document whose state and counts disagree (a "watched" trace with lost
//! events, a "not watched" one with entries), and anything over the caps. Consumers ask
//! [`TraceDoc::has_gaps`], which looks at `lost` as well as the state, so a document can never hide a loss
//! (T9).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ids::schema_id;
use crate::{SourceTrust, Target};

schema_id!(
    /// The `schema` field of a trace document: always `purge.trace/1`.
    TraceSchema = "purge.trace/1"
);

/// Most entries of `created`, and of `cleared`; the rest is counted in [`TraceDoc::omitted`].
pub const MAX_TRACE_ENTRIES: usize = 20_000;
/// Most characters of a target's path in a trace (the longest path Windows can name).
pub const MAX_TRACE_PATH_CHARS: usize = 32_767;
/// Most characters of an image name (`by`): a file name, not a path.
pub const MAX_TRACE_IMAGE_CHARS: usize = 260;
/// Most open key objects `purge-trace` remembers while it reduces a stream (§2.4). Not part of the
/// document; here so the reducer and its tests share the one number.
pub const MAX_TRACE_KEY_OBJECTS: usize = 100_000;

/// The evidence line of [`crate::EvidenceKind::Traced`], as purge-policy's `explain` words it.
pub const TRACED_LINE: &str = "Created by the uninstaller while it ran";
/// How every line of [`crate::EvidenceKind::TracedCleared`] begins ...
pub const TRACED_CLEARED_START: &str = "The uninstaller removed ";
/// ... and ends; the count between is a number or nothing.
pub const TRACED_CLEARED_END: &str = " from here and left this behind";

/// Whether `line`, one evidence line of `candidate.explain`, is a line of trace evidence. The wire
/// carries no scanner id, so the window tells an item the watch found by its lines (the Leftovers
/// page's "found by", M5-UI); purge-policy's tests hold `explain` to these words, and no other
/// kind's line passes.
pub fn is_trace_line(line: &str) -> bool {
    line == TRACED_LINE
        || (line.starts_with(TRACED_CLEARED_START) && line.ends_with(TRACED_CLEARED_END))
}

/// How a watch ended, as stored and as the UI shows it after the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceState {
    /// The whole run was watched and Windows dropped nothing.
    Watched,
    /// The run was watched, but Windows dropped events (`lost > 0`): some changes may be missing, and
    /// none of the trace's evidence may count for more than Tier B (§2.5).
    WatchedWithGaps,
    /// Nothing was watched; [`TraceDoc::reason`] says why.
    NotWatched,
}

/// Why a run was not watched. Fixed wording in the UI; never free text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceReason {
    /// The user turned watching off in Settings.
    SettingOff,
    /// Windows refused to start the session.
    StartRefused,
    /// Windows has no room for another session.
    TooManySessions,
    /// Medium route: the broker never saw the uninstaller's process start.
    RootNotFound,
    /// The session hit its time limit, or did not start or stop within its budget.
    TimedOut,
    /// Anything else went wrong; the run itself was not affected (T1).
    Failed,
}

/// Who started the watched uninstaller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TraceRoute {
    /// The broker ran it (machine scope, "as administrator").
    Broker,
    /// The medium engine ran it at the user's level; the broker only watched.
    Medium,
}

impl TraceRoute {
    /// The trust of evidence from a trace of this route (§2.5, T4): a broker-route run is
    /// [`SourceTrust::AdminOnly`]; a medium-route run was the user's own process, which a same-user program
    /// could have started itself, so its trace is [`SourceTrust::UserWritable`] and Rule T applies.
    #[must_use]
    pub const fn trust(self) -> SourceTrust {
        match self {
            TraceRoute::Broker => SourceTrust::AdminOnly,
            TraceRoute::Medium => SourceTrust::UserWritable,
        }
    }
}

/// A target of a trace: a file or directory, or a registry key, in the engine's canonical spelling. The
/// same wire form as [`Target::Path`] and [`Target::RegKey`]; no other kind of target (a value, with its
/// data) can be written into a trace.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum TraceTarget {
    /// A file or directory.
    Path {
        /// Absolute path, without a `\\?\` prefix.
        path: String,
    },
    /// A registry key.
    RegKey {
        /// Canonical key path.
        path: String,
    },
}

impl TraceTarget {
    /// The path or key path.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            TraceTarget::Path { path } | TraceTarget::RegKey { path } => path,
        }
    }

    /// The same target as a plan's [`Target`].
    #[must_use]
    pub fn to_target(&self) -> Target {
        match self {
            TraceTarget::Path { path } => Target::Path { path: path.clone() },
            TraceTarget::RegKey { path } => Target::RegKey { path: path.clone() },
        }
    }
}

/// Something the watched processes created.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceCreated {
    /// The file, directory or key.
    pub target: TraceTarget,
    /// The image name of the process that created it (`Au_.exe`).
    pub by: String,
}

/// A directory or key the watched processes removed things from and left in place.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceCleared {
    /// The container: the direct parent of what was removed.
    pub target: TraceTarget,
    /// How many of its direct children (files, directories, keys, values) were removed; at least 1.
    pub removed: u32,
    /// The image name of the process that removed the most of them.
    pub by: String,
}

/// Entries left out of a trace because a list was full.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceOmitted {
    /// Entries of `created` left out.
    pub created: u64,
    /// Entries of `cleared` left out.
    pub cleared: u64,
}

/// A trace document, `purge.trace/1`: what one watch saw (§2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TraceDoc {
    /// Always `purge.trace/1`.
    pub schema: TraceSchema,
    /// How the watch ended.
    pub state: TraceState,
    /// Why nothing was watched; `null` unless `state` is `not_watched`.
    pub reason: Option<TraceReason>,
    /// Who ran the uninstaller.
    pub route: TraceRoute,
    /// Events and buffers Windows reported dropped. Above zero is "watched with gaps".
    pub lost: u64,
    /// Processes in the watched tree.
    pub processes: u32,
    /// Children of the tree that were left out of it (a browser the uninstaller opened), each with
    /// everything it started (T3).
    pub foreign_children: u32,
    /// Events of a layout `purge-trace` does not know, skipped (T7).
    pub unparsed: u64,
    /// Names that could not be mapped to a canonical target (another device, an application hive, a
    /// key object never seen opened), dropped rather than guessed.
    pub unresolved: u64,
    /// What the tree created, at most [`MAX_TRACE_ENTRIES`].
    pub created: Vec<TraceCreated>,
    /// What the tree emptied and left, at most [`MAX_TRACE_ENTRIES`].
    pub cleared: Vec<TraceCleared>,
    /// What the caps left out.
    pub omitted: TraceOmitted,
}

/// Why a trace document is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceError {
    /// `reason` is set while the state is a watched one, or missing while it is `not_watched`.
    ReasonMismatch,
    /// The state says "watched" but `lost` is above zero, or "watched with gaps" with nothing lost.
    GapsMismatch,
    /// A `not_watched` trace carries entries, counts of lost events or processes.
    NotWatchedWithData,
    /// A list is longer than [`MAX_TRACE_ENTRIES`].
    TooMany {
        /// The list.
        field: &'static str,
        /// What the document holds.
        got: usize,
    },
    /// A target's path is empty, too long or holds a control character.
    BadPath(&'static str),
    /// An image name is empty, too long, or holds a control character or a path separator.
    BadImage(&'static str),
    /// A `cleared` entry removed nothing.
    NothingRemoved,
}

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReasonMismatch => {
                f.write_str("reason must be set exactly when the state is not_watched")
            }
            Self::GapsMismatch => {
                f.write_str("state must be watched_with_gaps exactly when events were lost")
            }
            Self::NotWatchedWithData => {
                f.write_str("a not_watched trace holds no entries, losses or processes")
            }
            Self::TooMany { field, got } => write!(
                f,
                "{field} has {got} entries, at most {MAX_TRACE_ENTRIES} are allowed"
            ),
            Self::BadPath(field) => write!(
                f,
                "a target of {field} is empty, longer than {MAX_TRACE_PATH_CHARS} characters or \
                 holds a control character"
            ),
            Self::BadImage(field) => write!(
                f,
                "an image name of {field} is empty, longer than {MAX_TRACE_IMAGE_CHARS} characters \
                 or holds a control character or a path separator"
            ),
            Self::NothingRemoved => f.write_str("a cleared entry removed nothing"),
        }
    }
}

impl std::error::Error for TraceError {}

/// The path of a trace target: non-empty, at most [`MAX_TRACE_PATH_CHARS`] characters, without control
/// characters.
fn check_target(field: &'static str, target: &TraceTarget) -> Result<(), TraceError> {
    let path = target.path();
    if path.is_empty()
        || path.chars().count() > MAX_TRACE_PATH_CHARS
        || path.chars().any(char::is_control)
    {
        return Err(TraceError::BadPath(field));
    }
    Ok(())
}

/// An image name: non-empty, at most [`MAX_TRACE_IMAGE_CHARS`] characters, a file name only.
fn check_image(field: &'static str, by: &str) -> Result<(), TraceError> {
    if by.trim().is_empty()
        || by.chars().count() > MAX_TRACE_IMAGE_CHARS
        || by.chars().any(|c| c.is_control() || c == '\\' || c == '/')
    {
        return Err(TraceError::BadImage(field));
    }
    Ok(())
}

impl TraceDoc {
    /// A trace of a run that was not watched, for `reason`: no entries and no counts.
    #[must_use]
    pub fn not_watched(route: TraceRoute, reason: TraceReason) -> Self {
        Self {
            schema: TraceSchema,
            state: TraceState::NotWatched,
            reason: Some(reason),
            route,
            lost: 0,
            processes: 0,
            foreign_children: 0,
            unparsed: 0,
            unresolved: 0,
            created: Vec::new(),
            cleared: Vec::new(),
            omitted: TraceOmitted::default(),
        }
    }

    /// Whether anything was watched.
    #[must_use]
    pub fn is_watched(&self) -> bool {
        self.state != TraceState::NotWatched
    }

    /// Whether Windows dropped events: by the count or by the state, so neither alone can hide a loss.
    #[must_use]
    pub fn has_gaps(&self) -> bool {
        self.lost > 0 || self.state == TraceState::WatchedWithGaps
    }

    /// The trust of this trace's evidence ([`TraceRoute::trust`]).
    #[must_use]
    pub fn trust(&self) -> SourceTrust {
        self.route.trust()
    }

    /// Checks that the state and the counts agree and that everything is within the caps.
    pub fn validate(&self) -> Result<(), TraceError> {
        let not_watched = self.state == TraceState::NotWatched;
        if not_watched != self.reason.is_some() {
            return Err(TraceError::ReasonMismatch);
        }
        if not_watched {
            if self.lost > 0
                || self.processes > 0
                || !self.created.is_empty()
                || !self.cleared.is_empty()
                || self.omitted != TraceOmitted::default()
            {
                return Err(TraceError::NotWatchedWithData);
            }
        } else if (self.state == TraceState::WatchedWithGaps) != (self.lost > 0) {
            return Err(TraceError::GapsMismatch);
        }
        for (field, got) in [
            ("created", self.created.len()),
            ("cleared", self.cleared.len()),
        ] {
            if got > MAX_TRACE_ENTRIES {
                return Err(TraceError::TooMany { field, got });
            }
        }
        for entry in &self.created {
            check_target("created", &entry.target)?;
            check_image("created", &entry.by)?;
        }
        for entry in &self.cleared {
            check_target("cleared", &entry.target)?;
            check_image("cleared", &entry.by)?;
            if entry.removed == 0 {
                return Err(TraceError::NothingRemoved);
            }
        }
        Ok(())
    }

    /// The counts the UI shows ([`TraceSummary`]). `changes` is every creation and every removal the
    /// trace knows of: the created entries, those the cap left out, and the removals counted in the
    /// cleared entries (a cleared entry the cap left out is not counted, as its removals are unknown).
    #[must_use]
    pub fn summary(&self) -> TraceSummary {
        let removed: u64 = self.cleared.iter().map(|c| u64::from(c.removed)).sum();
        TraceSummary {
            state: if self.has_gaps() && self.is_watched() {
                TraceState::WatchedWithGaps
            } else {
                self.state
            },
            reason: self.reason,
            lost: self.lost,
            processes: self.processes,
            changes: (self.created.len() as u64)
                .saturating_add(self.omitted.created)
                .saturating_add(removed),
            foreign_children: self.foreign_children,
        }
    }
}

/// What a watch came to, in counts (display only): the `trace` member of `uninstall.run`,
/// `uninstall.observed` and `history.get` results (§2.6). "Watched: 214 changes by 3 processes".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct TraceSummary {
    /// How the watch ended.
    pub state: TraceState,
    /// Why nothing was watched; absent unless `state` is `not_watched`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<TraceReason>,
    /// Events Windows dropped.
    pub lost: u64,
    /// Processes watched.
    pub processes: u32,
    /// Creations and removals seen.
    pub changes: u64,
    /// Children left out of the tree.
    pub foreign_children: u32,
}

impl TraceSummary {
    /// The summary of a run that was not watched, for `reason`.
    #[must_use]
    pub const fn not_watched(reason: TraceReason) -> Self {
        Self {
            state: TraceState::NotWatched,
            reason: Some(reason),
            lost: 0,
            processes: 0,
            changes: 0,
            foreign_children: 0,
        }
    }

    /// Whether Windows dropped events, by the count or by the state (the bar of the Leftovers page and
    /// the "with gaps" wording ask this, T9).
    #[must_use]
    pub fn has_gaps(&self) -> bool {
        self.lost > 0 || self.state == TraceState::WatchedWithGaps
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// A watched NSIS-style uninstall: its temporary copy, a log, a key it made, and two containers it
    /// emptied and left.
    fn sample() -> Value {
        json!({
            "schema": "purge.trace/1", "state": "watched", "reason": null, "route": "broker",
            "lost": 0, "processes": 3, "foreign_children": 1, "unparsed": 0, "unresolved": 2,
            "created": [
                {"target": {"type": "Path", "path": "C:\\Users\\u\\AppData\\Local\\Temp\\~nsu.tmp\\Au_.exe"},
                 "by": "uninst.exe"},
                {"target": {"type": "RegKey", "path": "HKLM\\SOFTWARE\\Tool\\Uninstall"}, "by": "Au_.exe"}
            ],
            "cleared": [
                {"target": {"type": "Path", "path": "C:\\Users\\u\\AppData\\Local\\{5E1A}"},
                 "removed": 14, "by": "Au_.exe"},
                {"target": {"type": "RegKey", "path": "HKU\\S-1-5-21-1-2-3-1001\\Software\\Codename"},
                 "removed": 3, "by": "Au_.exe"}
            ],
            "omitted": {"created": 0, "cleared": 0}
        })
    }

    #[test]
    fn trace_round_trips_and_validates() {
        let v = sample();
        let doc: TraceDoc = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(serde_json::to_value(&doc).unwrap(), v);
        assert_eq!(doc.validate(), Ok(()));
        assert!(doc.is_watched() && !doc.has_gaps());
        assert_eq!(doc.trust(), SourceTrust::AdminOnly);
        let text = serde_json::to_string_pretty(&doc).unwrap();
        assert_eq!(serde_json::from_str::<TraceDoc>(&text).unwrap(), doc);
        // The not-watched form, as the broker writes it for a refused start.
        let off = TraceDoc::not_watched(TraceRoute::Medium, TraceReason::RootNotFound);
        assert_eq!(off.validate(), Ok(()));
        assert_eq!(
            serde_json::to_value(&off).unwrap(),
            json!({"schema": "purge.trace/1", "state": "not_watched", "reason": "root_not_found",
                   "route": "medium", "lost": 0, "processes": 0, "foreign_children": 0,
                   "unparsed": 0, "unresolved": 0, "created": [], "cleared": [],
                   "omitted": {"created": 0, "cleared": 0}})
        );
        assert_eq!(off.trust(), SourceTrust::UserWritable);
    }

    #[test]
    fn unknown_members_another_schema_and_unknown_words_are_refused() {
        let mut v = sample();
        v["data"] = json!("value data");
        assert!(serde_json::from_value::<TraceDoc>(v).is_err());
        let mut v = sample();
        v["created"][0]["contents"] = json!("AAAA");
        assert!(serde_json::from_value::<TraceDoc>(v).is_err());
        let mut v = sample();
        v["cleared"][0]["data"] = json!(1);
        assert!(serde_json::from_value::<TraceDoc>(v).is_err());
        let mut v = sample();
        v["omitted"]["values"] = json!(1);
        assert!(serde_json::from_value::<TraceDoc>(v).is_err());
        for (field, value) in [
            ("schema", json!("purge.trace/2")),
            ("schema", json!("purge.trace/0")),
            ("state", json!("watching")),
            ("state", json!("Watched")),
            ("reason", json!("other")),
            ("route", json!("system")),
            ("lost", json!(-1)),
        ] {
            let mut v = sample();
            v[field] = value.clone();
            assert!(
                serde_json::from_value::<TraceDoc>(v).is_err(),
                "{field} {value}"
            );
        }
        // Every member is required, a trace is written whole; only `reason` may be left out (`null`).
        for field in sample().as_object().unwrap().keys() {
            let mut v = sample();
            v.as_object_mut().unwrap().remove(field);
            let read = serde_json::from_value::<TraceDoc>(v);
            if field == "reason" {
                assert_eq!(read.unwrap().reason, None);
            } else {
                assert!(read.is_err(), "{field}");
            }
        }
    }

    /// T2: the document has no member that could carry value data, file contents or a read.
    #[test]
    fn the_document_has_no_field_for_data() {
        let schema = serde_json::to_value(schemars::schema_for!(TraceDoc)).unwrap();
        let text = schema.to_string().to_ascii_lowercase();
        for word in [
            "\"data\"",
            "\"contents\"",
            "\"value\"",
            "\"read",
            "\"bytes\"",
        ] {
            assert!(!text.contains(word), "{word}");
        }
        let entry_fields = |name: &str| -> Vec<String> {
            schema["$defs"][name]["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect()
        };
        assert_eq!(entry_fields("TraceCreated"), ["by", "target"]);
        assert_eq!(entry_fields("TraceCleared"), ["by", "removed", "target"]);
    }

    /// T2: a value (with its data), a service or any other kind of target cannot be read into a trace;
    /// a path and a key have the wire form of [`Target`].
    #[test]
    fn a_trace_target_is_a_path_or_a_key_only() {
        for other in [
            json!({"type": "RegValue", "path": "HKLM\\SOFTWARE\\Tool", "name": "v"}),
            json!({"type": "RegValueChanged", "path": "HKLM\\X", "name": "v", "before": "a",
                   "after": "b"}),
            json!({"type": "Service", "name": "s"}),
            json!({"type": "Path", "path": "C:\\x", "data": "AAAA"}),
            json!({"type": "Path"}),
            json!({"path": "C:\\x"}),
        ] {
            assert!(
                serde_json::from_value::<TraceTarget>(other.clone()).is_err(),
                "{other}"
            );
        }
        for target in [
            Target::Path {
                path: r"C:\Users\u\AppData\Local\{5E1A}".into(),
            },
            Target::RegKey {
                path: r"HKLM\SOFTWARE\Tool".into(),
            },
        ] {
            let wire = serde_json::to_value(&target).unwrap();
            let read: TraceTarget = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(read.to_target(), target);
            assert_eq!(serde_json::to_value(&read).unwrap(), wire);
        }
        let key = TraceTarget::RegKey {
            path: r"HKLM\X".into(),
        };
        assert_eq!(key.path(), r"HKLM\X");
    }

    #[test]
    fn state_reason_and_losses_must_agree() {
        let doc = |f: &dyn Fn(&mut TraceDoc)| {
            let mut d: TraceDoc = serde_json::from_value(sample()).unwrap();
            f(&mut d);
            d
        };
        // T9: a loss is never filed under "watched".
        let hidden = doc(&|d| d.lost = 37);
        assert_eq!(hidden.validate(), Err(TraceError::GapsMismatch));
        assert!(hidden.has_gaps(), "the count alone shows the gap");
        assert_eq!(hidden.summary().state, TraceState::WatchedWithGaps);
        let gaps = doc(&|d| {
            d.lost = 37;
            d.state = TraceState::WatchedWithGaps;
        });
        assert_eq!(gaps.validate(), Ok(()));
        assert!(gaps.has_gaps());
        let no_loss = doc(&|d| d.state = TraceState::WatchedWithGaps);
        assert_eq!(no_loss.validate(), Err(TraceError::GapsMismatch));
        assert!(no_loss.has_gaps(), "the state alone shows the gap");
        assert_eq!(
            doc(&|d| d.reason = Some(TraceReason::Failed)).validate(),
            Err(TraceError::ReasonMismatch)
        );
        assert_eq!(
            doc(&|d| d.state = TraceState::NotWatched).validate(),
            Err(TraceError::ReasonMismatch)
        );
        assert_eq!(
            doc(&|d| {
                d.state = TraceState::NotWatched;
                d.reason = Some(TraceReason::Failed);
            })
            .validate(),
            Err(TraceError::NotWatchedWithData)
        );
        let mut off = TraceDoc::not_watched(TraceRoute::Broker, TraceReason::TimedOut);
        off.lost = 1;
        assert_eq!(off.validate(), Err(TraceError::NotWatchedWithData));
        let mut off = TraceDoc::not_watched(TraceRoute::Broker, TraceReason::TimedOut);
        off.omitted.cleared = 1;
        assert_eq!(off.validate(), Err(TraceError::NotWatchedWithData));
    }

    #[test]
    fn targets_images_and_caps_are_checked() {
        let doc = |f: &dyn Fn(&mut TraceDoc)| {
            let mut d: TraceDoc = serde_json::from_value(sample()).unwrap();
            f(&mut d);
            d.validate()
        };
        for bad in [
            String::new(),
            "C:\\a\u{0}b".to_owned(),
            "C:\\a\nb".to_owned(),
            format!("C:\\{}", "a".repeat(MAX_TRACE_PATH_CHARS)),
        ] {
            assert_eq!(
                doc(&|d| d.created[0].target = TraceTarget::Path { path: bad.clone() }),
                Err(TraceError::BadPath("created")),
                "{bad:?}"
            );
        }
        // At the cap exactly, a path is accepted.
        let longest = format!("C:\\{}", "a".repeat(MAX_TRACE_PATH_CHARS - 3));
        assert_eq!(
            doc(&|d| d.created[0].target = TraceTarget::Path {
                path: longest.clone()
            }),
            Ok(())
        );
        for bad in [
            "",
            " ",
            "C:\\Temp\\Au_.exe",
            "a/b.exe",
            "Au_\u{7}.exe",
            &"x".repeat(MAX_TRACE_IMAGE_CHARS + 1),
        ] {
            assert_eq!(
                doc(&|d| d.cleared[1].by = bad.to_owned()),
                Err(TraceError::BadImage("cleared")),
                "{bad:?}"
            );
        }
        assert_eq!(
            doc(&|d| d.cleared[0].removed = 0),
            Err(TraceError::NothingRemoved)
        );
        let entry = TraceCreated {
            target: TraceTarget::Path {
                path: r"C:\x".into(),
            },
            by: "a.exe".into(),
        };
        assert_eq!(
            doc(&|d| d.created = vec![entry.clone(); MAX_TRACE_ENTRIES]),
            Ok(())
        );
        assert_eq!(
            doc(&|d| d.created = vec![entry.clone(); MAX_TRACE_ENTRIES + 1]),
            Err(TraceError::TooMany {
                field: "created",
                got: MAX_TRACE_ENTRIES + 1
            })
        );
        // Every error says what is wrong.
        for e in [
            TraceError::ReasonMismatch,
            TraceError::GapsMismatch,
            TraceError::NotWatchedWithData,
            TraceError::TooMany {
                field: "created",
                got: 1,
            },
            TraceError::BadPath("created"),
            TraceError::BadImage("created"),
            TraceError::NothingRemoved,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn summary_counts_and_round_trips() {
        let mut doc: TraceDoc = serde_json::from_value(sample()).unwrap();
        doc.omitted.created = 5;
        doc.omitted.cleared = 9;
        let s = doc.summary();
        assert_eq!(
            s,
            TraceSummary {
                state: TraceState::Watched,
                reason: None,
                lost: 0,
                processes: 3,
                changes: 2 + 5 + 14 + 3,
                foreign_children: 1,
            }
        );
        let v = serde_json::to_value(s).unwrap();
        assert_eq!(
            v,
            json!({"state": "watched", "lost": 0, "processes": 3, "changes": 24,
                   "foreign_children": 1})
        );
        assert_eq!(serde_json::from_value::<TraceSummary>(v).unwrap(), s);
        let off = TraceSummary::not_watched(TraceReason::SettingOff);
        assert_eq!(
            serde_json::to_value(off).unwrap(),
            json!({"state": "not_watched", "reason": "setting_off", "lost": 0, "processes": 0,
                   "changes": 0, "foreign_children": 0})
        );
        assert_eq!(
            TraceDoc::not_watched(TraceRoute::Broker, TraceReason::SettingOff).summary(),
            off
        );
        assert!(!off.has_gaps());
        // A summary is a result type: a newer broker may add a member.
        let newer = json!({"state": "watched_with_gaps", "lost": 37, "processes": 1, "changes": 0,
                           "foreign_children": 0, "later": true});
        let read: TraceSummary = serde_json::from_value(newer).unwrap();
        assert!(read.has_gaps());
    }

    #[test]
    fn every_word_has_one_spelling() {
        for (state, word) in [
            (TraceState::Watched, "watched"),
            (TraceState::WatchedWithGaps, "watched_with_gaps"),
            (TraceState::NotWatched, "not_watched"),
        ] {
            assert_eq!(serde_json::to_value(state).unwrap(), json!(word));
        }
        for (reason, word) in [
            (TraceReason::SettingOff, "setting_off"),
            (TraceReason::StartRefused, "start_refused"),
            (TraceReason::TooManySessions, "too_many_sessions"),
            (TraceReason::RootNotFound, "root_not_found"),
            (TraceReason::TimedOut, "timed_out"),
            (TraceReason::Failed, "failed"),
        ] {
            assert_eq!(serde_json::to_value(reason).unwrap(), json!(word));
            assert_eq!(
                serde_json::from_value::<TraceReason>(json!(word)).unwrap(),
                reason
            );
        }
        for (route, word, trust) in [
            (TraceRoute::Broker, "broker", SourceTrust::AdminOnly),
            (TraceRoute::Medium, "medium", SourceTrust::UserWritable),
        ] {
            assert_eq!(serde_json::to_value(route).unwrap(), json!(word));
            assert_eq!(route.trust(), trust);
        }
    }
}
