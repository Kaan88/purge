//! Places to look (`purge.probes/1`): what an assistant may suggest, in a form that names a location
//! only through a [`PlaceToken`] and plain segments below it (docs/M6_PLAN.md §2.2, §2.4).
//!
//! A probe is read strictly: its base is a token that the broker expands from the scan user's own
//! folders (never `<OTHER>` or `<DRIVE:n>`), and each segment refuses every spelling that could reach
//! somewhere else (`..`, a separator, a drive, a stream, a wildcard, an environment variable, a device
//! name, a short name). Being suggested is not evidence: the engine examines the place with its own
//! rules (M6-PROBE) and answers with a [`ProbeVerdict`].

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{
    AgentError, MAX_PROBE_SEGMENTS, MAX_PROBES, MAX_SEGMENT_CHARS, ProbeSchema, RedactEnv,
    UntrustedString, check_len, check_plain, is_hidden_char,
};
use crate::{CandidateId, PlaceKind, PlaceToken};

/// The rule id of a probe whose place does not exist.
pub const PROBE_MISSING: &str = "PROBE-MISSING";
/// The rule id of a probe whose place exists but none of the engine's own evidence ties to the app.
pub const PROBE_NO_EVIDENCE: &str = "PROBE-NO-EVIDENCE";
/// The rule id of a probe whose form the broker refused on its second check.
pub const PROBE_FORM: &str = "PROBE-FORM";

/// What a probe names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// A directory.
    Dir,
    /// A registry key.
    Key,
}

/// Why the assistant suggests a place. A closed set: no free text reaches the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeReason {
    /// The place is named after the program.
    NamedAfterApp,
    /// The place is the vendor's folder or key.
    VendorFolder,
    /// The program keeps its settings there.
    Settings,
    /// The program keeps a cache there.
    Cache,
    /// The program writes logs there.
    Logs,
    /// The program registers itself there.
    Registration,
    /// Anything else.
    Other,
}

/// The base of a probe's place: a [`PlaceToken`] that names a real location, so never `<OTHER>` or
/// `<DRIVE:n>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProbeBase(PlaceToken);

impl ProbeBase {
    /// Every token a probe may start with, in table order.
    pub fn all() -> impl Iterator<Item = ProbeBase> {
        PlaceToken::FIXED
            .into_iter()
            .filter_map(|t| ProbeBase::new(t).ok())
    }

    /// The base, or the error for a redaction marker.
    ///
    /// # Errors
    ///
    /// `token` is `<OTHER>` or `<DRIVE:n>`.
    pub fn new(token: PlaceToken) -> Result<Self, AgentError> {
        match token.kind() {
            PlaceKind::Dir | PlaceKind::Key => Ok(Self(token)),
            PlaceKind::Redaction => Err(AgentError::Unknown {
                field: "base",
                value: token.text().into_owned(),
            }),
        }
    }

    /// The token.
    pub fn token(self) -> PlaceToken {
        self.0
    }
}

impl Serialize for ProbeBase {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ProbeBase {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let token = PlaceToken::deserialize(deserializer)?;
        Self::new(token).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for ProbeBase {
    fn schema_name() -> Cow<'static, str> {
        "ProbeBase".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let names: Vec<String> = ProbeBase::all().map(|b| b.0.text().into_owned()).collect();
        json_schema!({ "type": "string", "enum": names })
    }
}

/// One segment of a probe's place: a single folder or key name. Read only when it is 1 to
/// [`MAX_SEGMENT_CHARS`] characters, holds no control, direction or zero-width character, none of
/// `\ / : * ? " < > | %`, is not `.` or `..`, does not end in a dot or a space or start with a space,
/// is not a DOS device name (`CON`, `NUL`, `COM1`, ...) and has no `~` followed by a digit (a short
/// name aliases a long one).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PlaceSegment(String);

impl PlaceSegment {
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PlaceSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The DOS device names, matched without regard to case and to an extension (`nul.txt`): `COM` and
/// `LPT` with any digit or superscript digit (Windows reserves `COM¹` as it does `COM1`), and the
/// console names.
const DEVICES: [&str; 32] = [
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "COM0",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{B9}",
    "COM\u{B2}",
    "COM\u{B3}",
    "LPT0",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{B9}",
    "LPT\u{B2}",
    "LPT\u{B3}",
];

impl FromStr for PlaceSegment {
    type Err = AgentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let field = "segment";
        if s.is_empty() {
            return Err(AgentError::Empty(field));
        }
        check_plain(field, s, MAX_SEGMENT_CHARS)?;
        let bad = |why: &str| AgentError::Unknown {
            field,
            value: format!("{s} ({why})"),
        };
        if s.chars().any(|c| {
            matches!(
                c,
                '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '%'
            )
        }) {
            return Err(bad("a separator, wildcard, stream or variable character"));
        }
        if s == "." || s == ".." {
            return Err(bad("a relative step"));
        }
        if s.ends_with('.') || s.ends_with(' ') || s.starts_with(' ') {
            return Err(bad("a leading space or a trailing dot or space"));
        }
        let stem = s.split('.').next().unwrap_or(s).trim_end();
        if DEVICES.iter().any(|d| d.eq_ignore_ascii_case(stem)) {
            return Err(bad("a device name"));
        }
        let b = s.as_bytes();
        if b.windows(2).any(|w| w[0] == b'~' && w[1].is_ascii_digit()) {
            return Err(bad("a short name"));
        }
        debug_assert!(!s.chars().any(is_hidden_char));
        Ok(Self(s.to_owned()))
    }
}

impl Serialize for PlaceSegment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PlaceSegment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = Cow::<str>::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for PlaceSegment {
    fn schema_name() -> Cow<'static, str> {
        "PlaceSegment".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_SEGMENT_CHARS,
            "pattern": "^(?![ ])(?!\\.{1,2}$)[^\\u0000-\\u001f\\u007f\\\\/:*?\"<>|%]*[^\\u0000-\\u001f\\u007f\\\\/:*?\"<>|%. ]$"
        })
    }
}

/// One suggested place.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Probe {
    /// The probe's number within its document or call, 1 to [`MAX_PROBES`].
    pub id: u8,
    /// A directory or a key.
    pub kind: ProbeKind,
    /// The token the place starts with; a directory token for `dir`, a registry one for `key`.
    pub base: ProbeBase,
    /// The segments below the base, 1 to [`MAX_PROBE_SEGMENTS`].
    pub rest: Vec<PlaceSegment>,
    /// Why it is suggested.
    pub reason: ProbeReason,
}

/// The read form of [`Probe`], checked into it.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "Probe")]
struct ProbeRaw {
    /// The probe's number, 1 to 16.
    #[schemars(range(min = 1, max = 16))]
    id: u8,
    /// A directory or a key.
    kind: ProbeKind,
    /// The token the place starts with.
    base: ProbeBase,
    /// The segments below the base, 1 to 6.
    #[schemars(length(min = 1, max = 6))]
    rest: Vec<PlaceSegment>,
    /// Why it is suggested.
    reason: ProbeReason,
}

impl Probe {
    /// Checks the number, the segment count and that the base fits the kind.
    ///
    /// # Errors
    ///
    /// The first rule the probe breaks.
    pub fn check(&self) -> Result<(), AgentError> {
        if self.id == 0 || usize::from(self.id) > MAX_PROBES {
            return Err(AgentError::Unknown {
                field: "probe.id",
                value: self.id.to_string(),
            });
        }
        if self.rest.is_empty() {
            return Err(AgentError::Empty("probe.rest"));
        }
        check_len("probe.rest", self.rest.len(), MAX_PROBE_SEGMENTS)?;
        let fits = matches!(
            (self.kind, self.base.token().kind()),
            (ProbeKind::Dir, PlaceKind::Dir) | (ProbeKind::Key, PlaceKind::Key)
        );
        if !fits {
            return Err(AgentError::BaseKind);
        }
        Ok(())
    }

    /// The place as the scan user's real location: the base expanded from `env` (the broker's own
    /// values for the scan user, never anything from the caller) and the segments joined by `\`. Not
    /// a checked path: the broker canonicalises it with `purge-guard` and runs its own rules before it
    /// looks there (M6-PROBE).
    pub fn location(&self, env: &RedactEnv) -> Option<String> {
        let mut out = env.expand(self.base.token())?;
        for segment in &self.rest {
            out.push('\\');
            out.push_str(segment.as_str());
        }
        Some(out)
    }

    /// The place as the view spells it: `%APPDATA%\Vendor\App`.
    pub fn render(&self) -> String {
        let mut out = self.base.token().text().into_owned();
        for segment in &self.rest {
            out.push('\\');
            out.push_str(segment.as_str());
        }
        out
    }
}

impl<'de> Deserialize<'de> for Probe {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = ProbeRaw::deserialize(deserializer)?;
        let probe = Probe {
            id: raw.id,
            kind: raw.kind,
            base: raw.base,
            rest: raw.rest,
            reason: raw.reason,
        };
        probe.check().map_err(serde::de::Error::custom)?;
        Ok(probe)
    }
}

impl JsonSchema for Probe {
    fn schema_name() -> Cow<'static, str> {
        ProbeRaw::schema_name()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        ProbeRaw::json_schema(generator)
    }
}

/// Checks a list of probes: at most [`MAX_PROBES`], each valid, no number twice.
///
/// # Errors
///
/// The first rule the list breaks.
pub fn check_probes(probes: &[Probe]) -> Result<(), AgentError> {
    check_len("probes", probes.len(), MAX_PROBES)?;
    let mut seen = [false; MAX_PROBES + 1];
    for probe in probes {
        probe.check()?;
        let slot = &mut seen[usize::from(probe.id)];
        if *slot {
            return Err(AgentError::Repeated("probes.id"));
        }
        *slot = true;
    }
    Ok(())
}

/// The places an assistant suggests for one scan (`purge.probes/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProbeDoc {
    /// Always `purge.probes/1`.
    pub schema: ProbeSchema,
    /// The scan the probes are about.
    pub scan_id: String,
    /// The model that suggested them.
    pub model: String,
    /// The probes, at most [`MAX_PROBES`].
    #[serde(default)]
    pub probes: Vec<Probe>,
}

impl ProbeDoc {
    /// Checks the scan id and model (non-empty, plain, within their limits) and the probes.
    ///
    /// # Errors
    ///
    /// The first rule the document breaks.
    pub fn validate(&self) -> Result<(), AgentError> {
        for (field, text, max) in [
            ("scan_id", &self.scan_id, crate::MAX_SCAN_ID_CHARS),
            ("model", &self.model, crate::MAX_MODEL_CHARS),
        ] {
            if text.trim().is_empty() {
                return Err(AgentError::Empty(field));
            }
            check_plain(field, text, max)?;
        }
        check_probes(&self.probes)
    }
}

/// The read form of [`ProbeDoc`], checked into it (review S7).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeDocRaw {
    schema: ProbeSchema,
    scan_id: String,
    model: String,
    #[serde(default)]
    probes: Vec<Probe>,
}

impl<'de> Deserialize<'de> for ProbeDoc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = ProbeDocRaw::deserialize(deserializer)?;
        let doc = ProbeDoc {
            schema: raw.schema,
            scan_id: raw.scan_id,
            model: raw.model,
            probes: raw.probes,
        };
        doc.validate().map_err(serde::de::Error::custom)?;
        Ok(doc)
    }
}

/// Most characters of a [`RuleId`].
pub const MAX_RULE_ID_CHARS: usize = 64;

/// The id of the rule that refused a probe: a guard rule (`reg.run`, `fs.other-app-root`,
/// `canon.<code>`), a blocker's name, or one of [`PROBE_MISSING`], [`PROBE_NO_EVIDENCE`] and
/// [`PROBE_FORM`]. Read only as 1 to [`MAX_RULE_ID_CHARS`] ASCII letters, digits, `.`, `-` and `_`:
/// no name, path or other free text rides in it (a rule that names another program carries that name
/// in [`ProbeVerdict::Rejected::app`] instead).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(String);

impl RuleId {
    /// The id, or `None` when `text` is not of the form.
    pub fn new(text: &str) -> Option<Self> {
        let ok = !text.is_empty()
            && text.len() <= MAX_RULE_ID_CHARS
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        ok.then(|| Self(text.to_owned()))
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RuleId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RuleId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = Cow::<str>::deserialize(deserializer)?;
        Self::new(&s).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "a rule id of 1 to {MAX_RULE_ID_CHARS} ASCII letters, digits, '.', '-' and '_'"
            ))
        })
    }
}

impl JsonSchema for RuleId {
    fn schema_name() -> Cow<'static, str> {
        "RuleId".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^[A-Za-z0-9._-]{1,64}$"
        })
    }
}

/// What the engine made of one probe (docs/M6_PLAN.md §2.4), as the broker tells the UI. The UI only:
/// a model or an outside client is told the [`ProbeAnswer`] ([`ProbeVerdict::answer`]), since which
/// rule refused a place says whether it exists (review S8).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProbeVerdict {
    /// The engine found its own evidence: the place is now a candidate, unticked, marked as suggested.
    Candidate {
        /// The new candidate.
        id: CandidateId,
    },
    /// The scan already lists the place.
    Duplicate {
        /// The candidate that lists it.
        id: CandidateId,
    },
    /// Refused: a guard rule, a blocker, or one of [`PROBE_MISSING`], [`PROBE_NO_EVIDENCE`] and
    /// [`PROBE_FORM`].
    Rejected {
        /// The rule's id.
        rule_id: RuleId,
        /// The other program the rule names (`fs.other-app-root`, `InsideOtherApp`, ...), unscrubbed:
        /// for the UI's own line ("inside Mozilla Thunderbird's folder"), never for a model.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app: Option<UntrustedString>,
    },
}

impl ProbeVerdict {
    /// What a model or an outside client is told.
    pub fn answer(&self) -> ProbeAnswer {
        match self {
            Self::Candidate { .. } => ProbeAnswer::Added,
            Self::Duplicate { .. } => ProbeAnswer::Duplicate,
            Self::Rejected { .. } => ProbeAnswer::Refused,
        }
    }
}

/// What a model or an outside client is told of one probe: whether it became an item, was already
/// one, or was refused, and nothing else. No rule id, no other program: "missing", "no evidence" and
/// "inside another program's folder" would each say what exists on the PC, and 64 probes a scan
/// could map the installed programs (review S8 of M6-CONTRACT).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProbeAnswer {
    /// The place is a new item of the next view, unticked.
    Added,
    /// The view already lists the place.
    Duplicate,
    /// The engine did not add it.
    Refused,
}
