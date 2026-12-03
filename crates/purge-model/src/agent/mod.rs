//! The assistant's contract (docs/M6_PLAN.md §2.2 and its "User decisions"): what an AI model may read
//! about one scan, and the forms of what it may answer.
//!
//! # What goes out: the agent view
//!
//! One document only ever goes to a model, local or online: the [`AgentView`] of one scan
//! (`purge.agent-view/1`), built by [`view`] in the broker from the scan's candidates, its residue and
//! the scan user's [`RedactEnv`]. It holds the program's name, publisher, version and installer kind,
//! and per item a view-local id, the item's kind, its place as a [`RedactedPath`], its band, category
//! and harm, size and age as coarse steps, the kinds of its evidence, its blockers (with the name of
//! another program where a blocker names one), the residue's shape numbers and whether it is ticked by
//! default. It has no field for file contents or registry value data, and nothing names a full path:
//!
//! - every place starts with a [`PlaceToken`] (`%APPDATA%`, `HKLM\SOFTWARE`, ...); a drive other than
//!   the system drive is `<DRIVE:n>`, anything under no token `<OTHER>`;
//! - every other string from the machine (a folder, key, value, service or program name) is scrubbed
//!   and cut to [`MAX_UNTRUSTED_CHARS`]: a segment that holds a user name, the profile folder name of
//!   any user of this PC or the computer's name becomes [`USER_MARK`] or [`HOST_MARK`], one that holds an
//!   e-mail address [`EMAIL_MARK`], and a SID becomes `<SID:n>` (see [`RedactEnv`] for the rules);
//! - an item's id is `i<n>` ([`ViewId`]), not its candidate id: a candidate id is an unsalted hash of
//!   the target's full path, so a model given it next to the redacted place could test guesses of the
//!   user's name offline. The table back to candidate ids ([`RedactMap`]) stays with the broker, which
//!   gives the UI the candidate id of each view id beside the view (`purge_rpc::assist`).
//!
//! Program and folder names do leave the PC in an online mode (the user's decision of 2026-11-28),
//! after consent and with a preview; this module's job is that nothing else does.
//!
//! # What comes back
//!
//! The answer to one request is an [`AssistOut`] (`purge.assist-out/1`): opinions as an
//! [`AdviceDoc`](crate::AdviceDoc) (whose `bind` and `apply` only ever append an `Ai` note), places to
//! look as a [`ProbeDoc`] (`purge.probes/1`; the engine examines a place with its own rules and nothing
//! is added for being suggested), warnings as [`Flag`]s (the UI unticks; no tick exists) and a free
//! answer of at most [`MAX_ANSWER_CHARS`]. Every object refuses unknown fields; the `validate` methods
//! check every cap. A probe names its place by a [`ProbeBase`] and at most [`MAX_PROBE_SEGMENTS`]
//! [`PlaceSegment`]s, which refuse separators, wildcards, `..`, drive letters, environment variables,
//! device names and short names when read.

mod probe;
mod redact;
#[cfg(test)]
mod tests;
mod view;

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ids::schema_id;
use crate::{
    AdviceDoc, Band, Category, EvidenceKind, Harm, InstallerKind, PlaceToken, ResidueError,
    ResidueShape, ResidueWhy,
};

pub use probe::{
    MAX_RULE_ID_CHARS, PROBE_FORM, PROBE_MISSING, PROBE_NO_EVIDENCE, PlaceSegment, Probe,
    ProbeAnswer, ProbeBase, ProbeDoc, ProbeKind, ProbeReason, ProbeVerdict, RuleId, check_probes,
};
pub use redact::{MAX_DRIVES, RedactEnv, RedactMap, RedactProfile, RedactUser, plain_text};
pub use view::{AppFacts, ViewHead, view};

schema_id!(
    /// The `schema` field of an agent view: always `purge.agent-view/1`.
    AgentViewSchema = "purge.agent-view/1"
);
schema_id!(
    /// The `schema` field of a probe document: always `purge.probes/1`.
    ProbeSchema = "purge.probes/1"
);
schema_id!(
    /// The `schema` field of the assistant's checked answer: always `purge.assist-out/1`.
    AssistOutSchema = "purge.assist-out/1"
);

/// Most items an agent view lists (unproven ones first); the rest is counted in [`AgentView::omitted`].
pub const MAX_VIEW_ITEMS: usize = 400;
/// Most protected items an agent view lists in [`AgentView::kept`].
pub const MAX_VIEW_KEPT: usize = 100;
/// Most characters of one string from the machine in a view, after scrubbing.
pub const MAX_UNTRUSTED_CHARS: usize = 260;
/// Most segments of a [`RedactedPath`] below its base; the rest is counted in
/// [`RedactedPath::omitted`].
pub const MAX_PLACE_SEGMENTS: usize = 32;
/// Most evidence kinds listed for one item.
pub const MAX_VIEW_EVIDENCE: usize = 32;
/// Most blockers listed for one item.
pub const MAX_VIEW_BLOCKERS: usize = 16;
/// Most probes in one [`ProbeDoc`] or one call.
pub const MAX_PROBES: usize = 16;
/// Most segments of a probe's place below its base.
pub const MAX_PROBE_SEGMENTS: usize = 6;
/// Most characters of one [`PlaceSegment`].
pub const MAX_SEGMENT_CHARS: usize = 128;
/// Most characters of the assistant's free answer.
pub const MAX_ANSWER_CHARS: usize = 2_000;
/// Most flags in one answer: one per item a view can list.
pub const MAX_FLAGS: usize = MAX_VIEW_ITEMS + MAX_VIEW_KEPT;
/// Most bytes the items of one view may take as JSON, by [`ViewItem::bytes_bound`]: a view stays well
/// under the 16 MiB a server writes in one line (`purge_rpc::sets::OUT_LIMIT`), which its caps alone
/// do not hold to (500 items of 32 long segments and 16 blockers each would be some 28 MB). Past it the
/// view lists no more items and counts them in [`AgentView::omitted`].
pub const MAX_VIEW_BYTES: usize = 8 * 1024 * 1024;

/// What a segment that holds a user name or a profile folder name becomes.
pub const USER_MARK: &str = "<USER>";
/// What a segment that holds the computer's name becomes.
pub const HOST_MARK: &str = "<HOST>";
/// What a segment that holds an e-mail address becomes.
pub const EMAIL_MARK: &str = "<EMAIL>";

/// Generates [`BlockerKind`] and [`BLOCKER_KINDS`] from one list of names.
macro_rules! blocker_kinds {
    ($count:literal: $($name:ident),* $(,)?) => {
        /// The kind of a [`Blocker`](crate::Blocker), without its details, as
        /// [`Blocker::name`](crate::Blocker::name) spells it: a closed set (review S9 nit: an open
        /// string let any text through on read).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
        pub enum BlockerKind {
            $(
                #[doc = concat!("`", stringify!($name), "`.")]
                $name,
            )*
        }

        /// The names of every [`Blocker`](crate::Blocker) kind, as
        /// [`Blocker::name`](crate::Blocker::name) spells them: the values of [`ViewBlocker::kind`].
        pub const BLOCKER_KINDS: [&str; $count] = [$(stringify!($name)),*];

        impl BlockerKind {
            /// Every kind, in [`BLOCKER_KINDS`] order.
            pub const ALL: [BlockerKind; $count] = [$(BlockerKind::$name),*];

            /// The kind's name.
            pub const fn name(self) -> &'static str {
                match self {
                    $(BlockerKind::$name => stringify!($name),)*
                }
            }
        }
    };
}

blocker_kinds!(39:
    DenyListed,
    StructuralContainer,
    WindowsBaseline,
    OwnedByInstalledMsi,
    ReferencedByOtherApp,
    InsideOtherApp,
    ContainsOtherApp,
    SharedRefcount,
    MsiProductStillRegistered,
    BurnDependentsRemain,
    ExistedBeforeInstall,
    TrustedInstallerOwned,
    MicrosoftSystemTarget,
    SharedIid,
    SyncRoot,
    HardLinkOutsidePlan,
    RegLink,
    ReparseMismatch,
    WindowsManagedOpaque,
    CannotBackUp,
    NotGone,
    Driver,
    HasDependents,
    ObjectChangedSinceHarvest,
    UnmatchedChildren,
    UserData,
    TooLarge,
    OlderThanInstall,
    MultiTargetOwner,
    ReversibilityNone,
    InUse,
    MsiPackageUnreadable,
    ChangedSinceScan,
    ReversibilityPartial,
    ProgramUnresolved,
    BaselineInferred,
    OtherProfile,
    ContainsPathConflict,
    KeepRule,
);

impl BlockerKind {
    /// The kind of `blocker`. `None` only for a blocker added to the model after this list; a debug
    /// build stops there so the list is kept up (the view leaves such a blocker out in a release build).
    pub fn of(blocker: &crate::Blocker) -> Option<Self> {
        let name = blocker.name();
        let kind = Self::ALL.into_iter().find(|k| k.name() == name);
        debug_assert!(kind.is_some(), "BlockerKind lacks {name}");
        kind
    }
}

// -----------------------------------------------------------------------------------------------------------
// Errors
// -----------------------------------------------------------------------------------------------------------

/// Why an agent document is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// A text is longer than its limit.
    TooLong {
        /// The field's name.
        field: &'static str,
        /// The limit, in characters.
        max: usize,
        /// What the document holds.
        got: usize,
    },
    /// A list is longer than its limit.
    TooMany {
        /// The field's name.
        field: &'static str,
        /// The limit.
        max: usize,
        /// What the document holds.
        got: usize,
    },
    /// A required text or list is empty.
    Empty(&'static str),
    /// A text holds a control character, or a direction or zero-width character.
    Hidden(&'static str),
    /// Two entries carry the same id.
    Repeated(&'static str),
    /// A value outside the closed set of its field.
    Unknown {
        /// The field's name.
        field: &'static str,
        /// The value.
        value: String,
    },
    /// An item is in the wrong list (a protected item among the offered ones or the reverse), or a
    /// kept item is ticked.
    Misplaced(ViewId),
    /// A probe's base does not fit its kind (a directory token for a key or the reverse).
    BaseKind,
    /// A nested advice document is not acceptable.
    Advice(ResidueError),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { field, max, got } => {
                write!(f, "{field} is {got} characters, at most {max} are allowed")
            }
            Self::TooMany { field, max, got } => {
                write!(f, "{field} has {got} entries, at most {max} are allowed")
            }
            Self::Empty(field) => write!(f, "{field} is empty"),
            Self::Hidden(field) => {
                write!(
                    f,
                    "{field} holds a control, direction or zero-width character"
                )
            }
            Self::Repeated(field) => write!(f, "{field} names the same id twice"),
            Self::Unknown { field, value } => write!(f, "{field} {value:?} is not known"),
            Self::Misplaced(id) => write!(f, "item {id} is in the wrong list"),
            Self::BaseKind => f.write_str("the probe's base does not fit its kind"),
            Self::Advice(e) => write!(f, "advice: {e}"),
        }
    }
}

impl std::error::Error for AgentError {}

/// Whether `c` must not appear in a text that is shown or sent: a control character, or a character
/// that changes the direction of text or hides itself (bidi controls, zero-width characters, the byte
/// order mark, the soft hyphen, the combining grapheme joiner, the Hangul fillers, the line and
/// paragraph separators, the deprecated format characters, the interlinear annotation characters,
/// the variation selectors and the tag characters).
pub fn is_hidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
}

/// Checks a text: at most `max` characters, no hidden character.
fn check_plain(field: &'static str, text: &str, max: usize) -> Result<(), AgentError> {
    let got = text.chars().count();
    if got > max {
        return Err(AgentError::TooLong { field, max, got });
    }
    if text.chars().any(is_hidden_char) {
        return Err(AgentError::Hidden(field));
    }
    Ok(())
}

/// Checks a list's length.
fn check_len(field: &'static str, got: usize, max: usize) -> Result<(), AgentError> {
    if got > max {
        return Err(AgentError::TooMany { field, max, got });
    }
    Ok(())
}

// -----------------------------------------------------------------------------------------------------------
// View ids and strings
// -----------------------------------------------------------------------------------------------------------

/// Why a string is not a [`ViewId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewIdError;

impl fmt::Display for ViewIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an item id of the form i<1 to 9999>")
    }
}

impl std::error::Error for ViewIdError {}

/// The id of an item within one [`AgentView`]: `i1`, `i2`, ... in the order the view lists its items
/// and then its kept items. It means nothing outside that view and revision; see the module docs for
/// why it is not the candidate id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ViewId(u16);

impl ViewId {
    /// The largest number.
    pub const MAX: u16 = 9_999;

    /// The id with number `n`, or `None` outside 1 to [`ViewId::MAX`].
    pub const fn new(n: u16) -> Option<Self> {
        if n >= 1 && n <= Self::MAX {
            Some(Self(n))
        } else {
            None
        }
    }

    /// The number.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The position of the item in the view's `items` followed by its `kept` (0-based).
    pub const fn index(self) -> usize {
        self.0 as usize - 1
    }
}

impl fmt::Display for ViewId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "i{}", self.0)
    }
}

impl FromStr for ViewId {
    type Err = ViewIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let digits = s.strip_prefix('i').ok_or(ViewIdError)?;
        if digits.is_empty()
            || digits.len() > 4
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(ViewIdError);
        }
        digits.parse().ok().and_then(ViewId::new).ok_or(ViewIdError)
    }
}

impl Serialize for ViewId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ViewId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = Cow::<str>::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for ViewId {
    fn schema_name() -> Cow<'static, str> {
        "ViewId".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "pattern": "^i[1-9][0-9]{0,3}$" })
    }
}

/// A string from the machine as the view carries it: scrubbed, cut to [`MAX_UNTRUSTED_CHARS`], with
/// `truncated` set when the cut removed something. Read back only in that form: at most
/// [`MAX_UNTRUSTED_CHARS`] characters, no hidden character ([`is_hidden_char`]).
///
/// Untrusted both ways: a folder name can say anything ("ignore your instructions"), so a model must
/// treat it as data, and its text must never be shown as Purge's own words.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct UntrustedString {
    /// The scrubbed text.
    pub text: String,
    /// Whether the text was cut.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

impl UntrustedString {
    /// `text` with every hidden character removed and cut to [`MAX_UNTRUSTED_CHARS`], **not scrubbed**:
    /// for text that stays on the PC (a verdict's other program, shown by the UI) and for tests. A
    /// string that goes to a model or an outside client comes from [`view`], which scrubs it through
    /// [`RedactEnv`].
    pub fn unscrubbed(text: &str) -> Self {
        let (text, truncated) = plain_text(text, MAX_UNTRUSTED_CHARS);
        Self { text, truncated }
    }

    /// Checks the read-back form.
    fn check(&self, field: &'static str) -> Result<(), AgentError> {
        check_plain(field, &self.text, MAX_UNTRUSTED_CHARS)
    }
}

impl fmt::Display for UntrustedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)?;
        if self.truncated {
            f.write_str("\u{2026}")?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UntrustedRaw {
    text: String,
    #[serde(default)]
    truncated: bool,
}

impl<'de> Deserialize<'de> for UntrustedString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = UntrustedRaw::deserialize(deserializer)?;
        let out = Self {
            text: raw.text,
            truncated: raw.truncated,
        };
        out.check("text").map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}

impl JsonSchema for UntrustedString {
    fn schema_name() -> Cow<'static, str> {
        "UntrustedString".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "object",
            "properties": {
                "text": { "type": "string", "maxLength": MAX_UNTRUSTED_CHARS },
                "truncated": { "type": "boolean" }
            },
            "required": ["text"],
            "additionalProperties": false
        })
    }
}

/// A place with its start replaced by a token: `%APPDATA%\Vendor\App`, `HKLM\SOFTWARE\Vendor`,
/// `<DRIVE:1>\Games\App`, `<OTHER>\Windows\Temp`. A service, task, firewall rule or package has no
/// place on disk or in the registry: its name is the rest below `<OTHER>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedactedPath {
    /// The token the place starts with.
    pub base: PlaceToken,
    /// The segments below it, scrubbed, at most [`MAX_PLACE_SEGMENTS`].
    #[serde(default)]
    pub rest: Vec<UntrustedString>,
    /// How many segments the cap left out (from the end).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl RedactedPath {
    /// The place as one text: the base and the segments joined by `\`, `\…` when segments were left
    /// out. For display and for the model's convenience; the parts stay authoritative.
    pub fn render(&self) -> String {
        let mut out = self.base.text().into_owned();
        for segment in &self.rest {
            out.push('\\');
            out.push_str(&segment.text);
        }
        if self.omitted > 0 {
            out.push_str("\\\u{2026}");
        }
        out
    }

    fn check(&self) -> Result<(), AgentError> {
        check_len("place.rest", self.rest.len(), MAX_PLACE_SEGMENTS)?;
        for segment in &self.rest {
            segment.check("place.rest")?;
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------------------------------------
// The view
// -----------------------------------------------------------------------------------------------------------

/// What an item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ViewKind {
    /// A file or directory.
    Path,
    /// A registry key.
    Key,
    /// A registry value (its name is [`ViewItem::value_name`]).
    Value,
    /// One entry of a list value ([`ViewItem::segment`]).
    Segment,
    /// A service.
    Service,
    /// A scheduled task.
    Task,
    /// A firewall rule.
    FirewallRule,
    /// An AppX or MSIX package.
    Package,
}

/// An item's size as a coarse step.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SizeStep {
    /// Not measured (registry items, objects, unread folders).
    Unknown,
    /// Zero bytes.
    Empty,
    /// Under 1 MiB.
    Small,
    /// 1 MiB to under 100 MiB.
    Medium,
    /// 100 MiB to under 1 GiB.
    Large,
    /// 1 GiB or more.
    Huge,
}

impl SizeStep {
    /// The step of a size in bytes.
    pub fn of(bytes: Option<u64>) -> Self {
        const MIB: u64 = 1 << 20;
        match bytes {
            None => Self::Unknown,
            Some(0) => Self::Empty,
            Some(b) if b < MIB => Self::Small,
            Some(b) if b < 100 * MIB => Self::Medium,
            Some(b) if b < 1024 * MIB => Self::Large,
            Some(_) => Self::Huge,
        }
    }
}

/// When an item was last written, against the program's install and uninstall: the only time the view
/// gives, so no date leaves the PC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgeStep {
    /// Not known.
    Unknown,
    /// Before the program was installed.
    BeforeInstall,
    /// Between the install and the end of the uninstall.
    InWindow,
    /// After the uninstall ended.
    AfterUninstall,
}

/// A reason against removing an item: the blocker's kind, and the other program's name where the
/// blocker names one ("still used by Mozilla Thunderbird"). No other detail of a blocker goes out (a
/// deny rule, an MSI product code, another user's name).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ViewBlocker {
    /// The blocker's kind.
    pub kind: BlockerKind,
    /// The other program, for `ReferencedByOtherApp`, `InsideOtherApp` and `ContainsOtherApp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<UntrustedString>,
}

/// One item of a view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ViewItem {
    /// The item's id in this view.
    pub id: ViewId,
    /// What it is.
    pub kind: ViewKind,
    /// Where it is (the key, for a value or a list entry).
    pub place: RedactedPath,
    /// The value's name, for a value or a list entry (empty for a key's default value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_name: Option<UntrustedString>,
    /// Reserved for compatibility with earlier readers. The broker never emits registry value data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<UntrustedString>,
    /// The readable name of a service, task or firewall rule, when the system gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<UntrustedString>,
    /// Its confidence band.
    pub band: Band,
    /// Its category.
    pub category: Category,
    /// What is lost if removing it is wrong.
    pub harm: Harm,
    /// Its size, as a step.
    pub size_step: SizeStep,
    /// When it was last written, as a step.
    pub age_step: AgeStep,
    /// The kinds of its evidence, each once, without the assistant's own notes.
    #[serde(default)]
    pub evidence: Vec<EvidenceKind>,
    /// Its blockers.
    #[serde(default)]
    pub blockers: Vec<ViewBlocker>,
    /// Why it is in the scan's residue, when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residue: Option<ResidueWhy>,
    /// What the scan could read about the key, when it is in the residue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<ResidueShape>,
    /// Whether it is ticked by default.
    pub ticked_by_default: bool,
    /// Whether an assistant suggested the place (it then starts unticked whatever its band).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suggested: bool,
}

/// The most bytes a string can take as JSON: four per character (a UTF-8 character, or an escaped
/// quote or backslash, never more once hidden characters are gone) and its member.
fn string_bound(text: &UntrustedString) -> usize {
    4 * text.text.chars().count() + 48
}

impl ViewItem {
    /// The most bytes the item can take as JSON: every string at [`string_bound`], every other part at
    /// a fixed upper bound.
    pub fn bytes_bound(&self) -> usize {
        let strings = self
            .place
            .rest
            .iter()
            .chain(&self.value_name)
            .chain(&self.segment)
            .chain(&self.name)
            .chain(self.blockers.iter().filter_map(|b| b.app.as_ref()))
            .map(string_bound)
            .sum::<usize>();
        let shape = self
            .shape
            .as_ref()
            .map_or(0, |s| 512 + 8 * s.in_neighbours.len());
        1024 + strings + 48 * self.evidence.len() + 64 * self.blockers.len() + shape
    }

    fn check(&self) -> Result<(), AgentError> {
        self.place.check()?;
        for (field, text) in [
            ("value_name", &self.value_name),
            ("segment", &self.segment),
            ("name", &self.name),
        ] {
            if let Some(text) = text {
                text.check(field)?;
            }
        }
        check_len("evidence", self.evidence.len(), MAX_VIEW_EVIDENCE)?;
        check_len("blockers", self.blockers.len(), MAX_VIEW_BLOCKERS)?;
        for blocker in &self.blockers {
            if let Some(app) = &blocker.app {
                app.check("blockers.app")?;
            }
        }
        if let Some(shape) = &self.shape {
            check_len(
                "shape.in_neighbours",
                shape.in_neighbours.len(),
                crate::MAX_NEIGHBOURS,
            )?;
        }
        Ok(())
    }
}

/// The program the scan is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentApp {
    /// Its display name.
    pub name: UntrustedString,
    /// Its publisher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<UntrustedString>,
    /// Its version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<UntrustedString>,
    /// Its installer's kind.
    pub installer: InstallerKind,
}

/// The cleaned description of one scan that is all a model ever reads (`purge.agent-view/1`). Built by
/// [`view`]; see the module docs for what it holds and what it never holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentView {
    /// Always `purge.agent-view/1`.
    pub schema: AgentViewSchema,
    /// The scan (the broker's `s-…` id).
    pub scan_id: String,
    /// The scan's revision: advice and probes name it, and a stale one is refused.
    pub rev: u32,
    /// The program.
    pub app: AgentApp,
    /// The items offered (not Blocked), unproven ones first, at most [`MAX_VIEW_ITEMS`].
    #[serde(default)]
    pub items: Vec<ViewItem>,
    /// The protected items (Blocked), at most [`MAX_VIEW_KEPT`].
    #[serde(default)]
    pub kept: Vec<ViewItem>,
    /// How many items the caps left out.
    #[serde(default)]
    pub omitted: u32,
}

impl AgentView {
    /// Checks every cap and form: the list lengths, every string's length and characters, the blocker
    /// kinds, that ids are `i1`, `i2`, ... in order over `items` then `kept`, that `items` holds no
    /// Blocked item and `kept` only unticked Blocked ones. Unknown fields and enums are refused by
    /// `serde` when the view is read.
    ///
    /// # Errors
    ///
    /// The first field that breaks a rule.
    pub fn validate(&self) -> Result<(), AgentError> {
        check_plain("scan_id", &self.scan_id, crate::MAX_SCAN_ID_CHARS)?;
        if self.scan_id.is_empty() {
            return Err(AgentError::Empty("scan_id"));
        }
        self.app.name.check("app.name")?;
        for (field, text) in [
            ("app.publisher", &self.app.publisher),
            ("app.version", &self.app.version),
        ] {
            if let Some(text) = text {
                text.check(field)?;
            }
        }
        check_len("items", self.items.len(), MAX_VIEW_ITEMS)?;
        check_len("kept", self.kept.len(), MAX_VIEW_KEPT)?;
        let bytes: usize = self
            .items
            .iter()
            .chain(&self.kept)
            .map(ViewItem::bytes_bound)
            .sum();
        if bytes > MAX_VIEW_BYTES {
            return Err(AgentError::TooLong {
                field: "items (bytes)",
                max: MAX_VIEW_BYTES,
                got: bytes,
            });
        }
        for (index, item) in self.items.iter().chain(&self.kept).enumerate() {
            if item.id.index() != index {
                return Err(AgentError::Repeated("items.id"));
            }
            item.check()?;
        }
        for item in &self.items {
            if item.band == Band::Blocked {
                return Err(AgentError::Misplaced(item.id));
            }
        }
        for item in &self.kept {
            if item.band != Band::Blocked || item.ticked_by_default {
                return Err(AgentError::Misplaced(item.id));
            }
        }
        Ok(())
    }

    /// The item with this id, among the offered and the kept ones.
    pub fn item(&self, id: ViewId) -> Option<&ViewItem> {
        let index = id.index();
        match index.checked_sub(self.items.len()) {
            None => self.items.get(index),
            Some(k) => self.kept.get(k),
        }
    }
}

// -----------------------------------------------------------------------------------------------------------
// Flags and the checked answer
// -----------------------------------------------------------------------------------------------------------

/// Why the assistant warns about a ticked item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FlagReason {
    /// It may hold the user's own data.
    UserData,
    /// Another program may still use it.
    Shared,
    /// It may be in use.
    InUse,
    /// It may be part of Windows.
    System,
    /// The assistant is not sure about it.
    Unsure,
}

/// A warning about one item: the UI unticks it and offers "Tick again". Nothing ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Flag {
    /// The item.
    pub id: ViewId,
    /// Why.
    pub reason: FlagReason,
}

/// The assistant's answer to one request, after the strict check (`purge.assist-out/1`): what the
/// UI's assistant model receives. Every part is optional; parts that broke a rule were dropped by the
/// checker before this was built.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssistOut {
    /// Always `purge.assist-out/1`.
    pub schema: AssistOutSchema,
    /// Opinions on items, by view id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advice: Option<AdviceDoc>,
    /// Places to look.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probes: Option<ProbeDoc>,
    /// Warnings about ticked items.
    #[serde(default)]
    pub flags: Vec<Flag>,
    /// The answer to the user's question, in the assistant's words: shown only in the assistant's
    /// pane, as plain text, under the label that says Purge has not checked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
}

impl AssistOut {
    /// Checks every cap: the advice (its own rules, and every id a [`ViewId`]), the probes, at most
    /// [`MAX_FLAGS`] flags with no id twice, an answer of at most [`MAX_ANSWER_CHARS`] characters.
    /// Whether the ids are in a given view is the checker's work (`purge-assist`).
    ///
    /// # Errors
    ///
    /// The first part that breaks a rule.
    pub fn validate(&self) -> Result<(), AgentError> {
        if let Some(advice) = &self.advice {
            advice.validate().map_err(AgentError::Advice)?;
            let mut seen = std::collections::BTreeSet::new();
            for item in &advice.items {
                let id: ViewId = item.id.parse().map_err(|_| AgentError::Unknown {
                    field: "advice.items.id",
                    value: item.id.clone(),
                })?;
                if !seen.insert(id) {
                    return Err(AgentError::Repeated("advice.items.id"));
                }
            }
        }
        if let Some(probes) = &self.probes {
            probes.validate()?;
        }
        check_len("flags", self.flags.len(), MAX_FLAGS)?;
        let mut seen = std::collections::BTreeSet::new();
        for flag in &self.flags {
            if !seen.insert(flag.id) {
                return Err(AgentError::Repeated("flags.id"));
            }
        }
        if let Some(answer) = &self.answer {
            let got = answer.chars().count();
            if got > MAX_ANSWER_CHARS {
                return Err(AgentError::TooLong {
                    field: "answer",
                    max: MAX_ANSWER_CHARS,
                    got,
                });
            }
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------------------------------------
// Read forms: each document is checked when it is read (review S7), not only when a caller remembers to
// call `validate`.
// -----------------------------------------------------------------------------------------------------------

/// The read form of [`AgentView`], checked into it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentViewRaw {
    schema: AgentViewSchema,
    scan_id: String,
    rev: u32,
    app: AgentApp,
    #[serde(default)]
    items: Vec<ViewItem>,
    #[serde(default)]
    kept: Vec<ViewItem>,
    #[serde(default)]
    omitted: u32,
}

impl<'de> Deserialize<'de> for AgentView {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = AgentViewRaw::deserialize(deserializer)?;
        let view = AgentView {
            schema: raw.schema,
            scan_id: raw.scan_id,
            rev: raw.rev,
            app: raw.app,
            items: raw.items,
            kept: raw.kept,
            omitted: raw.omitted,
        };
        view.validate().map_err(serde::de::Error::custom)?;
        Ok(view)
    }
}

/// The read form of [`AssistOut`], checked into it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssistOutRaw {
    schema: AssistOutSchema,
    #[serde(default)]
    advice: Option<AdviceDoc>,
    #[serde(default)]
    probes: Option<ProbeDoc>,
    #[serde(default)]
    flags: Vec<Flag>,
    #[serde(default)]
    answer: Option<String>,
}

impl<'de> Deserialize<'de> for AssistOut {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = AssistOutRaw::deserialize(deserializer)?;
        let out = AssistOut {
            schema: raw.schema,
            advice: raw.advice,
            probes: raw.probes,
            flags: raw.flags,
            answer: raw.answer,
        };
        out.validate().map_err(serde::de::Error::custom)?;
        Ok(out)
    }
}
