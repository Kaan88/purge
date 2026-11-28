//! The pack document (ENGINE_PLAN.md §5.9, docs/M4_PLAN.md §4.2 package 3).
//!
//! One JSON object per pack. Every field below is known; any other field is refused, at every level:
//!
//! ```json
//! {
//!   "id": "notepad-plus-plus",
//!   "version": 1,
//!   "title": "Notepad++",
//!   "match": [{ "program": "Notepad++", "arp_name": "Notepad++*", "publisher": ["Notepad++ Team"] }],
//!   "vendor_aliases": ["Notepad++ Team"],
//!   "leftovers": [{ "at": "%APPDATA%\\Notepad++" }, { "at": "HKCU\\Software\\Notepad++" }],
//!   "parent_if_empty": [],
//!   "protect": [],
//!   "user_data": ["%APPDATA%\\Notepad++\\backup"],
//!   "file_assoc": [{ "progid_prefix": "Notepad++_file" }],
//!   "max_weight": 4
//! }
//! ```
//!
//! | Field | Kind | Meaning |
//! |---|---|---|
//! | `id` | — | `[a-z0-9-]`, 2 to 48 characters; the why-line names it ("knowledge pack <id> v<n>") |
//! | `version` | — | 1 or more; raised with every change |
//! | `title` | — | the name the Settings card shows |
//! | `match` | — | when the pack applies: any one rule holds (`program` is the name `kb.list` shows) |
//! | `vendor_aliases` | raising | more spellings of the vendor for the identity |
//! | `leftovers` | raising | locations the app leaves behind (a key's `value` names one value) |
//! | `parent_if_empty` | raising | containers removed only if empty once the leftovers are gone |
//! | `file_assoc` | raising | the ProgID prefix of the app's file associations |
//! | `protect` | protective | locations a candidate of any scanner is blocked at |
//! | `user_data` | protective | locations that hold the user's data (never preselected) |
//! | `max_weight` | — | the weight a rule of the pack contributes, 1 to [`MAX_PACK_WEIGHT`] |
//!
//! A *raising* rule can add or strengthen a candidate; a *protective* one can only lower or block. The
//! lint checks raising rules against the deny list; both kinds must be well-formed templates of
//! whitelisted tokens.
//!
//! `match.arp_name` is a `*` glob over the whole display name (case-insensitive), not a regular
//! expression: the workspace has no regex crate and a glob says enough for a display name.

use std::fmt;

use purge_model::InstallerKind;
use serde::Deserialize;
use serde_json::Value;

use crate::lint::{Field, LintError};
use crate::template::Template;

/// The highest `max_weight` a pack may declare: the weight of `KnowledgeRule` evidence (Tier B, weight
/// 4, docs/M4_PLAN.md §3.2). A pack only suggests (I6), so none may claim more.
pub const MAX_PACK_WEIGHT: u8 = 4;
/// The most rules in one list of a pack.
pub const MAX_RULES: usize = 64;
/// The longest id.
pub const MAX_ID_CHARS: usize = 48;
/// The longest title, program name, alias, publisher or signer.
pub const MAX_NAME_CHARS: usize = 128;

/// When a pack applies to an installed program. Every given constraint must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchRule {
    /// The program's name as the Settings card lists it ("Mozilla Firefox").
    pub program: String,
    /// The ARP display name, as a `*` glob over the whole name, case-insensitive.
    pub arp_name: NamePattern,
    /// The publisher must be one of these (case-insensitive), when any is given.
    pub publisher: Vec<String>,
    /// The signer of the uninstaller or main executable must be one of these, when any is given.
    pub signer: Vec<String>,
    /// The installer kind must be one of these, when any is given.
    pub installer: Vec<InstallerKind>,
}

/// A `*` glob over a whole name, case-insensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamePattern {
    text: String,
    parts: Vec<Option<String>>,
}

impl NamePattern {
    /// The fewest literal characters a pattern must hold, so that it names something.
    pub const MIN_LITERAL_CHARS: usize = 3;

    /// Parses a pattern: any text, `*` for one or more characters.
    pub fn parse(text: &str) -> NamePattern {
        let mut parts = Vec::new();
        for (i, piece) in text.split('*').enumerate() {
            if i > 0 {
                parts.push(None);
            }
            if !piece.is_empty() {
                parts.push(Some(piece.to_lowercase()));
            }
        }
        NamePattern {
            text: text.to_owned(),
            parts,
        }
    }

    /// The pattern as written.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The number of literal (non-`*`) characters.
    pub fn literal_chars(&self) -> usize {
        self.text.chars().filter(|c| *c != '*').count()
    }

    /// Whether `name` matches the whole pattern.
    pub fn matches(&self, name: &str) -> bool {
        glob(&self.parts, &name.to_lowercase())
    }
}

fn glob(parts: &[Option<String>], name: &str) -> bool {
    match parts.split_first() {
        None => name.is_empty(),
        Some((Some(lit), rest)) => name
            .strip_prefix(lit.as_str())
            .is_some_and(|tail| glob(rest, tail)),
        Some((None, rest)) => name
            .char_indices()
            .map(|(i, c)| i + c.len_utf8())
            .any(|i| glob(rest, &name[i..])),
    }
}

impl fmt::Display for NamePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// A `leftovers` rule: a location, and for a key optionally one value in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftoverRule {
    /// The location.
    pub at: Template,
    /// The name of one value of the key, when the rule names a value rather than the key.
    pub value: Option<String>,
}

/// A `file_assoc` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAssoc {
    /// The prefix of the app's ProgIDs (`Notepad++_file`).
    pub progid_prefix: String,
}

/// A knowledge pack, parsed. Parsing checks the form; [`crate::lint`] checks what the rules may name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pack {
    /// The pack's id.
    pub id: String,
    /// The pack's version.
    pub version: u32,
    /// The title the Settings card shows.
    pub title: String,
    /// When the pack applies: any one rule.
    pub r#match: Vec<MatchRule>,
    /// More spellings of the vendor.
    pub vendor_aliases: Vec<String>,
    /// The app's named leftovers.
    pub leftovers: Vec<LeftoverRule>,
    /// Containers removed only if empty.
    pub parent_if_empty: Vec<Template>,
    /// Locations blocked for every scanner.
    pub protect: Vec<Template>,
    /// Locations that hold user data.
    pub user_data: Vec<Template>,
    /// ProgID prefixes of the app's file associations.
    pub file_assoc: Vec<FileAssoc>,
    /// The weight a rule of the pack contributes.
    pub max_weight: u8,
}

impl Pack {
    /// The names of the programs the pack covers, as `kb.list` shows them (each once, in order).
    pub fn programs(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for rule in &self.r#match {
            if !out.contains(&rule.program) {
                out.push(rule.program.clone());
            }
        }
        out
    }

    /// Parses a pack document. Every problem of form is reported, each with the field it is in: an
    /// unknown field, a missing or mistyped one, a malformed template.
    pub fn from_json(text: &str) -> Result<Pack, Vec<LintError>> {
        let value: Value = serde_json::from_str(text).map_err(|e| {
            vec![LintError::Format {
                field: Field::root(),
                message: e.to_string(),
            }]
        })?;
        let mut errors = Vec::new();
        unknown_fields(&value, &mut errors);
        if !errors.is_empty() {
            return Err(errors);
        }
        let raw: RawPack = serde_json::from_value(value).map_err(|e| {
            vec![LintError::Format {
                field: Field::root(),
                message: e.to_string(),
            }]
        })?;
        let pack = raw.into_pack(&mut errors);
        if errors.is_empty() {
            Ok(pack)
        } else {
            Err(errors)
        }
    }
}

const PACK_FIELDS: [&str; 11] = [
    "id",
    "version",
    "title",
    "match",
    "vendor_aliases",
    "leftovers",
    "parent_if_empty",
    "protect",
    "user_data",
    "file_assoc",
    "max_weight",
];
const MATCH_FIELDS: [&str; 5] = ["program", "arp_name", "publisher", "signer", "installer"];
const LEFTOVER_FIELDS: [&str; 2] = ["at", "value"];
const FILE_ASSOC_FIELDS: [&str; 1] = ["progid_prefix"];

/// Reports every field of the document, at any level, that the format does not know. `serde`'s
/// `deny_unknown_fields` stops at the first; a pack author wants them all.
fn unknown_fields(value: &Value, errors: &mut Vec<LintError>) {
    let mut check = |object: &Value, known: &[&str], at: Field| {
        if let Value::Object(map) = object {
            for key in map.keys() {
                if !known.contains(&key.as_str()) {
                    errors.push(LintError::UnknownField {
                        field: at.clone(),
                        name: key.clone(),
                    });
                }
            }
        }
    };
    check(value, &PACK_FIELDS, Field::root());
    let list = |name: &str| {
        value
            .get(name)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
    };
    for (i, rule) in list("match").enumerate() {
        check(rule, &MATCH_FIELDS, Field::at("match", i));
    }
    for (i, rule) in list("leftovers").enumerate() {
        check(rule, &LEFTOVER_FIELDS, Field::at("leftovers", i));
    }
    for (i, rule) in list("file_assoc").enumerate() {
        check(rule, &FILE_ASSOC_FIELDS, Field::at("file_assoc", i));
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPack {
    id: String,
    version: u32,
    title: String,
    r#match: Vec<RawMatch>,
    #[serde(default)]
    vendor_aliases: Vec<String>,
    #[serde(default)]
    leftovers: Vec<RawLeftover>,
    #[serde(default)]
    parent_if_empty: Vec<String>,
    #[serde(default)]
    protect: Vec<String>,
    #[serde(default)]
    user_data: Vec<String>,
    #[serde(default)]
    file_assoc: Vec<RawFileAssoc>,
    max_weight: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    program: String,
    arp_name: String,
    #[serde(default)]
    publisher: Vec<String>,
    #[serde(default)]
    signer: Vec<String>,
    #[serde(default)]
    installer: Vec<InstallerKind>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLeftover {
    at: String,
    #[serde(default)]
    value: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFileAssoc {
    progid_prefix: String,
}

impl RawPack {
    fn into_pack(self, errors: &mut Vec<LintError>) -> Pack {
        let mut templates = |name: &'static str, list: Vec<String>| -> Vec<Template> {
            list.into_iter()
                .enumerate()
                .filter_map(|(i, text)| parse_template(&text, Field::at(name, i), errors))
                .collect()
        };
        let parent_if_empty = templates("parent_if_empty", self.parent_if_empty);
        let protect = templates("protect", self.protect);
        let user_data = templates("user_data", self.user_data);
        let leftovers = self
            .leftovers
            .into_iter()
            .enumerate()
            .filter_map(|(i, raw)| {
                parse_template(&raw.at, Field::at("leftovers", i), errors).map(|at| LeftoverRule {
                    at,
                    value: raw.value,
                })
            })
            .collect();
        Pack {
            id: self.id,
            version: self.version,
            title: self.title,
            r#match: self
                .r#match
                .into_iter()
                .map(|m| MatchRule {
                    program: m.program,
                    arp_name: NamePattern::parse(&m.arp_name),
                    publisher: m.publisher,
                    signer: m.signer,
                    installer: m.installer,
                })
                .collect(),
            vendor_aliases: self.vendor_aliases,
            leftovers,
            parent_if_empty,
            protect,
            user_data,
            file_assoc: self
                .file_assoc
                .into_iter()
                .map(|f| FileAssoc {
                    progid_prefix: f.progid_prefix,
                })
                .collect(),
            max_weight: self.max_weight,
        }
    }
}

fn parse_template(text: &str, field: Field, errors: &mut Vec<LintError>) -> Option<Template> {
    match Template::parse(text) {
        Ok(t) => Some(t),
        Err(error) => {
            errors.push(LintError::Template {
                field,
                template: text.to_owned(),
                error,
            });
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_patterns_match_whole_names() {
        let p = NamePattern::parse("Mozilla Firefox*");
        assert!(p.matches("Mozilla Firefox (x64 en-US)"));
        assert!(p.matches("mozilla firefox 120.0"));
        assert!(!p.matches("Mozilla Firefox"));
        assert!(!p.matches("Mozilla Thunderbird"));
        let exact = NamePattern::parse("7-Zip");
        assert!(exact.matches("7-zip"));
        assert!(!exact.matches("7-Zip 23.01"));
        let mid = NamePattern::parse("Microsoft Visual Studio Code*(User)");
        assert!(mid.matches("Microsoft Visual Studio Code (User)"));
        assert!(!mid.matches("Microsoft Visual Studio Code"));
        assert_eq!(NamePattern::parse("**Git*").literal_chars(), 3);
    }
}
