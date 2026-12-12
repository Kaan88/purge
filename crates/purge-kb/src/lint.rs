//! The pack lint (ENGINE_PLAN.md §5.9, docs/M4_PLAN.md §4.2 package 3, invariants I2 and I6).
//!
//! [`lint`] rejects a pack when:
//!
//! 1. a raising template (`leftovers`, `parent_if_empty`) or a `file_assoc` prefix resolves into a deny
//!    rule ([`LintError::DenyListed`]) or a secrets store ([`LintError::SecretsStore`]: the guard's
//!    `fs.secrets` and `fs.dotfiles` rules), or names a structural value container as a key;
//! 2. a template has more than one wildcard segment, or a wildcard above depth 2 (the first segment
//!    below the token). A wildcard that can match a name some deny rule protects at any depth
//!    (`steamapps`) is refused by rule 1, so a bare trailing `*` never passes: a pack names its
//!    folders by a glob with literal text (`Code*`) or puts the `*` above a named leaf (`*\Cache`);
//! 3. a template starts with a token packs may not use (`purge_model::PlaceToken::in_packs`; an unknown
//!    token fails to parse and is reported the same way);
//! 4. a `leftovers` rule names one of the [`BLOCKED_DOTFILES`];
//! 5. the document has a field the format does not know ([`crate::Pack::from_json`]);
//!
//! and for the plain form of a pack: a bad id, version, title or name, an empty `match`, a `max_weight`
//! above [`crate::MAX_PACK_WEIGHT`], a list longer than [`crate::pack::MAX_RULES`].
//!
//! # How a template is checked against the deny list
//!
//! The guard decides, never this crate: each template is expanded into concrete locations and each is
//! given to `DenyList::root_rejection` (a path: deny rules and the places no app root may be, such as a
//! user-content folder) or `DenyList::check` plus `containers::check` (a key or a value), with the
//! profile of the list's `GuardEnv` as the scan user. A template without a variable part expands once.
//! A placeholder or a wildcard can take many values, so each variable segment is tried with:
//!
//! - its sample expansion (placeholders at [`Placeholder::sample`], the wildcard as `x`);
//! - every **probe** it can match: each literal segment of every deny rule and value container (a rule
//!   segment with a `*` gives its text with the `*` dropped and with it as `x`), the segments of the
//!   `GuardEnv`'s directories, and the blocked dotfiles;
//!
//! in every combination over the template's variable segments.
//!
//! A deny rule names its location by those literals, so a template that could reach a denied location
//! through a wildcard or a placeholder reaches it through one of the probes. Placeholders only take
//! values of their own shape (hex digits, numbers, a braced GUID), so a probe is tried at a placeholder
//! only when it has that shape: a deny rule naming a CLSID catches `CLSID\{guid}`. The property test in
//! `tests/fuzz.rs` holds the lint to this: no template it accepts expands to a location the guard
//! refuses.
//!
//! Protective rules (`protect`, `user_data`) are not checked against the deny list: they can only lower
//! or block, and a protective rule inside a denied location is redundant, not dangerous. They must still
//! be well-formed templates of whitelisted tokens with at most one wildcard.

use std::collections::BTreeSet;
use std::fmt;

use purge_guard::canon::{canon_key, canon_path};
use purge_guard::containers;
use purge_guard::deny::{DenyList, Exemptions};
use purge_model::{PlaceKind, PlaceToken, Target};

use crate::pack::{MAX_ID_CHARS, MAX_NAME_CHARS, MAX_PACK_WEIGHT, MAX_RULES, NamePattern, Pack};
use crate::template::{Part, Placeholder, Segment, Template, TemplateError};

/// The dotfiles of a profile that hold keys and tokens (the guard's `fs.dotfiles` rules, and M4's
/// `FS-DOTFILES` list): no `leftovers` rule may name one, at any depth, by its name or by a wildcard
/// with literal text that matches it (`.s*h`, `.*`). A bare `*` names nothing; where a dotfile is a
/// secrets store (the profile's root) the deny check refuses it.
pub const BLOCKED_DOTFILES: [&str; 11] = [
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".gitconfig",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".netrc",
];

/// The guard rules that protect secrets stores.
const SECRETS_RULES: [&str; 2] = ["fs.secrets", "fs.dotfiles"];

/// ProgID names that are Windows' own namespaces: a `file_assoc` prefix may not be one, the start of
/// one, or start with one.
const RESERVED_PROGIDS: [&str; 22] = [
    "clsid",
    "interface",
    "typelib",
    "appid",
    "applications",
    "systemfileassociations",
    "directory",
    "drive",
    "folder",
    "allfilesystemobjects",
    "installer",
    "mime",
    "wow6432node",
    "unknown",
    "exefile",
    "lnkfile",
    "batfile",
    "cmdfile",
    "microsoft.",
    "windows.",
    "appx",
    "local settings",
];

/// Where in a pack a problem is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    name: &'static str,
    index: Option<usize>,
}

impl Field {
    /// The document itself.
    pub fn root() -> Field {
        Field {
            name: "pack",
            index: None,
        }
    }

    /// A top-level field.
    pub fn named(name: &'static str) -> Field {
        Field { name, index: None }
    }

    /// An entry of a list field.
    pub fn at(name: &'static str, index: usize) -> Field {
        Field {
            name,
            index: Some(index),
        }
    }

    /// The field's name.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The entry's index, for a list.
    pub fn index(&self) -> Option<usize> {
        self.index
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.index {
            Some(i) => write!(f, "{}[{i}]", self.name),
            None => f.write_str(self.name),
        }
    }
}

/// Why a pack was rejected. Each names the field it is in.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LintError {
    /// Not JSON, or not of the pack's shape (a missing field, a wrong type).
    #[error("{field}: {message}")]
    Format {
        /// Where.
        field: Field,
        /// The parser's message.
        message: String,
    },
    /// A field the format does not know.
    #[error("{field}: unknown field {name:?}")]
    UnknownField {
        /// The object it is in.
        field: Field,
        /// The field's name.
        name: String,
    },
    /// A template that does not parse.
    #[error("{field}: template {template:?} {error}")]
    Template {
        /// Where.
        field: Field,
        /// The template as written.
        template: String,
        /// Why.
        error: TemplateError,
    },
    /// A template that starts with a token packs may not use.
    #[error("{field}: {template:?} starts with {token}, which packs may not use")]
    TokenNotAllowed {
        /// Where.
        field: Field,
        /// The template.
        template: String,
        /// The token.
        token: PlaceToken,
    },
    /// More than one wildcard segment.
    #[error("{field}: {template:?} has more than one wildcard segment")]
    TooManyWildcards {
        /// Where.
        field: Field,
        /// The template.
        template: String,
    },
    /// A wildcard in the first segment below the token.
    #[error(
        "{field}: {template:?} has a wildcard at depth {depth}; the first is allowed at depth 2"
    )]
    WildcardTooHigh {
        /// Where.
        field: Field,
        /// The template.
        template: String,
        /// The wildcard segment's depth below the token.
        depth: usize,
    },
    /// A raising rule resolves into a deny rule.
    #[error("{field}: {template:?} resolves into the deny rule {rule} (at {location})")]
    DenyListed {
        /// Where.
        field: Field,
        /// The template.
        template: String,
        /// The guard's rule name.
        rule: String,
        /// The expansion the guard refused.
        location: String,
    },
    /// A raising rule resolves into a secrets store.
    #[error("{field}: {template:?} resolves into a secrets store ({rule}, at {location})")]
    SecretsStore {
        /// Where.
        field: Field,
        /// The template.
        template: String,
        /// The guard's rule name.
        rule: String,
        /// The expansion the guard refused.
        location: String,
    },
    /// A raising rule names a structural value container as a key.
    #[error("{field}: {template:?} names the value container {location} as a key")]
    StructuralContainer {
        /// Where.
        field: Field,
        /// The template.
        template: String,
        /// The container.
        location: String,
    },
    /// A `leftovers` rule names a blocked dotfile.
    #[error("{field}: {template:?} names the blocked dotfile {name}")]
    BlockedDotfile {
        /// Where.
        field: Field,
        /// The template.
        template: String,
        /// The dotfile.
        name: &'static str,
    },
    /// A `leftovers` rule gives a value name for a directory, or a value name that is not one.
    #[error("{field}: {why}")]
    BadValue {
        /// Where.
        field: Field,
        /// Why.
        why: &'static str,
    },
    /// The id is not 2 to 48 characters of `[a-z0-9-]` starting with a letter or digit.
    #[error("id {0:?} is not 2 to {MAX_ID_CHARS} characters of a-z, 0-9 and -")]
    BadId(String),
    /// The version is 0.
    #[error("version must be 1 or more")]
    BadVersion,
    /// A name, title, alias, publisher or signer that is empty, too long or holds a control character.
    #[error(
        "{field}: {text:?} is empty, longer than {MAX_NAME_CHARS} characters or holds a control character"
    )]
    BadText {
        /// Where.
        field: Field,
        /// The text.
        text: String,
    },
    /// `match` is empty.
    #[error("match: needs at least one rule")]
    EmptyMatch,
    /// An `arp_name` or vendor alias that names too little.
    #[error(
        "{field}: {pattern:?} has fewer than {} literal characters",
        NamePattern::MIN_LITERAL_CHARS
    )]
    WeakPattern {
        /// Where.
        field: Field,
        /// The pattern.
        pattern: String,
    },
    /// `max_weight` is 0 or above [`MAX_PACK_WEIGHT`].
    #[error("max_weight {0} is not 1 to {MAX_PACK_WEIGHT}: a pack only suggests")]
    MaxWeight(u8),
    /// A list with more than [`MAX_RULES`] entries.
    #[error("{0}: more than {MAX_RULES} rules")]
    TooManyRules(Field),
    /// A `file_assoc` prefix that is malformed or a Windows namespace.
    #[error("{field}: ProgID prefix {prefix:?} {why}")]
    BadProgId {
        /// Where.
        field: Field,
        /// The prefix.
        prefix: String,
        /// Why.
        why: &'static str,
    },
    /// The deny list given to the lint cannot be used (it denies everything, or has no profile).
    #[error("the deny list cannot be used: {0}")]
    DenyListUnusable(String),
}

/// Parses and lints a pack document: every problem of [`Pack::from_json`] and of [`lint`].
pub fn lint_json(text: &str, deny: &DenyList) -> Result<Pack, Vec<LintError>> {
    let pack = Pack::from_json(text)?;
    let errors = lint(&pack, deny);
    if errors.is_empty() {
        Ok(pack)
    } else {
        Err(errors)
    }
}

/// Lints a parsed pack against `deny` (see the module docs). Empty means the pack passes.
pub fn lint(pack: &Pack, deny: &DenyList) -> Vec<LintError> {
    let mut errors = Vec::new();
    plain_form(pack, &mut errors);

    let checker = match Checker::new(deny) {
        Ok(c) => Some(c),
        Err(e) => {
            errors.push(e);
            None
        }
    };

    for (i, rule) in pack.leftovers.iter().enumerate() {
        let field = Field::at("leftovers", i);
        let shape_ok = template_form(&rule.at, &field, &mut errors);
        blocked_dotfile(&rule.at, &field, &mut errors);
        let value = match (&rule.value, rule.at.is_path()) {
            (Some(_), true) => {
                errors.push(LintError::BadValue {
                    field: field.clone(),
                    why: "a directory has no values",
                });
                continue;
            }
            (Some(name), false) if !value_name_ok(name) => {
                errors.push(LintError::BadValue {
                    field: field.clone(),
                    why: "a value name must be 1 to 255 characters, with no control character or *",
                });
                continue;
            }
            (value, _) => value.as_deref(),
        };
        if let (true, Some(checker)) = (shape_ok, &checker) {
            checker.raising(&rule.at, value, &field, &mut errors);
        }
    }
    for (i, template) in pack.parent_if_empty.iter().enumerate() {
        let field = Field::at("parent_if_empty", i);
        if let (true, Some(checker)) = (template_form(template, &field, &mut errors), &checker) {
            checker.raising(template, None, &field, &mut errors);
        }
    }
    for (name, list) in [("protect", &pack.protect), ("user_data", &pack.user_data)] {
        for (i, template) in list.iter().enumerate() {
            template_form(template, &Field::at(name, i), &mut errors);
        }
    }
    for (i, assoc) in pack.file_assoc.iter().enumerate() {
        let field = Field::at("file_assoc", i);
        if let (true, Some(checker)) = (
            progid_form(&assoc.progid_prefix, &field, &mut errors),
            &checker,
        ) {
            checker.progid(&assoc.progid_prefix, &field, &mut errors);
        }
    }
    errors
}

fn text_ok(text: &str) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= MAX_NAME_CHARS
        && !text.chars().any(char::is_control)
}

fn value_name_ok(name: &str) -> bool {
    (1..=255).contains(&name.chars().count()) && !name.chars().any(|c| c.is_control() || c == '*')
}

fn plain_form(pack: &Pack, errors: &mut Vec<LintError>) {
    let id_ok = (2..=MAX_ID_CHARS).contains(&pack.id.len())
        && pack
            .id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !pack.id.starts_with('-')
        && !pack.id.ends_with('-');
    if !id_ok {
        errors.push(LintError::BadId(pack.id.clone()));
    }
    if pack.version == 0 {
        errors.push(LintError::BadVersion);
    }
    let mut text = |field: Field, t: &str| {
        if !text_ok(t) {
            errors.push(LintError::BadText {
                field,
                text: t.to_owned(),
            });
        }
    };
    text(Field::named("title"), &pack.title);
    for (i, rule) in pack.r#match.iter().enumerate() {
        text(Field::at("match", i), &rule.program);
        for p in rule.publisher.iter().chain(&rule.signer) {
            text(Field::at("match", i), p);
        }
    }
    for (i, alias) in pack.vendor_aliases.iter().enumerate() {
        text(Field::at("vendor_aliases", i), alias);
    }
    if pack.r#match.is_empty() {
        errors.push(LintError::EmptyMatch);
    }
    for (i, rule) in pack.r#match.iter().enumerate() {
        if rule.arp_name.literal_chars() < NamePattern::MIN_LITERAL_CHARS {
            errors.push(LintError::WeakPattern {
                field: Field::at("match", i),
                pattern: rule.arp_name.text().to_owned(),
            });
        }
    }
    for (i, alias) in pack.vendor_aliases.iter().enumerate() {
        if alias.contains('*') || alias.trim().chars().count() < NamePattern::MIN_LITERAL_CHARS {
            errors.push(LintError::WeakPattern {
                field: Field::at("vendor_aliases", i),
                pattern: alias.clone(),
            });
        }
    }
    if !(1..=MAX_PACK_WEIGHT).contains(&pack.max_weight) {
        errors.push(LintError::MaxWeight(pack.max_weight));
    }
    let lengths = [
        ("match", pack.r#match.len()),
        ("vendor_aliases", pack.vendor_aliases.len()),
        ("leftovers", pack.leftovers.len()),
        ("parent_if_empty", pack.parent_if_empty.len()),
        ("protect", pack.protect.len()),
        ("user_data", pack.user_data.len()),
        ("file_assoc", pack.file_assoc.len()),
    ];
    for (name, len) in lengths {
        if len > MAX_RULES {
            errors.push(LintError::TooManyRules(Field::named(name)));
        }
    }
}

/// The token and wildcard rules every template obeys. True when the template may be expanded.
fn template_form(template: &Template, field: &Field, errors: &mut Vec<LintError>) -> bool {
    let before = errors.len();
    let text = || template.to_string();
    if !template.base().in_packs() {
        errors.push(LintError::TokenNotAllowed {
            field: field.clone(),
            template: text(),
            token: template.base(),
        });
    }
    let depths = template.wildcard_depths();
    if depths.len() > 1 {
        errors.push(LintError::TooManyWildcards {
            field: field.clone(),
            template: text(),
        });
    }
    if let Some(&depth) = depths.iter().find(|&&d| d < 2) {
        errors.push(LintError::WildcardTooHigh {
            field: field.clone(),
            template: text(),
            depth,
        });
    }
    errors.len() == before
}

fn blocked_dotfile(template: &Template, field: &Field, errors: &mut Vec<LintError>) {
    for segment in template.segments() {
        let hit = BLOCKED_DOTFILES.into_iter().find(|name| {
            segment
                .literal()
                .is_some_and(|lit| lit.eq_ignore_ascii_case(name))
                || (spells_something(segment) && matches_loose(segment, name))
        });
        if let Some(name) = hit {
            errors.push(LintError::BlockedDotfile {
                field: field.clone(),
                template: template.to_string(),
                name,
            });
            return;
        }
    }
}

/// Whether a variable segment has literal text: `.s*h` and `.*` spell part of a name, a bare `*` or
/// `{ver}` does not. A bare `*` matches a dotfile as it matches everything; it names none.
fn spells_something(segment: &Segment) -> bool {
    segment.parts().iter().any(|p| matches!(p, Part::Lit(_)))
}

fn progid_form(prefix: &str, field: &Field, errors: &mut Vec<LintError>) -> bool {
    let bad = |why| LintError::BadProgId {
        field: field.clone(),
        prefix: prefix.to_owned(),
        why,
    };
    let folded = prefix.to_lowercase();
    let why = if prefix.chars().count() < NamePattern::MIN_LITERAL_CHARS
        || prefix.chars().count() > MAX_NAME_CHARS
    {
        Some("is shorter than 3 or longer than 128 characters")
    } else if prefix.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\\' | '/' | '*' | '?' | '%' | '{' | '}' | ':' | '<' | '>' | '"' | '|'
            )
    }) || prefix.trim() != prefix
    {
        Some("holds a separator, a wildcard, a brace, a control character or outer spaces")
    } else if prefix.starts_with('.') {
        Some("is a file extension, not a ProgID")
    } else if RESERVED_PROGIDS
        .iter()
        .any(|r| r.starts_with(folded.as_str()) || folded.starts_with(r))
    {
        Some("is, starts or begins with a Windows namespace")
    } else {
        None
    };
    match why {
        Some(why) => {
            errors.push(bad(why));
            false
        }
        None => true,
    }
}

/// A wildcard or placeholder segment matching `name` loosely: the star takes one or more characters,
/// a placeholder any text of its shape. Case-insensitive. A literal segment never matches here.
fn matches_loose(segment: &Segment, name: &str) -> bool {
    let variable = segment.parts().iter().any(|p| !matches!(p, Part::Lit(_)));
    variable && loose(segment.parts(), &name.to_lowercase())
}

fn loose(parts: &[Part], name: &str) -> bool {
    match parts.split_first() {
        None => name.is_empty(),
        Some((Part::Lit(lit), rest)) => name
            .strip_prefix(lit.to_lowercase().as_str())
            .is_some_and(|tail| loose(rest, tail)),
        Some((part, rest)) => name.char_indices().map(|(i, c)| i + c.len_utf8()).any(|i| {
            let taken = &name[..i];
            let fits = match part {
                Part::Star => true,
                Part::Ph(p) => accepts_folded(*p, taken),
                Part::Lit(_) => false,
            };
            fits && loose(rest, &name[i..])
        }),
    }
}

/// [`Placeholder::accepts`] over lowercased text (hex digits may be either case).
fn accepts_folded(p: Placeholder, folded: &str) -> bool {
    p.accepts(folded) || p.accepts(&folded.to_uppercase())
}

/// The deny list, its scan user and the probes, built once per lint.
struct Checker<'a> {
    deny: &'a DenyList,
    sid: String,
    probes: Vec<String>,
}

impl<'a> Checker<'a> {
    fn new(deny: &'a DenyList) -> Result<Checker<'a>, LintError> {
        if let Some(why) = deny.invalid() {
            return Err(LintError::DenyListUnusable(why.to_owned()));
        }
        let env = deny.env();
        let sid = env
            .profiles
            .first()
            .map(|p| p.sid.clone())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| LintError::DenyListUnusable("its GuardEnv has no profile".into()))?;
        Ok(Checker {
            deny,
            sid,
            probes: probes(deny),
        })
    }

    /// The deny check of a raising template (and, for a key, optionally one value).
    fn raising(
        &self,
        template: &Template,
        value: Option<&str>,
        field: &Field,
        errors: &mut Vec<LintError>,
    ) {
        for location in self.expansions(template) {
            if let Some(error) = self.refusal(template, &location, value, field) {
                errors.push(error);
                return;
            }
        }
    }

    /// Every location a template is checked at: each variable segment takes its sample expansion and
    /// every probe it matches, in every combination (a template has at most one wildcard, and a
    /// placeholder matches few probes, so the product stays small).
    fn expansions(&self, template: &Template) -> Vec<String> {
        let choices: Vec<Vec<String>> = template
            .segments()
            .iter()
            .map(|segment| {
                let mut options = vec![sample_expansion(segment)];
                if segment.literal().is_none() {
                    options.extend(
                        self.probes
                            .iter()
                            .filter(|probe| matches_loose(segment, probe))
                            .cloned(),
                    );
                }
                options
            })
            .collect();
        let mut out = vec![template.base().text().into_owned()];
        for options in &choices {
            out = out
                .iter()
                .flat_map(|prefix| options.iter().map(move |o| format!(r"{prefix}\{o}")))
                .collect();
        }
        out
    }

    fn refusal(
        &self,
        template: &Template,
        location: &str,
        value: Option<&str>,
        field: &Field,
    ) -> Option<LintError> {
        let env = self.deny.env();
        let sid = Some(self.sid.as_str());
        let denied = |rule: String| {
            let kind = if SECRETS_RULES.contains(&rule.as_str()) {
                LintError::SecretsStore {
                    field: field.clone(),
                    template: template.to_string(),
                    rule,
                    location: location.to_owned(),
                }
            } else {
                LintError::DenyListed {
                    field: field.clone(),
                    template: template.to_string(),
                    rule,
                    location: location.to_owned(),
                }
            };
            Some(kind)
        };
        match template.base().kind() {
            PlaceKind::Dir => {
                let canon = match canon_path(location, env, sid) {
                    Ok(c) => c,
                    Err(e) => return denied(format!("canon.{}", e.code())),
                };
                if canon.needs_long_name {
                    return denied("canon.short-name".into());
                }
                self.deny.root_rejection(&canon.path, true).and_then(denied)
            }
            PlaceKind::Key => {
                let key = match canon_key(location, None, env, sid) {
                    Ok(k) => k.key_path(),
                    Err(e) => return denied(format!("canon.{}", e.code())),
                };
                let target = match value {
                    Some(name) => Target::RegValue {
                        path: key.clone(),
                        name: name.to_owned(),
                    },
                    None => Target::RegKey { path: key.clone() },
                };
                let ex = Exemptions {
                    long_names_resolved: true,
                    ..Exemptions::default()
                };
                if let Some(rule) = self.deny.denying_rule(&target, &ex) {
                    return denied(rule);
                }
                containers::check(&target, env).map(|_| LintError::StructuralContainer {
                    field: field.clone(),
                    template: template.to_string(),
                    location: key,
                })
            }
            PlaceKind::Redaction => denied("kb.token".into()),
        }
    }

    /// A ProgID prefix is checked as the keys `<Classes>\<prefix>` and `<Classes>\<prefix>x` and
    /// `<Classes>\<probe>` for each probe that starts with the prefix, under both Classes roots.
    fn progid(&self, prefix: &str, field: &Field, errors: &mut Vec<LintError>) {
        let folded = prefix.to_lowercase();
        let mut names = vec![prefix.to_owned(), format!("{prefix}x")];
        names.extend(
            self.probes
                .iter()
                .filter(|p| p.to_lowercase().starts_with(&folded))
                .cloned(),
        );
        for root in [PlaceToken::HklmClasses, PlaceToken::HkcuClasses] {
            for name in &names {
                let text = format!("{}\\{name}", root.text());
                let Ok(template) = Template::parse(&text) else {
                    // The bare prefix may end in a dot (`VSCode.`) and so not be a key name by
                    // itself; every ProgID it starts is longer, and `<prefix>x` must be one.
                    if name == prefix {
                        continue;
                    }
                    errors.push(LintError::BadProgId {
                        field: field.clone(),
                        prefix: prefix.to_owned(),
                        why: "does not start a valid key name",
                    });
                    return;
                };
                if let Some(error) = self.refusal(&template, &text, None, field) {
                    errors.push(error);
                    return;
                }
            }
        }
    }
}

/// A segment with its placeholders at their samples and the wildcard as `x`.
fn sample_expansion(segment: &Segment) -> String {
    segment
        .parts()
        .iter()
        .map(|p| match p {
            Part::Lit(text) => text.clone(),
            Part::Ph(p) => p.sample().to_owned(),
            Part::Star => "x".to_owned(),
        })
        .collect()
}

/// The probe names (see the module docs).
fn probes(deny: &DenyList) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut add = |s: &str| {
        let s = s.trim();
        if s.is_empty() || s.contains([':', '%', '?']) {
            return;
        }
        if seen.insert(s.to_lowercase()) {
            out.push(s.to_owned());
        }
    };
    let mut from_pattern = |pattern: &str| {
        for segment in pattern.split('\\') {
            if segment.contains('*') {
                let dropped = segment.replace('*', "");
                if !dropped.is_empty() {
                    add(&dropped);
                }
                if segment != "*" {
                    add(&segment.replace('*', "x"));
                }
            } else {
                add(segment);
            }
        }
    };
    for rule in deny.rules() {
        from_pattern(rule.pattern());
    }
    for pattern in containers::all_value_containers() {
        from_pattern(pattern);
    }
    let env = deny.env();
    let mut dirs: Vec<&str> = vec![
        &env.windir,
        &env.program_files,
        &env.program_data,
        &env.profiles_dir,
    ];
    dirs.extend(env.program_files_x86.as_deref());
    for p in &env.profiles {
        dirs.extend([p.root.as_str(), &p.appdata, &p.local_appdata]);
        dirs.extend(p.known_folders.iter().map(String::as_str));
        dirs.extend(p.user_content_folders.iter().map(String::as_str));
    }
    dirs.extend(env.sync_roots.iter().map(String::as_str));
    dirs.extend(env.protected_dirs.iter().map(String::as_str));
    dirs.extend(env.purge_dirs.iter().map(String::as_str));
    dirs.extend(env.other_app_roots.iter().map(|o| o.path.as_str()));
    for dir in dirs {
        from_pattern(dir);
    }
    for name in BLOCKED_DOTFILES {
        add(name);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loose_matching_respects_placeholder_shapes() {
        let seg = |s: &str| {
            Template::parse(&format!(r"%APPDATA%\v\{s}"))
                .unwrap()
                .segments()[1]
                .clone()
        };
        assert!(matches_loose(
            &seg("{guid}"),
            "{042d2b7d-308b-4032-a569-466a8e0de728}"
        ));
        assert!(!matches_loose(&seg("{guid}"), "Protect"));
        assert!(matches_loose(&seg("ControlSet{ver}"), "ControlSet001"));
        assert!(!matches_loose(&seg("ControlSet{ver}"), "ControlSetX"));
        assert!(matches_loose(&seg(".*"), ".ssh"));
        assert!(!matches_loose(&seg("plain"), "plain"));
    }
}
