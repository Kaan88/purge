//! Location templates (ENGINE_PLAN.md §5.9): a whitelisted place token, then segments that are literal
//! text, the four placeholders `{guid} {sid} {ver} {install_hash}`, and at most one `*`.
//!
//! ```text
//! %LOCALAPPDATA%\Mozilla\updates\{install_hash}
//! HKCU\Software\Notepad++
//! %APPDATA%\Code - Insiders\*\Cache
//! ```
//!
//! [`Template::parse`] checks the form only: a known token at the start, well-formed segments, no empty
//! or relative segment. Whether the token is allowed in a pack, how many wildcards there are and where,
//! and what the template may resolve to are the lint's rules (`crate::lint`), so that a rejected pack
//! names every problem it has rather than the first one parsing met.
//!
//! A placeholder is replaced only by a value of its own shape ([`Placeholder::accepts`]); a wildcard
//! matches one or more characters inside one segment, never a separator. Both rules are what make the
//! lint's deny check over a template stand for every path the template can expand to.

use std::fmt;

use purge_guard::prefix;
use purge_model::{PlaceKind, PlaceToken};

/// The longest template accepted, in characters.
pub const MAX_TEMPLATE_CHARS: usize = 260;
/// The most segments below the token.
pub const MAX_SEGMENTS: usize = 12;
/// The longest segment, in characters.
pub const MAX_SEGMENT_CHARS: usize = 128;

/// A value a template takes from the fingerprint of the app it is applied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Placeholder {
    /// `{guid}`: a braced GUID, `{8-4-4-4-12}` hex digits (a product or package code).
    Guid,
    /// `{sid}`: a SID, `S-1-` then numbers separated by `-`.
    Sid,
    /// `{ver}`: a version, one to four numbers separated by `.`.
    Ver,
    /// `{install_hash}`: 16 hex digits (Mozilla's install-path hash).
    InstallHash,
}

impl Placeholder {
    /// Every placeholder.
    pub const ALL: [Placeholder; 4] = [
        Placeholder::Guid,
        Placeholder::Sid,
        Placeholder::Ver,
        Placeholder::InstallHash,
    ];

    /// The name between the braces.
    pub fn name(self) -> &'static str {
        match self {
            Placeholder::Guid => "guid",
            Placeholder::Sid => "sid",
            Placeholder::Ver => "ver",
            Placeholder::InstallHash => "install_hash",
        }
    }

    fn from_name(name: &str) -> Option<Placeholder> {
        Placeholder::ALL.into_iter().find(|p| p.name() == name)
    }

    /// Whether `value` has this placeholder's shape. A value of any other shape is never substituted:
    /// the shapes contain no separator, no wildcard, no dot segment and nothing a deny rule spells, so a
    /// template's deny check holds for every value it can take.
    pub fn accepts(self, value: &str) -> bool {
        let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
        let numbers = |s: &str, sep: char, min: usize, max: usize| {
            let parts: Vec<&str> = s.split(sep).collect();
            (min..=max).contains(&parts.len())
                && parts
                    .iter()
                    .all(|p| (1..=10).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
        };
        match self {
            Placeholder::Guid => value
                .strip_prefix('{')
                .and_then(|v| v.strip_suffix('}'))
                .is_some_and(|inner| {
                    let parts: Vec<&str> = inner.split('-').collect();
                    parts.len() == 5 && parts.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| hex(p, n))
                }),
            Placeholder::Sid => value
                .strip_prefix("S-1-")
                .is_some_and(|tail| value.len() <= 184 && numbers(tail, '-', 1, 15)),
            Placeholder::Ver => numbers(value, '.', 1, 4),
            Placeholder::InstallHash => hex(value, 16),
        }
    }

    /// A value of this placeholder's shape, for checks that need one.
    pub fn sample(self) -> &'static str {
        match self {
            Placeholder::Guid => "{8A69D345-D564-463C-AFF1-A69D9E530F96}",
            Placeholder::Sid => "S-1-5-21-1004336348-1177238915-682003330-1001",
            Placeholder::Ver => "1.2.3",
            Placeholder::InstallHash => "308046B0AF4A39CB",
        }
    }
}

/// One piece of a segment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Part {
    /// Literal text.
    Lit(String),
    /// A placeholder.
    Ph(Placeholder),
    /// `*`: one or more characters of this segment.
    Star,
}

/// One segment of a template: its parts, in order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Segment {
    parts: Vec<Part>,
}

impl Segment {
    /// The parts of the segment.
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// Whether the segment has a `*`.
    pub fn is_wildcard(&self) -> bool {
        self.parts.iter().any(|p| matches!(p, Part::Star))
    }

    /// The segment's literal text when it has neither placeholder nor wildcard.
    pub fn literal(&self) -> Option<&str> {
        match self.parts.as_slice() {
            [Part::Lit(text)] => Some(text),
            _ => None,
        }
    }

    /// Whether a wildcard segment's pattern matches `name` (case-insensitive), with the placeholders
    /// taken from `values`. A segment without a wildcard matches its own expansion only.
    pub fn matches(&self, name: &str, values: &Values) -> bool {
        let Ok(parts) = self.resolved(values) else {
            return false;
        };
        glob_match(&parts, &name.to_lowercase())
    }

    /// Whether this segment can match `name` (case-insensitive) for any valid placeholder values
    /// and any wildcard expansion (one or more characters per `*`). Literal segments match
    /// themselves case-insensitively. Matches under both [`purge_guard::prefix::fold`] and
    /// [`str::to_lowercase`] so conflict checks are at least as broad as runtime
    /// [`Segment::matches`].
    pub fn matches_any(&self, name: &str) -> bool {
        if name.is_ascii() {
            self.matches_any_folded(&name.to_ascii_lowercase(), None)
        } else {
            self.matches_any_folded(&prefix::fold(name), None)
        }
    }

    /// Like [`Segment::matches_any`] when `folded_name` is already folded with
    /// [`purge_guard::prefix::fold`]. When `sid_placeholder` is `Some(token)` (such as the
    /// baseline's `<sid>`), `{sid}` also matches that placeholder token. Matches under both
    /// `prefix::fold` and `to_lowercase()` (the runtime folding of [`Segment::matches`]).
    pub fn matches_any_folded(&self, folded_name: &str, sid_placeholder: Option<&str>) -> bool {
        if let Some(lit) = self.literal() {
            if lit.is_ascii() && folded_name.is_ascii() {
                return lit.eq_ignore_ascii_case(folded_name);
            }
            return prefix::fold(lit) == folded_name
                || lit.to_lowercase() == folded_name.to_lowercase();
        }
        if loose_parts(&self.parts, folded_name, sid_placeholder, FoldMode::Prefix) {
            return true;
        }
        // On pure ASCII, `prefix::fold` and `to_lowercase()` are identical.
        if folded_name.is_ascii()
            && self
                .parts
                .iter()
                .all(|p| !matches!(p, Part::Lit(lit) if !lit.is_ascii()))
        {
            return false;
        }
        let lowered = folded_name.to_lowercase();
        loose_parts(&self.parts, &lowered, sid_placeholder, FoldMode::Lowercase)
    }

    /// The parts with every placeholder replaced: literals (lowercased) and `None` for the star.
    fn resolved(&self, values: &Values) -> Result<Vec<Option<String>>, ExpandError> {
        self.parts
            .iter()
            .map(|part| match part {
                Part::Lit(text) => Ok(Some(text.to_lowercase())),
                Part::Ph(p) => values.get(*p).map(|v| Some(v.to_lowercase())),
                Part::Star => Ok(None),
            })
            .collect()
    }

    fn expand(&self, values: &Values, star: Option<&str>) -> Result<String, ExpandError> {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Lit(text) => out.push_str(text),
                Part::Ph(p) => out.push_str(values.get(*p)?),
                Part::Star => out.push_str(star.ok_or(ExpandError::NoWildcardValue)?),
            }
        }
        Ok(out)
    }
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for part in &self.parts {
            match part {
                Part::Lit(text) => f.write_str(text)?,
                Part::Ph(p) => write!(f, "{{{}}}", p.name())?,
                Part::Star => f.write_str("*")?,
            }
        }
        Ok(())
    }
}

/// `*`-only glob over lowercased text: `None` matches one or more characters.
fn glob_match(parts: &[Option<String>], name: &str) -> bool {
    match parts.split_first() {
        None => name.is_empty(),
        Some((Some(lit), rest)) => name
            .strip_prefix(lit.as_str())
            .is_some_and(|tail| glob_match(rest, tail)),
        Some((None, rest)) => name
            .char_indices()
            .skip(1)
            .map(|(i, _)| i)
            .chain(std::iter::once(name.len()))
            .filter(|&i| i > 0)
            .any(|i| glob_match(rest, &name[i..])),
    }
}

#[derive(Clone, Copy)]
enum FoldMode {
    Prefix,
    Lowercase,
}

/// Loose segment match over folded text: `*` takes one or more characters, a placeholder any text
/// of its shape (and `sid_placeholder` for `{sid}` when given).
fn loose_parts(parts: &[Part], name: &str, sid_placeholder: Option<&str>, mode: FoldMode) -> bool {
    match parts.split_first() {
        None => name.is_empty(),
        Some((Part::Lit(lit), rest)) => {
            if lit.is_ascii() {
                name.get(..lit.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(lit))
                    && loose_parts(rest, &name[lit.len()..], sid_placeholder, mode)
            } else {
                let folded_lit = match mode {
                    FoldMode::Prefix => prefix::fold(lit),
                    FoldMode::Lowercase => lit.to_lowercase(),
                };
                name.strip_prefix(folded_lit.as_str())
                    .is_some_and(|tail| loose_parts(rest, tail, sid_placeholder, mode))
            }
        }
        Some((Part::Star, [])) => !name.is_empty(),
        Some((Part::Ph(p), [])) => placeholder_accepts_folded(*p, name, sid_placeholder),
        Some((part, rest)) => name.char_indices().map(|(i, c)| i + c.len_utf8()).any(|i| {
            let taken = &name[..i];
            let fits = match part {
                Part::Star => true,
                Part::Ph(p) => placeholder_accepts_folded(*p, taken, sid_placeholder),
                Part::Lit(_) => false,
            };
            fits && loose_parts(rest, &name[i..], sid_placeholder, mode)
        }),
    }
}

/// [`Placeholder::accepts`] over folded (lower-case) text.
fn placeholder_accepts_folded(p: Placeholder, folded: &str, sid_placeholder: Option<&str>) -> bool {
    match p {
        Placeholder::Sid => {
            sid_placeholder.is_some_and(|sp| folded == sp)
                || p.accepts(folded)
                || folded
                    .strip_prefix("s-1-")
                    .is_some_and(|tail| p.accepts(&format!("S-1-{tail}")))
        }
        Placeholder::Guid | Placeholder::Ver | Placeholder::InstallHash => p.accepts(folded),
    }
}

/// The values placeholders take when a template is expanded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Values {
    guid: Option<String>,
    sid: Option<String>,
    ver: Option<String>,
    install_hash: Option<String>,
}

impl Values {
    /// No value: a template with a placeholder does not expand.
    pub fn none() -> Values {
        Values::default()
    }

    /// Sets a placeholder's value; refused (and nothing set) when the value does not have the
    /// placeholder's shape.
    pub fn set(&mut self, placeholder: Placeholder, value: &str) -> Result<(), ExpandError> {
        if !placeholder.accepts(value) {
            return Err(ExpandError::BadValue(placeholder));
        }
        *self.slot(placeholder) = Some(value.to_owned());
        Ok(())
    }

    /// Every placeholder set to its [`Placeholder::sample`].
    pub fn samples() -> Values {
        let mut values = Values::none();
        for p in Placeholder::ALL {
            *values.slot(p) = Some(p.sample().to_owned());
        }
        values
    }

    fn slot(&mut self, placeholder: Placeholder) -> &mut Option<String> {
        match placeholder {
            Placeholder::Guid => &mut self.guid,
            Placeholder::Sid => &mut self.sid,
            Placeholder::Ver => &mut self.ver,
            Placeholder::InstallHash => &mut self.install_hash,
        }
    }

    fn get(&self, placeholder: Placeholder) -> Result<&str, ExpandError> {
        match placeholder {
            Placeholder::Guid => &self.guid,
            Placeholder::Sid => &self.sid,
            Placeholder::Ver => &self.ver,
            Placeholder::InstallHash => &self.install_hash,
        }
        .as_deref()
        .ok_or(ExpandError::NoValue(placeholder))
    }
}

/// Why a template did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    /// Longer than [`MAX_TEMPLATE_CHARS`].
    #[error("longer than {MAX_TEMPLATE_CHARS} characters")]
    TooLong,
    /// No place token starts it (the text up to the first `\` is given).
    #[error("{0:?} is not a place token")]
    UnknownToken(String),
    /// The bare token, with nothing below it.
    #[error("names a place token itself")]
    BareToken,
    /// More than [`MAX_SEGMENTS`] segments.
    #[error("more than {MAX_SEGMENTS} segments")]
    TooDeep,
    /// An empty segment (`\\`, or a trailing `\`).
    #[error("has an empty segment")]
    EmptySegment,
    /// A segment longer than [`MAX_SEGMENT_CHARS`].
    #[error("segment {0:?} is longer than {MAX_SEGMENT_CHARS} characters")]
    SegmentTooLong(String),
    /// A segment that is `.` or `..` or ends in a dot or a space.
    #[error("segment {0:?} is relative or ends in a dot or a space")]
    DotSegment(String),
    /// A character no location may hold: a control character, `/`, `:`, `<`, `>`, `"`, `|`, `?`, `%`.
    #[error("segment {0:?} holds a character no location may hold")]
    BadChar(String),
    /// A `{name}` that is not one of the four placeholders, or an unbalanced brace. A literal braced
    /// GUID (`{8A69D345-...}`) is literal text, not a placeholder.
    #[error("segment {0:?} has an unknown placeholder or an unbalanced brace")]
    BadPlaceholder(String),
    /// Two `*` in one segment, or a `*` next to a placeholder (its extent would be ambiguous).
    #[error("segment {0:?} has more than one wildcard, or one beside a placeholder")]
    BadWildcard(String),
    /// A segment shaped like an 8.3 short name (`PROGRA~1`): it aliases a long name the lint cannot see.
    #[error("segment {0:?} looks like an 8.3 short name")]
    ShortName(String),
}

/// Why a template did not expand.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExpandError {
    /// A placeholder has no value.
    #[error("no value for {{{}}}", .0.name())]
    NoValue(Placeholder),
    /// A value does not have its placeholder's shape.
    #[error("value for {{{}}} does not have its shape", .0.name())]
    BadValue(Placeholder),
    /// The template has a wildcard and no name was given for it.
    #[error("no name for the wildcard")]
    NoWildcardValue,
    /// The name given for the wildcard does not match it, or is not one segment.
    #[error("{0:?} does not match the wildcard segment")]
    WildcardMismatch(String),
}

/// A parsed location template.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Template {
    base: PlaceToken,
    segments: Vec<Segment>,
}

impl Template {
    /// Parses a template (see the module docs). Any token of the table is accepted here; the lint
    /// rejects those packs may not use.
    pub fn parse(text: &str) -> Result<Template, TemplateError> {
        if text.chars().count() > MAX_TEMPLATE_CHARS {
            return Err(TemplateError::TooLong);
        }
        let (base, rest) = PlaceToken::split_prefix(text).ok_or_else(|| {
            TemplateError::UnknownToken(text.split('\\').next().unwrap_or(text).to_owned())
        })?;
        if rest.is_empty() {
            return Err(TemplateError::BareToken);
        }
        let raw: Vec<&str> = rest.split('\\').collect();
        if raw.len() > MAX_SEGMENTS {
            return Err(TemplateError::TooDeep);
        }
        let segments = raw
            .into_iter()
            .map(parse_segment)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Template { base, segments })
    }

    /// The place token the template starts with.
    pub fn base(&self) -> PlaceToken {
        self.base
    }

    /// Whether the template names a directory or file (otherwise a registry key).
    pub fn is_path(&self) -> bool {
        self.base.kind() == PlaceKind::Dir
    }

    /// The segments below the token.
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// The 1-based depths below the token of the wildcard segments.
    pub fn wildcard_depths(&self) -> Vec<usize> {
        self.segments
            .iter()
            .enumerate()
            .filter(|(_, s)| s.is_wildcard())
            .map(|(i, _)| i + 1)
            .collect()
    }

    /// The placeholders the template uses.
    pub fn placeholders(&self) -> impl Iterator<Item = Placeholder> + '_ {
        self.segments.iter().flat_map(|s| {
            s.parts.iter().filter_map(|p| match p {
                Part::Ph(p) => Some(*p),
                _ => None,
            })
        })
    }

    /// The location with every placeholder replaced from `values` and the wildcard (if any) by
    /// `star`, spelled `<token>\<segment>...` as the guard canonicalises it. `star` must match the
    /// wildcard segment and be a single segment.
    pub fn expand(&self, values: &Values, star: Option<&str>) -> Result<String, ExpandError> {
        let mut out = self.base.text().into_owned();
        for segment in &self.segments {
            if segment.is_wildcard() {
                let name = star.ok_or(ExpandError::NoWildcardValue)?;
                if name.contains(['\\', '/']) || !segment.matches(name, values) {
                    return Err(ExpandError::WildcardMismatch(name.to_owned()));
                }
                out.push('\\');
                out.push_str(name);
            } else {
                out.push('\\');
                out.push_str(&segment.expand(values, star)?);
            }
        }
        Ok(out)
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.base.text())?;
        for segment in &self.segments {
            write!(f, "\\{segment}")?;
        }
        Ok(())
    }
}

fn parse_segment(raw: &str) -> Result<Segment, TemplateError> {
    let owned = || raw.to_owned();
    if raw.is_empty() {
        return Err(TemplateError::EmptySegment);
    }
    if raw.chars().count() > MAX_SEGMENT_CHARS {
        return Err(TemplateError::SegmentTooLong(owned()));
    }
    if raw.chars().all(|c| c == '.') || raw.ends_with('.') || raw.ends_with(' ') {
        return Err(TemplateError::DotSegment(owned()));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | ':' | '<' | '>' | '"' | '|' | '?' | '%'))
    {
        return Err(TemplateError::BadChar(owned()));
    }
    if looks_like_short_name(raw) {
        return Err(TemplateError::ShortName(owned()));
    }
    let mut parts: Vec<Part> = Vec::new();
    let mut lit = String::new();
    let mut rest = raw;
    while let Some(c) = rest.chars().next() {
        match c {
            '{' => {
                let close = rest
                    .find('}')
                    .ok_or_else(|| TemplateError::BadPlaceholder(owned()))?;
                let inner = &rest[1..close];
                let whole = &rest[..=close];
                if let Some(p) = Placeholder::from_name(inner) {
                    if !lit.is_empty() {
                        parts.push(Part::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(Part::Ph(p));
                } else if Placeholder::Guid.accepts(whole) {
                    lit.push_str(whole);
                } else {
                    return Err(TemplateError::BadPlaceholder(owned()));
                }
                rest = &rest[close + 1..];
            }
            '}' => return Err(TemplateError::BadPlaceholder(owned())),
            '*' => {
                if !lit.is_empty() {
                    parts.push(Part::Lit(std::mem::take(&mut lit)));
                }
                parts.push(Part::Star);
                rest = &rest[1..];
            }
            _ => {
                lit.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    if !lit.is_empty() {
        parts.push(Part::Lit(lit));
    }
    let stars = parts.iter().filter(|p| matches!(p, Part::Star)).count();
    let star_beside_placeholder = parts.windows(2).any(|w| {
        matches!(
            (&w[0], &w[1]),
            (Part::Star, Part::Ph(_)) | (Part::Ph(_), Part::Star)
        )
    });
    if stars > 1 || star_beside_placeholder {
        return Err(TemplateError::BadWildcard(owned()));
    }
    Ok(Segment { parts })
}

/// The guard's 8.3 shape (`purge_guard::canon`): a base of at most 8 characters ending in
/// `~<digits>`, an extension of at most 3, no spaces.
fn looks_like_short_name(segment: &str) -> bool {
    let (base, ext) = segment.rsplit_once('.').unwrap_or((segment, ""));
    if base.chars().count() > 8 || ext.chars().count() > 3 || segment.contains(' ') {
        return false;
    }
    let Some((head, digits)) = base.rsplit_once('~') else {
        return false;
    };
    !head.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(text: &str) -> Template {
        Template::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn templates_round_trip_through_display() {
        for text in [
            r"%LOCALAPPDATA%\Mozilla\updates\{install_hash}",
            r"HKCU\Software\Notepad++",
            r"%APPDATA%\Code - Insiders\*\Cache",
            r"HKLM\SOFTWARE\Classes\CLSID\{8A69D345-D564-463C-AFF1-A69D9E530F96}",
            r"%PROGRAMFILES%\Python{ver}",
            r"%APPDATA%\Vendor\App*",
        ] {
            assert_eq!(t(text).to_string(), text);
        }
        assert_eq!(
            t(r"HKLM\SOFTWARE\Classes\CLSID\{8A69D345-D564-463C-AFF1-A69D9E530F96}").segments()[1]
                .literal(),
            Some("{8A69D345-D564-463C-AFF1-A69D9E530F96}")
        );
    }

    #[test]
    fn malformed_templates_are_refused() {
        use TemplateError::*;
        type Want = fn(&TemplateError) -> bool;
        let cases: &[(&str, Want)] = &[
            (r"C:\Users\x", |e| matches!(e, UnknownToken(_))),
            (r"%WINDIR%\Temp", |e| matches!(e, UnknownToken(_))),
            (r"%AppData%\x", |e| matches!(e, UnknownToken(_))),
            ("%APPDATA%", |e| matches!(e, BareToken)),
            (r"%APPDATA%\", |e| matches!(e, BareToken)),
            (r"%APPDATA%\a\\b", |e| matches!(e, EmptySegment)),
            (r"%APPDATA%\..\x", |e| matches!(e, DotSegment(_))),
            (r"%APPDATA%\x.", |e| matches!(e, DotSegment(_))),
            (r"%APPDATA%\x ", |e| matches!(e, DotSegment(_))),
            (r"%APPDATA%\a:b", |e| matches!(e, BadChar(_))),
            (r"%APPDATA%\a/b", |e| matches!(e, BadChar(_))),
            (r"%APPDATA%\a?", |e| matches!(e, BadChar(_))),
            (r"%APPDATA%\%TEMP%", |e| matches!(e, BadChar(_))),
            (r"%APPDATA%\{user}", |e| matches!(e, BadPlaceholder(_))),
            (r"%APPDATA%\{ver", |e| matches!(e, BadPlaceholder(_))),
            (r"%APPDATA%\ver}", |e| matches!(e, BadPlaceholder(_))),
            (r"%APPDATA%\a\*x*", |e| matches!(e, BadWildcard(_))),
            (r"%APPDATA%\a\*{ver}", |e| matches!(e, BadWildcard(_))),
            (r"%APPDATA%\PROGRA~1", |e| matches!(e, ShortName(_))),
        ];
        for (text, want) in cases {
            let err = Template::parse(text).expect_err(text);
            assert!(want(&err), "{text}: {err:?}");
        }
        let deep = format!("%APPDATA%{}", r"\a".repeat(MAX_SEGMENTS + 1));
        assert_eq!(Template::parse(&deep), Err(TemplateError::TooDeep));
        let long = format!(r"%APPDATA%\{}", "a".repeat(MAX_TEMPLATE_CHARS));
        assert_eq!(Template::parse(&long), Err(TemplateError::TooLong));
    }

    #[test]
    fn placeholders_take_only_values_of_their_shape() {
        for p in Placeholder::ALL {
            assert!(p.accepts(p.sample()), "{p:?}");
        }
        for (p, bad) in [
            (Placeholder::Guid, "8A69D345-D564-463C-AFF1-A69D9E530F96"),
            (Placeholder::Guid, r"{..\..\x}"),
            (Placeholder::Sid, "S-1-"),
            (Placeholder::Sid, r"S-1-5\..\x"),
            (Placeholder::Ver, "1.2.3.4.5"),
            (Placeholder::Ver, ".."),
            (Placeholder::Ver, "1..2"),
            (Placeholder::Ver, "Protect"),
            (Placeholder::InstallHash, "308046B0AF4A39C"),
            (Placeholder::InstallHash, "308046B0AF4A39CG"),
        ] {
            assert!(!p.accepts(bad), "{p:?} {bad}");
            assert_eq!(
                Values::none().set(p, bad),
                Err(ExpandError::BadValue(p)),
                "{p:?} {bad}"
            );
        }
    }

    #[test]
    fn expansion_fills_placeholders_and_checks_the_wildcard() {
        let tpl = t(r"%LOCALAPPDATA%\Mozilla\updates\{install_hash}");
        assert_eq!(
            tpl.expand(&Values::none(), None),
            Err(ExpandError::NoValue(Placeholder::InstallHash))
        );
        assert_eq!(
            tpl.expand(&Values::samples(), None).unwrap(),
            r"%LOCALAPPDATA%\Mozilla\updates\308046B0AF4A39CB"
        );
        let star = t(r"%APPDATA%\Vendor\App*\Cache");
        assert_eq!(star.wildcard_depths(), vec![2]);
        assert_eq!(
            star.expand(&Values::none(), Some("AppOne")).unwrap(),
            r"%APPDATA%\Vendor\AppOne\Cache"
        );
        for bad in ["App", "Other", r"App\..\x", "App/x"] {
            assert_eq!(
                star.expand(&Values::none(), Some(bad)),
                Err(ExpandError::WildcardMismatch(bad.to_owned())),
                "{bad}"
            );
        }
        assert_eq!(
            star.expand(&Values::none(), None),
            Err(ExpandError::NoWildcardValue)
        );
    }

    #[test]
    fn a_wildcard_matches_one_or_more_characters_case_insensitively() {
        let seg = |s: &str| parse_segment(s).unwrap();
        let none = Values::none();
        assert!(seg("*").matches("a", &none));
        assert!(!seg("*").matches("", &none));
        assert!(seg("Code*").matches("code - insiders", &none));
        assert!(!seg("Code*").matches("Code", &none));
        assert!(seg("*.log").matches("Setup.LOG", &none));
        assert!(seg("a*b").matches("aXXb", &none));
        assert!(!seg("a*b").matches("ab", &none));
        assert!(seg("Été*").matches("étéx", &none));
    }

    #[test]
    fn matches_any_handles_literals_wildcards_and_placeholders() {
        let seg = |s: &str| parse_segment(s).unwrap();
        assert!(seg("Notepad++").matches_any("notepad++"));
        assert!(!seg("Notepad++").matches_any("notepad"));
        assert!(seg("Code*").matches_any("code - insiders"));
        assert!(!seg("Code*").matches_any("code"));
        assert!(seg("{install_hash}").matches_any("308046b0af4a39cb"));
        assert!(!seg("{install_hash}").matches_any("not-a-hash"));
        assert!(seg("{guid}").matches_any("{042d2b7d-308b-4032-a569-466a8e0de728}"));
        assert!(!seg("{guid}").matches_any("Protect"));
        assert!(seg("{sid}").matches_any("s-1-5-21-1-2-3-1001"));
        assert!(seg("{sid}").matches_any_folded("<sid>", Some("<sid>")));
        assert!(!seg("{sid}").matches_any_folded("<sid>", None));
        assert!(seg("Python{ver}").matches_any("python3.12.7"));
        assert!(!seg("Python{ver}").matches_any("python3x"));
        // U+212A (Kelvin sign) folds to 'k' under runtime `Segment::matches` (`to_lowercase()`),
        // while `prefix::fold` leaves it unfolded. `matches_any` / `matches_any_folded` match both.
        assert!(seg(".\u{212A}ub*").matches_any(".kube"));
        assert!(seg("\u{212A}ey*").matches_any_folded("keys", None));
        assert!(seg("\u{212A}eys").matches_any_folded("keys", None));
        assert!(seg("\u{212A}eys").matches_any_folded("\u{212A}eys", None));
        assert!(seg("key*").matches_any_folded("\u{212A}eys", None));
    }
}
