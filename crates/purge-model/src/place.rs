//! Place tokens: the one table of named base locations (docs/M4_PLAN.md §4.2 package 3, docs/M6_PLAN.md
//! §2.2 and "Fit with M4_PLAN").
//!
//! Two features name a location by a base and the segments below it, and must agree on what the bases
//! are:
//!
//! - **knowledge packs** (M4, `purge-kb`): a pack's templates start with a whitelisted location token
//!   (ENGINE_PLAN.md §5.9), so a pack never spells a drive, a user name or a Windows directory;
//! - **the assistant's view** (M6, `purge-model/src/agent.rs`): `RedactedPath { base: PlaceToken, .. }`
//!   replaces the start of each path or key by a token before anything leaves the PC, and a probe names
//!   its location the same way.
//!
//! So the table lives here, in the crate both depend on, once. Each token knows its spelling, whether it
//! is a directory, a registry base or a redaction marker ([`PlaceKind`]), and whether a pack may use it
//! ([`PlaceToken::in_packs`]).
//!
//! # Spelling and expansion
//!
//! The spelling ([`PlaceToken::text`]) is exactly the form `purge-guard` canonicalises: `%APPDATA%` and
//! the other directory tokens are the guard's whitelisted environment tokens (`canon::canon_path` expands
//! them from its `GuardEnv` and the scan user's profile, never from the process environment), and the
//! registry bases are key paths `canon::canon_key` reads (`HKCU` bound to the scan user). A location is
//! therefore written as `<text>\<segment>\...` and handed to the guard as it is. `%TEMP%` is the
//! exception: the guard has no such token, so a consumer that uses it expands it itself (M6 redaction
//! only; packs may not use it).
//!
//! The one other expansion is M6's [`crate::agent::RedactEnv::expand`]: the redaction matches a path
//! against each token's location to write it as the token, and a suggestion's location is written out
//! from the same values. Both use the broker's own values for the scan user, never the process
//! environment or a path from a caller, and whatever acts on such a location still goes through the
//! guard's canonicalisation.
//!
//! Spelling is exact (`%APPDATA%`, not `%AppData%`): a token is a name in a closed table, and accepting
//! variants would make two spellings of one rule.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// What a [`PlaceToken`] stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlaceKind {
    /// A directory (`%APPDATA%`).
    Dir,
    /// A registry key (`HKCU\Software`).
    Key,
    /// A marker of the redacted view that names no location (`<DRIVE:n>`, `<OTHER>`).
    Redaction,
}

/// A named base location. A closed set: adding one is a change to this table, reviewed with both of its
/// users in mind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PlaceToken {
    /// `%APPDATA%`: the scan user's roaming application data.
    AppData,
    /// `%LOCALAPPDATA%`: the scan user's local application data.
    LocalAppData,
    /// `%PROGRAMDATA%`.
    ProgramData,
    /// `%PROGRAMFILES%`: the native Program Files directory.
    ProgramFiles,
    /// `%PROGRAMFILES(X86)%`.
    ProgramFilesX86,
    /// `%COMMONPROGRAMFILES%`: `Common Files` of the native Program Files directory.
    CommonProgramFiles,
    /// `%USERPROFILE%`: the scan user's profile directory.
    UserProfile,
    /// `%TEMP%`: the scan user's temporary directory. Not a guard token (see the module docs).
    Temp,
    /// `%PUBLIC%`: the public profile (`<profiles>\Public`).
    Public,
    /// `HKCU\Software` of the scan user.
    HkcuSoftware,
    /// `HKCU\Software\Classes` of the scan user (the guard reads it as `HKU\<sid>_Classes`).
    HkcuClasses,
    /// `HKLM\SOFTWARE`, the native view.
    HklmSoftware,
    /// `HKLM\SOFTWARE\WOW6432Node`: the 32-bit view.
    HklmSoftwareWow,
    /// `HKLM\SOFTWARE\Classes`.
    HklmClasses,
    /// `<DRIVE:n>`: a drive the redacted view does not name (n counts the drives of one view).
    Drive(u8),
    /// `<OTHER>`: a location under none of the other tokens.
    Other,
}

impl PlaceToken {
    /// Every token with a fixed spelling, in table order (all but [`PlaceToken::Drive`]).
    pub const FIXED: [PlaceToken; 15] = [
        PlaceToken::AppData,
        PlaceToken::LocalAppData,
        PlaceToken::ProgramData,
        PlaceToken::ProgramFiles,
        PlaceToken::ProgramFilesX86,
        PlaceToken::CommonProgramFiles,
        PlaceToken::UserProfile,
        PlaceToken::Temp,
        PlaceToken::Public,
        PlaceToken::HkcuSoftware,
        PlaceToken::HkcuClasses,
        PlaceToken::HklmSoftware,
        PlaceToken::HklmSoftwareWow,
        PlaceToken::HklmClasses,
        PlaceToken::Other,
    ];

    /// The token's spelling: the text a location starts with.
    pub fn text(self) -> Cow<'static, str> {
        Cow::Borrowed(match self {
            PlaceToken::AppData => "%APPDATA%",
            PlaceToken::LocalAppData => "%LOCALAPPDATA%",
            PlaceToken::ProgramData => "%PROGRAMDATA%",
            PlaceToken::ProgramFiles => "%PROGRAMFILES%",
            PlaceToken::ProgramFilesX86 => "%PROGRAMFILES(X86)%",
            PlaceToken::CommonProgramFiles => "%COMMONPROGRAMFILES%",
            PlaceToken::UserProfile => "%USERPROFILE%",
            PlaceToken::Temp => "%TEMP%",
            PlaceToken::Public => "%PUBLIC%",
            PlaceToken::HkcuSoftware => r"HKCU\Software",
            PlaceToken::HkcuClasses => r"HKCU\Software\Classes",
            PlaceToken::HklmSoftware => r"HKLM\SOFTWARE",
            PlaceToken::HklmSoftwareWow => r"HKLM\SOFTWARE\WOW6432Node",
            PlaceToken::HklmClasses => r"HKLM\SOFTWARE\Classes",
            PlaceToken::Drive(n) => return Cow::Owned(format!("<DRIVE:{n}>")),
            PlaceToken::Other => "<OTHER>",
        })
    }

    /// What the token stands for.
    pub fn kind(self) -> PlaceKind {
        match self {
            PlaceToken::AppData
            | PlaceToken::LocalAppData
            | PlaceToken::ProgramData
            | PlaceToken::ProgramFiles
            | PlaceToken::ProgramFilesX86
            | PlaceToken::CommonProgramFiles
            | PlaceToken::UserProfile
            | PlaceToken::Temp
            | PlaceToken::Public => PlaceKind::Dir,
            PlaceToken::HkcuSoftware
            | PlaceToken::HkcuClasses
            | PlaceToken::HklmSoftware
            | PlaceToken::HklmSoftwareWow
            | PlaceToken::HklmClasses => PlaceKind::Key,
            PlaceToken::Drive(_) | PlaceToken::Other => PlaceKind::Redaction,
        }
    }

    /// Whether a knowledge pack may start a template with this token (ENGINE_PLAN.md §5.9 "whitelisted
    /// location tokens"): every directory and registry base the guard expands itself. Not `%TEMP%`
    /// (installer scratch belongs to `FS-TEMP`, and the guard has no such token) and no redaction
    /// marker.
    pub fn in_packs(self) -> bool {
        match self.kind() {
            PlaceKind::Dir => self != PlaceToken::Temp,
            PlaceKind::Key => true,
            PlaceKind::Redaction => false,
        }
    }

    /// Whether the scan user's identity binds the token (its expansion differs per user).
    pub fn per_user(self) -> bool {
        matches!(
            self,
            PlaceToken::AppData
                | PlaceToken::LocalAppData
                | PlaceToken::UserProfile
                | PlaceToken::Temp
                | PlaceToken::HkcuSoftware
                | PlaceToken::HkcuClasses
        )
    }

    /// Splits a location into its token and the rest below it: the longest token spelling that is the
    /// whole of `location` or is followed by `\`. The rest is returned without that separator (empty for
    /// the bare token). `None` when no token starts the location. Exact spelling only.
    pub fn split_prefix(location: &str) -> Option<(PlaceToken, &str)> {
        let mut best: Option<(PlaceToken, &str, usize)> = None;
        let candidates = PlaceToken::FIXED.into_iter().chain(drive_token(location));
        for token in candidates {
            let text = token.text();
            let Some(rest) = location.strip_prefix(text.as_ref()) else {
                continue;
            };
            let rest = if rest.is_empty() {
                rest
            } else if let Some(below) = rest.strip_prefix('\\') {
                below
            } else {
                continue;
            };
            if best.is_none_or(|(_, _, len)| text.len() > len) {
                best = Some((token, rest, text.len()));
            }
        }
        best.map(|(token, rest, _)| (token, rest))
    }
}

/// The `<DRIVE:n>` token a location starts with, if any.
fn drive_token(location: &str) -> Option<PlaceToken> {
    let digits = location.strip_prefix("<DRIVE:")?.split('>').next()?;
    let ok = !digits.is_empty()
        && digits.len() <= 3
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !(digits.len() > 1 && digits.starts_with('0'));
    if !ok {
        return None;
    }
    digits.parse().ok().map(PlaceToken::Drive)
}

impl fmt::Display for PlaceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

/// A text that is not the spelling of a [`PlaceToken`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownPlaceToken(pub String);

impl fmt::Display for UnknownPlaceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} is not a place token", self.0)
    }
}

impl std::error::Error for UnknownPlaceToken {}

impl FromStr for PlaceToken {
    type Err = UnknownPlaceToken;

    /// The token spelled exactly `s` (the whole text, nothing below it).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match PlaceToken::split_prefix(s) {
            Some((token, "")) => Ok(token),
            _ => Err(UnknownPlaceToken(s.to_owned())),
        }
    }
}

impl Serialize for PlaceToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text())
    }
}

impl<'de> Deserialize<'de> for PlaceToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// The JSON Schema `pattern` that matches the spelling of exactly the tokens in `tokens`, with
/// `<DRIVE:n>` when `drive` is set (M6: the assistant's view names its bases this way, and a probe may
/// name only some of them).
pub(crate) fn spelling_pattern(tokens: &[PlaceToken], drive: bool) -> String {
    let mut alternatives: Vec<String> = tokens
        .iter()
        .filter(|t| !matches!(t, PlaceToken::Drive(_)))
        .map(|t| {
            t.text()
                .chars()
                .map(|c| match c {
                    '\\' | '(' | ')' | '.' | '*' | '+' | '?' | '[' | ']' | '{' | '}' | '^'
                    | '$' | '|' => format!("\\{c}"),
                    c => c.to_string(),
                })
                .collect()
        })
        .collect();
    if drive {
        // 0 to 255, as the parser reads it (a `u8` without a leading zero).
        alternatives.push("<DRIVE:(?:0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])>".to_owned());
    }
    format!("^(?:{})$", alternatives.join("|"))
}

impl JsonSchema for PlaceToken {
    fn schema_name() -> Cow<'static, str> {
        "PlaceToken".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": spelling_pattern(&PlaceToken::FIXED, true),
            "maxLength": 32
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fixed_token_round_trips_through_its_spelling() {
        for token in PlaceToken::FIXED {
            assert_eq!(token.text().parse::<PlaceToken>(), Ok(token), "{token}");
            let json = serde_json::to_string(&token).unwrap();
            assert_eq!(serde_json::from_str::<PlaceToken>(&json).unwrap(), token);
        }
        for n in [0u8, 1, 9, 10, 255] {
            let token = PlaceToken::Drive(n);
            assert_eq!(token.text(), format!("<DRIVE:{n}>"));
            assert_eq!(token.text().parse::<PlaceToken>(), Ok(token));
        }
    }

    #[test]
    fn spellings_are_exact_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for token in PlaceToken::FIXED {
            assert!(seen.insert(token.text().into_owned()), "{token}");
        }
        for bad in [
            "%AppData%",
            "%appdata%",
            "%WINDIR%",
            "%SYSTEMROOT%",
            "HKCU\\SOFTWARE",
            "HKLM\\Software",
            "HKCR",
            "<DRIVE:>",
            "<DRIVE:01>",
            "<DRIVE:256>",
            "<other>",
            "",
        ] {
            assert!(bad.parse::<PlaceToken>().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_longest_token_wins_and_only_on_a_segment_boundary() {
        assert_eq!(
            PlaceToken::split_prefix(r"HKCU\Software\Classes\.txt"),
            Some((PlaceToken::HkcuClasses, ".txt"))
        );
        assert_eq!(
            PlaceToken::split_prefix(r"HKCU\Software\ClassesX\y"),
            Some((PlaceToken::HkcuSoftware, r"ClassesX\y"))
        );
        assert_eq!(
            PlaceToken::split_prefix(r"HKLM\SOFTWARE\WOW6432Node\Vendor"),
            Some((PlaceToken::HklmSoftwareWow, "Vendor"))
        );
        assert_eq!(
            PlaceToken::split_prefix("%APPDATA%"),
            Some((PlaceToken::AppData, ""))
        );
        assert_eq!(PlaceToken::split_prefix("%APPDATA%x"), None);
        assert_eq!(PlaceToken::split_prefix(r"C:\Users"), None);
        assert_eq!(
            PlaceToken::split_prefix(r"<DRIVE:2>\Games"),
            Some((PlaceToken::Drive(2), "Games"))
        );
    }

    #[test]
    fn packs_use_the_guard_tokens_only() {
        let allowed: Vec<_> = PlaceToken::FIXED
            .into_iter()
            .filter(|t| t.in_packs())
            .collect();
        assert_eq!(allowed.len(), 13);
        assert!(!PlaceToken::Temp.in_packs());
        assert!(!PlaceToken::Other.in_packs());
        assert!(!PlaceToken::Drive(0).in_packs());
        assert_eq!(PlaceToken::Drive(3).kind(), PlaceKind::Redaction);
    }

    #[test]
    fn the_schema_pattern_spells_every_token_and_nothing_else() {
        let schema = serde_json::to_value(schemars::schema_for!(PlaceToken)).unwrap();
        let pattern = schema["pattern"].as_str().unwrap();
        assert!(pattern.contains(r"HKCU\\Software\\Classes"), "{pattern}");
        assert!(pattern.contains(r"%PROGRAMFILES\(X86\)%"), "{pattern}");
        assert!(pattern.contains("<DRIVE:"), "{pattern}");
        for token in PlaceToken::FIXED {
            assert!(token.text().chars().count() <= 32, "{token}");
        }
    }
}
