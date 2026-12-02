//! The cleaning of the agent view (docs/M6_PLAN.md §1.3): the one place that knows the scan user's
//! folders, every profile of the PC and the computer's name, and turns places and names into what may
//! leave the PC.
//!
//! # Places
//!
//! A path or key is matched, segment by segment and without regard to case, against the spellings of
//! every [`PlaceToken`] for this [`RedactEnv`] ([`RedactEnv::expand`], plus the token's own spelling and,
//! for registry tokens, the long hive names); the longest match wins and becomes the base. A path under
//! none of them on the system drive is `<OTHER>` with the segments after the drive; on another drive
//! `<DRIVE:n>` (n counts the drives of one view, from 1); a UNC path is `<OTHER>` with its server shown
//! as [`HOST_MARK`]; a key under none of them is `<OTHER>` with every segment from the hive on.
//!
//! # Segments and names
//!
//! Every segment, and every other string from the machine (value names, list entries, service and
//! program names), is cleaned (hidden characters become U+FFFD) and scrubbed:
//!
//! - **user**: it becomes [`USER_MARK`] when it holds a *user word*: the profile folder name of every
//!   profile of the PC (and its part before the first `.`), and every name the broker knows for each
//!   profile's account (account and full names, and their words of three or more letters). "Holds" is
//!   tested on the folded text (lower case, letters and digits only, so `Kaan.K`, `KAAN_K` and `kaan k`
//!   are one spelling): a word of three or more characters anywhere in it; a shorter word only as a
//!   whole run of letters and digits; and a short name (`KAANKA~1`) whose stem of three or more
//!   characters starts a word;
//! - **host**: [`HOST_MARK`] when it holds the computer's name (or the first label of its DNS name),
//!   by the same test;
//! - **e-mail**: [`EMAIL_MARK`] when it holds `local@domain.tld`;
//! - **SID**: every `S-1-…` in it becomes `<SID:n>` (n counts the SIDs of one view, from 1).
//!
//! The scrubbed text is then cut to [`MAX_UNTRUSTED_CHARS`]. A string that holds a path (`C:\…`,
//! `\\server\…`) has the path redacted as a place and the text around it scrubbed piece by piece.
//!
//! Over-redaction is the accepted cost: a user called "Al" leaves `Calendar` alone (a short word must
//! be a whole run) but a user called "Mozilla" would hide every Mozilla folder. The [`RedactMap`] that
//! maps `<DRIVE:n>`, `<SID:n>` and view ids back stays with the broker; it has no `Serialize` and its
//! `Debug` prints counts only.

use std::fmt;

use super::{
    EMAIL_MARK, HOST_MARK, MAX_PLACE_SEGMENTS, MAX_UNTRUSTED_CHARS, RedactedPath, USER_MARK,
    UntrustedString, ViewId, is_hidden_char,
};
use crate::{CandidateId, PlaceKind, PlaceToken};

/// The most drives and volumes one map numbers (`<DRIVE:1>` to `<DRIVE:255>`, the place pattern's
/// range). Past them a drive or volume is `<OTHER>` and is not registered (review N1 of the re-check:
/// scanned data can name any number of volumes).
pub const MAX_DRIVES: usize = 255;

/// How deep a name may hold a path whose segments hold a path again ([`Redactor::name`]). A path's
/// segments hold no separator, so below the first level only a drive (`D:`) can start one; at this
/// depth a name is scrubbed without looking for paths, which bounds the recursion path, name, text,
/// path whatever the input.
const MAX_NAME_DEPTH: u8 = 4;

/// The scan user's own folders and identity, as the broker reads them for the scan (the impersonated
/// user's, as the scans use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactUser {
    /// The user's SID.
    pub sid: String,
    /// `%USERPROFILE%`.
    pub profile: String,
    /// `%APPDATA%`.
    pub appdata: String,
    /// `%LOCALAPPDATA%`.
    pub local_appdata: String,
    /// `%TEMP%`, when it is not `%LOCALAPPDATA%\Temp`.
    pub temp: Option<String>,
}

/// One profile of the PC (the whole profile list, the scan user's included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactProfile {
    /// The account's SID.
    pub sid: String,
    /// The profile directory; its last segment is the profile folder name.
    pub root: String,
    /// The account's names, as far as the broker knows them (account name, full name).
    pub names: Vec<String>,
}

/// What the cleaning knows about the machine: the bases its tokens stand for, and the words that must
/// not leave it. Built by the broker from the same values as its `GuardEnv`, for the scan user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactEnv {
    /// `%SystemDrive%`, e.g. `C:`.
    pub system_drive: String,
    /// The native Program Files directory.
    pub program_files: String,
    /// `%ProgramFiles(x86)%`, when the system has one.
    pub program_files_x86: Option<String>,
    /// `%CommonProgramFiles%`, when it is not `<program files>\Common Files`.
    pub common_program_files: Option<String>,
    /// `%ProgramData%`.
    pub program_data: String,
    /// `%PUBLIC%`, when it is not `<profiles>\Public`.
    pub public: Option<String>,
    /// The directory holding the profiles, e.g. `C:\Users`.
    pub profiles_dir: String,
    /// The scan user.
    pub user: RedactUser,
    /// Every profile of the PC, loaded or not.
    pub profiles: Vec<RedactProfile>,
    /// The computer's names (NetBIOS and DNS).
    pub computer_names: Vec<String>,
}

impl RedactEnv {
    /// A typical single-user layout on drive `C:`, matching `purge_guard::GuardEnv::sample` (user
    /// `tester`, computer `PURGE-TEST`). For tests and fixtures.
    pub fn sample() -> Self {
        let sid = "S-1-5-21-1004336348-1177238915-682003330-1001".to_owned();
        Self {
            system_drive: "C:".into(),
            program_files: r"C:\Program Files".into(),
            program_files_x86: Some(r"C:\Program Files (x86)".into()),
            common_program_files: None,
            program_data: r"C:\ProgramData".into(),
            public: None,
            profiles_dir: r"C:\Users".into(),
            user: RedactUser {
                sid: sid.clone(),
                profile: r"C:\Users\tester".into(),
                appdata: r"C:\Users\tester\AppData\Roaming".into(),
                local_appdata: r"C:\Users\tester\AppData\Local".into(),
                temp: None,
            },
            profiles: vec![RedactProfile {
                sid,
                root: r"C:\Users\tester".into(),
                names: vec!["tester".into()],
            }],
            computer_names: vec!["PURGE-TEST".into()],
        }
    }

    /// The real location a token stands for in this environment: a directory for a directory token,
    /// a canonical key path (`HKU\<sid>\Software`, `HKU\<sid>_Classes`, `HKLM\SOFTWARE\…`) for a
    /// registry token, `None` for `<OTHER>`, `<DRIVE:n>` (see [`RedactMap::drive`]) and a directory
    /// the system does not have.
    pub fn expand(&self, token: PlaceToken) -> Option<String> {
        let trim = |s: &str| s.trim_end_matches('\\').to_owned();
        let sid = &self.user.sid;
        Some(match token {
            PlaceToken::AppData => trim(&self.user.appdata),
            PlaceToken::LocalAppData => trim(&self.user.local_appdata),
            PlaceToken::ProgramData => trim(&self.program_data),
            PlaceToken::ProgramFiles => trim(&self.program_files),
            PlaceToken::ProgramFilesX86 => trim(self.program_files_x86.as_deref()?),
            PlaceToken::CommonProgramFiles => match &self.common_program_files {
                Some(dir) => trim(dir),
                None => format!(r"{}\Common Files", trim(&self.program_files)),
            },
            PlaceToken::UserProfile => trim(&self.user.profile),
            PlaceToken::Temp => match &self.user.temp {
                Some(dir) => trim(dir),
                None => format!(r"{}\Temp", trim(&self.user.local_appdata)),
            },
            PlaceToken::Public => match &self.public {
                Some(dir) => trim(dir),
                None => format!(r"{}\Public", trim(&self.profiles_dir)),
            },
            PlaceToken::HkcuSoftware => format!(r"HKU\{sid}\Software"),
            PlaceToken::HkcuClasses => format!(r"HKU\{sid}_Classes"),
            PlaceToken::HklmSoftware => r"HKLM\SOFTWARE".to_owned(),
            PlaceToken::HklmSoftwareWow => r"HKLM\SOFTWARE\WOW6432Node".to_owned(),
            PlaceToken::HklmClasses => r"HKLM\SOFTWARE\Classes".to_owned(),
            PlaceToken::Drive(_) | PlaceToken::Other => return None,
        })
    }

    /// Every spelling a place may start with for `token` in this environment, as case-folded segments
    /// ([`fold_case`]).
    fn spellings(&self, token: PlaceToken) -> Vec<Vec<String>> {
        let mut out: Vec<String> = Vec::new();
        out.extend(self.expand(token));
        out.push(token.text().into_owned());
        let sid = &self.user.sid;
        match token {
            PlaceToken::HkcuSoftware => {
                out.push(r"HKEY_CURRENT_USER\Software".into());
                out.push(format!(r"HKEY_USERS\{sid}\Software"));
                out.push(format!(r"\REGISTRY\USER\{sid}\Software"));
            }
            PlaceToken::HkcuClasses => {
                out.push(format!(r"HKU\{sid}\Software\Classes"));
                out.push(format!(r"HKEY_USERS\{sid}_Classes"));
                out.push(format!(r"HKEY_USERS\{sid}\Software\Classes"));
                out.push(r"HKEY_CURRENT_USER\Software\Classes".into());
                out.push(format!(r"\REGISTRY\USER\{sid}_Classes"));
                out.push(format!(r"\REGISTRY\USER\{sid}\Software\Classes"));
            }
            PlaceToken::HklmSoftware => {
                out.push(r"HKEY_LOCAL_MACHINE\SOFTWARE".into());
                out.push(r"\REGISTRY\MACHINE\SOFTWARE".into());
            }
            PlaceToken::HklmSoftwareWow => {
                out.push(r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node".into());
                out.push(r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node".into());
            }
            PlaceToken::HklmClasses => {
                out.push(r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes".into());
                out.push(r"\REGISTRY\MACHINE\SOFTWARE\Classes".into());
            }
            _ => {}
        }
        out.iter()
            .map(|s| {
                s.split(['\\', '/'])
                    .filter(|seg| !seg.is_empty())
                    .map(fold_case)
                    .collect::<Vec<_>>()
            })
            .filter(|segs| !segs.is_empty())
            .collect()
    }
}

/// The table that maps the view's placeholders and ids back to the machine's values. It stays with the
/// broker: it has no `Serialize`, and its `Debug` prints counts only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RedactMap {
    drives: Vec<String>,
    sids: Vec<String>,
    ids: Vec<CandidateId>,
}

impl fmt::Debug for RedactMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactMap")
            .field("drives", &self.drives.len())
            .field("sids", &self.sids.len())
            .field("ids", &self.ids.len())
            .finish()
    }
}

impl RedactMap {
    /// The drive (`D:`) or volume (`VOLUME{…}`, upper-cased as it was numbered) that `<DRIVE:n>`
    /// stands for. At most [`MAX_DRIVES`] are numbered; past them a drive or volume is `<OTHER>`.
    pub fn drive(&self, n: u8) -> Option<&str> {
        self.drives
            .get(usize::from(n).checked_sub(1)?)
            .map(String::as_str)
    }

    /// The SID that `<SID:n>` stands for.
    pub fn sid(&self, n: u32) -> Option<&str> {
        let index = usize::try_from(n).ok()?.checked_sub(1)?;
        self.sids.get(index).map(String::as_str)
    }

    /// The candidate a view id stands for.
    pub fn candidate(&self, id: ViewId) -> Option<&CandidateId> {
        self.ids.get(id.index())
    }

    /// The view id of a candidate, when the view lists it.
    pub fn view_id(&self, candidate: &CandidateId) -> Option<ViewId> {
        let index = self.ids.iter().position(|c| c == candidate)?;
        ViewId::new(u16::try_from(index + 1).ok()?)
    }

    /// The candidates of the view, in view-id order (`i1` first).
    pub fn candidates(&self) -> &[CandidateId] {
        &self.ids
    }

    /// Gives the next view id to `candidate`.
    pub(crate) fn push_id(&mut self, candidate: CandidateId) -> Option<ViewId> {
        let id = ViewId::new(u16::try_from(self.ids.len() + 1).ok()?)?;
        self.ids.push(candidate);
        Some(id)
    }

    /// The number of a drive (`d:`, any case) or volume, given on first sight; `None` once
    /// [`MAX_DRIVES`] are numbered (nothing more is registered then).
    fn drive_number(&mut self, drive: &str) -> Option<u8> {
        let drive = drive.to_ascii_uppercase();
        let index = match self.drives.iter().position(|d| *d == drive) {
            Some(i) => i,
            None if self.drives.len() >= MAX_DRIVES => return None,
            None => {
                self.drives.push(drive);
                self.drives.len() - 1
            }
        };
        u8::try_from(index + 1).ok()
    }

    /// The number of a SID, given on first sight.
    fn sid_number(&mut self, sid: &str) -> usize {
        match self.sids.iter().position(|s| s == sid) {
            Some(i) => i + 1,
            None => {
                self.sids.push(sid.to_owned());
                self.sids.len()
            }
        }
    }
}

/// `text` with every hidden character ([`super::is_hidden_char`]: control, direction and zero-width
/// characters) removed and cut to `max_chars` characters; `true` when it was cut. For the assistant's
/// own words in its pane (split the lines first to keep them) and for any other text shown as data.
pub fn plain_text(text: &str, max_chars: usize) -> (String, bool) {
    let mut out = String::new();
    for (count, c) in text.chars().filter(|c| !is_hidden_char(*c)).enumerate() {
        if count == max_chars {
            return (out, true);
        }
        out.push(c);
    }
    (out, false)
}

/// Hidden characters replaced by U+FFFD, so a tampered name stays visibly tampered.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if is_hidden_char(c) { '\u{FFFD}' } else { c })
        .collect()
}

/// A segment's case-folded form, for comparing it with a base: each character upper-cased and then
/// lower-cased (review S1: lower case alone keeps `IŞIK` and `Işık` apart, as it does `ı` and `I`,
/// while Windows, which compares upper-cased names, holds them for one folder).
fn fold_case(text: &str) -> String {
    text.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

/// The base letters of U+0100 to U+017F (Latin Extended-A), one per character; `Ĳ ĳ Œ œ` are
/// [`push_base`]'s own.
const LATIN_A: &[u8; 128] = b"aaaaaaccccccccddddeeeeeeeeeegggggggghhhhiiiiiiiiiiiijjkkkllllllllllnnnnnnnnnoooooooorrrrrrssssssssttttttuuuuuuuuuuuuwwyyyzzzzzzs";

/// Pushes the base letters of `c`, lower case: a Latin letter with a mark loses it (`é`, `Ş`, `ı` and
/// `İ` give `e`, `s`, `i`, `i`), `ß` gives `ss`, `æ` `ae`; any other character is upper-cased and then
/// lower-cased (`Σ` and `ς` give `σ`).
fn push_base(out: &mut String, c: char) {
    let latin1 = match c {
        'À'..='Å' | 'à'..='å' => Some("a"),
        'Æ' | 'æ' => Some("ae"),
        'Ç' | 'ç' => Some("c"),
        'È'..='Ë' | 'è'..='ë' => Some("e"),
        'Ì'..='Ï' | 'ì'..='ï' => Some("i"),
        'Ð' | 'ð' => Some("d"),
        'Ñ' | 'ñ' => Some("n"),
        'Ò'..='Ö' | 'Ø' | 'ò'..='ö' | 'ø' => Some("o"),
        'Ù'..='Ü' | 'ù'..='ü' => Some("u"),
        'Ý' | 'ý' | 'ÿ' => Some("y"),
        'Þ' | 'þ' => Some("th"),
        'ß' => Some("ss"),
        '\u{132}' | '\u{133}' => Some("ij"),
        '\u{152}' | '\u{153}' => Some("oe"),
        _ => None,
    };
    if let Some(base) = latin1 {
        out.push_str(base);
        return;
    }
    let code = u32::from(c);
    if let Some(b) = code
        .checked_sub(0x100)
        .and_then(|i| usize::try_from(i).ok())
        .and_then(|i| LATIN_A.get(i))
    {
        out.push(char::from(*b));
        return;
    }
    out.extend(c.to_uppercase().flat_map(char::to_lowercase));
}

/// A word's folded form: base letters ([`push_base`]), letters and digits only, so `Kaan.K`,
/// `KAAN_K`, `kaan k`, `José` and `Jose` with a combining accent are one spelling.
fn fold(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().filter(|c| c.is_alphanumeric()) {
        push_base(&mut out, c);
    }
    out.retain(char::is_alphanumeric);
    out
}

/// A text cut to [`MAX_UNTRUSTED_CHARS`].
fn cut(text: String) -> UntrustedString {
    if text.chars().count() <= MAX_UNTRUSTED_CHARS {
        return UntrustedString {
            text,
            truncated: false,
        };
    }
    UntrustedString {
        text: text.chars().take(MAX_UNTRUSTED_CHARS).collect(),
        truncated: true,
    }
}

/// A folded word that must not leave the PC.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Word(String);

impl Word {
    fn long(&self) -> bool {
        self.0.chars().count() >= 3
    }
}

/// Adds the folded form of `text` to `out` (once, when not empty).
fn push_word(out: &mut Vec<Word>, text: &str) {
    let word = Word(fold(text));
    if !word.0.is_empty() && !out.contains(&word) {
        out.push(word);
    }
}

/// The last segment of a directory path.
fn leaf(path: &str) -> &str {
    path.trim_end_matches(['\\', '/'])
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
}

/// Whether `text` holds an e-mail address: `local@domain.tld`, the local part of `A-Z a-z 0-9 . _ % + -`,
/// the domain of letters, digits, `.` and `-` with a top-level label of two or more letters. A
/// URL-encoded `%40` counts as `@` (review S5: `zeynep.arslan%40example.org`).
fn has_email(text: &str) -> bool {
    let decoded;
    let text = if text.contains("%40") {
        decoded = text.replace("%40", "@");
        decoded.as_str()
    } else {
        text
    };
    for (at, _) in text.match_indices('@') {
        let local = text[..at]
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
            .count();
        let domain: String = text[at + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            .collect();
        let domain = domain.trim_end_matches(['.', '-']);
        let tld_ok = domain.rsplit_once('.').is_some_and(|(head, tld)| {
            !head.is_empty() && tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
        });
        if local > 0 && tld_ok {
            return true;
        }
    }
    false
}

/// Whether `text` starts with `prefix`, without regard to ASCII case.
fn starts_with_ci(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Whether `b` starts with a drive (`D:`): a letter and a colon followed by the end, a separator or a
/// letter or digit (`D:`, `D:\x`, `D:/x`, the drive-relative `D:foo`).
fn drive_at(b: &[u8]) -> bool {
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b.get(2)
            .is_none_or(|c| matches!(c, b'\\' | b'/') || c.is_ascii_alphanumeric())
}

/// The cleaning of one view: the environment, the words, the bases, and the map it fills.
pub(crate) struct Redactor<'a> {
    env: &'a RedactEnv,
    map: RedactMap,
    users: Vec<Word>,
    hosts: Vec<Word>,
    /// The SIDs of every profile of the PC, the longest first.
    sids: Vec<String>,
    /// The profiles directory, as case-folded segments.
    profiles_dir: Vec<String>,
    dir_bases: Vec<(PlaceToken, Vec<String>)>,
    key_bases: Vec<(PlaceToken, Vec<String>)>,
    /// How many [`Redactor::name`] calls are under way ([`MAX_NAME_DEPTH`]).
    depth: u8,
}

impl<'a> Redactor<'a> {
    /// The cleaning for `env`, with an empty map.
    pub(crate) fn new(env: &'a RedactEnv) -> Self {
        let mut users = Vec::new();
        let profiles = env.profiles.iter().map(|p| (p.root.as_str(), &p.names[..]));
        let own = std::iter::once((env.user.profile.as_str(), &[][..]));
        for (root, names) in profiles.chain(own) {
            let folder = leaf(root);
            push_word(&mut users, folder);
            if let Some((stem, _)) = folder.split_once('.') {
                push_word(&mut users, stem);
            }
            for name in names {
                push_word(&mut users, name);
                for part in name.split(|c: char| !c.is_alphanumeric()) {
                    if fold(part).chars().count() >= 3 {
                        push_word(&mut users, part);
                    }
                }
            }
        }
        let mut hosts = Vec::new();
        for name in &env.computer_names {
            push_word(&mut hosts, name);
            if let Some((label, domain)) = name.split_once('.') {
                push_word(&mut hosts, label);
                // The DNS domain (`corp.example`) names the organisation: a bare one is the host's
                // too. A single label (`local`, `lan`) is too common to hide.
                if domain.contains('.') {
                    push_word(&mut hosts, domain);
                }
            }
        }
        let mut sids: Vec<String> = Vec::new();
        for sid in std::iter::once(&env.user.sid).chain(env.profiles.iter().map(|p| &p.sid)) {
            if !sid.is_empty() && !sids.iter().any(|s| s.eq_ignore_ascii_case(sid)) {
                sids.push(sid.clone());
            }
        }
        sids.sort_by_key(|s| std::cmp::Reverse(s.len()));
        let profiles_dir = env
            .profiles_dir
            .split(['\\', '/'])
            .filter(|s| !s.is_empty())
            .map(fold_case)
            .collect();
        let mut dir_bases = Vec::new();
        let mut key_bases = Vec::new();
        for token in PlaceToken::FIXED {
            let list = match token.kind() {
                PlaceKind::Dir => &mut dir_bases,
                PlaceKind::Key => &mut key_bases,
                PlaceKind::Redaction => continue,
            };
            for spelling in env.spellings(token) {
                list.push((token, spelling));
            }
        }
        Self {
            env,
            map: RedactMap::default(),
            users,
            hosts,
            sids,
            profiles_dir,
            dir_bases,
            key_bases,
            depth: 0,
        }
    }

    /// The map filled so far.
    pub(crate) fn into_map(self) -> RedactMap {
        self.map
    }

    /// The map, for view ids.
    pub(crate) fn map_mut(&mut self) -> &mut RedactMap {
        &mut self.map
    }

    /// Whether `text` holds one of `words` (see the module docs).
    fn holds(words: &[Word], text: &str) -> bool {
        let folded = fold(text);
        let runs: Vec<String> = text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|r| !r.is_empty())
            .map(fold)
            .collect();
        let mut stems = Vec::new();
        let chars: Vec<char> = text.chars().collect();
        for (i, pair) in chars.windows(2).enumerate() {
            if pair[0] == '~' && pair[1].is_ascii_digit() {
                let start = chars[..i]
                    .iter()
                    .rposition(|c| !c.is_alphanumeric())
                    .map_or(0, |p| p + 1);
                let stem = fold(&chars[start..i].iter().collect::<String>());
                if stem.chars().count() >= 3 {
                    stems.push(stem);
                }
            }
        }
        words.iter().any(|w| {
            (w.long() && folded.contains(&w.0))
                || folded == w.0
                || runs.contains(&w.0)
                || stems.iter().any(|s| w.0.starts_with(s.as_str()))
        })
    }

    /// Every SID of `text` replaced by `<SID:n>`: first each SID of the PC's profiles wherever it
    /// stands, glued to letters or not (`GoogleUpdateTaskUserS-1-5-21-…-1013Core`, review B1); then any
    /// other `S-1-…`, glued to a letter before it only when it is an NT authority SID (`S-1-5-` and a
    /// sub-authority) or has three sub-authorities or more (a word that ends in `s` before `-1-2-3`
    /// is not a SID).
    fn replace_sids(&mut self, text: &str) -> String {
        let mut text = text.to_owned();
        for i in 0..self.sids.len() {
            let sid = self.sids[i].clone();
            text = self.replace_known(&text, &sid);
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text.as_str();
        let mut prev_alnum = false;
        while let Some(c) = rest.chars().next() {
            let b = rest.as_bytes();
            if b.len() > 4 && b[..4].eq_ignore_ascii_case(b"s-1-") && b[4].is_ascii_digit() {
                let len = b[4..]
                    .iter()
                    .take_while(|b| b.is_ascii_digit() || **b == b'-')
                    .count();
                let body = rest[4..4 + len].trim_end_matches('-');
                let sub_authorities = body.split('-').count().saturating_sub(1);
                let nt = body.starts_with("5-") && sub_authorities >= 1;
                if !prev_alnum || nt || sub_authorities >= 3 {
                    let n = self.map.sid_number(&format!("S-1-{body}"));
                    out.push_str(&format!("<SID:{n}>"));
                    rest = &rest[4 + body.len()..];
                    prev_alnum = false;
                    continue;
                }
            }
            out.push(c);
            prev_alnum = c.is_alphanumeric();
            rest = &rest[c.len_utf8()..];
        }
        out
    }

    /// Every `sid` of `text` (any case) replaced by `<SID:n>`, unless more sub-authorities follow it.
    fn replace_known(&mut self, text: &str, sid: &str) -> String {
        let lower = text.to_ascii_lowercase();
        let want = sid.to_ascii_lowercase();
        let b = lower.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut from = 0;
        while let Some(pos) = lower[from..].find(&want) {
            let at = from + pos;
            let end = at + want.len();
            let longer = b.get(end).is_some_and(u8::is_ascii_digit)
                || (b.get(end) == Some(&b'-') && b.get(end + 1).is_some_and(u8::is_ascii_digit));
            out.push_str(&text[from..at]);
            if longer {
                out.push_str(&text[at..end]);
            } else {
                let n = self.map.sid_number(sid);
                out.push_str(&format!("<SID:{n}>"));
            }
            from = end;
        }
        out.push_str(&text[from..]);
        out
    }

    /// One piece of text without a path, cleaned and scrubbed, not cut.
    fn scrub(&mut self, raw: &str) -> String {
        let text = clean(raw);
        if Self::holds(&self.users, &text) {
            return USER_MARK.to_owned();
        }
        if Self::holds(&self.hosts, &text) {
            return HOST_MARK.to_owned();
        }
        if has_email(&text) {
            return EMAIL_MARK.to_owned();
        }
        self.replace_sids(&text)
    }

    /// One name (a service, firewall rule or package name, a segment), as [`Redactor::text`] cleans
    /// it: a path in a name is a place too (review S2: `UDP Query User{…}D:\games\foo\foo.exe`).
    ///
    /// The recursion this makes (path, build, name, text, path) is bounded twice over: every name a
    /// path hands on is shorter than the path (a drive or volume that starts it is never handed on,
    /// whether or not it gets a number), and past [`MAX_NAME_DEPTH`] nested names a name is only
    /// scrubbed.
    pub(crate) fn name(&mut self, raw: &str) -> UntrustedString {
        if self.depth >= MAX_NAME_DEPTH {
            return cut(self.scrub(raw));
        }
        self.depth += 1;
        let out = self.text(raw);
        self.depth -= 1;
        out
    }

    /// A place below `base`: each segment cleaned as a name and cut, at most [`MAX_PLACE_SEGMENTS`].
    fn build<S: AsRef<str>>(
        &mut self,
        base: PlaceToken,
        lead: Option<UntrustedString>,
        segments: &[S],
    ) -> RedactedPath {
        let mut rest: Vec<UntrustedString> = lead.into_iter().collect();
        let mut omitted = 0u32;
        for segment in segments {
            if rest.len() == MAX_PLACE_SEGMENTS {
                omitted = omitted.saturating_add(1);
                continue;
            }
            rest.push(self.name(segment.as_ref()));
        }
        RedactedPath {
            base,
            rest,
            omitted,
        }
    }

    /// The longest base of `bases` the segments start with, and how many segments it takes; segments
    /// are compared case-folded ([`fold_case`]).
    fn base_of(
        bases: &[(PlaceToken, Vec<String>)],
        segments: &[&str],
    ) -> Option<(PlaceToken, usize)> {
        let folded: Vec<String> = segments.iter().map(|s| fold_case(s)).collect();
        let mut best: Option<(PlaceToken, usize)> = None;
        for (token, spelling) in bases {
            let n = spelling.len();
            let matches = folded.len() >= n && folded[..n] == spelling[..];
            if matches && best.is_none_or(|(_, len)| n > len) {
                best = Some((*token, n));
            }
        }
        best
    }

    /// A file or directory path as a place. Read with `/` as `\`, and with the prefixes that reach the
    /// same place another way taken off (review S4, any case): `\\?\`, `\\.\` and `\??\` (with `UNC\`
    /// after them, a UNC path), and `file:` (`file://server/share` is a UNC path, `file:///D:/x` a
    /// drive path). A volume (`\\?\Volume{…}\`) is numbered like a drive, `<DRIVE:n>`; a
    /// drive-relative `D:foo` is `D:\foo`. A short name directly below the profiles directory
    /// (`C:\Users\ZA1B2C~1`, whose stem may be a hash of the user's name) is [`USER_MARK`].
    pub(crate) fn path(&mut self, raw: &str) -> RedactedPath {
        let mut text = clean(raw).replace('/', "\\");
        if starts_with_ci(&text, "file:") {
            text.drain(..5);
            if let Some(local) = text.strip_prefix(r"\\\") {
                if drive_at(local.as_bytes()) {
                    text = local.to_owned();
                }
            }
        }
        for prefix in [r"\\?\", r"\\.\", r"\??\"] {
            if starts_with_ci(&text, prefix) {
                let rest = &text[prefix.len()..];
                text = if starts_with_ci(rest, r"UNC\") {
                    format!(r"\\{}", &rest[4..])
                } else {
                    rest.to_owned()
                };
                break;
            }
        }
        let b = text.as_bytes();
        if drive_at(b) && b.get(2).is_some_and(|c| *c != b'\\') {
            text.insert(2, '\\');
        }
        let mut segments: Vec<&str> = text.split('\\').filter(|s| !s.is_empty()).collect();
        if text.starts_with(r"\\") {
            let server = UntrustedString {
                text: HOST_MARK.to_owned(),
                truncated: false,
            };
            return self.build(
                PlaceToken::Other,
                Some(server),
                segments.get(1..).unwrap_or(&[]),
            );
        }
        if let Some(first) = segments.first() {
            // Never handed on as a name: a numbered drive, or `<OTHER>` past [`MAX_DRIVES`].
            if starts_with_ci(first, "Volume{") {
                return match self.map.drive_number(first) {
                    Some(n) => self.build(PlaceToken::Drive(n), None, &segments[1..]),
                    None => self.build(PlaceToken::Other, None, &segments[1..]),
                };
            }
        }
        if let Some((token, n)) = Self::base_of(&self.dir_bases, &segments) {
            return self.build(token, None, &segments[n..]);
        }
        let below = self.profiles_dir.len();
        let under_profiles = segments.len() > below
            && segments[..below]
                .iter()
                .zip(&self.profiles_dir)
                .all(|(seg, want)| fold_case(seg) == *want);
        if under_profiles {
            let folder = segments[below].as_bytes();
            if folder
                .windows(2)
                .any(|w| w[0] == b'~' && w[1].is_ascii_digit())
            {
                segments[below] = USER_MARK;
            }
        }
        if let Some(first) = segments.first() {
            if drive_at(first.as_bytes()) && first.len() == 2 {
                let system = self.env.system_drive.trim_end_matches('\\');
                if first.eq_ignore_ascii_case(system) {
                    return self.build(PlaceToken::Other, None, &segments[1..]);
                }
                return match self.map.drive_number(first) {
                    Some(n) => self.build(PlaceToken::Drive(n), None, &segments[1..]),
                    None => self.build(PlaceToken::Other, None, &segments[1..]),
                };
            }
        }
        self.build(PlaceToken::Other, None, &segments)
    }

    /// A registry key as a place.
    pub(crate) fn key(&mut self, raw: &str) -> RedactedPath {
        let text = clean(raw);
        let segments: Vec<&str> = text.split('\\').filter(|s| !s.is_empty()).collect();
        if let Some((token, n)) = Self::base_of(&self.key_bases, &segments) {
            return self.build(token, None, &segments[n..]);
        }
        self.build(PlaceToken::Other, None, &segments)
    }

    /// A place made of plain names below `<OTHER>` (a task path, a service or package name).
    pub(crate) fn names(&mut self, segments: &[&str]) -> RedactedPath {
        self.build(PlaceToken::Other, None, segments)
    }

    /// Free text from the machine (a value name, a list entry, a display or program name): every path
    /// in it redacted as a place, the pieces around them scrubbed, the whole cut. A path ends at a
    /// list or quoting character, or at a space before another path (review S3: `C:\App\a.exe -d
    /// D:\Secret\x` holds two).
    pub(crate) fn text(&mut self, raw: &str) -> UntrustedString {
        let text = clean(raw);
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some(start) = path_start(rest) {
            let before = &rest[..start];
            if !before.is_empty() {
                out.push_str(&self.scrub(before));
            }
            let tail = &rest[start..];
            // `?` ends a path, but not in the `\\?\` and `\??\` prefixes it starts with.
            let skip = if starts_with_ci(tail, r"\\?\") || starts_with_ci(tail, r"\??\") {
                4
            } else {
                0
            };
            let delim = tail[skip..]
                .find(|c: char| {
                    matches!(c, '|' | ';' | '"' | '<' | '>' | '*' | '?' | ',' | '\t')
                        || c.is_control()
                })
                .map_or(tail.len(), |i| i + skip);
            let end = tail[..delim]
                .match_indices(' ')
                .map(|(i, _)| i)
                .find(|&i| i > 0 && starts_path(tail.as_bytes(), i + 1))
                .unwrap_or(delim);
            out.push_str(&self.path(&tail[..end]).render());
            rest = &tail[end..];
        }
        if !rest.is_empty() {
            out.push_str(&self.scrub(rest));
        }
        cut(out)
    }
}

/// Whether a path starts at byte `i` of `b`, not inside a word: a drive (`X:\`, `X:/`, `X:` at the
/// end or before a letter or digit), a UNC or device path (`\\`), a rooted path (`\` at the start,
/// after a space or after `=`, `(`, `[`, `'`; this takes in `\??\`), or a `file:` URL (`file://`).
fn starts_path(b: &[u8], i: usize) -> bool {
    if i >= b.len() {
        return false;
    }
    let prev = i.checked_sub(1).map(|p| b[p]);
    if prev.is_some_and(|p| p.is_ascii_alphanumeric() || p >= 0x80) {
        return false;
    }
    let here = &b[i..];
    let rooted = here[0] == b'\\'
        && (here.get(1) == Some(&b'\\')
            || prev.is_none_or(|p| {
                p.is_ascii_whitespace() || matches!(p, b'=' | b'(' | b'[' | b'\'')
            }));
    let url = here.len() >= 7 && here[..7].eq_ignore_ascii_case(b"file://");
    drive_at(here) || rooted || url
}

/// Where the first path in `text` starts ([`starts_path`]).
fn path_start(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    (0..b.len()).find(|&i| text.is_char_boundary(i) && starts_path(b, i))
}
