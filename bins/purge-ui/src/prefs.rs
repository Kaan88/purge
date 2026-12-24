//! The window's settings file: `%LOCALAPPDATA%\Purge\ui-settings.ini`, a `[purge-ui]` section of
//! `key=value` lines with a `version`, written whole and atomically on every change
//! (`mdshared_app::settings`).
//!
//! A value that is missing or not understood is the default, and a file of a newer version is
//! read for the keys this build knows; it is never refused, so a settings file can never keep the
//! window from opening. A file that cannot be read for any other reason (locked, no access) is
//! left alone until a later transaction can read it successfully.
//!
//! The same file keeps where the window was (`window`, the toolkit's
//! [`WindowState::to_setting`]): not a choice shown on the Settings page, so it is kept apart from
//! [`Prefs`], in the [`Store`]. A missing or damaged value is a first launch (`winplace`).
//!
//! Deliberately not here: anything the engine or the broker decides (what is ticked, how long the
//! quarantine keeps things). Those are facts of the version, stated on the Settings page.
//!
//! M4-SETTINGS (docs/M4_PLAN.md F7) adds where a run's choices start: the quiet switch, the
//! restore-point box, scan-or-ask after the uninstaller, the weak matches and other profiles.
//! This file is the user's to write, so nothing in it is more than a start value of a choice the
//! window offers anyway, and it reaches the broker only through the typed request fields.

mod assistant_dir;
pub(crate) mod worker;

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use purge_ui_model::assist::AssistSettings;
use sha2::{Digest, Sha256};

use mdshared_app::settings;
use mdshared_ui::window_state::WindowState;
use purge_rpc::methods::RestorePoint;
use purge_ui_model::pipeline::{AfterUninstall, StartValues};

use crate::look::{Choice, Covers, Design, Preset, ThemeChoice, Transition};

/// The file's format. Raise it when a key changes meaning, not when one is added (`backdrop`
/// came later than version 1 and needed none: a file without it has the default).
///
/// Version 2 (1.0): `theme` gained `bold` and the old `design` is folded into it, so a version-1
/// file is migrated as it is read ([`Prefs::parse`]); `backdrop` is `on` or `off`. `design` is
/// still written, for an older build only, and never read from a version-2 file.
pub const VERSION: u32 = 2;
const SECTION: &str = "purge-ui";
/// The key of the window's place.
const WINDOW: &str = "window";
// The beta builds wrote `watch=on` even when the watch switch was hidden.
const WATCH_OPT_IN: &str = "watch_opt_in";

/// "Include other user profiles" is withheld until a VM check of other-profile scanning
/// (docs/PARITY.md). While false, Settings hides it and scans always send it off.
pub const OTHER_PROFILES_SERVED: bool = false;

/// The shipped broker serves the uninstall watch on both routes (M5-BROKER).
pub const WATCH_SERVED: bool = true;

/// Whether this window's broker watches: [`WATCH_SERVED`], or the sample's.
pub fn watch_served(sample: bool) -> bool {
    WATCH_SERVED || sample
}

/// The restore point's words in the file, in the box's order.
const RESTORE_POINTS: [(RestorePoint, &str); 3] = [
    (RestorePoint::Off, "off"),
    (RestorePoint::HighRisk, "high_risk"),
    (RestorePoint::Always, "always"),
];

/// The restore point at `i` of its drop-down (Off, high-risk only, always).
pub fn restore_at(i: usize) -> RestorePoint {
    RESTORE_POINTS
        .get(i)
        .map_or(RestorePoint::HighRisk, |(p, _)| *p)
}

/// Where `point` is in its drop-down.
pub fn restore_index(point: RestorePoint) -> usize {
    RESTORE_POINTS
        .iter()
        .position(|(p, _)| *p == point)
        .unwrap_or(1)
}

/// The "After uninstalling" choice at `i` of its drop-down.
pub fn after_at(i: usize) -> AfterUninstall {
    if i == 1 {
        AfterUninstall::Ask
    } else {
        AfterUninstall::Scan
    }
}

/// Where `after` is in its drop-down.
pub fn after_index(after: AfterUninstall) -> usize {
    match after {
        AfterUninstall::Scan => 0,
        AfterUninstall::Ask => 1,
    }
}

/// `after`'s word in the file.
fn after_name(after: AfterUninstall) -> &'static str {
    match after {
        AfterUninstall::Scan => "scan",
        AfterUninstall::Ask => "ask",
    }
}

/// `on` or `off`; `None` for anything else.
fn parse_switch(v: &str) -> Option<bool> {
    match v {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

fn switch_name(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// Settings an older build had and 1.0 does not show: kept from the file as they were and written
/// back unchanged, so going back to an older build finds them (`None`: the file had none).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Kept {
    /// The old build's Use Windows setting, Light or Dark beside its Bold design, which applied to
    /// Bold there: 1.0's Bold theme has no such choice. Written as an earlier `theme` line than
    /// `theme=bold` while the theme is Bold: an older build keeps the last word it knows, this one
    /// the last line ([`Prefs::parse`]). Never [`ThemeChoice::Bold`].
    pub theme: Option<ThemeChoice>,
    /// The old build's backdrop kind, the last `mica` or `acrylic` in the file: 1.0's backdrop is
    /// on or off. Written as an earlier `backdrop` line than `backdrop=on` while it is on, for the
    /// same reason as [`Self::theme`]; nothing is kept while it is off (`off` means off in both).
    pub backdrop: Option<OldBackdrop>,
    pub transition: Option<Transition>,
    pub covers: Option<Covers>,
    pub strength: Option<u8>,
}

/// An older build's kind of backdrop ([`Kept::backdrop`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OldBackdrop {
    Mica,
    Acrylic,
}

impl OldBackdrop {
    fn parse(s: &str) -> Option<OldBackdrop> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mica" => Some(OldBackdrop::Mica),
            "acrylic" => Some(OldBackdrop::Acrylic),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            OldBackdrop::Mica => "mica",
            OldBackdrop::Acrylic => "acrylic",
        }
    }
}

/// What the user chose on the Settings page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prefs {
    /// Use Windows setting, Light, Dark or Bold.
    pub theme: ThemeChoice,
    pub preset: Preset,
    /// "Use window backdrop": Mica behind the title row and the sidebar, at a fixed strength.
    pub backdrop: bool,
    /// The sidebar shows icons only (`Some(true)`) or labels (`Some(false)`), as the user last
    /// left it; `None` until they toggle it: icons only below 1200 DIP (`ui::Look::collapsed`).
    pub sidebar_icons: Option<bool>,
    /// The old build's transition and backdrop cover and strength ([`Kept`]).
    pub kept: Kept,
    /// M4-EXT-UI: the Programs page's one-time bar about recording was answered ("Record now"
    /// or its close), so it never shows again (`records_bar=seen`). Not a choice on the page.
    pub records_bar_seen: bool,
    /// M4 F7, "Prefer quiet uninstall": where the confirm dialog's quiet switch starts.
    pub prefer_quiet: bool,
    /// Where the restore-point box starts.
    pub restore_point: RestorePoint,
    /// "After uninstalling": scan for leftovers, or ask.
    pub after_uninstall: AfterUninstall,
    /// Whether the Leftovers page starts with the weak matches shown.
    pub show_weak: bool,
    /// "Include other user profiles" ([`OTHER_PROFILES_SERVED`]).
    pub other_profiles: bool,
    /// M5, "Watch what the uninstaller changes" ([`WATCH_SERVED`]): on by default since the VM checks
    /// passed (DECISIONS 2026-12-03).
    pub watch: bool,
    /// "Check for updates at start" (`update_check=`).
    pub update_check: bool,
    /// The Programs list's sort and whether it runs backwards, as the user last left it
    /// (`sort=`, `sort_order=`); `None` until they change it, so the list starts by name.
    pub sort: Option<(crate::model::SortKey, bool)>,
}

// Effective values may include CLI overrides. Only copy fields the user changed.
macro_rules! preference_changes {
    ($($field:ident: $ty:ty),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Default)]
        pub(crate) struct PrefChanges {
            $($field: Option<$ty>,)+
            legacy_theme: Option<ThemeChoice>,
            legacy_backdrop: Option<OldBackdrop>,
        }

        impl PrefChanges {
            pub(crate) fn between(old: &Prefs, new: &Prefs) -> Self {
                // Adding a preference requires adding its change here too.
                let Prefs { $($field: _,)+ } = old;
                Self {
                    $($field: (old.$field != new.$field).then_some(new.$field),)+
                    legacy_theme: new.kept.theme.filter(|_| {
                        old.theme != new.theme && new.theme == ThemeChoice::Bold
                    }),
                    legacy_backdrop: new.kept.backdrop.filter(|_| !old.backdrop && new.backdrop),
                }
            }

            pub(crate) fn apply(self, prefs: &mut Prefs) {
                $(if let Some(value) = self.$field {
                    prefs.$field = value;
                })+
                // An earlier save can omit these values while the feature is off.
                prefs.kept.theme = prefs.kept.theme.or(self.legacy_theme);
                prefs.kept.backdrop = prefs.kept.backdrop.or(self.legacy_backdrop);
            }

            fn extend(&mut self, newer: Self) {
                if newer.theme.is_some() {
                    self.legacy_theme = newer.legacy_theme;
                }
                if newer.backdrop.is_some() {
                    self.legacy_backdrop = newer.legacy_backdrop;
                }
                $(self.$field = newer.$field.or(self.$field);)+
            }
        }
    };
}

preference_changes!(
    theme: ThemeChoice,
    preset: Preset,
    backdrop: bool,
    sidebar_icons: Option<bool>,
    kept: Kept,
    records_bar_seen: bool,
    prefer_quiet: bool,
    restore_point: RestorePoint,
    after_uninstall: AfterUninstall,
    show_weak: bool,
    other_profiles: bool,
    watch: bool,
    update_check: bool,
    sort: Option<(crate::model::SortKey, bool)>,
);

impl Default for Prefs {
    fn default() -> Prefs {
        Prefs {
            theme: ThemeChoice::Bold,
            preset: Preset::Violet,
            // Proposed default Off (docs/DESIGN_1_0.md, Settings → Appearance).
            backdrop: false,
            sidebar_icons: None,
            kept: Kept::default(),
            records_bar_seen: false,
            prefer_quiet: true,
            restore_point: RestorePoint::HighRisk,
            after_uninstall: AfterUninstall::Scan,
            show_weak: false,
            other_profiles: false,
            watch: true,
            update_check: true,
            sort: None,
        }
    }
}

impl Prefs {
    /// Where the Uninstall page's choices start; `sample` for the sample's broker, which watches
    /// ([`watch_served`]).
    pub fn start_values(&self, sample: bool) -> StartValues {
        StartValues {
            quiet: self.prefer_quiet,
            restore_point: self.restore_point,
            after_uninstall: self.after_uninstall,
            watch: watch_served(sample).then_some(self.watch),
        }
    }

    /// What a scan request's `other_profiles` says.
    pub fn scan_other_profiles(&self) -> bool {
        OTHER_PROFILES_SERVED && self.other_profiles
    }

    /// Reads the text of a settings file; defaults for whatever it lacks.
    ///
    /// A file before version 2 is migrated (docs/DESIGN_1_0.md, "Where everything lives",
    /// Settings → Appearance): no saved theme gives Bold; a saved design of Bold gives Bold,
    /// whatever `theme` says; a saved Light, Dark or Use Windows setting with the Standard design
    /// is kept; the accent is kept; any enabled backdrop (Mica, Acrylic) is On. A file without a
    /// `design` key had the old default, Bold.
    pub fn parse(text: &str) -> Prefs {
        let mut p = Prefs::default();
        let mut version: Option<u32> = None;
        let mut design: Option<Design> = None;
        let mut theme: Option<ThemeChoice> = None;
        // The last theme other than Bold, for [`Kept::theme`].
        let mut plain: Option<ThemeChoice> = None;
        for (key, value) in settings::pairs(text) {
            let v = settings::unescape(value.trim());
            match key {
                "version" => version = v.trim().parse().ok().or(version),
                "design" => design = Design::parse(&v),
                "theme" => {
                    theme = ThemeChoice::parse(&v);
                    plain = theme.filter(|t| *t != ThemeChoice::Bold).or(plain);
                }
                "colour" => p.preset = Preset::parse(&v).unwrap_or(p.preset),
                "backdrop" => {
                    p.backdrop = crate::look::parse_backdrop(&v).unwrap_or(p.backdrop);
                    p.kept.backdrop = OldBackdrop::parse(&v).or(p.kept.backdrop);
                }
                "sidebar" => match v.as_str() {
                    "icons" => p.sidebar_icons = Some(true),
                    "labels" => p.sidebar_icons = Some(false),
                    _ => {}
                },
                // Kept for an older build, as they were.
                "transition" => p.kept.transition = Transition::parse(&v).or(p.kept.transition),
                "backdrop_covers" => p.kept.covers = Covers::parse(&v).or(p.kept.covers),
                "backdrop_strength" => {
                    p.kept.strength = crate::glass::parse_strength(&v).or(p.kept.strength);
                }
                "records_bar" => p.records_bar_seen = v == "seen",
                // A value that is not one of the words is passed over: the default stays.
                "quiet" => p.prefer_quiet = parse_switch(&v).unwrap_or(p.prefer_quiet),
                "restore_point" => {
                    if let Some((point, _)) = RESTORE_POINTS.iter().find(|(_, n)| *n == v) {
                        p.restore_point = *point;
                    }
                }
                "after_uninstall" => match v.as_str() {
                    "scan" => p.after_uninstall = AfterUninstall::Scan,
                    "ask" => p.after_uninstall = AfterUninstall::Ask,
                    _ => {}
                },
                "weak_matches" => p.show_weak = parse_switch(&v).unwrap_or(p.show_weak),
                "other_profiles" => {
                    p.other_profiles = parse_switch(&v).unwrap_or(p.other_profiles);
                }
                WATCH_OPT_IN => p.watch = parse_switch(&v).unwrap_or(p.watch),
                "update_check" => {
                    p.update_check = parse_switch(&v).unwrap_or(p.update_check);
                }
                // A word that names no key leaves the list sorted by name.
                "sort" => {
                    let descending = p.sort.is_some_and(|(_, d)| d);
                    p.sort = crate::model::SortKey::parse(&v).map(|k| (k, descending));
                }
                // Written after `sort`, so it finds the key there.
                "sort_order" => {
                    if let Some((_, d)) = p.sort.as_mut() {
                        match v.as_str() {
                            "descending" => *d = true,
                            "ascending" => *d = false,
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        p.theme = if version.unwrap_or(1) >= 2 {
            theme.unwrap_or(p.theme)
        } else {
            migrated_theme(design, theme)
        };
        // Version 1: the theme beside a design that became Bold. Version 2: the earlier `theme`
        // line before `theme=bold`. Either way only while the theme is Bold.
        if p.theme == ThemeChoice::Bold {
            p.kept.theme = plain;
        }
        p
    }

    /// The text of the settings file, with no window place.
    #[cfg(test)]
    pub fn text(&self) -> String {
        self.text_with(None)
    }

    /// The text of the settings file, with the window's place when there is one.
    pub fn text_with(&self, window: Option<&WindowState>) -> String {
        let mut w = settings::Writer::new(SECTION);
        w.line("version", &VERSION.to_string());
        // For an older build only (version 2 reads no `design`): the design that shows this theme
        // there, so a downgrade looks the same and what it saves migrates back to this theme.
        w.line("design", compat_design(self.theme).name());
        // The older build's own theme first, while it shows the Bold design ([`Kept::theme`]).
        if let (ThemeChoice::Bold, Some(old)) = (self.theme, self.kept.theme) {
            w.line("theme", old.name());
        }
        w.line("theme", self.theme.name());
        w.line("colour", self.preset.name());
        // The older build's own kind first, while the backdrop is on ([`Kept::backdrop`]).
        if let (true, Some(old)) = (self.backdrop, self.kept.backdrop) {
            w.line("backdrop", old.name());
        }
        w.line("backdrop", switch_name(self.backdrop));
        if let Some(icons) = self.sidebar_icons {
            w.line("sidebar", if icons { "icons" } else { "labels" });
        }
        w.line("quiet", switch_name(self.prefer_quiet));
        let restore = RESTORE_POINTS
            .iter()
            .find(|(p, _)| *p == self.restore_point)
            .map_or("high_risk", |(_, n)| n);
        w.line("restore_point", restore);
        w.line("after_uninstall", after_name(self.after_uninstall));
        w.line("weak_matches", switch_name(self.show_weak));
        w.line("other_profiles", switch_name(self.other_profiles));
        w.line(WATCH_OPT_IN, switch_name(self.watch));
        w.line("update_check", switch_name(self.update_check));
        if let Some((key, descending)) = self.sort {
            w.line("sort", key.name());
            w.line(
                "sort_order",
                if descending {
                    "descending"
                } else {
                    "ascending"
                },
            );
        }
        if let Some(state) = window {
            w.line(WINDOW, &state.to_setting());
        }
        // An older build's settings, as the file had them.
        if let Some(t) = self.kept.transition {
            w.line("transition", t.name());
        }
        if let Some(c) = self.kept.covers {
            w.line("backdrop_covers", c.name());
        }
        if let Some(n) = self.kept.strength {
            w.line("backdrop_strength", &n.to_string());
        }
        if self.records_bar_seen {
            w.line("records_bar", "seen");
        }
        w.finish()
    }
}

/// The `design` a version-2 file still writes for a version-1 build: Bold for the Bold theme,
/// Standard (which honours `theme`) for Use Windows setting, Light and Dark.
fn compat_design(theme: ThemeChoice) -> Design {
    match theme {
        ThemeChoice::Bold => Design::Bold,
        ThemeChoice::System | ThemeChoice::Light | ThemeChoice::Dark => Design::Standard,
    }
}

/// The theme of a file before version 2, from its `design` and `theme` ([`Prefs::parse`]).
fn migrated_theme(design: Option<Design>, theme: Option<ThemeChoice>) -> ThemeChoice {
    match (design, theme) {
        (Some(Design::Standard), Some(t)) => t,
        _ => ThemeChoice::Bold,
    }
}

/// The window's place a settings file keeps, or `None` (a first launch) when it has none or one
/// that does not read. The last `window` line counts.
pub fn window_of(text: &str) -> Option<WindowState> {
    settings::pairs(text)
        .filter(|(key, _)| *key == WINDOW)
        .last()
        .and_then(|(_, value)| WindowState::from_setting(value.trim()))
}

/// Where the settings live, and whether they may be written.
#[derive(Clone)]
pub struct Store {
    path: Option<PathBuf>,
    assistant: Arc<Mutex<Option<Arc<AssistantRoot>>>>,
    writable: bool,
    assistant_blocked: bool,
    /// The window's place at startup.
    window: Option<WindowState>,
}

pub(crate) const RECENT_SEARCH_LIMIT: usize = 4;
const RECENT_SEARCH_CHARS: usize = 256;

pub(crate) fn recent_search_text(text: &str) -> &str {
    match text.char_indices().nth(RECENT_SEARCH_CHARS) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}

pub(crate) enum RecentSearch {
    Remember(String),
    Clear,
}

pub(crate) fn remember_recent(searches: &mut Vec<String>, query: String) {
    searches.retain(|s| !purge_rpc::casefold::eq_ignore_case(s, &query));
    searches.insert(0, query);
    searches.truncate(RECENT_SEARCH_LIMIT);
}

fn parse_recent(text: Option<String>) -> Vec<String> {
    let mut searches = text
        .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok())
        .unwrap_or_default();
    searches.truncate(RECENT_SEARCH_LIMIT);
    for search in &mut searches {
        search.truncate(recent_search_text(search).len());
    }
    searches
}

const ASSISTANT_FILE: &str = "assistant-settings.json";

/// The directory pinned for an Assistant settings transaction.
#[derive(Debug)]
pub struct AssistantRoot {
    configured: PathBuf,
    dir: assistant_dir::Directory,
    binding: String,
    work: assistant_dir::Directory,
    work_binding: String,
    replaced: AtomicBool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetTarget {
    binding: String,
    digest: [u8; 32],
}

#[derive(Debug)]
pub enum AssistantFolderUnavailable {
    Access,
    Replaced,
}

impl AssistantFolderUnavailable {
    pub fn message(&self) -> &'static str {
        use purge_ui_model::assist::text;
        match self {
            Self::Access => text::SETTINGS_DIRECTORY_UNAVAILABLE,
            Self::Replaced => text::SETTINGS_DIRECTORY_REPLACED,
        }
    }

    pub fn from_error(error: &io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }

    fn error(self) -> io::Error {
        io::Error::other(self)
    }
}

impl std::fmt::Display for AssistantFolderUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for AssistantFolderUnavailable {}

/// The permanent sidecar lock and directory handle share the transaction's lifetime.
pub struct AssistantLease {
    root: Arc<AssistantRoot>,
    _lock: std::fs::File,
}

impl std::ops::Deref for AssistantLease {
    type Target = AssistantRoot;

    fn deref(&self) -> &AssistantRoot {
        &self.root
    }
}

impl AssistantLease {
    pub fn directory(&self) -> Arc<AssistantRoot> {
        self.root.clone()
    }
}

impl AssistantRoot {
    fn open(path: &Path) -> io::Result<Self> {
        let dir = assistant_dir::Directory::open(path)?;
        let binding = dir.binding()?;
        let work = dir.child(true)?;
        let work_binding = work.binding()?;
        Ok(Self {
            configured: path.to_owned(),
            dir,
            binding,
            work,
            work_binding,
            replaced: AtomicBool::new(false),
        })
    }

    pub fn binding(&self) -> &str {
        &self.binding
    }

    /// Resolve the configured path to detect a retarget. All actual file I/O uses the pinned
    /// handle so a later rename cannot direct it into a different profile.
    pub fn check_current(&self) -> io::Result<()> {
        if self.replaced.load(Ordering::Acquire) {
            return Err(AssistantFolderUnavailable::Replaced.error());
        }
        let matches = (|| -> io::Result<bool> {
            let resolved = assistant_dir::Directory::open(&self.configured)?;
            Ok(resolved.binding()? == self.binding
                && resolved.child(false)?.binding()? == self.work_binding)
        })();
        if matches!(matches, Ok(false)) {
            self.replaced.store(true, Ordering::Release);
        }
        if self.replaced.load(Ordering::Acquire) {
            Err(AssistantFolderUnavailable::Replaced.error())
        } else {
            matches
                .map(|_| ())
                .map_err(|_| AssistantFolderUnavailable::Access.error())
        }
    }

    pub fn read(&self) -> io::Result<AssistSettings> {
        Ok(self.read_saved()?.unwrap_or_else(|| {
            let mut absent = AssistSettings::default();
            absent.mark_absent(self.binding());
            absent
        }))
    }

    pub fn read_saved(&self) -> io::Result<Option<AssistSettings>> {
        self.check_current()?;
        let mut file = match self.dir.read(ASSISTANT_FILE) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let invalid = |source| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                InvalidAssistantSettings {
                    source,
                    target: self.reset_identity(&bytes),
                },
            )
        };
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).map_err(invalid)?;
        if let Some(fields) = value.as_object_mut() {
            fields.remove("preview");
        }
        let mut assistant: AssistSettings = serde_json::from_value(value).map_err(invalid)?;
        assistant.mark_persisted(Sha256::digest(&bytes).into(), self.binding());
        Ok(Some(assistant))
    }

    pub fn save(&self, assistant: &mut AssistSettings) -> io::Result<()> {
        self.check_current()?;
        let bytes = serde_json::to_vec_pretty(assistant)?;
        let nonce = purge_win::os::random_u64().map_err(io::Error::other)?;
        let mut file = self
            .dir
            .create(&format!("assistant-settings-{nonce:016x}.tmp"))?;
        let write = (|| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                self.check_current()?;
                match self.dir.replace(&file, ASSISTANT_FILE) {
                    Err(error)
                        if matches!(error.raw_os_error(), Some(5 | 32 | 33))
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    result => return result,
                }
            }
        })();
        if write.is_err() {
            let _ = assistant_dir::delete(&file);
        }
        write?;
        assistant.mark_persisted(Sha256::digest(&bytes).into(), self.binding());
        Ok(())
    }

    pub fn remove_legacy_credential_journal(&self) -> io::Result<()> {
        self.check_current()?;
        self.dir.remove("assistant-credential-retirements.json")
    }

    pub fn clean_settings_temps(&self) -> io::Result<()> {
        self.check_current()?;
        for name in self.dir.settings_temps()? {
            self.check_current()?;
            self.dir.remove(&name)?;
        }
        Ok(())
    }

    pub fn bridge_lock(&self) -> io::Result<std::fs::File> {
        self.check_current()?;
        self.work.bridge_lock()
    }

    pub fn has_bridge(&self) -> bool {
        self.work.read(purge_rpc::assist::BRIDGE_FILE).is_ok()
    }

    pub fn publish_bridge(&self, staging: &str, bytes: &[u8]) -> io::Result<()> {
        self.check_current()?;
        let file = self.work.create_private(staging)?;
        self.publish_work(file, purge_rpc::assist::BRIDGE_FILE, bytes)
    }

    pub fn remove_bridge(&self) -> io::Result<()> {
        // The lease owner can clear its own descriptor even if the configured alias moved.
        self.work.remove(purge_rpc::assist::BRIDGE_FILE)
    }

    fn publish_work(&self, mut file: std::fs::File, name: &str, bytes: &[u8]) -> io::Result<()> {
        let result = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| self.check_current())
            .and_then(|()| self.work.replace(&file, name));
        if result.is_err() {
            let _ = assistant_dir::delete(&file);
        }
        result
    }

    #[cfg(test)]
    pub fn reset_target(&self) -> io::Result<Option<ResetTarget>> {
        match self.read_saved() {
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                Ok(ResetTarget::from_error(&error).cloned())
            }
            Err(error) => Err(error),
            Ok(_) => Ok(None),
        }
    }

    pub fn backup_bad_assistant_settings(&self, expected: &ResetTarget) -> io::Result<Option<u64>> {
        self.check_current()?;
        let nonce = purge_win::os::random_u64().map_err(io::Error::other)?;
        let mut bytes = Vec::new();
        self.dir.read(ASSISTANT_FILE)?.read_to_end(&mut bytes)?;
        let actual = self.reset_identity(&bytes);
        if &actual != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.check_current()?;
        let mut target = self
            .dir
            .create(&format!("assistant-settings.invalid-{nonce:016x}.json"))?;
        target.write_all(&bytes)?;
        target.sync_all()?;
        let value: Result<serde_json::Value, _> = serde_json::from_slice(&bytes);
        Ok(value.ok().and_then(|value| {
            if value.get("credential_binding")?.as_str()? == self.binding() {
                value.get("credential_profile")?.as_u64()
            } else {
                None
            }
        }))
    }

    fn reset_identity(&self, bytes: &[u8]) -> ResetTarget {
        ResetTarget {
            binding: self.binding.clone(),
            digest: Sha256::digest(bytes).into(),
        }
    }
}

impl ResetTarget {
    pub fn from_error(error: &io::Error) -> Option<&Self> {
        Some(
            &error
                .get_ref()?
                .downcast_ref::<InvalidAssistantSettings>()?
                .target,
        )
    }
}

fn file_name(path: &Path) -> io::Result<&str> {
    path.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

impl purge_assist::OutboxFiles for AssistantRoot {
    fn check_current(&self) -> io::Result<()> {
        AssistantRoot::check_current(self)
    }

    fn open_lock(&self, path: &Path) -> io::Result<std::fs::File> {
        self.check_current()?;
        self.work.lock_file(file_name(path)?)
    }

    fn open_read(&self, path: &Path) -> io::Result<std::fs::File> {
        self.check_current()?;
        self.work.read(file_name(path)?)
    }

    fn open_append(&self, path: &Path) -> io::Result<std::fs::File> {
        self.check_current()?;
        self.work.append(file_name(path)?)
    }

    fn replace(&self, tmp: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.remove(tmp)?;
        let staged = self.work.create(file_name(tmp)?)?;
        self.publish_work(staged, file_name(path)?, bytes)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.check_current()?;
        self.work.remove(file_name(path)?)
    }
}

#[derive(Debug)]
struct InvalidAssistantSettings {
    source: serde_json::Error,
    target: ResetTarget,
}

impl std::fmt::Display for InvalidAssistantSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(f)
    }
}

impl std::error::Error for InvalidAssistantSettings {}

impl Store {
    pub fn load_recent_searches(&self) -> Vec<String> {
        self.read_recent_searches().unwrap_or_default()
    }

    fn read_recent_searches(&self) -> io::Result<Vec<String>> {
        let path = self.path.as_ref().ok_or(io::ErrorKind::NotFound)?;
        settings::read_patiently(&path.with_file_name("recent-searches.json")).map(parse_recent)
    }

    fn change_recent_searches(&self, change: RecentSearch) -> io::Result<Vec<String>> {
        self.with_write_lock(|path| {
            let path = path.with_file_name("recent-searches.json");
            let mut searches = parse_recent(settings::read_patiently(&path)?);
            match change {
                RecentSearch::Remember(query) => {
                    let query = recent_search_text(query.trim()).trim_end();
                    if query.is_empty() || searches.first().is_some_and(|first| first == query) {
                        return Ok(searches);
                    }
                    remember_recent(&mut searches, query.to_owned());
                }
                RecentSearch::Clear => searches.clear(),
            }
            let text = serde_json::to_string(&searches).map_err(io::Error::other)?;
            settings::write_atomic(&path, &text)?;
            Ok(searches)
        })
    }

    #[cfg(test)]
    pub fn load_assistant(&self) -> AssistSettings {
        self.read_assistant().unwrap_or_default()
    }

    pub fn read_assistant(&self) -> io::Result<AssistSettings> {
        self.assistant_directory()?.read()
    }

    pub fn assistant_directory(&self) -> io::Result<Arc<AssistantRoot>> {
        let mut pinned = self
            .assistant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(root) = pinned.as_ref() {
            return Ok(root.clone());
        }
        let opened = (|| {
            let path = self
                .path
                .as_deref()
                .and_then(Path::parent)
                .filter(|_| !self.assistant_blocked)
                .ok_or_else(|| AssistantFolderUnavailable::Access.error())?;
            std::fs::create_dir_all(path)?;
            AssistantRoot::open(path)
        })();
        match opened {
            Ok(root) => {
                let root = Arc::new(root);
                *pinned = Some(root.clone());
                Ok(root)
            }
            Err(error) => {
                eprintln!("Purge: could not open the Assistant data directory ({error})");
                Err(AssistantFolderUnavailable::Access.error())
            }
        }
    }

    pub fn pinned_assistant_directory(&self) -> Option<Arc<AssistantRoot>> {
        self.assistant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn assistant_lock(&self, exclusive: bool) -> io::Result<AssistantLease> {
        self.assistant_lock_for(exclusive, Duration::from_secs(2))
    }

    pub fn assistant_lock_for(
        &self,
        exclusive: bool,
        timeout: Duration,
    ) -> io::Result<AssistantLease> {
        let root = self.assistant_directory()?;
        root.check_current()?;
        let lock = root.dir.lock_file("assistant-settings.lock")?;
        lock_for(&lock, exclusive, timeout)?;
        root.check_current()?;
        Ok(AssistantLease { root, _lock: lock })
    }

    #[cfg(test)]
    pub fn assistant_binding(&self) -> io::Result<String> {
        Ok(self.assistant_directory()?.binding.clone())
    }

    #[cfg(test)]
    pub fn save_assistant(&self, assistant: &AssistSettings) -> io::Result<()> {
        self.assistant_directory()?.save(&mut assistant.clone())
    }

    /// `%LOCALAPPDATA%\Purge\ui-settings.ini`.
    pub fn user() -> Store {
        Store {
            path: settings::data_dir("Purge").map(|d| d.join("ui-settings.ini")),
            assistant: Arc::default(),
            writable: true,
            assistant_blocked: false,
            window: None,
        }
    }

    /// No file: the defaults, and nothing is saved (the scripted walk, tests).
    pub fn none() -> Store {
        Store {
            path: None,
            assistant: Arc::default(),
            writable: false,
            assistant_blocked: false,
            window: None,
        }
    }

    /// The file at `path` (tests).
    #[cfg(test)]
    pub fn at(path: PathBuf) -> Store {
        Store {
            path: Some(path),
            assistant: Arc::default(),
            writable: true,
            assistant_blocked: false,
            window: None,
        }
    }

    /// The settings, or the defaults. Every save reads the file again.
    pub fn load(&mut self) -> Prefs {
        let Some(path) = &self.path else {
            return Prefs::default();
        };
        match settings::read_patiently(path) {
            Ok(Some(text)) => {
                self.window = window_of(&text);
                Prefs::parse(&text)
            }
            Ok(None) => Prefs::default(),
            Err(e) => {
                eprintln!(
                    "Purge: {} could not be read ({e}); the defaults are used",
                    path.display()
                );
                // Keep the Assistant's existing startup guard independent of settings retries.
                self.assistant_blocked = true;
                Prefs::default()
            }
        }
    }

    /// Apply explicit edits to the latest settings while holding the lock across replacement.
    pub(crate) fn save(&self, changes: PrefChanges) -> io::Result<()> {
        self.update_settings(|text| {
            let mut prefs = text.map_or_else(Prefs::default, Prefs::parse);
            changes.apply(&mut prefs);
            prefs.text_with(text.and_then(window_of).as_ref())
        })
    }

    fn update_settings(&self, update: impl FnOnce(Option<&str>) -> String) -> io::Result<()> {
        self.with_write_lock(|path| {
            let latest = settings::read_patiently(path)?;
            settings::write_atomic(path, &update(latest.as_deref()))
        })
    }

    fn with_write_lock<T>(&self, work: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<T> {
        let path = self.path.as_deref().ok_or(io::ErrorKind::NotFound)?;
        // Lock the sidecar, which stays in place when the settings file is replaced.
        let lock = path.with_extension("ini.lock");
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock)?;
        lock_for(&lock, true, SETTINGS_LOCK_TIMEOUT)?;
        work(path)
    }
}

const SETTINGS_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

fn lock_for(lock: &std::fs::File, exclusive: bool, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let result = if exclusive {
            lock.try_lock()
        } else {
            lock.try_lock_shared()
        };
        match result {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(left.min(Duration::from_millis(20)));
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
    }
}

/// Whether `text` has this file's `[purge-ui]` section header.
fn has_section(text: &str) -> bool {
    let header = format!("[{SECTION}]");
    text.lines().any(|l| l.trim() == header)
}

/// `text` with its `window` line (all of them) replaced by one for `state`, where the first
/// was, or at the end. Every other line is kept as it is, keys this build does not know too.
fn with_window(text: &str, state: &WindowState) -> String {
    let line = format!("{WINDOW}={}", state.to_setting());
    let mut out = String::with_capacity(text.len() + line.len() + 1);
    let mut placed = false;
    for l in text.lines() {
        let is_window = l.split_once('=').is_some_and(|(k, _)| k.trim() == WINDOW);
        if !is_window {
            out.push_str(l);
            out.push('\n');
        } else if !placed {
            out.push_str(&line);
            out.push('\n');
            placed = true;
        }
    }
    if !placed {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

impl Store {
    /// The window's place the file had: `None` is a first launch.
    pub fn window(&self) -> Option<WindowState> {
        self.window.clone()
    }

    /// Saves the window's place. The file is read again and only its `window` line is replaced:
    /// its settings are kept as they are now, so another Purge window's later change is not
    /// written over with this one's older settings. `p` (this run's file settings) is written
    /// only when there is no file yet; a file that cannot be read is left alone.
    fn save_window(&self, p: &Prefs, state: WindowState) -> io::Result<()> {
        self.update_settings(|text| match text {
            // A damaged file (no section header) is healed on a placement save.
            Some(text) if has_section(text) => with_window(text, &state),
            _ => p.text_with(Some(&state)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recent_search_store(test: &str) -> (Store, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("purge-ui-recent-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        (Store::at(dir.join("ui-settings.ini")), dir)
    }

    #[test]
    fn recent_search_load_caps_count_and_unicode_length() {
        let (store, dir) = recent_search_store("load");
        let long = "💡".repeat(RECENT_SEARCH_CHARS + 1);
        let legacy = ["git", &long, "docker", "history", "settings"];
        std::fs::write(
            dir.join("recent-searches.json"),
            serde_json::to_string(&legacy).unwrap(),
        )
        .unwrap();
        let short = "💡".repeat(RECENT_SEARCH_CHARS);
        assert_eq!(
            store.load_recent_searches(),
            ["git", &short, "docker", "history"]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn clearing_history_in_one_window_survives_a_search_in_another() {
        let (a, dir) = recent_search_store("clear-across-windows");
        let path = dir.join("ui-settings.ini");
        a.change_recent_searches(RecentSearch::Remember("git".into()))
            .unwrap();
        let b = Store::at(path.clone());
        assert_eq!(a.load_recent_searches(), ["git"]);
        assert_eq!(b.load_recent_searches(), ["git"]);

        assert!(
            a.change_recent_searches(RecentSearch::Clear)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("recent-searches.json")).unwrap(),
            "[]"
        );
        assert!(
            b.read_recent_searches().unwrap().is_empty(),
            "refresh on opening"
        );
        assert_eq!(
            b.change_recent_searches(RecentSearch::Remember("docker".into()))
                .unwrap(),
            ["docker"]
        );
        assert_eq!(Store::at(path).load_recent_searches(), ["docker"]);
        assert!(
            Store::none()
                .change_recent_searches(RecentSearch::Clear)
                .is_err()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_recent_search_file_loads_empty_and_can_be_replaced() {
        let (store, dir) = recent_search_store("corrupt");
        let path = dir.join("recent-searches.json");
        std::fs::write(path, r#"["git", "#).unwrap();
        assert!(store.load_recent_searches().is_empty());
        store
            .change_recent_searches(RecentSearch::Remember("history".into()))
            .unwrap();
        assert_eq!(store.load_recent_searches(), ["history"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn round_trip() {
        for theme in ThemeChoice::ALL {
            for sidebar_icons in [None, Some(false), Some(true)] {
                let p = Prefs {
                    theme: *theme,
                    preset: Preset::Amber,
                    backdrop: true,
                    sidebar_icons,
                    ..Prefs::default()
                };
                assert_eq!(Prefs::parse(&p.text()), p, "{theme:?} {sidebar_icons:?}");
                assert!(p.text().starts_with("[purge-ui]\nversion=2\n"));
            }
        }
    }

    /// The Programs list's sort comes back as the user left it; an unknown word or a missing
    /// key keeps the default (by name).
    #[test]
    fn the_sort_is_remembered() {
        use crate::model::SortKey;
        for key in SortKey::ALL {
            for descending in [false, true] {
                let p = Prefs {
                    sort: Some((key, descending)),
                    ..Prefs::default()
                };
                assert_eq!(Prefs::parse(&p.text()).sort, Some((key, descending)));
            }
        }
        assert_eq!(Prefs::default().sort, None);
        assert!(!Prefs::default().text().contains("sort"));
        let unknown = r"[purge-ui]
sort=colour
sort_order=descending
";
        assert_eq!(Prefs::parse(unknown).sort, None);
        let no_key = r"[purge-ui]
sort_order=descending
";
        assert_eq!(Prefs::parse(no_key).sort, None);
        let odd_order = r"[purge-ui]
sort=size
sort_order=sideways
";
        assert_eq!(Prefs::parse(odd_order).sort, Some((SortKey::Size, false)));
    }

    #[test]
    fn the_defaults_are_bold_violet_and_no_backdrop() {
        let p = Prefs::default();
        assert_eq!(
            (p.theme, p.preset, p.backdrop, p.sidebar_icons),
            (ThemeChoice::Bold, Preset::Violet, false, None)
        );
        let text = p.text();
        assert!(!text.contains("sidebar="), "unset until toggled: {text}");
        assert!(
            text.contains(
                "design=bold
"
            ),
            "for an older build: {text}"
        );
        assert!(text.contains("theme=bold\n"), "{text}");
        assert!(text.contains("backdrop=off\n"), "{text}");
    }

    // ---- 1.0: the migration of a version-1 file (docs/DESIGN_1_0.md, "Where everything lives",
    // Settings → Appearance) ----

    fn v1(lines: &str) -> Prefs {
        Prefs::parse(&format!("[purge-ui]\nversion=1\n{lines}"))
    }

    #[test]
    fn no_saved_theme_gives_bold() {
        for text in [
            "",
            "[purge-ui]\n",
            "[purge-ui]\nversion=1\n",
            "[purge-ui]\nversion=1\ncolour=teal\n",
            // The Standard design with no theme saved: no saved theme.
            "[purge-ui]\nversion=1\ndesign=standard\n",
            "[purge-ui]\nversion=1\ndesign=standard\ntheme=sparkly\n",
        ] {
            assert_eq!(Prefs::parse(text).theme, ThemeChoice::Bold, "{text:?}");
        }
    }

    #[test]
    fn a_saved_bold_design_gives_bold_whatever_the_theme() {
        for theme in ["system", "light", "dark", "", "sparkly"] {
            let p = v1(&format!("design=bold\ntheme={theme}\n"));
            assert_eq!(p.theme, ThemeChoice::Bold, "{theme}");
        }
        // A design that does not read was the old default, Bold, too.
        assert_eq!(v1("design=sparkly\ntheme=light\n").theme, ThemeChoice::Bold);
        // So was a file with a theme but no design (`design` was always written beside it).
        assert_eq!(v1("theme=light\n").theme, ThemeChoice::Bold);
    }

    #[test]
    fn a_saved_theme_with_the_standard_design_is_kept() {
        for (name, theme) in [
            ("system", ThemeChoice::System),
            ("light", ThemeChoice::Light),
            ("dark", ThemeChoice::Dark),
            ("LIGHT", ThemeChoice::Light),
        ] {
            assert_eq!(
                v1(&format!("design=standard\ntheme={name}\n")).theme,
                theme,
                "{name}"
            );
            assert_eq!(
                v1(&format!("theme={name}\ndesign=standard\n")).theme,
                theme,
                "{name}: the keys' order does not matter"
            );
            // A file with no version is the first format.
            let p = Prefs::parse(&format!("[purge-ui]\ndesign=standard\ntheme={name}\n"));
            assert_eq!(p.theme, theme, "{name}: no version");
        }
    }

    #[test]
    fn the_accent_is_kept_and_any_enabled_backdrop_is_on() {
        for preset in Preset::ALL {
            let p = v1(&format!("design=bold\ncolour={}\n", preset.name()));
            assert_eq!(p.preset, *preset);
        }
        for (backdrop, on) in [
            ("acrylic", true),
            ("mica", true),
            ("off", false),
            ("glass", false),
        ] {
            assert_eq!(
                v1(&format!("backdrop={backdrop}\n")).backdrop,
                on,
                "{backdrop}"
            );
        }
        assert!(!v1("").backdrop, "none saved: the new default");
    }

    /// A whole file the old writer made (every key, always) becomes the same choices in 1.0, and
    /// what 1.0 does not show is written back for an older build; nothing else is lost.
    #[test]
    fn an_old_file_migrates_without_losing_anything() {
        let old = "[purge-ui]
version=1
design=standard
transition=depth
colour=rose
backdrop=acrylic
theme=light
quiet=off
restore_point=always
after_uninstall=ask
weak_matches=on
other_profiles=off
watch_opt_in=off
sort=size
sort_order=descending
backdrop_covers=window
backdrop_strength=35
records_bar=seen
";
        let p = Prefs::parse(old);
        assert_eq!(
            p,
            Prefs {
                theme: ThemeChoice::Light,
                preset: Preset::Rose,
                backdrop: true,
                sidebar_icons: None,
                kept: Kept {
                    theme: None,
                    backdrop: Some(OldBackdrop::Acrylic),
                    transition: Some(Transition::Depth),
                    covers: Some(Covers::Window),
                    strength: Some(35),
                },
                records_bar_seen: true,
                prefer_quiet: false,
                restore_point: RestorePoint::Always,
                after_uninstall: AfterUninstall::Ask,
                show_weak: true,
                other_profiles: false,
                watch: false,
                update_check: true,
                sort: Some((crate::model::SortKey::Size, true)),
            }
        );
        let text = p.text();
        for line in [
            "version=2\n",
            "theme=light\n",
            "colour=rose\n",
            "backdrop=acrylic\nbackdrop=on\n",
            "transition=depth\n",
            "backdrop_covers=window\n",
            "backdrop_strength=35\n",
            "records_bar=seen\n",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
        assert!(
            text.contains(
                "design=standard
"
            ),
            "{text}"
        );
        // Read again it is the same: a migrated file is not migrated a second time.
        assert_eq!(Prefs::parse(&text), p);
    }

    /// Version 2's `theme=light` is Light, though a version-1 file without the Standard design
    /// would make it Bold; and a file of a later version is read for the keys this build knows.
    #[test]
    fn a_version_2_file_is_not_migrated() {
        let p = Prefs::parse("[purge-ui]\nversion=2\ntheme=light\n");
        assert_eq!(p.theme, ThemeChoice::Light);
        let p = Prefs::parse("[purge-ui]\nversion=2\ndesign=bold\ntheme=dark\n");
        assert_eq!(
            p.theme,
            ThemeChoice::Dark,
            "design means nothing in version 2"
        );
        let p = Prefs::parse("[purge-ui]\nversion=9\ntheme=system\nnew-key=1\n");
        assert_eq!(p.theme, ThemeChoice::System);
        assert_eq!(
            Prefs::parse("[purge-ui]\nversion=2\ntheme=sparkly\n").theme,
            ThemeChoice::Bold,
            "not understood: the default"
        );
        let p = Prefs::parse("[purge-ui]\nversion=2\nsidebar=icons\n");
        assert_eq!(p.sidebar_icons, Some(true));
        let p = Prefs::parse("[purge-ui]\nversion=2\nsidebar=labels\n");
        assert_eq!(p.sidebar_icons, Some(false));
        let p = Prefs::parse("[purge-ui]\nversion=2\nsidebar=wide\n");
        assert_eq!(p.sidebar_icons, None);
    }

    /// What a version-1 build (e4ce1bb) does with a file: its own reading of `design`, `theme`
    /// and `backdrop` (a word it does not know is its default: Bold, Use Windows setting,
    /// Acrylic), and the version-1 file it writes back on any change.
    fn older_build_round_trip(text: &str) -> (Design, Option<ThemeChoice>, String) {
        let (mut design, mut theme, mut backdrop) = (Design::Bold, None, "acrylic".to_string());
        for (key, value) in settings::pairs(text) {
            let v = value.trim();
            match key {
                "design" => design = Design::parse(v).unwrap_or(design),
                "theme" => match v {
                    "system" => theme = Some(ThemeChoice::System),
                    "light" => theme = Some(ThemeChoice::Light),
                    "dark" => theme = Some(ThemeChoice::Dark),
                    _ => {}
                },
                "backdrop" if ["off", "mica", "acrylic"].contains(&v) => backdrop = v.to_string(),
                _ => {}
            }
        }
        let saved = format!(
            "[purge-ui]
version=1
design={}
backdrop={backdrop}
theme={}
",
            design.name(),
            theme.unwrap_or(ThemeChoice::System).name()
        );
        (design, theme, saved)
    }

    /// A downgrade keeps the look, and what the older build saves comes back as the same theme
    /// and backdrop: version 2 still writes `design` for it (Standard for Use Windows setting,
    /// Light and Dark; Bold for Bold). Never a refusal.
    #[test]
    fn a_downgrade_and_back_keeps_the_theme() {
        for theme in ThemeChoice::ALL {
            for backdrop in [false, true] {
                let p = Prefs {
                    theme: *theme,
                    backdrop,
                    ..Prefs::default()
                };
                let (design, old_theme, saved) = older_build_round_trip(&p.text());
                if *theme == ThemeChoice::Bold {
                    assert_eq!(design, Design::Bold);
                } else {
                    assert_eq!((design, old_theme), (Design::Standard, Some(*theme)));
                }
                let back = Prefs::parse(&saved);
                assert_eq!((back.theme, back.backdrop), (*theme, backdrop), "{saved}");
            }
        }
    }

    /// An old file with the Bold design and its own Use Windows setting, Light or Dark (which
    /// applied to Bold there) is the Bold theme in 1.0, and after 1.0 writes it an older build
    /// still finds that theme; what the older build saves comes back as Bold with it kept.
    #[test]
    fn a_downgrade_from_a_migrated_bold_file_keeps_the_old_theme() {
        for old in [ThemeChoice::System, ThemeChoice::Light, ThemeChoice::Dark] {
            for design in [
                "design=bold
",
                "",
            ] {
                let p = v1(&format!(
                    "{design}theme={}
",
                    old.name()
                ));
                assert_eq!(p.theme, ThemeChoice::Bold, "{old:?} {design:?}");
                assert_eq!(p.kept.theme, Some(old), "{old:?} {design:?}");
                let text = p.text();
                assert_eq!(
                    Prefs::parse(&text),
                    p,
                    "1.0 reads its own file back: {text}"
                );
                let (design, old_theme, saved) = older_build_round_trip(&text);
                assert_eq!((design, old_theme), (Design::Bold, Some(old)), "{text}");
                let back = Prefs::parse(&saved);
                assert_eq!(
                    (back.theme, back.kept.theme),
                    (ThemeChoice::Bold, Some(old))
                );
                // A later pick of Light or Dark in 1.0 is what both builds then show.
                let dark = Prefs {
                    theme: ThemeChoice::Dark,
                    ..p
                };
                let (design, old_theme, _) = older_build_round_trip(&dark.text());
                assert_eq!(
                    (design, old_theme),
                    (Design::Standard, Some(ThemeChoice::Dark))
                );
                assert_eq!(Prefs::parse(&dark.text()).kept.theme, None);
            }
        }
        // The Standard design's theme is the theme itself: nothing to keep.
        assert_eq!(
            v1("design=standard
theme=dark
")
            .kept
            .theme,
            None
        );
        // Bold picked fresh in 1.0 keeps nothing, and writes one `theme` line.
        let fresh = Prefs::default().text();
        assert_eq!(fresh.matches("theme=").count(), 1, "{fresh}");
        assert_eq!(Prefs::parse(&fresh).kept.theme, None);
    }

    /// Review round 3: an older build's Mica or Acrylic is kept while the backdrop is on, so a
    /// downgrade finds the kind picked there and what it saves comes back On with it kept.
    #[test]
    fn a_downgrade_keeps_the_old_backdrop_kind() {
        for old in [OldBackdrop::Mica, OldBackdrop::Acrylic] {
            let p = v1(&format!("backdrop={}\n", old.name()));
            assert_eq!((p.backdrop, p.kept.backdrop), (true, Some(old)));
            let text = p.text();
            assert_eq!(
                Prefs::parse(&text),
                p,
                "1.0 reads its own file back: {text}"
            );
            let (_, _, saved) = older_build_round_trip(&text);
            let line = format!("backdrop={}\n", old.name());
            assert!(saved.contains(&line), "{saved}");
            let back = Prefs::parse(&saved);
            assert_eq!((back.backdrop, back.kept.backdrop), (true, Some(old)));
            // Turned off in 1.0: off in both builds, and the old kind is not written.
            let off = Prefs {
                backdrop: false,
                ..p
            };
            assert!(!off.text().contains(&line), "{}", off.text());
            let (_, _, saved) = older_build_round_trip(&off.text());
            assert!(saved.contains("backdrop=off\n"), "{saved}");
        }
        // Turned on fresh in 1.0: nothing kept, one `backdrop` line.
        let fresh = Prefs {
            backdrop: true,
            ..Prefs::default()
        };
        assert_eq!(fresh.text().matches("backdrop=").count(), 1);
    }

    #[test]
    fn separate_disables_and_reenables_keep_the_older_build_values() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "[purge-ui]\nversion=1\ndesign=bold\ntheme=dark\nbackdrop=acrylic\n",
        )
        .unwrap();
        let mut store = Store::at(path.clone());
        let original = store.load();
        let off = Prefs {
            backdrop: false,
            ..original
        };
        store.save(PrefChanges::between(&original, &off)).unwrap();
        let (_, _, old) = older_build_round_trip(&std::fs::read_to_string(&path).unwrap());
        assert!(old.contains("backdrop=off\n"));
        store.save(PrefChanges::between(&off, &original)).unwrap();
        let reenabled = std::fs::read_to_string(&path).unwrap();
        // The older reader defaults to Acrylic, so also verify the file carries it explicitly.
        assert!(reenabled.contains("backdrop=acrylic\n"), "{reenabled}");
        let (_, _, old) = older_build_round_trip(&reenabled);
        assert!(old.contains("backdrop=acrylic\n"), "{old}");
        let standard = Prefs {
            theme: ThemeChoice::Light,
            ..original
        };
        store
            .save(PrefChanges::between(&original, &standard))
            .unwrap();
        let (design, theme, _) = older_build_round_trip(&std::fs::read_to_string(&path).unwrap());
        assert_eq!(
            (design, theme),
            (Design::Standard, Some(ThemeChoice::Light))
        );
        store
            .save(PrefChanges::between(&standard, &original))
            .unwrap();
        let (design, theme, _) = older_build_round_trip(&std::fs::read_to_string(&path).unwrap());
        assert_eq!((design, theme), (Design::Bold, Some(ThemeChoice::Dark)));
    }

    #[test]
    fn saved_and_loaded_from_a_file() {
        let dir = std::env::temp_dir().join(format!("purge-ui-prefs-{}", std::process::id()));
        let path = dir.join("sub").join("ui-settings.ini");
        let mut store = Store::at(path.clone());
        assert_eq!(store.load(), Prefs::default(), "no file yet");
        let p = Prefs {
            theme: ThemeChoice::Dark,
            ..Prefs::default()
        };
        store
            .save(PrefChanges::between(&Prefs::default(), &p))
            .unwrap();
        assert_eq!(Store::at(path).load(), p);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn state() -> WindowState {
        WindowState::from_setting(
            r"x=120.5;y=64;w=1480;h=940;max=1;scale=1.5;mon=\\.\DISPLAY1;monx=0;mony=0;monw=2560;monh=1440",
        )
        .unwrap()
    }

    #[test]
    fn the_window_key_reads_back_and_keeps_the_version() {
        let s = state();
        let text = Prefs::default().text_with(Some(&s));
        assert!(text.starts_with("[purge-ui]\nversion=2\n"));
        assert!(text.contains("\nwindow=x=120.50;y=64.00;w=1480.00;h=940.00;max=1;"));
        assert_eq!(window_of(&text), Some(s.clone()));
        assert_eq!(Prefs::parse(&text), Prefs::default(), "the prefs ignore it");
        assert_eq!(
            window_of(&Prefs::default().text()),
            None,
            "missing: first launch"
        );
        assert_eq!(s.monitor.name.as_deref(), Some(r"\\.\DISPLAY1"));
    }

    #[test]
    fn a_damaged_window_value_is_a_first_launch() {
        for bad in [
            "window=",
            "window=garbage",
            "window=x=1;y=2;w=0;h=10;max=0;scale=1;mon=;monx=0;mony=0;monw=10;monh=10",
            "window=x=1;y=2;w=10;h=10;max=2;scale=1;mon=;monx=0;mony=0;monw=10;monh=10",
            "window=x=NaN;y=2;w=10;h=10;max=0;scale=1;mon=;monx=0;mony=0;monw=10;monh=10",
            "window=x=1;y=2;w=10;h=10;max=0;scale=1",
        ] {
            let text = format!("[purge-ui]\nversion=1\n{bad}\n");
            assert_eq!(window_of(&text), None, "{bad}");
        }
        // The last line counts.
        let good = state().to_setting();
        let text = format!("window=garbage\nwindow={good}\n");
        assert_eq!(window_of(&text), Some(state()));
    }

    #[test]
    fn a_prefs_save_keeps_the_window_and_a_window_save_keeps_the_prefs() {
        let dir = std::env::temp_dir().join(format!("purge-ui-window-{}", std::process::id()));
        let path = dir.join("ui-settings.ini");
        let mut store = Store::at(path.clone());
        store.load();
        assert_eq!(store.window(), None);
        let p = Prefs {
            preset: Preset::Rose,
            ..Prefs::default()
        };
        store.save_window(&p, state()).unwrap();
        let mut again = Store::at(path.clone());
        assert_eq!(again.load(), p);
        assert_eq!(again.window(), Some(state()));
        again
            .save(PrefChanges::between(&p, &Prefs::default()))
            .unwrap();
        let mut third = Store::at(path);
        assert_eq!(third.load(), Prefs::default());
        assert_eq!(third.window(), Some(state()), "kept by a prefs save");
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---- M4-SETTINGS ----

    #[test]
    fn each_start_value_round_trips_through_the_file() {
        let d = Prefs::default();
        assert_eq!(
            (
                d.prefer_quiet,
                d.restore_point,
                d.after_uninstall,
                d.show_weak,
                d.other_profiles
            ),
            (
                true,
                RestorePoint::HighRisk,
                AfterUninstall::Scan,
                false,
                false
            ),
        );
        assert_eq!(d.start_values(true), StartValues::default());
        assert_eq!(d.start_values(false).watch, Some(true));
        assert_eq!(d.start_values(true).watch, Some(true));
        let cases = [
            (
                Prefs {
                    prefer_quiet: false,
                    ..d
                },
                "quiet=off\n",
            ),
            (
                Prefs {
                    restore_point: RestorePoint::Off,
                    ..d
                },
                "restore_point=off\n",
            ),
            (
                Prefs {
                    restore_point: RestorePoint::Always,
                    ..d
                },
                "restore_point=always\n",
            ),
            (
                Prefs {
                    after_uninstall: AfterUninstall::Ask,
                    ..d
                },
                "after_uninstall=ask\n",
            ),
            (
                Prefs {
                    show_weak: true,
                    ..d
                },
                "weak_matches=on\n",
            ),
            (
                Prefs {
                    other_profiles: true,
                    ..d
                },
                "other_profiles=on\n",
            ),
            (Prefs { watch: true, ..d }, "watch_opt_in=on\n"),
            (Prefs { watch: false, ..d }, "watch_opt_in=off\n"),
            (
                Prefs {
                    update_check: false,
                    ..d
                },
                "update_check=off\n",
            ),
        ];
        let dir = std::env::temp_dir().join(format!("purge-ui-start-{}", std::process::id()));
        let path = dir.join("ui-settings.ini");
        std::fs::create_dir_all(&dir).unwrap();
        for (prefs, line) in cases {
            let text = prefs.text();
            assert!(text.contains(line), "{line}: {text}");
            assert!(!text.lines().any(|line| line.starts_with("watch=")));
            assert_eq!(Prefs::parse(&text), prefs, "{line}");
            std::fs::write(&path, Prefs::default().text()).unwrap();
            Store::at(path.clone())
                .save(PrefChanges::between(&Prefs::default(), &prefs))
                .unwrap();
            assert_eq!(Store::at(path.clone()).load(), prefs, "{line}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_beta_settings_file_does_not_set_watching() {
        // The beta builds wrote `watch=` while the switch was hidden: that key is ignored either way,
        // and the default (on) applies.
        for old in ["watch=on", "watch=off"] {
            let prefs = Prefs::parse(&format!(
                "[purge-ui]\nversion=1\nquiet=off\nafter_uninstall=ask\n{old}\n"
            ));
            assert_eq!(
                prefs,
                Prefs {
                    prefer_quiet: false,
                    after_uninstall: AfterUninstall::Ask,
                    ..Prefs::default()
                },
                "{old}"
            );
            assert_eq!(prefs.start_values(false).watch, Some(true), "{old}");
        }
    }

    #[test]
    fn a_damaged_start_value_is_the_default() {
        for key in [
            "quiet",
            "restore_point",
            "after_uninstall",
            "weak_matches",
            "other_profiles",
            WATCH_OPT_IN,
        ] {
            for bad in ["", "maybe", "OFF ASK", "1", "\u{0}"] {
                let text = format!("[purge-ui]\nversion=1\n{key}={bad}\n");
                assert_eq!(Prefs::parse(&text), Prefs::default(), "{key}={bad:?}");
            }
        }
        // A file from before these keys keeps the defaults.
        assert_eq!(
            Prefs::parse("[purge-ui]\nversion=1\ndesign=bold\n"),
            Prefs::default()
        );
        assert_eq!(
            Prefs::parse("[purge-ui]\nversion=2\ntheme=bold\n"),
            Prefs::default()
        );
    }

    #[test]
    fn other_profiles_reach_no_scan_while_the_broker_does_not_serve_them() {
        let p = Prefs {
            other_profiles: true,
            ..Prefs::default()
        };
        assert_eq!(p.scan_other_profiles(), OTHER_PROFILES_SERVED);
        assert!(!Prefs::default().scan_other_profiles());
    }

    // ---- UI-FULLFROST ----

    #[test]
    fn the_records_bar_answer_round_trips_and_is_unanswered_when_missing() {
        assert!(!Prefs::default().records_bar_seen);
        assert!(!Prefs::parse("[purge-ui]\nversion=1\n").records_bar_seen);
        assert!(!Prefs::parse("[purge-ui]\nrecords_bar=maybe\n").records_bar_seen);
        let seen = Prefs {
            records_bar_seen: true,
            ..Prefs::default()
        };
        assert!(seen.text().contains("records_bar=seen"));
        assert_eq!(Prefs::parse(&seen.text()), seen);
        assert!(!Prefs::default().text().contains("records_bar"));
    }

    #[test]
    fn the_old_backdrop_keys_are_kept_as_they_were() {
        let p =
            Prefs::parse("[purge-ui]\nversion=2\nbackdrop_covers=window\nbackdrop_strength=35\n");
        assert_eq!(p.kept.covers, Some(Covers::Window));
        assert_eq!(p.kept.strength, Some(35));
        let text = p.text();
        assert!(text.contains("backdrop_covers=window\n"), "{text}");
        assert!(text.contains("backdrop_strength=35\n"), "{text}");
        assert_eq!(Prefs::parse(&text), p);
        // None saved: none written.
        let text = Prefs::default().text();
        assert!(!text.contains("backdrop_"), "{text}");
        assert!(!text.contains("transition"), "{text}");
        // Not understood: none; past the end: the end.
        let odd = Prefs::parse("[purge-ui]\nbackdrop_covers=everything\nbackdrop_strength=lots\n");
        assert_eq!(odd.kept, Kept::default());
        let big = Prefs::parse("[purge-ui]\nversion=1\nbackdrop_strength=250\n");
        assert_eq!(big.kept.strength, Some(100));
    }

    fn other_state() -> WindowState {
        WindowState::from_setting(
            r"x=10;y=20;w=900;h=700;max=0;scale=1;mon=\\.\DISPLAY2;monx=2560;mony=0;monw=1920;monh=1080",
        )
        .unwrap()
    }

    #[test]
    fn two_windows_on_one_file_keep_each_others_changes() {
        let profile = crate::mcp_bridge::tests::Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let mut a = Store::at(path.clone());
        let mut b = Store::at(path.clone());
        let a_prefs = a.load();
        let b_prefs = b.load();

        let b_change = Prefs {
            preset: Preset::Teal,
            ..b_prefs
        };
        b.save(PrefChanges::between(&b_prefs, &b_change)).unwrap();
        a.save_window(&a_prefs, state()).unwrap();
        let mut read = Store::at(path.clone());
        assert_eq!(read.load(), b_change, "A’s place save kept B’s setting");
        assert_eq!(read.window(), Some(state()));

        b.save_window(&b_change, other_state()).unwrap();
        let a_effective = Prefs {
            backdrop: true,
            ..a_prefs
        }; // Temporary --backdrop override.
        let a_change = Prefs {
            theme: ThemeChoice::Light,
            ..a_effective
        };
        a.save(PrefChanges::between(&a_effective, &a_change))
            .unwrap();
        let mut read = Store::at(path.clone());
        assert_eq!(
            read.load(),
            Prefs {
                theme: ThemeChoice::Light,
                ..b_change
            }
        );
        assert_eq!(read.window(), Some(other_state()));

        let b_later = Prefs {
            theme: ThemeChoice::Dark,
            sort: Some((crate::model::SortKey::Size, true)),
            records_bar_seen: true,
            ..b_change
        };
        b.save(PrefChanges::between(&b_change, &b_later)).unwrap();
        assert_eq!(
            Store::at(path.clone()).load(),
            b_later,
            "last explicit theme wins"
        );

        // A key this build does not know survives a place save.
        let text = std::fs::read_to_string(&path).unwrap() + "later_key=7\n";
        std::fs::write(&path, text).unwrap();
        a.save_window(&a_prefs, state()).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("later_key=7\n"), "{text}");
        assert_eq!(text.matches("window=").count(), 1, "{text}");
        assert_eq!(window_of(&text), Some(state()));
    }

    #[test]
    fn overlapping_preference_and_placement_writes_use_the_latest_file() {
        use std::sync::mpsc;

        let profile = crate::mcp_bridge::tests::Profile::new();
        let path = profile.outbox().with_file_name("ui-settings.ini");
        let mut a = Store::at(path.clone());
        let mut b = Store::at(path.clone());
        let a_prefs = a.load();
        let b_prefs = b.load();
        let (read, at_read) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        let (started, at_start) = mpsc::channel();
        let (done, at_done) = mpsc::channel();
        let first = std::thread::spawn(move || {
            a.update_settings(|text| {
                read.send(()).unwrap();
                wait.recv().unwrap();
                let mut prefs = text.map_or_else(Prefs::default, Prefs::parse);
                prefs.prefer_quiet = false;
                prefs.text()
            })
            .unwrap();
        });
        at_read.recv_timeout(Duration::from_secs(5)).unwrap();
        let second = std::thread::spawn(move || {
            started.send(()).unwrap();
            b.save_window(&b_prefs, other_state()).unwrap();
            let changed = Prefs {
                preset: Preset::Teal,
                ..b_prefs
            };
            b.save(PrefChanges::between(&b_prefs, &changed)).unwrap();
            done.send(()).unwrap();
        });
        at_start.recv_timeout(Duration::from_secs(5)).unwrap();
        let while_first_is_held = at_done.recv_timeout(Duration::from_millis(250));
        resume.send(()).unwrap();
        first.join().unwrap();
        second.join().unwrap();
        let mut fresh = Store::at(path);
        assert_eq!(
            fresh.load(),
            Prefs {
                prefer_quiet: false,
                preset: Preset::Teal,
                ..a_prefs
            }
        );
        assert_eq!(fresh.window(), Some(other_state()));
        assert_eq!(while_first_is_held, Err(mpsc::RecvTimeoutError::Timeout));
    }

    #[test]
    fn a_place_save_heals_a_damaged_file() {
        let dir = std::env::temp_dir().join(format!("purge-ui-heal-{}", std::process::id()));
        let path = dir.join("ui-settings.ini");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = Prefs {
            preset: Preset::Amber,
            ..Prefs::default()
        };
        for damaged in ["", "garbage \u{0}\n", "design=standard\nwindow=garbage\n"] {
            std::fs::write(&path, damaged).unwrap();
            let store = Store::at(path.clone());
            store.save_window(&p, state()).unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                text.starts_with("[purge-ui]\nversion=2\n"),
                "{damaged:?}: {text}"
            );
            assert_eq!(text.matches("window=").count(), 1, "{text}");
            let mut read = Store::at(path.clone());
            assert_eq!(read.load(), p, "{damaged:?}");
            assert_eq!(read.window(), Some(state()));
        }
        // A whole file keeps its other lines through a place save, as before.
        std::fs::write(&path, p.text() + "later_key=7\n").unwrap();
        Store::at(path.clone())
            .save_window(&Prefs::default(), state())
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("later_key=7\n"), "{text}");
        assert!(text.contains("colour=amber\n"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn no_store_saves_nothing() {
        let mut s = Store::none();
        assert_eq!(s.load(), Prefs::default());
        assert!(worker::Worker::start(s).is_none());
    }
}
