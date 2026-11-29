//! Scanner REG-EXEKEYED (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-REG1): settings Windows and Internet
//! Explorer keep per program, keyed by the program's file name or its full path.
//!
//! # Where
//!
//! - `MediaPlayer\ShimInclusionList\<exe>` (the machine's, both views): one empty key per program.
//! - `Internet Explorer\Main\FeatureControl\FEATURE_*` (the machine's, both views, and every user hive
//!   looked at): one value per program in each feature key, named `<exe>`.
//! - `Internet Explorer\Low Rights\{ElevationPolicy,DragDrop}\{GUID}` (the same hives): one key per
//!   program, `AppName` + `AppPath` + `Policy`.
//! - `HKU\<SID>\System\GameConfigStore\Children\<GUID>`: one key per program the game bar matched,
//!   `MatchedExeFullPath` beside counters and flags.
//! - `DirectInput\<EXE><16 hex>` (the machine's below the control set, and each user's own
//!   `System\CurrentControlSet`): one key per program that used DirectInput, the hex digits the
//!   image's link time stamp and size.
//!
//! The users are those of REG-PRIVACY (`reg_privacy::user_sids`): a machine-wide app's every loaded
//! user, a per-user app's own user only. Every location is read through named keys (`subkeys()`, then
//! one `values()` or `key_info()` per entry looked at); the reference walk is not used.
//!
//! # By name: the unique-name rule
//!
//! `ShimInclusionList`, `FEATURE_*` and `DirectInput` name a program by its **file name** only. A name is
//! the app's ([`unique_exe_names`]) only when it is the file name of an `.exe` of the fingerprint's exe
//! set that lies in an InstallRoot, and
//!
//! - it is no generic installer name (`reg_diag::generic_stem`: `setup.exe`, `unins000.exe`, ...) and
//!   not one of the app's recorded uninstallers;
//! - no other installed program ships an exe of that name: another app's exe anchors or the files its
//!   records name, another installed MSI product's component file, a service, task or firewall
//!   program outside the app (`reg_diag::stem_of_other_app`), or an `App Paths\<exe>` that registers a
//!   program elsewhere (`reg_diag::AppPaths`);
//! - Windows ships no file of that name in `%WINDIR%`, `System32` or `SysWOW64` (present or unknown
//!   counts as shipped);
//! - the exe did not outlive the uninstall without the installer's log naming it
//!   (`ScanCtx::survived_unproven`: a file of the user's own in the app's folder).
//!
//! That is a name and nothing else, so its evidence is `ChainedRef` to the exe, lowered to Tier B
//! (at most Likely, whatever I5 says). `DirectInput` keys hold no path at all, so they are never
//! offered for deletion: they are listed `ReportOnly`.
//!
//! # By path
//!
//! `Low Rights` and `GameConfigStore\Children` name the program by its full path. Such a key is offered
//! whole (`DeleteKey`, `ChainedRef` Tier A to the path) only when every part of it is covered:
//!
//! - `Low Rights\...\{GUID}`: the key holds exactly `AppName`, `AppPath` and a numeric `Policy` (no
//!   `CLSID` entry, no other value, no subkey), and `AppPath\AppName` is a plain full path at or under
//!   an InstallRoot or a file of the exe set;
//! - `Children\<GUID>`: `MatchedExeFullPath` is such a path, every other string value that is a drive
//!   path is one too, and the key has no subkey.
//!
//! A bare file name never matches here: another product's `app.exe` elsewhere is not the app's.
//!
//! # Never
//!
//! The lists themselves (`ShimInclusionList`, `FeatureControl` and every `FEATURE_*` key, the two
//! `Low Rights` lists, `GameConfigStore\Children`, both `DirectInput` keys) are structural: they are in
//! the guard's `M4_VALUE_CONTAINERS` (the M1a table for `ShimInclusionList`) and are never candidates.
//! Neither is a `ShimInclusionList` entry that holds anything, an entry whose name or text is hostile
//! (a separator, a `.`/`..` segment, a device name, an unexpanded `%NAME%`, more than [`MAX_NAME_LEN`]
//! or [`MAX_PATH_LEN`] characters), or a target the clean Windows of this build has.
//!
//! # What a candidate says
//!
//! | Location | Target, action | Category | Evidence |
//! |---|---|---|---|
//! | `ShimInclusionList\<exe>` | key, `DeleteKey` | Registration | `ChainedRef` (Key), Tier B |
//! | `FEATURE_*` `<exe>` | value, `DeleteValue` | Registration | `ChainedRef` (Value), Tier B |
//! | `Low Rights\...\{GUID}` | key, `DeleteKey` | Registration | `ChainedRef` (Key), Tier A |
//! | `Children\<GUID>` | key, `DeleteKey` | Privacy | `ChainedRef` (Key), Tier A |
//! | `DirectInput\<EXE>…` | key, `ReportOnly` | Privacy | `ChainedRef` (Key), Tier B |
//!
//! Blockers: the common ones (keys) or the baseline, existed-before and other-app ones (values); for a
//! path match also the named file's (another app's root at or around it, another app's record of it,
//! another product's MSI component on it). The scanner is in `UNVALIDATED_SCANNERS` (I5): every
//! candidate is at most Likely and never ticked until the corpus gate.
//!
//! # Reads and unknowns
//!
//! A list with more than [`MAX_ENTRIES`] entries is not looked at (one warning). A key that cannot be
//! read (anything but "not found") offers nothing from it and adds one scan warning.

use std::collections::HashSet;

use purge_guard::canon::canon_path;
use purge_guard::prefix;
use purge_model::{Action, Blocker, Candidate, Category, RootKind, Target, Tier};
use purge_source::types::{KeyInfo, RegValue, SourceError};

use crate::com_class::warn_unread;
use crate::framework::{AppIdentityView, CandidateBuilder, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::{has_extension, stem};
use crate::reg_diag::{AppPaths, generic_stem, stem_of_other_app};
use crate::reg_privacy::user_sids;

/// The scanner's catalog id.
pub const ID: &str = "REG-EXEKEYED";

/// The most entries of one list looked at; a longer list is not looked at at all.
pub const MAX_ENTRIES: usize = 1024;

/// The longest key or value name taken as a program's name (the registry's own limit).
pub const MAX_NAME_LEN: usize = 255;

/// The longest path text read as a program's path.
pub const MAX_PATH_LEN: usize = 1024;

/// `ShimInclusionList` in both views.
pub const SHIM_LISTS: [&str; 2] = [
    r"HKLM\SOFTWARE\Microsoft\MediaPlayer\ShimInclusionList",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\MediaPlayer\ShimInclusionList",
];

/// The machine's `SOFTWARE` in both views.
pub const MACHINE_SOFTWARE: [&str; 2] = [r"HKLM\SOFTWARE", r"HKLM\SOFTWARE\WOW6432Node"];

/// `FeatureControl` below a `SOFTWARE` key.
pub const FEATURE_CONTROL: &str = r"Microsoft\Internet Explorer\Main\FeatureControl";

/// The prefix of a feature key's name.
pub const FEATURE_PREFIX: &str = "FEATURE_";

/// The two `Low Rights` lists below a `SOFTWARE` key.
pub const LOW_RIGHTS: [&str; 2] = [
    r"Microsoft\Internet Explorer\Low Rights\ElevationPolicy",
    r"Microsoft\Internet Explorer\Low Rights\DragDrop",
];

/// `GameConfigStore\Children` below a user hive.
pub const GAME_CHILDREN: &str = r"System\GameConfigStore\Children";

/// The value of a `Children` entry that names the program.
pub const GAME_EXE_VALUE: &str = "MatchedExeFullPath";

/// The machine's `DirectInput` key.
pub const DIRECTINPUT_MACHINE: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\MediaProperties\PrivateProperties\DirectInput";

/// The `DirectInput` key below a user hive.
pub const DIRECTINPUT_USER: &str =
    r"System\CurrentControlSet\Control\MediaProperties\PrivateProperties\DirectInput";

/// Why name-only evidence is lowered.
const NAME_ONLY: &str = "the entry is named after the app's exe, and the name is all";

/// Why a `DirectInput` key is report-only.
const DIRECTINPUT_WHY: &str =
    "a DirectInput key holds the exe's file name and image stamp, never its path";

/// What the scanner reads.
const ROOTS: &[RootSpec] = &[
    RootSpec::reg(
        r"HKLM\SOFTWARE\Microsoft\MediaPlayer\ShimInclusionList",
        Some(1),
    ),
    RootSpec::reg(
        r"*\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl",
        Some(1),
    ),
    RootSpec::reg(
        r"*\SOFTWARE\Microsoft\Internet Explorer\Low Rights\ElevationPolicy",
        Some(1),
    ),
    RootSpec::reg(
        r"*\SOFTWARE\Microsoft\Internet Explorer\Low Rights\DragDrop",
        Some(1),
    ),
    RootSpec::reg(r"HKU\*\System\GameConfigStore\Children", Some(1)),
    RootSpec::reg(
        r"HKLM\SYSTEM\CurrentControlSet\Control\MediaProperties\PrivateProperties\DirectInput",
        Some(1),
    ),
    RootSpec::reg(
        r"HKU\*\System\*\Control\MediaProperties\PrivateProperties\DirectInput",
        Some(1),
    ),
];

/// The lists as the guard spells them: `ShimInclusionList` from the M1a table
/// (`purge_guard::containers::VALUE_CONTAINERS`), the rest from `M4_VALUE_CONTAINERS`.
pub const VALUE_CONTAINERS: &[&str] = &[
    r"HKLM\SOFTWARE\Microsoft\MediaPlayer\ShimInclusionList",
    r"*\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl",
    r"*\SOFTWARE\Microsoft\Internet Explorer\Main\FeatureControl\*",
    r"*\SOFTWARE\Microsoft\Internet Explorer\Low Rights\ElevationPolicy",
    r"*\SOFTWARE\Microsoft\Internet Explorer\Low Rights\DragDrop",
    r"HKU\*\System\GameConfigStore\Children",
    r"HKLM\SYSTEM\CurrentControlSet\Control\MediaProperties\PrivateProperties\DirectInput",
    r"HKU\*\System\*\Control\MediaProperties\PrivateProperties\DirectInput",
];

/// The REG-EXEKEYED scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegExeKeyed;

impl Scanner for RegExeKeyed {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn value_containers(&self) -> &[&'static str] {
        VALUE_CONTAINERS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        // Without an InstallRoot nothing here can be shown to be the app's.
        if !ctx.fp.roots.iter().any(|r| r.kind == RootKind::InstallRoot) {
            return Vec::new();
        }
        let sids = user_sids(ctx);
        let software: Vec<String> = MACHINE_SOFTWARE
            .iter()
            .map(|s| (*s).to_owned())
            .chain(sids.iter().map(|sid| format!(r"HKU\{sid}\Software")))
            .collect();
        let mut scan = Scan {
            ctx,
            out: Vec::new(),
            seen: HashSet::new(),
        };
        let names = unique_exe_names(ctx);
        if !names.is_empty() {
            for list in SHIM_LISTS {
                scan.shim_list(list, &names);
            }
            for base in &software {
                scan.feature_control(&format!(r"{base}\{FEATURE_CONTROL}"), &names);
            }
            scan.direct_input(DIRECTINPUT_MACHINE, &names);
            for sid in &sids {
                scan.direct_input(&format!(r"HKU\{sid}\{DIRECTINPUT_USER}"), &names);
            }
        }
        for base in &software {
            for list in LOW_RIGHTS {
                scan.low_rights(&format!(r"{base}\{list}"));
            }
        }
        for sid in &sids {
            scan.game_children(&format!(r"HKU\{sid}\{GAME_CHILDREN}"));
        }
        scan.out
    }
}

/// One exe name of the app that passed the unique-name rule, and the exe it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExeName {
    /// The file name, as the exe set spells it.
    pub name: String,
    /// The exe's canonical path.
    pub path: String,
}

/// The app's exe names that name the app alone (see the module documentation), one per name.
pub fn unique_exe_names(ctx: &ScanCtx<'_>) -> Vec<ExeName> {
    unique_exe_names_as(ctx, ID)
}

/// [`unique_exe_names`] for another scanner that attributes by exe name (REG-DIAG's HeapLeakDetection,
/// M4-SCAN-REG2): an `App Paths` listing that cannot be read is warned about under `scanner`.
pub fn unique_exe_names_as(ctx: &ScanCtx<'_>, scanner: &'static str) -> Vec<ExeName> {
    let fp = ctx.fp;
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<ExeName> = Vec::new();
    let mut app_paths = AppPaths::new(scanner);
    for exe in &fp.exes {
        let Some(name) = prefix::leaf(&exe.path) else {
            continue;
        };
        if !has_extension(name, &["exe"]) || !plain_name(name) {
            continue;
        }
        if !seen.insert(prefix::fold(name)) {
            continue;
        }
        let stem_text = stem(name);
        let uninstaller = fp
            .uninstallers
            .iter()
            .any(|u| prefix::is_same(u, &exe.path));
        if ctx.inside_install_root(&exe.path).is_none()
            || uninstaller
            || generic_stem(stem_text)
            || ctx.survived_unproven(&exe.path)
            || stem_of_other_app(ctx, stem_text)
            || windows_ships(ctx, name)
            || app_paths.foreign(ctx, stem_text)
        {
            continue;
        }
        out.push(ExeName {
            name: name.to_owned(),
            path: exe.path.clone(),
        });
    }
    out
}

/// Whether Windows has a file `name` in `%WINDIR%`, `System32` or `SysWOW64`, or the source cannot
/// tell.
fn windows_ships(ctx: &ScanCtx<'_>, name: &str) -> bool {
    let windir = ctx.guard.windir.trim().trim_end_matches(prefix::SEP);
    if windir.is_empty() {
        return true;
    }
    ["", r"\System32", r"\SysWOW64"]
        .iter()
        .any(|dir| !ctx.fs.exists(&format!(r"{windir}{dir}\{name}")).is_absent())
}

/// Whether `name` can be one key or value name standing for one program: not empty, at most
/// [`MAX_NAME_LEN`] characters, no separator, wildcard, quote, colon or control character, and not
/// made of dots only.
pub fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_NAME_LEN
        && name.trim() == name
        && !name.chars().any(|c| {
            c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        && !name.bytes().all(|b| b == b'.')
}

/// `text` as a canonical full drive path, or `None` when it is anything else: too long, relative or
/// UNC, holding `%`, a `.`/`..` segment, a device name or a short-name segment the guard cannot vouch
/// for. The canonical form must spell the same path (case aside), so nothing is resolved on the way.
pub fn plain_path(ctx: &ScanCtx<'_>, text: &str) -> Option<String> {
    if text.chars().count() > MAX_PATH_LEN || text.contains(['%', '/']) {
        return None;
    }
    let b = text.as_bytes();
    if !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return None;
    }
    let canon = canon_path(text, ctx.guard, None).ok()?;
    (!canon.needs_long_name && prefix::is_same(&canon.path, text)).then_some(canon.path)
}

/// Whether `name` is a GUID, with or without braces.
pub fn is_guid(name: &str) -> bool {
    let inner = name
        .strip_prefix('{')
        .and_then(|n| n.strip_suffix('}'))
        .unwrap_or(name);
    let groups: Vec<&str> = inner.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8usize, 4, 4, 4, 12])
            .all(|(g, len)| g.len() == len && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The exe name of a `DirectInput` entry `<EXE><8 hex stamp><8 hex size>`; `None` for any other name
/// (a device's `VID_…&PID_…` key, `MostRecentApplication`).
pub fn direct_input_exe(name: &str) -> Option<&str> {
    if !plain_name(name) || !name.is_ascii() || name.len() <= 16 + 4 {
        return None;
    }
    let (exe, hex) = name.split_at(name.len() - 16);
    (hex.bytes().all(|b| b.is_ascii_hexdigit()) && has_extension(exe, &["exe"]) && plain_name(exe))
        .then_some(exe)
}

/// The blockers the program a key names gives it: another product's MSI component on it, another
/// app's root at or around it, another app's record of it.
fn file_blockers(ctx: &ScanCtx<'_>, path: &str) -> Vec<Blocker> {
    let mut out = ctx.msi_blockers(&Target::Path {
        path: path.to_owned(),
    });
    for blocker in ctx.other_apps.path_blockers(path) {
        if matches!(
            blocker,
            Blocker::InsideOtherApp { .. } | Blocker::ReferencedByOtherApp { .. }
        ) && !out.contains(&blocker)
        {
            out.push(blocker);
        }
    }
    out
}

/// Whether `path` is the app's by its path: at or under an InstallRoot, or a file of the exe set, and
/// not a file of the user's own that outlived the uninstall.
fn own_path(ctx: &ScanCtx<'_>, path: &str) -> bool {
    (ctx.inside_install_root(path).is_some() || ctx.is_app_file(path))
        && !ctx.survived_unproven(path)
}

/// One scan's state.
struct Scan<'s, 'c> {
    ctx: &'s ScanCtx<'c>,
    out: Vec<Candidate>,
    /// The ids of the candidates offered so far.
    seen: HashSet<String>,
}

impl Scan<'_, '_> {
    /// The subkeys of a list, or `None` when it is absent, cannot be read or is too long to look at.
    fn entries(&self, key: &str) -> Option<Vec<String>> {
        let names = match self.ctx.reg.subkeys(key) {
            Ok(names) => names,
            Err(SourceError::NotFound) => return None,
            Err(e) => {
                warn_unread(self.ctx, ID, key, &e);
                return None;
            }
        };
        if names.len() > MAX_ENTRIES {
            self.ctx.ext.warn(
                ID,
                format!("{key}: more than {MAX_ENTRIES} entries; none of them is looked at"),
            );
            return None;
        }
        Some(names)
    }

    /// The values of `key`; `None` when it is absent or cannot be read.
    fn values(&self, key: &str) -> Option<Vec<RegValue>> {
        match self.ctx.reg.values(key) {
            Ok(values) => Some(values),
            Err(SourceError::NotFound) => None,
            Err(e) => {
                warn_unread(self.ctx, ID, key, &e);
                None
            }
        }
    }

    /// The key's counts; `None` when it cannot be read.
    fn info(&self, key: &str) -> Option<KeyInfo> {
        match self.ctx.reg.key_info(key) {
            Ok(info) => Some(info),
            Err(e) => {
                warn_unread(self.ctx, ID, key, &e);
                None
            }
        }
    }

    /// Keeps the candidate unless one on the same target was kept already.
    fn push(&mut self, b: CandidateBuilder<'_>) {
        let candidate = b.build();
        if self.seen.insert(candidate.id.0.clone()) {
            self.out.push(candidate);
        }
    }

    /// `ShimInclusionList\<exe>`: an empty key named after one of `names`.
    fn shim_list(&mut self, list: &str, names: &[ExeName]) {
        let ctx = self.ctx;
        let Some(entries) = self.entries(list) else {
            return;
        };
        for entry in entries {
            let Some(exe) = names.iter().find(|n| prefix::eq_ci(&n.name, &entry)) else {
                continue;
            };
            let key = format!(r"{list}\{entry}");
            // Anything in the key is not shown to be the app's: the key is offered only empty.
            if !self
                .info(&key)
                .is_some_and(|i| i.n_values == 0 && i.n_subkeys == 0)
            {
                continue;
            }
            let target = Target::RegKey { path: key };
            if ctx.in_baseline(&target) {
                continue;
            }
            let mut b = ctx.candidate(ID, target, Action::DeleteKey, Category::Registration);
            if !b.chained_ref(Tier::A, &exe.path) {
                continue;
            }
            b.cap_at_tier_b(NAME_ONLY);
            b.common_blockers();
            self.push(b);
        }
    }

    /// `FeatureControl\FEATURE_*`: the values named after one of `names`.
    fn feature_control(&mut self, control: &str, names: &[ExeName]) {
        let ctx = self.ctx;
        let Some(features) = self.entries(control) else {
            return;
        };
        for feature in features {
            let is_feature = feature
                .get(..FEATURE_PREFIX.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(FEATURE_PREFIX));
            if !is_feature || !plain_name(&feature) {
                continue;
            }
            let key = format!(r"{control}\{feature}");
            let Some(values) = self.values(&key) else {
                continue;
            };
            for value in values {
                let Some(exe) = names.iter().find(|n| prefix::eq_ci(&n.name, &value.name)) else {
                    continue;
                };
                let target = Target::RegValue {
                    path: key.clone(),
                    name: value.name.clone(),
                };
                if ctx.in_baseline(&target) {
                    continue;
                }
                let mut b = ctx.candidate(ID, target, Action::DeleteValue, Category::Registration);
                if !b.chained_ref(Tier::A, &exe.path) {
                    continue;
                }
                b.cap_at_tier_b(NAME_ONLY);
                b.baseline_blocker()
                    .existed_before_blocker()
                    .other_app_blockers();
                self.push(b);
            }
        }
    }

    /// `DirectInput\<EXE><stamp><size>`: report-only, the name is all there is.
    fn direct_input(&mut self, list: &str, names: &[ExeName]) {
        let ctx = self.ctx;
        let Some(entries) = self.entries(list) else {
            return;
        };
        for entry in entries {
            let Some(exe_name) = direct_input_exe(&entry) else {
                continue;
            };
            let Some(exe) = names.iter().find(|n| prefix::eq_ci(&n.name, exe_name)) else {
                continue;
            };
            let target = Target::RegKey {
                path: format!(r"{list}\{entry}"),
            };
            if ctx.in_baseline(&target) {
                continue;
            }
            let mut b = ctx.candidate(ID, target, Action::ReportOnly, Category::Privacy);
            if !b.chained_ref(Tier::A, &exe.path) {
                continue;
            }
            b.cap_at_tier_b(DIRECTINPUT_WHY);
            b.common_blockers();
            self.push(b);
        }
    }

    /// `Low Rights\{ElevationPolicy,DragDrop}\{GUID}`: offered whole when it names one program of the
    /// app by its path and holds nothing else.
    fn low_rights(&mut self, list: &str) {
        let ctx = self.ctx;
        let Some(entries) = self.entries(list) else {
            return;
        };
        for entry in entries {
            if !is_guid(&entry) {
                continue;
            }
            let key = format!(r"{list}\{entry}");
            let Some(values) = self.values(&key) else {
                continue;
            };
            let Some(path) = low_rights_program(ctx, &values) else {
                continue;
            };
            if !own_path(ctx, &path) || !self.info(&key).is_some_and(|i| i.n_subkeys == 0) {
                continue;
            }
            let target = Target::RegKey { path: key };
            if ctx.in_baseline(&target) {
                continue;
            }
            let mut b = ctx.candidate(ID, target, Action::DeleteKey, Category::Registration);
            if !b.chained_ref(Tier::A, &path) {
                continue;
            }
            for blocker in file_blockers(ctx, &path) {
                b.blocker(blocker);
            }
            b.common_blockers();
            self.push(b);
        }
    }

    /// `GameConfigStore\Children\<GUID>`: offered whole when its program is the app's by its path and
    /// every other path in it is too.
    fn game_children(&mut self, list: &str) {
        let ctx = self.ctx;
        let Some(entries) = self.entries(list) else {
            return;
        };
        for entry in entries {
            if !is_guid(&entry) {
                continue;
            }
            let key = format!(r"{list}\{entry}");
            let Some(values) = self.values(&key) else {
                continue;
            };
            let Some(path) = game_program(ctx, &values) else {
                continue;
            };
            if !own_path(ctx, &path) || !self.info(&key).is_some_and(|i| i.n_subkeys == 0) {
                continue;
            }
            let target = Target::RegKey { path: key };
            if ctx.in_baseline(&target) {
                continue;
            }
            let mut b = ctx.candidate(ID, target, Action::DeleteKey, Category::Privacy);
            if !b.chained_ref(Tier::A, &path) {
                continue;
            }
            for blocker in file_blockers(ctx, &path) {
                b.blocker(blocker);
            }
            b.common_blockers();
            self.push(b);
        }
    }
}

/// The program a `Low Rights` entry names (`AppPath\AppName`), when the entry holds exactly
/// `AppName`, `AppPath` and a numeric `Policy`, each read in full; `None` otherwise.
fn low_rights_program(ctx: &ScanCtx<'_>, values: &[RegValue]) -> Option<String> {
    let mut name: Option<String> = None;
    let mut dir: Option<String> = None;
    let mut policy = false;
    for value in values {
        if !value.data.is_complete() {
            return None;
        }
        let text = || {
            value
                .data
                .string()
                .filter(|_| !value.data.has_text_after_nul())
        };
        if value.name.eq_ignore_ascii_case("AppName") && name.is_none() {
            name = Some(text()?);
        } else if value.name.eq_ignore_ascii_case("AppPath") && dir.is_none() {
            dir = Some(text()?);
        } else if value.name.eq_ignore_ascii_case("Policy") && !policy {
            value.data.dword()?;
            policy = true;
        } else {
            // A `CLSID` entry, the default value, anything else: not the shape of one program.
            return None;
        }
    }
    let (name, dir) = (name?, dir?);
    if !policy || !plain_name(&name) || !has_extension(&name, &["exe"]) {
        return None;
    }
    let dir = plain_path(ctx, dir.trim_end_matches(prefix::SEP))?;
    plain_path(ctx, &format!(r"{dir}\{name}"))
}

/// The program a `GameConfigStore\Children` entry names (`MatchedExeFullPath`), when that is a plain
/// path of the app's and every other string value shaped like a drive path is one too; `None`
/// otherwise.
fn game_program(ctx: &ScanCtx<'_>, values: &[RegValue]) -> Option<String> {
    let mut program: Option<String> = None;
    for value in values {
        let is_exe = value.name.eq_ignore_ascii_case(GAME_EXE_VALUE);
        let Some(text) = value.data.string() else {
            if is_exe {
                return None;
            }
            continue;
        };
        let drive_path = {
            let b = text.as_bytes();
            b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
        };
        if !is_exe && !drive_path {
            continue;
        }
        if !value.data.is_complete() || value.data.has_text_after_nul() {
            return None;
        }
        let path = plain_path(ctx, &text)?;
        if is_exe {
            let exe = prefix::leaf(&path).is_some_and(|leaf| has_extension(leaf, &["exe"]));
            if program.is_some() || !exe {
                return None;
            }
            program = Some(path);
        } else if !own_path(ctx, &path) {
            return None;
        }
    }
    program
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed_and_the_lists_are_guard_containers() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
        let guard: Vec<&str> = purge_guard::containers::all_value_containers().collect();
        for container in VALUE_CONTAINERS {
            assert!(guard.contains(container), "{container}");
            let folded = container.to_ascii_lowercase();
            assert!(
                ROOTS.iter().any(|r| {
                    let root = r.pattern.to_ascii_lowercase();
                    folded == root || folded.starts_with(&format!("{root}\\"))
                }),
                "{container}"
            );
        }
        for container in &VALUE_CONTAINERS[1..] {
            assert!(
                purge_guard::containers::M4_VALUE_CONTAINERS.contains(container),
                "{container}"
            );
        }
    }

    #[test]
    fn direct_input_names() {
        assert_eq!(direct_input_exe("APP.EXE5F3A2B1C00012345"), Some("APP.EXE"));
        assert_eq!(direct_input_exe("app.exe5f3a2b1c0001234g"), None);
        assert_eq!(direct_input_exe("VID_040A&PID_2814"), None);
        assert_eq!(direct_input_exe("MostRecentApplication"), None);
        assert_eq!(direct_input_exe("APP.DLL5F3A2B1C00012345"), None);
        assert_eq!(direct_input_exe(".EXE5F3A2B1C00012345"), None);
        assert_eq!(direct_input_exe("A.EXE5F3A2B1C0001234"), None);
    }

    #[test]
    fn guids_and_names() {
        assert!(is_guid("{054aae20-4bea-4347-8a35-64a533254a9d}"));
        assert!(is_guid("00659a73-0947-45b7-a047-53a5a1de9b68"));
        assert!(!is_guid("{054aae20-4bea-4347-8a35-64a533254a9}"));
        assert!(!is_guid("app.exe"));
        assert!(plain_name("app.exe"));
        assert!(!plain_name(".."));
        assert!(!plain_name(r"..\app.exe"));
        assert!(!plain_name("app.exe:stream"));
        assert!(!plain_name(&"a".repeat(MAX_NAME_LEN + 1)));
        assert!(!plain_name(" app.exe"));
    }
}
