//! Scanner REG-NOTIFY (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-REG1): the notification settings Windows
//! keeps per app and user.
//!
//! # Where
//!
//! In each user hive looked at (`reg_privacy::user_sids`: a machine-wide app's every loaded user, a
//! per-user app's own user only):
//!
//! - `Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\<AUMID>` (whether the app may
//!   show banners, when it last did, how often the user dismissed them);
//! - `Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\<AUMID>` (its push channel
//!   setting).
//!
//! Each of the two keys is listed once (`subkeys()`); an entry looked at costs one `key_info()`. The
//! machine has no such keys: nothing under `HKLM` is read, so no machine-wide target can come of a
//! user's hive (Rule T has nothing to lower).
//!
//! # When an entry is the app's
//!
//! - Its name is, exactly, one of the fingerprint's AUMIDs (`Anchors::aumids`). That rests on the
//!   harvest's word alone, like CLS-AUMID's own key: `ChainedRef` to the AUMID, Tier B.
//! - Or its name is the AUMID Windows makes up for a program without one: the program's full path with
//!   `/` for `\` (`C:/Program Files/App/app.exe`). The path must be a plain full path (no `.`/`..`,
//!   device name, `%`, short name) of an `.exe` at or under an InstallRoot or in the exe set, and not a
//!   file of the user's own that outlived the uninstall: `ChainedRef` to the path, Tier A. A name in any
//!   other form (a known-folder GUID in front) is not decoded and not offered.
//!
//! # Package gone
//!
//! A packaged AUMID (`<PackageFamilyName>!<AppId>`) is offered only when no package of that family is
//! installed for anybody (`SystemSource::packages`). When the package list cannot be read, no packaged
//! AUMID is offered (one warning). Another installed app that has the AUMID among its anchors blocks
//! the entry (`ReferencedByOtherApp`); one whose root or records hold the program of a path AUMID does
//! too (`InsideOtherApp`, `ReferencedByOtherApp`).
//!
//! # What a candidate says
//!
//! `Target::RegKey` on the entry, `Action::DeleteKey`, `Category::Privacy`, the evidence above, and the
//! common blockers (Windows' own entries of this build are not offered at all). An entry with subkeys is
//! not the shape Windows writes and is not offered. The two lists are structural
//! (`purge_guard::containers::M4_VALUE_CONTAINERS`) and never candidates. The scanner is in
//! `UNVALIDATED_SCANNERS` (I5): at most Likely, never ticked, until the corpus gate.
//!
//! # Unknowns
//!
//! A list with more than [`MAX_ENTRIES`] entries is not looked at; a key that cannot be read (anything
//! but "not found") offers nothing; each adds one scan warning.

use std::collections::HashSet;

use purge_guard::prefix;
use purge_model::{Action, AnchorKind, Blocker, Candidate, Category, RootKind, Target, Tier};
use purge_source::types::SourceError;

use crate::com_class::warn_unread;
use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::has_extension;
use crate::reg_exekeyed::{MAX_NAME_LEN, plain_path};
use crate::reg_privacy::user_sids;

/// The scanner's catalog id.
pub const ID: &str = "REG-NOTIFY";

/// The most entries of one list looked at; a longer list is not looked at at all.
pub const MAX_ENTRIES: usize = 4096;

/// The two lists below a user hive.
pub const STORES: [&str; 2] = [
    r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings",
    r"Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup",
];

/// What the scanner reads.
const ROOTS: &[RootSpec] = &[
    RootSpec::reg(
        r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings",
        Some(1),
    ),
    RootSpec::reg(
        r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\PushNotifications\Backup",
        Some(1),
    ),
];

/// The lists as the guard spells them (`purge_guard::containers::M4_VALUE_CONTAINERS`).
pub const VALUE_CONTAINERS: &[&str] = &[
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings",
    r"HKU\*\SOFTWARE\Microsoft\Windows\CurrentVersion\PushNotifications\Backup",
];

/// The REG-NOTIFY scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RegNotify;

impl Scanner for RegNotify {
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
        let aumids = own_aumids(ctx);
        let has_root = ctx.fp.roots.iter().any(|r| r.kind == RootKind::InstallRoot);
        if aumids.is_empty() && !has_root && ctx.fp.exes.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<Candidate> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut packages: Option<Option<Vec<String>>> = None;
        for sid in user_sids(ctx) {
            for store in STORES {
                let list = format!(r"HKU\{sid}\{store}");
                let entries = match ctx.reg.subkeys(&list) {
                    Ok(entries) => entries,
                    Err(SourceError::NotFound) => continue,
                    Err(e) => {
                        warn_unread(ctx, ID, &list, &e);
                        continue;
                    }
                };
                if entries.len() > MAX_ENTRIES {
                    ctx.ext.warn(
                        ID,
                        format!(
                            "{list}: more than {MAX_ENTRIES} entries; none of them is looked at"
                        ),
                    );
                    continue;
                }
                for entry in entries {
                    let Some(how) = matched(ctx, &aumids, &entry) else {
                        continue;
                    };
                    if let Some((family, _)) = entry.split_once('!') {
                        let families = packages.get_or_insert_with(|| installed_families(ctx));
                        let Some(families) = families else {
                            continue;
                        };
                        // The package is still installed (for somebody): its settings are its own.
                        if families.iter().any(|f| prefix::eq_ci(f, family)) {
                            continue;
                        }
                    }
                    let key = format!(r"{list}\{entry}");
                    match ctx.reg.key_info(&key) {
                        Ok(info) if info.n_subkeys == 0 => {}
                        Ok(_) => continue,
                        Err(e) => {
                            warn_unread(ctx, ID, &key, &e);
                            continue;
                        }
                    }
                    let target = Target::RegKey { path: key };
                    if ctx.in_baseline(&target) {
                        continue;
                    }
                    let mut b = ctx.candidate(ID, target, Action::DeleteKey, Category::Privacy);
                    let added = match &how {
                        Match::Aumid(aumid) => b.chained_ref(Tier::B, aumid),
                        Match::Path(path) => b.chained_ref(Tier::A, path),
                    };
                    if !added {
                        continue;
                    }
                    if let Match::Path(path) = &how {
                        for blocker in ctx.other_apps.path_blockers(path) {
                            if matches!(
                                blocker,
                                Blocker::InsideOtherApp { .. }
                                    | Blocker::ReferencedByOtherApp { .. }
                            ) {
                                b.blocker(blocker);
                            }
                        }
                        for blocker in ctx.msi_blockers(&Target::Path { path: path.clone() }) {
                            b.blocker(blocker);
                        }
                    }
                    if let Some(blocker) = ctx.other_apps.anchor_blocker(AnchorKind::Aumid, &entry)
                    {
                        b.blocker(blocker);
                    }
                    b.common_blockers();
                    let candidate = b.build();
                    if seen.insert(candidate.id.0.clone()) {
                        out.push(candidate);
                    }
                }
            }
        }
        out
    }
}

/// How an entry is the app's.
enum Match {
    /// Its name is one of the fingerprint's AUMIDs.
    Aumid(String),
    /// Its name is the made-up AUMID of one of the app's programs, this canonical path.
    Path(String),
}

/// The fingerprint's AUMIDs that can be one key name, without repeats.
fn own_aumids(ctx: &ScanCtx<'_>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for aumid in &ctx.fp.anchors.aumids {
        let plain = !aumid.is_empty()
            && aumid.trim() == aumid
            && aumid.chars().count() <= MAX_NAME_LEN
            && !aumid.contains(prefix::SEP)
            && !aumid.chars().any(char::is_control);
        if plain && !out.iter().any(|a| prefix::eq_ci(a, aumid)) {
            out.push(aumid.clone());
        }
    }
    out
}

/// How the entry `name` is the app's, if it is.
fn matched(ctx: &ScanCtx<'_>, aumids: &[String], name: &str) -> Option<Match> {
    if name.chars().count() > MAX_NAME_LEN || name.chars().any(char::is_control) {
        return None;
    }
    if let Some(aumid) = aumids.iter().find(|a| prefix::eq_ci(a, name)) {
        return Some(Match::Aumid(aumid.clone()));
    }
    path_aumid(ctx, name).map(Match::Path)
}

/// The program a made-up AUMID names (`C:/Program Files/App/app.exe`), when it is one of the app's.
pub fn path_aumid(ctx: &ScanCtx<'_>, name: &str) -> Option<String> {
    if !name.contains('/') || name.contains(prefix::SEP) {
        return None;
    }
    let path = plain_path(ctx, &name.replace('/', r"\"))?;
    let exe = prefix::leaf(&path).is_some_and(|leaf| has_extension(leaf, &["exe"]));
    let own = ctx.inside_install_root(&path).is_some() || ctx.is_app_file(&path);
    (exe && own && !ctx.survived_unproven(&path)).then_some(path)
}

/// The families of every installed package; `None` (with a warning) when they cannot be listed.
fn installed_families(ctx: &ScanCtx<'_>) -> Option<Vec<String>> {
    match ctx.sys.packages() {
        Ok(packages) => Some(packages.into_iter().map(|p| p.family).collect()),
        Err(e) => {
            ctx.ext.warn(
                ID,
                format!(
                    "the installed packages could not be listed ({e}); no packaged app's \
                     notification settings are offered"
                ),
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed_and_the_lists_are_guard_containers() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
        for container in VALUE_CONTAINERS {
            assert!(
                purge_guard::containers::M4_VALUE_CONTAINERS.contains(container),
                "{container}"
            );
            assert!(ROOTS.iter().any(|r| r.pattern == *container), "{container}");
        }
    }
}
