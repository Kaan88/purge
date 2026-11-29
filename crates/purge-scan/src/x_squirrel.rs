//! Scanner X-SQUIRREL (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-X): what the Squirrel and
//! electron-builder updaters leave of an app they installed for the interactive user.
//!
//! # What is looked at
//!
//! - **Squirrel** keeps an app in `%LOCALAPPDATA%\<App>`: its own `Update.exe`, the downloaded
//!   `packages\` and `SquirrelSetup.log`. Only an **InstallRoot of the fingerprint** that is a folder
//!   directly inside the interactive user's `%LOCALAPPDATA%` is listed, and only when it is a Squirrel
//!   folder: it holds `Update.exe` or the app's recorded uninstaller is that `Update.exe`. Its direct
//!   entries named exactly `Update.exe` (a plain file), `packages` (a plain folder) and
//!   `SquirrelSetup.log` (a plain file) are offered, nothing else of it, and nothing named so anywhere
//!   else: a folder called `Update`, an app called "Update", another app's `Update.exe` or the shared
//!   `%LOCALAPPDATA%\SquirrelTemp\SquirrelSetup.log` are never matched, because no name is looked
//!   for outside the app's own roots.
//! - **electron-builder** keeps its update cache in `%LOCALAPPDATA%\<name>-updater`: a plain folder
//!   directly inside `%LOCALAPPDATA%` whose name is a **harvested token** of the app followed by
//!   `-updater` (the token not generic: `update-updater` of an app called "Update" is not matched).
//! - **electron-builder's `appId` key**, `HKU\<SID>\Software\<GUID>` (the per-user install record its
//!   NSIS installer writes): the key name must be a GUID and **equal to a harvested token** of the app;
//!   the key must have no subkeys. Nothing else in `Software` is looked at, and no name is guessed.
//!
//! # What a candidate says
//!
//! - `Update.exe`: `Quarantine`, `AppFiles`; `packages\`: `Quarantine`, `Cache`; `SquirrelSetup.log`:
//!   `Quarantine`, `AppData`. Evidence `InsideInstallRoot` (and `UninstallerArtifact` for the recorded
//!   uninstaller), with `NotGone` until verify-gone passed (as FS-INSTALLDIR).
//! - `<name>-updater`: `Quarantine`, `Cache`, evidence `HarvestedToken` on the folder's name.
//! - the `appId` key: `DeleteKey`, `Registration`, evidence `HarvestedToken` (which a key gets only
//!   with the exact baseline of this Windows; without one the key is not offered).
//!
//! Every candidate gets the common blockers; X-SQUIRREL is in `UNVALIDATED_SCANNERS` (I5), so each is
//! at most Likely and never ticked.
//!
//! # Reads
//!
//! One `list_dir()` per Squirrel root and one of `%LOCALAPPDATA%` when the app has tokens; a bounded walk
//! of each offered folder; one `key_info()` per `appId` key looked at.

use purge_guard::prefix;
use purge_model::{Action, Candidate, Category, RootKind, Target};
use purge_source::types::SourceError;

use crate::com_class::warn_unread;
use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};
use crate::fs_installdir::{Places, emit, is_plain_dir, join, measure, sized};
use crate::fs_prefetch::{canonical, listing, plain_name, same_canonical};
use crate::reg_diag::generic_stem;
use crate::reg_exekeyed::is_guid;
use crate::reg_privacy::user_sids;

/// The scanner's catalog id.
pub const ID: &str = "X-SQUIRREL";

/// Squirrel's own updater, in the app's folder.
pub const UPDATE_EXE: &str = "Update.exe";
/// Squirrel's package folder, in the app's folder.
pub const PACKAGES: &str = "packages";
/// Squirrel's setup log, in the app's folder.
pub const SETUP_LOG: &str = "SquirrelSetup.log";
/// The suffix of electron-builder's update cache folder.
pub const UPDATER_SUFFIX: &str = "-updater";

/// The locations the scanner reads: `%LOCALAPPDATA%` (the Squirrel roots, the update caches) and each
/// user hive's `Software` (the `appId` keys, one level).
const ROOTS: &[RootSpec] = &[
    RootSpec::fs(r"%LOCALAPPDATA%", None),
    RootSpec::reg(r"HKU\*\SOFTWARE", Some(1)),
];

/// The X-SQUIRREL scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XSquirrel;

impl Scanner for XSquirrel {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let mut out = Vec::new();
        let local = Places::of(ctx).local.and_then(|l| canonical(ctx, &l));
        if let Some(local) = local.as_deref() {
            squirrel_roots(ctx, local, &mut out);
            updater_caches(ctx, local, &mut out);
        }
        app_id_keys(ctx, &mut out);
        out
    }
}

/// The Squirrel items of every InstallRoot of the app directly inside `local`.
fn squirrel_roots(ctx: &ScanCtx<'_>, local: &str, out: &mut Vec<Candidate>) {
    for root in ctx
        .fp
        .roots
        .iter()
        .filter(|r| r.kind == RootKind::InstallRoot)
    {
        let Some(root) = same_canonical(ctx, &root.path) else {
            continue;
        };
        let direct = prefix::parent(&root).is_some_and(|p| prefix::is_same(p, local));
        if !direct {
            continue;
        }
        let Ok(meta) = ctx.fs.metadata(&root) else {
            continue;
        };
        if !is_plain_dir(&meta) {
            continue;
        }
        let Some(entries) = listing(ctx, ID, &root) else {
            continue;
        };
        let update = join(&root, UPDATE_EXE);
        let recorded = ctx
            .fp
            .uninstallers
            .iter()
            .any(|u| prefix::is_same(u, &update));
        let has_update = entries.iter().any(|e| {
            prefix::eq_ci(&e.name, UPDATE_EXE) && !e.meta.is_dir() && !e.meta.is_reparse_point()
        });
        if !recorded && !has_update {
            continue;
        }
        for entry in &entries {
            if entry.meta.is_reparse_point() {
                continue;
            }
            let (want_dir, category) = if prefix::eq_ci(&entry.name, UPDATE_EXE) {
                (false, Category::AppFiles)
            } else if prefix::eq_ci(&entry.name, PACKAGES) {
                (true, Category::Cache)
            } else if prefix::eq_ci(&entry.name, SETUP_LOG) {
                (false, Category::AppData)
            } else {
                continue;
            };
            if entry.meta.is_dir() != want_dir {
                continue;
            }
            let Some(path) = same_canonical(ctx, &join(&root, &entry.name)) else {
                continue;
            };
            let measured = measure(ctx, &path, &entry.meta);
            let mut b = ctx.candidate(ID, Target::Path { path }, Action::Quarantine, category);
            if !b.inside_install_root() {
                continue;
            }
            if recorded && prefix::eq_ci(&entry.name, UPDATE_EXE) {
                b.uninstaller_artifact("UninstallString");
            }
            sized(&mut b, &measured);
            b.require_verify_gone();
            b.common_blockers();
            emit(out, b);
        }
    }
}

/// The app's harvested tokens that can be a folder's or a key's whole name, without generic words.
fn own_tokens<'a>(ctx: &ScanCtx<'a>) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for token in &ctx.fp.tokens {
        let t = token.token.trim();
        if t.len() < 3 || !plain_name(t) || generic_stem(t) || t.contains(prefix::SEP) {
            continue;
        }
        if !out.iter().any(|o| prefix::eq_ci(o, t)) {
            out.push(t);
        }
    }
    out
}

/// electron-builder's `%LOCALAPPDATA%\<token>-updater` folders.
fn updater_caches(ctx: &ScanCtx<'_>, local: &str, out: &mut Vec<Candidate>) {
    let tokens = own_tokens(ctx);
    if tokens.is_empty() {
        return;
    }
    let Some(entries) = listing(ctx, ID, local) else {
        return;
    };
    for entry in &entries {
        if !is_plain_dir(&entry.meta) || !plain_name(&entry.name) {
            continue;
        }
        let Some(token) = updater_token(&entry.name, &tokens) else {
            continue;
        };
        let Some(path) = same_canonical(ctx, &join(local, &entry.name)) else {
            continue;
        };
        let measured = measure(ctx, &path, &entry.meta);
        let mut b = ctx.candidate(
            ID,
            Target::Path { path },
            Action::Quarantine,
            Category::Cache,
        );
        if !b.harvested_token(token) {
            continue;
        }
        sized(&mut b, &measured);
        b.common_blockers();
        emit(out, b);
    }
}

/// The token of `tokens` that `name` is followed by `-updater`, exactly (ignoring case).
pub fn updater_token<'t>(name: &str, tokens: &[&'t str]) -> Option<&'t str> {
    let cut = name.len().checked_sub(UPDATER_SUFFIX.len())?;
    if cut == 0 || !name.is_char_boundary(cut) || !name[cut..].eq_ignore_ascii_case(UPDATER_SUFFIX)
    {
        return None;
    }
    let stem = &name[..cut];
    tokens.iter().copied().find(|t| prefix::eq_ci(t, stem))
}

/// electron-builder's `HKU\<SID>\Software\<GUID>` keys named by a harvested token.
fn app_id_keys(ctx: &ScanCtx<'_>, out: &mut Vec<Candidate>) {
    let guids: Vec<&str> = own_tokens(ctx).into_iter().filter(|t| is_guid(t)).collect();
    if guids.is_empty() {
        return;
    }
    for sid in user_sids(ctx) {
        for guid in &guids {
            let key = format!(r"HKU\{sid}\Software\{guid}");
            match ctx.reg.key_info(&key) {
                Ok(info) if info.n_subkeys == 0 && !info.is_link => {
                    let target = Target::RegKey { path: key };
                    let mut b =
                        ctx.candidate(ID, target, Action::DeleteKey, Category::Registration);
                    if !b.harvested_token(guid) {
                        continue;
                    }
                    b.child_count(info.n_values);
                    b.common_blockers();
                    emit(out, b);
                }
                Ok(_) | Err(SourceError::NotFound) => {}
                Err(e) => warn_unread(ctx, ID, &key, &e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_well_formed() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
    }

    #[test]
    fn updater_names() {
        let tokens = ["obsidian", "Signal"];
        assert_eq!(updater_token("obsidian-updater", &tokens), Some("obsidian"));
        assert_eq!(updater_token("SIGNAL-Updater", &tokens), Some("Signal"));
        for bad in [
            "-updater",
            "updater",
            "obsidian",
            "obsidian-updater2",
            "my-obsidian-updater",
            "obsidian_updater",
            "",
        ] {
            assert_eq!(updater_token(bad, &tokens), None, "{bad}");
        }
    }
}
