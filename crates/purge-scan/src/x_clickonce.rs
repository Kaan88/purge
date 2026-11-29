//! Scanner X-CLICKONCE (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-X): the folders of the ClickOnce
//! application store (`%LOCALAPPDATA%\Apps\2.0`) that hold the removed app. **Report-only** (I7):
//! the store is Windows-managed and opaque (its `manifests` and the `Deployment\SideBySide` registry
//! state must agree with the folders), so the only safe way to remove a ClickOnce app is Windows' own
//! maintenance (`dfshim.dll,ShArpMaintain`, "Uninstall" in Settings > Apps).
//!
//! # What is looked at
//!
//! Nothing is searched for by name. For every path the fingerprint records (its roots of every kind
//! and its exe set) that is a clean absolute path inside the interactive user's
//! `%LOCALAPPDATA%\Apps\2.0`, the store folder that holds it is taken:
//! `Apps\2.0\<a>\<b>\<component>` (or `Apps\2.0\Data\<a>\<b>\<component>` for a data folder). Shared
//! parts of the store are never reported: not `Apps\2.0` itself, not `<a>` or `<a>\<b>`, not a
//! `manifests` folder. The folder must be a plain folder now (no reparse point), named so that the
//! guard reads it as written.
//!
//! # What a candidate says
//!
//! `Target::Path` (the component folder), **`Action::ReportOnly`**, `Category::Package`, with a note
//! that Windows removes ClickOnce apps. Evidence: the recorded path it holds (`ChainedRef` to it,
//! recorded with Value scope as FS-PREFETCH's name evidence, Tier B). Size and file count from one
//! bounded walk. Never in a plan. The `Deployment\SideBySide` registry state is not reported (it
//! cannot be tied to one app without parsing the store's manifests).

use purge_guard::prefix;
use purge_model::{
    Action, AnchorKind, AnchorRef, Candidate, Category, Evidence, Facts, Scope, Target, Tier,
};

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner, anchor_trust};
use crate::fs_installdir::{Places, clean_path, emit, is_plain_dir, join, measure, sized};
use crate::fs_prefetch::{canonical, plain_name, same_canonical};

/// The scanner's catalog id.
pub const ID: &str = "X-CLICKONCE";

/// The ClickOnce store below `%LOCALAPPDATA%`.
pub const STORE: &str = r"Apps\2.0";

/// The note every row carries.
pub const NOTE: &str = "Windows manages the ClickOnce store: remove the app with Windows (Settings > \
                        Apps), which runs its ClickOnce maintenance";

/// The locations the scanner reads.
const ROOTS: &[RootSpec] = &[RootSpec::fs(r"%LOCALAPPDATA%\Apps\2.0", None)];

/// The X-CLICKONCE scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XClickOnce;

impl Scanner for XClickOnce {
    fn id(&self) -> &'static str {
        ID
    }

    fn captured_roots(&self) -> &[RootSpec] {
        ROOTS
    }

    fn scan(&self, ctx: &ScanCtx<'_>, _app: &AppIdentityView) -> Vec<Candidate> {
        let Some(store) = Places::of(ctx)
            .local
            .and_then(|l| canonical(ctx, &join(&l, STORE)))
        else {
            return Vec::new();
        };
        let fp = ctx.fp;
        let recorded = fp
            .roots
            .iter()
            .map(|r| (r.path.as_str(), AnchorKind::Root))
            .chain(fp.exes.iter().map(|e| (e.path.as_str(), AnchorKind::Exe)));
        let mut out = Vec::new();
        for (text, kind) in recorded {
            let Some(path) = clean_path(text).and_then(|p| canonical(ctx, &p)) else {
                continue;
            };
            let Some(folder) = component_folder(&store, &path) else {
                continue;
            };
            let Some(folder) = same_canonical(ctx, &folder) else {
                continue;
            };
            let Ok(meta) = ctx.fs.metadata(&folder) else {
                continue;
            };
            if !is_plain_dir(&meta) {
                continue;
            }
            let measured = measure(ctx, &folder, &meta);
            let mut b = ctx.candidate(
                ID,
                Target::Path {
                    path: folder.clone(),
                },
                Action::ReportOnly,
                Category::Package,
            );
            let trust = anchor_trust(
                fp,
                &AnchorRef {
                    kind,
                    text: text.to_owned(),
                },
            );
            let evidence =
                Evidence::chained(Tier::A, Scope::Value, trust, format!("clickonce:{text}")).map(
                    |e| {
                        e.with_detail(
                            Facts::new()
                                .with("anchor", text)
                                .with("note", NOTE)
                                .with("action", "report"),
                        )
                    },
                );
            b.evidence_also(evidence);
            b.cap_at_tier_b("a ClickOnce store folder is the app's by the recorded path it holds");
            sized(&mut b, &measured);
            b.common_blockers();
            emit(&mut out, b);
        }
        out
    }
}

/// The store folder of `path`: `<store>\<a>\<b>\<c>`, or `<store>\Data\<a>\<b>\<c>`, when `path` lies
/// at or below it and every segment is a plain name; `None` for the shared levels above it and for a
/// `manifests` folder.
pub fn component_folder(store: &str, path: &str) -> Option<String> {
    let rest = prefix::strip_prefix(path, store)?;
    let segments: Vec<&str> = prefix::segments(rest).filter(|s| !s.is_empty()).collect();
    let depth = if segments
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("Data"))
    {
        4
    } else {
        3
    };
    if segments.len() < depth || !segments.iter().all(|s| plain_name(s)) {
        return None;
    }
    let leaf = segments[depth - 1];
    if leaf.eq_ignore_ascii_case("manifests") {
        return None;
    }
    let mut out = store.trim_end_matches(prefix::SEP).to_owned();
    for s in &segments[..depth] {
        out.push(prefix::SEP);
        out.push_str(s);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORE: &str = r"C:\Users\u\AppData\Local\Apps\2.0";

    #[test]
    fn roots_are_well_formed() {
        assert!(ROOTS.iter().all(RootSpec::is_well_formed));
    }

    #[test]
    fn component_folders() {
        let c = |p: &str| component_folder(STORE, &format!(r"{STORE}\{p}"));
        assert_eq!(
            c(r"AB12\CD34\app..tion_0000_0001.0000_aa\App.exe").as_deref(),
            Some(r"C:\Users\u\AppData\Local\Apps\2.0\AB12\CD34\app..tion_0000_0001.0000_aa")
        );
        assert_eq!(
            c(r"Data\AB12\CD34\app..data_0000\x\y.dat").as_deref(),
            Some(r"C:\Users\u\AppData\Local\Apps\2.0\Data\AB12\CD34\app..data_0000")
        );
        for shallow in [
            "",
            "AB12",
            r"AB12\CD34",
            r"Data\AB12\CD34",
            r"AB12\CD34\manifests\x",
        ] {
            assert_eq!(c(shallow), None, "{shallow}");
        }
        assert_eq!(
            component_folder(STORE, r"C:\Users\u\AppData\Local\Apps\2.1\a\b\c"),
            None
        );
    }
}
