//! [`evaluate_location`]: the ordinary evidence constructors tried on one given place (M6-PROBE, shared
//! with M5-SCAN's X-TRACE; docs/M6_PLAN.md §2.4 step 3, docs/M5_PLAN.md M5-SCAN).
//!
//! A scanner finds its places by its own rules; a *directed* caller is handed one (a place an
//! assistant suggested, a place a trace saw written) and asks what the engine itself can say about
//! exactly that target. Being handed a place is not evidence: nothing here records who asked or why,
//! and a place with no evidence of its own stays unattributed
//! ([`CandidateBuilder::has_attributing_evidence`]).
//!
//! # What is tried
//!
//! **A directory or file** (`Target::Path`), action `Quarantine`:
//!
//! - `InstallerManifest`: an Inno record on exactly this path;
//! - `InsideInstallRoot`: at or under a validated InstallRoot (then `AppFiles`, and the item waits
//!   for verify-gone, `NotGone`, like FS-INSTALLDIR's);
//! - `HarvestedToken`: a harvested token is a delimited part of the leaf; then `TimeWindow` on the
//!   creation time (never on a last-write time, and never alone: FS-APPDATA's rule);
//! - `ReferencedByApp` for a referenced data directory (never enough alone);
//! - name matches of the leaf: `ExactFullName` or `NameTokenExact`, and `ProductSubfolderOfVendor`
//!   for `<Vendor>\<Product>`.
//!
//! Category: `AppFiles` inside an InstallRoot, otherwise **`UserData` with the `UserData` blocker**
//! (docs/M4_PLAN.md I8: unknown folders are user data). This is stricter than FS-APPDATA, which calls
//! a cache-named subfolder of an attributed folder `Cache`: a directed place is never taken for a
//! cache on its name. Inside an InstallRoot the files the installer's log does not name give
//! `UnmatchedChildren` (and `UserData` when some are not programs), as for FS-INSTALLDIR's root. A
//! directory without Tier A evidence gets the negatives `ExecutablesPresent`, `ManyFiles` and
//! `GenericName`; a `<Vendor>\<Product>` folder whose product an installed app also carries gets
//! `ReferencedByOtherApp` (FS-APPDATA's family rule). A reparse point gets `ReparseMismatch`.
//!
//! **A registry key** (`Target::RegKey`), action `DeleteKey`, category `Registration`, as REG-SOFTWARE
//! judges a product key:
//!
//! - `InstallerManifest` (key-create record) and `ProvenOwnedSkeleton`;
//! - outside `Software\Microsoft`: `HarvestedToken`, the name matches of the leaf, and
//!   `AppNamedKeyWithRootRef` when the key is named after the app, a value of its subtree points into
//!   an InstallRoot now or did in the reference snapshot, the whole subtree was read, nothing in it
//!   refers to another installed app and the key is not older than the install. A key whose name is
//!   also a vendor alias needs the app's full name for that;
//! - `TimeWindow` on the key's last write, once something else attributes it.
//!
//! The key gets `ReferencedByOtherApp` when its subtree refers to another app, `OlderThanInstall`
//! when it predates the install, and `StructuralContainer` when the guard lists it as a value
//! container.
//!
//! Every attributed target then gets [`CandidateBuilder::common_blockers`] (baseline, owner and link,
//! existed-before, other apps' roots and keys). Other targets get a builder with nothing in it.
//!
//! # Contract for callers
//!
//! The caller canonicalises the target (`purge-guard`), checks that it exists and is the kind it
//! expects, and decides what to do with an unattributed result (M6-PROBE: `PROBE-NO-EVIDENCE`). The
//! builder carries the caller's scanner id and `Origin::Scanner`; a caller that is not a scanner sets
//! the origin on the built candidate. Measuring and the blockers are skipped for an unattributed
//! target, so a large unrelated folder costs one listing, not a walk.

use purge_guard::{containers, prefix};
use purge_identity::identity::IdentityMatch;
use purge_identity::kbdata::Kb;
use purge_model::{Action, Blocker, Category, EvidenceKind, Facts, Target, Tier};

use super::{AppIdentityView, CandidateBuilder, DAY_TICKS, ScanCtx};
use crate::fs_appdata::other_app_named;
use crate::fs_installdir::{is_plain_dir, measure, sized, undeclared};
use crate::reg_software::{common, root_ref};

/// More files than this in a name-attributed folder is the `ManyFiles` negative (FS-APPDATA's bound).
const MANY_FILES: u32 = 1_000;

/// Tries the ordinary evidence constructors on exactly `target` (see the module docs) and returns the
/// builder, for scanner `scanner`. The target must be canonical; a path or key that cannot be read, and
/// every other target kind, give a builder without evidence.
pub fn evaluate_location<'c>(
    ctx: &'c ScanCtx<'c>,
    app: &AppIdentityView,
    scanner: &str,
    target: Target,
) -> CandidateBuilder<'c> {
    match target {
        Target::Path { path } => path_location(ctx, app, scanner, path),
        Target::RegKey { path } => key_location(ctx, app, scanner, path),
        other => ctx.candidate(scanner, other, Action::ReportOnly, Category::UserData),
    }
}

/// The name matches of a leaf below `parent`: the full name or a whole token, and the product
/// subfolder of a vendor.
fn name_matches(app: &AppIdentityView, parent: Option<&str>, leaf: &str) -> Vec<IdentityMatch> {
    let identity = &app.identity;
    [
        identity
            .matches_full_name(leaf)
            .or_else(|| identity.matches_name(leaf)),
        parent.and_then(|p| identity.matches_product_subfolder(p, leaf)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn path_location<'c>(
    ctx: &'c ScanCtx<'c>,
    app: &AppIdentityView,
    scanner: &str,
    path: String,
) -> CandidateBuilder<'c> {
    let meta = ctx.fs.metadata(&path).ok();
    let in_root = ctx.inside_install_root(&path).is_some();
    let category = if in_root {
        Category::AppFiles
    } else {
        Category::UserData
    };
    let leaf = prefix::leaf(&path).unwrap_or("").to_owned();
    let parent = prefix::parent(&path)
        .and_then(prefix::leaf)
        .map(str::to_owned);
    let mut b = ctx.candidate(
        scanner,
        Target::Path { path: path.clone() },
        Action::Quarantine,
        category,
    );
    let Some(meta) = meta else {
        return b;
    };
    // Tier A and B first: a short-name match needs such a neighbour.
    b.installer_manifest();
    b.inside_install_root();
    let mut token = false;
    for t in &ctx.fp.tokens {
        token |= b.harvested_token(&t.token);
    }
    if token && let Some(created) = meta.times.created {
        b.time_window(created);
    }
    if category == Category::UserData {
        b.referenced_by_app();
    }
    let names = name_matches(app, parent.as_deref(), &leaf);
    for m in &names {
        b.name_match(m);
    }
    if !b.has_attributing_evidence() {
        return b;
    }
    if category == Category::UserData {
        b.blocker(Blocker::UserData);
    }
    if in_root {
        b.require_verify_gone();
        if meta.is_dir() {
            let unproven = undeclared(ctx, &path);
            if unproven.files > 0 {
                b.blocker(Blocker::UnmatchedChildren { n: unproven.files });
            }
            if unproven.not_programs > 0 {
                b.blocker(Blocker::UserData);
            }
        }
    }
    if meta.is_reparse_point() {
        b.blocker(Blocker::ReparseMismatch);
    }
    let measured = measure(ctx, &path, &meta);
    sized(&mut b, &measured);
    let tier_a = b
        .evidence()
        .iter()
        .any(|e| e.weight > 0 && e.tier == Tier::A);
    if is_plain_dir(&meta) && !tier_a {
        let fact = |n: u32| {
            Facts::new()
                .with("path", path.as_str())
                .with("count", n.to_string())
        };
        if measured.executables > 0 {
            b.negative(EvidenceKind::ExecutablesPresent, fact(measured.executables));
        }
        if measured.files > MANY_FILES {
            b.negative(EvidenceKind::ManyFiles, fact(measured.files));
        }
        if Kb::shipped().generic.contains(&prefix::fold(&leaf)) {
            b.negative(
                EvidenceKind::GenericName,
                Facts::new().with("name", leaf.as_str()),
            );
        }
    }
    let family = names
        .iter()
        .any(|m| m.kind == EvidenceKind::ProductSubfolderOfVendor)
        .then(|| other_app_named(ctx, app, &leaf))
        .flatten();
    if let Some(other) = family {
        b.blocker(Blocker::ReferencedByOtherApp { app: other });
    }
    b.common_blockers();
    b
}

/// Whether a canonical key lies below the `Microsoft` key of a `Software` base (either view, machine
/// or user): REG-SOFTWARE gives such a key only installer or skeleton evidence.
fn under_microsoft(key: &str) -> bool {
    let segments: Vec<&str> = prefix::segments(key).collect();
    let after_software = match segments.first() {
        Some(root) if prefix::eq_ci(root, "HKLM") => 1,
        Some(root) if prefix::eq_ci(root, "HKU") => 2,
        _ => return false,
    };
    if !segments
        .get(after_software)
        .is_some_and(|s| prefix::eq_ci(s, "SOFTWARE"))
    {
        return false;
    }
    let mut at = after_software + 1;
    if segments
        .get(at)
        .is_some_and(|s| prefix::eq_ci(s, "WOW6432Node"))
    {
        at += 1;
    }
    segments
        .get(at)
        .is_some_and(|s| prefix::eq_ci(s, "Microsoft"))
}

fn key_location<'c>(
    ctx: &'c ScanCtx<'c>,
    app: &AppIdentityView,
    scanner: &str,
    key: String,
) -> CandidateBuilder<'c> {
    let leaf = prefix::leaf(&key).unwrap_or("").to_owned();
    let parent = prefix::parent(&key)
        .and_then(prefix::leaf)
        .map(str::to_owned);
    let mut b = ctx.candidate(
        scanner,
        Target::RegKey { path: key.clone() },
        Action::DeleteKey,
        Category::Registration,
    );
    let Ok(info) = ctx.reg.key_info(&key) else {
        return b;
    };
    b.installer_manifest();
    b.proven_owned_skeleton();
    let microsoft = under_microsoft(&key);
    let mut foreign = None;
    let mut older = false;
    let mut walk = None;
    if !microsoft {
        for t in &ctx.fp.tokens {
            b.harvested_token(&t.token);
        }
        let names = name_matches(app, parent.as_deref(), &leaf);
        let read = common::walk(ctx, &key);
        foreign = common::Foreign::new(ctx).in_walk(&app.refs, &read);
        older = !names.is_empty()
            && ctx.fp.window.install_time.is_some_and(|install| {
                info.lwt.0 != 0 && info.lwt.0 < install.0.saturating_sub(DAY_TICKS)
            });
        // A vendor alias may hold products that are no installed apps of their own: only the
        // app's full name takes such a key whole (REG-SOFTWARE's `named_enough`).
        let vendor = app.identity.matches_vendor(&leaf).is_some();
        let named_enough = !vendor || names.iter().any(|m| m.kind == EvidenceKind::ExactFullName);
        if !names.is_empty() && named_enough && foreign.is_none() && !older && read.complete {
            if let Some(path) = root_ref(ctx, app, &key, &read) {
                b.app_named_key_with_root_ref(&path);
            }
        }
        for m in &names {
            b.name_match(m);
        }
        walk = Some(read);
    }
    if !b.has_attributing_evidence() {
        return b;
    }
    if info.lwt.0 != 0 {
        b.time_window(info.lwt);
    }
    if let Some(other) = foreign {
        b.blocker(Blocker::ReferencedByOtherApp { app: other });
    }
    if older {
        b.blocker(Blocker::OlderThanInstall);
    }
    if containers::is_value_container(&key, ctx.guard) {
        b.blocker(Blocker::StructuralContainer);
    }
    let walk = walk.unwrap_or_else(|| common::walk(ctx, &key));
    b.child_count(walk.count());
    b.common_blockers();
    b
}

#[cfg(test)]
mod tests {
    use super::under_microsoft;

    #[test]
    fn microsoft_keys_of_every_software_base() {
        for key in [
            r"HKLM\SOFTWARE\Microsoft\App",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\App",
            r"HKU\S-1-5-21-1\Software\Microsoft\App",
            r"HKU\S-1-5-21-1\Software\WOW6432Node\microsoft",
        ] {
            assert!(under_microsoft(key), "{key}");
        }
        for key in [
            r"HKLM\SOFTWARE\Vendor\Microsoft",
            r"HKU\S-1-5-21-1_Classes\Microsoft",
            r"HKLM\SYSTEM\Microsoft",
            r"HKU\S-1-5-21-1\Software\App",
        ] {
            assert!(!under_microsoft(key), "{key}");
        }
    }
}
