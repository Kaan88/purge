//! [`evaluate_location`]: the ordinary evidence constructors tried on one given place (M6-PROBE, shared
//! with M5-SCAN's X-TRACE; docs/M6_PLAN.md §2.4 step 3, docs/M5_PLAN.md M5-SCAN).
//!
//! A scanner finds its places by its own rules; a *directed* caller is handed one (a place an
//! assistant suggested, a place a trace saw written) and asks what the engine itself can say about
//! exactly that target. Being handed a place is not evidence: nothing here records who asked or why,
//! and a place with no evidence of its own stays unattributed
//! ([`CandidateBuilder::has_attributing_evidence`]).
//!
//! Each rule holds only where the scanner that owns it would apply it (review S2, S3 of M6-PROBE): a
//! place handed in is judged as the scanner that reads it would judge it, never more loosely because
//! it was handed in.
//!
//! # What is tried
//!
//! **A directory or file** (`Target::Path`), action `Quarantine`:
//!
//! - `InstallerManifest`: an Inno record on exactly this path, of a kind that owns it (FS-APPDATA's
//!   record filter: a directory record for a directory, a file or directory record for a file);
//! - `InsideInstallRoot`: at or under a validated InstallRoot (then `AppFiles`, and the item waits
//!   for verify-gone, `NotGone`, like FS-INSTALLDIR's);
//! - `HarvestedToken`: the leaf **is** a harvested token (FS-APPDATA's token rule); then
//!   `TimeWindow` on the creation time (never on a last-write time, and never alone);
//! - `ReferencedByApp` for a referenced data directory (never enough alone);
//! - name matches of the leaf, only where FS-APPDATA makes them: `ExactFullName` or `NameTokenExact`
//!   for a directory directly under one of its four bases (`%APPDATA%`, `%LOCALAPPDATA%`, LocalLow,
//!   `%PROGRAMDATA%`) that is not one of its skipped containers (`Microsoft`, `Programs`, `Temp`,
//!   `Packages`, ...), and `ProductSubfolderOfVendor` for `<Vendor>\<Product>` with the vendor
//!   folder directly under such a base. Anywhere else a name says nothing.
//!
//! Category: `AppFiles` inside an InstallRoot, otherwise **`UserData` with the `UserData` blocker**
//! (docs/M4_PLAN.md I8: unknown folders are user data). This is stricter than FS-APPDATA, which calls
//! a cache-named subfolder of an attributed folder `Cache`: a directed place is never taken for a
//! cache on its name. X-TRACE uses `Cache` for a file the uninstaller created under the user's Temp.
//! Inside an InstallRoot the files the installer's log does not name give
//! `UnmatchedChildren` (and `UserData` when some are not programs), as for FS-INSTALLDIR's root. A
//! directory without Tier A evidence gets the negatives `ExecutablesPresent`, `ManyFiles` and
//! `GenericName`; a `<Vendor>\<Product>` folder whose product an installed app also carries gets
//! `ReferencedByOtherApp` (FS-APPDATA's family rule). A reparse point gets `ReparseMismatch`.
//!
//! **A registry key** (`Target::RegKey`), action `DeleteKey`, category `Registration`, as REG-SOFTWARE
//! judges a product key:
//!
//! - `InstallerManifest` (key-create record) and `ProvenOwnedSkeleton`, anywhere. A key whose only
//!   key-create records are `RegDeleteKeyIfEmpty` gets no `InstallerManifest`: the installer wanted it
//!   gone once empty, which REG-SOFTWARE offers as delete-if-empty, never as the whole key (S1);
//! - outside `Software\Microsoft`: `HarvestedToken` (a delimited part of the leaf);
//! - only at REG-SOFTWARE's product positions, depth 1 and 2 below one of the four `Software` bases
//!   (never `Classes` nor `WOW6432Node` as a vendor, never below `Microsoft`): the name matches of
//!   the leaf (full name, name token, `<VendorAlias>\<Product>` with the scanner's vendor aliases and
//!   its vendor-less product names) and `AppNamedKeyWithRootRef` when, besides, a value of its
//!   subtree points into an InstallRoot now or did in the reference snapshot, the whole subtree was
//!   read, nothing in it refers to another installed app and the key is not older than the install.
//!   A key that is also a vendor alias needs the app's full name for that, and its name matches
//!   count only beside other evidence unless it is named after the product itself
//!   (REG-SOFTWARE's `product_named`); a key below a vendor key whose own name is a vendor alias too
//!   counts on names only beside other evidence;
//! - `TimeWindow` on the key's last write, once something else attributes it.
//!
//! An attributed key gets `ReferencedByOtherApp` when its subtree refers to another app (under
//! `Microsoft` too), `OlderThanInstall` when a name-matched key predates the install, and
//! `StructuralContainer` when the guard lists it as a value container.
//!
//! Every attributed target then gets [`CandidateBuilder::common_blockers`] (baseline, owner and link,
//! existed-before, other apps' roots and keys). Other targets get a builder with nothing in it.
//!
//! # Contract for callers
//!
//! The caller canonicalises the target (`purge-guard`), checks that it exists and is the kind it
//! expects, and decides what to do with an unattributed result (M6-PROBE: `PROBE-NO-EVIDENCE`). The
//! builder carries the caller's scanner id and `Origin::Scanner`; a caller that is not a scanner sets
//! the origin on the built candidate. Measuring, the subtree walk and the blockers are skipped for an
//! unattributed target, unless X-TRACE supplies evidence on the exact target;
//! a key is walked before that only when its name matches at a product position (the root reference
//! needs the subtree).

use purge_guard::canon::canon_path;
use purge_guard::{containers, prefix};
use purge_identity::identity::IdentityMatch;
use purge_identity::kbdata::Kb;
use purge_model::{Action, Blocker, Category, EvidenceKind, Facts, Target, Tier};

use super::{AppIdentityView, CandidateBuilder, DAY_TICKS, ScanCtx, TraceObservation};
use crate::fs_appdata::{SKIPPED, is_named, manifest_names, other_app_named};
use crate::fs_installdir::{Places, is_plain_dir, measure, sized, undeclared};
use crate::reg_software::{
    NOT_VENDORS, common, only_if_empty, product_named, root_ref, vendor_alias, vendor_product,
};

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
    evaluate(ctx, app, scanner, target, None)
}

/// Applies the same evaluation to a trace observation. A missing or unreadable target
/// (or a cleared path that is no longer a directory) gets no trace evidence.
pub(crate) fn evaluate_trace_location<'c>(
    ctx: &'c ScanCtx<'c>,
    app: &AppIdentityView,
    observation: &TraceObservation<'_>,
) -> CandidateBuilder<'c> {
    evaluate(
        ctx,
        app,
        crate::x_trace::ID,
        observation.target().clone(),
        Some(observation),
    )
}

fn evaluate<'c>(
    ctx: &'c ScanCtx<'c>,
    app: &AppIdentityView,
    scanner: &str,
    target: Target,
    trace: Option<&TraceObservation<'_>>,
) -> CandidateBuilder<'c> {
    match target {
        Target::Path { path } => path_location(ctx, app, scanner, path, trace),
        Target::RegKey { path } => key_location(ctx, app, scanner, path, trace),
        other => ctx.candidate(scanner, other, Action::ReportOnly, Category::UserData),
    }
}

/// FS-APPDATA's name matches of the directory `path` (leaf `leaf`), where the scanner makes them:
/// directly under one of its bases (full name or a whole token), or `<Vendor>\<Product>` with the
/// vendor folder directly under one. None anywhere else.
fn appdata_names(
    ctx: &ScanCtx<'_>,
    app: &AppIdentityView,
    path: &str,
    leaf: &str,
) -> Vec<IdentityMatch> {
    let identity = &app.identity;
    let places = Places::of(ctx);
    let bases = places.appdata_bases();
    let is_base = |dir: &str| bases.iter().any(|base| prefix::is_same(base, dir));
    let Some(parent) = prefix::parent(path) else {
        return Vec::new();
    };
    if is_base(parent) {
        if is_named(leaf, SKIPPED) {
            return Vec::new();
        }
        return identity
            .matches_full_name(leaf)
            .or_else(|| identity.matches_name(leaf))
            .into_iter()
            .collect();
    }
    let (Some(vendor), Some(grand)) = (prefix::leaf(parent), prefix::parent(parent)) else {
        return Vec::new();
    };
    if !is_base(grand) || is_named(vendor, SKIPPED) || identity.matches_vendor(vendor).is_none() {
        return Vec::new();
    }
    identity
        .matches_product_subfolder(vendor, leaf)
        .into_iter()
        .collect()
}

fn path_location<'c>(
    ctx: &'c ScanCtx<'c>,
    app: &AppIdentityView,
    scanner: &str,
    path: String,
    trace: Option<&TraceObservation<'_>>,
) -> CandidateBuilder<'c> {
    let meta = ctx.fs.metadata(&path).ok();
    let in_root = ctx.inside_install_root(&path).is_some();
    let temp_file = trace.is_some_and(|e| !e.is_cleared())
        && meta
            .as_ref()
            .is_some_and(|m| !m.is_dir() && !m.is_reparse_point())
        && canon_path(r"%LOCALAPPDATA%\Temp", ctx.guard, Some(&ctx.fp.user_sid))
            .is_ok_and(|temp| prefix::is_inside(&path, &temp.path));
    let category = if in_root {
        Category::AppFiles
    } else if temp_file {
        Category::Cache
    } else {
        Category::UserData
    };
    let leaf = prefix::leaf(&path).unwrap_or("").to_owned();
    let action = if trace.is_some() && meta.as_ref().is_some_and(|meta| meta.is_dir()) {
        Action::RemoveDirIfEmpty
    } else {
        Action::Quarantine
    };
    let mut b = ctx.candidate(
        scanner,
        Target::Path { path: path.clone() },
        action,
        category,
    );
    let Some(meta) = meta else {
        return b;
    };
    if trace.is_some_and(|e| meta.is_reparse_point() || (e.is_cleared() && !meta.is_dir())) {
        return b;
    }
    // Tier A and B first: a short-name match needs such a neighbour.
    if manifest_names(ctx, &path, meta.is_dir()) {
        b.installer_manifest();
    }
    b.inside_install_root();
    let token = ctx
        .fp
        .tokens
        .iter()
        .find(|t| !t.token.is_empty() && prefix::eq_ci(&t.token, &leaf));
    if let Some(t) = token
        && b.harvested_token(&t.token)
        && let Some(created) = meta.times.created
    {
        b.time_window(created);
    }
    if category == Category::UserData {
        b.referenced_by_app();
    }
    let names = if meta.is_dir() {
        appdata_names(ctx, app, &path, &leaf)
    } else {
        Vec::new()
    };
    for m in &names {
        b.name_match(m);
    }
    if let Some(observation) = trace {
        b.trace_evidence(observation);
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

/// A product position of REG-SOFTWARE: a key directly below a `Software` base (`product` is `None`)
/// or directly below such a key.
struct Position {
    /// The key directly below the base: the vendor key, or the product key itself.
    vendor: String,
    /// The key below the vendor key, for depth 2.
    product: Option<String>,
}

/// Where `key` (canonical) is among REG-SOFTWARE's product positions ([`common::software_bases`]: the
/// machine's and the scan user's, both views), if it is one: depth 1 or 2 below the deepest base
/// holding it, the key directly below the base being no `Classes` or `WOW6432Node`.
fn software_position(ctx: &ScanCtx<'_>, key: &str) -> Option<Position> {
    let base = common::software_bases(ctx)
        .into_iter()
        .filter(|base| prefix::is_inside(key, base))
        .max_by_key(|base| prefix::segments(base).count())?;
    let below: Vec<&str> = prefix::segments(key)
        .skip(prefix::segments(&base).count())
        .collect();
    let (vendor, product) = match below.as_slice() {
        [vendor] => (*vendor, None),
        [vendor, product] => (*vendor, Some((*product).to_owned())),
        _ => return None,
    };
    if NOT_VENDORS.iter().any(|n| prefix::eq_ci(n, vendor)) {
        return None;
    }
    Some(Position {
        vendor: vendor.to_owned(),
        product,
    })
}

/// REG-SOFTWARE's name matches of the key at `position`, and whether they count on their own (its
/// `emit_named`): none below `Microsoft`.
fn software_names(
    ctx: &ScanCtx<'_>,
    app: &AppIdentityView,
    position: &Position,
) -> (Vec<IdentityMatch>, bool) {
    let identity = &app.identity;
    if prefix::eq_ci(&position.vendor, "Microsoft") {
        return (Vec::new(), false);
    }
    let vendor_match = vendor_alias(app, &position.vendor);
    match &position.product {
        None => {
            let leaf = position.vendor.as_str();
            let emit_named = vendor_match.is_none() || product_named(ctx, app, leaf);
            let names = [
                identity.matches_full_name(leaf),
                identity.matches_name(leaf),
            ];
            (names.into_iter().flatten().collect(), emit_named)
        }
        Some(leaf) => {
            let parent = position.vendor.as_str();
            let alias = vendor_match.and_then(|_| vendor_alias(app, leaf));
            let names = [
                identity.matches_full_name(leaf),
                identity
                    .matches_product_subfolder(parent, leaf)
                    .or_else(|| vendor_product(app, parent, leaf)),
                identity.matches_name(leaf),
            ];
            (names.into_iter().flatten().collect(), alias.is_none())
        }
    }
}

fn key_location<'c>(
    ctx: &'c ScanCtx<'c>,
    app: &AppIdentityView,
    scanner: &str,
    key: String,
    trace: Option<&TraceObservation<'_>>,
) -> CandidateBuilder<'c> {
    let info = ctx.reg.key_info(&key);
    let only_if_empty = info.is_ok() && only_if_empty(ctx, &key);
    // A registration found only through the watch is never offered for whole-tree deletion.
    let action = if trace.is_some() {
        Action::RemoveDirIfEmpty
    } else {
        Action::DeleteKey
    };
    let mut b = ctx.candidate(
        scanner,
        Target::RegKey { path: key.clone() },
        action,
        Category::Registration,
    );
    let Ok(info) = info else {
        return b;
    };
    if trace.is_some() && info.is_link {
        return b;
    }
    // A delete-if-empty record alone never takes the whole key (S1).
    if !only_if_empty {
        b.installer_manifest();
    }
    b.proven_owned_skeleton();
    if !under_microsoft(&key) {
        for t in &ctx.fp.tokens {
            b.harvested_token(&t.token);
        }
    }
    let mut foreign = None;
    let mut older = false;
    // The walk and its foreign-reference test, once made.
    let mut walk = None;
    let position = software_position(ctx, &key);
    let (names, emit_named) = position
        .as_ref()
        .map(|p| software_names(ctx, app, p))
        .unwrap_or_default();
    if !names.is_empty() {
        // The root reference needs the subtree: the one walk made before attribution is known.
        let read = common::walk(ctx, &key);
        foreign = common::Foreign::new(ctx).in_walk(&app.refs, &read);
        older = ctx.fp.window.install_time.is_some_and(|install| {
            info.lwt.0 != 0 && info.lwt.0 < install.0.saturating_sub(DAY_TICKS)
        });
        // A vendor alias may hold products that are no installed apps of their own: only the
        // app's full name takes such a key whole (REG-SOFTWARE's `named_enough`).
        let named_enough =
            emit_named || names.iter().any(|m| m.kind == EvidenceKind::ExactFullName);
        if named_enough && foreign.is_none() && !older && read.complete {
            if let Some(path) = root_ref(ctx, app, &key, &read) {
                b.app_named_key_with_root_ref(&path);
            }
        }
        // A name the scanner would not offer on its own counts only beside other evidence.
        if emit_named || b.has_attributing_evidence() {
            for m in &names {
                b.name_match(m);
            }
        }
        walk = Some(read);
    }
    if let Some(observation) = trace {
        b.trace_evidence(observation);
    }
    if !b.has_attributing_evidence() {
        return b;
    }
    let walk = match walk {
        Some(walk) => walk,
        None => {
            let read = common::walk(ctx, &key);
            // As REG-SOFTWARE does for every key it offers, `Microsoft` ones included.
            foreign = common::Foreign::new(ctx).in_walk(&app.refs, &read);
            read
        }
    };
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
    if trace.is_some() && !walk.complete {
        b.blocker(Blocker::TooLarge);
    }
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
