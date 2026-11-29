//! Scanner COM-MEDIA (ENGINE_PLAN.md §5.6; M4 package M4-SCAN-COM): the app's DirectShow filters and
//! Media Foundation transforms, registered beside its COM classes.
//!
//! # What is looked at
//!
//! Nothing is walked. In each view of the machine's Classes and of each user's the reference walk
//! covered ([`crate::com_class::places`], both views: `CLSID` and `MediaFoundation` are redirected):
//!
//! - **DirectShow** `CLSID\{category}\Instance\<name>`: an instance whose `CLSID` value names one of
//!   the app's classes (`fp.anchors.clsids`), found among the hits of the one reference walk
//!   ([`ScanCtx::ext`]). The instance key is the candidate (`DeleteKey`); the category key, its
//!   `Instance` list (a structural container, `purge_guard::containers::M4_VALUE_CONTAINERS`) and every
//!   instance of another class are never candidates. An instance holding anything but the values
//!   DirectShow writes for a filter (`CLSID`, `FriendlyName`, `FilterData`), or any subkey, is not
//!   offered; neither is an instance whose name is another class's id, nor one below a category that is
//!   itself one of the app's classes (COM-CLASS has the whole class key then).
//! - **Media Foundation** `MediaFoundation\Transforms\{CLSID}` and
//!   `MediaFoundation\Transforms\Categories\{category}\{CLSID}` for each of the app's classes: opened by
//!   name (one `key_info()` per class and view; the categories are listed once per view and each
//!   category once). A key with a subkey is not offered. The two lists and every category are
//!   structural.
//!
//! # The class
//!
//! Each registration names one class and is judged as COM-SHELLEX judges a handler of that class
//! ([`crate::com_shellex::standing`]), for the view its place serves: dangling or gone in every view
//! with Tier A evidence where the proofs hold, Likely otherwise. A class that another installed app
//! claims, that `kb/shared-iids.json` lists as a shared proxy, that another product's server serves now
//! or that COM-CLASS protects for another referrer gives a Blocked candidate
//! ([`crate::com_shellex::class_blockers`]). A key Windows has is never offered.
//!
//! The scanner is in `UNVALIDATED_SCANNERS` (I5): at most Likely, never ticked, until the corpus gate.
//!
//! # Unknowns
//!
//! A key that cannot be read (anything but "not found") offers nothing and gives one scan warning.
//! Without the walk or the KB nothing is offered, with a warning. A category list longer than
//! [`MAX_CATEGORIES`] is not looked at.

use std::collections::HashSet;

use purge_guard::prefix;
use purge_model::{AnchorKind, Candidate, Category, Target};
use purge_source::types::{RegValue, SourceError};

use crate::com_class::{
    ClassCache, NO_KB, NO_WALK, Place, anchor_ids, bare, classes_roots, is_anchor, is_braced_guid,
    places, same_id, shared_iids, split_classes, walk_hits, warn_unread,
};
use crate::com_shellex::{
    Bits, Emit, blocked, build, class_blockers, plain_name, standing, string_of,
};
use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner};

/// The scanner's catalog id.
pub const ID: &str = "COM-MEDIA";

/// The most categories of one view looked at.
pub const MAX_CATEGORIES: usize = 256;

/// The values DirectShow writes in a filter's instance key.
const INSTANCE_VALUES: &[&str] = &["CLSID", "FriendlyName", "FilterData"];

/// What the scanner reads: the class keys down to an instance's values, the transform list down to a
/// category's entries; spelled through `SOFTWARE\Classes` (the machine's and each user's) as the
/// guard spells the lists.
const ROOTS: &[RootSpec] = &[
    RootSpec::reg(r"*\SOFTWARE\Classes\CLSID", Some(3)),
    RootSpec::reg(r"*\SOFTWARE\Classes\MediaFoundation\Transforms", Some(3)),
];

/// The lists as the guard spells them (`purge_guard::containers::M4_VALUE_CONTAINERS`).
pub const VALUE_CONTAINERS: &[&str] = &[
    r"*\SOFTWARE\Classes\CLSID\*\Instance",
    r"*\SOFTWARE\Classes\MediaFoundation\Transforms",
    r"*\SOFTWARE\Classes\MediaFoundation\Transforms\Categories",
    r"*\SOFTWARE\Classes\MediaFoundation\Transforms\Categories\*",
];

/// The COM-MEDIA scanner.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ComMedia;

impl Scanner for ComMedia {
    fn reads_ref_walk(&self) -> bool {
        true
    }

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
        let Some(hits) = walk_hits(ctx) else {
            ctx.ext.warn(ID, NO_WALK);
            return Vec::new();
        };
        let Some(kb) = shared_iids() else {
            ctx.ext.warn(ID, NO_KB);
            return Vec::new();
        };
        let clsids = anchor_ids(&ctx.fp.anchors.clsids);
        if clsids.is_empty() {
            return Vec::new();
        }
        let mut found: Vec<Registration> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut add = |r: Registration| {
            if seen.insert(prefix::fold(&r.key)) {
                found.push(r);
            }
        };
        // DirectShow: the walk's hits on an instance's `CLSID` value.
        let roots = classes_roots(ctx);
        for hit in hits {
            if hit.anchor.kind != AnchorKind::Clsid || !prefix::eq_ci(&hit.value_name, "CLSID") {
                continue;
            }
            let Some(at) = split_classes(&hit.key) else {
                continue;
            };
            if !roots.iter().any(|r| prefix::eq_ci(r, &at.place.root)) {
                continue;
            }
            let [class, category, instance, name] = at.rest.as_slice() else {
                continue;
            };
            let clsid = format!("{{{}}}", bare(&hit.anchor.text));
            if !prefix::eq_ci(class, "CLSID")
                || !prefix::eq_ci(instance, "Instance")
                || !is_braced_guid(category)
                || is_anchor(&ctx.fp.anchors.clsids, category)
                || !plain_name(name)
                || (is_braced_guid(name) && !same_id(name, &clsid))
                || !is_anchor(&ctx.fp.anchors.clsids, &clsid)
            {
                continue;
            }
            add(Registration {
                key: at
                    .place
                    .key("CLSID", &format!(r"{category}\Instance\{name}")),
                place: at.place.clone(),
                clsid,
                kind: Kind::Instance,
            });
        }
        // Media Foundation: by name.
        for place in places(ctx, "MediaFoundation") {
            let transforms = place.key("MediaFoundation", "Transforms");
            for clsid in &clsids {
                let key = format!(r"{transforms}\{clsid}");
                if exists(ctx, &key) {
                    add(Registration {
                        key,
                        place: place.clone(),
                        clsid: clsid.clone(),
                        kind: Kind::Transform,
                    });
                }
            }
            let list = format!(r"{transforms}\Categories");
            let categories = match ctx.reg.subkeys(&list) {
                Ok(c) => c,
                Err(e) => {
                    warn_unread(ctx, ID, &list, &e);
                    continue;
                }
            };
            if categories.len() > MAX_CATEGORIES {
                ctx.ext.warn(
                    ID,
                    format!("{list}: more than {MAX_CATEGORIES} categories; none is looked at"),
                );
                continue;
            }
            for category in categories.iter().filter(|c| is_braced_guid(c)) {
                let category_key = format!(r"{list}\{category}");
                let entries = match ctx.reg.subkeys(&category_key) {
                    Ok(e) => e,
                    Err(e) => {
                        warn_unread(ctx, ID, &category_key, &e);
                        continue;
                    }
                };
                for entry in entries {
                    if is_braced_guid(&entry) && is_anchor(&ctx.fp.anchors.clsids, &entry) {
                        add(Registration {
                            key: format!(r"{category_key}\{entry}"),
                            place: place.clone(),
                            clsid: format!("{{{}}}", bare(&entry)),
                            kind: Kind::Transform,
                        });
                    }
                }
            }
        }
        let mut classes = ClassCache::new(ctx, ID, hits, kb);
        found
            .iter()
            .filter_map(|r| candidate(ctx, &mut classes, r))
            .collect()
    }
}

/// What a registration is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A DirectShow filter's instance key.
    Instance,
    /// A Media Foundation transform's key, or its entry in a category.
    Transform,
}

/// A registration found.
#[derive(Debug, Clone)]
struct Registration {
    key: String,
    place: Place,
    clsid: String,
    kind: Kind,
}

/// Whether `key` exists; a key that cannot be read does not, with a warning.
fn exists(ctx: &ScanCtx<'_>, key: &str) -> bool {
    match ctx.reg.key_info(key) {
        Ok(_) => true,
        Err(e) => {
            warn_unread(ctx, ID, key, &e);
            false
        }
    }
}

/// The candidate for a registration, or nothing.
fn candidate(
    ctx: &ScanCtx<'_>,
    classes: &mut ClassCache<'_>,
    r: &Registration,
) -> Option<Candidate> {
    let unread = |e: SourceError| warn_unread(ctx, ID, &r.key, &e);
    let subkeys = ctx.reg.subkeys(&r.key).map_err(unread).ok()?;
    if !subkeys.is_empty() {
        return None;
    }
    if r.kind == Kind::Instance {
        let values: Vec<RegValue> = ctx.reg.values(&r.key).map_err(unread).ok()?;
        if values
            .iter()
            .any(|v| !INSTANCE_VALUES.iter().any(|w| prefix::eq_ci(w, &v.name)))
        {
            return None;
        }
        // The class the instance stands for, read now and read in full.
        let named = values
            .iter()
            .find(|v| prefix::eq_ci(&v.name, "CLSID"))
            .and_then(|v| string_of(&v.data))?;
        if !is_braced_guid(&named) || !same_id(&named, &r.clsid) {
            return None;
        }
    }
    let target = Target::RegKey {
        path: r.key.clone(),
    };
    if ctx.in_baseline(&target) {
        return None;
    }
    let emit = Emit {
        scanner: ID,
        category: Category::ShellCom,
        location: None,
        report_only: false,
        blockers: Vec::new(),
    };
    let blockers = class_blockers(ctx, classes, &r.clsid);
    if !blockers.is_empty() {
        return Some(blocked(ctx, &emit, target, &r.clsid, blockers));
    }
    let bits = if r.place.wow { Bits::K32 } else { Bits::K64 };
    let standing = standing(ctx, classes, &r.clsid, bits)?;
    Some(build(ctx, &emit, target, &r.clsid, &standing))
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
        }
    }
}
