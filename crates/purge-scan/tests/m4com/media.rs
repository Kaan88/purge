//! COM-MEDIA: DirectShow filter instances and Media Foundation transforms of the app's classes.

use purge_model::{Action, AnchorKind, Blocker, Category, EvidenceKind, Tier};
use purge_source::fixture::Fixture;
use purge_source::types::RegData;

use crate::world::*;

/// A DirectShow filter instance of `clsid` below `cat`, as `IFilterMapper2` writes it.
pub fn filter(fx: &mut Fixture, root: &str, cat: &str, name: &str, clsid: &str) -> String {
    let key = instance(root, cat, name);
    named(fx, &key, "CLSID", clsid);
    named(fx, &key, "FriendlyName", "App filter");
    fx.set_value(&key, "FilterData", RegData::from_binary(vec![2, 0, 0, 0]));
    key
}

/// The app's transform `clsid` in `root`, listed under the decoders.
pub fn transform(fx: &mut Fixture, root: &str, clsid: &str) -> (String, String) {
    let key = format!(r"{}\{clsid}", transforms(root));
    sz(fx, &key, "App decoder");
    fx.set_value(&key, "MFTFlags", RegData::from_dword(4));
    let entry = format!(r"{}\Categories\{MF_DECODERS}\{clsid}", transforms(root));
    fx.add_key(&entry);
    (key, entry)
}

#[test]
fn filter_instance_of_an_owned_class() {
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, CLS_A, CLS_A);
    // A virtual camera: an instance named in words below the capture sources.
    let camera = filter(
        &mut fx,
        HKLM_CLASSES,
        CAT_VIDEO,
        "App Virtual Camera",
        CLS_A,
    );
    // Another product's filter in the same category.
    let other = filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, FOREIGN, FOREIGN);
    let found = World::new(fx).media();
    assert_eq!(found.len(), 2, "{found:#?}");
    for at in [&key, &camera] {
        let c = get(&found, at);
        assert_eq!(c.action, Action::DeleteKey);
        assert_eq!(c.category, Category::ShellCom);
        assert!(has(c, EvidenceKind::ComKeyOwnership, Tier::A), "{c:#?}");
        assert!(has(c, EvidenceKind::DanglingRef, Tier::A), "{c:#?}");
        assert!(has(c, EvidenceKind::ChainedRef, Tier::A), "{c:#?}");
        assert!(c.blockers.is_empty(), "{:?}", c.blockers);
    }
    assert_absent(&found, &other);
}

/// M4_PLAN package 11: a category key (`CLSID\{cat}\Instance`) is never offered, only the instance of
/// an owned class; also when the category and its list name the app's class themselves.
#[test]
fn a_category_is_never_offered() {
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, CLS_A, CLS_A);
    let category = clsid_key(HKLM_CLASSES, CAT_FILTERS);
    let list = format!(r"{category}\Instance");
    // A broken installer wrote the class into the category and its list as well.
    named(&mut fx, &category, "CLSID", CLS_A);
    named(&mut fx, &list, "CLSID", CLS_A);
    sz(&mut fx, &list, CLS_A);
    let world = World::new(fx);
    let found = world.media();
    assert_eq!(found.len(), 1, "{found:#?}");
    get(&found, &key);
    for c in world.everything() {
        assert!(!spot(&c).eq_ignore_ascii_case(&category), "{c:#?}");
        assert!(!spot(&c).eq_ignore_ascii_case(&list), "{c:#?}");
    }
    assert_eq!(
        purge_guard::containers::check(
            &purge_model::Target::RegKey { path: list.clone() },
            &world.guard
        ),
        Some(Blocker::StructuralContainer)
    );
    // A category that is one of the app's classes: COM-CLASS has the whole class key.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    dangling(&mut fx, CLS_B);
    filter(&mut fx, HKLM_CLASSES, CLS_B, CLS_A, CLS_A);
    assert!(World::new(fx).media().is_empty());
}

/// M4_PLAN package 11: a class in `kb/shared-iids.json` is Blocked.
#[test]
fn a_shared_proxy_class_is_blocked() {
    let kb = purge_guard::deny::shared_iids().expect("the KB loads");
    let shared = kb.shared_proxy_clsids[0].clsid.clone();
    let mut fx = machine();
    dangling(&mut fx, &shared);
    let key = filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, &shared, &shared);
    let mut world = World::new(fx);
    world.fp.anchors.clsids.push(shared.clone());
    let found = world.ready().media();
    assert_eq!(found.len(), 1, "{found:#?}");
    let c = get(&found, &key);
    assert!(is_blocked(c), "{c:#?}");
    assert!(c.blockers.contains(&Blocker::SharedIid), "{c:#?}");
}

/// M4_PLAN package 11: a class with another referrer is Blocked: another installed app claims it,
/// another class emulates it (`TreatAs`), another product's server serves it now.
#[test]
fn a_class_with_another_referrer_is_blocked() {
    let make = || {
        let mut fx = machine();
        dangling(&mut fx, CLS_A);
        let key = filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, CLS_A, CLS_A);
        let (mft, entry) = transform(&mut fx, HKLM_CLASSES, CLS_A);
        (fx, [key, mft, entry])
    };
    let check = |found: &[purge_model::Candidate], keys: &[String; 3], why: &str| {
        assert_eq!(found.len(), 3, "{why}: {found:#?}");
        for key in keys {
            let c = get(found, key);
            assert!(is_blocked(c), "{why}: {c:#?}");
            assert!(
                c.blockers
                    .iter()
                    .any(|b| matches!(b, Blocker::ReferencedByOtherApp { .. })),
                "{why}: {c:#?}"
            );
        }
    };
    let (fx, keys) = make();
    let found = World::new(fx).claimed(AnchorKind::Clsid, CLS_A).media();
    check(&found, &keys, "claimed");
    let (mut fx, keys) = make();
    class(
        &mut fx,
        HKLM_CLASSES,
        FOREIGN,
        &format!(r"{OTHER_ROOT}\other.dll"),
    );
    sz(
        &mut fx,
        &format!(r"{}\TreatAs", clsid_key(HKLM_CLASSES, FOREIGN)),
        CLS_A,
    );
    check(&World::new(fx).media(), &keys, "TreatAs");
    let (mut fx, keys) = make();
    class(
        &mut fx,
        HKLM_CLASSES32,
        CLS_A,
        &format!(r"{OTHER_ROOT}\other.dll"),
    );
    check(&World::new(fx).media(), &keys, "foreign server");
}

#[test]
fn transforms_by_name_in_both_views() {
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    class(&mut fx, HKLM_CLASSES32, CLS_B, &app_file("b32.dll"));
    let (key, entry) = transform(&mut fx, HKLM_CLASSES, CLS_A);
    let (key32, entry32) = transform(&mut fx, HKLM_CLASSES32, CLS_B);
    // Another product's transform beside them.
    let (other, other_entry) = transform(&mut fx, HKLM_CLASSES, FOREIGN);
    let found = World::new(fx).media();
    assert_eq!(found.len(), 4, "{found:#?}");
    for at in [&key, &entry, &key32, &entry32] {
        let c = get(&found, at);
        assert_eq!(c.action, Action::DeleteKey);
        assert!(has_tier_a(c), "{c:#?}");
    }
    for at in [&other, &other_entry] {
        assert_absent(&found, at);
    }
    for list in [
        transforms(HKLM_CLASSES),
        format!(r"{}\Categories", transforms(HKLM_CLASSES)),
        format!(r"{}\Categories\{MF_DECODERS}", transforms(HKLM_CLASSES)),
    ] {
        assert_absent(&found, &list);
    }
}

#[test]
fn an_unexpected_shape_is_not_offered() {
    // A device's instance: values DirectShow does not write for a filter.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = filter(&mut fx, HKLM_CLASSES, CAT_VIDEO, "Camera", CLS_A);
    named(&mut fx, &key, "DevicePath", r"\\?\usb#vid_0000");
    assert!(World::new(fx).media().is_empty());
    // A subkey below an instance or a transform.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, CLS_A, CLS_A);
    fx.add_key(&format!(r"{key}\Sub"));
    let (mft, _) = transform(&mut fx, HKLM_CLASSES, CLS_A);
    fx.add_key(&format!(r"{mft}\Sub"));
    let found = World::new(fx).media();
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(spot(&found[0]).contains("Categories"));
    // An instance named after another class than the one it holds.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, CLS_B, CLS_A);
    assert!(World::new(fx).media().is_empty());
}

/// A class whose server is still there: Likely, Tier B only.
#[test]
fn a_present_server_is_tier_b() {
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    fx.add_dir(ROOT);
    fx.add_file(&app_file("a.dll"), 100);
    let key = filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, CLS_A, CLS_A);
    let found = World::new(fx).media();
    assert!(!has_tier_a(get(&found, &key)));
}

/// Windows' own instance or transform is never taken.
#[test]
fn windows_registrations_never_taken() {
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, CLS_A, CLS_A);
    let (mft, entry) = transform(&mut fx, HKLM_CLASSES, CLS_A);
    let mut world = World::new(fx);
    world.baseline = Some(baseline(&[&key, &mft, &entry]));
    assert!(world.ready().media().is_empty());
}
