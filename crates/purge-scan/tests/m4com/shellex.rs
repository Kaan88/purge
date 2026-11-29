//! COM-SHELLEX's places added in M4 (location `COM-SHELLEX/M4`): data handlers, persistent handlers,
//! property handlers, shell namespaces and sync root registrations. The M1b places stay as they were:
//! `tests/shellex` is unchanged, and the M1b items here carry no location stamp and stay Safe.

use purge_model::{Action, AnchorKind, Band, Blocker, EvidenceKind, Tier};
use purge_source::fixture::Fixture;
use purge_source::types::RegData;

use crate::world::*;

/// `<root>\<object>\shellex\<leaf>`.
fn shellex_key(root: &str, object: &str, leaf: &str) -> String {
    format!(r"{root}\{object}\shellex\{leaf}")
}

/// The property handler of `.appdoc` in `cv`.
pub fn property_handler(cv: &str) -> String {
    format!(r"{cv}\PropertySystem\PropertyHandlers\.appdoc")
}

/// `<cv>\Explorer\<folder>\NameSpace\{id}`.
pub fn namespace(cv: &str, folder: &str, id: &str) -> String {
    format!(r"{cv}\Explorer\{folder}\NameSpace\{id}")
}

/// The sync root registration of the app for the user, naming `CLS_A`, with its sync root `folder`.
pub const SYNC_ID: &str = "App!S-1-5-21-1004336348-1177238915-682003330-1001!account";
pub fn sync_entry(fx: &mut Fixture, id: &str, folder: Option<&str>) -> String {
    let key = sync_root(id);
    named(fx, &key, "DisplayNameResource", "App Cloud");
    named(
        fx,
        &key,
        "IconResource",
        &format!("{},0", app_file("app.exe")),
    );
    named(fx, &key, "CustomStateHandler", CLS_A);
    fx.set_value(&key, "Flags", RegData::from_dword(34));
    if let Some(folder) = folder {
        named(fx, &format!(r"{key}\UserSyncRoots"), SID, folder);
    }
    key
}

/// Every M4 place of COM-SHELLEX holding the app's dangling class `CLS_A`.
pub fn m4_places(fx: &mut Fixture) -> Vec<String> {
    dangling(fx, CLS_A);
    let data = shellex_key(HKLM_CLASSES, ".appdoc", "DataHandler");
    let persistent = format!(r"{HKLM_CLASSES}\.appdoc\PersistentHandler");
    sz(fx, &data, CLS_A);
    sz(fx, &persistent, CLS_A);
    sz(fx, &property_handler(CV), CLS_A);
    let desktop = namespace(CV, "Desktop", CLS_A);
    sz(fx, &desktop, "App Cloud");
    let mine = namespace(&user_cv(), "MyComputer", CLS_A);
    fx.add_key(&mine);
    let sync = sync_entry(fx, SYNC_ID, None);
    vec![data, persistent, property_handler(CV), desktop, mine, sync]
}

#[test]
fn every_m4_place_offers_its_item_stamped() {
    let mut fx = machine();
    let keys = m4_places(&mut fx);
    let found = World::new(fx).shellex();
    assert_eq!(
        found.len(),
        keys.len(),
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
    for key in &keys {
        let c = get(&found, key);
        assert!(is_m4_location(c), "{c:#?}");
        assert_eq!(c.scanner, "COM-SHELLEX");
        assert_eq!(c.action, Action::DeleteKey);
        assert!(has(c, EvidenceKind::ComKeyOwnership, Tier::A), "{c:#?}");
        assert!(has(c, EvidenceKind::DanglingRef, Tier::A), "{c:#?}");
        assert!(has(c, EvidenceKind::ChainedRef, Tier::A), "{c:#?}");
        // Without the stamp this would be Safe; with it, a suggestion: Likely and unticked.
        assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
    }
}

/// A key with more than the registration offers only its default value, as at the M1b places; a
/// property handler in the 32-bit view serves the 32-bit class.
#[test]
fn values_and_views() {
    let mut fx = machine();
    class(&mut fx, HKLM_CLASSES32, CLS_A, &app_file("a32.dll"));
    let key = property_handler(CV32);
    sz(&mut fx, &key, CLS_A);
    fx.set_value(&key, "Flags", RegData::from_dword(1));
    let found = World::new(fx).shellex();
    assert_eq!(found.len(), 1, "{found:#?}");
    let c = get(&found, &value_spot(&key, ""));
    assert_eq!(c.action, Action::DeleteValue);
    assert!(is_m4_location(c));
    // The 64-bit property handler of a class registered only in the 32-bit view: Tier B.
    let mut fx = machine();
    class(&mut fx, HKLM_CLASSES32, CLS_A, &app_file("a32.dll"));
    sz(&mut fx, &property_handler(CV), CLS_A);
    let found = World::new(fx).shellex();
    assert!(!has_tier_a(get(&found, &property_handler(CV))));
    // A persistent handler of a type that is not an extension is no place.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    sz(
        &mut fx,
        &format!(r"{HKLM_CLASSES}\App.Doc\PersistentHandler"),
        CLS_A,
    );
    assert!(World::new(fx).shellex().is_empty());
}

/// M4_PLAN package 11: a `SyncRootManager` entry is report-only when its sync root still exists.
#[test]
fn sync_root_report_only_while_its_folder_exists() {
    let folder = r"C:\Users\tester\App Cloud";
    let mut fx = machine();
    fx.add_dir(folder);
    dangling(&mut fx, CLS_A);
    let key = sync_entry(&mut fx, SYNC_ID, Some(folder));
    let found = World::new(fx).shellex();
    assert_eq!(found.len(), 1, "{found:#?}");
    let c = get(&found, &key);
    assert_eq!(c.action, Action::ReportOnly);
    assert!(is_m4_location(c));
    assert_ne!(post(c).0, Band::Safe);
    // The folder gone: the registration is offered.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = sync_entry(&mut fx, SYNC_ID, Some(folder));
    let found = World::new(fx).shellex();
    assert_eq!(get(&found, &key).action, Action::DeleteKey);
    // A folder that is no plain full path, or that the guard knows as a live sync root: report-only.
    for (path, live) in [
        (r"%USERPROFILE%\App Cloud", false),
        (r"C:\Users\tester\..\App Cloud", false),
        (r"\\server\share\Cloud", false),
        (folder, true),
    ] {
        let mut fx = machine();
        dangling(&mut fx, CLS_A);
        let key = sync_entry(&mut fx, SYNC_ID, Some(path));
        let mut world = World::new(fx);
        if live {
            world.guard.sync_roots = vec![folder.into()];
        }
        let found = world.shellex();
        assert_eq!(get(&found, &key).action, Action::ReportOnly, "{path}");
    }
}

#[test]
fn sync_root_shapes_and_users() {
    // Another user's registration: that user's (OtherProfile).
    let other = "App!S-1-5-21-1-2-3-1002!account";
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = sync_entry(&mut fx, other, None);
    let found = World::new(fx).shellex();
    let c = get(&found, &key);
    assert!(is_blocked(c), "{c:#?}");
    assert!(
        c.blockers
            .iter()
            .any(|b| matches!(b, Blocker::OtherProfile { .. })),
        "{c:#?}"
    );
    // A value naming another class, or a subkey besides `UserSyncRoots`: not offered.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = sync_entry(&mut fx, SYNC_ID, None);
    named(&mut fx, &key, "ThumbnailProvider", FOREIGN);
    assert!(World::new(fx).shellex().is_empty());
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = sync_entry(&mut fx, SYNC_ID, None);
    fx.add_key(&format!(r"{key}\Other"));
    assert!(World::new(fx).shellex().is_empty());
    // In the 32-bit view: no place.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = format!(r"{CV32}\Explorer\SyncRootManager\{SYNC_ID}");
    named(&mut fx, &key, "CustomStateHandler", CLS_A);
    assert!(World::new(fx).shellex().is_empty());
}

/// M4_PLAN package 11 at the M4 places: a shared proxy class, or one another app claims, is Blocked.
/// At an M1b place nothing is offered then, as before (`tests/shellex/handlers.rs`).
#[test]
fn a_shared_or_claimed_class_is_blocked_at_the_m4_places() {
    let mut fx = machine();
    let keys = m4_places(&mut fx);
    let found = World::new(fx).claimed(AnchorKind::Clsid, CLS_A).shellex();
    assert_eq!(found.len(), keys.len(), "{found:#?}");
    for c in &found {
        assert!(is_blocked(c), "{c:#?}");
    }
    let kb = purge_guard::deny::shared_iids().expect("the KB loads");
    let shared = kb.shared_proxy_clsids[0].clsid.clone();
    let mut fx = machine();
    dangling(&mut fx, &shared);
    let key = property_handler(CV);
    sz(&mut fx, &key, &shared);
    let star = format!(r"{HKLM_CLASSES}\*\shellex\ContextMenuHandlers\App");
    sz(&mut fx, &star, &shared);
    let mut world = World::new(fx);
    world.fp.anchors.clsids.push(shared.clone());
    let found = world.ready().shellex();
    assert_eq!(found.len(), 1, "{found:#?}");
    let c = get(&found, &key);
    assert!(c.blockers.contains(&Blocker::SharedIid), "{c:#?}");
    assert!(is_blocked(c));
}

/// M4_PLAN package 11: the COM-SHELLEX M1b goldens are unchanged. Next to every M4 place, the M1b
/// places give what they gave: no location stamp, Safe, and the same evidence as alone.
#[test]
fn m1b_places_unchanged_next_to_the_m4_ones() {
    let m1b = |fx: &mut Fixture| {
        let menu = format!(r"{HKLM_CLASSES}\*\shellex\ContextMenuHandlers\App");
        let icon = format!(r"{HKLM_CLASSES}\.appdoc\shellex\IconHandler");
        let thumb =
            format!(r"{HKLM_CLASSES}\.appdoc\shellex\{{E357FCCD-A995-4576-B01F-234630154E96}}");
        sz(fx, &menu, CLS_A);
        sz(fx, &icon, CLS_A);
        sz(fx, &thumb, CLS_A);
        fx.set_value(
            &format!(r"{CV}\Shell Extensions\Approved"),
            CLS_A,
            RegData::from_sz("App"),
        );
        vec![menu, icon, thumb]
    };
    let mut alone = machine();
    dangling(&mut alone, CLS_A);
    let keys = m1b(&mut alone);
    let before = World::new(alone).shellex();
    let mut fx = machine();
    m4_places(&mut fx);
    m1b(&mut fx);
    let after = World::new(fx).shellex();
    let old: Vec<_> = after
        .iter()
        .filter(|c| !is_m4_location(c))
        .cloned()
        .collect();
    assert_eq!(old, before);
    assert_eq!(before.len(), 4, "{before:#?}");
    for key in &keys {
        let c = get(&before, key);
        assert!(!is_m4_location(c));
        assert_eq!(post(c).0, Band::Safe, "{c:#?}");
    }
}
