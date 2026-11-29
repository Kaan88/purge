//! CLS-AUTOPLAY: the app's AutoPlay handlers, found by ProgID or by class, and their event entries.

use purge_model::{Action, AnchorKind, Band, Blocker, Category, EvidenceKind, Tier};
use purge_source::fixture::Fixture;

use crate::world::*;

/// The handler's name.
pub const NAME: &str = "AppPlayMediaOnArrival";
/// Windows' own handler next to it in the same event.
pub const WINDOWS_HANDLER: &str = "MSPlayMediaOnArrival";

/// A handler `NAME` invoking the app's ProgID, listed under two events next to Windows' handler.
pub fn progid_handler(fx: &mut Fixture, cv: &str) -> String {
    let key = handler(cv, NAME);
    named(fx, &key, "Action", "Play media");
    named(
        fx,
        &key,
        "DefaultIcon",
        &format!("{},0", app_file("app.exe")),
    );
    named(fx, &key, "InvokeProgID", PROGID);
    named(fx, &key, "InvokeVerb", "play");
    named(fx, &key, "Provider", "App");
    for e in ["PlayMusicFilesOnArrival", "PlayVideoFilesOnArrival"] {
        named(fx, &event(cv, e), NAME, "");
        named(fx, &event(cv, e), WINDOWS_HANDLER, "");
    }
    key
}

/// A handler `NAME` whose drop target is the app's class `CLS_A`.
pub fn class_handler(fx: &mut Fixture, cv: &str) -> String {
    let key = handler(cv, NAME);
    named(fx, &key, "Action", "Import");
    named(fx, &key, "Provider", "App");
    named(fx, &format!(r"{key}\DropTarget"), "CLSID", CLS_A);
    named(fx, &event(cv, "ShowPicturesOnArrival"), NAME, "");
    key
}

#[test]
fn handler_by_progid_and_its_events() {
    let mut fx = machine();
    let key = progid_handler(&mut fx, CV);
    let found = World::new(fx).autoplay();
    assert_eq!(
        found.len(),
        3,
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
    let c = get(&found, &key);
    assert_eq!(c.action, Action::DeleteKey);
    assert_eq!(c.category, Category::ShellCom);
    assert!(has(c, EvidenceKind::ChainedRef, Tier::A), "{c:#?}");
    assert!(c.blockers.is_empty(), "{:?}", c.blockers);
    assert_eq!(post(c), (Band::Likely, false));
    for e in ["PlayMusicFilesOnArrival", "PlayVideoFilesOnArrival"] {
        let v = get(&found, &value_spot(&event(CV, e), NAME));
        assert_eq!(v.action, Action::DeleteValue);
        assert!(has_kind(v, EvidenceKind::ChainedRef), "{v:#?}");
        assert_absent(&found, &value_spot(&event(CV, e), WINDOWS_HANDLER));
        assert_absent(&found, &event(CV, e));
    }
}

#[test]
fn handler_by_drop_target_class() {
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = class_handler(&mut fx, CV);
    let found = World::new(fx).autoplay();
    assert_eq!(found.len(), 2, "{found:#?}");
    let c = get(&found, &key);
    assert_eq!(c.action, Action::DeleteKey);
    assert!(has(c, EvidenceKind::ComKeyOwnership, Tier::A), "{c:#?}");
    assert!(has(c, EvidenceKind::DanglingRef, Tier::A), "{c:#?}");
    assert!(has(c, EvidenceKind::ChainedRef, Tier::A), "{c:#?}");
    assert_eq!(post(c), (Band::Likely, false));
    get(
        &found,
        &value_spot(&event(CV, "ShowPicturesOnArrival"), NAME),
    );
    // The same by its own `CLSID` value, in the 32-bit view.
    let mut fx = machine();
    class(&mut fx, HKLM_CLASSES32, CLS_A, &app_file("a32.dll"));
    let key = handler(CV32, NAME);
    named(&mut fx, &key, "CLSID", CLS_A);
    named(&mut fx, &key, "InitCmdLine", "/import");
    let found = World::new(fx).autoplay();
    assert_eq!(get(&found, &key).action, Action::DeleteKey);
}

/// A handler with any reference that is not the app's is that program's.
#[test]
fn a_foreign_reference_keeps_the_handler() {
    for (progid, clsid) in [
        ("Other.Media", Some(CLS_A)),
        (PROGID, Some(FOREIGN)),
        ("Other.Media", None),
    ] {
        let mut fx = machine();
        dangling(&mut fx, CLS_A);
        let key = handler(CV, NAME);
        named(&mut fx, &key, "InvokeProgID", progid);
        if let Some(clsid) = clsid {
            named(&mut fx, &format!(r"{key}\DropTarget"), "CLSID", clsid);
        }
        named(&mut fx, &event(CV, "PlayMusicFilesOnArrival"), NAME, "");
        let found = World::new(fx).autoplay();
        assert!(found.is_empty(), "{progid} {clsid:?}: {found:#?}");
    }
    // Two classes, both the app's: not the shape of one registration.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    dangling(&mut fx, CLS_B);
    let key = handler(CV, NAME);
    named(&mut fx, &key, "CLSID", CLS_B);
    named(&mut fx, &format!(r"{key}\DropTarget"), "CLSID", CLS_A);
    assert!(World::new(fx).autoplay().is_empty());
}

#[test]
fn a_registered_progid_is_tier_b() {
    let mut fx = machine();
    let key = progid_handler(&mut fx, CV);
    sz(&mut fx, &format!(r"{HKLM_CLASSES}\{PROGID}"), "App media");
    let found = World::new(fx).autoplay();
    let c = get(&found, &key);
    assert!(!has_tier_a(c), "{c:#?}");
    assert_eq!(post(c), (Band::Likely, false));
}

/// Another installed app claiming the ProgID, or the class, or holding the handler's icon: Blocked,
/// and none of the handler's events is offered.
#[test]
fn another_apps_handler_is_blocked() {
    let mut fx = machine();
    let key = progid_handler(&mut fx, CV);
    let found = World::new(fx)
        .claimed(AnchorKind::ProgId, PROGID)
        .autoplay();
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(is_blocked(get(&found, &key)));
    // The class.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = class_handler(&mut fx, CV);
    let found = World::new(fx).claimed(AnchorKind::Clsid, CLS_A).autoplay();
    assert_eq!(found.len(), 1, "{found:#?}");
    let c = get(&found, &key);
    assert!(is_blocked(c));
    assert!(
        c.blockers
            .iter()
            .any(|b| matches!(b, Blocker::ReferencedByOtherApp { .. })),
        "{c:#?}"
    );
    // The icon in another product's folder.
    let mut fx = machine();
    let key = progid_handler(&mut fx, CV);
    named(
        &mut fx,
        &key,
        "DefaultIcon",
        &format!(r#""{OTHER_ROOT}\other.exe",-1"#),
    );
    let found = World::new(fx).autoplay();
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(is_blocked(get(&found, &key)));
}

#[test]
fn an_unexpected_shape_is_not_offered() {
    // A subkey besides `DropTarget`.
    let mut fx = machine();
    let key = progid_handler(&mut fx, CV);
    fx.add_key(&format!(r"{key}\Extra"));
    assert!(World::new(fx).autoplay().is_empty());
    // `DropTarget` with something else in it.
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    let key = class_handler(&mut fx, CV);
    named(&mut fx, &format!(r"{key}\DropTarget"), "Other", "x");
    assert!(World::new(fx).autoplay().is_empty());
}

/// Windows' own handler, re-pointed by the app at its ProgID: never taken.
#[test]
fn windows_handler_never_taken() {
    let mut fx = machine();
    let key = handler(CV, WINDOWS_HANDLER);
    named(&mut fx, &key, "InvokeProgID", PROGID);
    named(
        &mut fx,
        &event(CV, "PlayMusicFilesOnArrival"),
        WINDOWS_HANDLER,
        "",
    );
    let mut world = World::new(fx);
    world.baseline = Some(baseline(&[&key]));
    assert!(world.ready().autoplay().is_empty());
}

/// Without a baseline of this Windows the handler is not proven not Windows' own: Tier B only.
#[test]
fn without_baseline_tier_b() {
    let mut fx = machine();
    let key = progid_handler(&mut fx, CV);
    let mut world = World::new(fx);
    world.baseline = None;
    let found = world.ready().autoplay();
    assert!(!has_tier_a(get(&found, &key)));
}

/// The user's own AutoPlay handlers are read from the user's hive.
#[test]
fn per_user_handler() {
    let mut fx = machine();
    let key = progid_handler(&mut fx, &user_cv());
    let found = World::new(fx).autoplay();
    assert_eq!(found.len(), 3, "{found:#?}");
    assert_eq!(get(&found, &key).action, Action::DeleteKey);
}
