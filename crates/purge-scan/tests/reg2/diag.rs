//! REG-DIAG's M4 places: event publishers, heap-leak records and audio records; and its M1b places,
//! unchanged next to them.

use purge_model::{Band, Blocker, Category, EvidenceKind, Target, Tier};
use purge_scan::framework::{NewLocation, OtherApp, OtherApps};
use purge_source::types::RegData;

use crate::world::*;

fn message_dll() -> String {
    app_file("acmeevents.dll")
}

/// A publisher whose files all lie in the roots: offered whole, by path, stamped; its channel
/// references go with it.
#[test]
fn a_publisher_of_the_apps_files() {
    let mut fx = machine();
    let key = publisher(&mut fx, PUBLISHER, &message_dll());
    let found = World::new(fx).diag();
    assert_eq!(found.len(), 1, "{:#?}", spots(&found));
    let c = get(&found, &key);
    assert!(at_location(c, NewLocation::RegDiag), "{c:#?}");
    assert_eq!(c.category, Category::Registration);
    assert_by_path(c);
}

/// Not the app's publisher: a Windows file, one file of the app and one of Windows, a list in a
/// value, a subkey besides `ChannelReferences`, a key name that is no GUID. A publisher no file of
/// the app names is never looked at.
#[test]
fn publishers_not_wholly_the_apps() {
    let mut fx = machine();
    let windows = publisher(
        &mut fx,
        "{30000000-3333-4444-5555-666666666666}",
        r"%SystemRoot%\System32\wevtapi.dll",
    );
    let mixed = publisher(
        &mut fx,
        "{31000000-3333-4444-5555-666666666666}",
        &message_dll(),
    );
    fx.set_value(
        &mixed,
        "ParameterFileName",
        RegData::from_expand_sz(r"%SystemRoot%\System32\kernel32.dll"),
    );
    let list = publisher(
        &mut fx,
        "{32000000-3333-4444-5555-666666666666}",
        &format!(r"{};C:\Windows\System32\x.dll", message_dll()),
    );
    let deep = publisher(
        &mut fx,
        "{33000000-3333-4444-5555-666666666666}",
        &message_dll(),
    );
    fx.add_key(&format!(r"{deep}\Other"));
    let named = format!(r"{PUBLISHERS}\Vendor-App");
    fx.set_value(
        &named,
        "MessageFileName",
        RegData::from_expand_sz(&message_dll()),
    );
    let found = World::new(fx).diag();
    for key in [&windows, &mixed, &list, &deep, &named] {
        assert_absent(&found, key);
    }
    assert_none(&found);
}

/// A heap-leak record named after the app's exe (unique-name rule): offered, Tier B. A Windows
/// program's name, a generic name and another product's are not.
#[test]
fn heap_leak_records_by_unique_name() {
    let mut fx = machine();
    let own = format!(r"{HEAP_LEAK}\acmeview.exe");
    fx.set_value(&own, "LastDetectionTime", RegData::from_qword(1));
    for name in ["cmd.exe", "setup.exe", "other.exe", "acmeview"] {
        fx.set_value(
            &format!(r"{HEAP_LEAK}\{name}"),
            "LastDetectionTime",
            RegData::from_qword(1),
        );
    }
    let mut world = World::new(fx);
    world.fp.exes.push(purge_model::ExeFile {
        path: app_file("cmd.exe"),
        main: false,
    });
    world.fp.exes.push(purge_model::ExeFile {
        path: app_file("setup.exe"),
        main: false,
    });
    let found = world.ready().diag();
    assert_eq!(found.len(), 1, "{:#?}", spots(&found));
    let c = get(&found, &own);
    assert!(at_location(c, NewLocation::RegDiag));
    assert_by_name(c);
}

/// Another product ships an exe of the same name: the heap-leak record is not the app's.
#[test]
fn heap_leak_record_of_a_shared_name_is_not_offered() {
    let mut fx = machine();
    fx.set_value(
        &format!(r"{HEAP_LEAK}\acmeview.exe"),
        "LastDetectionTime",
        RegData::from_qword(1),
    );
    let mut world = World::new(fx);
    world.other_apps = OtherApps::new(vec![OtherApp {
        name: OTHER.into(),
        roots: vec![OTHER_ROOT.into()],
        files: vec![other_file("acmeview.exe")],
        ..OtherApp::default()
    }]);
    assert_none(&world.diag());
}

/// An audio record whose program, below its volume, is the app's exe: offered, Tier B, a setting
/// (AppData). Another product's program, a spelling that walks out of the root and a system sound are
/// not.
#[test]
fn audio_records_by_the_path_below_the_volume() {
    let mut fx = machine();
    let own = audio_record(
        &mut fx,
        SID,
        "0c3a0e3a_0",
        r"\Program Files\App\acmeview.exe",
    );
    audio_record(
        &mut fx,
        SID,
        "0c3a0e3a_1",
        r"\Program Files\Other\other.exe",
    );
    audio_record(
        &mut fx,
        SID,
        "0c3a0e3a_2",
        r"\Program Files\App\..\Other\other.exe",
    );
    audio_record(&mut fx, SID, "0c3a0e3a_3", r"\PROGRA~1\App\acmeview.exe");
    sz(
        &mut fx,
        &format!(r"{}\0c3a0e3a_4", audio(SID)),
        "",
        r"{0.0.0.00000000}.{x}|#%b{00000000-0000-0000-0000-000000000000}",
    );
    let found = World::new(fx).diag();
    assert_eq!(found.len(), 1, "{:#?}", spots(&found));
    let c = get(&found, &own);
    assert_eq!(c.category, Category::AppData);
    assert!(at_location(c, NewLocation::RegDiag));
    assert_by_name(c);
}

/// The audio record's program lies in another app's root inside the app's: Blocked.
#[test]
fn audio_record_of_another_apps_program_is_blocked() {
    let mut fx = machine();
    let key = audio_record(
        &mut fx,
        SID,
        "0c3a0e3a_0",
        r"\Program Files\App\plugins\Tool\tool.exe",
    );
    let mut world = World::new(fx);
    world.fp.exes.push(purge_model::ExeFile {
        path: app_file(r"plugins\Tool\tool.exe"),
        main: false,
    });
    world.other_apps = OtherApps::new(vec![OtherApp {
        name: "Tool".into(),
        roots: vec![app_file(r"plugins\Tool")],
        ..OtherApp::default()
    }]);
    let found = world.ready().diag();
    let c = get(&found, &key);
    assert!(
        c.blockers
            .iter()
            .any(|b| matches!(b, Blocker::InsideOtherApp { .. })),
        "{c:#?}"
    );
    assert!(is_blocked(c));
}

/// M4_PLAN package 10: the REG-DIAG M1b goldens are unchanged. Next to every M4 place, the M1b places
/// (a tracing key, an event source) give what they gave, without a location stamp.
#[test]
fn m1b_places_unchanged_next_to_the_m4_ones() {
    let m1b = |fx: &mut purge_source::fixture::Fixture| {
        let tracing = r"HKLM\SOFTWARE\Microsoft\Tracing\acmeview_RASAPI32".to_owned();
        fx.add_key(&tracing);
        let source = r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\Acme".to_owned();
        fx.set_value(
            &source,
            "EventMessageFile",
            RegData::from_expand_sz(&app_file("acmemsg.dll")),
        );
        vec![tracing, source]
    };
    let mut alone = machine();
    let keys = m1b(&mut alone);
    let before = World::new(alone).diag();
    let mut fx = machine();
    m1b(&mut fx);
    publisher(&mut fx, PUBLISHER, &message_dll());
    fx.set_value(
        &format!(r"{HEAP_LEAK}\acmeview.exe"),
        "LastDetectionTime",
        RegData::from_qword(1),
    );
    audio_record(
        &mut fx,
        SID,
        "0c3a0e3a_0",
        r"\Program Files\App\acmeview.exe",
    );
    let after = World::new(fx).diag();
    let old: Vec<_> = after
        .iter()
        .filter(|c| !is_m4_location(c))
        .cloned()
        .collect();
    assert_eq!(old, before);
    assert_eq!(before.len(), 2, "{:#?}", spots(&before));
    assert_eq!(after.len(), 5, "{:#?}", spots(&after));
    for key in &keys {
        let c = get(&before, key);
        assert!(!is_m4_location(c));
        assert!(has(c, EvidenceKind::ChainedRef, Tier::B), "{c:#?}");
        assert_eq!(post(c).0, Band::Likely, "{c:#?}");
    }
    assert!(
        after
            .iter()
            .filter(|c| is_m4_location(c))
            .all(|c| matches!(c.target, Target::RegKey { .. }))
    );
}
