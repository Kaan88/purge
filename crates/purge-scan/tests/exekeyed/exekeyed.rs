//! REG-EXEKEYED: by name (`ShimInclusionList`, `FEATURE_*`, `DirectInput`) and by path (`Low Rights`,
//! `GameConfigStore\Children`).

use purge_guard::containers;
use purge_model::{Action, AnchorKind, AnchorRef, Band, Blocker, Category, Target};

use crate::world::*;

const ELEVATION: &str = "ElevationPolicy";
const DRAG_DROP: &str = "DragDrop";
const EMULATION: &str = "FEATURE_BROWSER_EMULATION";
const GPU: &str = "FEATURE_GPU_RENDERING";

/// The app's `acmeview.exe` and `acmesync.exe` in two feature keys of every hive, beside other programs.
fn feature_world() -> crate::world::World {
    let mut fx = machine();
    for software in [HKLM_SW.to_owned(), HKLM_SW32.to_owned(), hkcu()] {
        for name in [EMULATION, GPU] {
            let key = feature(&software, name);
            dword(&mut fx, &key, "acmeview.exe", 11001);
            dword(&mut fx, &key, "other.exe", 11001);
            dword(&mut fx, &key, "*", 1);
        }
        dword(&mut fx, &feature(&software, EMULATION), "ACMESYNC.EXE", 1);
    }
    World::new(fx)
}

// -------------------------------------------------------------------------------------------------
// By name
// -------------------------------------------------------------------------------------------------

/// Every `FEATURE_*` value named after one of the app's exes is offered as a value, by name only:
/// `ChainedRef` to the exe at Tier B, Likely, unticked. Other programs' values and the `*` default
/// are not.
#[test]
fn feature_values_named_after_the_apps_exes() {
    let found = feature_world().exekeyed();
    // 3 hives x (2 x acmeview.exe + 1 x ACMESYNC.EXE).
    assert_eq!(
        found.len(),
        9,
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
    for software in [HKLM_SW.to_owned(), HKLM_SW32.to_owned(), hkcu()] {
        for name in [EMULATION, GPU] {
            let key = feature(&software, name);
            let c = get(&found, &format!("{key}|acmeview.exe"));
            assert_eq!(c.action, Action::DeleteValue);
            assert_eq!(c.category, Category::Registration);
            assert_by_name(c);
            assert_absent(&found, &format!("{key}|other.exe"));
            assert_absent(&found, &format!("{key}|*"));
        }
        assert_by_name(get(
            &found,
            &format!("{}|ACMESYNC.EXE", feature(&software, EMULATION)),
        ));
    }
}

/// Plan test: a `ShimInclusionList` or `FEATURE_*` key is never offered as a key, even when all it
/// holds is the app's; the guard refuses them as keys.
#[test]
fn shim_list_and_feature_keys_are_never_offered_as_keys() {
    let mut fx = machine();
    for software in [HKLM_SW, HKLM_SW32] {
        fx.add_key(&format!(r"{}\acmeview.exe", shim_list(software)));
    }
    // A feature key that holds nothing but the app's value, and an empty one.
    dword(
        &mut fx,
        &feature(HKLM_SW, "FEATURE_ONLY_APP"),
        "acmeview.exe",
        1,
    );
    fx.add_key(&feature(HKLM_SW, "FEATURE_EMPTY"));
    let world = World::new(fx);
    let found = world.exekeyed();
    let lists = [
        shim_list(HKLM_SW),
        shim_list(HKLM_SW32),
        feature_control(HKLM_SW),
        feature_control(HKLM_SW32),
        feature_control(&hkcu()),
        feature(HKLM_SW, "FEATURE_ONLY_APP"),
        feature(HKLM_SW, "FEATURE_EMPTY"),
        feature(&hkcu(), EMULATION),
    ];
    for list in &lists {
        assert_absent(&found, list);
        assert_eq!(
            containers::check(&Target::RegKey { path: list.clone() }, &world.guard),
            Some(Blocker::StructuralContainer),
            "{list}"
        );
    }
    // What is offered: the two empty entries named after the app's exe, and the one value.
    assert_eq!(found.len(), 3);
    for software in [HKLM_SW, HKLM_SW32] {
        let c = get(&found, &format!(r"{}\acmeview.exe", shim_list(software)));
        assert_eq!(c.action, Action::DeleteKey);
        assert_by_name(c);
    }
    let value = get(
        &found,
        &format!("{}|acmeview.exe", feature(HKLM_SW, "FEATURE_ONLY_APP")),
    );
    assert!(matches!(value.target, Target::RegValue { .. }));
}

/// A `ShimInclusionList` entry that holds anything, Windows' own entries (`msedge.exe`) and the
/// entries of names that are not the app's are left alone.
#[test]
fn shim_entries_with_content_or_of_other_names_are_left_alone() {
    let mut fx = machine();
    let list = shim_list(HKLM_SW);
    dword(&mut fx, &format!(r"{list}\acmeview.exe"), "Flags", 1);
    fx.add_key(&format!(r"{list}\acmesync.exe\sub"));
    fx.add_key(&format!(r"{list}\msedge.exe"));
    fx.add_key(&format!(r"{list}\false"));
    assert_none(&World::new(fx).exekeyed());
}

/// Plan test, the unique-name rule: a name another installed program also ships is attributed
/// nowhere (feature values, shim entries, DirectInput keys); a generic installer name, a name
/// Windows ships and a name `App Paths` registers elsewhere neither.
#[test]
fn a_name_another_program_ships_is_not_attributed() {
    let plant = |fx: &mut purge_source::fixture::Fixture, name: &str| {
        dword(fx, &feature(HKLM_SW, EMULATION), name, 1);
        fx.add_key(&format!(r"{}\{name}", shim_list(HKLM_SW)));
        fx.add_key(&format!(
            r"{}\{}5F3A2B1C00012345",
            direct_input_user(),
            name.to_ascii_uppercase()
        ));
    };
    let mut fx = machine();
    for name in ["acmeview.exe", "acmesync.exe", "setup.exe", "cmd.exe"] {
        plant(&mut fx, name);
    }
    // App Paths\acmesync.exe registers the other product's program.
    sz(
        &mut fx,
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\acmesync.exe",
        "",
        &other_file("acmesync.exe"),
    );
    let mut world = World::new(fx);
    // The other product has an `acmeview.exe` among its exes.
    world.other_apps =
        purge_scan::framework::OtherApps::new(vec![purge_scan::framework::OtherApp {
            name: OTHER.into(),
            roots: vec![OTHER_ROOT.into()],
            anchors: vec![AnchorRef {
                kind: AnchorKind::Exe,
                text: other_file("acmeview.exe"),
            }],
            ..Default::default()
        }]);
    let found = world.exekeyed();
    assert_none(&found);

    // The control: without the other product's anchor `acmeview.exe` is the app's alone, in all three.
    let mut fx = machine();
    plant(&mut fx, "acmeview.exe");
    let found = World::new(fx).exekeyed();
    assert_eq!(
        found.len(),
        3,
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
}

/// An exe that outlived the uninstall without the installer's log naming it is the user's own:
/// its name is not attributed.
#[test]
fn a_surviving_unlogged_exe_is_not_the_apps() {
    let mut fx = machine();
    fx.add_dir(&app_file("bin"));
    fx.add_file(&app_file(r"bin\acmesync.exe"), 10);
    dword(&mut fx, &feature(HKLM_SW, EMULATION), "acmesync.exe", 1);
    dword(&mut fx, &feature(HKLM_SW, EMULATION), "acmeview.exe", 1);
    let found = World::new(fx).exekeyed();
    assert_eq!(found.len(), 1);
    get(
        &found,
        &format!("{}|acmeview.exe", feature(HKLM_SW, EMULATION)),
    );
}

/// Plan test: a `DirectInput` key holds the exe's file name, not its path, so it is never offered for
/// deletion: it is listed report-only, by name (Tier B), in the machine's and the user's key. A
/// device key and a key of another name are not listed.
#[test]
fn direct_input_keys_are_report_only() {
    let mut fx = machine();
    for list in [DIRECTINPUT_MACHINE.to_owned(), direct_input_user()] {
        fx.add_key(&format!(r"{list}\ACMEVIEW.EXE5F3A2B1C00012345"));
        fx.add_key(&format!(r"{list}\OTHER.EXE5F3A2B1C00012345"));
        fx.add_key(&format!(r"{list}\VID_040A&PID_2814\Calibration\0"));
        fx.add_key(&format!(r"{list}\ACMEVIEW.EXE"));
    }
    let found = World::new(fx).exekeyed();
    assert_eq!(
        found.len(),
        2,
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
    for list in [DIRECTINPUT_MACHINE.to_owned(), direct_input_user()] {
        let c = get(&found, &format!(r"{list}\ACMEVIEW.EXE5F3A2B1C00012345"));
        assert_eq!(c.action, Action::ReportOnly);
        assert_eq!(c.category, Category::Privacy);
        assert!(c.evidence.iter().all(|e| e.tier != purge_model::Tier::A));
    }
}

// -------------------------------------------------------------------------------------------------
// By path
// -------------------------------------------------------------------------------------------------

/// A `Low Rights` entry that names one of the app's programs by its path, and holds nothing else, is
/// offered whole: `ChainedRef` to the path at Tier A, Likely and unticked (I5). In every hive and both
/// lists.
#[test]
fn low_rights_entries_of_the_apps_programs() {
    let mut fx = machine();
    let mut keys = Vec::new();
    for software in [HKLM_SW.to_owned(), HKLM_SW32.to_owned(), hkcu()] {
        keys.push(low_rights_entry(
            &mut fx,
            &low_rights(&software, ELEVATION),
            GUID1,
            ROOT,
            "acmeview.exe",
        ));
        keys.push(low_rights_entry(
            &mut fx,
            &low_rights(&software, DRAG_DROP),
            GUID1,
            &app_file("bin"),
            "acmesync.exe",
        ));
    }
    let found = World::new(fx).exekeyed();
    assert_eq!(found.len(), keys.len());
    for key in &keys {
        let c = get(&found, key);
        assert_eq!(c.action, Action::DeleteKey);
        assert_eq!(c.category, Category::Registration);
        assert_by_path(c);
    }
}

/// Plan test: `Low Rights` and `GameConfigStore\Children` match by path into the roots, not by a bare
/// name: the app's file name in another product's folder is not the app's, and neither is a bare
/// name without a path.
#[test]
fn by_path_places_never_match_a_bare_name() {
    let mut fx = machine();
    let list = low_rights(HKLM_SW, ELEVATION);
    low_rights_entry(&mut fx, &list, GUID1, OTHER_ROOT, "acmeview.exe");
    // `AppName` alone, no `AppPath`.
    let bare = format!(r"{list}\{GUID2}");
    sz(&mut fx, &bare, "AppName", "acmeview.exe");
    dword(&mut fx, &bare, "Policy", 3);
    game_child(&mut fx, CHILD1, &other_file("acmeview.exe"));
    // A record without a matched path: Windows' catalog rule for a folder named like the app's.
    let rule = format!(r"{}\{CHILD2}", children());
    sz(&mut fx, &rule, "ExeParentDirectory", "App");
    dword(&mut fx, &rule, "Flags", 17);
    assert_none(&World::new(fx).exekeyed());
}

/// A `Low Rights` entry that holds more than one program's three values (a `CLSID` entry, another
/// value, a subkey, a text `Policy`) is not the shape of one program and is not offered.
#[test]
fn low_rights_entries_with_more_in_them_are_left_alone() {
    type Plant = fn(&mut purge_source::fixture::Fixture, &str);
    let cases: [(&str, Plant); 4] = [
        ("clsid", |fx, key| {
            sz(fx, key, "CLSID", "{9BA05972-F6A8-11CF-A442-00A0C90A8F39}");
        }),
        ("other value", |fx, key| sz(fx, key, "Note", "x")),
        ("subkey", |fx, key| fx.add_key(&format!(r"{key}\Sub"))),
        ("text policy", |fx, key| sz(fx, key, "Policy", "3")),
    ];
    for (what, extra) in cases {
        let mut fx = machine();
        let key = low_rights_entry(
            &mut fx,
            &low_rights(HKLM_SW, ELEVATION),
            GUID1,
            ROOT,
            "acmeview.exe",
        );
        extra(&mut fx, &key);
        let found = World::new(fx).exekeyed();
        assert!(
            found.is_empty(),
            "{what}: {:#?}",
            found.iter().map(spot).collect::<Vec<_>>()
        );
    }
}

/// A game bar record whose program is the app's by its path is offered whole (Tier A, Likely,
/// unticked); one with a subkey, or with another path of somebody else's in it, is not.
#[test]
fn game_bar_records_of_the_apps_programs() {
    let mut fx = machine();
    let own = game_child(&mut fx, CHILD1, &app_exe());
    let foreign = game_child(&mut fx, CHILD2, &app_file(r"bin\acmesync.exe"));
    sz(&mut fx, &foreign, "Launcher", &other_file("other.exe"));
    let nested = game_child(&mut fx, "0aaaaaaa-0947-45b7-a047-53a5a1de9b68", &app_exe());
    fx.add_key(&format!(r"{nested}\Sub"));
    let found = World::new(fx).exekeyed();
    assert_eq!(
        found.len(),
        1,
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
    let c = get(&found, &own);
    assert_eq!(c.action, Action::DeleteKey);
    assert_eq!(c.category, Category::Privacy);
    assert_by_path(c);
}

/// The lists the by-path places are read from are never candidates either.
#[test]
fn by_path_lists_are_never_candidates() {
    let mut fx = machine();
    low_rights_entry(
        &mut fx,
        &low_rights(HKLM_SW, ELEVATION),
        GUID1,
        ROOT,
        "acmeview.exe",
    );
    game_child(&mut fx, CHILD1, &app_exe());
    let world = World::new(fx);
    let found = world.exekeyed();
    assert_eq!(found.len(), 2);
    for list in [low_rights(HKLM_SW, ELEVATION), children()] {
        assert_absent(&found, &list);
        assert_eq!(
            containers::check(&Target::RegKey { path: list.clone() }, &world.guard),
            Some(Blocker::StructuralContainer),
            "{list}"
        );
    }
    for c in &found {
        assert_ne!(post(c).0, Band::Safe);
    }
}

/// An entry or value the clean Windows of this build has (by its exact baseline) is not offered.
#[test]
fn an_entry_clean_windows_has_is_not_offered() {
    let mut fx = machine();
    let key = low_rights_entry(
        &mut fx,
        &low_rights(HKLM_SW, ELEVATION),
        GUID1,
        ROOT,
        "acmeview.exe",
    );
    let emulation = feature(HKLM_SW, EMULATION);
    dword(&mut fx, &emulation, "acmeview.exe", 1);
    let mut world = World::new(fx);
    assert_eq!(world.exekeyed().len(), 2);
    let escape = |s: &str| s.replace('\\', "\\\\");
    let text = format!(
        "#purge-baseline 1\tT\tPC\t{EDITION}\t{BUILD}.{UBR}\nK\t{}\t0\t0\t0\nV\t{}\tacmeview.exe\t4\t0000000000000000\n",
        escape(&key),
        escape(&emulation)
    );
    let baseline =
        purge_index::baseline::Baseline::from_bytes(text.as_bytes()).expect("the baseline parses");
    world.baseline = Some(purge_index::baseline_view::BaselineView::exact(baseline));
    assert_none(&world.exekeyed());
}
