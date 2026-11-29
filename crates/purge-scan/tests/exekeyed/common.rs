//! The common test list of docs/M4_PLAN.md §5.2 for REG-EXEKEYED and REG-NOTIFY. Items (1), (3) and
//! (7) are also asserted on every candidate of every test (`World::check`, `assert_by_name`,
//! `assert_by_path`).

use purge_guard::deny::{self, Exemptions};
use purge_model::{
    Action, Band, Blocker, Candidate, EvidenceKind, ScanMode, SourceTrust, Target, Tier,
};
use purge_policy::band::{TargetScope, effective_tier};
use purge_scan::framework::{OtherApp, OtherApps};

use crate::world::*;

/// A world with one item of every place the two scanners read, all of them the app's.
fn full_fixture() -> purge_source::fixture::Fixture {
    let mut fx = machine();
    dword(
        &mut fx,
        &feature(HKLM_SW, "FEATURE_BROWSER_EMULATION"),
        "acmeview.exe",
        1,
    );
    fx.add_key(&format!(r"{}\acmeview.exe", shim_list(HKLM_SW)));
    fx.add_key(&format!(
        r"{}\ACMEVIEW.EXE5F3A2B1C00012345",
        direct_input_user()
    ));
    fx.add_key(&format!(
        r"{DIRECTINPUT_MACHINE}\ACMEVIEW.EXE5F3A2B1C00012345"
    ));
    low_rights_entry(
        &mut fx,
        &low_rights(HKLM_SW, "ElevationPolicy"),
        GUID1,
        ROOT,
        "acmeview.exe",
    );
    game_child(&mut fx, CHILD1, &app_exe());
    for list in [notify_settings(SID), push_backup(SID)] {
        dword(&mut fx, &format!(r"{list}\Vendor.App"), "Enabled", 1);
    }
    dword(
        &mut fx,
        &format!(
            r"{}\C:/Program Files/App/acmeview.exe",
            notify_settings(SID)
        ),
        "Enabled",
        1,
    );
    fx
}

fn everything(world: &World) -> Vec<Candidate> {
    let mut found = world.exekeyed();
    found.extend(world.notify());
    found
}

/// (1) The positive case of every place, with its evidence kind: 6 REG-EXEKEYED items (one
/// report-only) and 3 REG-NOTIFY items, `ChainedRef` on each, Tier A only where a path matched.
#[test]
fn c1_every_place_offers_its_item_with_its_evidence() {
    let world = World::new(full_fixture());
    let found = everything(&world);
    assert_eq!(
        found.len(),
        9,
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
    for c in &found {
        assert!(
            c.evidence
                .iter()
                .all(|e| e.kind == EvidenceKind::ChainedRef),
            "{c:#?}"
        );
        let by_path = spot(c).contains("Low Rights")
            || spot(c).contains("GameConfigStore")
            || spot(c).contains("C:/Program Files");
        assert_eq!(
            c.evidence.iter().any(|e| e.tier == Tier::A),
            by_path,
            "{c:#?}"
        );
    }
    let report_only: Vec<String> = found
        .iter()
        .filter(|c| c.action == Action::ReportOnly)
        .map(spot)
        .collect();
    assert_eq!(report_only.len(), 2, "{report_only:#?}");
}

/// (2) Another installed program owns or references the item: Blocked, or not offered at all.
#[test]
fn c2_another_programs_item_is_blocked_or_absent() {
    // Another app's records name the app's program (it registered the same file): every by-path
    // item of that program is blocked.
    let mut world = World::new(full_fixture());
    world.other_apps = OtherApps::new(vec![OtherApp {
        name: OTHER.into(),
        roots: vec![OTHER_ROOT.into()],
        files: vec![app_exe()],
        ..OtherApp::default()
    }]);
    let found = everything(&world);
    for c in &found {
        let blocked = c
            .blockers
            .iter()
            .any(|b| matches!(b, Blocker::ReferencedByOtherApp { .. }));
        let by_path = c.evidence.iter().any(|e| e.tier == Tier::A);
        if by_path {
            assert!(blocked, "{c:#?}");
            assert_eq!(post(c).0, Band::Blocked);
        }
    }
    // Another app's root inside the app's: the program in it is that app's.
    let mut fx = machine();
    let plugin = app_file(r"plugins\Tool\tool.exe");
    low_rights_entry(
        &mut fx,
        &low_rights(HKLM_SW, "DragDrop"),
        GUID2,
        &app_file(r"plugins\Tool"),
        "tool.exe",
    );
    game_child(&mut fx, CHILD2, &plugin);
    let mut world = World::new(fx);
    world.other_apps = OtherApps::new(vec![OtherApp {
        name: "Tool".into(),
        roots: vec![app_file(r"plugins\Tool")],
        ..OtherApp::default()
    }]);
    let found = world.exekeyed();
    assert_eq!(found.len(), 2);
    for c in &found {
        assert!(
            c.blockers
                .iter()
                .any(|b| matches!(b, Blocker::InsideOtherApp { .. })),
            "{c:#?}"
        );
        assert_eq!(post(c).0, Band::Blocked);
    }
}

/// (3) No list is ever a candidate, in a world where every list holds only the app's entries.
#[test]
fn c3_containers_are_never_candidates() {
    let world = World::new(full_fixture());
    let found = everything(&world);
    for c in &found {
        let (Target::RegKey { path } | Target::RegValue { path, .. }) = &c.target else {
            panic!("{c:#?}");
        };
        if let Target::RegKey { .. } = &c.target {
            assert_eq!(
                purge_guard::containers::check(&c.target, &world.guard),
                None
            );
        }
        // Every key target lies one level below its list; a value lies in a `FEATURE_*` key.
        assert!(path.matches('\\').count() >= 4, "{path}");
    }
    for list in [
        shim_list(HKLM_SW),
        feature_control(HKLM_SW),
        feature(HKLM_SW, "FEATURE_BROWSER_EMULATION"),
        low_rights(HKLM_SW, "ElevationPolicy"),
        children(),
        direct_input_user(),
        DIRECTINPUT_MACHINE.to_owned(),
        notify_settings(SID),
        push_backup(SID),
    ] {
        assert_absent(&found, &list);
    }
}

/// (4) Forced mode: the scan runs without an observed uninstall; nothing is Safe or ticked.
#[test]
fn c4_forced_mode_ticks_nothing() {
    let mut world = World::new(full_fixture());
    world.mode = ScanMode::Forced;
    world.verify_gone = None;
    let found = everything(&world);
    assert!(!found.is_empty());
    for c in &found {
        let (band, ticked) = decide_in(c, ScanMode::Forced, purge_model::BaselineTrust::Exact);
        assert_ne!(band, Band::Safe);
        assert!(!ticked);
    }
}

/// (5) External mode with user-writable evidence only (a per-user app): never Safe.
#[test]
fn c5_external_mode_with_user_writable_evidence_is_not_safe() {
    let root = r"C:\Users\tester\AppData\Local\Programs\App";
    let mut fx = machine();
    low_rights_entry(
        &mut fx,
        &low_rights(&hkcu(), "ElevationPolicy"),
        GUID1,
        root,
        "acmeview.exe",
    );
    game_child(&mut fx, CHILD1, &format!(r"{root}\acmeview.exe"));
    dword(
        &mut fx,
        &feature(&hkcu(), "FEATURE_BROWSER_EMULATION"),
        "acmeview.exe",
        1,
    );
    let world = World::with(fx, per_user_fingerprint());
    let found = world.exekeyed();
    assert_eq!(found.len(), 3);
    for c in &found {
        assert!(
            c.evidence
                .iter()
                .all(|e| e.trust == SourceTrust::UserWritable),
            "{c:#?}"
        );
        let (band, ticked) = decide_in(c, ScanMode::External, purge_model::BaselineTrust::Exact);
        assert_ne!(band, Band::Safe);
        assert!(!ticked);
    }
}

/// (6) A deny-listed neighbour is not offered: the machine's `DirectInput` key lies under
/// `HKLM\SYSTEM`, which the guard denies; it is only ever listed report-only. A system account's
/// hive is never read. Everything offered for deletion passes the deny-list.
#[test]
fn c6_deny_listed_neighbours_are_not_offered() {
    let mut fx = full_fixture();
    for sid in [".DEFAULT", "S-1-5-18"] {
        dword(
            &mut fx,
            &format!(
                r"HKU\{sid}\Software\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_X"
            ),
            "acmeview.exe",
            1,
        );
        dword(
            &mut fx,
            &format!(r"{}\Vendor.App", notify_settings(sid)),
            "Enabled",
            1,
        );
    }
    let world = World::new(fx);
    let found = everything(&world);
    assert!(
        !found
            .iter()
            .any(|c| spot(c).contains(".DEFAULT") || spot(c).contains("S-1-5-18"))
    );
    let machine_di = format!(r"{DIRECTINPUT_MACHINE}\ACMEVIEW.EXE5F3A2B1C00012345");
    let di = get(&found, &machine_di);
    assert!(
        deny::check(&di.target, &world.guard, &Exemptions::default()).is_some(),
        "the machine's DirectInput is deny-listed"
    );
    assert_eq!(di.action, Action::ReportOnly);
    for c in found.iter().filter(|c| c.action != Action::ReportOnly) {
        assert_eq!(
            deny::check(&c.target, &world.guard, &Exemptions::default()),
            None,
            "{c:#?}"
        );
    }
}

/// (7) Post mode with Tier A evidence: Likely and unticked (I5), with the `NewScanner` row mark.
#[test]
fn c7_tier_a_in_post_mode_is_likely_and_unticked() {
    let world = World::new(full_fixture());
    let found = everything(&world);
    let tier_a: Vec<&Candidate> = found
        .iter()
        .filter(|c| c.evidence.iter().any(|e| e.tier == Tier::A))
        .collect();
    assert_eq!(tier_a.len(), 3);
    for c in tier_a {
        assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
        assert!(purge_policy::band::is_new_scanner_item(c));
    }
}

/// (8) Rule T: a per-user app's programs named in the machine's settings. The evidence rests on
/// user-writable records, so on a machine target it is never Tier A to the policy.
#[test]
fn c8_rule_t_on_machine_targets() {
    let root = r"C:\Users\tester\AppData\Local\Programs\App";
    let mut fx = machine();
    low_rights_entry(
        &mut fx,
        &low_rights(HKLM_SW, "ElevationPolicy"),
        GUID1,
        root,
        "acmeview.exe",
    );
    dword(
        &mut fx,
        &feature(HKLM_SW, "FEATURE_BROWSER_EMULATION"),
        "acmeview.exe",
        1,
    );
    let world = World::with(fx, per_user_fingerprint());
    let found = world.exekeyed();
    assert_eq!(found.len(), 2);
    for c in &found {
        assert_eq!(scope_of(c), TargetScope::Machine);
        for e in &c.evidence {
            assert_eq!(e.trust, SourceTrust::UserWritable);
            assert_ne!(effective_tier(e, TargetScope::Machine), Tier::A, "{e:#?}");
        }
        assert_ne!(post(c).0, Band::Safe);
    }
}

/// (9) Hostile text: `..` segments, device names, short names, `\\?\`, `%NAME%`, overlong names and
/// control characters give no candidate and no panic.
#[test]
fn c9_hostile_entries_give_nothing() {
    let long = format!("{}.exe", "a".repeat(400));
    let mut fx = machine();
    let list = low_rights(HKLM_SW, "ElevationPolicy");
    let paths = [
        format!(r"{ROOT}\..\App"),
        format!(r"{ROOT}\sub\.."),
        r"C:\PROGRA~1\App".to_owned(),
        format!(r"\\?\{ROOT}"),
        r"\\server\share\App".to_owned(),
        r"%ProgramFiles%\App".to_owned(),
        format!(r"{ROOT}\CON"),
        format!(r"{ROOT}/bin"),
        format!(r"{ROOT}\{}", "x".repeat(2000)),
        format!("{ROOT}\u{1}"),
    ];
    let mut n = 0u32;
    let mut guid = || {
        n += 1;
        format!("{{{n:08X}-0000-0000-0000-000000000000}}")
    };
    for path in &paths {
        low_rights_entry(&mut fx, &list, &guid(), path, "acmeview.exe");
        game_child(
            &mut fx,
            guid().trim_matches(['{', '}']),
            &format!(r"{path}\acmeview.exe"),
        );
        // A made-up AUMID spells every separator `/`: `{ROOT}/bin` is a plain path there.
        if !path.contains('/') {
            dword(
                &mut fx,
                &format!(
                    r"{}\{}",
                    notify_settings(SID),
                    format!(r"{path}\acmeview.exe").replace('\\', "/")
                ),
                "Enabled",
                1,
            );
        }
    }
    for name in [
        r"..\acmeview.exe",
        "CON",
        "acmeview.exe:stream",
        long.as_str(),
        "acmeview.exe\u{7}",
    ] {
        low_rights_entry(&mut fx, &list, &guid(), ROOT, name);
        fx.add_key(&format!(r"{}\{name}", shim_list(HKLM_SW)));
        dword(&mut fx, &feature(HKLM_SW, "FEATURE_X"), name, 1);
        fx.add_key(&format!(r"{}\{name}5F3A2B1C00012345", direct_input_user()));
        dword(
            &mut fx,
            &format!(r"{}\{name}", push_backup(SID)),
            "Enabled",
            1,
        );
    }
    // A list entry that is no GUID, and an overlong entry.
    low_rights_entry(&mut fx, &list, "not-a-guid", ROOT, "acmeview.exe");
    game_child(&mut fx, &"f".repeat(300), &app_exe());
    let mut world = World::new(fx);
    world.fp.anchors.aumids.push(long.clone());
    world.fp.anchors.aumids.push(r"..\Vendor.App".into());
    let world = world.ready();
    assert_none(&everything(&world));
}
