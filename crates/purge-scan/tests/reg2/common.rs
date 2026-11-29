//! The common test list of docs/M4_PLAN.md §5.2 for REG-ACTIVESETUP, REG-NMH, REG-OFFICEADDIN,
//! REG-BROWSEREXT and the M4 places of REG-PRIVACY and REG-DIAG. Items (1), (3) and (7) are also
//! asserted on every new candidate of every test (`World::check`, `assert_by_path`, `assert_by_name`).

use purge_guard::deny::{self, Exemptions};
use purge_model::{
    AnchorKind, AnchorRef, Band, BaselineTrust, Blocker, Candidate, EvidenceKind, ScanMode,
    SourceTrust, Target, Tier,
};
use purge_policy::band::{TargetScope, effective_tier};
use purge_scan::framework::{OtherApp, OtherApps};
use purge_source::fixture::Fixture;
use purge_source::types::RegData;

use crate::world::*;

fn manifest(root: &str) -> String {
    format!(r"{root}\browser\com.vendor.app.json")
}

fn quoted(path: &str) -> String {
    format!(r#""{path}" /userinit"#)
}

/// The files the full fixture's items name.
fn named_files() -> Vec<String> {
    vec![
        app_exe(),
        manifest(ROOT),
        app_file(r"addin\AcmeAddIn.vsto"),
        app_file(r"browser\acme.crx"),
        app_file(r"browser\acme.xpi"),
        app_file("acmeevents.dll"),
    ]
}

/// One item of every place, all of them the app's: 12 candidates.
fn full_fixture() -> Fixture {
    let mut fx = machine();
    component(
        &mut fx,
        &active_setup(HKLM_SW),
        COMPONENT,
        &quoted(&app_exe()),
    );
    user_component(&mut fx, SID, COMPONENT);
    host(
        &mut fx,
        &hosts(HKLM_SW, r"Google\Chrome"),
        HOST,
        &manifest(ROOT),
    );
    vsto_addin(
        &mut fx,
        &addins(&hkcu(), "Excel"),
        "Acme.Excel",
        &format!("{}|vstolocal", app_file(r"addin\AcmeAddIn.vsto")),
    );
    com_addin(&mut fx, &addins(HKLM_SW, "Outlook"), "Acme.Connect");
    sz(
        &mut fx,
        r"HKLM\SOFTWARE\Classes\Acme.Connect\CLSID",
        "",
        CLSID,
    );
    crx(
        &mut fx,
        &extensions(HKLM_SW, r"Google\Chrome"),
        EXT_ID,
        &app_file(r"browser\acme.crx"),
    );
    sz(
        &mut fx,
        &firefox_extensions(&hkcu()),
        "acme@vendor.example",
        &app_file(r"browser\acme.xpi"),
    );
    fx.set_value(
        &feature_usage(SID, "AppLaunch"),
        AUMID,
        RegData::from_dword(3),
    );
    fx.set_value(&jumplist(SID), &app_exe(), RegData::from_qword(1));
    publisher(&mut fx, PUBLISHER, &app_file("acmeevents.dll"));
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
    fx
}

const FULL: usize = 12;

/// (1) The positive case of every place, with its evidence kind: `ChainedRef` on each, Tier A where a
/// path matched (the machine component, the host, the VSTO add-in, both extensions, the jump-list
/// path, the publisher).
#[test]
fn c1_every_place_offers_its_item_with_its_evidence() {
    let world = World::new(full_fixture());
    let found = world.everything();
    assert_eq!(found.len(), FULL, "{:#?}", spots(&found));
    for c in &found {
        assert!(
            c.evidence
                .iter()
                .all(|e| e.kind == EvidenceKind::ChainedRef),
            "{c:#?}"
        );
        assert!(c.blockers.is_empty(), "{c:#?}");
    }
    let tier_a = found
        .iter()
        .filter(|c| c.evidence.iter().any(|e| e.tier == Tier::A))
        .count();
    assert_eq!(tier_a, 7, "{:#?}", spots(&found));
}

/// (2) Another installed program owns or references the item: every one of them Blocked, or not
/// offered at all.
#[test]
fn c2_another_programs_item_is_blocked_or_absent() {
    let mut world = World::new(full_fixture());
    world.other_apps = OtherApps::new(vec![OtherApp {
        name: OTHER.into(),
        roots: vec![OTHER_ROOT.into()],
        files: named_files(),
        anchors: vec![
            AnchorRef {
                kind: AnchorKind::Aumid,
                text: AUMID.into(),
            },
            AnchorRef {
                kind: AnchorKind::Clsid,
                text: CLSID.into(),
            },
        ],
        ..OtherApp::default()
    }]);
    let found = world.everything();
    assert!(!found.is_empty());
    for c in &found {
        assert!(
            c.blockers
                .iter()
                .any(|b| matches!(b, Blocker::ReferencedByOtherApp { .. })),
            "{c:#?}"
        );
        assert!(is_blocked(c), "{c:#?}");
    }
    // The heap-leak record is named after an exe another program ships: not offered at all.
    assert_absent(&found, &format!(r"{HEAP_LEAK}\acmeview.exe"));
}

/// (3) No list is ever a candidate, in a world where every list holds only the app's entries.
#[test]
fn c3_containers_are_never_candidates() {
    let world = World::new(full_fixture());
    let found = world.everything();
    assert_eq!(found.len(), FULL);
    for list in [
        active_setup(HKLM_SW),
        active_setup(&hkcu()),
        hosts(HKLM_SW, r"Google\Chrome"),
        addins(&hkcu(), "Excel"),
        addins(HKLM_SW, "Outlook"),
        extensions(HKLM_SW, r"Google\Chrome"),
        firefox_extensions(&hkcu()),
        feature_usage(SID, "AppLaunch"),
        jumplist(SID),
        PUBLISHERS.to_owned(),
        HEAP_LEAK.to_owned(),
        audio(SID),
    ] {
        assert_absent(&found, &list);
        assert_eq!(
            purge_guard::containers::check(&Target::RegKey { path: list.clone() }, &world.guard),
            Some(Blocker::StructuralContainer),
            "{list}"
        );
    }
}

/// (4) Forced mode: the scan runs without an observed uninstall; nothing is Safe or ticked.
#[test]
fn c4_forced_mode_ticks_nothing() {
    let mut world = World::new(full_fixture());
    world.mode = ScanMode::Forced;
    world.verify_gone = None;
    let found = world.everything();
    assert_eq!(found.len(), FULL);
    for c in &found {
        let (band, ticked) = decide_in(c, ScanMode::Forced, BaselineTrust::Exact);
        assert_ne!(band, Band::Safe);
        assert!(!ticked);
    }
}

/// A fixture of a per-user app's items, in the user's hive (`machine` false) or the machine's.
fn per_user_fixture(machine_targets: bool) -> Fixture {
    let mut fx = machine();
    let exe = format!(r"{USER_ROOT}\acmeview.exe");
    let software = if machine_targets {
        HKLM_SW.to_owned()
    } else {
        hkcu()
    };
    if machine_targets {
        component(&mut fx, &active_setup(HKLM_SW), COMPONENT, &quoted(&exe));
        publisher(&mut fx, PUBLISHER, &format!(r"{USER_ROOT}\acmeevents.dll"));
    } else {
        fx.set_value(&jumplist(SID), &exe, RegData::from_qword(1));
        audio_record(
            &mut fx,
            SID,
            "0c3a0e3a_0",
            r"\Users\tester\AppData\Local\Programs\App\acmeview.exe",
        );
    }
    host(
        &mut fx,
        &hosts(&software, r"Google\Chrome"),
        HOST,
        &manifest(USER_ROOT),
    );
    vsto_addin(
        &mut fx,
        &addins(&software, "Excel"),
        "Acme.Excel",
        &format!(r"{USER_ROOT}\addin\AcmeAddIn.vsto|vstolocal"),
    );
    crx(
        &mut fx,
        &extensions(&software, r"Microsoft\Edge"),
        EXT_ID,
        &format!(r"{USER_ROOT}\browser\acme.crx"),
    );
    fx
}

/// (5) External mode with user-writable evidence only (a per-user app): never Safe.
#[test]
fn c5_external_mode_with_user_writable_evidence_is_not_safe() {
    let world = World::with(per_user_fixture(false), per_user_fingerprint());
    let found = world.everything();
    assert_eq!(found.len(), 5, "{:#?}", spots(&found));
    for c in &found {
        assert!(
            c.evidence
                .iter()
                .all(|e| e.trust == SourceTrust::UserWritable),
            "{c:#?}"
        );
        let (band, ticked) = decide_in(c, ScanMode::External, BaselineTrust::Exact);
        assert_ne!(band, Band::Safe);
        assert!(!ticked);
    }
}

/// (6) A deny-listed neighbour is not offered: the machine's 64-bit Mozilla host list (denied whole),
/// a system account's hive (never read). Everything offered passes the deny-list.
#[test]
fn c6_deny_listed_neighbours_are_not_offered() {
    let mut fx = full_fixture();
    host(&mut fx, &hosts(HKLM_SW, "Mozilla"), HOST, &manifest(ROOT));
    for sid in [".DEFAULT", "S-1-5-18", "S-1-5-19"] {
        let software = format!(r"HKU\{sid}\Software");
        host(
            &mut fx,
            &hosts(&software, r"Google\Chrome"),
            "com.vendor.system",
            &manifest(ROOT),
        );
        crx(
            &mut fx,
            &extensions(&software, r"Google\Chrome"),
            "gggggggggggggggggggggggggggggggg",
            &app_file(r"browser\acme.crx"),
        );
        fx.set_value(&jumplist(sid), &app_exe(), RegData::from_qword(1));
        audio_record(&mut fx, sid, "x_0", r"\Program Files\App\acmeview.exe");
    }
    let world = World::new(fx);
    let found = world.everything();
    assert_eq!(found.len(), FULL, "{:#?}", spots(&found));
    assert_absent(&found, &format!(r"{}\{HOST}", hosts(HKLM_SW, "Mozilla")));
    assert!(!found.iter().any(|c| {
        let at = spot(c);
        at.contains(".DEFAULT") || at.contains("S-1-5-18") || at.contains("S-1-5-19")
    }));
    for c in &found {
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
    let found = world.everything();
    let tier_a: Vec<&Candidate> = found
        .iter()
        .filter(|c| c.evidence.iter().any(|e| e.tier == Tier::A))
        .collect();
    assert_eq!(tier_a.len(), 7);
    for c in tier_a {
        assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
        assert!(purge_policy::band::is_new_scanner_item(c));
    }
}

/// (8) Rule T: a per-user app's programs named in the machine's keys. The evidence rests on
/// user-writable records, so on a machine target it is never Tier A to the policy. The M4 places of
/// REG-PRIVACY and the audio records read no machine key at all.
#[test]
fn c8_rule_t_on_machine_targets() {
    let world = World::with(per_user_fixture(true), per_user_fingerprint());
    let found = world.everything();
    assert_eq!(found.len(), 5, "{:#?}", spots(&found));
    for c in &found {
        assert_eq!(scope_of(c), TargetScope::Machine, "{c:#?}");
        for e in &c.evidence {
            assert_eq!(e.trust, SourceTrust::UserWritable);
            assert_ne!(effective_tier(e, TargetScope::Machine), Tier::A, "{e:#?}");
        }
        assert_ne!(post(c).0, Band::Safe);
    }
    let user_places = World::new(full_fixture())
        .everything()
        .into_iter()
        .filter(|c| spot(c).contains("JumplistData") || spot(c).contains("FeatureUsage"))
        .filter(|c| spot(c).starts_with("HKLM"))
        .count();
    assert_eq!(user_places, 0);
}

/// (9) Hostile text: `..` segments, device names, short names, `\\?\` and UNC paths, `%NAME%`,
/// overlong names and control characters give no candidate and no panic.
#[test]
fn c9_hostile_entries_give_nothing() {
    let mut fx = machine();
    let paths = [
        format!(r"{ROOT}\..\Other\x"),
        format!(r"{ROOT}\sub\..\x"),
        r"C:\PROGRA~1\App\x".to_owned(),
        format!(r"\\?\{ROOT}\x"),
        r"\\server\share\App\x".to_owned(),
        r"%ProgramFiles%\App\x".to_owned(),
        format!(r"{ROOT}\CON\x"),
        format!(r"{ROOT}/x"),
        format!(r"{ROOT}\{}\x", "y".repeat(2000)),
        format!("{ROOT}\\x\u{1}"),
    ];
    for (i, path) in paths.iter().enumerate() {
        component(
            &mut fx,
            &active_setup(HKLM_SW),
            &format!("{{{i:08X}-2222-3333-4444-555555555555}}"),
            &format!(r#""{path}.exe""#),
        );
        host(
            &mut fx,
            &hosts(HKLM_SW, r"Google\Chrome"),
            &format!("com.vendor.h{i}"),
            &format!("{path}.json"),
        );
        vsto_addin(
            &mut fx,
            &addins(HKLM_SW, "Excel"),
            &format!("Acme.A{i}"),
            &format!("{path}.vsto|vstolocal"),
        );
        let id: String = std::iter::repeat_n(char::from(b'a' + i as u8), 32).collect();
        crx(
            &mut fx,
            &extensions(HKLM_SW, r"Google\Chrome"),
            &id,
            &format!("{path}.crx"),
        );
        sz(
            &mut fx,
            &firefox_extensions(HKLM_SW),
            &format!("e{i}@vendor.example"),
            &format!("{path}.xpi"),
        );
        fx.set_value(
            &jumplist(SID),
            &format!("{path}.exe"),
            RegData::from_qword(1),
        );
        let dll = format!("{path}.dll");
        publisher(
            &mut fx,
            &format!("{{{i:08X}-3333-4444-5555-666666666666}}"),
            &dll,
        );
        audio_record(
            &mut fx,
            SID,
            &format!("h_{i}"),
            &format!("{}.exe", &path[2..]),
        );
    }
    let long = format!("{}.exe", "a".repeat(400));
    for name in [
        r"..\acmeview.exe",
        "CON",
        "acmeview.exe:stream",
        long.as_str(),
        "acmeview.exe\u{7}",
    ] {
        fx.set_value(
            &format!(r"{HEAP_LEAK}\{name}"),
            "LastDetectionTime",
            RegData::from_qword(1),
        );
        fx.set_value(&jumplist(SID), name, RegData::from_qword(1));
        fx.set_value(
            &feature_usage(SID, "AppLaunch"),
            name,
            RegData::from_dword(1),
        );
    }
    // Host and component names that are no plain key name; the manifest and the command are the
    // app's.
    for name in [r"..\x", "a:b", long.as_str(), "x\u{7}", " lead"] {
        host(
            &mut fx,
            &hosts(HKLM_SW, r"Google\Chrome"),
            name,
            &manifest(ROOT),
        );
        component(&mut fx, &active_setup(HKLM_SW), name, &quoted(&app_exe()));
    }
    let mut world = World::new(fx);
    world.fp.anchors.aumids.push(long.clone());
    world.fp.anchors.aumids.push(r"..\Vendor.App".into());
    let world = world.ready();
    assert_none(&world.everything());
}
