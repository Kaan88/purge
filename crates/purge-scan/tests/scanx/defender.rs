//! SYS-DEFENDER: Microsoft Defender exclusions of the app's folders and programs, report-only; a
//! policy's exclusion says it is managed by policy.

use purge_model::{
    Action, AnchorKind, AnchorRef, Band, Category, EvidenceKind, ExeFile, ScanMode, Target, Tier,
};
use purge_policy::band::{TargetScope, effective_tier};
use purge_scan::sys_defender::{
    MANAGED_KEY, MANAGED_VALUE, NOTE_OWN, NOTE_POLICY, OWN_PATHS, OWN_PROCESSES, POLICY_PATHS,
    POLICY_PROCESSES,
};
use purge_source::fixture::Fixture;

use crate::world::*;

fn at(list: &str, name: &str) -> String {
    format!("{list}|{name}")
}

/// Exclusions of the app's root, a folder in it, its program (by path and by name), one written
/// with `%ProgramFiles%`, and one set by policy; and others' that must stay out.
fn exclusions() -> Fixture {
    let mut fx = machine();
    for name in [
        ROOT.to_owned(),
        app_file("logs"),
        r"%ProgramFiles%\Tunnelvision\cache".to_owned(),
        r"C:\Program Files".to_owned(),
        OTHER_ROOT.to_owned(),
        r"C:\Users\tester\Downloads".to_owned(),
    ] {
        excluded(&mut fx, OWN_PATHS, &name);
    }
    for name in [
        app_file(MAIN_EXE),
        MAIN_EXE.to_owned(),
        "cmd.exe".to_owned(),
    ] {
        excluded(&mut fx, OWN_PROCESSES, &name);
    }
    excluded(&mut fx, POLICY_PATHS, ROOT);
    excluded(&mut fx, POLICY_PROCESSES, MAIN_EXE);
    excluded(
        &mut fx,
        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions",
        "log",
    );
    fx
}

/// §5.2 (1), plan test: each exclusion of the app is one report-only row in the System category,
/// with `PointsIntoInstallRoot` (Tier B: the list is everybody's) or, for a bare program name,
/// `ChainedRef` to the exe (Tier B); a note says where to remove it.
#[test]
fn the_apps_exclusions_are_report_only_rows() {
    let found = World::new(exclusions()).defender();
    let mut got = spots(&found);
    got.sort();
    let mut want = vec![
        at(OWN_PATHS, ROOT),
        at(OWN_PATHS, &app_file("logs")),
        at(OWN_PATHS, r"%ProgramFiles%\Tunnelvision\cache"),
        at(OWN_PROCESSES, &app_file(MAIN_EXE)),
        at(OWN_PROCESSES, MAIN_EXE),
        at(POLICY_PATHS, ROOT),
        at(POLICY_PROCESSES, MAIN_EXE),
    ];
    want.sort();
    assert_eq!(got, want);
    for c in &found {
        assert_eq!(c.action, Action::ReportOnly, "{c:#?}");
        assert_eq!(c.category, Category::System);
        assert!(matches!(c.target, Target::RegValue { .. }));
        assert!(says(c, "action", "report"), "{c:#?}");
        let (band, ticked) = post(c);
        assert_ne!(band, Band::Safe);
        assert!(!ticked);
    }
    let root = get(&found, &at(OWN_PATHS, ROOT));
    assert!(
        has(root, EvidenceKind::PointsIntoInstallRoot, Tier::B),
        "{root:#?}"
    );
    assert!(says(root, "note", NOTE_OWN));
    let by_name = get(&found, &at(OWN_PROCESSES, MAIN_EXE));
    assert!(
        has(by_name, EvidenceKind::ChainedRef, Tier::B),
        "{by_name:#?}"
    );
}

/// Plan test: an exclusion set by policy says so (`managed = policy`, and its own note).
#[test]
fn a_policy_exclusion_says_it_is_managed_by_policy() {
    let found = World::new(exclusions()).defender();
    for list in [POLICY_PATHS, POLICY_PROCESSES] {
        for c in found.iter().filter(|c| spot(c).starts_with(list)) {
            assert!(says(c, MANAGED_KEY, MANAGED_VALUE), "{c:#?}");
            assert!(says(c, "note", NOTE_POLICY), "{c:#?}");
            assert_eq!(c.action, Action::ReportOnly);
        }
    }
    for c in found.iter().filter(|c| spot(c).starts_with(OWN_PATHS)) {
        assert!(
            c.evidence
                .iter()
                .all(|e| e.detail.get(MANAGED_KEY).is_none())
        );
    }
    assert!(found.iter().any(|c| spot(c).starts_with(POLICY_PATHS)));
}

/// §5.2 (2): a program name another installed program ships is not the app's (unique-name rule); a
/// folder of another app inside the app's root is blocked or absent.
#[test]
fn another_programs_name_or_folder_is_not_the_apps() {
    let mut fx = machine();
    excluded(&mut fx, OWN_PROCESSES, "Shared.exe");
    excluded(&mut fx, OWN_PATHS, &app_file("plugins"));
    let mut world = World::new(fx);
    world.fp.exes.push(ExeFile {
        path: app_file("Shared.exe"),
        main: false,
    });
    let world = world.other(
        &app_file("plugins"),
        vec![AnchorRef {
            kind: AnchorKind::Exe,
            text: format!(r"{OTHER_ROOT}\Shared.exe"),
        }],
    );
    let found = world.defender();
    // The shared name is no evidence; the other app's folder is that app's (not listed at all).
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// §5.2 (3), (6): the lists themselves are never candidates, and nothing is offered for removal: the
/// Defender keys are deny-listed, and every row is report-only.
#[test]
fn the_lists_are_never_candidates() {
    let found = World::new(exclusions()).defender();
    for c in &found {
        assert!(matches!(c.target, Target::RegValue { .. }), "{c:#?}");
        assert_eq!(c.action, Action::ReportOnly);
    }
    for list in [OWN_PATHS, OWN_PROCESSES, POLICY_PATHS, POLICY_PROCESSES] {
        let key = Target::RegKey { path: list.into() };
        let world = World::new(machine());
        assert!(
            purge_guard::containers::check(&key, &world.guard).is_some(),
            "{list}"
        );
    }
}

/// §5.2 (4): forced mode: nothing Safe, nothing ticked.
#[test]
fn forced_mode_ticks_nothing() {
    let mut world = World::new(exclusions());
    world.mode = ScanMode::Forced;
    world.verify_gone = None;
    let found = world.defender();
    assert!(!found.is_empty());
    for c in &found {
        let d = decision(
            c,
            ScanMode::Forced,
            purge_model::BaselineTrust::Exact,
            false,
        );
        assert_ne!(d.band, Band::Safe);
        assert!(!d.preselected);
    }
}

/// §5.2 (5), (8): a per-user app's exclusion is listed on user-writable evidence, in `HKLM`: Rule T
/// keeps it below Tier A, and it is never Safe in an external scan.
#[test]
fn rule_t_and_external_mode_on_a_per_user_apps_exclusion() {
    let root = r"C:\Users\tester\AppData\Local\Programs\Tunnelvision";
    let mut fx = machine();
    excluded(&mut fx, OWN_PATHS, root);
    excluded(&mut fx, OWN_PROCESSES, &format!(r"{root}\tv.exe"));
    let found = World::with(fx, per_user_fingerprint(root, "tv.exe")).defender();
    assert_eq!(found.len(), 2, "{:#?}", spots(&found));
    for c in &found {
        assert_eq!(scope_of(c), TargetScope::Machine);
        for e in c.evidence.iter().filter(|e| e.weight > 0) {
            assert_ne!(effective_tier(e, TargetScope::Machine), Tier::A, "{e:#?}");
        }
        let d = decision(
            c,
            ScanMode::External,
            purge_model::BaselineTrust::Exact,
            true,
        );
        assert_ne!(d.band, Band::Safe);
        assert!(!d.preselected);
    }
}

/// §5.2 (9): hostile exclusions (`..`, a device name, a wildcard, a UNC or device path, control
/// characters, an overlong name, a bare name that is no program) give nothing and no panic.
#[test]
fn hostile_exclusions_give_nothing() {
    let long = format!(r"{ROOT}\{}", "x".repeat(1100));
    let mut fx = machine();
    for name in [
        format!(r"{ROOT}\..\Other"),
        format!(r"{ROOT}\CON"),
        format!(r"{ROOT}\*.log"),
        r"\\server\share\Tunnelvision".to_owned(),
        r"\\?\C:\Program Files\Tunnelvision".to_owned(),
        format!("{ROOT}\\bell\u{7}"),
        long.clone(),
        format!(r"{ROOT}\ "),
        "%NOSUCH%\\Tunnelvision".to_owned(),
    ] {
        excluded(&mut fx, OWN_PATHS, &name);
        excluded(&mut fx, OWN_PROCESSES, &name);
    }
    for name in ["..", "Tunnelvision", "TunnelVisionSvc.exe.", "a\u{7}.exe"] {
        excluded(&mut fx, OWN_PROCESSES, name);
    }
    let found = World::new(fx).defender();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// An app with no roots and no programs reads nothing.
#[test]
fn an_app_without_roots_or_programs_reads_nothing() {
    let mut world = World::new(exclusions());
    world.fp.roots.clear();
    world.fp.exes.clear();
    assert!(world.defender().is_empty());
}
