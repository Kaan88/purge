//! The common list of M4_PLAN §5.2 over the five scanners together, and the facts every new row
//! shares: never Safe, never ticked, marked new; offered rows pass the guard, report-only rows are the
//! two report-only scanners'.

use purge_model::{Action, Band, ScanMode, SourceTrust};
use purge_scan::catalog;
use purge_source::fixture::Fixture;

use crate::world::*;

/// One leftover of each scanner (the fixtures of the scanner tests).
fn everything() -> Fixture {
    let mut fx = machine();
    let trace = format!(r"{PREFETCH}\APPMAIN.EXE-1A2B3C4D.pf");
    fx.add_file(&trace, 10);
    fx.set_times(&trace, times(at(1)));
    let scratch = format!(r"{TEMP}\is-ABCD1234.tmp");
    fx.add_dir(&scratch);
    fx.set_times(&scratch, times(at(1)));
    fx.add_file_with_content(&format!(r"{scratch}\_unins.tmp"), b"x".to_vec());
    fx.set_times(&format!(r"{scratch}\_unins.tmp"), times(at(1)));
    fx.add_dir(&format!(r"{PROFILE}\.appmain"));
    let link = format!(r"{USER_LINKS}\{MAIN_EXE}");
    fx.add_file(&link, 0);
    fx.set_reparse_tag(&link, 0xA000_000C);
    let icons = format!(r"{INSTALLER}\{PRODUCT}");
    fx.add_dir(&icons);
    fx.add_file(&format!(r"{icons}\app.ico"), 10);
    fx
}

const SCANNERS: [&str; 5] = [
    "FS-PREFETCH",
    "FS-TEMP",
    "FS-DOTFILES",
    "FS-DANGLINGLINKS",
    "FS-INSTALLERICONS",
];

/// The five are in the catalog, after the M1b block, in the order of M4_PLAN §3.3, each unvalidated
/// (I5).
#[test]
fn the_five_are_in_the_catalog_and_unvalidated() {
    let ids = catalog::SCANNER_IDS;
    let at = |id: &str| ids.iter().position(|s| *s == id).expect(id);
    for pair in SCANNERS.windows(2) {
        assert!(at(pair[0]) < at(pair[1]), "{pair:?}");
    }
    assert!(at("FS-PREFETCH") > at("REG-DIAG"));
    for id in SCANNERS {
        assert!(purge_policy::band::is_unvalidated_scanner(id), "{id}");
        assert!(catalog::scanner(id).is_some(), "{id}");
    }
    for (s, id) in scanners().iter().zip(SCANNERS) {
        assert_eq!(s.id(), id);
    }
}

/// One of each; every row never Safe, never ticked in any mode, marked new, and Likely-and-unticked
/// with Tier A evidence added (I5). Offered rows pass the guard; the report-only ones are exactly the
/// links and the icon folders.
#[test]
fn one_of_each_and_none_is_ever_safe_or_ticked() {
    let world = World::new(everything()).ready();
    let found = world.all();
    let mut by_scanner: Vec<&str> = found.iter().map(|c| c.scanner.as_str()).collect();
    by_scanner.dedup();
    assert_eq!(by_scanner, SCANNERS, "{:#?}", spots(&found));
    for c in &found {
        never_safe_or_ticked(c);
        let report_only = matches!(c.scanner.as_str(), "FS-DANGLINGLINKS" | "FS-INSTALLERICONS");
        assert_eq!(c.action == Action::ReportOnly, report_only, "{}", spot(c));
        if !report_only {
            assert_eq!(denied(&world, c), None, "{}", spot(c));
        }
    }
}

/// Every scanner of the package on an empty machine: nothing, and no panic.
#[test]
fn an_empty_machine_gives_nothing() {
    let world = World::new(Fixture::new()).ready();
    for s in scanners() {
        assert!(world.run(s.as_ref()).is_empty(), "{}", s.id());
    }
}

/// §5.2 (4): a forced scan (the uninstaller did not run: no window, no verify-gone) offers nothing
/// Safe or ticked, and FS-TEMP offers nothing at all.
#[test]
fn forced_mode_nothing_safe_nothing_ticked() {
    let mut world = World::new(everything());
    world.mode = ScanMode::Forced;
    world.fp.window.t_start = None;
    world.fp.window.t_end = None;
    let world = world.ready();
    let found = world.all();
    assert!(!found.is_empty());
    assert!(found.iter().all(|c| c.scanner != "FS-TEMP"));
    for c in &found {
        for passed in [true, false] {
            let d = decision(c, ScanMode::Forced, passed);
            assert_ne!(d.band, Band::Safe, "{}", spot(c));
            assert!(!d.preselected, "{}", spot(c));
        }
    }
}

/// §5.2 (5): an external scan whose evidence rests on user-writable records only: nothing Safe or
/// ticked.
#[test]
fn external_mode_with_user_writable_evidence_is_never_safe() {
    let mut world = World::new(everything());
    world.mode = ScanMode::External;
    for root in &mut world.fp.roots {
        root.trust = SourceTrust::UserWritable;
    }
    let world = world.ready();
    let found = world.all();
    assert_eq!(found.len(), 5);
    for c in &found {
        let d = decision(c, ScanMode::External, true);
        assert_ne!(d.band, Band::Safe, "{}", spot(c));
        assert!(!d.preselected, "{}", spot(c));
    }
}

/// §5.2 (3): no container is ever a candidate: the Prefetch, Temp, Installer and links folders, the
/// profile, Windows.
#[test]
fn no_container_is_a_candidate() {
    let world = World::new(everything()).ready();
    let found = world.all();
    for container in [
        PREFETCH,
        TEMP,
        INSTALLER,
        USER_LINKS,
        MACHINE_LINKS,
        PROFILE,
        LOCAL,
        r"C:\Windows",
    ] {
        assert!(
            !found
                .iter()
                .any(|c| spot(c).eq_ignore_ascii_case(container)),
            "{container}"
        );
    }
}

/// §5.2 (6): deny-listed neighbours of each leftover are not offered: the Prefetch databases, a
/// secrets store beside the app's dot-folder, Windows' own programs' traces.
#[test]
fn deny_listed_neighbours_are_not_offered() {
    let mut fx = everything();
    fx.add_dir(&format!(r"{PROFILE}\.ssh"));
    fx.add_file(&format!(r"{PROFILE}\.gitconfig"), 10);
    let world = World::new(fx).ready();
    let found = world.all();
    assert_eq!(found.len(), 5, "{:#?}", spots(&found));
    for c in &found {
        let s = spot(c).to_ascii_lowercase();
        for neighbour in [
            "layout.ini",
            "agapplaunch.db",
            "cmd.exe-",
            ".ssh",
            ".gitconfig",
        ] {
            assert!(
                !s.ends_with(neighbour) && !s.contains(&format!("\\{neighbour}")),
                "{s}"
            );
        }
    }
}

/// §5.2 (9): hostile text gives no candidate and no panic: exe paths with `..`, a device name, an
/// overlong name, a trailing dot; each with a matching item on disk.
#[test]
fn hostile_names_give_nothing() {
    let long = format!("{}.exe", "a".repeat(300));
    let hostile_exes = [
        r"C:\Program Files\App\..\..\Windows\System32\evil.exe".to_owned(),
        r"C:\Program Files\App\CON.exe".to_owned(),
        r"C:\Program Files\App\NUL".to_owned(),
        format!(r"C:\Program Files\App\{long}"),
        r"C:\Program Files\App\trail.exe.".to_owned(),
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\App\glob.exe".to_owned(),
        r"relative\rel.exe".to_owned(),
    ];
    let mut fx = machine();
    for name in ["EVIL.EXE", "CON.EXE", "TRAIL.EXE.", "GLOB.EXE", "REL.EXE"] {
        let trace = format!(r"{PREFETCH}\{name}-1A2B3C4D.pf");
        fx.add_file(&trace, 10);
        fx.set_times(&trace, times(at(1)));
    }
    for name in [".evil", ".con", ".trail", ".glob", ".rel"] {
        fx.add_dir(&format!(r"{PROFILE}\{name}"));
    }
    for name in ["evil.exe", "CON.exe", "glob.exe"] {
        let link = format!(r"{USER_LINKS}\{name}");
        fx.add_file(&link, 0);
        fx.set_reparse_tag(&link, 0xA000_000C);
    }
    let mut world = World::new(fx);
    world.fp.exes = hostile_exes
        .iter()
        .map(|p| purge_model::ExeFile {
            path: p.clone(),
            main: false,
        })
        .collect();
    world
        .fp
        .msi
        .push(msi("{A1B2C3D4-0000-4000-8000-00000000A0FF}"));
    world.fp.msi[1].product_code = r"{..\..\System32}".into();
    let world = world.ready();
    let found = world.all();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// §5.2 (2) for the path blockers: an item inside another installed program's folder is never offered
/// (here the other program's root is the user's WinGet links folder and a dot-folder).
#[test]
fn an_item_inside_another_programs_root_is_not_offered() {
    let mut world = World::new(everything());
    world.other_apps =
        purge_scan::framework::OtherApps::new(vec![purge_scan::framework::OtherApp {
            name: OTHER.into(),
            roots: vec![
                USER_LINKS.into(),
                format!(r"{PROFILE}\.appmain"),
                format!(r"{INSTALLER}\{PRODUCT}"),
            ],
            ..Default::default()
        }]);
    let found = world.ready().all();
    for c in &found {
        assert!(
            !matches!(
                c.scanner.as_str(),
                "FS-DOTFILES" | "FS-DANGLINGLINKS" | "FS-INSTALLERICONS"
            ),
            "{}",
            spot(c)
        );
    }
}
