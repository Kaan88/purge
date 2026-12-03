//! FS-PREFETCH: single `<EXE>-<8 hex>.pf` traces of the app's unique exe names; never the folder,
//! never another file of it, never a name another program has.

use purge_model::{Action, Band, Category, EvidenceKind, Scope, Tier};
use purge_source::fixture::Fixture;
use purge_source::types::RegData;

use crate::world::*;

const TRACE: &str = r"C:\Windows\Prefetch\APPMAIN.EXE-1A2B3C4D.pf";

fn trace(fx: &mut Fixture, name: &str) -> String {
    let path = format!(r"{PREFETCH}\{name}");
    fx.add_file(&path, 4096);
    fx.set_times(&path, times(at(1)));
    path
}

fn with_trace() -> Fixture {
    let mut fx = machine();
    trace(&mut fx, "APPMAIN.EXE-1A2B3C4D.pf");
    fx
}

/// §5.2 (1): the trace of the app's exe, as a Privacy quarantine of the one file, on the name alone
/// (`ChainedRef` to the exe, Value scope, lowered to Tier B); Likely, unticked, and let through by the
/// guard's single Prefetch exemption.
#[test]
fn a_trace_of_the_apps_exe_is_offered_on_its_name() {
    let world = World::new(with_trace()).ready();
    let found = world.prefetch();
    assert_eq!(spots(&found), [TRACE]);
    let c = get(&found, TRACE);
    assert_eq!(c.action, Action::Quarantine);
    assert_eq!(c.category, Category::Privacy);
    assert_eq!((c.size_bytes, c.child_count), (Some(4096), None));
    assert!(has(c, EvidenceKind::ChainedRef, Tier::B));
    assert!(c.evidence.iter().all(|e| e.scope == Scope::Value));
    assert!(c.evidence.iter().all(|e| e.tier != Tier::A));
    assert_eq!(band(c), Band::Likely);
    assert!(!decision(c, purge_model::ScanMode::Post, true).preselected);
    assert_eq!(
        denied(&world, c),
        None,
        "the Prefetch exemption lets one trace through"
    );
    never_safe_or_ticked(c);
}

/// Plan test: only single traces. Several traces of the same exe are each a file; the folder, its
/// other files, a folder shaped like a trace and near-miss names are never offered.
#[test]
fn only_single_trace_files_never_the_folder() {
    let mut fx = with_trace();
    let second = trace(&mut fx, "APPMAIN.EXE-0000FFFF.pf");
    for near in [
        "APPMAIN.EXE-1A2B3C4.pf",
        "APPMAIN.EXE-1A2B3C4D5.pf",
        "APPMAIN.EXE-1A2B3C4G.pf",
        "APPMAIN.EXE.pf",
        "APPMAIN.EXE-1A2B3C4D.pf.bak",
        "APPMAIN.EXE-1A2B3C4D.txt",
        "APPMAIN-1A2B3C4D.pf",
    ] {
        trace(&mut fx, near);
    }
    fx.add_dir(&format!(r"{PREFETCH}\APPMAIN.EXE-22222222.pf"));
    fx.add_file(&format!(r"{PREFETCH}\APPMAIN.EXE-22222222.pf\inner.pf"), 1);
    let world = World::new(fx).ready();
    let found = world.prefetch();
    let mut got = spots(&found);
    got.sort();
    let mut want = vec![TRACE.to_owned(), second];
    want.sort();
    assert_eq!(got, want);
    for c in &found {
        assert!(!spot(c).eq_ignore_ascii_case(PREFETCH));
        assert!(spot(c).to_ascii_lowercase().ends_with(".pf"));
    }
}

/// Plan test, §5.2 (2): an exe name another installed program also has gives nothing (its record
/// names `Shared.exe`); nor does a generic name, an uninstaller, a name Windows has, or one an `App
/// Paths` entry gives to another program.
#[test]
fn never_for_an_exe_name_another_program_has() {
    let mut fx = with_trace();
    for name in [
        "SHARED.EXE-12345678.pf",
        "SETUP.EXE-12345678.pf",
        "CMD.EXE-12345678.pf",
        "NOTEPAD.EXE-12345678.pf",
        "UNINS000.EXE-12345678.pf",
        "REGISTERED.EXE-12345678.pf",
    ] {
        trace(&mut fx, name);
    }
    fx.set_value(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Registered.exe",
        "",
        RegData::from_sz(r"C:\Program Files\Elsewhere\Registered.exe"),
    );
    let mut world = World::new(fx);
    for name in ["cmd.exe", "notepad.exe", "unins000.exe", "Registered.exe"] {
        world.fp.exes.push(purge_model::ExeFile {
            path: app_file(name),
            main: false,
        });
    }
    let world = world.ready();
    assert_eq!(spots(&world.prefetch()), [TRACE]);
}

/// A trace another installed program's record names (its exe in the app's former folder is listed by
/// the other app too) is not offered: the claim is checked on the exe name, whoever's folder.
#[test]
fn an_exe_the_other_app_also_records_is_not_attributed() {
    let mut world = World::new(with_trace());
    world.other_apps =
        purge_scan::framework::OtherApps::new(vec![purge_scan::framework::OtherApp {
            name: OTHER.into(),
            roots: vec![OTHER_ROOT.into()],
            files: vec![format!(r"{OTHER_ROOT}\bin\{MAIN_EXE}")],
            ..Default::default()
        }]);
    assert!(world.ready().prefetch().is_empty());
}

/// A trace written after the uninstall ended: a program of that name ran after the app was gone.
#[test]
fn a_trace_written_after_the_uninstall_is_not_offered() {
    let mut fx = machine();
    let path = trace(&mut fx, "APPMAIN.EXE-1A2B3C4D.pf");
    fx.set_times(&path, times(at(60)));
    assert!(World::new(fx).ready().prefetch().is_empty());
}

/// A Prefetch folder that cannot be listed offers nothing and warns once.
#[test]
fn an_unreadable_prefetch_folder_offers_nothing() {
    let mut fx = with_trace();
    fx.add_denied(PREFETCH);
    let world = World::new(fx).ready();
    assert!(world.prefetch().is_empty());
    assert!(
        world
            .ext
            .take_warnings()
            .iter()
            .any(|w| w.contains("FS-PREFETCH") && w.contains("Prefetch"))
    );
}

/// A trace that is a reparse point is not offered.
#[test]
fn a_trace_that_is_a_reparse_point_is_not_offered() {
    let mut fx = with_trace();
    fx.set_reparse_tag(TRACE, 0xA000_000C);
    assert!(World::new(fx).ready().prefetch().is_empty());
}
