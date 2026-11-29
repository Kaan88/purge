//! FS-TEMP: installer scratch in the user's `%TEMP%`, made while the uninstaller ran, not in use;
//! everything it offers is unticked.

use purge_model::{Action, Band, Category, EvidenceKind, FileTime, ScanMode, Tier};
use purge_source::fixture::Fixture;
use purge_source::types::{FileTimes, ProcessInfo};

use crate::world::*;

const INNO: &str = r"C:\Users\tester\AppData\Local\Temp\is-ABCD1234.tmp";
const NSIS: &str = r"C:\Users\tester\AppData\Local\Temp\~nsuA.tmp";
const MSI_LOG: &str = r"C:\Users\tester\AppData\Local\Temp\MSI1a2b3.LOG";

/// A scratch folder `name` in Temp with `files`, everything created and written at `when`.
fn scratch_dir(fx: &mut Fixture, name: &str, files: &[&str], when: FileTime) -> String {
    let dir = format!(r"{TEMP}\{name}");
    fx.add_dir(&dir);
    fx.set_times(&dir, times(when));
    for f in files {
        let path = format!(r"{dir}\{f}");
        fx.add_file_with_content(&path, b"x".to_vec());
        fx.set_times(&path, times(when));
    }
    dir
}

/// A scratch file `name` in Temp, created and written at `when`.
fn scratch_file(fx: &mut Fixture, name: &str, when: FileTime) -> String {
    let path = format!(r"{TEMP}\{name}");
    fx.add_file_with_content(&path, b"log".to_vec());
    fx.set_times(&path, times(when));
    path
}

/// The three engines' scratch, made during the uninstall.
fn with_scratch() -> Fixture {
    let mut fx = machine();
    scratch_dir(
        &mut fx,
        "is-ABCD1234.tmp",
        &["_unins.tmp", "_isetup.dll"],
        at(1),
    );
    scratch_dir(&mut fx, "~nsuA.tmp", &["Un_A.exe"], at(2));
    scratch_file(&mut fx, "MSI1a2b3.LOG", at(3));
    fx
}

/// §5.2 (1), plan test: the uninstaller's scratch in the window, each as a quarantine of the item,
/// on `UninstallerArtifact` (lowered to Tier B) and `TimeWindow`; Likely and unticked.
#[test]
fn scratch_made_while_the_uninstaller_ran_is_offered_unticked() {
    let world = World::new(with_scratch()).ready();
    let found = world.temp();
    let mut got = spots(&found);
    got.sort();
    let mut want = vec![INNO.to_owned(), NSIS.to_owned(), MSI_LOG.to_owned()];
    want.sort();
    assert_eq!(got, want);
    for c in &found {
        assert_eq!(c.action, Action::Quarantine);
        assert_eq!(c.category, Category::Cache);
        assert!(has(c, EvidenceKind::UninstallerArtifact, Tier::B), "{c:#?}");
        assert!(has(c, EvidenceKind::TimeWindow, Tier::C), "{c:#?}");
        assert!(c.evidence.iter().all(|e| e.tier != Tier::A));
        assert_eq!(band(c), Band::Likely);
        for mode in [ScanMode::Post, ScanMode::External, ScanMode::Forced] {
            assert!(!decision(c, mode, true).preselected, "{}", spot(c));
        }
        assert_eq!(denied(&world, c), None, "{}", spot(c));
        never_safe_or_ticked(c);
    }
    assert_eq!(get(&found, INNO).child_count, Some(2));
}

/// Plan test: nothing outside the uninstall window. Made before the uninstaller started, after it
/// ended, made in it but written after it, or holding a file written after it.
#[test]
fn nothing_outside_the_uninstall_window() {
    let mut fx = machine();
    scratch_dir(&mut fx, "is-BEFORE01.tmp", &["a.tmp"], at(-10));
    scratch_dir(&mut fx, "is-AFTER001.tmp", &["a.tmp"], at(30));
    let late = scratch_file(&mut fx, "MSI5F2A.LOG", at(1));
    fx.set_times(
        &late,
        FileTimes {
            created: Some(at(1)),
            modified: Some(at(30)),
            accessed: None,
        },
    );
    let dir = scratch_dir(&mut fx, "is-INNER001.tmp", &["a.tmp"], at(1));
    fx.set_times(&format!(r"{dir}\a.tmp"), times(at(30)));
    // No times at all: not shown to be in the window.
    fx.add_dir(&format!(r"{TEMP}\is-NOTIME01.tmp"));
    assert_eq!(spots(&World::new(fx).ready().temp()), Vec::<String>::new());
}

/// Plan test: nothing that is not an installer's scratch name, however well it fits the window
/// (app-named files, `GetTempFileName` names, archives, near misses).
#[test]
fn nothing_that_does_not_match_an_installer_pattern() {
    let mut fx = machine();
    for name in [
        "tem5A6A.tmp",
        "vscode-inno-updater-1794413062.log",
        "2b3e1db9-43ea-48fa-ac1f-48512895ea3c.zip",
        "is-AB.tmp",
        "is-ABCD1234.tmp.exe",
        "notes.txt",
        "MSIxyz.LOG",
    ] {
        scratch_file(&mut fx, name, at(1));
    }
    scratch_dir(&mut fx, "vscode-stable-system-x64", &["a"], at(1));
    scratch_dir(&mut fx, "AppMain", &["a"], at(1));
    assert!(World::new(fx).ready().temp().is_empty());
}

/// Plan test: nothing locked. A program running from the folder; a file in a folder that refuses to
/// open (another program holds it); a single file that refuses to open; a folder that cannot be
/// listed.
#[test]
fn nothing_that_is_locked() {
    // A running program from the scratch folder.
    let mut fx = with_scratch();
    fx.system_mut().processes = Some(vec![ProcessInfo {
        pid: 4242,
        ppid: None,
        name: "_unins.tmp".into(),
        path: Some(format!(r"{INNO}\_unins.tmp")),
        start: None,
        session: None,
        cmd: None,
    }]);
    let world = World::new(fx).ready();
    let found = world.temp();
    assert!(!spots(&found).iter().any(|s| s.eq_ignore_ascii_case(INNO)));
    assert_eq!(found.len(), 2);

    // Files that refuse to open.
    let fx = with_scratch();
    let locking = Locking {
        inner: &fx,
        locked: vec![format!(r"{NSIS}\Un_A.exe"), MSI_LOG.to_owned()],
    };
    let world = World::new(with_scratch()).ready();
    let found = world.run_with(&purge_scan::fs_temp::FsTemp, &locking);
    assert_eq!(spots(&found), [INNO]);

    // A folder whose listing is refused.
    let mut fx = with_scratch();
    fx.add_denied(INNO);
    let found = World::new(fx).ready().temp();
    assert!(!spots(&found).iter().any(|s| s.eq_ignore_ascii_case(INNO)));
}

/// Without the process list nothing can be shown to be unlocked: nothing is offered, one warning.
#[test]
fn without_the_process_list_nothing_is_offered() {
    let mut fx = with_scratch();
    fx.system_mut().processes = None;
    let world = World::new(fx).ready();
    assert!(world.temp().is_empty());
    assert!(
        world
            .ext
            .take_warnings()
            .iter()
            .any(|w| w.starts_with("FS-TEMP: the process list"))
    );
}

/// §5.2 (4): a forced scan of a program whose uninstaller never ran has no uninstall window: nothing.
/// An inverted window gives nothing either.
#[test]
fn no_uninstall_window_no_candidates() {
    let mut world = World::new(with_scratch());
    world.fp.window.t_start = None;
    world.fp.window.t_end = None;
    world.mode = ScanMode::Forced;
    assert!(world.ready().temp().is_empty());

    let mut world = World::new(with_scratch());
    world.fp.window.t_start = Some(at(10));
    assert!(world.ready().temp().is_empty());
}

/// §5.2 (3): Temp itself is never a candidate, nor anything below a scratch folder on its own; a
/// reparse point named like scratch, or scratch holding one, is not offered.
#[test]
fn temp_itself_links_and_nested_items_are_never_offered() {
    let mut fx = with_scratch();
    let link = scratch_dir(&mut fx, "is-LINK0001.tmp", &[], at(1));
    fx.set_reparse_tag(&link, 0xA000_0003);
    let holder = scratch_dir(&mut fx, "is-HOLD0001.tmp", &["a.tmp"], at(1));
    let inner = format!(r"{holder}\j");
    fx.add_dir(&inner);
    fx.set_times(&inner, times(at(1)));
    fx.set_reparse_tag(&inner, 0xA000_0003);
    let found = World::new(fx).ready().temp();
    assert_eq!(found.len(), 3, "{:#?}", spots(&found));
    for c in &found {
        let s = spot(c).to_ascii_lowercase();
        assert_ne!(s, TEMP.to_ascii_lowercase());
        assert_eq!(
            s.matches('\\').count(),
            TEMP.matches('\\').count() + 1,
            "{s}"
        );
        assert!(!s.contains("link0001") && !s.contains("hold0001"), "{s}");
    }
}

/// A scratch folder with more files than an installer leaves is not offered.
#[test]
fn a_large_folder_is_not_offered() {
    let mut fx = machine();
    let names: Vec<String> = (0..=purge_scan::fs_temp::MAX_FILES)
        .map(|i| format!("f{i}.tmp"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    scratch_dir(&mut fx, "is-BIG00001.tmp", &refs, at(1));
    assert!(World::new(fx).ready().temp().is_empty());
}
