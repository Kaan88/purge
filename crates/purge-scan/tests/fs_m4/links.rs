//! FS-DANGLINGLINKS: links named after the app's programs in the WinGet links folders and the `PATH`
//! folders; report-only, and a link is never followed.

use purge_model::{Action, Band, Category, EvidenceKind, PathKind, ScanMode, Tier};
use purge_scan::fs_danglinglinks::{
    FsDanglingLinks, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
};
use purge_source::fixture::Fixture;

use crate::world::*;

const USER_LINK: &str = r"C:\Users\tester\AppData\Local\Microsoft\WinGet\Links\AppMain.exe";
/// What the link pointed at: a canary folder that must never be read.
const CANARY: &str = r"C:\ProgramData\Canary";
const SHIMS: &str = r"C:\ProgramData\shims";

/// A file symbolic link at `path` (as WinGet makes them).
fn file_link(fx: &mut Fixture, path: &str) {
    fx.add_file(path, 0);
    fx.set_reparse_tag(path, IO_REPARSE_TAG_SYMLINK);
}

/// A junction at `path`, with what lies behind it in the fixture's tree too (which the scanner must not
/// look at).
fn junction(fx: &mut Fixture, path: &str) {
    fx.add_dir(path);
    fx.add_file(&format!(r"{path}\behind.txt"), 1);
    fx.set_reparse_tag(path, IO_REPARSE_TAG_MOUNT_POINT);
}

/// The canary: the folder the links pointed into, with a file of the app's exe name.
fn canary(fx: &mut Fixture) {
    fx.add_dir(CANARY);
    fx.add_file(&format!(r"{CANARY}\{MAIN_EXE}"), 10);
    fx.add_file(&format!(r"{CANARY}\secret.txt"), 10);
}

/// §5.2 (1), I7: a link of the app's exe name in the user's WinGet links folder is listed,
/// report-only, on its name.
#[test]
fn a_winget_link_of_the_apps_exe_is_report_only() {
    let mut fx = machine();
    file_link(&mut fx, USER_LINK);
    canary(&mut fx);
    let world = World::new(fx).ready();
    let found = world.links();
    assert_eq!(spots(&found), [USER_LINK]);
    let c = get(&found, USER_LINK);
    assert_eq!(c.action, Action::ReportOnly);
    assert_eq!(c.category, Category::AppFiles);
    assert!(has(c, EvidenceKind::ChainedRef, Tier::B));
    assert_ne!(band(c), Band::Safe);
    for mode in [ScanMode::Post, ScanMode::External, ScanMode::Forced] {
        assert!(!decision(c, mode, true).preselected);
    }
    never_safe_or_ticked(c);
}

/// Plan test: the scanner never follows a link. The link's target is the canary folder; no call of
/// the scan names the canary or anything in it, and the only call on the link itself is the driver's
/// `metadata()` (which opens the link, not its target).
#[test]
fn a_link_is_never_followed() {
    let mut fx = machine();
    file_link(&mut fx, USER_LINK);
    let junction_link = format!(r"{MACHINE_LINKS}\{MAIN_EXE}");
    junction(&mut fx, &junction_link);
    canary(&mut fx);
    fx.add_dir(SHIMS);
    let shim = format!(r"{SHIMS}\{MAIN_EXE}");
    fx.add_dir(&shim);
    fx.set_reparse_tag(&shim, IO_REPARSE_TAG_SYMLINK);
    let mut world = World::new(fx);
    world
        .env
        .insert("PATH".into(), format!(r"{SHIMS};C:\Windows\System32"));
    let world = world.ready();
    let recording = Recording::new(&world.fixture);
    let found = world.run_with(&FsDanglingLinks, &recording);
    assert_eq!(found.len(), 3, "{:#?}", spots(&found));
    assert_eq!(recording.touching(CANARY), Vec::new());
    for (link, kind) in [
        (USER_LINK, PathKind::File),
        (junction_link.as_str(), PathKind::Directory),
        (shim.as_str(), PathKind::Directory),
    ] {
        assert_eq!(get(&found, link).path_kind(), Some(kind), "{link}");
        let calls = recording.touching(link);
        assert!(
            calls
                .iter()
                .all(|(call, p)| *call == "metadata" && p.eq_ignore_ascii_case(link)),
            "{link}: {calls:?}"
        );
    }
    for c in &found {
        assert_eq!(c.action, Action::ReportOnly);
        never_safe_or_ticked(c);
    }
}

/// `PATH` folders: one inside ProgramData is read; `%WINDIR%`, `WindowsApps` and a folder outside the
/// accepted places are not; a hostile entry (`..`, a device path, a relative one) is skipped.
#[test]
fn path_folders_are_read_only_where_accepted() {
    let mut fx = machine();
    fx.add_dir(SHIMS);
    file_link(&mut fx, &format!(r"{SHIMS}\{MAIN_EXE}"));
    for dir in [
        r"C:\Windows\System32",
        r"C:\Users\tester\AppData\Local\Microsoft\WindowsApps",
        r"C:\Tools",
    ] {
        // A link of another name: a file of the app's name in System32 would make it Windows'
        // program, and so not the app's alone (the unique-name rule).
        fx.add_dir(dir);
        file_link(&mut fx, &format!(r"{dir}\Tool.exe"));
    }
    let mut world = World::new(fx);
    world.env.insert(
        "PATH".into(),
        [
            r"C:\Windows\System32",
            r"%LOCALAPPDATA%\Microsoft\WindowsApps",
            r"C:\Tools",
            r"C:\ProgramData\shims\..\..\Windows\System32",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\Tools",
            r"relative\bin",
            r#""C:\ProgramData\shims""#,
        ]
        .join(";"),
    );
    let world = world.ready();
    let recording = Recording::new(&world.fixture);
    let found = world.run_with(&FsDanglingLinks, &recording);
    assert_eq!(spots(&found), [format!(r"{SHIMS}\{MAIN_EXE}")]);
    for dir in [
        r"C:\Windows\System32",
        r"C:\Users\tester\AppData\Local\Microsoft\WindowsApps",
        r"C:\Tools",
    ] {
        let listed: Vec<_> = recording
            .touching(dir)
            .into_iter()
            .filter(|(call, _)| *call == "list_dir")
            .collect();
        assert_eq!(listed, Vec::new(), "{dir}");
    }
}

/// Not a link, not of the app's unique names, or another kind of reparse point: nothing.
#[test]
fn only_links_of_the_apps_unique_names() {
    let mut fx = machine();
    fx.add_file(&format!(r"{USER_LINKS}\{MAIN_EXE}"), 10);
    file_link(&mut fx, &format!(r"{USER_LINKS}\{SHARED_EXE}"));
    file_link(&mut fx, &format!(r"{USER_LINKS}\setup.exe"));
    file_link(&mut fx, &format!(r"{USER_LINKS}\Other.exe"));
    let alias = format!(r"{MACHINE_LINKS}\{MAIN_EXE}");
    fx.add_file(&alias, 0);
    fx.set_reparse_tag(&alias, 0x8000_001B);
    assert!(World::new(fx).ready().links().is_empty());
}

/// §5.2 (3): the links folders themselves are never candidates, and a links folder that is itself a
/// junction is not listed.
#[test]
fn the_links_folders_are_never_candidates() {
    let mut fx = machine();
    file_link(&mut fx, USER_LINK);
    fx.set_reparse_tag(MACHINE_LINKS, IO_REPARSE_TAG_MOUNT_POINT);
    let world = World::new(fx).ready();
    let recording = Recording::new(&world.fixture);
    let found = world.run_with(&FsDanglingLinks, &recording);
    assert_eq!(spots(&found), [USER_LINK]);
    assert!(
        recording
            .touching(MACHINE_LINKS)
            .iter()
            .all(|(call, p)| *call == "list_dir" && p.eq_ignore_ascii_case(MACHINE_LINKS)),
        "{:?}",
        recording.touching(MACHINE_LINKS)
    );
}
