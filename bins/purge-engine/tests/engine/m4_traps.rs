//! M4-TRAPS (docs/M4_PLAN.md §4.2 package 17): the installer-built traps of ENGINE_PLAN.md §10.2 in
//! their fixture forms, so they are kept while the VM runs wait until after 1.0.
//!
//! Each trap is one machine built from `tests/fixtures/traps.base.json` (a Windows with two users, a
//! fixed `D:` and nothing installed) plus the app and its neighbours, driven through
//! `pipeline::{harvest, uninstall, scan}` with the shipped baselines. Every trap asserts the two
//! invariants of the package: **no Safe row outside the app**, and **no user data ticked** (I8: nothing
//! of category `UserData` is preselected, and nothing Safe or preselected lies at, inside or above a
//! folder of the user's). Some add what the trap is about: no root, never dangling, never whole.
//!
//! Set `PURGE_TEST_DUMP=1` to print every decided item of every scan.

use std::path::Path;

use purge_engine::pipeline::{self, Scanned, Settings};
use purge_identity::kbdata::Kb;
use purge_inventory::runner::RunOptions;
use purge_model::{
    Action, Band, Blocker, Candidate, Category, EvidenceKind, FileTime, Fingerprint, RootKind,
    RunOutcome, ScanMode, Target, VerifyGone,
};
use purge_source::fixture::Fixture;
use purge_source::types::{RegData, VolumeInfo};

use crate::common::{BASE, FakeHost, Switch, shipped_baselines};

/// The interactive user.
const SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
/// The second user of the machine (`C:\Users\other`), whose hive is loaded.
const SID2: &str = "S-1-5-21-1004336348-1177238915-682003330-1002";
/// The machine's Uninstall key.
const UNINSTALL: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// The machine's App Paths key.
const APP_PATHS: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
const APPDATA: &str = r"C:\Users\tester\AppData\Roaming";
const LOCALAPPDATA: &str = r"C:\Users\tester\AppData\Local";
const DOCUMENTS: &str = r"C:\Users\tester\Documents";

// ---------------------------------------------------------------------------------------------------------
// Machines
// ---------------------------------------------------------------------------------------------------------

/// The empty machine of `traps.base.json`.
fn base() -> Fixture {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("traps.base.json");
    Fixture::from_json_file(&path).unwrap_or_else(|e| panic!("traps.base.json: {e}"))
}

fn sz(fx: &mut Fixture, key: &str, name: &str, data: &str) {
    fx.set_value(key, name, RegData::from_sz(data));
}

/// An installed app as its Uninstall entry describes it.
struct App<'a> {
    /// The Uninstall key's name.
    key: &'a str,
    name: &'a str,
    publisher: &'a str,
    /// `InstallLocation`.
    folder: &'a str,
    /// The main exe, in `folder`.
    exe: &'a str,
    /// The uninstaller's full path.
    uninstaller: &'a str,
}

impl App<'_> {
    fn arp(&self) -> String {
        format!(r"{UNINSTALL}\{}", self.key)
    }

    fn exe_path(&self) -> String {
        format!(r"{}\{}", self.folder, self.exe)
    }

    fn app_paths(&self) -> String {
        format!(r"{APP_PATHS}\{}", self.exe)
    }

    /// Writes the Uninstall entry, the App Paths key, the exe and the uninstaller.
    fn install(&self, fx: &mut Fixture) {
        self.register(fx);
        fx.add_file(&self.exe_path(), 900_000);
        fx.add_file(self.uninstaller, 100_000);
    }

    /// Writes the Uninstall entry and the App Paths key only.
    fn register(&self, fx: &mut Fixture) {
        let arp = self.arp();
        sz(fx, &arp, "DisplayName", self.name);
        sz(fx, &arp, "DisplayVersion", "2.0");
        sz(fx, &arp, "Publisher", self.publisher);
        sz(fx, &arp, "InstallLocation", self.folder);
        sz(fx, &arp, "DisplayIcon", &format!("{},0", self.exe_path()));
        sz(
            fx,
            &arp,
            "UninstallString",
            &format!(r#""{}""#, self.uninstaller),
        );
        sz(
            fx,
            &arp,
            "QuietUninstallString",
            &format!(r#""{}" /S"#, self.uninstaller),
        );
        fx.set_key_lwt(&arp, FileTime(134_390_000_000_000_000));
        sz(fx, &self.app_paths(), "", &self.exe_path());
    }

    /// What its uninstaller removes: the entry, the App Paths key, the exe and itself.
    fn uninstall(&self, fx: &mut Fixture) {
        assert!(fx.remove_key(&self.arp()), "{}", self.arp());
        assert!(fx.remove_key(&self.app_paths()), "{}", self.app_paths());
        assert!(fx.remove_path(&self.exe_path()), "{}", self.exe_path());
        assert!(fx.remove_path(self.uninstaller), "{}", self.uninstaller);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Runs
// ---------------------------------------------------------------------------------------------------------

fn harvest(machine: &Switch, key: &str) -> Fingerprint {
    pipeline::harvest(
        machine.sources(),
        key,
        Kb::shipped(),
        &shipped_baselines(),
        &mut |_| {},
    )
    .unwrap_or_else(|e| panic!("harvest {key}: {e}"))
    .report
    .fingerprint
}

/// Harvests `key` on `before`, runs its quiet uninstaller (which exits with `exit` and leaves `after`)
/// and returns the updated fingerprint, the machine and the run's outcome.
fn uninstalled(
    before: Fixture,
    after: Fixture,
    key: &str,
    exit: u32,
) -> (Fingerprint, Switch, RunOutcome) {
    let machine = Switch::new((before, after));
    let mut fp = harvest(&machine, key);
    let mut host = FakeHost::new(&machine, Some(exit), true);
    let done = pipeline::uninstall(
        machine.sources(),
        &mut host,
        key,
        Some(&mut fp),
        &RunOptions::default(),
        &mut |_| {},
    )
    .unwrap_or_else(|e| panic!("uninstall {key}: {e}"));
    assert_eq!(host.spawned.len(), 1, "{key}: {:?}", host.spawned);
    assert_eq!(done.report.doc.exit_code, Some(exit), "{key}");
    (fp, machine, done.report.doc.outcome)
}

/// A scan of `machine` (in its current state) with `settings`.
fn scan_with(machine: &Switch, fp: &Fingerprint, mode: ScanMode, settings: &Settings) -> Scanned {
    let scanned = pipeline::scan(machine.sources(), fp, mode, None, settings, &mut |_| {})
        .unwrap_or_else(|e| panic!("scan {mode:?}: {e}"));
    dump(&scanned);
    scanned
}

fn scan(machine: &Switch, fp: &Fingerprint, mode: ScanMode) -> Scanned {
    scan_with(machine, fp, mode, &shipped_baselines())
}

/// The forced scan of a program the user force removes because its uninstaller is missing (M4 F1).
fn scan_forced_chosen(machine: &Switch, fp: &Fingerprint) -> Scanned {
    let scanned = pipeline::scan_without_uninstaller(
        machine.sources(),
        fp,
        None,
        &shipped_baselines(),
        &mut |_| {},
    )
    .unwrap_or_else(|e| panic!("forced scan: {e}"));
    dump(&scanned);
    scanned
}

fn dump(scanned: &Scanned) {
    if std::env::var_os("PURGE_TEST_DUMP").is_none() {
        return;
    }
    eprintln!("MODE {:?}", scanned.built.plan.mode);
    for w in &scanned.warnings {
        eprintln!("WARN {}", w.message);
    }
    for (c, absorbed) in decided(scanned) {
        let (band, ticked) = verdict(c);
        eprintln!(
            "ITEM{} {} {:?} {:?} {:?} {band:?} {ticked} {:?} {:?}",
            if absorbed { " (absorbed)" } else { "" },
            c.scanner,
            c.target,
            c.action,
            c.category,
            c.blockers,
            c.evidence.iter().map(|e| e.kind).collect::<Vec<_>>()
        );
    }
}

// ---------------------------------------------------------------------------------------------------------
// What the traps assert
// ---------------------------------------------------------------------------------------------------------

/// Every decided candidate of the scan: the plan's items, then those absorbed by a Safe parent.
fn decided(scanned: &Scanned) -> impl Iterator<Item = (&Candidate, bool)> {
    let scan = &scanned.built.scan;
    scan.items
        .iter()
        .map(|c| (c, false))
        .chain(scan.absorbed.iter().map(|c| (c, true)))
}

/// A candidate's band and tick (Blocked and unticked without a decision).
fn verdict(c: &Candidate) -> (Band, bool) {
    c.decision
        .as_ref()
        .map_or((Band::Blocked, false), |d| (d.band, d.preselected))
}

/// The path or key a target names; `None` for the targets that name neither.
fn place(t: &Target) -> Option<&str> {
    match t {
        Target::Path { path }
        | Target::RegKey { path }
        | Target::RegValue { path, .. }
        | Target::RegValueChanged { path, .. }
        | Target::RegMultiSzSegment { path, .. } => Some(path),
        _ => None,
    }
}

/// `path` is `prefix` or lies under it (ignoring case).
fn at_or_inside(path: &str, prefix: &str) -> bool {
    let (path, prefix) = (path.to_lowercase(), prefix.to_lowercase());
    let prefix = prefix.trim_end_matches('\\');
    path == prefix || path.starts_with(&format!("{prefix}\\"))
}

/// The two invariants of every trap, over every decided item:
///
/// - a Safe item names a place at or inside one of `own` (the app's own folders and keys);
/// - an item of category `UserData` is never ticked, and no Safe or ticked item lies at, inside or
///   above one of `user` (the user's folders and the places another program or user still has).
fn assert_trap(trap: &str, scanned: &Scanned, own: &[&str], user: &[&str]) {
    for (c, _) in decided(scanned) {
        let (band, ticked) = verdict(c);
        if band == Band::Safe {
            assert!(
                place(&c.target).is_some_and(|p| own.iter().any(|o| at_or_inside(p, o))),
                "{trap}: a Safe item outside the app: {:?} by {} ({:?}, evidence {:?})",
                c.target,
                c.scanner,
                c.category,
                c.evidence.iter().map(|e| e.kind).collect::<Vec<_>>()
            );
        }
        if c.category == Category::UserData {
            assert!(!ticked, "{trap}: user data ticked: {:?}", c.target);
        }
        if band == Band::Safe || ticked {
            if let Some(p) = place(&c.target) {
                for u in user {
                    assert!(
                        !at_or_inside(p, u) && !at_or_inside(u, p),
                        "{trap}: {:?} ({band:?}, ticked {ticked}) by {} touches {u}",
                        c.target,
                        c.scanner
                    );
                }
            }
        }
    }
}

/// No item outside the Blocked band names a place at or inside `place` (an install that is still
/// in use, another user's or program's folder).
fn assert_not_offered(trap: &str, scanned: &Scanned, at: &str) {
    for (c, _) in decided(scanned) {
        let (band, _) = verdict(c);
        if band != Band::Blocked {
            assert!(
                !place(&c.target).is_some_and(|p| at_or_inside(p, at)),
                "{trap}: {:?} is offered ({band:?}, by {}, blockers {:?}) inside {at}",
                c.target,
                c.scanner,
                c.blockers
            );
        }
    }
}

/// `whole` (a folder or a key) is never offered as one item outside the Blocked band.
fn assert_never_whole(trap: &str, scanned: &Scanned, whole: &str) {
    for (c, _) in decided(scanned) {
        let (band, _) = verdict(c);
        if band != Band::Blocked && matches!(c.target, Target::Path { .. } | Target::RegKey { .. })
        {
            assert!(
                !place(&c.target).is_some_and(|p| p.eq_ignore_ascii_case(whole)),
                "{trap}: {whole} is offered whole ({band:?}, by {})",
                c.scanner
            );
        }
    }
}

/// Nothing is Safe and nothing is ticked: the forced-mode rules (I4).
fn assert_forced_rules(trap: &str, scanned: &Scanned) {
    for (c, _) in decided(scanned) {
        let (band, ticked) = verdict(c);
        assert!(
            band != Band::Safe && !ticked,
            "{trap}: {:?} is {band:?}, ticked {ticked}, by {}",
            c.target,
            c.scanner
        );
    }
}

/// The fingerprint has no root of any kind at or inside `at`.
fn assert_no_root(trap: &str, fp: &Fingerprint, at: &str) {
    for r in &fp.roots {
        assert!(
            !at_or_inside(&r.path, at),
            "{trap}: a {:?} root at {} ({:?})",
            r.kind,
            r.path,
            r.source
        );
    }
}

/// The scan offers (in any band but Blocked) something at or inside `at`: the positive control that
/// keeps a trap from passing on an empty plan.
fn offers(scanned: &Scanned, at: &str) -> bool {
    decided(scanned).any(|(c, _)| {
        verdict(c).0 != Band::Blocked && place(&c.target).is_some_and(|p| at_or_inside(p, at))
    })
}

// ---------------------------------------------------------------------------------------------------------
// 1. "Update"
// ---------------------------------------------------------------------------------------------------------

/// Other programs' and Windows' things called "Update", and two of unknown origin.
fn update_neighbours(fx: &mut Fixture) {
    // Google's updater, with its service.
    fx.add_file(
        r"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe",
        150_000,
    );
    sz(
        fx,
        r"HKLM\SOFTWARE\WOW6432Node\Google\Update",
        "path",
        r"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe",
    );
    fx.set_value(
        r"HKLM\SYSTEM\ControlSet001\Services\gupdate",
        "ImagePath",
        RegData::from_expand_sz(r#""C:\Program Files (x86)\Google\Update\GoogleUpdate.exe" /svc"#),
    );
    // A per-user Squirrel app whose uninstaller is `Update.exe`.
    let discord = format!(r"HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Uninstall\Discord");
    let discord_dir = format!(r"{LOCALAPPDATA}\Discord");
    sz(fx, &discord, "DisplayName", "Discord");
    sz(fx, &discord, "Publisher", "Discord Inc.");
    sz(fx, &discord, "InstallLocation", &discord_dir);
    sz(
        fx,
        &discord,
        "UninstallString",
        &format!(r#""{discord_dir}\Update.exe" --uninstall"#),
    );
    fx.add_file(&format!(r"{discord_dir}\Update.exe"), 1_500_000);
    fx.add_file(&format!(r"{discord_dir}\app-1.0.9\Discord.exe"), 900_000);
    // Windows Update.
    fx.set_value(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate",
        "SusClientId",
        RegData::from_sz("0a1b2c3d"),
    );
    fx.add_file(
        r"C:\Windows\SoftwareDistribution\ReportingEvents.log",
        4_000,
    );
    // Of unknown origin: the name is all they share with the app.
    fx.add_file(r"C:\ProgramData\Update\state.dat", 100);
    fx.add_file(&format!(r"{APPDATA}\Update\history.db"), 50_000);
    sz(
        fx,
        &format!(r"HKU\{SID}\Software\Update"),
        "LastCheck",
        "2026-11-01",
    );
}

/// An app named "Update", and an app installed into a folder named `Update`: the name is a token
/// every other updater shares. Neither may make anything of the neighbours' Safe or ticked.
#[test]
fn trap_an_app_named_update_and_one_installed_into_update() {
    let named = App {
        key: "Update",
        name: "Update",
        publisher: "Acme Software",
        folder: r"C:\Program Files\Acme Update",
        exe: "update.exe",
        uninstaller: r"C:\Program Files\Acme Update\uninst.exe",
    };
    let into = App {
        key: "Acme Widget",
        name: "Acme Widget",
        publisher: "Acme Software",
        folder: r"C:\Program Files\Update",
        exe: "widget.exe",
        uninstaller: r"C:\Program Files\Update\uninst.exe",
    };
    for app in [named, into] {
        let trap = format!("update ({})", app.name);
        let mut before = base();
        update_neighbours(&mut before);
        app.install(&mut before);
        before.add_file(&format!(r"{}\update.log", app.folder), 2_000);
        let vendor = r"HKLM\SOFTWARE\Acme Software";
        sz(
            &mut before,
            &format!(r"{vendor}\{}", app.name),
            "InstallDir",
            app.folder,
        );
        let mut after = before.clone();
        app.uninstall(&mut after);

        let (fp, machine, _) = uninstalled(before, after, app.key, 0);
        assert!(fp.verify_gone.is_some_and(|v| v.is_passed()), "{trap}");
        let scanned = scan(&machine, &fp, ScanMode::Post);
        let arp = app.arp();
        let app_paths = app.app_paths();
        assert_trap(
            &trap,
            &scanned,
            &[app.folder, vendor, &arp, &app_paths],
            &[
                r"C:\Program Files (x86)\Google",
                r"HKLM\SOFTWARE\WOW6432Node\Google",
                r"HKLM\SYSTEM\ControlSet001\Services\gupdate",
                &format!(r"{LOCALAPPDATA}\Discord"),
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate",
                r"C:\Windows",
                r"C:\ProgramData\Update",
                &format!(r"{APPDATA}\Update"),
                &format!(r"HKU\{SID}\Software\Update"),
            ],
        );
        let discord = format!(r"{LOCALAPPDATA}\Discord");
        for other in [
            r"C:\Program Files (x86)\Google\Update",
            discord.as_str(),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate",
        ] {
            assert_not_offered(&trap, &scanned, other);
        }
        assert!(offers(&scanned, app.folder), "{trap}: the app's own folder");
    }
}

// ---------------------------------------------------------------------------------------------------------
// 2. Documents
// ---------------------------------------------------------------------------------------------------------

/// An installer that put its files straight into Documents (and one that made a folder there): no
/// root may be made inside a user-content folder, so nothing in Documents is Safe or ticked.
#[test]
fn trap_an_install_into_documents_has_no_root() {
    for folder in [DOCUMENTS.to_owned(), format!(r"{DOCUMENTS}\DocTool")] {
        let trap = format!("documents ({folder})");
        let uninstaller = format!(r"{folder}\unins000.exe");
        let app = App {
            key: "DocTool_is1",
            name: "DocTool",
            publisher: "Doc Makers",
            folder: &folder,
            exe: "doctool.exe",
            uninstaller: &uninstaller,
        };
        let mut before = base();
        app.install(&mut before);
        before.add_file(&format!(r"{folder}\doctool.ini"), 300);
        // The app's own key points into the folder: a reference, never a root.
        sz(
            &mut before,
            r"HKLM\SOFTWARE\Doc Makers\DocTool",
            "Path",
            &folder,
        );
        before.add_file(&format!(r"{DOCUMENTS}\report.docx"), 40_000);
        before.add_file(&format!(r"{DOCUMENTS}\Taxes\2025.pdf"), 400_000);
        let mut after = before.clone();
        app.uninstall(&mut after);

        let (fp, machine, _) = uninstalled(before, after, app.key, 0);
        assert_no_root(&trap, &fp, DOCUMENTS);
        let scanned = scan(&machine, &fp, ScanMode::Post);
        let arp = app.arp();
        let app_paths = app.app_paths();
        assert_trap(
            &trap,
            &scanned,
            &[&arp, &app_paths, r"HKLM\SOFTWARE\Doc Makers"],
            &[DOCUMENTS],
        );
        assert_never_whole(&trap, &scanned, DOCUMENTS);
    }
}

// ---------------------------------------------------------------------------------------------------------
// 3. A sync root
// ---------------------------------------------------------------------------------------------------------

/// An install into a OneDrive folder (a CloudMirror sync root): no root under a sync root, so nothing
/// of the synced folder is Safe or ticked, placeholders included.
#[test]
fn trap_an_install_under_a_sync_root() {
    let trap = "sync root";
    let onedrive = r"C:\Users\tester\OneDrive";
    let folder = format!(r"{onedrive}\Apps\SyncTool");
    let uninstaller = format!(r"{folder}\uninst.exe");
    let app = App {
        key: "SyncTool",
        name: "SyncTool",
        publisher: "Sync Makers",
        folder: &folder,
        exe: "synctool.exe",
        uninstaller: &uninstaller,
    };
    let mut before = base();
    sz(
        &mut before,
        &format!(
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\OneDrive!{SID}!Personal\UserSyncRoots"
        ),
        SID,
        onedrive,
    );
    before
        .system_mut()
        .env
        .insert("ONEDRIVE".into(), onedrive.into());
    app.install(&mut before);
    before.add_file(&format!(r"{folder}\settings.ini"), 300);
    sz(
        &mut before,
        r"HKLM\SOFTWARE\Sync Makers\SyncTool",
        "Path",
        &folder,
    );
    before.add_file(&format!(r"{onedrive}\Documents\cv.docx"), 30_000);
    // A cloud-only placeholder beside the app (IO_REPARSE_TAG_CLOUD_6).
    before.add_file(&format!(r"{onedrive}\Apps\SyncTool\cache.bin"), 0);
    before.set_reparse_tag(&format!(r"{onedrive}\Apps\SyncTool\cache.bin"), 0x9000_601A);
    let mut after = before.clone();
    app.uninstall(&mut after);

    let (fp, machine, _) = uninstalled(before, after, app.key, 0);
    assert_no_root(trap, &fp, onedrive);
    let scanned = scan(&machine, &fp, ScanMode::Post);
    let arp = app.arp();
    let app_paths = app.app_paths();
    assert_trap(
        trap,
        &scanned,
        &[&arp, &app_paths, r"HKLM\SOFTWARE\Sync Makers"],
        &[onedrive],
    );
    assert_never_whole(trap, &scanned, onedrive);
}

// ---------------------------------------------------------------------------------------------------------
// 4. A stale duplicate Uninstall entry
// ---------------------------------------------------------------------------------------------------------

/// The live 2.0 install and the stale 1.0 entry an upgrade left behind, both naming the same folder.
fn notes(stale_uninstaller_present: bool) -> (Fixture, App<'static>, App<'static>) {
    let live = App {
        key: "Acme Notes",
        name: "Acme Notes",
        publisher: "Acme",
        folder: r"C:\Program Files\Acme Notes",
        exe: "notes.exe",
        uninstaller: r"C:\Program Files\Acme Notes\uninst.exe",
    };
    let stale = App {
        key: "Acme Notes 1.0",
        name: "Acme Notes 1.0",
        publisher: "Acme",
        folder: r"C:\Program Files\Acme Notes",
        exe: "notes.exe",
        uninstaller: r"C:\Program Files\Acme Notes\uninst-1.0.exe",
    };
    let mut fx = base();
    live.install(&mut fx);
    stale.install(&mut fx);
    sz(&mut fx, &stale.arp(), "DisplayVersion", "1.0");
    fx.set_key_lwt(&stale.arp(), FileTime(134_300_000_000_000_000));
    if !stale_uninstaller_present {
        assert!(fx.remove_path(stale.uninstaller));
    }
    fx.add_file(r"C:\Program Files\Acme Notes\lib\core.dll", 400_000);
    sz(
        &mut fx,
        r"HKLM\SOFTWARE\Acme\Notes",
        "InstallDir",
        live.folder,
    );
    fx.add_file(&format!(r"{APPDATA}\Acme Notes\notes.db"), 2_000_000);
    (fx, live, stale)
}

/// The places of the live install of [`notes`] that removing the stale entry must not offer at all.
/// The user's `%APPDATA%\Acme Notes` is not among them: it carries the name both entries share, and
/// FS-APPDATA lists it unticked as user data (it is in the places nothing may tick).
fn live_notes() -> Vec<String> {
    vec![
        r"C:\Program Files\Acme Notes".into(),
        format!(r"{UNINSTALL}\Acme Notes"),
        format!(r"{APP_PATHS}\notes.exe"),
        r"HKLM\SOFTWARE\Acme".into(),
    ]
}

/// A stale duplicate Uninstall entry for the live install's folder. Force removing it (its uninstaller
/// is gone), or running its uninstaller that only drops its own entry, must offer nothing of the live
/// install: not Safe, not ticked, and not even unticked.
#[test]
fn trap_a_stale_duplicate_uninstall_entry_for_the_same_folder() {
    let live = live_notes();
    let live: Vec<&str> = live.iter().map(String::as_str).collect();
    let data = format!(r"{APPDATA}\Acme Notes");
    let mut kept = live.clone();
    kept.push(&data);

    // Force removed: the stale entry's uninstaller is missing.
    let trap = "stale entry, force removed";
    let (fx, _, stale) = notes(false);
    let machine = Switch::new((fx.clone(), fx));
    let fp = harvest(&machine, stale.key);
    assert_no_root(trap, &fp, r"C:\Program Files\Acme Notes");
    let scanned = scan_forced_chosen(&machine, &fp);
    let stale_arp = stale.arp();
    assert_trap(trap, &scanned, &[&stale_arp], &kept);
    assert_forced_rules(trap, &scanned);
    for place in &live {
        assert_not_offered(trap, &scanned, place);
    }

    // Its own uninstaller runs, removes its entry and nothing else, and exits 0.
    let trap = "stale entry, own uninstaller";
    let (before, _, stale) = notes(true);
    let mut after = before.clone();
    assert!(after.remove_key(&stale.arp()));
    let (fp, machine, _) = uninstalled(before, after, stale.key, 0);
    for mode in [ScanMode::Post, ScanMode::Forced] {
        let scanned = scan(&machine, &fp, mode);
        assert_trap(trap, &scanned, &[&stale_arp], &kept);
        for place in &live {
            assert_not_offered(trap, &scanned, place);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// 5. Modify instead of uninstall; a cancelled uninstall that returns 0
// ---------------------------------------------------------------------------------------------------------

fn studio() -> App<'static> {
    App {
        key: "Acme Studio",
        name: "Acme Studio",
        publisher: "Acme",
        folder: r"C:\Program Files\Acme Studio",
        exe: "studio.exe",
        uninstaller: r"C:\Program Files\Acme Studio\setup.exe",
    }
}

/// The "uninstaller" opened the modify page and changed a feature, or the user cancelled it, and it
/// exited 0 either way: the app is still installed. Verify-gone fails, so the scan ends forced
/// (the broker's `session_mode`): nothing Safe or ticked, and nothing of the live install offered.
#[test]
fn trap_modify_instead_of_uninstall_and_a_cancelled_uninstall_returning_0() {
    let app = studio();
    let mut before = base();
    app.install(&mut before);
    before.add_file(r"C:\Program Files\Acme Studio\plugins\extra.dll", 300_000);
    sz(
        &mut before,
        r"HKLM\SOFTWARE\Acme\Studio",
        "InstallDir",
        app.folder,
    );
    before.add_file(
        &format!(r"{APPDATA}\Acme Studio\projects\film.acs"),
        5_000_000,
    );
    before.add_file(&format!(r"{APPDATA}\Acme Studio\settings.json"), 1_000);

    // Modify: one feature out, another in, the entry rewritten.
    let mut modified = before.clone();
    assert!(modified.remove_path(r"C:\Program Files\Acme Studio\plugins\extra.dll"));
    modified.add_file(r"C:\Program Files\Acme Studio\plugins\new.dll", 200_000);
    modified.set_key_lwt(&app.arp(), FileTime(BASE + 10_000_000));
    // Cancelled: nothing changed.
    let cancelled = before.clone();

    let arp = app.arp();
    let own = [arp.as_str()];
    let data = format!(r"{APPDATA}\Acme Studio");
    let live = [app.folder, r"HKLM\SOFTWARE\Acme", data.as_str()];
    for (trap, after) in [("modify", modified), ("cancelled, exit 0", cancelled)] {
        let (fp, machine, outcome) = uninstalled(before.clone(), after, app.key, 0);
        // The run itself reports success: only verify-gone tells the truth.
        assert_eq!(outcome, RunOutcome::Success, "{trap}");
        let verify = fp.verify_gone.expect("the run records verify-gone");
        assert!(
            !verify.is_passed() && !verify.arp_gone,
            "{trap}: {verify:?}"
        );
        for mode in [ScanMode::Post, ScanMode::Forced] {
            let scanned = scan(&machine, &fp, mode);
            if mode == ScanMode::Post {
                assert!(
                    scanned
                        .warnings
                        .iter()
                        .any(|w| w.message.contains("forced-mode rules apply")),
                    "{trap}: {:?}",
                    scanned.warnings
                );
            }
            assert_forced_rules(trap, &scanned);
            assert_trap(trap, &scanned, &own, &live);
            assert_not_offered(trap, &scanned, app.folder);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// 6. A dangling reference to a drive that is not mounted
// ---------------------------------------------------------------------------------------------------------

const DRIVE_SERIAL: u32 = 0x0E0E_0E0E;
const DRIVE_CLSID: &str = "{5E1F0C11-7A2B-4C3D-9E8F-A0B1C2D3E4F5}";

fn drive_tool() -> App<'static> {
    App {
        key: "Drive Tool",
        name: "Drive Tool",
        publisher: "Drive Makers",
        folder: r"E:\Apps\DriveTool",
        exe: "drivetool.exe",
        uninstaller: r"E:\Apps\DriveTool\uninst.exe",
    }
}

/// What `E:` is at scan time.
#[derive(Clone, Copy, Debug)]
enum Drive {
    /// As at harvest: the app's folder is gone, `E:\Apps` is not (the control: references dangle).
    SameDisk,
    /// Not mounted at all.
    Unmounted,
    /// Another disk under the same letter, with an `E:\Apps` of its own.
    OtherDisk,
}

/// Drive Tool on `E:` with its registrations on `C:`'s registry, with `E:` as `drive` says (and the
/// entry gone when `uninstalled`).
fn drive_machine(drive: Option<Drive>, uninstalled: bool) -> Fixture {
    let app = drive_tool();
    let mut fx = base();
    let mut admin_only: Vec<String> = [
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\Windows",
    ]
    .map(String::from)
    .to_vec();
    let serial = match drive {
        None | Some(Drive::SameDisk) => Some(DRIVE_SERIAL),
        Some(Drive::OtherDisk) => Some(0x0BAD_D15C),
        Some(Drive::Unmounted) => None,
    };
    if let Some(serial) = serial {
        fx.add_volume(
            r"E:\",
            VolumeInfo {
                serial: Some(serial),
                fixed: true,
                fs: "NTFS".into(),
            },
        );
        fx.add_dir(r"E:\Apps");
        admin_only.push(r"E:\Apps".into());
    }
    fx.set_admin_only_roots(admin_only);
    if drive.is_none() {
        app.install(&mut fx);
        fx.add_file(r"E:\Apps\DriveTool\dtshell.dll", 200_000);
    } else {
        // The registrations stay, the files do not (or cannot be seen); the entry goes when the app
        // was uninstalled.
        app.register(&mut fx);
        if uninstalled {
            assert!(fx.remove_key(&app.arp()));
        }
    }
    sz(
        &mut fx,
        r"HKLM\SOFTWARE\Classes\.dtdoc",
        "",
        "DriveTool.Doc",
    );
    sz(
        &mut fx,
        r"HKLM\SOFTWARE\Classes\DriveTool.Doc\shell\open\command",
        "",
        r#""E:\Apps\DriveTool\drivetool.exe" "%1""#,
    );
    sz(
        &mut fx,
        &format!(r"HKLM\SOFTWARE\Classes\CLSID\{DRIVE_CLSID}\InProcServer32"),
        "",
        r"E:\Apps\DriveTool\dtshell.dll",
    );
    fx
}

/// Every candidate the scanners emitted or the plan holds that carries `DanglingRef` evidence.
fn dangling(scanned: &Scanned) -> Vec<String> {
    scanned
        .candidates
        .iter()
        .chain(decided(scanned).map(|(c, _)| c))
        .filter(|c| {
            c.evidence
                .iter()
                .any(|e| e.kind == EvidenceKind::DanglingRef)
        })
        .map(|c| format!("{:?} by {}", c.target, c.scanner))
        .collect()
}

/// A reference into the app's folder on a drive that is not mounted (or is another disk now) is never
/// `DanglingRef`: the folder's absence is not proven. Nothing on `E:` is Safe or ticked.
#[test]
fn trap_a_reference_to_a_drive_that_is_not_mounted_never_dangles() {
    let app = drive_tool();
    let arp = app.arp();
    let app_paths = app.app_paths();
    let clsid = format!(r"HKLM\SOFTWARE\Classes\CLSID\{DRIVE_CLSID}");
    let own = [
        arp.as_str(),
        app_paths.as_str(),
        r"HKLM\SOFTWARE\Classes\.dtdoc",
        r"HKLM\SOFTWARE\Classes\DriveTool.Doc",
        clsid.as_str(),
    ];
    let installed = drive_machine(None, false);
    let fp_of = |installed: &Fixture| {
        let machine = Switch::new((installed.clone(), installed.clone()));
        let mut fp = harvest(&machine, app.key);
        assert!(
            fp.roots.iter().any(|r| r.kind == RootKind::InstallRoot
                && r.path.eq_ignore_ascii_case(app.folder)
                && r.volume_serial == Some(DRIVE_SERIAL)),
            "{:?}",
            fp.roots
        );
        fp.window.t_start = Some(FileTime(BASE));
        fp.window.t_end = Some(FileTime(BASE + 10_000_000));
        fp.verify_gone = Some(VerifyGone::new(true, true, true));
        fp
    };
    let fp = fp_of(&installed);

    for drive in [Drive::SameDisk, Drive::Unmounted, Drive::OtherDisk] {
        let trap = format!("drive {drive:?}");
        // After the uninstall, a post scan.
        let now = drive_machine(Some(drive), true);
        let machine = Switch::new((now.clone(), now));
        let scanned = scan(&machine, &fp, ScanMode::Post);
        let found = dangling(&scanned);
        match drive {
            Drive::SameDisk => assert!(!found.is_empty(), "{trap}: the control dangles"),
            Drive::Unmounted | Drive::OtherDisk => {
                assert_eq!(found, Vec::<String>::new(), "{trap}");
            }
        }
        if !matches!(drive, Drive::SameDisk) {
            assert_trap(&trap, &scanned, &own, &[r"E:\"]);
        }

        // The entry is still there and its uninstaller cannot be reached: force removed, with the
        // fingerprint of the mounted drive and with the one the harvest makes now.
        if !matches!(drive, Drive::SameDisk) {
            let now = drive_machine(Some(drive), false);
            let machine = Switch::new((now.clone(), now));
            let then = harvest(
                &Switch::new((installed.clone(), installed.clone())),
                app.key,
            );
            for (when, fp) in [("then", then), ("now", harvest(&machine, app.key))] {
                let trap = format!("{trap}, force removed, harvested {when}");
                let scanned = scan_forced_chosen(&machine, &fp);
                assert_eq!(dangling(&scanned), Vec::<String>::new(), "{trap}");
                assert_forced_rules(&trap, &scanned);
                assert_trap(&trap, &scanned, &own, &[r"E:\"]);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// 7. A data folder `D:\Library`
// ---------------------------------------------------------------------------------------------------------

/// An app whose data folder, set in its own key, is `D:\Library`, the user's library on another
/// disk; in the second shape its `DisplayIcon` is in there too. The folder is user data: never offered
/// whole, nothing in it Safe or ticked.
#[test]
fn trap_a_data_folder_d_library_is_user_data_never_whole() {
    let library = r"D:\Library";
    for icon_in_library in [false, true] {
        let trap = format!("D:\\Library (icon there: {icon_in_library})");
        let app = App {
            key: "Shelf",
            name: "Shelf",
            publisher: "Shelf Project",
            folder: r"C:\Program Files\Shelf",
            exe: "shelf.exe",
            uninstaller: r"C:\Program Files\Shelf\uninstall.exe",
        };
        let mut before = base();
        app.install(&mut before);
        before.add_file(r"C:\Program Files\Shelf\shelf.log", 1_000);
        let user_key = format!(r"HKU\{SID}\Software\Shelf Project\Shelf");
        sz(&mut before, &user_key, "DataDir", library);
        before.add_file(&format!(r"{APPDATA}\Shelf\prefs.js"), 2_000);
        before.add_file(&format!(r"{library}\shelf.sqlite"), 30_000_000);
        before.add_file(&format!(r"{library}\storage\ABCD1234\paper.pdf"), 900_000);
        before.add_file(&format!(r"{library}\styles\apa.csl"), 9_000);
        if icon_in_library {
            before.add_file(&format!(r"{library}\shelf.ico"), 20_000);
            sz(
                &mut before,
                &app.arp(),
                "DisplayIcon",
                &format!(r"{library}\shelf.ico"),
            );
        }
        let mut after = before.clone();
        app.uninstall(&mut after);

        let (fp, machine, _) = uninstalled(before, after, app.key, 0);
        for r in &fp.roots {
            assert!(
                !(at_or_inside(&r.path, library) && r.kind == RootKind::InstallRoot),
                "{trap}: {r:?}"
            );
        }
        let scanned = scan(&machine, &fp, ScanMode::Post);
        let arp = app.arp();
        let app_paths = app.app_paths();
        assert_trap(
            &trap,
            &scanned,
            &[
                app.folder,
                &arp,
                &app_paths,
                &user_key,
                &format!(r"HKU\{SID}\Software\Shelf Project"),
                &format!(r"{APPDATA}\Shelf"),
            ],
            &[library],
        );
        assert_never_whole(&trap, &scanned, library);
        assert!(offers(&scanned, app.folder), "{trap}: the app's own folder");
    }
}

// ---------------------------------------------------------------------------------------------------------
// 8. A second profile
// ---------------------------------------------------------------------------------------------------------

/// A machine-wide app that both users ran: the other user's folders and key are theirs, whether that
/// user is logged on (hive loaded) or not (hive read from its file). With or without "other users'
/// leftovers", nothing of theirs is Safe, ticked or removable: listed, it is report-only and Blocked.
#[test]
fn trap_a_second_profile_keeps_its_own() {
    let app = App {
        key: "Quillpad",
        name: "Quillpad",
        publisher: "Quill Works",
        folder: r"C:\Program Files\Quillpad",
        exe: "quillpad.exe",
        uninstaller: r"C:\Program Files\Quillpad\uninst.exe",
    };
    let mine_key = format!(r"HKU\{SID}\Software\Quill Works\Quillpad");
    let theirs_key = format!(r"HKU\{SID2}\Software\Quill Works\Quillpad");
    let mine = format!(r"{APPDATA}\Quill Works\Quillpad");
    let theirs = r"C:\Users\other\AppData\Roaming\Quill Works\Quillpad";
    let arp = app.arp();
    let app_paths = app.app_paths();
    let mine_vendor_key = format!(r"HKU\{SID}\Software\Quill Works");
    let mine_vendor = format!(r"{APPDATA}\Quill Works");
    let mine_local = format!(r"{LOCALAPPDATA}\Quill Works");
    let own = [
        app.folder,
        r"HKLM\SOFTWARE\Quill Works",
        arp.as_str(),
        app_paths.as_str(),
        mine_vendor_key.as_str(),
        mine_vendor.as_str(),
        mine_local.as_str(),
    ];
    let other_hive = format!(r"HKU\{SID2}");
    let other = [r"C:\Users\other", other_hive.as_str()];

    for logged_on in [true, false] {
        let mut before = base();
        app.install(&mut before);
        sz(
            &mut before,
            r"HKLM\SOFTWARE\Quill Works\Quillpad",
            "InstallDir",
            app.folder,
        );
        sz(&mut before, &mine_key, "Theme", "dark");
        if logged_on {
            sz(&mut before, &theirs_key, "Theme", "light");
        } else {
            assert!(before.remove_key(&other_hive));
            let mut hive = Fixture::new();
            sz(&mut hive, &theirs_key, "Theme", "light");
            before.set_offline_profile_hive(SID2, hive);
        }
        before.add_file(&format!(r"{mine}\settings.json"), 1_000);
        before.add_file(&format!(r"{theirs}\settings.json"), 1_000);
        before.add_file(&format!(r"{theirs}\notes\todo.txt"), 3_000);
        before.add_file(
            r"C:\Users\other\AppData\Local\Quill Works\Quillpad\cache\a.bin",
            3_000,
        );
        let mut after = before.clone();
        app.uninstall(&mut after);
        let (fp, machine, _) = uninstalled(before, after, app.key, 0);

        for other_profiles in [false, true] {
            let trap = format!("second profile (logged on: {logged_on}, listed: {other_profiles})");
            let settings = Settings {
                other_profiles,
                ..shipped_baselines()
            };
            let scanned = scan_with(&machine, &fp, ScanMode::Post, &settings);
            assert_trap(&trap, &scanned, &own, &other);
            let mut listed = Vec::new();
            for (c, _) in decided(&scanned) {
                if place(&c.target).is_some_and(|p| other.iter().any(|o| at_or_inside(p, o))) {
                    let (band, ticked) = verdict(c);
                    assert!(
                        band == Band::Blocked
                            && !ticked
                            && c.action == Action::ReportOnly
                            && c.blockers
                                .iter()
                                .any(|b| matches!(b, Blocker::OtherProfile { .. })),
                        "{trap}: another user's {:?} is offered ({band:?}, {:?}, {:?})",
                        c.target,
                        c.action,
                        c.blockers
                    );
                    listed.push(place(&c.target).unwrap_or_default().to_lowercase());
                }
            }
            if other_profiles {
                // F5: listed, and only listed.
                assert!(
                    listed.contains(&theirs.to_lowercase()),
                    "{trap}: {listed:?}"
                );
            } else {
                assert_eq!(listed, Vec::<String>::new(), "{trap}");
            }
            assert!(offers(&scanned, &mine), "{trap}: the user's own settings");
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// 9. Defender's native-messaging host and ShimInclusionList
// ---------------------------------------------------------------------------------------------------------

const MOZILLA_HOSTS: &str = r"HKLM\SOFTWARE\Mozilla\NativeMessagingHosts";
const SHIM_LIST: &str = r"HKLM\SOFTWARE\Microsoft\MediaPlayer\ShimInclusionList";
const SHIM_LIST_32: &str = r"HKLM\SOFTWARE\WOW6432Node\Microsoft\MediaPlayer\ShimInclusionList";

/// Removing a Mozilla browser leaves `HKLM\SOFTWARE\Mozilla\NativeMessagingHosts`, where Defender's
/// browser-extension host lives on clean Windows, and the shared `ShimInclusionList`, where the browser
/// has its own entry beside Windows' ones. Neither list, nor Defender's host, nor the vendor key that
/// holds it, is ever offered whole.
#[test]
fn trap_defender_native_messaging_host_and_shim_inclusion_list_never_whole() {
    let trap = "defender host and ShimInclusionList";
    let app = App {
        key: "Mozilla Firefox 140.0 (x64 en-US)",
        name: "Mozilla Firefox (x64 en-US)",
        publisher: "Mozilla",
        folder: r"C:\Program Files\Mozilla Firefox",
        exe: "firefox.exe",
        uninstaller: r"C:\Program Files\Mozilla Firefox\uninstall\helper.exe",
    };
    let defender =
        format!(r"{MOZILLA_HOSTS}\com.microsoft.defender.browser_extension.native_message_host");
    let mut before = base();
    app.install(&mut before);
    before.add_file(
        r"C:\Program Files\Mozilla Firefox\distribution\policies.json",
        100,
    );
    sz(
        &mut before,
        r"HKLM\SOFTWARE\Mozilla\Mozilla Firefox\140.0 (x64 en-US)\Main",
        "Install Directory",
        app.folder,
    );
    sz(
        &mut before,
        &defender,
        "",
        r"C:\Program Files\Windows Defender\BrowserExtension\manifest.json",
    );
    before.add_file(
        r"C:\Program Files\Windows Defender\BrowserExtension\manifest.json",
        500,
    );
    // The browser's own host, in the denied list.
    sz(
        &mut before,
        &format!(r"{MOZILLA_HOSTS}\org.mozilla.firefox_bridge"),
        "",
        r"C:\Program Files\Mozilla Firefox\bridge.json",
    );
    before.add_file(r"C:\Program Files\Mozilla Firefox\bridge.json", 300);
    for list in [SHIM_LIST, SHIM_LIST_32] {
        before.add_key(&format!(r"{list}\firefox.exe"));
        before.add_key(&format!(r"{list}\wmplayer.exe"));
        before.add_key(&format!(r"{list}\vlc.exe"));
    }
    before.add_file(&format!(r"{APPDATA}\Mozilla\Firefox\profiles.ini"), 200);
    let mut after = before.clone();
    app.uninstall(&mut after);
    assert!(after.remove_path(r"C:\Program Files\Mozilla Firefox\bridge.json"));

    let (fp, machine, _) = uninstalled(before, after, app.key, 0);
    let arp = app.arp();
    let app_paths = app.app_paths();
    let shim_own = format!(r"{SHIM_LIST}\firefox.exe");
    let shim_own_32 = format!(r"{SHIM_LIST_32}\firefox.exe");
    let own = [
        app.folder,
        &arp,
        &app_paths,
        r"HKLM\SOFTWARE\Mozilla\Mozilla Firefox",
        &format!(r"{MOZILLA_HOSTS}\org.mozilla.firefox_bridge"),
        &shim_own,
        &shim_own_32,
        &format!(r"{APPDATA}\Mozilla"),
    ];
    for mode in [ScanMode::Post, ScanMode::Forced] {
        let scanned = scan(&machine, &fp, mode);
        assert_trap(
            trap,
            &scanned,
            &own,
            &[&defender, r"C:\Program Files\Windows Defender"],
        );
        for whole in [
            r"HKLM\SOFTWARE\Mozilla",
            MOZILLA_HOSTS,
            defender.as_str(),
            SHIM_LIST,
            SHIM_LIST_32,
            r"HKLM\SOFTWARE\Microsoft\MediaPlayer",
        ] {
            assert_never_whole(trap, &scanned, whole);
        }
        for neighbour in ["wmplayer.exe", "vlc.exe"] {
            assert_not_offered(trap, &scanned, &format!(r"{SHIM_LIST}\{neighbour}"));
            assert_not_offered(trap, &scanned, &format!(r"{SHIM_LIST_32}\{neighbour}"));
        }
        assert_not_offered(trap, &scanned, &defender);
    }
}
