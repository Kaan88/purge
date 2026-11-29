//! X-CLICKONCE: the ClickOnce store folders that hold the app's recorded files, report-only.

use purge_model::{Action, Band, Category, EvidenceKind, ExeFile, ScanMode, SourceTrust, Tier};
use purge_scan::x_clickonce::NOTE;
use purge_source::fixture::Fixture;

use crate::world::*;

pub const STORE: &str = r"C:\Users\tester\AppData\Local\Apps\2.0";

/// The app's component folder in the store (its name holds `..`, as ClickOnce writes it).
pub fn component() -> String {
    format!(
        r"{STORE}\K4PQ2M1Z.8RT\X1Y2Z3W4.ABC\tunn..tion_0000000000000000_0001.0000_0123456789abcdef"
    )
}

/// Its data folder.
pub fn data() -> String {
    format!(r"{STORE}\Data\D1D2D3D4.E5F\G6H7J8K9.LMN\tunn..tion_0000000000000000_0001.0000_aaaa")
}

fn store() -> Fixture {
    let mut fx = machine();
    fx.add_dir(STORE);
    fx.add_dir(&component());
    fx.add_file(&format!(r"{}\Tunnelvision.exe", component()), 5_000);
    fx.add_file(&format!(r"{}\Tunnelvision.exe.manifest", component()), 100);
    fx.add_dir(&format!(r"{STORE}\K4PQ2M1Z.8RT\X1Y2Z3W4.ABC\manifests"));
    fx.add_dir(&data());
    fx.add_file(&format!(r"{}\user.config", data()), 50);
    fx
}

/// The app as the harvest saw a ClickOnce app: its program and its data folder in the store.
fn clickonce_app() -> purge_model::Fingerprint {
    let mut fp = per_user_fingerprint(&data(), "user.config");
    fp.roots[0].kind = purge_model::RootKind::ReferencedDataDir;
    fp.exes = vec![ExeFile {
        path: format!(r"{}\Tunnelvision.exe", component()),
        main: true,
    }];
    fp
}

/// §5.2 (1), plan test: the component folder of the app's program and its data folder, each one
/// report-only row (Package), with the recorded path as Tier B evidence, its size, and the note that
/// Windows removes ClickOnce apps. Never the store or its shared levels.
#[test]
fn the_apps_store_folders_are_report_only_rows() {
    let found = World::with(store(), clickonce_app()).clickonce();
    let mut got = spots(&found);
    got.sort();
    let mut want = vec![component(), data()];
    want.sort();
    assert_eq!(got, want);
    for c in &found {
        assert_eq!(
            (c.action, c.category),
            (Action::ReportOnly, Category::Package)
        );
        assert!(has(c, EvidenceKind::ChainedRef, Tier::B), "{c:#?}");
        assert!(says(c, "note", NOTE));
        assert_ne!(post(c).0, Band::Safe);
        assert!(!post(c).1);
    }
    assert_eq!(get(&found, &component()).size_bytes, Some(5_100));
}

/// §5.2 (3): the store, its random levels and a `manifests` folder are never rows, even when the
/// harvest recorded a path in them.
#[test]
fn shared_levels_are_never_rows() {
    let mut fp = clickonce_app();
    fp.exes = [
        format!(r"{STORE}\app.exe"),
        format!(r"{STORE}\K4PQ2M1Z.8RT\app.exe"),
        format!(r"{STORE}\K4PQ2M1Z.8RT\X1Y2Z3W4.ABC\app.exe"),
        format!(r"{STORE}\K4PQ2M1Z.8RT\X1Y2Z3W4.ABC\manifests\app.exe"),
        format!(r"{STORE}\Data\D1D2D3D4.E5F\G6H7J8K9.LMN\app.exe"),
    ]
    .into_iter()
    .map(|path| ExeFile { path, main: false })
    .collect();
    fp.roots.clear();
    let found = World::with(store(), fp).clickonce();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// §5.2 (2): a store folder that another installed program's root holds is not listed.
#[test]
fn another_programs_folder_is_absent() {
    let world = World::with(store(), clickonce_app()).other(&component(), Vec::new());
    let found = world.clickonce();
    assert_eq!(spots(&found), [data()]);
}

/// Nothing is searched for: an app without a recorded path in the store gives nothing, and a
/// recorded folder that is gone or a junction gives nothing.
#[test]
fn only_recorded_existing_plain_folders() {
    assert!(World::new(store()).clickonce().is_empty());
    let mut fx = store();
    fx.set_reparse_tag(&component(), 0xA000_0003);
    fx.remove_path(&data());
    let found = World::with(fx, clickonce_app()).clickonce();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// §5.2 (4), (5): forced and external scans tick nothing; the evidence is user-writable.
#[test]
fn forced_and_external_tick_nothing() {
    let mut world = World::with(store(), clickonce_app());
    world.mode = ScanMode::Forced;
    let found = world.clickonce();
    assert!(!found.is_empty());
    for c in &found {
        assert!(
            c.evidence
                .iter()
                .all(|e| e.trust == SourceTrust::UserWritable)
        );
        for mode in [ScanMode::Forced, ScanMode::External] {
            let d = decision(c, mode, purge_model::BaselineTrust::Exact, true);
            assert_ne!(d.band, Band::Safe);
            assert!(!d.preselected);
        }
    }
}

/// §5.2 (9): recorded paths with `..` segments, a device name or an overlong segment give nothing.
#[test]
fn hostile_recorded_paths_give_nothing() {
    let mut fp = clickonce_app();
    fp.roots.clear();
    fp.exes = [
        format!(r"{STORE}\K4PQ2M1Z.8RT\X1Y2Z3W4.ABC\..\..\..\..\Roaming\a.exe"),
        format!(r"{STORE}\K4PQ2M1Z.8RT\X1Y2Z3W4.ABC\CON\a.exe"),
        format!(
            r"{STORE}\K4PQ2M1Z.8RT\X1Y2Z3W4.ABC\{}\a.exe",
            "x".repeat(300)
        ),
        format!(r"{STORE}\K4PQ2M1Z.8RT\..\X1Y2Z3W4.ABC\tunn..tion\a.exe"),
    ]
    .into_iter()
    .map(|path| ExeFile { path, main: false })
    .collect();
    let found = World::with(store(), fp).clickonce();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}
