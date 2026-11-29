//! FS-INSTALLERICONS: `%WINDIR%\Installer\{ProductCode}` of the app's gone MSI products, report-only.

use purge_model::{Action, Band, Category, EvidenceKind, MsiContext, ScanMode, Tier};
use purge_source::fixture::Fixture;
use purge_source::types::MsiProductState;

use crate::world::*;

const ICONS: &str = r"C:\Windows\Installer\{A1B2C3D4-0000-4000-8000-00000000A001}";

fn with_icons() -> Fixture {
    let mut fx = machine();
    fx.add_dir(ICONS);
    fx.add_file(&format!(r"{ICONS}\appicon.ico"), 2048);
    fx.add_file(&format!(r"{ICONS}\ARPPRODUCTICON.exe"), 4096);
    fx
}

/// §5.2 (1), I7: the icon folder of the app's product, now unknown to Windows Installer, is listed
/// report-only on `UninstallerArtifact` (Tier A: a report-only item cannot be removed whatever its
/// evidence), with its size; Likely, never ticked.
#[test]
fn the_icon_folder_of_a_gone_product_is_report_only() {
    let world = World::new(with_icons()).ready();
    let found = world.icons();
    assert_eq!(spots(&found), [ICONS]);
    let c = get(&found, ICONS);
    assert_eq!(c.action, Action::ReportOnly);
    assert_eq!(c.category, Category::Package);
    assert!(has(c, EvidenceKind::UninstallerArtifact, Tier::A));
    assert_eq!(c.child_count, Some(2));
    assert_eq!(c.size_bytes, Some(2048 + 4096));
    assert_eq!(band(c), Band::Likely);
    for mode in [ScanMode::Post, ScanMode::External, ScanMode::Forced] {
        assert!(!decision(c, mode, true).preselected);
    }
    assert!(denied(&world, c).is_some(), "the guard denies %WINDIR% too");
    never_safe_or_ticked(c);
}

/// §5.2 (2): a product Windows Installer still knows (for any user, in any context) gives nothing; so
/// does an answer that cannot be had.
#[test]
fn a_registered_product_gives_nothing() {
    let mut fx = with_icons();
    fx.set_msi_state(PRODUCT, MsiContext::Machine, MsiProductState::Default);
    assert!(World::new(fx).ready().icons().is_empty());

    let mut fx = with_icons();
    fx.set_msi_products(None);
    assert!(World::new(fx).ready().icons().is_empty());
}

/// §5.2 (3), (6): the Installer folder, its patch cache, cached packages, another product's folder and
/// a name that is not a product code are never candidates; nor is a junction named like the product.
#[test]
fn only_the_apps_product_folder() {
    let mut fx = machine();
    fx.add_dir(r"C:\Windows\Installer\{FFFFFFFF-0000-4000-8000-00000000A001}");
    fx.add_dir(r"C:\Windows\Installer\A1B2C3D4-0000-4000-8000-00000000A001");
    fx.add_dir(r"C:\Windows\Installer\{A1B2C3D4-0000-4000-8000-00000000A001}.bak");
    fx.add_dir(ICONS);
    fx.set_reparse_tag(ICONS, 0xA000_0003);
    let found = World::new(fx).ready().icons();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// An app without an MSI product reads nothing.
#[test]
fn an_app_without_msi_products_reads_nothing() {
    let mut world = World::new(with_icons());
    world.fp.msi.clear();
    let world = world.ready();
    let recording = Recording::new(&world.fixture);
    assert!(
        world
            .run_with(&purge_scan::fs_installericons::FsInstallerIcons, &recording)
            .is_empty()
    );
    assert_eq!(recording.touching(INSTALLER), Vec::new());
}
