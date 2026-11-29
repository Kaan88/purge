//! REG-NOTIFY: the AUMID and path matches, the package-gone rule, the lists.

use purge_guard::containers;
use purge_model::{AnchorKind, AnchorRef, Band, Blocker, Category, Target};
use purge_source::types::{PackageInfo, PackageSignatureKind};

use crate::world::*;

const FAMILY: &str = "Vendor.AppPackage_abcdefgh12345";

fn package(family: &str) -> PackageInfo {
    PackageInfo {
        full_name: format!(
            "{}_1.0.0.0_x64__abcdefgh12345",
            family.split('_').next().unwrap_or(family)
        ),
        family: family.into(),
        install_location: None,
        external_location: None,
        sparse: false,
        users: vec![SID.into()],
        is_framework: false,
        is_resource: false,
        signature_kind: PackageSignatureKind::Store,
    }
}

/// Both lists of the user with an entry of the app's AUMID, and of somebody else's.
fn aumid_fixture() -> purge_source::fixture::Fixture {
    let mut fx = machine();
    for list in [notify_settings(SID), push_backup(SID)] {
        dword(
            &mut fx,
            &format!(r"{list}\Vendor.App"),
            "LastNotificationAddedTime",
            1,
        );
        dword(
            &mut fx,
            &format!(r"{list}\Other.App"),
            "LastNotificationAddedTime",
            1,
        );
        dword(
            &mut fx,
            &format!(r"{list}\Windows.SystemToast.Calling"),
            "Enabled",
            1,
        );
    }
    fx
}

/// The app's AUMID in both lists: the entry, as a key, on the harvest's word (Tier B), Likely and
/// unticked. Other entries are left alone.
#[test]
fn the_apps_aumid_in_both_lists() {
    let found = World::new(aumid_fixture()).notify();
    assert_eq!(
        found.len(),
        2,
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
    for list in [notify_settings(SID), push_backup(SID)] {
        let c = get(&found, &format!(r"{list}\Vendor.App"));
        assert_eq!(c.category, Category::Privacy);
        assert_by_name(c);
        assert_absent(&found, &format!(r"{list}\Other.App"));
        assert_absent(&found, &list);
    }
}

/// The AUMID Windows makes up for a program without one, its path with `/`: by path (Tier A) for
/// the app's program; the same file name in another product's folder is not the app's.
#[test]
fn a_made_up_aumid_matches_by_path() {
    let mut fx = machine();
    let list = notify_settings(SID);
    let own = format!(r"{list}\C:/Program Files/App/acmeview.exe");
    let other = format!(r"{list}\C:/Program Files/Other/acmeview.exe");
    dword(&mut fx, &own, "LastNotificationAddedTime", 1);
    dword(&mut fx, &other, "LastNotificationAddedTime", 1);
    let found = World::new(fx).notify();
    assert_eq!(
        found.len(),
        1,
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
    assert_by_path(get(&found, &own));
}

/// Plan test: a notification entry of an AUMID whose package is still installed is not offered; once
/// the package is gone it is; when the packages cannot be listed it is not.
#[test]
fn a_packaged_aumid_is_offered_only_when_its_package_is_gone() {
    let aumid = format!("{FAMILY}!App");
    let make = || {
        let mut fx = machine();
        for list in [notify_settings(SID), push_backup(SID)] {
            dword(
                &mut fx,
                &format!(r"{list}\{aumid}"),
                "LastNotificationAddedTime",
                1,
            );
        }
        fx
    };
    let with_aumid = |fx| {
        let mut world = World::new(fx);
        world.fp.anchors.aumids = vec![aumid.clone()];
        world.fp.anchors.package_families = vec![FAMILY.into()];
        world.ready()
    };
    // Installed (for this user or any other): not offered.
    for users in [vec![SID.to_owned()], vec!["S-1-5-21-9-9-9-1009".to_owned()]] {
        let mut fx = make();
        fx.set_packages(Some(vec![PackageInfo {
            users,
            ..package(FAMILY)
        }]));
        assert_none(&with_aumid(fx).notify());
    }
    // The package list cannot be read: not offered.
    let mut fx = make();
    fx.set_packages(None);
    assert_none(&with_aumid(fx).notify());
    // Gone: offered, Likely, unticked.
    let mut fx = make();
    fx.set_packages(Some(vec![package("Some.Other_zzzzzzzz12345")]));
    let found = with_aumid(fx).notify();
    assert_eq!(found.len(), 2);
    for c in &found {
        assert_by_name(c);
    }
}

/// An AUMID that another installed app has among its anchors blocks the entry.
#[test]
fn an_aumid_another_app_has_is_blocked() {
    let mut world = World::new(aumid_fixture());
    world.other_apps =
        purge_scan::framework::OtherApps::new(vec![purge_scan::framework::OtherApp {
            name: OTHER.into(),
            roots: vec![OTHER_ROOT.into()],
            anchors: vec![AnchorRef {
                kind: AnchorKind::Aumid,
                text: "vendor.app".into(),
            }],
            ..Default::default()
        }]);
    let found = world.notify();
    assert_eq!(found.len(), 2);
    for c in &found {
        assert!(
            c.blockers
                .iter()
                .any(|b| matches!(b, Blocker::ReferencedByOtherApp { .. })),
            "{c:#?}"
        );
        assert_eq!(post(c).0, Band::Blocked);
    }
}

/// An entry with subkeys is not the shape Windows writes; the lists themselves are structural.
#[test]
fn entries_with_subkeys_and_the_lists_are_never_offered() {
    let mut fx = aumid_fixture();
    fx.add_key(&format!(r"{}\Vendor.App\Sub", notify_settings(SID)));
    let world = World::new(fx);
    let found = world.notify();
    assert_eq!(found.len(), 1);
    get(&found, &format!(r"{}\Vendor.App", push_backup(SID)));
    for list in [notify_settings(SID), push_backup(SID)] {
        assert_eq!(
            containers::check(&Target::RegKey { path: list.clone() }, &world.guard),
            Some(Blocker::StructuralContainer),
            "{list}"
        );
    }
}

/// Nothing under `HKLM` is read: a machine-wide spelling of the lists gives nothing, so no machine
/// target ever comes of a user's settings (Rule T has nothing to lower). Neither does a system
/// account's hive (`.DEFAULT`, `S-1-5-18`), which the guard denies anyway.
#[test]
fn no_machine_or_system_account_entries() {
    let mut fx = machine();
    for sid in [".DEFAULT", "S-1-5-18"] {
        dword(
            &mut fx,
            &format!(r"{}\Vendor.App", notify_settings(sid)),
            "Enabled",
            1,
        );
    }
    dword(
        &mut fx,
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings\Vendor.App",
        "Enabled",
        1,
    );
    assert_none(&World::new(fx).notify());
}
