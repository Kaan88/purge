//! REG-PRIVACY's M4 places: FeatureUsage values named by AUMID or known folder, `Search\JumplistData`;
//! and its M1b places, unchanged next to them.

use purge_model::{AnchorKind, AnchorRef, Band, Blocker, Category, EvidenceKind, Tier};
use purge_scan::framework::{NewLocation, OtherApp, OtherApps};
use purge_source::types::{PackageInfo, PackageSignatureKind, RegData};

use crate::world::*;

/// A second user whose hive is loaded.
const SID2: &str = "S-1-5-21-1-2-3-1002";

const STORES: [&str; 4] = [
    "AppBadgeUpdated",
    "AppLaunch",
    "AppSwitched",
    "ShowJumpView",
];

fn counter(fx: &mut purge_source::fixture::Fixture, key: &str, name: &str) {
    fx.set_value(key, name, RegData::from_dword(3));
}

fn known_folder_name() -> String {
    format!(r"{PF_X64}\App\acmeview.exe")
}

/// FeatureUsage: the app's AUMID (Tier B) and a known-folder path of its program (Tier A) in every
/// store, stamped with the M4 location; Windows' own AUMID and another product's program are not
/// offered.
#[test]
fn feature_usage_by_aumid_and_known_folder() {
    let mut fx = machine();
    for store in STORES {
        let key = feature_usage(SID, store);
        counter(&mut fx, &key, AUMID);
        counter(&mut fx, &key, &known_folder_name());
        counter(&mut fx, &key, "Microsoft.Windows.Explorer");
        counter(&mut fx, &key, &format!(r"{PF_X64}\Other\other.exe"));
        counter(&mut fx, &key, "Other.App");
    }
    let found = World::new(fx).privacy();
    assert_eq!(found.len(), 8, "{:#?}", spots(&found));
    for store in STORES {
        let key = feature_usage(SID, store);
        let c = get(&found, &format!("{key}|{AUMID}"));
        assert!(at_location(c, NewLocation::RegPrivacy), "{c:#?}");
        assert_eq!(c.category, Category::Privacy);
        assert_by_name(c);
        let c = get(&found, &format!("{key}|{}", known_folder_name()));
        assert!(at_location(c, NewLocation::RegPrivacy), "{c:#?}");
        assert_by_path(c);
    }
}

/// `Search\JumplistData`: by AUMID, full path and known-folder path; nothing else.
#[test]
fn jumplist_data_by_aumid_path_and_known_folder() {
    let mut fx = machine();
    let key = jumplist(SID);
    for name in [
        AUMID.to_owned(),
        app_exe(),
        format!(r"{PF_X64}\App\bin\acmehost.exe"),
    ] {
        fx.set_value(&key, &name, RegData::from_qword(0x01DA_0000_0000_0000));
    }
    for name in [
        "Microsoft.Windows.Explorer".to_owned(),
        other_file("other.exe"),
        r"C:\Program Files\App2\acmeview.exe".to_owned(),
        format!(r"{ROOT}\..\Other\other.exe"),
        format!(r"{PF_X64}\App\..\Other\other.exe"),
        r"%ProgramFiles%\App\acmeview.exe".to_owned(),
        r"C:\PROGRA~1\App\acmeview.exe".to_owned(),
        r"\\server\share\App\acmeview.exe".to_owned(),
        "acmeview.exe".to_owned(),
        format!("{AUMID};PrivateBrowsingAUMID"),
    ] {
        fx.set_value(&key, &name, RegData::from_qword(1));
    }
    let found = World::new(fx).privacy();
    assert_eq!(found.len(), 3, "{:#?}", spots(&found));
    assert_by_name(get(&found, &format!("{key}|{AUMID}")));
    assert_by_path(get(&found, &format!("{key}|{}", app_exe())));
    assert_by_path(get(
        &found,
        &format!(r"{key}|{PF_X64}\App\bin\acmehost.exe"),
    ));
    assert!(
        found
            .iter()
            .all(|c| at_location(c, NewLocation::RegPrivacy))
    );
}

/// In another user's hive a per-user known folder is not decoded (it would be decoded with the
/// interactive user's profile); a folder that is the same for every user is.
#[test]
fn another_users_hive_decodes_machine_folders_only() {
    let mut fx = machine();
    fx.add_key(&format!(r"HKU\{SID2}\Software"));
    let key = jumplist(SID2);
    let local = format!(r"{LOCAL_APPDATA}\Programs\App\acmeview.exe");
    counter(&mut fx, &key, &local);
    counter(&mut fx, &key, &known_folder_name());
    // The same per-user name in the interactive user's hive, of a per-user app there.
    let mut fp = per_user_fingerprint();
    fp.app.program_id = purge_model::ProgramId::machine(purge_model::View::K64, "App").unwrap();
    counter(&mut fx, &jumplist(SID), &local);
    let mut world = World::with(fx, fp);
    world.fp.exes.push(purge_model::ExeFile {
        path: app_exe(),
        main: false,
    });
    world.fp.roots.push(fingerprint().roots[0].clone());
    let world = world.ready();
    let found = world.privacy();
    assert_absent(&found, &format!("{key}|{local}"));
    get(&found, &format!("{key}|{}", known_folder_name()));
    get(&found, &format!("{}|{local}", jumplist(SID)));
}

/// A packaged app's AUMID is offered only when its package is installed for nobody; when the package
/// list cannot be read, none.
#[test]
fn a_packaged_aumid_only_when_its_package_is_gone() {
    let family = "Vendor.AppPackage_abcdefgh12345";
    let aumid = format!("{family}!App");
    let package = PackageInfo {
        full_name: "Vendor.AppPackage_1.0.0.0_x64__abcdefgh12345".into(),
        family: family.into(),
        install_location: None,
        external_location: None,
        sparse: false,
        users: vec![SID.into()],
        is_framework: false,
        is_resource: false,
        signature_kind: PackageSignatureKind::Store,
    };
    let make = |packages: Option<Vec<PackageInfo>>| {
        let mut fx = machine();
        counter(&mut fx, &jumplist(SID), &aumid);
        counter(&mut fx, &feature_usage(SID, "AppLaunch"), &aumid);
        fx.set_packages(packages);
        let mut world = World::new(fx);
        world.fp.anchors.aumids.push(aumid.clone());
        world.ready()
    };
    assert_none(&make(Some(vec![package])).privacy());
    let world = make(None);
    assert_none(&world.privacy());
    assert!(
        world
            .ext
            .take_warnings()
            .iter()
            .any(|w| w.contains("packages could not be listed")),
    );
    let found = make(Some(Vec::new())).privacy();
    assert_eq!(found.len(), 2, "{:#?}", spots(&found));
}

/// Another installed app with the AUMID among its anchors, or whose records name the program: Blocked.
#[test]
fn another_apps_aumid_or_program_is_blocked() {
    let mut fx = machine();
    counter(&mut fx, &jumplist(SID), AUMID);
    counter(&mut fx, &jumplist(SID), &app_exe());
    let mut world = World::new(fx);
    world.other_apps = OtherApps::new(vec![OtherApp {
        name: OTHER.into(),
        roots: vec![OTHER_ROOT.into()],
        files: vec![app_exe()],
        anchors: vec![AnchorRef {
            kind: AnchorKind::Aumid,
            text: AUMID.into(),
        }],
        ..OtherApp::default()
    }]);
    let found = world.privacy();
    assert_eq!(found.len(), 2, "{:#?}", spots(&found));
    for c in &found {
        assert!(
            c.blockers
                .iter()
                .any(|b| matches!(b, Blocker::ReferencedByOtherApp { .. })),
            "{c:#?}"
        );
        assert!(is_blocked(c));
    }
}

/// M4_PLAN package 10: the REG-PRIVACY M1b goldens are unchanged. Next to every M4 place, the M1b
/// places give what they gave: the same candidates, no location stamp, Safe.
#[test]
fn m1b_places_unchanged_next_to_the_m4_ones() {
    let m1b = |fx: &mut purge_source::fixture::Fixture| {
        let mut spots = Vec::new();
        for store in STORES {
            let key = feature_usage(SID, store);
            counter(fx, &key, &app_exe());
            spots.push(format!("{key}|{}", app_exe()));
        }
        let mui =
            format!(r"HKU\{SID}_Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache");
        sz(fx, &mui, &format!("{}.FriendlyAppName", app_exe()), "App");
        spots.push(format!("{mui}|{}.FriendlyAppName", app_exe()));
        spots
    };
    let mut alone = machine();
    let keys = m1b(&mut alone);
    let before = World::new(alone).privacy();
    let mut fx = machine();
    m1b(&mut fx);
    for store in STORES {
        counter(&mut fx, &feature_usage(SID, store), AUMID);
        counter(&mut fx, &feature_usage(SID, store), &known_folder_name());
    }
    counter(&mut fx, &jumplist(SID), AUMID);
    counter(&mut fx, &jumplist(SID), &app_exe());
    let after = World::new(fx).privacy();
    let old: Vec<_> = after
        .iter()
        .filter(|c| !is_m4_location(c))
        .cloned()
        .collect();
    assert_eq!(old, before);
    assert_eq!(before.len(), 5, "{:#?}", spots(&before));
    assert_eq!(after.len(), 5 + 8 + 2, "{:#?}", spots(&after));
    for key in &keys {
        let c = get(&before, key);
        assert!(!is_m4_location(c));
        assert!(
            has(c, EvidenceKind::PointsIntoInstallRoot, Tier::A),
            "{c:#?}"
        );
        assert_eq!(post(c).0, Band::Safe, "{c:#?}");
    }
}
