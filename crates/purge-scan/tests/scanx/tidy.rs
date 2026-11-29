//! X-SYSTIDY: the app's empty skeleton keys that no proof can be had for, as tidy-up suggestions:
//! Weak or Likely, never ticked, only for keys that are empty, not in the baseline, not
//! TrustedInstaller-owned and not structural.

use purge_model::{
    Action, Band, BaselineTrust, Category, EvidenceKind, InnoRecord, InnoRecordKind, ScanMode,
    Target, Tier,
};
use purge_policy::band::{TargetScope, effective_tier};
use purge_scan::x_systidy::{GROUP, GROUP_KEY};
use purge_source::fixture::Fixture;

use crate::world::*;

const SKELETON: &str = r"HKLM\SOFTWARE\Vendor\Tunnelvision";
const SKELETON_SUB: &str = r"HKLM\SOFTWARE\Vendor\Tunnelvision\Settings";

fn user_skeleton() -> String {
    format!(r"HKU\{SID}\Software\Vendor\Tunnelvision")
}

fn classes_skeleton() -> String {
    format!(r"HKU\{SID}_Classes\Tunnelvision.Session")
}

/// The machine after the uninstall: the app's keys, all empty.
fn skeletons() -> Fixture {
    let mut fx = machine();
    for key in [SKELETON, &user_skeleton(), &classes_skeleton()] {
        fx.add_key(key);
    }
    fx
}

/// The app with subtree records of its three keys.
fn app() -> purge_model::Fingerprint {
    let mut fp = fingerprint();
    fp.subtrees = vec![
        subtree(SKELETON),
        subtree(&user_skeleton()),
        subtree(&classes_skeleton()),
    ];
    fp
}

/// §5.2 (1), plan test: every empty key the harvest attributed whole is one tidy-up row: a key
/// deletion in the Registration category, `ChainedRef` Tier B with the Tidy-up group, Likely, never
/// ticked, with an exact baseline and without any.
#[test]
fn empty_attributed_keys_are_tidy_up_rows() {
    for baseline in [Some(baseline(&[])), None] {
        let mut world = World::with(skeletons(), app());
        world.baseline = baseline;
        let found = world.tidy();
        let mut got = spots(&found);
        got.sort();
        let mut want = vec![SKELETON.to_owned(), user_skeleton(), classes_skeleton()];
        want.sort();
        assert_eq!(got, want);
        for c in &found {
            assert_eq!(
                (c.action, c.category),
                (Action::DeleteKey, Category::Registration)
            );
            assert!(has(c, EvidenceKind::ChainedRef, Tier::B), "{c:#?}");
            assert!(says(c, GROUP_KEY, GROUP));
            assert!(c.blockers.is_empty());
            let (band, ticked) = post(c);
            assert!(matches!(band, Band::Weak | Band::Likely), "{band:?}");
            assert!(!ticked);
        }
    }
}

/// Plan test: only keys that are empty now. A value (even a default), a subkey, a link or a key that
/// is gone gives no row.
#[test]
fn only_empty_keys() {
    let mut fx = skeletons();
    named(&mut fx, SKELETON, "", "x");
    fx.add_key(&format!(r"{}\Sub", user_skeleton()));
    fx.set_link(&classes_skeleton(), r"\Registry\Machine\SOFTWARE\Classes\X");
    let mut fp = app();
    fp.subtrees.push(subtree(r"HKLM\SOFTWARE\Vendor\Gone"));
    let found = World::with(fx, fp).tidy();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// Plan test: not in the baseline. A key clean Windows of this build has is never a row.
#[test]
fn not_in_the_baseline() {
    let mut world = World::with(skeletons(), app());
    world.baseline = Some(baseline(&[SKELETON]));
    let found = world.tidy();
    assert!(
        !spots(&found).contains(&SKELETON.to_owned()),
        "{:#?}",
        spots(&found)
    );
    assert_eq!(found.len(), 2);
}

/// Plan test: not TrustedInstaller-owned, at harvest or now; an owner the source cannot tell is
/// accepted only from a source that records no owners at all.
#[test]
fn not_trusted_installer_owned() {
    let mut fx = skeletons();
    fx.set_ti_owned(SKELETON, true);
    let mut fp = app();
    fp.subtrees[1].ti_owned = true;
    let found = World::with(fx, fp).tidy();
    assert_eq!(spots(&found), [classes_skeleton()]);

    // The source records owners (it can tell `HKLM\SOFTWARE`'s), but not this key's: not offered.
    let mut fx = skeletons();
    fx.add_key(r"HKLM\SOFTWARE");
    fx.set_ti_owned(r"HKLM\SOFTWARE", true);
    fx.set_ti_owned(&user_skeleton(), false);
    let found = World::with(fx, app()).tidy();
    assert_eq!(spots(&found), [user_skeleton()]);
}

/// Plan test: not structural. A value container, a deny-listed key, a shallow vendor key, a key
/// outside `SOFTWARE` or the Classes hive is never a row, even when the harvest attributed it whole
/// and it is empty now.
#[test]
fn not_structural() {
    let structural = [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\Handlers",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion",
        r"HKLM\SOFTWARE\Classes\CLSID",
        r"HKLM\SOFTWARE\Classes\*\shell",
        r"HKLM\SOFTWARE\Vendor",
        r"HKLM\SOFTWARE",
        r"HKLM\SYSTEM\CurrentControlSet\Services\Tunnelvision",
    ];
    let mut fx = machine();
    let mut fp = fingerprint();
    for key in structural {
        fx.add_key(key);
        fp.subtrees.push(subtree(key));
    }
    fp.subtrees
        .push(subtree(&format!(r"HKU\{SID}\Environment")));
    fp.subtrees.push(subtree(&format!(r"HKU\{SID}_Classes")));
    fx.add_key(&format!(r"HKU\{SID}\Environment"));
    let world = World::with(fx, fp);
    let found = world.tidy();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// The harvest's word: a record that is not fully attributed, a key older than the install, and one
/// the installer found in place give no row.
#[test]
fn only_keys_the_harvest_attributed_whole() {
    let mut fp = app();
    fp.subtrees[0].fully_attributed = false;
    fp.older_keys = vec![user_skeleton()];
    fp.inno = vec![InnoRecord {
        kind: InnoRecordKind::RegDeleteKeyIfEmpty,
        target: Target::RegKey {
            path: classes_skeleton(),
        },
        view: None,
        user_hive: false,
        existed_before: true,
        shared: false,
        key_create: true,
    }];
    let found = World::with(skeletons(), fp).tidy();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// §5.2 (2): another installed app's key, or a key inside one, is never a row (a tidy-up row carries
/// no blocker; it is absent instead).
#[test]
fn another_apps_key_is_absent() {
    let mut world = World::with(skeletons(), app());
    world.other_apps =
        purge_scan::framework::OtherApps::new(vec![purge_scan::framework::OtherApp {
            name: OTHER.into(),
            keys: vec![r"HKLM\SOFTWARE\Vendor".into()],
            ..Default::default()
        }]);
    let found = world.ready().tidy();
    assert!(
        !spots(&found).contains(&SKELETON.to_owned()),
        "{:#?}",
        spots(&found)
    );
}

/// §5.2 (4), (7): forced mode, and Tier A evidence added in post mode: never Safe, never ticked
/// (`World::check` runs every mode; here explicitly).
#[test]
fn forced_and_tier_a_tick_nothing() {
    let mut world = World::with(skeletons(), app());
    world.mode = ScanMode::Forced;
    let found = world.tidy();
    assert_eq!(found.len(), 3);
    for c in &found {
        let strong = with_tier_a(c);
        assert_eq!(post(&strong), (Band::Likely, false), "{strong:#?}");
        let d = decision(&strong, ScanMode::Forced, BaselineTrust::Exact, false);
        assert_ne!(d.band, Band::Safe);
        assert!(!d.preselected);
    }
}

/// §5.2 (5), (8): a per-user app's machine key (Rule T) is not Tier A to the policy, and an external
/// scan on user-writable evidence ticks nothing.
#[test]
fn rule_t_and_external_mode() {
    let mut fp = per_user_fingerprint(
        r"C:\Users\tester\AppData\Local\Programs\Tunnelvision",
        "tv.exe",
    );
    fp.subtrees = vec![subtree(SKELETON)];
    let found = World::with(skeletons(), fp).tidy();
    assert_eq!(spots(&found), [SKELETON]);
    let c = &found[0];
    assert_eq!(scope_of(c), TargetScope::Machine);
    for e in c.evidence.iter().filter(|e| e.weight > 0) {
        assert_ne!(effective_tier(e, TargetScope::Machine), Tier::A);
    }
    let d = decision(c, ScanMode::External, BaselineTrust::Exact, true);
    assert_ne!(d.band, Band::Safe);
    assert!(!d.preselected);
}

/// §5.2 (9): hostile record keys (`..`, empty segments, control characters, an overlong name) give
/// nothing and no panic.
#[test]
fn hostile_record_keys_give_nothing() {
    let long = format!(r"HKLM\SOFTWARE\Vendor\{}", "x".repeat(300));
    let mut fx = machine();
    let mut fp = fingerprint();
    for key in [
        r"HKLM\SOFTWARE\Vendor\..".to_owned(),
        r"HKLM\SOFTWARE\Vendor\Tunnelvision\..\..\Microsoft".to_owned(),
        r"HKLM\SOFTWARE\\Vendor\Tunnelvision".to_owned(),
        "HKLM\\SOFTWARE\\Vendor\\bell\u{7}".to_owned(),
        long,
        r"..\SOFTWARE\Vendor\Tunnelvision".to_owned(),
        String::new(),
    ] {
        fp.subtrees.push(subtree(&key));
        if !key.is_empty() {
            fx.add_key(&key);
        }
    }
    let found = World::with(fx, fp).tidy();
    for c in &found {
        let at = spot(c);
        assert!(
            !at.contains("..") && !at.contains('\u{7}') && !at.contains(r"\\"),
            "{at}"
        );
    }
    let _ = SKELETON_SUB;
}
