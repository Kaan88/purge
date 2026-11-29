//! SYS-NETWORK: network profiles, signatures, NRPT rules and adapter instances named after the app,
//! report-only.

use purge_model::{Action, Band, Category, EvidenceKind, ScanMode, Target, Tier};
use purge_policy::band::{TargetScope, effective_tier};
use purge_scan::sys_network::{
    MANAGED_KEY, MANAGED_VALUE, NET_CLASS, NRPT, NRPT_POLICY, PROFILES, SIGNATURES_MANAGED,
    SIGNATURES_UNMANAGED,
};
use purge_source::fixture::Fixture;

use crate::world::*;

const PROFILE_ID: &str = "{0C1D2E3F-0000-4000-8000-0000000000C1}";
const HOME_ID: &str = "{0C1D2E3F-0000-4000-8000-0000000000C2}";
const SIGNATURE: &str = "010103000F0000F0080000000F0000F0A1B2C3D4";
const RULE: &str = "{7A7A7A7A-0000-4000-8000-0000000000D1}";

fn key(list: &str, entry: &str) -> String {
    format!(r"{list}\{entry}")
}

/// The app's network records, and the machine's own that must stay out.
fn networks() -> Fixture {
    let mut fx = machine();
    named(&mut fx, &key(PROFILES, PROFILE_ID), "ProfileName", NAME);
    named(&mut fx, &key(PROFILES, PROFILE_ID), "Description", NAME);
    named(
        &mut fx,
        &key(PROFILES, HOME_ID),
        "ProfileName",
        "Home Wi-Fi",
    );
    named(
        &mut fx,
        &key(SIGNATURES_UNMANAGED, SIGNATURE),
        "Description",
        NAME,
    );
    named(
        &mut fx,
        &key(SIGNATURES_MANAGED, "00FF"),
        "Description",
        "Corp",
    );
    named(&mut fx, &key(NRPT, RULE), "Comment", NAME);
    named(&mut fx, &key(NRPT_POLICY, RULE), "DisplayName", NAME);
    named(
        &mut fx,
        &key(NET_CLASS, "0007"),
        "DriverDesc",
        "Vendor Tunnelvision",
    );
    named(
        &mut fx,
        &key(NET_CLASS, "0001"),
        "DriverDesc",
        "Intel(R) Ethernet Connection",
    );
    named(
        &mut fx,
        &key(NET_CLASS, "0002"),
        "DriverDesc",
        "Vendor Virtual Adapter",
    );
    named(&mut fx, &key(NET_CLASS, "0002"), "ProviderName", NAME);
    // A word that is neither the app's nor its vendor's: not the app's adapter.
    named(
        &mut fx,
        &key(NET_CLASS, "0008"),
        "DriverDesc",
        "Tunnelvision Tunnel Bridge",
    );
    fx
}

/// §5.2 (1), plan test: each record named after the app is one report-only key row in the System
/// category, on the app's full name (`ExactFullName`) or its name as a token (`NameTokenExact`); a
/// note in every row; Windows' own and other networks are not listed; a vendor or a provider name
/// is not a match.
#[test]
fn the_apps_network_records_are_report_only_rows() {
    let found = World::new(networks()).network();
    let mut got = spots(&found);
    got.sort();
    let mut want = vec![
        key(PROFILES, PROFILE_ID),
        key(SIGNATURES_UNMANAGED, SIGNATURE),
        key(NRPT, RULE),
        key(NRPT_POLICY, RULE),
        key(NET_CLASS, "0007"),
    ];
    want.sort();
    assert_eq!(got, want);
    for c in &found {
        assert_eq!(c.action, Action::ReportOnly, "{c:#?}");
        assert_eq!(c.category, Category::System);
        assert!(matches!(c.target, Target::RegKey { .. }));
        assert!(says(c, "action", "report"));
        assert!(c.evidence.iter().all(|e| e.detail.get("note").is_some()));
        assert_ne!(post(c).0, Band::Safe);
        assert!(!post(c).1);
    }
    let profile = get(&found, &key(PROFILES, PROFILE_ID));
    assert!(
        has(profile, EvidenceKind::ExactFullName, Tier::B),
        "{profile:#?}"
    );
    let adapter = get(&found, &key(NET_CLASS, "0007"));
    assert!(
        has(adapter, EvidenceKind::NameTokenExact, Tier::C),
        "{adapter:#?}"
    );
}

/// Plan test: network rows are report-only; a rule set by policy says it is managed by policy.
#[test]
fn a_policy_rule_says_it_is_managed_by_policy() {
    let found = World::new(networks()).network();
    let policy = get(&found, &key(NRPT_POLICY, RULE));
    assert!(says(policy, MANAGED_KEY, MANAGED_VALUE), "{policy:#?}");
    let local = get(&found, &key(NRPT, RULE));
    assert!(
        local
            .evidence
            .iter()
            .all(|e| e.detail.get(MANAGED_KEY).is_none())
    );
}

/// §5.2 (2): a record inside another installed app's key is not listed.
#[test]
fn another_apps_record_is_absent_or_blocked() {
    let mut world = World::new(networks());
    world.other_apps =
        purge_scan::framework::OtherApps::new(vec![purge_scan::framework::OtherApp {
            name: OTHER.into(),
            keys: vec![key(PROFILES, PROFILE_ID)],
            ..Default::default()
        }]);
    let world = world.ready();
    let found = world.network();
    assert!(
        !spots(&found).contains(&key(PROFILES, PROFILE_ID)),
        "{:#?}",
        spots(&found)
    );
}

/// §5.2 (3), (6): the lists are never candidates; nothing is offered for removal.
#[test]
fn the_lists_are_never_candidates() {
    let world = World::new(networks());
    let found = world.network();
    for list in [
        PROFILES,
        SIGNATURES_MANAGED,
        SIGNATURES_UNMANAGED,
        NRPT,
        NRPT_POLICY,
        NET_CLASS,
    ] {
        assert!(!spots(&found).contains(&list.to_owned()), "{list}");
        let target = Target::RegKey { path: list.into() };
        assert!(
            purge_guard::containers::check(&target, &world.guard).is_some(),
            "{list}"
        );
    }
    assert!(found.iter().all(|c| c.action == Action::ReportOnly));
}

/// §5.2 (4), (5), (8): forced and external scans tick nothing; a per-user app's name on these machine
/// records is user-writable evidence, which Rule T keeps below Tier A.
#[test]
fn forced_external_and_rule_t() {
    let mut world = World::with(
        networks(),
        per_user_fingerprint(
            r"C:\Users\tester\AppData\Local\Programs\Tunnelvision",
            "tv.exe",
        ),
    );
    world.mode = ScanMode::Forced;
    let found = world.network();
    assert!(!found.is_empty());
    for c in &found {
        assert_eq!(scope_of(c), TargetScope::Machine);
        for e in c.evidence.iter().filter(|e| e.weight > 0) {
            assert_ne!(effective_tier(e, TargetScope::Machine), Tier::A);
        }
        for mode in [ScanMode::Forced, ScanMode::External] {
            let d = decision(c, mode, purge_model::BaselineTrust::Exact, true);
            assert_ne!(d.band, Band::Safe);
            assert!(!d.preselected);
        }
    }
}

/// §5.2 (9): hostile entry names and texts (`..`, separators, control characters, an overlong text, a
/// non-string value, an entry of the wrong shape) give nothing and no panic.
#[test]
fn hostile_entries_give_nothing() {
    let long = format!("{NAME} {}", "x".repeat(400));
    let mut fx = machine();
    for (list, entry) in [
        (PROFILES, ".."),
        (PROFILES, "0C1D2E3F-0000-4000-8000-0000000000C1"),
        (PROFILES, "{not-a-guid}"),
        (SIGNATURES_UNMANAGED, "XYZ"),
        (NRPT, " lead"),
        (NRPT, "bell\u{7}"),
        (NET_CLASS, "Properties"),
        (NET_CLASS, "7"),
    ] {
        named(&mut fx, &key(list, entry), "ProfileName", NAME);
        named(&mut fx, &key(list, entry), "Description", NAME);
        named(&mut fx, &key(list, entry), "Comment", NAME);
        named(&mut fx, &key(list, entry), "DriverDesc", NAME);
    }
    named(&mut fx, &key(PROFILES, PROFILE_ID), "ProfileName", &long);
    named(
        &mut fx,
        &key(PROFILES, HOME_ID),
        "ProfileName",
        &format!("{NAME}\u{7}"),
    );
    fx.set_value(
        &key(NET_CLASS, "0003"),
        "DriverDesc",
        purge_source::types::RegData::from_multi_sz(&[NAME]),
    );
    let found = World::new(fx).network();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}

/// A short or generic app name never matches by itself.
#[test]
fn a_short_name_matches_nothing() {
    let mut fp = fingerprint();
    fp.identity.names = vec!["VPN".into()];
    fp.identity.tokens = vec!["vpn".into()];
    fp.app.display_name = "VPN".into();
    let mut fx = machine();
    named(
        &mut fx,
        &key(NET_CLASS, "0007"),
        "DriverDesc",
        "Corp VPN Adapter",
    );
    named(
        &mut fx,
        &key(PROFILES, PROFILE_ID),
        "ProfileName",
        "Office VPN",
    );
    let found = World::with(fx, fp).network();
    assert!(found.is_empty(), "{:#?}", spots(&found));
}
