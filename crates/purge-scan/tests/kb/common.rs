//! The common test list of a scanner (docs/M4_PLAN.md §5.2), for X-KB. Item 1 (the positive case with
//! its evidence) and item 7 (post mode: Likely, unticked) are in `rules.rs`
//! (`a_pack_that_applies_offers_its_leftovers_as_knowledge_rules`,
//! `no_pack_rule_is_safe_or_ticked_in_any_mode`).

use purge_guard::canon::GuardEnv;
use purge_guard::deny::{DenyList, Exemptions};
use purge_kb::{PackSet, ShippedPack};
use purge_model::{Band, EvidenceKind, ScanMode, SourceTrust, Target, VerifyGone};
use purge_scan::framework::OtherApp;

use crate::rules::{ALPHA, alpha, alpha_machine};
use crate::world::*;

/// Item 2: Another installed program owns the place: nothing at or inside its root is offered.
#[test]
fn another_programs_place_is_not_offered() {
    let world = World::new(alpha_machine().build(), alpha(), Some(packs(&[ALPHA])))
        .with_other_apps(vec![OtherApp {
            name: "Alpha Updater".into(),
            roots: vec![r"C:\ProgramData\Alpha".into()],
            ..OtherApp::default()
        }]);
    let found = world.x_kb();
    for c in &found {
        if let Target::Path { path } = &c.target {
            assert!(
                !purge_guard::prefix::is_same_or_inside(path, r"C:\ProgramData\Alpha"),
                "{c:#?}"
            );
        }
    }
    // The pack's other places are still offered.
    assert!(at(&found, &format!(r"{LOCAL}\Alpha\Cache")).is_some());
}

/// Item 3: A structural container is never a candidate: a pack that names one as a key does not load.
/// Item 6: A deny-listed place is never named: a pack that names one does not load either.
#[test]
fn a_pack_naming_a_container_or_a_denied_place_does_not_load() {
    for leftover in [
        r"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        r"HKLM\\SOFTWARE\\Mozilla",
        r"%APPDATA%\\Microsoft\\Protect",
        r"%USERPROFILE%\\.ssh",
    ] {
        let json = format!(
            r#"{{"id":"bad","version":1,"title":"Bad","match":[{{"program":"B","arp_name":"Bad*"}}],"leftovers":[{{"at":"{leftover}"}}],"max_weight":4}}"#
        );
        let files: &'static [ShippedPack] = Box::leak(Box::new([ShippedPack {
            file: "bad.json",
            json: Box::leak(json.into_boxed_str()),
        }]));
        assert!(PackSet::compiled(files).is_err(), "{leftover}");
    }
}

/// Item 6: On the Firefox machine nothing X-KB offers is refused by the deny list, and nothing at or
/// above the denied `HKLM\SOFTWARE\Mozilla` is offered.
#[test]
fn no_deny_listed_neighbour_is_offered() {
    let world = World::new(
        firefox_machine()
            .sz(r"HKLM\SOFTWARE\Mozilla\Firefox", "x", "y")
            .build(),
        firefox(),
        Some(shipped()),
    );
    let deny = DenyList::compile(&GuardEnv::sample());
    let found = world.x_kb();
    assert!(!found.is_empty());
    for c in &found {
        assert_eq!(
            deny.denying_rule(&c.target, &Exemptions::default()),
            None,
            "{c:#?}"
        );
        if let Target::RegKey { path } | Target::RegValue { path, .. } = &c.target {
            assert!(
                !purge_guard::prefix::is_same_or_inside(path, r"HKLM\SOFTWARE\Mozilla"),
                "{c:#?}"
            );
        }
    }
}

/// Item 4: Forced mode: nothing Safe, nothing ticked (the world runs forced, after an unverified
/// uninstall).
#[test]
fn forced_mode_ticks_nothing() {
    let mut world = World::new(alpha_machine().build(), alpha(), Some(packs(&[ALPHA])));
    world.mode = ScanMode::Forced;
    world.verify_gone = Some(VerifyGone::new(false, false, false));
    let found = world.x_kb();
    assert!(!found.is_empty());
    for c in &found {
        let (band, ticked) = decided(c, ScanMode::Forced, VerifyGone::new(false, false, false));
        assert_ne!(band, Band::Safe);
        assert!(!ticked);
    }
}

/// Item 5: External mode with user-writable evidence only (a per-user app): not Safe.
/// Item 8: Rule T: a per-user app's pack row on a machine-wide target rests on user-writable evidence
/// and is not Safe.
#[test]
fn a_per_user_apps_rows_rest_on_user_writable_evidence() {
    let world = World::new(
        alpha_machine().build(),
        per_user(alpha()),
        Some(packs(&[ALPHA])),
    );
    let found = world.x_kb();
    let machine_row = found
        .iter()
        .find(|c| matches!(&c.target, Target::RegValue { path, .. } if path == r"HKLM\SOFTWARE\Alpha"))
        .unwrap_or_else(|| panic!("{:#?}", spots(&found)));
    for c in &found {
        for e in c
            .evidence
            .iter()
            .filter(|e| e.kind == EvidenceKind::KnowledgeRule)
        {
            assert_eq!(e.trust, SourceTrust::UserWritable);
        }
        let (band, ticked) = decided(c, ScanMode::External, VerifyGone::new(true, true, true));
        assert_ne!(band, Band::Safe, "{c:#?}");
        assert!(!ticked);
    }
    assert_eq!(
        scope_of(machine_row),
        purge_policy::band::TargetScope::Machine
    );
    assert_ne!(band(machine_row), Band::Safe);
}

/// Item 9: Hostile text gives no candidate and no panic: harvested tokens that are no install hash, and
/// names under a wildcard that are a device name, end in a dot, or are longer than a segment may
/// be.
#[test]
fn hostile_text_gives_nothing() {
    let mut fp = alpha();
    fp.tokens = [
        "..\\..\\Windows",
        "CON",
        "0123456789ABCDEF\\..",
        &"F".repeat(300),
    ]
    .iter()
    .map(|t| purge_model::HarvestedToken {
        token: (*t).to_owned(),
        source: "arp:key".into(),
    })
    .collect();
    let world = World::new(alpha_machine().build(), fp, Some(packs(&[ALPHA])));
    let found = world.x_kb();
    assert!(
        found
            .iter()
            .all(|c| !matches!(&c.target, Target::Path { path } if path.contains(r"\updates\"))),
        "{:#?}",
        spots(&found)
    );

    const WILD: &str = r#"{"id":"wild","version":1,"title":"W","match":[{"program":"Alpha","arp_name":"Alpha (*)"}],
        "leftovers":[{"at":"%LOCALAPPDATA%\\Wild\\v*\\Cache"}],"max_weight":4}"#;
    let long = format!("v{}", "a".repeat(200));
    let fx = machine()
        .file(&format!(r"{LOCAL}\Wild\v1\Cache\x"), 1)
        .file(&format!(r"{LOCAL}\Wild\vCON\Cache\x"), 1)
        .file(&format!(r"{LOCAL}\Wild\{long}\Cache\x"), 1)
        .file(&format!(r"{LOCAL}\Wild\v2.\Cache\x"), 1)
        .file(&format!(r"{LOCAL}\Wild\x1\Cache\x"), 1)
        .build();
    let world = World::new(fx, alpha(), Some(packs(&[WILD])));
    let found = world.x_kb();
    let paths: Vec<String> = found
        .iter()
        .filter_map(|c| match &c.target {
            Target::Path { path } => Some(path.clone()),
            _ => None,
        })
        .collect();
    assert!(
        paths.contains(&format!(r"{LOCAL}\Wild\v1\Cache")),
        "{paths:#?}"
    );
    assert!(
        paths.iter().all(
            |p| p.eq_ignore_ascii_case(&format!(r"{LOCAL}\Wild\v1\Cache"))
                || p.eq_ignore_ascii_case(&format!(r"{LOCAL}\Wild\vCON\Cache"))
        ),
        "{paths:#?}"
    );
}
