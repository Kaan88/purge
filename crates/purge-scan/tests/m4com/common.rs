//! The common test list of docs/M4_PLAN.md §5.2 for CLS-AUTOPLAY, COM-MEDIA and COM-SHELLEX's M4
//! places. Items (3), (4) and (7) also hold for every candidate of every test (`World::check`).

use purge_guard::deny::{self, Exemptions};
use purge_model::{
    Action, AnchorKind, Band, BaselineTrust, Candidate, EvidenceKind, ScanMode, SourceTrust,
    Target, Tier,
};
use purge_policy::band::{TargetScope, effective_tier};
use purge_source::fixture::Fixture;

use crate::autoplay::{NAME, class_handler, progid_handler};
use crate::media::{filter, transform};
use crate::shellex::m4_places;
use crate::world::*;

/// A world with one item of every place the three read, all of them the app's.
fn full_fixture() -> Fixture {
    let mut fx = machine();
    // COM-SHELLEX's M4 places (registers the dangling `CLS_A`).
    m4_places(&mut fx);
    progid_handler(&mut fx, CV);
    class_handler(&mut fx, &user_cv());
    filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, CLS_A, CLS_A);
    transform(&mut fx, HKLM_CLASSES, CLS_A);
    fx
}

/// (1) The positive case of every place, with its evidence kinds.
#[test]
fn c1_every_place_offers_its_item_with_its_evidence() {
    let world = World::new(full_fixture());
    let found = world.everything();
    // AutoPlay: 2 handlers, 3 event values; DirectShow 1; Media Foundation 2; COM-SHELLEX 6.
    assert_eq!(
        found.len(),
        14,
        "{:#?}",
        found.iter().map(spot).collect::<Vec<_>>()
    );
    for c in &found {
        assert!(has_kind(c, EvidenceKind::ChainedRef), "{c:#?}");
        assert!(c.blockers.is_empty(), "{c:#?}");
    }
    for c in found.iter().filter(|c| c.scanner == "COM-MEDIA") {
        assert!(has(c, EvidenceKind::ComKeyOwnership, Tier::A), "{c:#?}");
        assert!(has(c, EvidenceKind::DanglingRef, Tier::A), "{c:#?}");
    }
}

/// (2) Another installed program owns or references the item: Blocked, or not offered at all.
#[test]
fn c2_another_programs_item_is_blocked_or_absent() {
    for (kind, anchor) in [(AnchorKind::Clsid, CLS_A), (AnchorKind::ProgId, PROGID)] {
        let world = World::new(full_fixture()).claimed(kind, anchor);
        let found = world.everything();
        assert!(!found.is_empty());
        for c in &found {
            let by_it = match kind {
                AnchorKind::Clsid => c.evidence.iter().any(|e| {
                    e.detail
                        .get("anchor")
                        .is_some_and(|a| a.contains(&CLS_A[1..37]))
                        || e.detail.get("clsid").is_some_and(|a| a == CLS_A)
                }),
                _ => c
                    .evidence
                    .iter()
                    .any(|e| e.detail.get("anchor").is_some_and(|a| a == PROGID)),
            };
            if by_it {
                assert!(is_blocked(c), "{kind:?}: {c:#?}");
                // A blocked handler takes no event entry with it.
                if let Target::RegValue { path, .. } = &c.target {
                    assert!(!path.contains("EventHandlers"), "{c:#?}");
                }
            }
        }
    }
}

/// (3) No list is ever a candidate, in a world where every list holds only the app's entries.
#[test]
fn c3_containers_are_never_candidates() {
    let world = World::new(full_fixture());
    let found = world.everything();
    for list in [
        format!(r"{CV}\Explorer\AutoplayHandlers\Handlers"),
        format!(r"{CV}\Explorer\AutoplayHandlers\EventHandlers"),
        event(CV, "PlayMusicFilesOnArrival"),
        format!(r"{}\Explorer\AutoplayHandlers\EventHandlers", user_cv()),
        format!(r"{HKLM_CLASSES}\CLSID\{CAT_FILTERS}\Instance"),
        format!(r"{HKLM_CLASSES}\CLSID\{CAT_FILTERS}"),
        transforms(HKLM_CLASSES),
        format!(r"{}\Categories", transforms(HKLM_CLASSES)),
        format!(r"{}\Categories\{MF_DECODERS}", transforms(HKLM_CLASSES)),
        format!(r"{CV}\PropertySystem\PropertyHandlers"),
        format!(r"{CV}\Explorer\SyncRootManager"),
        format!(r"{CV}\Explorer\Desktop\NameSpace"),
        format!(r"{}\Explorer\MyComputer\NameSpace", user_cv()),
    ] {
        assert_absent(&found, &list);
        let key = Target::RegKey { path: list.clone() };
        assert!(
            purge_guard::containers::check(&key, &world.guard).is_some()
                || deny::check(&key, &world.guard, &Exemptions::default()).is_some()
                || list.ends_with(CAT_FILTERS),
            "{list} is neither a container nor deny-listed"
        );
    }
}

/// (4) Forced mode: the scan runs without an observed uninstall; nothing is Safe or ticked.
#[test]
fn c4_forced_mode_ticks_nothing() {
    let mut world = World::new(full_fixture());
    world.mode = ScanMode::Forced;
    world.verify_gone = None;
    let found = world.everything();
    assert!(!found.is_empty());
    for c in &found {
        let (band, ticked) = decide_in(c, ScanMode::Forced, BaselineTrust::Exact);
        assert_ne!(band, Band::Safe, "{c:#?}");
        assert!(!ticked, "{c:#?}");
    }
}

/// (5) External mode with user-writable evidence only (a per-user app): never Safe.
#[test]
fn c5_external_mode_with_user_writable_evidence_is_not_safe() {
    let mut fx = machine();
    progid_handler(&mut fx, &user_cv());
    let world = World::with(fx, per_user_fingerprint());
    let found = world.autoplay();
    assert!(!found.is_empty());
    for c in &found {
        assert!(
            c.evidence
                .iter()
                .filter(|e| e.weight > 0)
                .all(|e| e.trust == SourceTrust::UserWritable),
            "{c:#?}"
        );
        let (band, ticked) = decide_in(c, ScanMode::External, BaselineTrust::Exact);
        assert_ne!(band, Band::Safe);
        assert!(!ticked);
    }
}

/// (6) A deny-listed neighbour is not offered: the `AutoplayHandlers` key and the three namespaces
/// are deny-listed ([E+A] `reg.explorer`) and hold the app's references here; a system account's
/// hive is never read. Everything offered for deletion passes the deny-list.
#[test]
fn c6_deny_listed_neighbours_are_not_offered() {
    let mut fx = full_fixture();
    let autoplay = format!(r"{CV}\Explorer\AutoplayHandlers");
    named(&mut fx, &autoplay, "InvokeProgID", PROGID);
    named(&mut fx, &autoplay, "CLSID", CLS_A);
    sz(&mut fx, &format!(r"{CV}\Explorer\Desktop\NameSpace"), CLS_A);
    for sid in [".DEFAULT", "S-1-5-18"] {
        let cv = format!(r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion");
        progid_handler(&mut fx, &cv);
        fx.add_key(&format!(r"{cv}\Explorer\Desktop\NameSpace\{CLS_A}"));
    }
    let world = World::new(fx);
    let found = world.everything();
    assert!(
        !found
            .iter()
            .any(|c| spot(c).contains(".DEFAULT") || spot(c).contains("S-1-5-18")),
        "{found:#?}"
    );
    assert_absent(&found, &autoplay);
    for c in found.iter().filter(|c| c.action != Action::ReportOnly) {
        assert_eq!(
            deny::check(&c.target, &world.guard, &Exemptions::default()),
            None,
            "{c:#?}"
        );
    }
}

/// (7) Post mode with Tier A evidence: Likely and unticked (I5), with the `NewScanner` row mark.
#[test]
fn c7_tier_a_in_post_mode_is_likely_and_unticked() {
    let world = World::new(full_fixture());
    let found = world.everything();
    let tier_a: Vec<&Candidate> = found.iter().filter(|c| has_tier_a(c)).collect();
    assert!(tier_a.len() >= 10, "{tier_a:#?}");
    for c in tier_a {
        assert_eq!(post(c), (Band::Likely, false), "{c:#?}");
        assert!(purge_policy::band::is_new_scanner_item(c));
    }
}

/// (8) Rule T: a per-user app's ProgID and class named in the machine's AutoPlay handlers and
/// property handlers. The evidence rests on user-writable records, so on a machine target it is never
/// Tier A to the policy.
#[test]
fn c8_rule_t_on_machine_targets() {
    let mut fx = machine();
    progid_handler(&mut fx, CV);
    class(
        &mut fx,
        HKLM_CLASSES,
        CLS_A,
        r"C:\Users\tester\AppData\Local\Programs\App\a.dll",
    );
    sz(&mut fx, &crate::shellex::property_handler(CV), CLS_A);
    let world = World::with(fx, per_user_fingerprint());
    let mut found = world.autoplay();
    found.extend(world.shellex());
    assert!(found.len() >= 2, "{found:#?}");
    for c in &found {
        assert_eq!(scope_of(c), TargetScope::Machine, "{c:#?}");
        for e in c.evidence.iter().filter(|e| e.weight > 0) {
            assert_ne!(effective_tier(e, TargetScope::Machine), Tier::A, "{e:#?}");
        }
        assert_ne!(post(c).0, Band::Safe);
    }
}

/// (9) Hostile text: `..`, separators and control characters in names, overlong names, a GUID that is
/// no GUID, a sync root id with a control character: no candidate and no panic.
#[test]
fn c9_hostile_entries_give_nothing() {
    let long = "x".repeat(400);
    let mut fx = machine();
    dangling(&mut fx, CLS_A);
    for name in ["..", " lead", "bell\u{7}", long.as_str()] {
        let key = handler(CV, name);
        named(&mut fx, &key, "InvokeProgID", PROGID);
        named(&mut fx, &event(CV, "PlayMusicFilesOnArrival"), name, "");
        filter(&mut fx, HKLM_CLASSES, CAT_FILTERS, name, CLS_A);
    }
    // `App!<SID>!..` and `.. lead` are names Windows takes; a control character or an overlong
    // name is not.
    for name in ["bell\u{7}", long.as_str()] {
        named(
            &mut fx,
            &sync_root(&format!("App!{SID}!{name}")),
            "X",
            CLS_A,
        );
        sz(
            &mut fx,
            &format!(r"{CV}\PropertySystem\PropertyHandlers\.{name}"),
            CLS_A,
        );
    }
    // Ids that are no GUID: a category, a handler's `CLSID`, a transform.
    filter(&mut fx, HKLM_CLASSES, "{not-a-guid}", CLS_A, CLS_A);
    named(
        &mut fx,
        &handler(CV, "Broken"),
        "CLSID",
        "{A0A0A0A0-0000-4000-8000}",
    );
    fx.add_key(&format!(
        r"{}\Categories\not-a-guid\{CLS_A}",
        transforms(HKLM_CLASSES)
    ));
    // A ProgID with a separator in the anchors, named by a handler.
    let mut world = World::new(fx);
    world.fp.anchors.progids.push(r"..\Evil".into());
    let world = world.ready();
    let found = world.everything();
    for c in &found {
        let at = spot(c);
        assert!(
            !at.contains("..")
                && !at.contains('\u{7}')
                && !at.contains(&long)
                && !at.contains(" lead"),
            "{c:#?}"
        );
        assert!(
            !at.contains("not-a-guid") && !at.contains("Broken"),
            "{c:#?}"
        );
    }
    assert!(
        found
            .iter()
            .all(|c| c.action != Action::DeleteKey || !spot(c).ends_with(NAME))
    );
}
