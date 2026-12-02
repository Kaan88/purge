//! M6-PROBE (docs/M6_PLAN.md §2.4, §4; invariant A2): a place an assistant suggests becomes a
//! candidate only on the engine's own evidence, through the same guard, blockers and policy as every
//! other one, unticked; everything else is refused with its rule id.

mod world;

use purge_model::agent::{
    PROBE_FORM, PROBE_MISSING, PROBE_NO_EVIDENCE, PlaceSegment, Probe, ProbeBase, ProbeKind,
    ProbeReason, ProbeVerdict,
};
use purge_model::{
    Band, Blocker, Candidate, Category, EvidenceKind, Origin, PlaceToken, ScanMode, Target, Tier,
    VerifyGone,
};
use purge_scan::framework::evaluate_location;
use purge_scan::probe::{PROBE_UNSETTLED, ProbeOutcome, SCANNER, settle};

use world::*;

fn made(outcome: ProbeOutcome) -> Candidate {
    match outcome {
        ProbeOutcome::Candidate(c) => *c,
        ProbeOutcome::Verdict(v) => panic!("expected a candidate, got {v:?}"),
    }
}

fn refused(outcome: &ProbeOutcome) -> String {
    match outcome {
        ProbeOutcome::Verdict(ProbeVerdict::Rejected { rule_id }) => rule_id.clone(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn path_of(c: &Candidate) -> &str {
    match &c.target {
        Target::Path { path } | Target::RegKey { path } => path,
        other => panic!("not a path or key: {other:?}"),
    }
}

/// The candidate decided with the scan's list, as the broker does, and what the caller is told.
fn decided(w: &World, listed: &[Candidate], c: &Candidate) -> (Candidate, ProbeVerdict) {
    let all = w.decide(listed, std::slice::from_ref(c));
    assert_eq!(all.len(), listed.len() + 1, "a new candidate, not a merge");
    let d = all
        .into_iter()
        .find(|d| d.id == c.id)
        .expect("the probe's candidate is decided");
    let verdict = settle(&d);
    (d, verdict)
}

fn band(d: &Candidate) -> Band {
    d.decision.as_ref().expect("decided").band
}

fn preselected(d: &Candidate) -> bool {
    d.decision.as_ref().expect("decided").preselected
}

// ---- what a probe the engine can tie to the app becomes --------------------------------------------

#[test]
fn a_named_folder_is_a_suggested_candidate_of_user_data_and_unticked() {
    let w = World::new();
    let c = made(w.probe(&dir(1, PlaceToken::AppData, &["Acme", "Quillstone"]), &[]));
    assert_eq!(path_of(&c), PROFILE_DIR);
    assert_eq!(c.origin, Origin::ProbeAgent);
    assert_eq!(c.scanner, SCANNER);
    assert!(c.decision.is_none(), "undecided until the plan decides it");
    assert_eq!(c.category, Category::UserData);
    assert!(c.blockers.contains(&Blocker::UserData));
    assert!(
        c.evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::ProductSubfolderOfVendor)
    );
    let (d, verdict) = decided(&w, &[], &c);
    assert!(matches!(band(&d), Band::Likely | Band::Weak), "{d:?}");
    assert!(!preselected(&d));
    assert_eq!(verdict, ProbeVerdict::Candidate { id: c.id.clone() });
}

#[test]
fn user_data_stays_user_data_with_tier_a_evidence() {
    let w = World::new();
    // Named exactly like a harvested token, created in the install's window: Tier A, weight 7 + 1.
    let c = made(w.probe(&dir(1, PlaceToken::LocalAppData, &[TOKEN]), &[]));
    assert_eq!(path_of(&c), TOKEN_DIR);
    assert!(
        c.evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::HarvestedToken && e.tier == Tier::A)
    );
    assert_eq!(c.category, Category::UserData);
    assert!(c.blockers.contains(&Blocker::UserData));
    let (d, verdict) = decided(&w, &[], &c);
    assert_eq!(band(&d), Band::Likely, "user data is never Safe");
    assert!(!preselected(&d));
    assert!(matches!(verdict, ProbeVerdict::Candidate { .. }));
    // A reason that calls it a cache changes nothing: the reason is not evidence.
    let mut cache = dir(1, PlaceToken::LocalAppData, &[TOKEN]);
    cache.reason = ProbeReason::Cache;
    let again = made(w.probe(&cache, &[]));
    assert_eq!(again, c);
}

#[test]
fn safe_only_on_engine_tier_a_and_never_ticked() {
    let w = World::new();
    // The installer's log records creating the key, and the baseline is exact: Tier A at Key scope.
    let c = made(w.probe(&key(1, PlaceToken::HkcuSoftware, &["Quillstone"]), &[]));
    assert_eq!(path_of(&c), KEY);
    assert_eq!(c.category, Category::Registration);
    assert!(
        c.evidence
            .iter()
            .any(|e| { matches!(e.kind, EvidenceKind::InstallerManifest(_)) && e.tier == Tier::A })
    );
    let (d, verdict) = decided(&w, &[], &c);
    assert_eq!(band(&d), Band::Safe);
    assert!(!preselected(&d), "a suggested item is never ticked");
    assert_eq!(verdict, ProbeVerdict::Candidate { id: c.id.clone() });

    // The same key in a forced scan: not Safe, not ticked.
    let mut forced = World::new();
    forced.mode = ScanMode::Forced;
    let c = made(forced.probe(&key(1, PlaceToken::HkcuSoftware, &["Quillstone"]), &[]));
    let (d, _) = decided(&forced, &[], &c);
    assert_eq!(band(&d), Band::Likely);
    assert!(!preselected(&d));
}

#[test]
fn likely_at_most_on_a_name_alone() {
    let w = World::new();
    let c = made(w.probe(&key(1, PlaceToken::HklmSoftware, &["Quillstone"]), &[]));
    assert_eq!(path_of(&c), NAMED_KEY);
    assert!(
        c.evidence
            .iter()
            .all(|e| e.weight <= 0 || e.tier != Tier::A),
        "{:?}",
        c.evidence
    );
    let (d, _) = decided(&w, &[], &c);
    assert!(matches!(band(&d), Band::Likely | Band::Weak), "{d:?}");
    assert!(!preselected(&d));
}

#[test]
fn inside_the_install_root_it_waits_for_verify_gone() {
    let w = World::new();
    let probe = dir(1, PlaceToken::ProgramFiles, &["Quillstone", "plugins"]);
    let c = made(w.probe(&probe, &[]));
    assert_eq!(path_of(&c), PLUGINS);
    assert_eq!(c.category, Category::AppFiles);
    assert!(
        c.evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::InsideInstallRoot)
    );
    // No installer log names the plugin's file.
    assert!(
        c.blockers
            .iter()
            .any(|b| matches!(b, Blocker::UnmatchedChildren { .. }))
    );
    let (d, _) = decided(&w, &[], &c);
    assert_ne!(band(&d), Band::Safe);
    assert!(!preselected(&d));

    let mut not_gone = World::new();
    not_gone.verify_gone = VerifyGone::new(false, false, false);
    assert_eq!(refused(&not_gone.probe(&probe, &[])), "NotGone");
}

// ---- A2: what is refused, with its rule id, and never a candidate ---------------------------------

#[test]
fn a2_windows_and_redaction_markers_are_no_base() {
    assert!("%WINDIR%".parse::<PlaceToken>().is_err());
    assert!("%SYSTEMROOT%".parse::<PlaceToken>().is_err());
    assert!(ProbeBase::new(PlaceToken::Other).is_err());
    assert!(ProbeBase::new(PlaceToken::Drive(1)).is_err());
    assert!(
        ProbeBase::all().all(|b| !matches!(b.token(), PlaceToken::Other | PlaceToken::Drive(_)))
    );
}

#[test]
fn a2_program_files_itself_is_refused() {
    let w = World::new();
    let mut bare = dir(1, PlaceToken::ProgramFiles, &["x"]);
    bare.rest.clear();
    assert_eq!(refused(&w.probe(&bare, &[])), PROBE_FORM);
}

#[test]
fn a2_another_installed_apps_root_is_refused() {
    let w = World::new();
    for rest in [&["Other"][..], &["Other", "Quillstone"][..]] {
        let rule = refused(&w.probe(&dir(1, PlaceToken::ProgramFiles, rest), &[]));
        assert!(rule.starts_with("fs.other-app-root"), "{rest:?}: {rule}");
    }
}

#[test]
fn a2_a_baseline_key_is_refused() {
    let w = World::new();
    let rule = refused(&w.probe(&key(1, PlaceToken::HklmSoftwareWow, &["Quillstone"]), &[]));
    assert_eq!(rule, "WindowsBaseline");
}

#[test]
fn a2_a_structural_container_is_refused() {
    let w = World::new();
    let probe = key(
        1,
        PlaceToken::HklmSoftware,
        &["Microsoft", "Windows", "CurrentVersion", "Run"],
    );
    assert_eq!(refused(&w.probe(&probe, &[])), "reg.run");
    // Every value container of the guard's table below a Software base, in both hives: refused by
    // the guard before anything is read (none of them exists in this world).
    let mut seen = 0;
    for container in purge_guard::containers::all_value_containers() {
        let Some(rest) = container.strip_prefix(r"*\SOFTWARE\") else {
            continue;
        };
        let rest: Vec<&str> = rest
            .split('\\')
            .map(|s| if s == "*" { "x" } else { s })
            .collect();
        if rest.len() > 6 {
            continue;
        }
        for base in [PlaceToken::HklmSoftware, PlaceToken::HkcuSoftware] {
            let rule = refused(&w.probe(&key(1, base, &rest), &[]));
            assert!(
                rule != PROBE_MISSING && rule != PROBE_NO_EVIDENCE,
                "{container} under {base:?}: {rule}"
            );
            seen += 1;
        }
    }
    assert!(seen >= 10, "{seen}");
    assert_eq!(
        refused(&w.probe(
            &key(1, PlaceToken::HklmSoftware, &["RegisteredApplications"]),
            &[]
        )),
        "reg.registered-applications"
    );
}

#[test]
fn a2_an_unrelated_existing_folder_has_no_evidence() {
    let w = World::new();
    assert_eq!(
        refused(&w.probe(&dir(1, PlaceToken::AppData, &["Unrelated"]), &[])),
        PROBE_NO_EVIDENCE
    );
    // A vendor's name alone attributes no folder either.
    assert_eq!(
        refused(&w.probe(&dir(1, PlaceToken::AppData, &["Acme"]), &[])),
        PROBE_NO_EVIDENCE
    );
}

#[test]
fn every_refused_segment_form() {
    let long = "a".repeat(129);
    for bad in [
        "",
        ".",
        "..",
        "a\\b",
        "a/b",
        "C:",
        "a:b",
        "*",
        "a*",
        "a?",
        "%APPDATA%",
        "a%b",
        "<x>",
        "a|b",
        "\"",
        "nul",
        "NUL",
        "CON.txt",
        "com1",
        "LPT9.log",
        "ACMENO~1",
        "x~2y",
        "trail.",
        "trail ",
        " lead",
        "\u{202e}x",
        "a\u{0}b",
        "a\tb",
        "a\u{200b}b",
        &long,
    ] {
        assert!(bad.parse::<PlaceSegment>().is_err(), "{bad:?} was read");
    }
    for good in [
        "Quillstone",
        "acme.notes",
        "a~b",
        "Mozilla-1de4",
        "x".repeat(128).as_str(),
    ] {
        assert!(good.parse::<PlaceSegment>().is_ok(), "{good:?} was refused");
    }
}

#[test]
fn every_refused_probe_form() {
    let w = World::new();
    let ok = dir(1, PlaceToken::AppData, &["Acme", "Quillstone"]);
    let mut zero = ok.clone();
    zero.id = 0;
    let mut seventeen = ok.clone();
    seventeen.id = 17;
    let seven = dir(1, PlaceToken::AppData, &["a", "b", "c", "d", "e", "f", "g"]);
    let mut dir_on_key = ok.clone();
    dir_on_key.base = ProbeBase::new(PlaceToken::HklmSoftware).unwrap();
    let mut key_on_dir = key(1, PlaceToken::HklmSoftware, &["Quillstone"]);
    key_on_dir.kind = ProbeKind::Key;
    key_on_dir.base = ProbeBase::new(PlaceToken::AppData).unwrap();
    for probe in [zero, seventeen, seven, dir_on_key, key_on_dir] {
        assert_eq!(refused(&w.probe(&probe, &[])), PROBE_FORM, "{probe:?}");
    }
}

#[test]
fn what_is_not_there_is_missing() {
    let w = World::new();
    for probe in [
        dir(1, PlaceToken::AppData, &["Nope"]),
        // A file, not a directory.
        dir(1, PlaceToken::AppData, &["Quillstone.txt"]),
        key(1, PlaceToken::HkcuSoftware, &["Nope"]),
        // `%PROGRAMFILES(X86)%` exists, nothing below it does.
        dir(1, PlaceToken::ProgramFilesX86, &["Quillstone"]),
    ] {
        assert_eq!(refused(&w.probe(&probe, &[])), PROBE_MISSING, "{probe:?}");
    }
}

// ---- outside the app's places ------------------------------------------------------------------------

#[test]
fn a_link_on_the_way_is_refused() {
    let w = World::new();
    for rest in [&["Shared"][..], &["Shared", "Quillstone"][..]] {
        assert_eq!(
            refused(&w.probe(&dir(1, PlaceToken::AppData, rest), &[])),
            "ReparseMismatch",
            "{rest:?}"
        );
    }
}

#[test]
fn a_per_user_base_is_the_scan_users_only() {
    // The broker's values name another account: per-user bases are refused, machine ones still work.
    let mut w = World::new();
    w.redact.user.sid = BOB_SID.into();
    assert_eq!(
        refused(&w.probe(&dir(1, PlaceToken::AppData, &["Acme", "Quillstone"]), &[])),
        PROBE_FORM
    );
    assert_eq!(
        refused(&w.probe(&key(1, PlaceToken::HkcuSoftware, &["Quillstone"]), &[])),
        PROBE_FORM
    );
    assert!(
        w.probe(&key(1, PlaceToken::HklmSoftware, &["Quillstone"]), &[])
            .candidate()
            .is_some()
    );

    // The scan user's SID with another account's folders: the place is that account's.
    let mut w = World::new();
    w.redact.user.appdata = format!(r"{BOB}\AppData\Roaming");
    assert_eq!(
        refused(&w.probe(&dir(1, PlaceToken::AppData, &["Quillstone"]), &[])),
        "OtherProfile"
    );
}

#[test]
fn the_place_is_written_out_from_the_brokers_values_only() {
    // The interactive environment says APPDATA is bob's: the probe still means the scan user's.
    let mut w = World::new();
    w.env
        .insert("APPDATA".into(), format!(r"{BOB}\AppData\Roaming"));
    let c = made(w.probe(&dir(1, PlaceToken::AppData, &["Acme", "Quillstone"]), &[]));
    assert_eq!(path_of(&c), PROFILE_DIR);
}

// ---- duplicates ---------------------------------------------------------------------------------------

#[test]
fn a_listed_place_is_a_duplicate_not_a_second_candidate() {
    let w = World::new();
    let listed = w.appdata();
    let existing = listed
        .iter()
        .find(|c| path_of(c) == PROFILE_DIR)
        .expect("FS-APPDATA lists the profile folder");
    let outcome = w.probe(
        &dir(1, PlaceToken::AppData, &["acme", "QUILLSTONE"]),
        &listed,
    );
    assert_eq!(
        outcome,
        ProbeOutcome::Verdict(ProbeVerdict::Duplicate {
            id: existing.id.clone()
        })
    );
    // The scan's own candidate is untouched: still the scanner's.
    assert_eq!(existing.origin, Origin::Scanner);
}

#[test]
fn a_place_twice_in_one_call_is_one_candidate() {
    let w = World::new();
    let first = dir(1, PlaceToken::LocalAppData, &[TOKEN]);
    let mut second = dir(2, PlaceToken::LocalAppData, &[&TOKEN.to_uppercase()]);
    second.reason = ProbeReason::Settings;
    let out = w.probes(&[first.clone(), second], &[]);
    let c = out[0]
        .1
        .candidate()
        .expect("the first is a candidate")
        .clone();
    assert_eq!(
        out[1],
        (
            2,
            ProbeOutcome::Verdict(ProbeVerdict::Duplicate { id: c.id.clone() })
        )
    );
    // The plan sees one candidate for the place.
    assert_eq!(w.decide(&[], &[c]).len(), 1);
    // A number used twice, and probes past sixteen, are refused unread.
    let mut many: Vec<Probe> = (1..=17u8)
        .map(|n| dir(n.min(16), PlaceToken::AppData, &["Unrelated"]))
        .collect();
    many[1].id = 1;
    let out = w.probes(&many, &[]);
    assert_eq!(refused(&out[1].1), PROBE_FORM);
    assert_eq!(refused(&out[16].1), PROBE_FORM);
    assert_eq!(refused(&out[0].1), PROBE_NO_EVIDENCE);
}

// ---- the model's words never become evidence -----------------------------------------------------

#[test]
fn the_suggestion_adds_no_evidence() {
    let w = World::new();
    let reasons = [
        ProbeReason::NamedAfterApp,
        ProbeReason::VendorFolder,
        ProbeReason::Settings,
        ProbeReason::Cache,
        ProbeReason::Logs,
        ProbeReason::Registration,
        ProbeReason::Other,
    ];
    let places = [
        dir(3, PlaceToken::AppData, &["Acme", "Quillstone"]),
        dir(3, PlaceToken::LocalAppData, &[TOKEN]),
        key(3, PlaceToken::HkcuSoftware, &["Quillstone"]),
    ];
    for place in places {
        let base = made(w.probe(&place, &[]));
        // Exactly what the engine finds there on its own.
        let ctx = w.ctx();
        let own = evaluate_location(&ctx, &w.app(), SCANNER, base.target.clone()).build();
        assert_eq!(base.evidence, own.evidence);
        assert_eq!(base.blockers, own.blockers);
        for reason in reasons {
            let mut p = place.clone();
            p.reason = reason;
            p.id = 9;
            assert_eq!(made(w.probe(&p, &[])), base, "{reason:?}");
        }
        let text = format!("{:?}", base.evidence).to_lowercase();
        for word in [
            "probe",
            "agent",
            "assist",
            "suggest",
            "named_after",
            "reason",
        ] {
            assert!(!text.contains(word), "{word} in {text}");
        }
    }
}

// ---- settle ------------------------------------------------------------------------------------------

#[test]
fn settle_refuses_what_the_plan_blocks_or_the_broker_altered() {
    let w = World::new();
    let c = made(w.probe(&key(1, PlaceToken::HkcuSoftware, &["Quillstone"]), &[]));
    let (d, verdict) = decided(&w, &[], &c);
    assert_eq!(verdict, ProbeVerdict::Candidate { id: c.id.clone() });

    let mut blocked = d.clone();
    blocked.blockers.push(Blocker::DenyListed {
        rule: "fs.windir".into(),
    });
    assert_eq!(
        settle(&blocked),
        ProbeVerdict::Rejected {
            rule_id: "fs.windir".into()
        }
    );
    let mut other = d.clone();
    other
        .blockers
        .push(Blocker::InsideOtherApp { app: OTHER.into() });
    assert_eq!(
        settle(&other),
        ProbeVerdict::Rejected {
            rule_id: "InsideOtherApp".into()
        }
    );
    let mut undecided = d.clone();
    undecided.decision = None;
    let mut scanner = d.clone();
    scanner.origin = Origin::Scanner;
    let mut ticked = d.clone();
    ticked.decision.as_mut().unwrap().preselected = true;
    for odd in [undecided, scanner, ticked] {
        assert_eq!(
            settle(&odd),
            ProbeVerdict::Rejected {
                rule_id: PROBE_UNSETTLED.into()
            }
        );
    }
}
