//! M5 band tests: trace evidence never lifts (docs/M5_PLAN.md §2.5, T5).
//!
//! `Traced` and `TracedCleared` are suggestions by their kind (`band::is_suggestion`), stamped with
//! `X-TRACE` or not, whatever tier or weight they are stored with: beside any Tier A evidence on any
//! target, in any mode and context, adding them never carries an item into Safe, never raises it
//! above Likely (a suggestion counts toward Likely: that is how a watched item is listed) and never
//! preselects an item that was not preselected.

use purge_model::{
    Action, AppRef, Band, BaselineTrust, Candidate, CandidateId, Category, Evidence, EvidenceKind,
    Facts, Harm, Origin, ProgramId, Reversibility, ScanMode, Scope, SourceTrust, TRACE_TIER_CAP,
    Target, Tier, VerifyGone, View,
};
use purge_policy::band::{
    PolicyCtx, TargetScope, decide, is_new_scanner_item, is_suggestion, new_scanner_note, rank,
};
use purge_policy::explain::{Note, SCANNER_KEY, note_line};

const ADMIN: SourceTrust = SourceTrust::AdminOnly;
const USER: SourceTrust = SourceTrust::UserWritable;
const TRACE_KINDS: [EvidenceKind; 2] = [EvidenceKind::Traced, EvidenceKind::TracedCleared];

fn targets() -> Vec<Target> {
    vec![
        Target::Path {
            path: r"C:\Program Files\Vendor\App\app.dll".into(),
        },
        Target::Path {
            path: r"C:\Users\Sam\AppData\Local\Vendor\App".into(),
        },
        Target::RegKey {
            path: r"HKLM\SOFTWARE\Vendor\App".into(),
        },
        Target::RegKey {
            path: r"HKU\S-1-5-21-1-2-3-1001\Software\Vendor\App".into(),
        },
        Target::RegValue {
            path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            name: "App".into(),
        },
        Target::Service {
            name: "AppSvc".into(),
        },
    ]
}

fn scope_of(target: &Target) -> Scope {
    match target {
        Target::Path { .. } => Scope::Path,
        Target::RegKey { .. } => Scope::Key,
        Target::RegValue { .. }
        | Target::RegValueChanged { .. }
        | Target::RegMultiSzSegment { .. } => Scope::Value,
        Target::AppxPackage { .. } => Scope::Package,
        Target::Service { .. } | Target::Task { .. } | Target::FirewallRule { .. } => Scope::Object,
    }
}

fn action_for(target: &Target) -> Action {
    match target {
        Target::Path { .. } => Action::Quarantine,
        Target::RegValue { .. } | Target::RegValueChanged { .. } => Action::DeleteValue,
        Target::RegMultiSzSegment { .. } => Action::EditSegment,
        Target::AppxPackage { .. } => Action::RemovePackage,
        Target::RegKey { .. }
        | Target::Service { .. }
        | Target::Task { .. }
        | Target::FirewallRule { .. } => Action::DeleteKey,
    }
}

fn cand(target: Target, evidence: Vec<Evidence>) -> Candidate {
    Candidate {
        id: CandidateId("c-1".into()),
        action: action_for(&target),
        category: match target {
            Target::Path { .. } => Category::AppFiles,
            _ => Category::Registration,
        },
        target,
        owner: AppRef {
            program_id: ProgramId::machine(View::K64, "App_is1").unwrap(),
            display_name: "App".into(),
        },
        origin: Origin::Scanner,
        scanner: "FS-INSTALLDIR".into(),
        evidence,
        blockers: Vec::new(),
        harm: Harm::Low,
        reversibility: Reversibility::Full,
        children: Vec::new(),
        size_bytes: None,
        child_count: None,
        path_kind: None,
        decision: None,
        item_fp: None,
        object_fp: None,
        display_name: None,
        owner_program: None,
    }
}

fn contexts() -> Vec<PolicyCtx> {
    let mut out = Vec::new();
    for mode in [ScanMode::Post, ScanMode::External, ScanMode::Forced] {
        for baseline_trust in [
            BaselineTrust::Exact,
            BaselineTrust::Merged,
            BaselineTrust::Local,
            BaselineTrust::None,
        ] {
            for target_scope in [TargetScope::Machine, TargetScope::PerUser] {
                out.push(PolicyCtx {
                    mode,
                    verify_gone: VerifyGone::new(true, true, true),
                    target_scope,
                    baseline_trust,
                });
            }
        }
    }
    out
}

/// Every way trace evidence may arrive: either kind, path or key scope, stamped or not, any stored
/// tier, any weight, either trust.
fn trace_variants() -> Vec<Evidence> {
    let mut out = Vec::new();
    for kind in TRACE_KINDS {
        for scope in [Scope::Path, Scope::Key] {
            for stamped in [false, true] {
                for tier in [Tier::A, Tier::B, Tier::C] {
                    for weight in [1, 5, 10, 20, 50] {
                        for trust in [ADMIN, USER] {
                            let mut e = Evidence::traced(kind, scope, trust, "trace", false)
                                .expect("a trace kind with a path or key scope");
                            e.tier = tier;
                            e.weight = weight;
                            if stamped {
                                e.detail = Facts::new().with(SCANNER_KEY, "X-TRACE");
                            }
                            out.push(e);
                        }
                    }
                }
            }
        }
    }
    out
}

/// The cap this file relies on: trace evidence is never Tier A in this version.
#[test]
fn the_trace_cap_is_below_tier_a() {
    assert_ne!(TRACE_TIER_CAP, Tier::A);
}

#[test]
fn trace_evidence_is_a_suggestion_however_it_is_stored() {
    for e in trace_variants() {
        assert!(is_suggestion(&e), "{e:?}");
    }
}

/// The review's case: chained-reference Tier A evidence of weight 5 is not enough for Safe; trace
/// evidence of weight 10 beside it must not make it so.
#[test]
fn tier_a_five_with_trace_ten_is_not_safe() {
    let target = Target::RegValue {
        path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
        name: "App".into(),
    };
    let ctx = PolicyCtx {
        mode: ScanMode::Post,
        verify_gone: VerifyGone::new(true, true, true),
        target_scope: TargetScope::Machine,
        baseline_trust: BaselineTrust::Exact,
    };
    let tier_a = EvidenceKind::ALL
        .into_iter()
        .filter(|k| k.default_tier() == Tier::A && k.scope().contains(Scope::Value))
        .map(|k| {
            let mut e = Evidence::new(k, Scope::Value, ADMIN, "base").unwrap();
            e.weight = 5;
            e
        })
        .next()
        .expect("a Tier A kind of value scope");
    let base = decide(&cand(target.clone(), vec![tier_a.clone()]), &ctx);
    let mut traced =
        Evidence::traced(EvidenceKind::Traced, Scope::Key, ADMIN, "trace", false).unwrap();
    traced.weight = 10;
    let with = decide(&cand(target, vec![tier_a, traced]), &ctx);
    assert!(
        with.band != Band::Safe && !with.preselected,
        "{with:?} (without the trace: {base:?})"
    );
    assert!(
        with.explanation
            .contains(note_line(Note::TraceNotValidated))
    );
    assert!(
        !with
            .explanation
            .contains(note_line(Note::ScannerNotValidated))
    );
}

#[test]
fn wholly_unvalidated_row_recognizes_unstamped_trace_evidence() {
    let target = targets().remove(0);
    for kind in TRACE_KINDS {
        let trace = Evidence::traced(kind, Scope::Path, ADMIN, "trace", false).unwrap();
        let mut candidate = cand(target.clone(), vec![trace.clone()]);
        assert!(is_new_scanner_item(&candidate));
        assert_eq!(new_scanner_note(&candidate), Some(Note::TraceNotValidated));

        let ordinary =
            Evidence::new(EvidenceKind::InsideInstallRoot, Scope::Path, ADMIN, "root").unwrap();
        candidate.evidence.push(ordinary.clone());
        assert!(!is_new_scanner_item(&candidate));

        candidate.evidence[1] = ordinary.with_detail(Facts::new().with(SCANNER_KEY, "FS-TEMP"));
        assert!(is_new_scanner_item(&candidate));
        assert_eq!(
            new_scanner_note(&candidate),
            Some(Note::ScannerNotValidated)
        );
    }
}

/// T5 for every Tier A kind on every target it may speak about, in every mode and context: never
/// Safe or ticked by the trace's word, at most Likely beside what the Tier A evidence gives.
#[test]
fn trace_evidence_never_raises_a_band_or_a_tick() {
    let traces = trace_variants();
    let ctxs = contexts();
    let mut cases = 0usize;
    let mut safe_bases = 0usize;
    for target in targets() {
        let scope = scope_of(&target);
        for kind in EvidenceKind::ALL {
            if kind.default_tier() != Tier::A || !kind.scope().contains(scope) {
                continue;
            }
            for weight in [1, 5, 9, 10] {
                let Some(mut a) = Evidence::new(kind, scope, ADMIN, "base") else {
                    continue;
                };
                a.weight = weight;
                let base = cand(target.clone(), vec![a.clone()]);
                for ctx in &ctxs {
                    let before = decide(&base, ctx);
                    if before.band == Band::Safe {
                        safe_bases += 1;
                    }
                    for t in &traces {
                        let with = cand(target.clone(), vec![a.clone(), t.clone()]);
                        let after = decide(&with, ctx);
                        let likely_at_most = if rank(before.band) >= rank(Band::Likely) {
                            before.band
                        } else {
                            Band::Likely
                        };
                        assert!(
                            rank(after.band) <= rank(likely_at_most),
                            "{t:?} raised {:?} to {:?} for {kind:?} ({weight}) on {target:?} in {ctx:?}",
                            before.band,
                            after.band
                        );
                        assert!(
                            !after.preselected || before.preselected,
                            "{t:?} ticked {kind:?} ({weight}) on {target:?} in {ctx:?}"
                        );
                        cases += 1;
                    }
                }
            }
        }
    }
    assert!(cases > 10_000, "only {cases} cases");
    assert!(
        safe_bases > 0,
        "no base case was Safe: the test proves little"
    );
}
