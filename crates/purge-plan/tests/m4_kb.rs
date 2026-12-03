//! M4-KB-MATCH, Fable review F4: a knowledge pack's delete-if-empty row through the planner.
//!
//! The plan empties a folder a pack names in `parent_if_empty`, so the container carries
//! `EmptyAfterPlan` (Tier A, weight 8: Safe on its own score). What holds an X-KB row back is the
//! policy's two caps after the score (`purge_policy::band`): X-KB is in `UNVALIDATED_SCANNERS` (I5),
//! and a pack row is a signature's (`Origin::Signature`, at most Likely). Each cap alone holds it,
//! and so does the merge of a validated scanner's container with the pack's row on the same target
//! (which `x_kb::settle` normally prevents by dropping the pack's row). The same container of a
//! validated scanner alone is Safe and ticked, so the caps are what this test sees.

use purge_guard::canon::GuardEnv;
use purge_guard::deny::DenyList;
use purge_model::{
    Action, AppRef, Band, Candidate, CandidateId, Category, Evidence, EvidenceKind, Facts, Harm,
    Origin, ProgramId, Reversibility, ScanMode, Scope, SourceTrust, Target, VerifyGone, View,
};
use purge_plan::decide::{DecideCtx, decide};
use purge_plan::empty_after::{Child, mark_pending};
use purge_policy::explain::{KB_PACK_KEY, KB_PACK_VERSION_KEY};

const SID: &str = GuardEnv::SAMPLE_SID;

/// The folder a pack names as delete-if-empty, and the only thing in it.
const PARENT: &str = r"C:\ProgramData\Alpha";
const CHILD: &str = r"C:\ProgramData\Alpha\data";
/// The same with Firefox's update root (`kb/packs/mozilla-firefox.json`).
const MOZ_ROOT: &str = r"C:\ProgramData\Mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38";
const MOZ_UPDATES: &str = r"C:\ProgramData\Mozilla-1de4eec8-1241-4177-a864-e594e8d1fb38\updates";

fn ev(kind: EvidenceKind, scope: Scope, source: &str) -> Evidence {
    Evidence::new(kind, scope, SourceTrust::AdminOnly, source).expect("scope fits the kind")
}

fn cand(id: &str, path: &str, scanner: &str, action: Action, category: Category) -> Candidate {
    Candidate {
        id: CandidateId(id.into()),
        target: Target::Path { path: path.into() },
        action,
        owner: AppRef {
            program_id: ProgramId::machine(View::K64, "Alpha_is1").expect("valid key name"),
            display_name: "Alpha".into(),
        },
        origin: Origin::Scanner,
        scanner: scanner.into(),
        category,
        evidence: Vec::new(),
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

/// A validated scanner's whole removal of `path`: Safe and ticked on its own.
fn owned(path: &str) -> Candidate {
    let mut c = cand(
        "child",
        path,
        "FS-INSTALLDIR",
        Action::Quarantine,
        Category::AppFiles,
    );
    c.evidence
        .push(ev(EvidenceKind::InsideInstallRoot, Scope::Path, "arp"));
    c
}

/// The pending marker of a container whose only child is the folder `child`.
fn marker(child: &str) -> Evidence {
    ev(EvidenceKind::VendorContainer, Scope::Path, "vendor")
        .with_detail(mark_pending(Facts::new(), [Child::Container(child)]))
}

/// The `KnowledgeRule` evidence X-KB gives a pack's row.
fn knowledge_rule() -> Evidence {
    let mut e = ev(EvidenceKind::KnowledgeRule, Scope::Path, "kb:t-pack");
    e.weight = e.weight.min(4);
    e.with_detail(
        Facts::new()
            .with(KB_PACK_KEY, "t-pack")
            .with(KB_PACK_VERSION_KEY, "1"),
    )
}

/// A delete-if-empty row on `path` from `scanner` with `origin`; with the pack's evidence when
/// `pack`, with the pending marker (only child `child`) when `pending`.
fn container(
    id: &str,
    path: &str,
    scanner: &str,
    origin: Origin,
    pack: bool,
    pending: Option<&str>,
) -> Candidate {
    let mut c = cand(
        id,
        path,
        scanner,
        Action::RemoveDirIfEmpty,
        Category::AppData,
    );
    c.origin = origin;
    if pack {
        c.evidence.push(knowledge_rule());
    }
    if let Some(child) = pending {
        c.evidence.push(marker(child));
    }
    c
}

fn deny() -> DenyList {
    DenyList::compile(&GuardEnv::sample())
}

/// Post mode, verify-gone passed: the mode in which a Safe item is ticked.
fn ctx(deny: &DenyList) -> DecideCtx<'_> {
    DecideCtx {
        user_sid: Some(SID),
        long_names_resolved: true,
        ..DecideCtx::new(deny, ScanMode::Post, VerifyGone::new(true, true, true))
    }
}

/// The decided candidate on `path`.
fn on<'c>(out: &'c [Candidate], path: &str) -> &'c Candidate {
    out.iter()
        .find(|c| matches!(&c.target, Target::Path { path: p } if p.eq_ignore_ascii_case(path)))
        .unwrap_or_else(|| panic!("no row on {path}: {out:#?}"))
}

fn emptied(c: &Candidate) -> bool {
    c.evidence
        .iter()
        .any(|e| e.kind == EvidenceKind::EmptyAfterPlan)
}

fn band_ticked(c: &Candidate) -> (Band, bool) {
    let d = c.decision.as_ref().expect("decided");
    (d.band, d.preselected)
}

/// Decides `rows` beside the Safe removal of `child`, and returns the row on `parent`, asserting the
/// plan empties it.
fn decided_parent(rows: Vec<Candidate>, parent: &str, child: &str) -> Candidate {
    let deny = deny();
    let mut input = vec![owned(child)];
    input.extend(rows);
    let out = decide(input, &ctx(&deny));
    assert_eq!(
        band_ticked(on(&out, child)),
        (Band::Safe, true),
        "the child must be a Safe, ticked item for the plan to empty the parent: {out:#?}"
    );
    let row = on(&out, parent).clone();
    assert!(emptied(&row), "the plan empties {parent}: {row:#?}");
    row
}

#[test]
fn a_pack_container_the_plan_empties_is_likely_and_unticked() {
    for (parent, child, name) in [(PARENT, CHILD, "data"), (MOZ_ROOT, MOZ_UPDATES, "updates")] {
        // The control: a validated scanner's container alone is Safe and ticked once emptied.
        let control = decided_parent(
            vec![container(
                "parent",
                parent,
                "FS-VENDORPARENT",
                Origin::Scanner,
                false,
                Some(name),
            )],
            parent,
            child,
        );
        assert_eq!(band_ticked(&control), (Band::Safe, true), "{control:#?}");

        // X-KB's row as the pack makes it (Signature, KnowledgeRule), with a marker of its own.
        let pack_row = decided_parent(
            vec![container(
                "parent",
                parent,
                "X-KB",
                Origin::Signature,
                true,
                Some(name),
            )],
            parent,
            child,
        );
        assert_eq!(
            band_ticked(&pack_row),
            (Band::Likely, false),
            "{pack_row:#?}"
        );

        // Each cap alone: the unvalidated scanner with a scanner's origin, and the signature's origin
        // of a validated scanner.
        for (scanner, origin) in [
            ("X-KB", Origin::Scanner),
            (" x-kb ", Origin::Scanner),
            ("FS-VENDORPARENT", Origin::Signature),
        ] {
            let row = decided_parent(
                vec![container(
                    "parent",
                    parent,
                    scanner,
                    origin,
                    true,
                    Some(name),
                )],
                parent,
                child,
            );
            assert_eq!(
                band_ticked(&row),
                (Band::Likely, false),
                "{scanner} {origin:?}: {row:#?}"
            );
        }

        // The pack's row merged with a validated scanner's container on the same target, in both
        // orders: the merged origin is the signature's, so the container is held back too (errs
        // safe; `x_kb::settle` drops the pack's row before this can happen).
        let validated = container(
            "parent",
            parent,
            "FS-VENDORPARENT",
            Origin::Scanner,
            false,
            Some(name),
        );
        let pack = container("parent-kb", parent, "X-KB", Origin::Signature, true, None);
        for rows in [
            vec![validated.clone(), pack.clone()],
            vec![pack.clone(), validated.clone()],
        ] {
            let row = decided_parent(rows, parent, child);
            assert_eq!(row.origin, Origin::Signature, "{row:#?}");
            assert_eq!(band_ticked(&row), (Band::Likely, false), "{row:#?}");
        }
    }
}
