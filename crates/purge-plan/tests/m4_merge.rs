//! M4-POLICY, Fable review S3: I5 through the whole planner (decide, merge, collapse, emit).
//!
//! Generated groups of candidates on a small tree of nested targets (a folder with files and a
//! subfolder, a key with a subkey and a value), each from a validated or an unvalidated scanner (spelled
//! with any case and blanks), with Tier A evidence and the odd blocker. The property: whatever the
//! unvalidated scanners add, the plan ticks nothing that the same input without them would not remove,
//! and no ticked item is listed under an unvalidated scanner. Covered on the way: merged groups, an
//! unvalidated child under a Safe validated parent, a parent from an unvalidated scanner, mixed
//! scanners in both orders.
//!
//! The generator is deterministic (no external crates), so a failure reproduces from the printed seed.

use purge_guard::canon::GuardEnv;
use purge_guard::deny::DenyList;
use purge_model::{
    Action, AppRef, Band, Blocker, Candidate, CandidateId, Category, Evidence, EvidenceKind, Harm,
    ManifestKind, Origin, ProgramId, Reversibility, ScanMode, Scope, SourceTrust, Target,
    VerifyGone, View,
};
use purge_plan::collapse::nests_in;
use purge_plan::decide::DecideCtx;
use purge_plan::emit::{Built, build};
use purge_policy::band::{UNVALIDATED_SCANNERS, is_unvalidated_scanner};

const SID: &str = GuardEnv::SAMPLE_SID;

const VALIDATED: [&str; 4] = ["FS-INSTALLDIR", "FS-APPDATA", "REG-SOFTWARE", "REF-ANY"];

const DIR: &str = r"C:\Program Files\Vendor\App";
const KEY: &str = r"HKLM\SOFTWARE\Vendor\App";

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).unwrap()
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())].clone()
    }
}

fn targets() -> Vec<Target> {
    let path = |p: &str| Target::Path { path: p.into() };
    vec![
        path(DIR),
        path(&format!(r"{DIR}\a.dll")),
        path(&format!(r"{DIR}\sub")),
        path(&format!(r"{DIR}\sub\b.dat")),
        Target::RegKey { path: KEY.into() },
        Target::RegKey {
            path: format!(r"{KEY}\Sub"),
        },
        Target::RegValue {
            path: KEY.into(),
            name: "InstallDir".into(),
        },
    ]
}

fn kinds_for(target: &Target) -> &'static [EvidenceKind] {
    match target {
        Target::Path { .. } => &[
            EvidenceKind::InsideInstallRoot,
            EvidenceKind::UninstallerArtifact,
            EvidenceKind::HarvestedToken,
            EvidenceKind::TimeWindow,
            EvidenceKind::ExactFullName,
        ],
        Target::RegKey { .. } => &[
            EvidenceKind::InstallerManifest(ManifestKind::Inno),
            EvidenceKind::ProvenOwnedSkeleton,
            EvidenceKind::AppNamedKeyWithRootRef,
            EvidenceKind::HarvestedToken,
            EvidenceKind::NameTokenExact,
        ],
        _ => &[
            EvidenceKind::InPreUninstallRefSnapshot,
            EvidenceKind::DanglingRef,
            EvidenceKind::PointsIntoInstallRoot,
        ],
    }
}

fn respell(rng: &mut Rng, id: &str) -> String {
    match rng.below(3) {
        0 => id.to_owned(),
        1 => id.to_ascii_lowercase(),
        _ => format!(" {id} "),
    }
}

fn candidate(rng: &mut Rng, n: usize, target: Target, scanner: String) -> Candidate {
    let scope = Scope::of(&target).unwrap();
    let (action, category) = match target {
        Target::Path { .. } => (Action::Quarantine, Category::AppFiles),
        Target::RegKey { .. } => (Action::DeleteKey, Category::Registration),
        _ => (Action::DeleteValue, Category::Registration),
    };
    let evidence = (0..=rng.below(3))
        .map(|i| {
            let kind = rng.pick(kinds_for(&target));
            Evidence::new(kind, scope, SourceTrust::AdminOnly, format!("s{i}"))
                .unwrap_or_else(|| panic!("{kind:?} {scope:?}"))
        })
        .collect();
    let mut blockers = Vec::new();
    if rng.chance(8) {
        blockers.push(rng.pick(&[
            Blocker::UserData,
            Blocker::InUse,
            Blocker::OtherProfile { user: "bob".into() },
        ]));
    }
    Candidate {
        id: CandidateId(format!("c{n}")),
        target,
        action,
        owner: AppRef {
            program_id: ProgramId::machine(View::K64, "App_is1").unwrap(),
            display_name: "App".into(),
        },
        origin: Origin::Scanner,
        scanner,
        category,
        evidence,
        blockers,
        harm: Harm::Low,
        reversibility: Reversibility::Full,
        children: Vec::new(),
        size_bytes: None,
        child_count: rng.chance(10).then(|| rng.pick(&[10, 60, 6_000])),
        path_kind: None,
        decision: None,
        item_fp: None,
        object_fp: None,
        display_name: None,
        owner_program: None,
    }
}

fn group(rng: &mut Rng) -> Vec<Candidate> {
    let targets = targets();
    let mut out = Vec::new();
    for n in 0..1 + rng.below(9) {
        let target = rng.pick(&targets);
        let scanner = if rng.chance(45) {
            let id = rng.pick(UNVALIDATED_SCANNERS);
            respell(rng, id)
        } else {
            rng.pick(&VALIDATED).to_owned()
        };
        out.push(candidate(rng, n, target, scanner));
    }
    out
}

/// The targets the plan's ticked items remove (an absorbed item goes with its parent).
fn removed(built: &Built) -> Vec<Target> {
    built
        .plan
        .items
        .iter()
        .filter(|i| i.preselected)
        .map(|i| i.target.clone())
        .collect()
}

/// Whether removing the targets `by` removes `target`: one of them, or inside one of them.
/// "Inside a ticked target" counts as removed, which holds only for whole-tree actions. The generator
/// makes only Quarantine, DeleteKey and DeleteValue; tighten this before it generates RemoveDirIfEmpty
/// (Fable review N-c).
fn covered(target: &Target, by: &[Target]) -> bool {
    by.iter().any(|p| p == target || nests_in(target, p))
}

#[test]
fn unvalidated_scanners_never_add_to_what_the_plan_removes() {
    let deny = DenyList::compile(&GuardEnv::sample());
    let mut lifted_tries = 0;
    for seed in [
        0x9E37_79B9_7F4A_7C15_u64,
        0x0123_4567_89AB_CDEF,
        0x4D34_2E32,
    ] {
        let mut rng = Rng(seed);
        for i in 0..1_500 {
            let mode = rng.pick(&[ScanMode::Post, ScanMode::External, ScanMode::Forced]);
            let ctx = DecideCtx {
                user_sid: Some(SID),
                long_names_resolved: true,
                ..DecideCtx::new(&deny, mode, VerifyGone::new(true, true, true))
            };
            let mut input = group(&mut rng);
            if rng.chance(50) {
                input.reverse();
            }
            let validated: Vec<Candidate> = input
                .iter()
                .filter(|c| !is_unvalidated_scanner(&c.scanner))
                .cloned()
                .collect();
            if validated.len() < input.len() {
                lifted_tries += 1;
            }
            let full = build("vendor-app", input.clone(), &ctx);
            let only = build("vendor-app", validated, &ctx);
            let at = || format!("seed {seed:#x} case {i} {mode:?}: {input:#?}");
            let (full_removed, only_removed) = (removed(&full), removed(&only));
            assert!(
                full_removed.iter().all(|t| covered(t, &only_removed)),
                "removes {:?} beyond {:?}: {}",
                full_removed,
                only_removed,
                at()
            );
            for c in &full.scan.items {
                let d = c.decision.as_ref().expect("decided");
                if d.preselected {
                    assert_eq!(d.band, Band::Safe, "{}", at());
                    assert!(!is_unvalidated_scanner(&c.scanner), "{}", at());
                    assert!(
                        !c.blockers
                            .iter()
                            .any(|b| matches!(b, Blocker::OtherProfile { .. })),
                        "{}",
                        at()
                    );
                }
            }
        }
    }
    assert!(
        lifted_tries > 1_000,
        "only {lifted_tries} inputs had an unvalidated scanner"
    );
}
