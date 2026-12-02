//! M4 band tests: the rules of policy `m4.1` (docs/M4_PLAN.md §3.2, package M4-POLICY), one section per
//! safety invariant of M4_PLAN §5 this package owns.
//!
//! - **I5, unvalidated scanners** (`UNVALIDATED_SCANNERS`): for every listed scanner id and every mode, a
//!   Tier A candidate scoring 10 is Likely and not preselected; the same candidate from an M1 scanner is
//!   still Safe where it was (no regression).
//! - **I6, packs only suggest** (`EvidenceKind::KnowledgeRule`): a knowledge rule alone never reaches
//!   Safe; beside real Tier A evidence the band is what the Tier A evidence gives, no higher.
//! - **I7, other profiles** (`Blocker::OtherProfile`): Blocked in every mode. That `purge-plan` never
//!   emits it ticked is tested in `purge-plan/src/decide.rs` (`other_profile_is_never_emitted_into_a_plan`).
//! - **I4, forced mode**: a property test over generated candidates (any evidence mix, any scanner, any
//!   blocker, any context) finds none Safe and none preselected in a forced scan or without verify-gone.
//! - **I9, external mode**: a `UserWritable` Tier A set is never Safe.
//! - Across all modes: nothing is Safe or preselected without Tier A evidence that may support it.
//!
//! The generator is deterministic (no external crates), so a failure reproduces from the printed seed.

use purge_model::{
    Action, AppRef, Band, BaselineTrust, Blocker, Candidate, CandidateId, Category, Decision,
    Evidence, EvidenceKind, Facts, Harm, ManifestKind, Origin, ProgramId, Reversibility, ScanMode,
    Scope, SourceTrust, Target, Tier, VerifyGone, View,
};
use purge_policy::band::{
    POLICY_VERSION, PolicyCtx, TargetScope, UNVALIDATED_SCANNERS, decide, effective_tier,
    is_suggestion, is_unvalidated_scanner, rank,
};
use purge_policy::explain::{Note, SCANNER_KEY, note_line};

const ADMIN: SourceTrust = SourceTrust::AdminOnly;
const USER: SourceTrust = SourceTrust::UserWritable;
const KR: EvidenceKind = EvidenceKind::KnowledgeRule;

const MODES: [ScanMode; 3] = [ScanMode::Post, ScanMode::External, ScanMode::Forced];
const TRUSTS: [BaselineTrust; 4] = [
    BaselineTrust::Exact,
    BaselineTrust::Merged,
    BaselineTrust::Local,
    BaselineTrust::None,
];

/// The scanner ids M4 adds, in the catalog order of docs/M4_PLAN.md §3.3.
const M4_SCANNERS: [&str; 19] = [
    "REG-EXEKEYED",
    "REG-NOTIFY",
    "REG-ACTIVESETUP",
    "REG-NMH",
    "REG-OFFICEADDIN",
    "REG-BROWSEREXT",
    "CLS-AUTOPLAY",
    "COM-MEDIA",
    "FS-PREFETCH",
    "FS-TEMP",
    "FS-DOTFILES",
    "FS-DANGLINGLINKS",
    "FS-INSTALLERICONS",
    "SYS-DEFENDER",
    "SYS-NETWORK",
    "X-SQUIRREL",
    "X-CLICKONCE",
    "X-KB",
    "X-SYSTIDY",
];

/// Scanners of M1a and M1b (crates/purge-scan/src/catalog.rs), validated by their corpus gates.
const M1_SCANNERS: [&str; 8] = [
    "FS-INSTALLDIR",
    "FS-APPDATA",
    "REG-SOFTWARE",
    "REG-UNINSTALL",
    "CLS-PROGID",
    "COM-CLASS",
    "SYS-SERVICE",
    "REG-PRIVACY",
];

const PF_DIR: &str = r"C:\Program Files\Vendor\App";
const HKLM_KEY: &str = r"HKLM\SOFTWARE\Vendor\App";
const HKU_KEY: &str = r"HKU\S-1-5-21-1-2-3-1001\Software\Vendor\App";
const NEW_SCANNER_LINE: &str = "Not ticked: this kind of leftover is new in this version";

// ---------------------------------------------------------------------------------------------------
// Builders

fn path(p: &str) -> Target {
    Target::Path { path: p.into() }
}
fn key(p: &str) -> Target {
    Target::RegKey { path: p.into() }
}
fn value(p: &str, name: &str) -> Target {
    Target::RegValue {
        path: p.into(),
        name: name.into(),
    }
}

fn ev(kind: EvidenceKind, scope: Scope, trust: SourceTrust, source: &str) -> Evidence {
    Evidence::new(kind, scope, trust, source)
        .unwrap_or_else(|| panic!("{kind:?} cannot have scope {scope:?}"))
}

/// The action that fits `target`.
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

/// A candidate of `scanner` with the usual defaults: scanner origin, harm Low, fully reversible, the
/// action that fits its target, category app files for a path and registration otherwise.
fn cand(scanner: &str, target: Target, evidence: Vec<Evidence>) -> Candidate {
    let category = match target {
        Target::Path { .. } => Category::AppFiles,
        _ => Category::Registration,
    };
    Candidate {
        id: CandidateId("c-1".into()),
        action: action_for(&target),
        target,
        owner: AppRef {
            program_id: ProgramId::machine(View::K64, "App_is1").unwrap(),
            display_name: "App".into(),
        },
        origin: Origin::Scanner,
        scanner: scanner.into(),
        category,
        evidence,
        blockers: Vec::new(),
        harm: Harm::Low,
        reversibility: Reversibility::Full,
        children: Vec::new(),
        size_bytes: None,
        child_count: None,
        decision: None,
        item_fp: None,
        object_fp: None,
        display_name: None,
        owner_program: None,
    }
}

fn ctx(mode: ScanMode, verified: bool, target_scope: TargetScope) -> PolicyCtx {
    PolicyCtx {
        mode,
        verify_gone: VerifyGone::new(verified, true, true),
        target_scope,
        baseline_trust: BaselineTrust::Exact,
    }
}
fn post() -> PolicyCtx {
    ctx(ScanMode::Post, true, TargetScope::Machine)
}

/// The candidate of the plan's I5 test: Tier A, admin-only, S = 10 (install root 9 + time window 1), a
/// file in Program Files. Safe in post mode from a validated scanner.
fn tier_a_ten(scanner: &str) -> Candidate {
    cand(
        scanner,
        path(&format!(r"{PF_DIR}\app.dll")),
        vec![
            ev(EvidenceKind::InsideInstallRoot, Scope::Path, ADMIN, "arp"),
            ev(EvidenceKind::TimeWindow, Scope::Path, ADMIN, "fs"),
        ],
    )
}

fn verdict(c: &Candidate, ctx: &PolicyCtx) -> (Band, bool) {
    let d = decide(c, ctx);
    (d.band, d.preselected)
}

fn lines(d: &Decision) -> Vec<&str> {
    d.explanation
        .split(purge_policy::explain::SEPARATOR)
        .collect()
}

// ---------------------------------------------------------------------------------------------------
// Version

/// Policy `m5.1` (M5-CONTRACT) keeps every row of this file: it adds only the trace evidence kinds and
/// `X-TRACE` (checked by running this file with the version string set back to `m4.1`).
#[test]
fn policy_version_is_m6_2() {
    // m6.2 (the M6 merge): M5's trace kinds and `X-TRACE`, and M6's `PROBE-AGENT`; the M4 rules stand.
    assert_eq!(POLICY_VERSION, "m6.2");
}

// ---------------------------------------------------------------------------------------------------
// I5: unvalidated scanners

/// The list holds every scanner id M4 adds, first and in catalog order; later milestones only append
/// (M5: `X-TRACE`). No id is listed twice, none is an M1 scanner.
#[test]
fn unvalidated_scanners_start_with_the_m4_block() {
    assert!(UNVALIDATED_SCANNERS.len() >= M4_SCANNERS.len());
    assert_eq!(&UNVALIDATED_SCANNERS[..M4_SCANNERS.len()], M4_SCANNERS);
    let mut ids: Vec<String> = UNVALIDATED_SCANNERS
        .iter()
        .map(|id| id.to_ascii_uppercase())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(
        ids.len(),
        UNVALIDATED_SCANNERS.len(),
        "an id is listed twice"
    );
    for id in UNVALIDATED_SCANNERS {
        assert_eq!(id.trim(), *id, "{id:?}");
        assert!(!id.is_empty());
    }
    for m1 in M1_SCANNERS {
        assert!(!is_unvalidated_scanner(m1), "{m1}");
    }
    // A spelling that differs only by case or surrounding blanks is capped too; a mere prefix is not.
    for spelling in ["reg-notify", " X-KB ", "Fs-Temp\t"] {
        assert!(is_unvalidated_scanner(spelling), "{spelling:?}");
    }
    for other in ["", "X-K", "X-KB2", "REG-NOTIFYX", "TEST"] {
        assert!(!is_unvalidated_scanner(other), "{other:?}");
    }
}

/// The plan's I5 test: for every scanner id in the list and every mode (and verify-gone either way), a
/// Tier A candidate scoring 10 is Likely and not preselected, with the F4 line when the cap is the
/// reason. The same candidate from an M1 scanner keeps the band it had: Safe and ticked in post mode and
/// in external mode on admin-only evidence, Likely when forced or not verified gone.
#[test]
fn unvalidated_scanner_tier_a_ten_is_likely_in_every_mode() {
    for mode in MODES {
        for verified in [true, false] {
            let ctx = ctx(mode, verified, TargetScope::Machine);
            let m1 = decide(&tier_a_ten("FS-INSTALLDIR"), &ctx);
            assert_eq!(m1.score, 10);
            let m1_safe = verified && mode != ScanMode::Forced;
            assert_eq!(
                (m1.band, m1.preselected),
                if m1_safe {
                    (Band::Safe, true)
                } else {
                    (Band::Likely, false)
                },
                "M1 scanner {mode:?} verified={verified}"
            );
            assert!(!lines(&m1).contains(&NEW_SCANNER_LINE));
            for id in UNVALIDATED_SCANNERS {
                let d = decide(&tier_a_ten(id), &ctx);
                assert_eq!(
                    (d.band, d.preselected, d.score),
                    (Band::Likely, false, 10),
                    "{id} {mode:?} verified={verified}"
                );
                // Where only the cap stood between the item and Safe, it says so.
                if m1_safe {
                    assert!(
                        lines(&d).contains(&NEW_SCANNER_LINE),
                        "{id}: {}",
                        d.explanation
                    );
                }
            }
        }
    }
    assert_eq!(note_line(Note::ScannerNotValidated), NEW_SCANNER_LINE);
}

/// The cap holds for every target kind a scanner may offer and whatever else the candidate carries:
/// an unvalidated scanner's candidate is never Safe and never preselected.
#[test]
fn unvalidated_scanner_is_capped_on_every_target() {
    let cases = [
        cand(
            "",
            key(HKLM_KEY),
            vec![ev(
                EvidenceKind::InstallerManifest(ManifestKind::Inno),
                Scope::Key,
                ADMIN,
                "inno",
            )],
        ),
        cand(
            "",
            value(HKLM_KEY, "InstallDir"),
            vec![ev(
                EvidenceKind::InPreUninstallRefSnapshot,
                Scope::Value,
                ADMIN,
                "refsnap",
            )],
        ),
        cand(
            "",
            Target::Service {
                name: "AppSvc".into(),
            },
            vec![ev(
                EvidenceKind::OwnedSystemObject,
                Scope::Object,
                ADMIN,
                "sysobj",
            )],
        ),
        tier_a_ten(""),
    ];
    for base in cases {
        let mut c = base.clone();
        c.scanner = "FS-INSTALLDIR".into();
        if matches!(c.target, Target::Service { .. }) {
            c.category = Category::System;
        }
        assert_eq!(verdict(&c, &post()), (Band::Safe, true), "{:?}", c.target);
        for id in UNVALIDATED_SCANNERS {
            c.scanner = (*id).into();
            assert_eq!(
                verdict(&c, &post()),
                (Band::Likely, false),
                "{id} {:?}",
                c.target
            );
        }
    }
}

/// Evidence merged into a validated scanner's candidate from an unvalidated one (named under the
/// merge's scanner key) never carries it into Safe; from a validated scanner it does, as before.
#[test]
fn evidence_of_an_unvalidated_scanner_does_not_lift() {
    // Tier A but S = 6: Likely on its own.
    let lead = || {
        cand(
            "FS-INSTALLDIR",
            path(&format!(r"{PF_DIR}\app.dll")),
            vec![ev(
                EvidenceKind::UninstallerArtifact,
                Scope::Path,
                ADMIN,
                "arp",
            )],
        )
    };
    let merged_from = |scanner: &str| {
        let mut c = lead();
        c.evidence.push(
            ev(EvidenceKind::InsideInstallRoot, Scope::Path, ADMIN, "root")
                .with_detail(Facts::new().with(SCANNER_KEY, scanner)),
        );
        c
    };
    assert_eq!(verdict(&lead(), &post()), (Band::Likely, false));
    assert_eq!(
        verdict(&merged_from("FS-APPDATA"), &post()),
        (Band::Safe, true)
    );
    for id in UNVALIDATED_SCANNERS {
        let c = merged_from(id);
        assert!(is_suggestion(c.evidence.last().unwrap()));
        let d = decide(&c, &post());
        assert_eq!(
            (d.band, d.preselected, d.score),
            (Band::Likely, false, 15),
            "{id}"
        );
        assert!(
            lines(&d).contains(&NEW_SCANNER_LINE),
            "{id}: {}",
            d.explanation
        );
        // Not the misleading "different kind of item" line: the proof is about this item.
        assert!(!d.explanation.contains("different kind of item"), "{id}");
    }
    // The only Tier A evidence from an unvalidated scanner: Likely, with the same line.
    let only = cand(
        "FS-INSTALLDIR",
        path(&format!(r"{PF_DIR}\app.dll")),
        vec![
            ev(EvidenceKind::InsideInstallRoot, Scope::Path, ADMIN, "root")
                .with_detail(Facts::new().with(SCANNER_KEY, "FS-TEMP")),
        ],
    );
    let d = decide(&only, &post());
    assert_eq!((d.band, d.preselected), (Band::Likely, false));
    assert!(lines(&d).contains(&NEW_SCANNER_LINE), "{}", d.explanation);
    assert!(!d.explanation.contains("different kind of item"));
}

// ---------------------------------------------------------------------------------------------------
// I6: knowledge rules only suggest

/// A knowledge rule alone never reaches Safe, on any target, scope, trust, mode or scanner, and also
/// when the stored tier and weight are inflated and the rule comes from several sources.
#[test]
fn knowledge_rule_alone_never_reaches_safe() {
    let targets = [
        path(&format!(r"{PF_DIR}\cache")),
        path(r"C:\Users\u\AppData\Local\Vendor\App\Cache"),
        key(HKLM_KEY),
        key(HKU_KEY),
        value(HKU_KEY, "LastFile"),
        Target::Service {
            name: "AppSvc".into(),
        },
    ];
    for target in targets {
        let scope = Scope::of(&target).unwrap();
        for trust in [ADMIN, USER] {
            let mut rules: Vec<Evidence> = ["kb:a", "kb:b", "kb:c"]
                .iter()
                .map(|s| ev(KR, scope, trust, s))
                .collect();
            for (i, r) in rules.iter_mut().enumerate() {
                assert_eq!((r.tier, r.weight), (Tier::B, 4));
                if i > 0 {
                    // A file read back may claim anything; the policy believes the table.
                    r.tier = Tier::A;
                    r.weight = i8::MAX;
                }
                assert_ne!(effective_tier(r, TargetScope::PerUser), Tier::A);
            }
            for origin in [Origin::Signature, Origin::Scanner] {
                let mut c = cand("X-KB", target.clone(), rules.clone());
                c.origin = origin;
                for scanner in ["X-KB", "FS-APPDATA", "TEST"] {
                    c.scanner = scanner.into();
                    for mode in MODES {
                        for target_scope in [TargetScope::Machine, TargetScope::PerUser] {
                            let d = decide(&c, &ctx(mode, true, target_scope));
                            assert!(
                                d.band != Band::Safe && !d.preselected,
                                "{target:?} {trust:?} {origin:?} {scanner} {mode:?}: {d:?}"
                            );
                            // Shown, at most Likely (S = 4 + 2 source bonus).
                            assert_eq!(d.band, Band::Likely);
                            assert_eq!(d.score, 6);
                        }
                    }
                }
            }
        }
    }
}

/// Beside real Tier A evidence, a knowledge rule leaves the band and the tick where the Tier A
/// evidence puts them: never higher, never ticked by the rule. Where the rule alone would have tipped
/// the item into Safe, the explanation says that packs never tick anything.
#[test]
fn knowledge_rule_beside_tier_a_gives_what_tier_a_gives() {
    let file = path(&format!(r"{PF_DIR}\app.dll"));
    let sets: Vec<(&str, Target, Vec<Evidence>)> = vec![
        (
            "install root (9)",
            file.clone(),
            vec![ev(
                EvidenceKind::InsideInstallRoot,
                Scope::Path,
                ADMIN,
                "arp",
            )],
        ),
        (
            "uninstaller artifact (6)",
            file.clone(),
            vec![ev(
                EvidenceKind::UninstallerArtifact,
                Scope::Path,
                ADMIN,
                "arp",
            )],
        ),
        (
            "weightless tier A",
            file.clone(),
            vec![{
                let mut e = ev(EvidenceKind::InsideInstallRoot, Scope::Path, ADMIN, "arp");
                e.weight = 0;
                e
            }],
        ),
        (
            "user-writable root on a machine path",
            file,
            vec![ev(
                EvidenceKind::InsideInstallRoot,
                Scope::Path,
                USER,
                "arp",
            )],
        ),
        (
            "manifest key (8)",
            key(HKLM_KEY),
            vec![ev(
                EvidenceKind::InstallerManifest(ManifestKind::Inno),
                Scope::Key,
                ADMIN,
                "inno",
            )],
        ),
        (
            "token key (7)",
            key(HKLM_KEY),
            vec![ev(EvidenceKind::HarvestedToken, Scope::Key, ADMIN, "tok")],
        ),
        (
            "dangling ref value (7)",
            value(HKU_KEY, "Path"),
            vec![ev(EvidenceKind::DanglingRef, Scope::Value, ADMIN, "ref")],
        ),
        (
            "points-into value (6)",
            value(HKU_KEY, "Exe"),
            vec![ev(
                EvidenceKind::PointsIntoInstallRoot,
                Scope::Value,
                ADMIN,
                "ref",
            )],
        ),
    ];
    let mut tipped = 0;
    for (name, target, set) in &sets {
        let scope = Scope::of(target).unwrap();
        for mode in MODES {
            for verified in [true, false] {
                for target_scope in [TargetScope::Machine, TargetScope::PerUser] {
                    let ctx = ctx(mode, verified, target_scope);
                    let without = decide(&cand("FS-INSTALLDIR", target.clone(), set.clone()), &ctx);
                    for rule_trust in [ADMIN, USER] {
                        let mut with_set = set.clone();
                        with_set.push(ev(KR, scope, rule_trust, "kb:pack"));
                        let c = cand("FS-INSTALLDIR", target.clone(), with_set);
                        let with = decide(&c, &ctx);
                        let at = format!("{name} {mode:?} verified={verified} {target_scope:?}");
                        assert_eq!(with.preselected, without.preselected, "{at}");
                        if rank(without.band) >= rank(Band::Likely) {
                            assert_eq!(with.band, without.band, "{at}");
                        } else {
                            // A Weak item may become Likely (shown) on the rule's weight, no more.
                            assert!(rank(with.band) <= rank(Band::Likely), "{at}");
                        }
                        if with.explanation.contains("packs never tick anything") {
                            tipped += 1;
                        }
                    }
                }
            }
        }
    }
    // Uninstaller artifact (6) + rule (4) = 10 would have been Safe in post mode, verified.
    let c = cand(
        "FS-INSTALLDIR",
        path(&format!(r"{PF_DIR}\app.dll")),
        vec![
            ev(EvidenceKind::UninstallerArtifact, Scope::Path, ADMIN, "arp"),
            ev(KR, Scope::Path, ADMIN, "kb:pack"),
        ],
    );
    let d = decide(&c, &post());
    assert_eq!((d.band, d.preselected, d.score), (Band::Likely, false, 10));
    assert!(
        lines(&d).contains(&note_line(Note::KnowledgeRuleOnly)),
        "{}",
        d.explanation
    );
    assert!(tipped > 0);
}

// ---------------------------------------------------------------------------------------------------
// I7: other profiles

/// `OtherProfile` gives Blocked in every mode, at every trust and whatever the evidence, scanner or
/// origin; the explanation names the user.
#[test]
fn other_profile_is_blocked_in_every_mode() {
    let mark = Blocker::OtherProfile { user: "bob".into() };
    let mut bases = vec![tier_a_ten("FS-APPDATA"), tier_a_ten("X-KB")];
    let mut report_only = tier_a_ten("FS-APPDATA");
    report_only.action = Action::ReportOnly;
    bases.push(report_only);
    let mut with_kr = cand(
        "X-KB",
        key(r"HKU\S-1-5-21-1-2-3-1002\Software\Vendor\App"),
        vec![ev(KR, Scope::Key, ADMIN, "kb")],
    );
    with_kr.origin = Origin::Signature;
    bases.push(with_kr);
    for mut c in bases {
        c.blockers.push(mark.clone());
        for mode in MODES {
            for verified in [true, false] {
                for trust in TRUSTS {
                    for target_scope in [TargetScope::Machine, TargetScope::PerUser] {
                        let mut ctx = ctx(mode, verified, target_scope);
                        ctx.baseline_trust = trust;
                        let d = decide(&c, &ctx);
                        assert_eq!(
                            (d.band, d.preselected),
                            (Band::Blocked, false),
                            "{mode:?} {trust:?}"
                        );
                        assert!(d.explanation.starts_with("Kept: in bob's profile."));
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// I9: external mode

/// External: a Tier A set from user-writable sources is never Safe, also on a per-user target where Rule
/// T leaves it Tier A, and also with a knowledge rule beside it; the same set from admin-only sources is.
#[test]
fn external_user_writable_tier_a_is_never_safe() {
    let ext = |target_scope| ctx(ScanMode::External, true, target_scope);
    let sets = |trust: SourceTrust| {
        vec![
            cand(
                "FS-APPDATA",
                path(r"C:\Users\u\AppData\Local\Vendor\App\Cache"),
                vec![
                    ev(EvidenceKind::InsideInstallRoot, Scope::Path, trust, "arp"),
                    ev(
                        EvidenceKind::UninstallerArtifact,
                        Scope::Path,
                        trust,
                        "arp2",
                    ),
                ],
            ),
            cand(
                "REG-SOFTWARE",
                key(HKU_KEY),
                vec![
                    ev(
                        EvidenceKind::InstallerManifest(ManifestKind::Inno),
                        Scope::Key,
                        trust,
                        "inno",
                    ),
                    ev(EvidenceKind::HarvestedToken, Scope::Key, trust, "tok"),
                ],
            ),
        ]
    };
    for c in sets(ADMIN) {
        assert_eq!(verdict(&c, &ext(TargetScope::PerUser)), (Band::Safe, true));
    }
    for mut c in sets(USER) {
        for target_scope in [TargetScope::Machine, TargetScope::PerUser] {
            let d = decide(&c, &ext(target_scope));
            assert_eq!(
                (d.band, d.preselected),
                (Band::Likely, false),
                "{:?}",
                c.target
            );
        }
        let scope = Scope::of(&c.target).unwrap();
        c.evidence.push(ev(KR, scope, ADMIN, "kb"));
        let d = decide(&c, &ext(TargetScope::PerUser));
        assert_eq!((d.band, d.preselected), (Band::Likely, false));
    }
}

// ---------------------------------------------------------------------------------------------------
// Property checks

/// xorshift64*: small, deterministic, no dependencies.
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

fn random_target(rng: &mut Rng) -> Target {
    rng.pick(&[
        path(&format!(r"{PF_DIR}\app.dll")),
        path(PF_DIR),
        path(r"C:\Users\u\AppData\Roaming\Vendor\App"),
        key(HKLM_KEY),
        key(HKU_KEY),
        key(r"HKU\S-1-5-21-1-2-3-1002\Software\Vendor\App"),
        value(HKLM_KEY, "InstallDir"),
        value(HKU_KEY, "LastFile"),
        Target::RegMultiSzSegment {
            path: r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment".into(),
            name: "Path".into(),
            segment: format!(r"{PF_DIR}\bin"),
            index: None,
        },
        Target::RegValueChanged {
            path: HKLM_KEY.into(),
            name: "v".into(),
            before: "1".into(),
            after: "2".into(),
        },
        Target::Service {
            name: "AppSvc".into(),
        },
        Target::Task {
            path: r"\Vendor\Update".into(),
        },
        Target::FirewallRule {
            id: "{11111111-2222-3333-4444-555555555555}".into(),
        },
        Target::AppxPackage {
            full_name: "Vendor.App_1.0.0.0_x64__abc".into(),
        },
    ])
}

fn random_evidence(rng: &mut Rng) -> Evidence {
    let mut kinds = EvidenceKind::ALL.to_vec();
    kinds.push(EvidenceKind::InstallerManifest(ManifestKind::Msi));
    kinds.push(EvidenceKind::InstallerManifest(ManifestKind::Burn));
    // The kinds this file is about, and the strongest Tier A rows, more often.
    for _ in 0..3 {
        kinds.extend([
            KR,
            EvidenceKind::InsideInstallRoot,
            EvidenceKind::InPreUninstallRefSnapshot,
            EvidenceKind::OwnedSystemObject,
            EvidenceKind::InstallerManifest(ManifestKind::Inno),
        ]);
    }
    let kind = rng.pick(&kinds);
    let allowed: Vec<Scope> = kind.scope().iter().collect();
    let scope = if rng.chance(85) {
        rng.pick(&allowed)
    } else {
        rng.pick(&Scope::ALL)
    };
    let mut e = Evidence {
        kind,
        tier: kind.default_tier(),
        weight: kind.default_weight(),
        scope,
        trust: if rng.chance(70) { ADMIN } else { USER },
        source: rng.pick(&["a", "b", "c", "d"]).into(),
        detail: Facts::new(),
    };
    if rng.chance(15) {
        e.tier = rng.pick(&[Tier::A, Tier::B, Tier::C, Tier::Ai]);
    }
    if rng.chance(15) {
        e.weight = i8::try_from(rng.below(30)).unwrap() - 10;
    }
    if rng.chance(10) {
        let scanner = rng.pick(&[M4_SCANNERS[0], M4_SCANNERS[17], M1_SCANNERS[0], "x-kb"]);
        e.detail = e.detail.with(SCANNER_KEY, scanner);
    }
    e
}

fn random_blocker(rng: &mut Rng) -> Blocker {
    rng.pick(&[
        Blocker::UserData,
        Blocker::TooLarge,
        Blocker::InUse,
        Blocker::ReversibilityNone,
        Blocker::ReversibilityPartial,
        Blocker::BaselineInferred,
        Blocker::UnmatchedChildren { n: 2 },
        Blocker::NotGone,
        Blocker::DenyListed { rule: "r".into() },
        Blocker::OtherProfile { user: "bob".into() },
    ])
}

fn random_candidate(rng: &mut Rng) -> Candidate {
    let target = random_target(rng);
    let evidence = (0..rng.below(6)).map(|_| random_evidence(rng)).collect();
    let mut scanners: Vec<&str> = M1_SCANNERS.to_vec();
    scanners.extend(UNVALIDATED_SCANNERS);
    scanners.push("TEST");
    let scanner = rng.pick(&scanners);
    let mut c = cand(scanner, target, evidence);
    if rng.chance(20) {
        c.action = rng.pick(&[
            Action::Quarantine,
            Action::RemoveDirIfEmpty,
            Action::DeleteKey,
            Action::DeleteValue,
            Action::EditSegment,
            Action::RemovePackage,
            Action::ReportOnly,
        ]);
    }
    if rng.chance(20) {
        c.category = rng.pick(&[
            Category::AppFiles,
            Category::Cache,
            Category::UserData,
            Category::Registration,
            Category::Association,
            Category::System,
        ]);
    }
    if rng.chance(25) {
        c.blockers.push(random_blocker(rng));
    }
    if rng.chance(15) {
        c.harm = rng.pick(&[Harm::Low, Harm::Medium, Harm::High]);
    }
    if rng.chance(15) {
        c.reversibility = rng.pick(&[
            Reversibility::Full,
            Reversibility::Partial,
            Reversibility::None,
        ]);
    }
    if rng.chance(15) {
        c.origin = rng.pick(&[Origin::Scanner, Origin::Signature, Origin::ProbeAgent]);
    }
    c
}

fn random_ctx(rng: &mut Rng, mode: ScanMode) -> PolicyCtx {
    PolicyCtx {
        mode,
        verify_gone: VerifyGone::new(rng.chance(80), rng.chance(90), rng.chance(90)),
        target_scope: rng.pick(&[TargetScope::Machine, TargetScope::PerUser]),
        baseline_trust: rng.pick(&TRUSTS),
    }
}

const SEEDS: [u64; 4] = [
    0x9E37_79B9_7F4A_7C15,
    0x0123_4567_89AB_CDEF,
    0xDEAD_BEEF_CAFE_F00D,
    0x4D34_2E31,
];
const PER_SEED: usize = 6_000;

/// I4, the plan's property test: in a forced scan nothing is Safe and nothing is preselected, for any
/// candidate (any evidence mix, any scanner, any blocker, any target and action) and any context. The
/// same holds in every mode when verify-gone did not pass.
#[test]
fn forced_mode_never_safe_never_preselected() {
    let mut forced_seen = 0;
    let mut unverified_seen = 0;
    for seed in SEEDS {
        let mut rng = Rng(seed);
        for i in 0..PER_SEED {
            let c = random_candidate(&mut rng);
            let ctx = random_ctx(&mut rng, ScanMode::Forced);
            let d = decide(&c, &ctx);
            assert!(
                d.band != Band::Safe && !d.preselected,
                "seed {seed:#x} case {i}: forced gave {d:?} for {c:?}"
            );
            forced_seen += 1;

            let mode = rng.pick(&MODES);
            let mut ctx = random_ctx(&mut rng, mode);
            ctx.verify_gone = VerifyGone::new(false, rng.chance(50), rng.chance(50));
            let d = decide(&c, &ctx);
            assert!(
                d.band != Band::Safe && !d.preselected,
                "seed {seed:#x} case {i}: not verified gone gave {d:?} for {c:?}"
            );
            unverified_seen += 1;
        }
    }
    assert_eq!(forced_seen, SEEDS.len() * PER_SEED);
    assert_eq!(unverified_seen, SEEDS.len() * PER_SEED);
}

/// In every mode, for any candidate and context: Safe and preselected come only with Tier A evidence
/// that may support (its effective tier is A and it is not a suggestion), never for an unvalidated
/// scanner, never with `OtherProfile`, never in external mode without admin-only Tier A, and a
/// preselected item is always Safe. The generator must reach Safe often enough for this to mean
/// something.
#[test]
fn nothing_safe_without_tier_a_in_any_mode() {
    let mut safe_seen = 0;
    for seed in SEEDS {
        let mut rng = Rng(seed ^ 0x5555);
        for i in 0..PER_SEED {
            let c = random_candidate(&mut rng);
            let mode = rng.pick(&MODES);
            let ctx = random_ctx(&mut rng, mode);
            let d = decide(&c, &ctx);
            let at = || format!("seed {seed:#x} case {i}: {d:?} for {c:?} in {ctx:?}");
            assert!(!d.preselected || d.band == Band::Safe, "{}", at());
            if d.band != Band::Safe {
                continue;
            }
            safe_seen += 1;
            let scope = ctx.target_scope.or_machine_for(&c.target);
            let tier_a: Vec<&Evidence> = c
                .evidence
                .iter()
                .filter(|e| effective_tier(e, scope) == Tier::A && !is_suggestion(e))
                .collect();
            assert!(!tier_a.is_empty(), "Safe without Tier A: {}", at());
            assert!(!is_unvalidated_scanner(&c.scanner), "{}", at());
            assert!(
                !c.blockers
                    .iter()
                    .any(|b| matches!(b, Blocker::OtherProfile { .. })),
                "{}",
                at()
            );
            assert!(!c.evidence.iter().all(|e| e.kind == KR), "{}", at());
            if mode == ScanMode::External {
                assert!(tier_a.iter().any(|e| e.trust == ADMIN), "{}", at());
            }
            assert_ne!(mode, ScanMode::Forced, "{}", at());
        }
    }
    assert!(
        safe_seen > 50,
        "the generator reached Safe only {safe_seen} times"
    );
}

/// I9 as a property: in external mode a candidate whose positive evidence is all user-writable is never
/// Safe, whatever else it carries.
#[test]
fn external_user_writable_only_is_never_safe() {
    for seed in SEEDS {
        let mut rng = Rng(seed ^ 0xAAAA);
        for i in 0..PER_SEED {
            let mut c = random_candidate(&mut rng);
            for e in &mut c.evidence {
                if e.weight > 0 {
                    e.trust = USER;
                }
            }
            let ctx = random_ctx(&mut rng, ScanMode::External);
            let d = decide(&c, &ctx);
            assert!(
                d.band != Band::Safe && !d.preselected,
                "seed {seed:#x} case {i}: {d:?} for {c:?}"
            );
        }
    }
}

/// Every M4 rule only lowers: adding an M4 feature to a candidate without any (an unvalidated scanner,
/// evidence merged in from one, `OtherProfile`) never raises its band and never ticks it, and none of
/// them leaves it Safe. A knowledge rule may lift a Weak item to Likely (shown, on its weight of 4),
/// never higher and never to a tick.
#[test]
fn m4_features_only_ever_lower() {
    for seed in SEEDS {
        let mut rng = Rng(seed ^ 0x0F0F);
        for i in 0..PER_SEED {
            let mut base = random_candidate(&mut rng);
            base.scanner = rng.pick(&M1_SCANNERS).into();
            base.evidence
                .retain(|e| e.kind != KR && e.detail.get(SCANNER_KEY).is_none());
            base.blockers
                .retain(|b| !matches!(b, Blocker::OtherProfile { .. }));
            let mode = rng.pick(&MODES);
            let ctx = random_ctx(&mut rng, mode);
            let before = decide(&base, &ctx);

            let mut variants = Vec::new();
            let mut v = base.clone();
            v.scanner = rng.pick(UNVALIDATED_SCANNERS).into();
            variants.push(("unvalidated scanner", v));
            let mut v = base.clone();
            if let Some(scope) = Scope::of(&v.target) {
                v.evidence.push(ev(KR, scope, ADMIN, "kb"));
                variants.push(("knowledge rule", v));
            }
            let mut v = base.clone();
            for e in &mut v.evidence {
                e.detail = e.detail.clone().with(SCANNER_KEY, "FS-TEMP");
            }
            variants.push(("all evidence from an unvalidated scanner", v));
            let mut v = base.clone();
            v.blockers
                .push(Blocker::OtherProfile { user: "bob".into() });
            variants.push(("other profile", v));

            for (what, v) in variants {
                let after = decide(&v, &ctx);
                let at = format!("seed {seed:#x} case {i} {what}: {before:?} -> {after:?}");
                assert!(
                    rank(after.band) <= rank(before.band.max_with_likely()),
                    "{at}"
                );
                assert!(!after.preselected || before.preselected, "{at}");
                if what != "knowledge rule" {
                    assert!(rank(after.band) <= rank(before.band), "{at}");
                }
                assert!(after.band != Band::Safe || what == "knowledge rule", "{at}");
            }
        }
    }
}

/// `max(band, Likely)` by rank: what adding a knowledge rule (weight 4 = Likely on score) may reach.
trait MaxWithLikely {
    fn max_with_likely(self) -> Band;
}
impl MaxWithLikely for Band {
    fn max_with_likely(self) -> Band {
        if rank(self) >= rank(Band::Likely) {
            self
        } else {
            Band::Likely
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// Fable review round: B2 and S3

/// The unvalidated ids written out by hand, independent of `is_unvalidated_scanner`: the M4 scanners
/// and the M4 locations of older scanners.
const ORACLE: [&str; 24] = [
    "REG-EXEKEYED",
    "REG-NOTIFY",
    "REG-ACTIVESETUP",
    "REG-NMH",
    "REG-OFFICEADDIN",
    "REG-BROWSEREXT",
    "CLS-AUTOPLAY",
    "COM-MEDIA",
    "FS-PREFETCH",
    "FS-TEMP",
    "FS-DOTFILES",
    "FS-DANGLINGLINKS",
    "FS-INSTALLERICONS",
    "SYS-DEFENDER",
    "SYS-NETWORK",
    "X-SQUIRREL",
    "X-CLICKONCE",
    "X-KB",
    "X-SYSTIDY",
    "REG-PRIVACY/M4",
    "REG-DIAG/M4",
    "COM-SHELLEX/M4",
    // M5-CONTRACT: the watch's scanner stays a suggestion until the VM run measures it.
    "X-TRACE",
    // M6 (policy m6.2 with M5): the scanner id of a suggested place.
    "PROBE-AGENT",
];

fn oracle(id: &str) -> bool {
    let id = id.trim().to_ascii_uppercase();
    ORACLE.iter().any(|o| *o == id)
}

/// A spelling of `id` that differs by case or surrounding blanks.
fn respell(rng: &mut Rng, id: &str) -> String {
    match rng.below(4) {
        0 => id.to_owned(),
        1 => id.to_ascii_lowercase(),
        2 => format!(" {id}\t"),
        _ => format!("\n{}", id.to_ascii_lowercase()),
    }
}

/// B2: the M4 locations of older scanners are listed, each `<scanner>/M4`, and the oracle agrees with
/// the policy's list (so the property tests below test the list, not a copy of it).
#[test]
fn locations_are_listed_and_the_oracle_matches_the_list() {
    for location in purge_policy::band::UNVALIDATED_LOCATIONS {
        assert!(UNVALIDATED_SCANNERS.contains(location), "{location}");
        let (scanner, tag) = location.split_once('/').unwrap();
        assert_eq!(tag, "M4");
        assert!(M1_SCANNERS.contains(&scanner) || ["REG-DIAG", "COM-SHELLEX"].contains(&scanner));
        assert!(!is_unvalidated_scanner(scanner), "{scanner}");
    }
    for id in UNVALIDATED_SCANNERS {
        assert!(oracle(id), "{id} is listed but not in the oracle");
    }
    for id in ORACLE {
        assert!(
            is_unvalidated_scanner(id),
            "{id} is in the oracle but not listed"
        );
    }
}

/// B2: a candidate of a new location keeps its scanner's id, all its evidence carries the location's
/// id, and it is Likely and unticked in every mode, where the same candidate unstamped is Safe in post
/// and external modes.
#[test]
fn a_new_locations_candidate_is_likely_and_unticked_in_every_mode() {
    for location in purge_policy::band::UNVALIDATED_LOCATIONS {
        let scanner = location.split_once('/').unwrap().0;
        let plain = tier_a_ten(scanner);
        let mut located = plain.clone();
        for e in &mut located.evidence {
            e.detail = e.detail.clone().with(SCANNER_KEY, *location);
        }
        for mode in MODES {
            for verified in [true, false] {
                let ctx = ctx(mode, verified, TargetScope::Machine);
                let d = decide(&located, &ctx);
                assert_eq!(
                    (d.band, d.preselected, d.score),
                    (Band::Likely, false, 10),
                    "{location} {mode:?} verified={verified}"
                );
                if verified && mode != ScanMode::Forced {
                    assert_eq!(verdict(&plain, &ctx), (Band::Safe, true), "{location}");
                    assert!(lines(&d).contains(&NEW_SCANNER_LINE), "{}", d.explanation);
                }
            }
        }
        assert!(purge_policy::band::is_new_scanner_item(&located));
        assert!(!purge_policy::band::is_new_scanner_item(&plain));
    }
}

/// S3: the real merge shape. Evidence stamped with an unvalidated scanner or location (any spelling)
/// added to an unstamped candidate of a validated scanner: Safe only if the candidate alone was Safe,
/// ticked only if it alone was ticked.
#[test]
fn stamped_evidence_added_to_a_validated_candidate_never_lifts_it() {
    let mut lifted_checked = 0;
    for seed in SEEDS {
        let mut rng = Rng(seed ^ 0x3C3C);
        for i in 0..PER_SEED {
            let mut base = random_candidate(&mut rng);
            base.scanner = rng.pick(&M1_SCANNERS).into();
            base.evidence
                .retain(|e| e.kind != KR && e.detail.get(SCANNER_KEY).is_none());
            let mode = rng.pick(&MODES);
            let ctx = random_ctx(&mut rng, mode);
            let before = decide(&base, &ctx);
            let mut merged = base.clone();
            for _ in 0..=rng.below(3) {
                let mut e = random_evidence(&mut rng);
                let id = rng.pick(UNVALIDATED_SCANNERS);
                e.detail = Facts::new().with(SCANNER_KEY, respell(&mut rng, id));
                merged.evidence.push(e);
            }
            let after = decide(&merged, &ctx);
            let at = format!("seed {seed:#x} case {i}: {before:?} -> {after:?} for {merged:?}");
            assert!(
                after.band != Band::Safe || before.band == Band::Safe,
                "{at}"
            );
            assert!(!after.preselected || before.preselected, "{at}");
            if before.band != Band::Safe {
                lifted_checked += 1;
            }
        }
    }
    assert!(lifted_checked > 1_000);
}

/// S3: any spelling of a listed scanner id (case, blanks) is capped, judged by the hand-written oracle;
/// an M1 scanner's candidate is decided as if the cap did not exist.
#[test]
fn every_spelling_of_an_unvalidated_scanner_is_capped() {
    let mut capped_seen = 0;
    for seed in SEEDS {
        let mut rng = Rng(seed ^ 0x7E7E);
        for i in 0..PER_SEED {
            let mut c = random_candidate(&mut rng);
            let id = if rng.chance(50) {
                rng.pick(&ORACLE)
            } else {
                rng.pick(&M1_SCANNERS)
            };
            c.scanner = respell(&mut rng, id);
            let mode = rng.pick(&MODES);
            let ctx = random_ctx(&mut rng, mode);
            let d = decide(&c, &ctx);
            if oracle(&c.scanner) {
                capped_seen += 1;
                assert!(
                    d.band != Band::Safe && !d.preselected,
                    "seed {seed:#x} case {i}: {:?} gave {d:?}",
                    c.scanner
                );
                assert!(purge_policy::band::is_new_scanner_item(&c));
            } else {
                assert!(!is_unvalidated_scanner(&c.scanner), "{:?}", c.scanner);
            }
        }
    }
    assert!(capped_seen > 1_000);
}
