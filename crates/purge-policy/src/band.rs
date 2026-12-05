//! Bands, Rule T, mode rules and preselection: the policy's decision (ENGINE_PLAN.md §5.3, §5.8). Pure.
//!
//! [`decide`] turns one [`Candidate`] and a [`PolicyCtx`] into a [`Decision`]. It reads nothing but its
//! arguments, so the same input always gives the same output, and [`POLICY_VERSION`] names the rule set.
//!
//! # Rules, in the order they are applied
//!
//! 1. **Effective tier** ([`effective_tier`]). A stored tier is never trusted above the §5.3 table, and
//!    evidence whose scope the table does not allow for its kind is at most Tier B. **Rule T:** for a
//!    machine-scope target, evidence from a `UserWritable` source is at most Tier B. `ChainedRef` keeps the
//!    (anchor's) tier its producer recorded through `Evidence::chained`.
//! 2. **Blocked** if any hard blocker is present.
//! 3. **Safe** iff all of these hold:
//!    - some evidence is Tier A after step 1 and its scope equals the scope of the target (Value evidence
//!      never supports a key). `EmptyAfterPlan` supports only a `RemoveDirIfEmpty` action.
//!      `InstallerManifest` of every kind (Inno, Msi, Burn) is Tier A for whatever scope it was recorded
//!      with (P-MSI-1);
//!    - **P-OBJ-1:** for a typed object (a service, task or firewall rule: `Scope::Object`) the supporting
//!      evidence must be `OwnedSystemObject` itself. Any other evidence, however strong and whatever its
//!      stored scope, leaves the object at most Likely;
//!    - S ≥ 8 (see `score`);
//!    - no soft blocker, and the removal can be undone: `Reversibility::None` and `Action::RemovePackage`
//!      (§7.8: a package removal has no inverse) count as the `ReversibilityNone` soft blocker even when the
//!      producer did not attach it. For a typed object, `Reversibility::Partial` counts as the
//!      `ReversibilityPartial` soft blocker in the same way (P-OBJ-2), so a typed object is Safe only with
//!      `Reversibility::Full`. `ReversibilityPartial` and `ProgramUnresolved` are soft blockers;
//!    - harm ≤ Low, where a declared `PATH` segment edit counts as Low (see `harm`);
//!    - the category is not `UserData`, and not `System` unless the target is a typed object (P-OBJ-1: a
//!      service or firewall rule is `System` by nature; a registry key or value under `Services` stays
//!      never Safe);
//!    - the action fits the target and is not `ReportOnly` (a typed object is removed by `DeleteKey`).
//! 4. Otherwise **Likely** iff Tier A evidence exists together with a soft blocker (stated or implied, see
//!    above) or a (stored) harm ≥ Medium, or S ≥ 4, or `ExactFullName` is present, or the item is the
//!    app's own data folder named after the product (a `UserData` path with the `UserData` blocker and
//!    `ProductSubfolderOfVendor` about that path, without `GenericName`): shown, and by its category and
//!    blocker never Safe; otherwise **Weak**.
//! 5. **Caps.** A `Signature` candidate is at most Likely (no shipped-and-anchored knowledge rule exists,
//!    up to and including M4). A `ProbeAgent` candidate (scanner `PROBE-AGENT`, in
//!    [`UNVALIDATED_SCANNERS`] since `m6.1`) is at most Likely, and is never preselected.
//! 6. **Mode rules.** `external`: Safe only if the supporting Tier A evidence is `AdminOnly` and the score
//!    over admin-only evidence is still ≥ 8. `forced`, or verify-gone not passed
//!    (`VerifyGone::is_passed`): Safe is shown as Likely.
//! 7. **Ai.** Evidence of tier `Ai` counts for nothing above; one with a negative weight moves the item
//!    down one band (Safe → Likely → Weak), except that `ExactFullName` keeps an item at least Likely.
//! 8. `preselected` = band is Safe (and the origin is not an agent probe).
//!
//! # The baseline trust cap (BASELINE_LOCAL_DESIGN.md §4.4, invariant L4)
//!
//! Absence that is not from an exact shipped baseline never makes an item Safe or preselected. Two things
//! enforce it here, each enough on its own:
//!
//! - **The carrier.** [`Blocker::BaselineInferred`] is a soft blocker, so by rule 3 an item that carries
//!   it is never Safe, whatever the context says.
//! - **P-BL-1, the backstop** ([`is_capped`]). On a registry key target, evidence of an absence-dependent
//!   kind (`Evidence::is_absence_dependent`: `ProvenOwnedSkeleton`, `ComKeyOwnership`, `HarvestedToken`,
//!   key-scope `InstallerManifest`, key-scope `ChainedRef`) is *capped* when
//!   [`PolicyCtx::baseline_trust`] is Merged or Local, or when the evidence itself says so in its
//!   `baseline_trust` detail fact. Capped evidence does not support Safe in rule 3, whether or not the
//!   blocker is there: it is not the supporting Tier A evidence, and its weight does not count toward the
//!   S ≥ 8 of rule 3 (nor toward the admin-only score of rule 6). The item must reach Safe on its other
//!   evidence alone, exactly as if the inferred absence had not been answered. The score a decision
//!   reports, and rule 4, still count all evidence, so the item is shown (Likely) with its explanation.
//!
//! With trust Exact or None and no such detail fact nothing is capped and every rule above decides as it
//! did under policy `m1b.1`. Rule 7 (Ai) is untouched.
//!
//! # M4 (policy `m4.1`, docs/M4_PLAN.md §3.2 and §5)
//!
//! No M4 rule makes anything Safe or ticked. They lower, with one exception: a suggestion (a knowledge
//! rule, or evidence of an unvalidated scanner or location) still counts toward the score of rule 4,
//! so it can lift a Weak item to Likely: shown, never ticked. A candidate with no knowledge rule, from
//! a scanner not in [`UNVALIDATED_SCANNERS`], with no evidence stamped with such a scanner or location
//! and without `Blocker::OtherProfile` is decided exactly as under `bl.1` (tests/m4_bands.rs and the
//! unchanged golden tables).
//!
//! - **I6, packs only suggest.** `EvidenceKind::KnowledgeRule` is Tier B in the model (rule 1 never
//!   believes a stored tier above that), and it is a *suggestion* ([`is_suggestion`]): its weight does
//!   not count toward the S ≥ 8 of rule 3 nor toward the admin-only score of rule 6. So a knowledge rule
//!   alone is at most Likely, and beside real Tier A evidence the item is Safe only if that evidence is
//!   Safe without it. [`Note::KnowledgeRuleOnly`] says so when the rule alone would have tipped it.
//! - **I5, unvalidated scanners.** A candidate whose `scanner` is in [`UNVALIDATED_SCANNERS`] is at most
//!   Likely and never preselected ([`Note::ScannerNotValidated`]), applied after rule 4 and before the
//!   origin caps of rule 5. Evidence merged into another scanner's candidate from such a scanner is a
//!   suggestion too, so it cannot carry an older scanner's candidate into Safe either (the same note).
//! - **I7, other profiles.** `Blocker::OtherProfile` is hard, so rule 2 makes the item Blocked in every
//!   mode.
//! - **I4** is rule 6 as before: in a forced scan, or when verify-gone did not pass, nothing is Safe and
//!   nothing is preselected (the property test of tests/m4_bands.rs).

use purge_model::{
    Action, Band, BaselineTrust, Blocker, Candidate, Category, Decision, Evidence, EvidenceKind,
    Harm, Hive, Origin, Reversibility, ScanMode, Scope, SourceTrust, Target, Tier, VerifyGone,
};

use crate::explain::{self, Note};
use crate::harm::{effective_harm, is_declared_segment_edit};
use crate::score::{LIKELY_MIN, SAFE_MIN, effective_weight, score, score_where};

/// Version of the rule set in this crate. Bump it with every change that can alter a decision or an
/// explanation; the golden tests are keyed by it and it is part of the plan hash.
///
/// `m4.1` (M4-POLICY): the rules of the M4 section of the module docs. `m5.1` (M5-CONTRACT): the two
/// trace evidence kinds and their lines (`explain`), `X-TRACE` in [`UNVALIDATED_SCANNERS`]; no decision
/// of an input without trace evidence or an `X-TRACE` candidate changes. `m6.1` (M6-PROBE, on its own
/// branch): `PROBE-AGENT` in [`UNVALIDATED_SCANNERS`], no rule changes. `m6.2` (the M6 merge into
/// ui/rust): the rules of `m5.1` and `m6.1` together. `m6.3` (M5-SCAN review): trace wording and
/// the post-pass separating observations from independently scanned items.
/// A bump touches, besides this line: `GOLDEN_VERSION` in `tests/golden.rs` and the line of it that
/// `tests/m1b_bands.rs` (`m1a_band_table_unchanged`) checks; the version assertions in
/// `tests/{bl_bands,m1b_bands,m4_bands}.rs`; the golden hashes of `purge-plan/tests/m1b.rs`
/// (`plan_hash_golden_unchanged`); and `bins/purge-engine/tests/golden/inno.plan-show.txt`
/// (`PURGE_BLESS=1`). Nothing else may change with the version alone.
pub const POLICY_VERSION: &str = "m6.3";

/// The directed scanner of observed uninstall targets (M5).
pub const TRACE_SCANNER: &str = "X-TRACE";

/// I5 (docs/M4_PLAN.md §3.2, §5.1): the scanners without rig coverage yet. A candidate whose `scanner`
/// is one of these is at most Likely and never preselected ([`Note::ScannerNotValidated`]), and evidence
/// merged into another scanner's candidate from one of these ([`explain::SCANNER_KEY`]) never carries
/// that candidate into Safe ([`is_suggestion`]). Compared trimmed and without regard to case.
///
/// Every scanner id M4 adds is listed, in the catalog order of M4_PLAN §3.3, before the scanner itself
/// lands, so that no scanner package can forget to add its own. **Append** new unvalidated scanners
/// (M5 adds `X-TRACE` under a `// M5.` comment). A scanner leaves the list only after the corpus gate
/// (M4_PLAN §6, "Lifting I5"), with a policy version bump.
pub const UNVALIDATED_SCANNERS: &[&str] = &[
    // M4.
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
    // M4 locations of older scanners (M4_PLAN §5.2 item 7). A candidate from one of them keeps its
    // scanner's id (`REG-PRIVACY`, …) and every piece of its evidence carries the location id under
    // `SCANNER_KEY` (`purge_scan::framework::CandidateBuilder::new_location`), so it is a suggestion
    // and never reaches Safe. Users: M4-SCAN-REG2 (`REG-PRIVACY/M4`: FeatureUsage,
    // `Search\JumplistData`; `REG-DIAG/M4`: `WINEVT\Publishers`, HeapLeakDetection, Audio
    // PolicyConfig) and M4-SCAN-COM (`COM-SHELLEX/M4`: the handler kinds added in M4).
    "REG-PRIVACY/M4",
    "REG-DIAG/M4",
    "COM-SHELLEX/M4",
    // M5. X-TRACE is directed and has no rig coverage: its candidates are at most Likely.
    // Trace evidence is a suggestion by its kind, stamped or not
    // (`is_suggestion`), so wherever it is merged it never adds to the score that carries an item
    // into Safe (T5, with `purge_model::TRACE_TIER_CAP`).
    TRACE_SCANNER,
    // M6. The scanner id of a place an assistant suggested (`purge_scan::probe::SCANNER`): no rig
    // coverage yet, so a suggested item is at most Likely whatever the engine found there (review S4
    // of M6-PROBE, coordinator's choice 2026-12-02).
    "PROBE-AGENT",
];

/// The location ids of [`UNVALIDATED_SCANNERS`]: new places an older, validated scanner reads in M4.
/// They never name a scanner of the catalog, only the evidence stamp of
/// `CandidateBuilder::new_location`.
pub const UNVALIDATED_LOCATIONS: &[&str] = &["REG-PRIVACY/M4", "REG-DIAG/M4", "COM-SHELLEX/M4"];

/// Whether `scanner` is in [`UNVALIDATED_SCANNERS`] (trimmed, without regard to case: a spelling that
/// differs only so is capped too).
#[must_use]
pub fn is_unvalidated_scanner(scanner: &str) -> bool {
    let scanner = scanner.trim();
    UNVALIDATED_SCANNERS
        .iter()
        .any(|id| id.eq_ignore_ascii_case(scanner))
}

/// Whether `evidence` may show an item but never carries it into Safe (M4, I5 and I6; M5, T5): a
/// [`EvidenceKind::KnowledgeRule`], trace evidence ([`EvidenceKind::Traced`],
/// [`EvidenceKind::TracedCleared`]) by its kind alone, whatever its stamp, stored tier or weight,
/// while [`purge_model::TRACE_TIER_CAP`] is below Tier A, or evidence that `purge-plan` merged in
/// from a scanner in [`UNVALIDATED_SCANNERS`] (its [`explain::SCANNER_KEY`] detail). Such evidence counts toward the score
/// a decision reports and toward Likely, but not toward the S ≥ 8 of rule 3 or rule 6, and it is never
/// the supporting Tier A evidence.
///
/// Every gate that Tier A evidence opens on the way to Safe must ask this too, and does: here the
/// declared-segment harm exception; in `purge-plan` the deny-list exemptions (`deny_exemptions`), the
/// blast-radius limit of a proven root (`too_large`) and the pending marker of a container
/// (`empty_after::is_pending`). A new gate that reads evidence must do the same.
#[must_use]
pub fn is_suggestion(evidence: &Evidence) -> bool {
    evidence.kind == EvidenceKind::KnowledgeRule
        || is_trace_suggestion(evidence)
        || has_unvalidated_stamp(evidence)
}

fn is_trace_suggestion(evidence: &Evidence) -> bool {
    TRACE_IS_SUGGESTION
        && matches!(
            evidence.kind,
            EvidenceKind::Traced | EvidenceKind::TracedCleared
        )
}

fn has_unvalidated_stamp(evidence: &Evidence) -> bool {
    evidence
        .detail
        .get(explain::SCANNER_KEY)
        .is_some_and(is_unvalidated_scanner)
}

/// Trace evidence is a suggestion while its cap is below Tier A (docs/M5_PLAN.md §2.5, T5). Lifting
/// the cap to Tier A is a new decision; it must also decide this, and fails the build until it does.
const TRACE_IS_SUGGESTION: bool = !matches!(purge_model::TRACE_TIER_CAP, Tier::A);
const _: () = assert!(
    TRACE_IS_SUGGESTION,
    "TRACE_TIER_CAP reached Tier A: decide whether trace evidence may carry an item into Safe"
);

/// Whether `candidate` is wholly the work of code without rig coverage (I5), for the broker's
/// `NewScanner` row mark: its scanner is in [`UNVALIDATED_SCANNERS`], or it has positive evidence and
/// every positive piece is from the trace or stamped with an unvalidated scanner or location.
/// A validated scanner's candidate that merely has such evidence merged in is
/// not: it is decided on its own evidence, and a tick it gets is not the new code's.
#[must_use]
pub fn is_new_scanner_item(candidate: &Candidate) -> bool {
    new_scanner_note(candidate).is_some()
}

/// The explanation for a `NewScanner` row, including evidence from a trace without a scanner stamp.
#[must_use]
pub fn new_scanner_note(candidate: &Candidate) -> Option<Note> {
    let mut positive = candidate
        .evidence
        .iter()
        .filter(|e| e.tier != Tier::Ai && effective_weight(e) > 0)
        .peekable();
    if positive.peek().is_some() && positive.clone().all(is_trace_suggestion) {
        Some(Note::TraceNotValidated)
    } else if is_unvalidated_scanner(&candidate.scanner)
        || (positive.peek().is_some()
            && positive.all(|e| is_trace_suggestion(e) || has_unvalidated_stamp(e)))
    {
        Some(Note::ScannerNotValidated)
    } else {
        None
    }
}

/// Whether a target is machine-wide or belongs to one user, for Rule T (§5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetScope {
    /// `HKLM`, Program Files, ProgramData outside the user's own vendor folder, services, tasks, firewall
    /// rules. Evidence from user-writable sources never attributes these at Tier A.
    Machine,
    /// A user's hive or a path inside a user's profile.
    PerUser,
}

impl TargetScope {
    /// The scope of a registry target in `hive`: per-user only for the hive of a user account. `HKLM` and
    /// the hives of the system accounts (`.DEFAULT`, `S-1-5-18`, …) are machine scope.
    #[must_use]
    pub fn of_hive(hive: &Hive) -> Self {
        match hive.sid() {
            Some(sid) if !hive.is_machine() && is_user_account_sid(sid) => TargetScope::PerUser,
            _ => TargetScope::Machine,
        }
    }

    /// `self`, or `Machine` when `target` is machine-wide by its own spelling whatever the caller said: a
    /// registry path that is not below `HKU\<SID of a user account>[_Classes]` (so `HKLM`, and also the
    /// hives of the system accounts such as `HKU\.DEFAULT` and `HKU\S-1-5-18`, which no ordinary user can
    /// write), a service, a task or a firewall rule. File paths and packages cannot be classified without
    /// system facts, so for those the caller's value stands.
    #[must_use]
    pub fn or_machine_for(self, target: &Target) -> Self {
        let forced_machine = match target {
            Target::RegKey { path }
            | Target::RegValue { path, .. }
            | Target::RegValueChanged { path, .. }
            | Target::RegMultiSzSegment { path, .. } => !is_user_hive_path(path),
            Target::Service { .. } | Target::Task { .. } | Target::FirewallRule { .. } => true,
            Target::Path { .. } | Target::AppxPackage { .. } => false,
        };
        if forced_machine {
            TargetScope::Machine
        } else {
            self
        }
    }
}

/// Whether `sid` names an ordinary user account: a local or domain account (`S-1-5-21-…`) or an Entra ID
/// account (`S-1-12-1-…`), with or without the `_Classes` suffix of the classes hive. The system accounts
/// (`S-1-5-18`, `-19`, `-20`), `.DEFAULT` and anything unrecognised are not: their hives are not writable
/// by the users Rule T is about, so they are machine scope.
fn is_user_account_sid(sid: &str) -> bool {
    let has_prefix = |prefix: &str| {
        sid.len() > prefix.len()
            && sid
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    has_prefix("S-1-5-21-") || has_prefix("S-1-12-1-")
}

/// Whether the registry path `path` lies in a user account's hive: `HKU\<sid>` or `HKU\<sid>_Classes`,
/// optionally followed by a subkey, with `<sid>` passing [`is_user_account_sid`].
fn is_user_hive_path(path: &str) -> bool {
    let in_hku = path
        .get(..4)
        .is_some_and(|root| root.eq_ignore_ascii_case("HKU\\"));
    let hive = path
        .get(4..)
        .and_then(|rest| rest.split('\\').next())
        .unwrap_or("");
    in_hku && is_user_account_sid(hive)
}

/// What the policy needs to know besides the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PolicyCtx {
    /// The situation the scan runs in (§5.1).
    pub mode: ScanMode,
    /// The verify-gone result of the run. Only [`VerifyGone::is_passed`] is consulted.
    pub verify_gone: VerifyGone,
    /// Whether the candidate's target is machine-wide or per-user, as classified by the caller from the
    /// canonical target (hive, or path class).
    pub target_scope: TargetScope,
    /// The trust of the baseline view the candidates were found with (P-BL-1, see the module docs). Only
    /// Merged and Local change a decision: they cap absence-dependent evidence on registry keys. Exact and
    /// None decide alike, as policy `m1b.1` did. A caller whose scan mixes a view and a fingerprint
    /// harvested with another one passes `BaselineTrust::for_policy(scan, harvest)`.
    pub baseline_trust: BaselineTrust,
}

/// P-BL-1: whether `evidence` about `target` is under the baseline trust cap, so that it does not support
/// Safe (see the module docs). True iff the evidence is of an absence-dependent kind for this target
/// (only ever a registry key) and either `trust` is inferred (Merged or Local) or the evidence declares an
/// inferred absence itself ([`explain::declares_inferred`]).
#[must_use]
pub fn is_capped(evidence: &Evidence, target: &Target, trust: BaselineTrust) -> bool {
    evidence.is_absence_dependent(target)
        && (trust.is_inferred() || explain::declares_inferred(evidence))
}

/// Order of the bands from worst to best: Blocked < Weak < Likely < Safe. "Raising a band" means a higher
/// rank.
#[must_use]
pub fn rank(band: Band) -> u8 {
    match band {
        Band::Blocked => 0,
        Band::Weak => 1,
        Band::Likely => 2,
        Band::Safe => 3,
    }
}

/// The tier `evidence` counts as for a target of `target_scope` (rule 1 of the module docs).
#[must_use]
pub fn effective_tier(evidence: &Evidence, target_scope: TargetScope) -> Tier {
    let mut tier = evidence.tier.at_most(evidence.kind.default_tier());
    if !evidence.kind.scope().contains(evidence.scope) {
        tier = tier.at_most(Tier::B);
    }
    if target_scope == TargetScope::Machine && evidence.trust == SourceTrust::UserWritable {
        // Rule T.
        tier = tier.at_most(Tier::B);
    }
    tier
}

/// Whether `action` is one that can be carried out on `target`. `ReportOnly` fits nothing.
#[must_use]
pub fn action_fits(action: Action, target: &Target) -> bool {
    matches!(
        (action, target),
        (
            Action::Quarantine | Action::RemoveDirIfEmpty,
            Target::Path { .. }
        ) | (
            Action::DeleteKey | Action::RemoveDirIfEmpty,
            Target::RegKey { .. }
        ) | (Action::DeleteValue, Target::RegValue { .. })
            | (Action::EditSegment, Target::RegMultiSzSegment { .. })
            | (Action::RemovePackage, Target::AppxPackage { .. })
            | (
                Action::DeleteKey,
                Target::Service { .. } | Target::Task { .. } | Target::FirewallRule { .. }
            )
    )
}

/// The scope evidence must have to support `target`; `None` when nothing can (the truth-only
/// `RegValueChanged`). Services, tasks and firewall rules need `Scope::Object`, and only
/// `OwnedSystemObject` supports them (P-OBJ-1, see [`decide`]).
fn support_scope(target: &Target) -> Option<Scope> {
    match target {
        Target::RegValueChanged { .. } => None,
        other => Scope::of(other),
    }
}

/// Decides one candidate: band, preselection, score and explanation (§5.8). Pure.
///
/// Any decision already stored in `candidate` is ignored.
#[must_use]
pub fn decide(candidate: &Candidate, ctx: &PolicyCtx) -> Decision {
    let c = candidate;
    let total = score(&c.evidence).total();
    if c.has_hard_blocker() {
        return Decision {
            band: Band::Blocked,
            preselected: false,
            score: total,
            explanation: explain::render_joined(c, Band::Blocked, &[]),
            preselection_reasons: explain::render(c, Band::Blocked, &[]),
        };
    }

    let target_scope = ctx.target_scope.or_machine_for(&c.target);
    let needed = support_scope(&c.target);
    // A service, task or firewall rule (P-OBJ-1).
    let typed_object = needed == Some(Scope::Object);
    let tier_of = |e: &Evidence| effective_tier(e, target_scope);
    // P-BL-1: evidence that rests on inferred absence.
    let capped = |e: &Evidence| is_capped(e, &c.target, ctx.baseline_trust);
    // What `supports` would say without the cap.
    let supports_uncapped = |e: &Evidence| {
        tier_of(e) == Tier::A
            && Some(e.scope) == needed
            && effective_weight(e) > 0
            && (e.kind != EvidenceKind::EmptyAfterPlan || c.action == Action::RemoveDirIfEmpty)
            // P-OBJ-1: only the harvest's record of the object speaks for a typed object; an installer
            // record or any other evidence recorded with Object scope does not.
            && (!typed_object || e.kind == EvidenceKind::OwnedSystemObject)
    };
    // M4 (I5, I6): a knowledge rule or evidence of an unvalidated scanner never supports Safe.
    let supports = |e: &Evidence| supports_uncapped(e) && !capped(e) && !is_suggestion(e);

    let any_tier_a = c.evidence.iter().any(|e| tier_of(e) == Tier::A);
    let supported = c.evidence.iter().any(supports);
    // Only suggestions (M4) would have supported: no "different kind of item" note then.
    let support_withheld = !supported
        && c.evidence
            .iter()
            .any(|e| supports_uncapped(e) && !capped(e) && is_suggestion(e));
    // The cap is in play only for positive evidence, not a display-only observation or Ai note.
    let cap_applies = c
        .evidence
        .iter()
        .any(|e| e.tier != Tier::Ai && capped(e) && effective_weight(e) > 0);
    let cap_unstated = cap_applies
        && !c
            .blockers
            .iter()
            .any(|b| matches!(b, Blocker::BaselineInferred));
    // The cap alone took the support away: without it some capped evidence would have supported.
    let support_capped = !supported && c.evidence.iter().any(|e| supports_uncapped(e) && capped(e));
    // The score that may carry the item into Safe: capped evidence (P-BL-1) and suggestions (M4) do not
    // count. Dropping positive evidence never raises a score, so this is at most `total`, and equal to it
    // when nothing is capped and nothing is a suggestion.
    let uncapped_score = if cap_applies {
        score_where(&c.evidence, |e| !capped(e)).total()
    } else {
        total
    };
    let safe_score = score_where(&c.evidence, |e| !capped(e) && !is_suggestion(e)).total();
    let rule_t_applied = c
        .evidence
        .iter()
        .any(|e| tier_of(e) != Tier::A && effective_tier(e, TargetScope::PerUser) == Tier::A);
    // A removal that cannot be undone is never ticked for the user (§5.6 SYS-APPX, §5.11), whether or not
    // the producer remembered to attach the `ReversibilityNone` blocker.
    let irreversible = c.reversibility == Reversibility::None || c.action == Action::RemovePackage;
    let irreversible_unstated = irreversible
        && !c
            .blockers
            .iter()
            .any(|b| matches!(b, Blocker::ReversibilityNone));
    // P-OBJ-2: a typed object whose undo is only partial (a service account's stored password, a task's
    // stored credentials, a firewall rule re-created under a new id) counts as carrying the
    // `ReversibilityPartial` blocker, whether or not its scanner attached it. Other targets keep the M1a
    // rule, under which `Partial` alone does not stop Safe.
    let partial = typed_object && c.reversibility == Reversibility::Partial;
    let partial_unstated = partial
        && !c
            .blockers
            .iter()
            .any(|b| matches!(b, Blocker::ReversibilityPartial));
    let soft = c.has_soft_blocker() || irreversible || partial;
    // Only evidence about the segment itself declares it: Value scope, or the segment taken as a path
    // (`InsideInstallRoot`). A manifest record about the key that holds the list says nothing about one
    // entry of it.
    let declared_segment = is_declared_segment_edit(
        c.action,
        &c.target,
        c.evidence
            .iter()
            .filter(|e| {
                tier_of(e) == Tier::A
                    && effective_weight(e) > 0
                    // M4 (I5, I6): a suggestion never earns the harm exception.
                    && !is_suggestion(e)
                    && (e.scope == Scope::Value || e.kind == EvidenceKind::InsideInstallRoot)
            })
            .map(|e| e.kind),
    );
    let harm = effective_harm(c.harm, declared_segment);
    // `System` is never Safe, except for a typed object, which is `System` by nature and is held to
    // P-OBJ-1 instead (`OwnedSystemObject` support above, no soft blocker, `Full` undo, harm <= Low).
    let category_ok = match c.category {
        Category::UserData => false,
        Category::System => typed_object,
        _ => true,
    };
    let actionable = action_fits(c.action, &c.target);
    let exact_full_name = c
        .evidence
        .iter()
        .any(|e| e.kind == EvidenceKind::ExactFullName && e.tier != Tier::Ai);

    // The app's own data folder, named after the product below its vendor's folder
    // (`%APPDATA%\<Vendor>\<Product>`): shown, never preselected (§1.4). It is user data with the
    // `UserData` blocker, so it can never be Safe; what the score would say about deleting it
    // unseen (programs inside, many files) is what "shown, not ticked" already says, and a
    // hidden profile is a leftover nobody gets to decide about. The evidence is about this
    // exact folder: the vendor's folder itself (`VendorContainer`) and a sibling product's
    // folder do not carry it. A folder with a generic name is not lifted.
    let product_data_folder = c.category == Category::UserData
        && matches!(c.target, Target::Path { .. })
        && c.blockers.iter().any(|b| matches!(b, Blocker::UserData))
        && c.evidence.iter().any(|e| {
            e.kind == EvidenceKind::ProductSubfolderOfVendor
                && e.tier != Tier::Ai
                && effective_weight(e) > 0
        })
        && !c
            .evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::GenericName);

    let mut notes: Vec<Note> = Vec::new();
    let strong = supported && safe_score >= SAFE_MIN && !soft;
    let safe = strong && harm <= Harm::Low && category_ok && actionable;
    let mut band = if safe {
        Band::Safe
    } else if (any_tier_a && (soft || c.harm >= Harm::Medium))
        || total >= LIKELY_MIN
        || exact_full_name
        || product_data_folder
    {
        Band::Likely
    } else {
        Band::Weak
    };

    // Why an item with Tier A evidence is not Safe, where no blocker line already says so.
    if !supported && rule_t_applied {
        notes.push(Note::UserWritableSource);
    } else if !supported && any_tier_a && !support_capped && !support_withheld {
        notes.push(Note::ScopeMismatch);
    }
    // M4: the item would have been Safe had the suggestions counted; say which kind held it back.
    let safe_with_suggestions = !safe
        && (supported || support_withheld)
        && uncapped_score >= SAFE_MIN
        && !soft
        && harm <= Harm::Low
        && category_ok
        && actionable;
    if safe_with_suggestions {
        if c.evidence.iter().any(|e| {
            e.kind != EvidenceKind::KnowledgeRule
                && !is_trace_suggestion(e)
                && has_unvalidated_stamp(e)
        }) {
            notes.push(Note::ScannerNotValidated);
        }
        if c.evidence
            .iter()
            .any(|e| is_trace_suggestion(e) && effective_weight(e) > 0)
        {
            notes.push(Note::TraceNotValidated);
        }
        if c.evidence
            .iter()
            .any(|e| e.kind == EvidenceKind::KnowledgeRule && e.tier != Tier::Ai)
        {
            notes.push(Note::KnowledgeRuleOnly);
        }
    }
    if strong && !category_ok {
        notes.push(Note::CategoryNeverPreselected);
    } else if strong && harm > Harm::Low {
        notes.push(Note::HarmAboveLow);
    } else if strong && !actionable {
        notes.push(Note::NotActionable);
    }
    if irreversible_unstated {
        notes.push(Note::CannotBeUndone);
    }
    if partial_unstated {
        notes.push(Note::PartialUndo);
    }
    // P-BL-1 without the carrier: say why the item is not ticked. An item that is Safe on its other
    // evidence alone is not under the cap and gets no such line.
    if cap_unstated && !safe {
        notes.push(Note::BaselineInferred);
    }
    if declared_segment && c.harm == Harm::Medium {
        notes.push(Note::DeclaredSegment);
    }

    // I5 (M4): a scanner without rig coverage never emits Safe.
    let unvalidated = is_unvalidated_scanner(&c.scanner);
    if band == Band::Safe && unvalidated {
        band = Band::Likely;
        notes.push(Note::ScannerNotValidated);
    }

    // Caps by origin.
    if band == Band::Safe && c.origin == Origin::Signature {
        band = Band::Likely;
        notes.push(Note::SignatureCap);
    }

    // Mode rules.
    if band == Band::Safe && ctx.mode == ScanMode::External {
        // Capped evidence (P-BL-1) and suggestions (M4) count no more here than in rule 3.
        let admin =
            |e: &Evidence| e.trust == SourceTrust::AdminOnly && !capped(e) && !is_suggestion(e);
        let admin_supported = c.evidence.iter().any(|e| admin(e) && supports(e));
        if !admin_supported || score_where(&c.evidence, admin).total() < SAFE_MIN {
            band = Band::Likely;
            notes.push(Note::ExternalNeedsAdminSource);
        }
    }
    if band == Band::Safe {
        if ctx.mode == ScanMode::Forced {
            band = Band::Likely;
            notes.push(Note::ForcedMode);
        } else if !ctx.verify_gone.is_passed() {
            band = Band::Likely;
            notes.push(Note::NotVerifiedGone);
        }
    }

    // A negative AI note moves the item down one band; it never moves anything up.
    let ai_negative = c
        .evidence
        .iter()
        .any(|e| e.tier == Tier::Ai && e.weight < 0);
    if ai_negative {
        let lowered = match band {
            Band::Safe => Band::Likely,
            Band::Likely if !exact_full_name => Band::Weak,
            other => other,
        };
        if lowered != band {
            band = lowered;
            notes.push(Note::AiLowered);
        }
    }

    // The unvalidated-scanner test again, belt and braces: such a candidate cannot be Safe here.
    let preselected = band == Band::Safe && c.origin != Origin::ProbeAgent && !unvalidated;
    if band == Band::Safe && !preselected {
        notes.push(Note::AgentProposed);
    }

    let mut preselection_reasons = Vec::new();
    if !preselected {
        preselection_reasons.extend(c.blockers.iter().map(explain::blocker_line));
        for note in notes.iter().filter(|&&note| note != Note::DeclaredSegment) {
            let reason = explain::note_line(*note);
            if !preselection_reasons.iter().any(|line| line == reason) {
                preselection_reasons.push(reason.to_owned());
            }
        }
        if !supported && !any_tier_a {
            preselection_reasons
                .push("Purge found no strong record tying this item to the program.".into());
        }
        if safe_score < SAFE_MIN {
            preselection_reasons.push(format!(
                "The evidence scores {safe_score} for automatic selection. It needs at least {SAFE_MIN}."
            ));
        }
        let mode_reason = if ctx.mode == ScanMode::Forced {
            Some(Note::ForcedMode)
        } else if !ctx.verify_gone.is_passed() {
            Some(Note::NotVerifiedGone)
        } else {
            None
        };
        if let Some(note) = mode_reason.filter(|note| !notes.contains(note)) {
            preselection_reasons.push(explain::note_line(note).to_owned());
        }
        if preselection_reasons.is_empty() {
            preselection_reasons
                .push("The available evidence falls short of the Safe rating.".into());
        }
    }

    Decision {
        band,
        preselected,
        score: total,
        explanation: explain::render_joined(c, band, &notes),
        preselection_reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn band_ranks_are_ordered() {
        assert!(rank(Band::Blocked) < rank(Band::Weak));
        assert!(rank(Band::Weak) < rank(Band::Likely));
        assert!(rank(Band::Likely) < rank(Band::Safe));
    }

    #[test]
    fn target_scope_helpers() {
        assert_eq!(TargetScope::of_hive(&Hive::Hklm), TargetScope::Machine);
        assert_eq!(
            TargetScope::of_hive(&Hive::Hku("S-1-5-21-1".into())),
            TargetScope::PerUser
        );
        assert_eq!(
            TargetScope::of_hive(&Hive::HkuClasses("S-1-5-21-1".into())),
            TargetScope::PerUser
        );
        let key = |path: &str| Target::RegKey { path: path.into() };
        let user = TargetScope::PerUser;
        assert_eq!(
            user.or_machine_for(&key(r"HKLM\SOFTWARE\X")),
            TargetScope::Machine
        );
        assert_eq!(
            user.or_machine_for(&key(r"hklm\SOFTWARE\X")),
            TargetScope::Machine
        );
        assert_eq!(
            user.or_machine_for(&key(r"HKCU\Software\X")),
            TargetScope::Machine
        );
        assert_eq!(user.or_machine_for(&key("HK")), TargetScope::Machine);
        assert_eq!(
            user.or_machine_for(&key(r"HKU\S-1-5-21-1\Software\X")),
            user
        );
        assert_eq!(user.or_machine_for(&key(r"hku\S-1-5-21-1_Classes\x")), user);
        assert_eq!(
            user.or_machine_for(&Target::Service { name: "svc".into() }),
            TargetScope::Machine
        );
        assert_eq!(
            user.or_machine_for(&Target::Task {
                path: r"\V\T".into()
            }),
            TargetScope::Machine
        );
        assert_eq!(
            user.or_machine_for(&Target::Path {
                path: r"C:\Program Files\X".into()
            }),
            user
        );
        let machine = TargetScope::Machine;
        assert_eq!(
            machine.or_machine_for(&key(r"HKU\S-1-5-21-1\Software\X")),
            machine
        );
        // Hives of the system accounts, and anything that is not a user account's SID, are machine scope.
        for system in [
            r"HKU\.DEFAULT\Software\X",
            r"HKU\S-1-5-18\Software\X",
            r"HKU\S-1-5-19\Environment",
            r"HKU\S-1-5-20_Classes\x",
            r"HKU\S-1-5-21-\x",
            r"HKU\\Software\X",
            r"HKU\",
            r"HKU\Software",
            "HKU\\\u{e9}",
            "HK\u{e9}\\S-1-5-21-1",
        ] {
            assert_eq!(user.or_machine_for(&key(system)), machine, "{system}");
        }
        assert_eq!(
            user.or_machine_for(&key(r"HKU\S-1-12-1-1-2-3-4\Software\X")),
            user
        );
        assert_eq!(user.or_machine_for(&key(r"HKU\S-1-5-21-1")), user);
        for sid in [".DEFAULT", "S-1-5-18", "S-1-5-19", "S-1-5-20", ""] {
            assert_eq!(TargetScope::of_hive(&Hive::Hku(sid.into())), machine);
            assert_eq!(TargetScope::of_hive(&Hive::HkuClasses(sid.into())), machine);
        }
    }

    #[test]
    fn effective_tier_rules() {
        let new = |kind, scope, trust| Evidence::new(kind, scope, trust, "s").unwrap();
        let admin = new(
            EvidenceKind::HarvestedToken,
            Scope::Key,
            SourceTrust::AdminOnly,
        );
        let user = new(
            EvidenceKind::HarvestedToken,
            Scope::Key,
            SourceTrust::UserWritable,
        );
        assert_eq!(effective_tier(&admin, TargetScope::Machine), Tier::A);
        assert_eq!(effective_tier(&user, TargetScope::Machine), Tier::B);
        assert_eq!(effective_tier(&user, TargetScope::PerUser), Tier::A);
        // A stored tier above the table is not believed.
        let mut inflated = new(
            EvidenceKind::NameTokenExact,
            Scope::Key,
            SourceTrust::AdminOnly,
        );
        inflated.tier = Tier::A;
        assert_eq!(effective_tier(&inflated, TargetScope::PerUser), Tier::C);
        // A scope the table does not allow for the kind is at most Tier B.
        let mut wrong = new(
            EvidenceKind::PointsIntoInstallRoot,
            Scope::Value,
            SourceTrust::AdminOnly,
        );
        wrong.scope = Scope::Key;
        assert_eq!(effective_tier(&wrong, TargetScope::PerUser), Tier::B);
        // Rule T never raises a weaker tier.
        let chained =
            Evidence::chained(Tier::C, Scope::Value, SourceTrust::UserWritable, "s").unwrap();
        assert_eq!(effective_tier(&chained, TargetScope::Machine), Tier::C);
        let mut ai = admin.clone();
        ai.tier = Tier::Ai;
        assert_eq!(effective_tier(&ai, TargetScope::Machine), Tier::Ai);
    }

    #[test]
    fn action_and_target_must_fit() {
        let path = Target::Path {
            path: r"C:\x".into(),
        };
        let key = Target::RegKey {
            path: r"HKLM\x".into(),
        };
        let value = Target::RegValue {
            path: r"HKLM\x".into(),
            name: "v".into(),
        };
        let package = Target::AppxPackage {
            full_name: "p".into(),
        };
        assert!(action_fits(Action::Quarantine, &path));
        assert!(action_fits(Action::RemoveDirIfEmpty, &path));
        assert!(action_fits(Action::RemoveDirIfEmpty, &key));
        assert!(action_fits(Action::DeleteKey, &key));
        assert!(action_fits(Action::DeleteValue, &value));
        assert!(action_fits(Action::RemovePackage, &package));
        assert!(!action_fits(Action::DeleteKey, &path));
        assert!(!action_fits(Action::Quarantine, &key));
        assert!(!action_fits(Action::DeleteKey, &value));
        assert!(!action_fits(Action::EditSegment, &value));
        for target in [&path, &key, &value, &package] {
            assert!(!action_fits(Action::ReportOnly, target));
        }
    }
}
