//! A suggestion's way through the engine (docs/M6_PLAN.md §2.4, invariant A2): an assistant names a
//! place ([`Probe`]: a [`ProbeBase`] token and plain segments); the engine looks there with its own
//! rules and either lists the place as a candidate on its own evidence, or says why not.
//!
//! [`evaluate`] takes one probe through these steps, the first that refuses deciding the verdict:
//!
//! 1. **Form, again.** The probe's number, segment count and base kind ([`Probe::check`]), every
//!    segment re-read by the [`PlaceSegment`] rules and the base by [`ProbeBase::new`]: `PROBE-FORM`.
//!    A per-user base needs the [`RedactEnv`]'s user to be the scan's user (`PROBE-FORM`).
//! 2. **Expansion and canonicalisation.** The base is written out from the broker's own values for the
//!    scan user ([`Probe::location`], never a path from the caller or the process environment) and
//!    canonicalised by `purge-guard` (`canon.<code>` when it does not; `PROBE-FORM` for a token this
//!    machine lacks, or a short name the base brought in). A directory must lie below the base's own
//!    canonical location, and a key in a user hive must be in the scan user's (`OtherProfile`).
//! 3. **The guard's hard rules** on the canonical target: the deny-list without exemptions (the
//!    rule's id), the structural containers (`StructuralContainer`), another account's profile
//!    (`OtherProfile`).
//! 4. **It exists**, as the kind the probe names, and neither it nor a folder or key between the base
//!    and it is a link (`PROBE-MISSING`, `ReparseMismatch`, `RegLink`).
//! 5. **Not listed already**: a target the scan (or an earlier probe of the same call) lists is
//!    `duplicate {id}` of that candidate, never a second one.
//! 6. **The engine's own evidence** ([`evaluate_location`]). Being suggested is not evidence: nothing
//!    of the probe (its reason, its number, the model) enters the candidate. Nothing attributes the
//!    place: `PROBE-NO-EVIDENCE`.
//! 7. **Sealed like a scanner's candidate** ([`ScanCtx::run`]: the value rule, the file identity, the
//!    MSI blockers), with `Origin::ProbeAgent` and scanner id [`SCANNER`]. A hard blocker refuses it
//!    with the blocker's id ([`rule_id`]).
//!
//! What comes out is an undecided [`Candidate`]. The broker (M6-BROKER) puts it through the same
//! `purge_plan::decide` as every other candidate, with the scan's list, and answers the caller with
//! [`settle`] on the decided candidate: a hard block found there is a refusal as well. `purge-policy`
//! never preselects a `ProbeAgent` candidate (band rule 8), so a suggested item is unticked whatever
//! its band; it is Safe only on the engine's own Tier A evidence, and a folder outside an
//! InstallRoot is user data (I8) and so never Safe.

use std::sync::atomic::{AtomicBool, Ordering};

use purge_guard::canon::{GuardEnv, canon_key, canon_path};
use purge_guard::deny::{DenyList, Exemptions};
use purge_guard::{containers, prefix};
use purge_model::agent::{
    MAX_PROBES, PROBE_FORM, PROBE_MISSING, PROBE_NO_EVIDENCE, PlaceSegment, Probe, ProbeBase,
    ProbeKind, ProbeVerdict, RedactEnv,
};
use purge_model::{Band, Blocker, Candidate, Origin, Target};

use crate::framework::{AppIdentityView, RootSpec, ScanCtx, Scanner, evaluate_location};

/// The scanner id of a candidate an assistant suggested. Not a catalog scanner: it reads only the
/// places it is handed. Its candidates carry `Origin::ProbeAgent`, which is what the policy, the
/// view and the consent dialog read.
pub const SCANNER: &str = "PROBE-AGENT";

/// The rule id [`settle`] answers for a candidate that comes back from the plan undecided, not
/// suggested, or ticked: the broker handed it something other than what [`evaluate`] made.
pub const PROBE_UNSETTLED: &str = "PROBE-UNSETTLED";

/// What [`evaluate`] reads: the scan, the app, and the broker's own values for the scan user.
#[derive(Clone, Copy)]
pub struct ProbeEnv<'a> {
    /// The scan's context (its sources, fingerprint, baseline, guard layout and other apps).
    pub scan: &'a ScanCtx<'a>,
    /// The app being cleaned.
    pub app: &'a AppIdentityView,
    /// The scan user's folders and SID, as the broker built them for the scan's agent view.
    pub redact: &'a RedactEnv,
    /// The guard's deny-list, compiled for [`ScanCtx::guard`].
    pub deny: &'a DenyList,
    /// The candidates the scan lists (decided or not); a probe of one of them is a duplicate.
    pub listed: &'a [Candidate],
}

/// What became of one probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// The engine found its own evidence: a new, undecided candidate with `Origin::ProbeAgent`. The
    /// broker decides it with the scan's list and answers with [`settle`].
    Candidate(Box<Candidate>),
    /// A duplicate or a refusal; never a candidate.
    Verdict(ProbeVerdict),
}

impl ProbeOutcome {
    fn rejected(rule_id: impl Into<String>) -> Self {
        ProbeOutcome::Verdict(ProbeVerdict::Rejected {
            rule_id: rule_id.into(),
        })
    }

    /// The new candidate, if the probe made one.
    pub fn candidate(&self) -> Option<&Candidate> {
        match self {
            ProbeOutcome::Candidate(c) => Some(c),
            ProbeOutcome::Verdict(_) => None,
        }
    }

    /// The verdict, if the probe made no candidate.
    pub fn verdict(&self) -> Option<&ProbeVerdict> {
        match self {
            ProbeOutcome::Candidate(_) => None,
            ProbeOutcome::Verdict(v) => Some(v),
        }
    }
}

/// The rule id a refusal on `blocker` carries: a deny rule's own id, otherwise the blocker's kind.
pub fn rule_id(blocker: &Blocker) -> String {
    match blocker {
        Blocker::DenyListed { rule } => rule.clone(),
        other => other.name().to_owned(),
    }
}

/// Takes one probe through the steps of the module docs.
pub fn evaluate(env: &ProbeEnv<'_>, probe: &Probe) -> ProbeOutcome {
    evaluate_with(env, probe, &[])
}

/// Takes the probes of one call through [`evaluate`], in order. A probe of a place an earlier probe of
/// the call made a candidate of is a duplicate of that candidate. The probes past [`MAX_PROBES`] and
/// a probe whose number came before are refused (`PROBE-FORM`) without being looked at.
pub fn evaluate_all(env: &ProbeEnv<'_>, probes: &[Probe]) -> Vec<(u8, ProbeOutcome)> {
    let mut made: Vec<Candidate> = Vec::new();
    let mut seen = [false; MAX_PROBES + 1];
    let mut out = Vec::with_capacity(probes.len());
    for (i, probe) in probes.iter().enumerate() {
        let slot = seen.get_mut(usize::from(probe.id));
        let repeated = match slot {
            Some(slot) => std::mem::replace(slot, true),
            None => false,
        };
        if i >= MAX_PROBES || repeated {
            out.push((probe.id, ProbeOutcome::rejected(PROBE_FORM)));
            continue;
        }
        let outcome = evaluate_with(env, probe, &made);
        if let ProbeOutcome::Candidate(c) = &outcome {
            made.push((**c).clone());
        }
        out.push((probe.id, outcome));
    }
    out
}

/// The verdict on a probe's candidate once the plan has decided it (`purge_plan::decide` with the
/// scan's list): refused with the first hard blocker's id, otherwise `candidate {id}`. A candidate
/// that is undecided, not `ProbeAgent` or preselected is not one [`evaluate`] made and is refused
/// ([`PROBE_UNSETTLED`]).
pub fn settle(decided: &Candidate) -> ProbeVerdict {
    if let Some(blocker) = decided.blockers.iter().find(|b| b.is_hard()) {
        return ProbeVerdict::Rejected {
            rule_id: rule_id(blocker),
        };
    }
    let sound = decided.origin == Origin::ProbeAgent
        && decided
            .decision
            .as_ref()
            .is_some_and(|d| d.band != Band::Blocked && !d.preselected);
    if !sound {
        return ProbeVerdict::Rejected {
            rule_id: PROBE_UNSETTLED.to_owned(),
        };
    }
    ProbeVerdict::Candidate {
        id: decided.id.clone(),
    }
}

/// [`evaluate`], with `made` (candidates earlier probes of the call made) counted as listed.
fn evaluate_with(env: &ProbeEnv<'_>, probe: &Probe, made: &[Candidate]) -> ProbeOutcome {
    let scan = env.scan;
    let sid = scan.fp.user_sid.trim();
    // 1. Form, again.
    if !form_holds(probe) {
        return ProbeOutcome::rejected(PROBE_FORM);
    }
    let token = probe.base.token();
    if token.per_user() && !prefix::eq_ci(env.redact.user.sid.trim(), sid) {
        return ProbeOutcome::rejected(PROBE_FORM);
    }
    // 2. Expansion and canonicalisation.
    let (Some(base), Some(location)) = (env.redact.expand(token), probe.location(env.redact))
    else {
        return ProbeOutcome::rejected(PROBE_FORM);
    };
    let sid = (!sid.is_empty()).then_some(sid);
    let target = match canonical(scan.guard, probe.kind, &base, &location, sid) {
        Ok(target) => target,
        Err(rule) => return ProbeOutcome::rejected(rule),
    };
    // 3. The guard's hard rules.
    if let Some(rule) = env.deny.denying_rule(&target, &Exemptions::default()) {
        return ProbeOutcome::rejected(rule);
    }
    if let Some(blocker) = containers::check(&target, scan.guard) {
        return ProbeOutcome::rejected(rule_id(&blocker));
    }
    if let Target::Path { path } = &target
        && in_other_profile(path, scan.guard, sid)
    {
        return ProbeOutcome::rejected(
            Blocker::OtherProfile {
                user: String::new(),
            }
            .name(),
        );
    }
    // 4. It exists, and no link leads there.
    if let Err(rule) = exists(scan, &target, probe.rest.len()) {
        return ProbeOutcome::rejected(rule);
    }
    // 5. Not listed already.
    if let Some(listed) = env
        .listed
        .iter()
        .chain(made)
        .find(|c| scan.same_target(&c.target, &target))
    {
        return ProbeOutcome::Verdict(ProbeVerdict::Duplicate {
            id: listed.id.clone(),
        });
    }
    // 6 and 7. The engine's own evidence, sealed by the scanner driver.
    let directed = Directed {
        target,
        attributed: AtomicBool::new(false),
    };
    let mut found = scan.run(&directed, env.app);
    if !directed.attributed.load(Ordering::SeqCst) {
        return ProbeOutcome::rejected(PROBE_NO_EVIDENCE);
    }
    let Some(mut candidate) = found.pop() else {
        // Attributed, then dropped by the driver's sealing (a fault it logged).
        return ProbeOutcome::rejected(PROBE_NO_EVIDENCE);
    };
    candidate.origin = Origin::ProbeAgent;
    if let Some(blocker) = candidate.blockers.iter().find(|b| b.is_hard()) {
        return ProbeOutcome::rejected(rule_id(blocker));
    }
    ProbeOutcome::Candidate(Box::new(candidate))
}

/// Step 1: the probe's own checks, each segment re-read, the base re-checked.
fn form_holds(probe: &Probe) -> bool {
    probe.check().is_ok()
        && ProbeBase::new(probe.base.token()).is_ok()
        && probe
            .rest
            .iter()
            .all(|s| s.as_str().parse::<PlaceSegment>().is_ok())
}

/// Step 2: the canonical target of `location` (which starts with `base`, both written out from the
/// broker's values), or the rule that refuses it.
fn canonical(
    guard: &GuardEnv,
    kind: ProbeKind,
    base: &str,
    location: &str,
    sid: Option<&str>,
) -> Result<Target, String> {
    let canon_rule = |e: purge_guard::canon::CanonError| format!("canon.{}", e.code());
    match kind {
        ProbeKind::Dir => {
            let at = canon_path(location, guard, sid).map_err(canon_rule)?;
            let root = canon_path(base, guard, sid).map_err(canon_rule)?;
            // The segments refuse short names; one here came with the base, whose long name is
            // unknown, and a prefix test on it proves nothing.
            if at.needs_long_name || root.needs_long_name {
                return Err(PROBE_FORM.to_owned());
            }
            if !prefix::is_inside(&at.path, &root.path) {
                return Err(PROBE_FORM.to_owned());
            }
            Ok(Target::Path { path: at.path })
        }
        ProbeKind::Key => {
            let key = canon_key(location, None, guard, sid).map_err(canon_rule)?;
            if let Some(hive_sid) = key.hive.sid()
                && !sid.is_some_and(|me| prefix::eq_ci(me, hive_sid))
            {
                return Err(Blocker::OtherProfile {
                    user: String::new(),
                }
                .name()
                .to_owned());
            }
            Ok(Target::RegKey {
                path: key.key_path(),
            })
        }
    }
}

/// Whether `path` lies in another account's profile (its root, roaming or local application data)
/// rather than in the scan user's: the deepest profile directory holding it decides, as
/// `purge_plan::decide::other_profile_blocker` does. Without a scan user every profile is another's.
fn in_other_profile(path: &str, guard: &GuardEnv, sid: Option<&str>) -> bool {
    let mine = |other: &str| sid.is_some_and(|me| prefix::eq_ci(me.trim(), other.trim()));
    let bare = GuardEnv::default();
    let mut owner: Option<(bool, usize)> = None;
    for profile in &guard.profiles {
        for dir in [&profile.root, &profile.appdata, &profile.local_appdata] {
            if dir.trim().is_empty() {
                continue;
            }
            let Ok(dir) = canon_path(dir, &bare, None) else {
                // Where another account's folder is cannot be told: refuse what might be in it.
                if !mine(&profile.sid) {
                    return true;
                }
                continue;
            };
            if prefix::is_same_or_inside(path, &dir.path) {
                let depth = prefix::depth(&dir.path);
                let own = mine(&profile.sid);
                if owner.is_none_or(|(held, deepest)| {
                    depth > deepest || (depth == deepest && own && !held)
                }) {
                    owner = Some((own, depth));
                }
            }
        }
    }
    owner.is_some_and(|(own, _)| !own)
}

/// Step 4: the target and the folders or keys between the base and it (`below` of them, the target
/// included) exist, are of the probe's kind, and none is a link.
fn exists(scan: &ScanCtx<'_>, target: &Target, below: usize) -> Result<(), String> {
    let missing = || PROBE_MISSING.to_owned();
    match target {
        Target::Path { path } => {
            for at in tail_prefixes(path, below) {
                let meta = scan.fs.metadata(&at).map_err(|_| missing())?;
                if meta.is_reparse_point() {
                    return Err(Blocker::ReparseMismatch.name().to_owned());
                }
                // Every step is a folder; the probe names a directory, so the target is one too.
                if !meta.is_dir() {
                    return Err(missing());
                }
            }
            Ok(())
        }
        Target::RegKey { path } => {
            for at in tail_prefixes(path, below) {
                let info = scan.reg.key_info(&at).map_err(|_| missing())?;
                if info.is_link {
                    return Err(Blocker::RegLink.name().to_owned());
                }
            }
            Ok(())
        }
        _ => Err(missing()),
    }
}

/// The last `n` prefixes of a canonical path or key, shortest first, the whole included, leaving out
/// a drive root and the first two segments of a key (`HKLM\SOFTWARE`, `HKU\<sid>`): those are bases,
/// not steps of the probe.
fn tail_prefixes(path: &str, n: usize) -> Vec<String> {
    let segments: Vec<&str> = prefix::segments(path).collect();
    let floor = if segments.first().is_some_and(|s| s.ends_with(':')) {
        2
    } else {
        3
    };
    let start = segments.len().saturating_sub(n).max(floor).max(1);
    (start..=segments.len())
        .map(|len| segments[..len].join("\\"))
        .collect()
}

/// The one-target scanner a probe runs through [`ScanCtx::run`], so that its candidate is sealed
/// exactly as a catalog scanner's is.
struct Directed {
    target: Target,
    /// Whether [`evaluate_location`] found evidence that attributes the target.
    attributed: AtomicBool,
}

impl Scanner for Directed {
    fn id(&self) -> &'static str {
        SCANNER
    }

    /// None: it reads only the place it is handed, never a root of its own.
    fn captured_roots(&self) -> &[RootSpec] {
        &[]
    }

    fn scan(&self, ctx: &ScanCtx<'_>, app: &AppIdentityView) -> Vec<Candidate> {
        let builder = evaluate_location(ctx, app, SCANNER, self.target.clone());
        if !builder.has_attributing_evidence() {
            return Vec::new();
        }
        self.attributed.store(true, Ordering::SeqCst);
        vec![builder.build()]
    }
}

#[cfg(test)]
mod tests {
    use super::tail_prefixes;

    #[test]
    fn steps_below_the_base() {
        assert_eq!(
            tail_prefixes(r"C:\Users\tester\AppData\Roaming\Vendor\App", 2),
            [
                r"C:\Users\tester\AppData\Roaming\Vendor",
                r"C:\Users\tester\AppData\Roaming\Vendor\App"
            ]
        );
        assert_eq!(
            tail_prefixes(r"HKLM\SOFTWARE\App", 1),
            [r"HKLM\SOFTWARE\App"]
        );
        // A key whose spelling collapsed (`Software\Classes` to `<sid>_Classes`) never reaches the
        // hive's root.
        assert_eq!(
            tail_prefixes(r"HKU\S-1-5-21-1_Classes\X", 2),
            [r"HKU\S-1-5-21-1_Classes\X"]
        );
        assert_eq!(tail_prefixes(r"C:\App", 3), [r"C:\App"]);
    }
}
