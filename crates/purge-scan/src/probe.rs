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
//!    machine lacks, or a short name the base brought in). The place must lie strictly below the
//!    base's own canonical form (`PROBE-FORM`: `HKCU\Software` with `Classes` is the user's classes
//!    hive, whose own base is `HKCU\Software\Classes`), and a key in a user hive must be in the scan
//!    user's (`OtherProfile`).
//! 3. **The guard's hard rules** on the canonical target: the deny-list without exemptions (the
//!    rule's id), the structural containers (`StructuralContainer`), another account's profile
//!    (`OtherProfile`, by `purge_guard::profiles`, the plan's own test).
//! 4. **It exists**, as the kind the probe names, on a plain local fixed drive for a directory
//!    (`PROBE-NONLOCAL`). No folder or key leading to it is a link, including the base and the
//!    target itself (`PROBE-MISSING`, `ReparseMismatch`, `RegLink`); the 32-bit classes link Windows
//!    makes is passed through.
//! 5. **Not listed already**: a target the scan (or an earlier probe of the same call) lists is
//!    `duplicate {id}` of that candidate, never a second one.
//! 6. **The engine's own evidence** ([`evaluate_location`]). Being suggested is not evidence: nothing
//!    of the probe (its reason, its number, the model) enters the candidate. Nothing attributes the
//!    place: `PROBE-NO-EVIDENCE`.
//! 7. **Sealed like a scanner's candidate** ([`ScanCtx::run`]: the value rule, the file identity, the
//!    MSI blockers), with `Origin::ProbeAgent` and scanner id [`SCANNER`]. A hard blocker refuses it
//!    with the blocker's id ([`refusal_of`]).
//!
//! What comes out is an undecided [`Candidate`]. The broker (M6-BROKER) puts it through the same
//! `purge_plan::decide` as every other candidate, with the scan's list, and answers the caller with
//! [`settle`] on the one it made and the decided one: a hard block found there is a refusal as well.
//! The verdicts are for the UI; a model or outside client is told only their [`ProbeVerdict::answer`]. `purge-policy`
//! never preselects a `ProbeAgent` candidate (band rule 8), so a suggested item is unticked whatever
//! its band. [`SCANNER`] is one of `purge_policy::band::UNVALIDATED_SCANNERS` (I5): until the rig
//! covers suggestions an item is at most Likely, even on the engine's own Tier A evidence; and a
//! folder outside an InstallRoot is user data (I8) and so never Safe anyway.

use std::sync::atomic::{AtomicBool, Ordering};

use purge_guard::canon::{CanonKey, GuardEnv, canon_key, canon_path};
use purge_guard::deny::{DenyList, Exemptions};
use purge_guard::profiles::other_profile_sid;
use purge_guard::{containers, prefix};
use purge_model::agent::{
    MAX_PROBES, PROBE_FORM, PROBE_MISSING, PROBE_NO_EVIDENCE, PlaceSegment, Probe, ProbeBase,
    ProbeKind, ProbeVerdict, RedactEnv, RuleId, UntrustedString,
};
use purge_model::{Band, Blocker, Candidate, Origin, Target};
use purge_policy::explain::SCANNER_KEY;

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
    fn rejected(rule: &str) -> Self {
        ProbeOutcome::Verdict(refusal(rule))
    }

    fn blocked(blocker: &Blocker) -> Self {
        ProbeOutcome::Verdict(refusal_of(blocker))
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

/// The refusal for the rule id `rule`. A deny rule that names another program after a colon
/// (`fs.other-app-root:<app>`, that rule only) is split: the rule id without it, the program as the
/// verdict's `app`, which only the UI reads. A rule id outside the [`RuleId`] charset is refused as
/// `DenyListed`.
pub fn refusal(rule: &str) -> ProbeVerdict {
    match rule.split_once(':') {
        Some((id, app)) if id == OTHER_APP_ROOT => rejected(id, Some(app)),
        _ => rejected(rule, None),
    }
}

/// The deny rule of another installed app's root, whose id carries that app's name after a colon
/// (`purge_guard::deny`). No other rule id is split: one with a colon is refused as `DenyListed`.
const OTHER_APP_ROOT: &str = "fs.other-app-root";

/// The refusal on `blocker`: a deny rule's own id ([`refusal`]), otherwise the blocker's kind, with
/// the other program a blocker names as the verdict's `app`. Another account's name stays out.
pub fn refusal_of(blocker: &Blocker) -> ProbeVerdict {
    match blocker {
        Blocker::DenyListed { rule } => refusal(rule),
        Blocker::ReferencedByOtherApp { app }
        | Blocker::InsideOtherApp { app }
        | Blocker::ContainsOtherApp { app } => rejected(blocker.name(), Some(app)),
        other => rejected(other.name(), None),
    }
}

/// `Rejected` with the rule id `id` (`DenyListed` when it is no [`RuleId`]) and the program `app`.
fn rejected(id: &str, app: Option<&str>) -> ProbeVerdict {
    let rule_id = RuleId::new(id)
        .or_else(|| RuleId::new(DENY_LISTED))
        .expect("a blocker name is a rule id");
    ProbeVerdict::Rejected {
        rule_id,
        app: app
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(UntrustedString::unscrubbed),
    }
}

/// The blocker id of a deny rule.
const DENY_LISTED: &str = "DenyListed";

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
/// scan's list). `made` is the candidate [`evaluate`] made, `decided` what the plan gave back under its
/// id (a candidate id is a hash of the folded target, so a candidate the plan merged it into has the
/// same id):
///
/// - merged into a candidate of another scanner (that scanner leads the merge, or the merged evidence
///   names it under `SCANNER_KEY`): `duplicate {id}`, the place is listed already. The broker then
///   throws that decide result away and keeps the scan's list as it was;
/// - the probe's own candidate on the same target: refused with the first hard blocker's id,
///   otherwise `candidate {id}`;
/// - another id or target, or a candidate that is undecided, not `ProbeAgent` or preselected: not what
///   [`evaluate`] made, refused ([`PROBE_UNSETTLED`]).
pub fn settle(made: &Candidate, decided: &Candidate) -> ProbeVerdict {
    if decided.id != made.id {
        return refusal(PROBE_UNSETTLED);
    }
    let merged = decided.scanner != SCANNER
        || decided.evidence.iter().any(|e| {
            e.detail
                .get(SCANNER_KEY)
                .is_some_and(|scanner| scanner != SCANNER)
        });
    if merged {
        return ProbeVerdict::Duplicate {
            id: decided.id.clone(),
        };
    }
    if decided.target != made.target {
        return refusal(PROBE_UNSETTLED);
    }
    if let Some(blocker) = decided.blockers.iter().find(|b| b.is_hard()) {
        return refusal_of(blocker);
    }
    let sound = decided.origin == Origin::ProbeAgent
        && decided
            .decision
            .as_ref()
            .is_some_and(|d| d.band != Band::Blocked && !d.preselected);
    if !sound {
        return refusal(PROBE_UNSETTLED);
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
    let (target, steps) = match canonical(scan.guard, probe.kind, &base, &location, sid) {
        Ok(found) => found,
        Err(rule) => return ProbeOutcome::rejected(&rule),
    };
    // 3. The guard's hard rules.
    if let Some(rule) = env.deny.denying_rule(&target, &Exemptions::default()) {
        return ProbeOutcome::rejected(&rule);
    }
    if let Some(blocker) = containers::check(&target, scan.guard) {
        return ProbeOutcome::blocked(&blocker);
    }
    if other_profile_sid(&target, scan.guard, sid).is_some() {
        return ProbeOutcome::rejected(OTHER_PROFILE);
    }
    // 4. It exists, and no link leads there.
    if let Err(rule) = exists(scan, &target, &steps) {
        return ProbeOutcome::rejected(&rule);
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
        return ProbeOutcome::blocked(blocker);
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
/// broker's values) and the steps between the canonical base and it, shortest first, the target
/// included ([`exists`] reads them), or the rule that refuses it.
///
/// The place must lie strictly below its base, canonical form against canonical form. For a directory
/// the segment rules already make sure of it, and this only re-checks. For a key it is what refuses a
/// spelling the canonicalisation moves out of the base (`HKCU\Software` with `Classes` is the user's
/// `_Classes` hive, a base of its own); a key is compared by hive and path, not by view, so the
/// 32-bit view below a base (`HKLM\SOFTWARE\Classes` with `WOW6432Node`) stays below it.
fn canonical(
    guard: &GuardEnv,
    kind: ProbeKind,
    base: &str,
    location: &str,
    sid: Option<&str>,
) -> Result<(Target, Vec<String>), String> {
    let canon_rule = |e: purge_guard::canon::CanonError| format!("canon.{}", e.code());
    let (target, steps) = match kind {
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
            // A redirected base can itself be a junction, or sit below one. Check from the
            // drive down before asking the scanner to read the target.
            let drive = prefix::segments(&at.path).next().ok_or(PROBE_FORM)?;
            let steps = steps_below(drive, &at.path);
            (Target::Path { path: at.path }, steps)
        }
        ProbeKind::Key => {
            let key = canon_key(location, None, guard, sid).map_err(canon_rule)?;
            if let Some(hive_sid) = key.hive.sid()
                && !sid.is_some_and(|me| prefix::eq_ci(me, hive_sid))
            {
                return Err(OTHER_PROFILE.to_owned());
            }
            let root = canon_key(base, None, guard, sid).map_err(canon_rule)?;
            let steps = if key.hive == root.hive && prefix::is_inside(&key.path, &root.path) {
                key_steps(&key, "")
            } else {
                Vec::new()
            };
            (
                Target::RegKey {
                    path: key.key_path(),
                },
                steps,
            )
        }
    };
    if steps.is_empty() {
        return Err(PROBE_FORM.to_owned());
    }
    Ok((target, steps))
}

/// The keys from just below `root` (a path in `key`'s hive) down to `key`, each in `key`'s view, in
/// canonical spelling; none when `key` is not strictly below `root`.
fn key_steps(key: &CanonKey, root: &str) -> Vec<String> {
    steps_below(root, &key.path)
        .into_iter()
        .map(|path| {
            CanonKey {
                hive: key.hive.clone(),
                view: key.view,
                path,
            }
            .key_path()
        })
        .collect()
}

/// The blocker id of another account's place.
const OTHER_PROFILE: &str = "OtherProfile";

/// The one link Windows itself makes on the way to a key a probe may name: the 32-bit classes key
/// `HKLM\SOFTWARE\WOW6432Node\Classes` (a link to `HKLM\SOFTWARE\Classes\WOW6432Node`), which the
/// canonical form spells out. A step through it is no link the probe was led along (review N5).
const WINDOWS_KEY_LINKS: &[&str] = &[r"HKLM\SOFTWARE\WOW6432Node\Classes"];

/// Step 4: the target and the folders or keys leading to it (`steps`, from [`canonical`])
/// exist, are of the probe's kind, and none is a link (but for [`WINDOWS_KEY_LINKS`] on the way). No
/// step at all is `PROBE-FORM`.
fn exists(scan: &ScanCtx<'_>, target: &Target, steps: &[String]) -> Result<(), String> {
    let missing = || PROBE_MISSING.to_owned();
    if !matches!(target, Target::Path { .. } | Target::RegKey { .. }) {
        return Err(missing());
    }
    let Some(last) = steps.last() else {
        return Err(PROBE_FORM.to_owned());
    };
    if let Target::Path { path } = target {
        let drive = prefix::segments(path).next().ok_or(PROBE_FORM)?;
        if !scan.fs.on_local_fixed_drive(&format!(r"{drive}\")) {
            return Err("PROBE-NONLOCAL".to_owned());
        }
    }
    for at in steps {
        if matches!(target, Target::Path { .. }) {
            let meta = scan.fs.metadata(at).map_err(|_| missing())?;
            if meta.is_reparse_point() {
                return Err(Blocker::ReparseMismatch.name().to_owned());
            }
            // Every step is a folder; the probe names a directory, so the target is one too.
            if !meta.is_dir() {
                return Err(missing());
            }
        } else {
            let info = scan.reg.key_info(at).map_err(|_| missing())?;
            let windows_link = at != last && WINDOWS_KEY_LINKS.iter().any(|l| prefix::eq_ci(l, at));
            if info.is_link && !windows_link {
                return Err(Blocker::RegLink.name().to_owned());
            }
        }
    }
    Ok(())
}

/// The prefixes of the canonical `path` strictly longer than the canonical `root`, shortest first, the
/// whole included; none when `path` is not strictly inside `root`.
fn steps_below(root: &str, path: &str) -> Vec<String> {
    if !prefix::is_inside(path, root) {
        return Vec::new();
    }
    let floor = prefix::segments(root).count();
    let segments: Vec<&str> = prefix::segments(path).collect();
    (floor + 1..=segments.len())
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

    fn is_directed(&self) -> bool {
        true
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
    use purge_model::Blocker;
    use purge_model::agent::ProbeVerdict;

    use super::{refusal, refusal_of, steps_below};

    #[test]
    fn steps_below_the_base() {
        assert_eq!(
            steps_below(
                r"C:\Users\tester\AppData\Roaming",
                r"C:\Users\tester\AppData\Roaming\Vendor\App"
            ),
            [
                r"C:\Users\tester\AppData\Roaming\Vendor",
                r"C:\Users\tester\AppData\Roaming\Vendor\App"
            ]
        );
        assert_eq!(
            steps_below(r"HKLM\SOFTWARE", r"HKLM\SOFTWARE\App"),
            [r"HKLM\SOFTWARE\App"]
        );
        // `HKCU\Software` with `Classes` collapses to the classes hive, not below the base: no step,
        // which `exists` refuses (review N1).
        assert!(steps_below(r"HKU\S-1-5-21-1\Software", r"HKU\S-1-5-21-1_Classes").is_empty());
        assert!(steps_below(r"C:\App", r"C:\App").is_empty());
        assert!(steps_below(r"C:\App", r"C:\Other\App").is_empty());
    }

    fn parts(v: &ProbeVerdict) -> (&str, Option<String>) {
        match v {
            ProbeVerdict::Rejected { rule_id, app } => {
                (rule_id.as_str(), app.as_ref().map(ToString::to_string))
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_refusal_carries_its_rule_and_the_program_apart() {
        let other = refusal("fs.other-app-root:Mozilla Thunderbird");
        assert_eq!(
            parts(&other),
            ("fs.other-app-root", Some("Mozilla Thunderbird".to_owned()))
        );
        assert_eq!(parts(&refusal("PROBE-FORM")), ("PROBE-FORM", None));
        assert_eq!(
            parts(&refusal("canon.dot-segment")),
            ("canon.dot-segment", None)
        );
        // Outside the charset: the deny rule's kind, never the text.
        assert_eq!(parts(&refusal("kb.rule with spaces")), ("DenyListed", None));
        // Only the other-app-root rule is split at its colon.
        assert_eq!(parts(&refusal("kb.pack:rule")), ("DenyListed", None));
        let inside = refusal_of(&Blocker::InsideOtherApp {
            app: "Other Game".into(),
        });
        assert_eq!(
            parts(&inside),
            ("InsideOtherApp", Some("Other Game".to_owned()))
        );
        // Another account's name is never carried.
        let profile = refusal_of(&Blocker::OtherProfile { user: "bob".into() });
        assert_eq!(parts(&profile), ("OtherProfile", None));
        assert_eq!(
            parts(&refusal_of(&Blocker::DenyListed {
                rule: "fs.other-app-root:X".into()
            })),
            ("fs.other-app-root", Some("X".to_owned()))
        );
    }
}
