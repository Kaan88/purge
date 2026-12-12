//! The broker's assistant calls. A revision is a snapshot of the review, not permission to
//! change the machine. Every proposal commits against that revision or leaves it alone.

use std::collections::HashSet;
use std::sync::Arc;

use purge_engine::pipeline::{ScanContext, Sources};
use purge_model::agent::{
    self, AppFacts, PROBE_FORM, ProbeVerdict, RedactEnv, RedactProfile, RedactUser, ViewHead,
};
use purge_model::{
    Action, Candidate, Evidence, Fingerprint, InstallerKind, ResidueDoc, Target, Tier,
};
use purge_model::{AdviceDoc, AdviceItem, AdviceReason, AdviceSchema, AdviceVerdict, Band};
use purge_plan::collapse::nests_in;
use purge_plan::decide::{DecideCtx, decide};
use purge_plan::emit::ScanDoc;
use purge_rpc::assist::{
    AdviceRef, AgentViewParams, AgentViewResult, AnnotateParams, AnnotateResult, DropWhy, Dropped,
    MAX_ANNOTATE_CALLS, MAX_PROBE_CALLS, ProbeOutcome, ProbesParams, ProbesResult,
};
use purge_rpc::error::{ErrorData, ErrorObject, IdKind};
use purge_rpc::methods::{CandidateRef, Progress, ScanId, ServerNotification};
use purge_scan::probe::{self, PROBE_UNSETTLED, ProbeEnv};
use purge_source::types::KnownFolder;
use serde_json::Value;

use crate::scan::{Review, Scan};
use crate::serve::Ctx;
use crate::session::gone;
use crate::uninstall::{Flow, FlowHandler};

const NOTE_MODEL: &str = "assistant";
const NOTE_SOURCE: &str = "ai:assistant";
const NESTED: &str = "PROBE-NESTED";

pub(crate) struct Facts {
    pub(crate) context: Arc<ScanContext>,
    pub(crate) redact: RedactEnv,
    pub(crate) residue: ResidueDoc,
    pub(crate) app: AppFacts,
}

/// Stored fingerprints and folder scans may have no original inventory entry. Use only metadata
/// that the fingerprint can actually support.
pub(crate) fn app_facts(fp: &Fingerprint) -> AppFacts {
    let installer = if fp.burn.is_some() {
        InstallerKind::Burn
    } else if !fp.msi.is_empty() {
        InstallerKind::Msi
    } else if !fp.inno.is_empty() {
        InstallerKind::Inno
    } else {
        InstallerKind::Unknown
    };
    AppFacts {
        name: fp.app.display_name.clone(),
        publisher: None,
        version: None,
        installer,
    }
}

/// Identity caches can hold a UPN instead of a name. Its suffix is not a person's name; the
/// redactor already handles complete e-mail addresses in the view.
fn account_name(name: String) -> String {
    if let Some((local, domain)) = name.trim().split_once('@')
        && !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !local.chars().chain(domain.chars()).any(char::is_whitespace)
    {
        return local.to_owned();
    }
    name
}

/// These default domain labels describe a sign-in or workgroup type, not a specific host.
fn is_identity_domain(domain: &str) -> bool {
    let domain = domain.trim();
    !domain.eq_ignore_ascii_case("AzureAD") && !domain.eq_ignore_ascii_case("WORKGROUP")
}

/// Take the scan's place layout from its guard, including all profiles. The M3 pipe accepts only
/// the broker's own account; still check that the scan source represents the same SID.
pub(crate) fn redact_env(
    sources: Sources<'_>,
    context: &ScanContext,
    sid: &str,
) -> Option<RedactEnv> {
    if !sources.sys.user_sid().ok()?.eq_ignore_ascii_case(sid) {
        return None;
    }
    let guard = &context.guard;
    let me = guard.profile(sid)?;
    let folders = sources.sys.known_folders().ok()?;
    let folder = |f| folders.get(&f).filter(|s| !s.trim().is_empty()).cloned();
    let machine = sources.sys.machine_env().ok()?;
    let read = |key: &str, name: &str| sources.reg.value(key, name).ok().and_then(|v| v.string());
    let tcp = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    let mut computer_names: Vec<_> = machine
        .get("COMPUTERNAME")
        .cloned()
        .into_iter()
        .chain(context.env.get("COMPUTERNAME").cloned())
        .chain(
            context
                .env
                .get("USERDOMAIN")
                .filter(|name| is_identity_domain(name))
                .cloned(),
        )
        .chain(
            ["Hostname", "NV Hostname", "Domain", "NV Domain"]
                .into_iter()
                .filter_map(|n| read(tcp, n)),
        )
        .collect();
    let profiles = guard
        .profiles
        .iter()
        .map(|p| {
            let volatile = format!(r"HKU\{}\Volatile Environment", p.sid);
            let identity = format!(
                r"HKLM\SOFTWARE\Microsoft\IdentityStore\Cache\{0}\IdentityCache\{0}",
                p.sid
            );
            computer_names
                .extend(read(&volatile, "USERDOMAIN").filter(|name| is_identity_domain(name)));
            let mut names: Vec<_> = read(&volatile, "USERNAME")
                .into_iter()
                .chain(read(&identity, "UserName"))
                .chain(read(&identity, "DisplayName"))
                .chain(read(&identity, "SAMName"))
                .collect();
            if p.sid.eq_ignore_ascii_case(sid) {
                names.extend(context.env.get("USERNAME").cloned());
            }
            RedactProfile {
                sid: p.sid.clone(),
                root: p.root.clone(),
                names: names.into_iter().map(account_name).collect(),
            }
        })
        .collect();
    Some(RedactEnv {
        system_drive: guard.system_drive.clone(),
        program_files: guard.program_files.clone(),
        program_files_x86: guard.program_files_x86.clone(),
        common_program_files: folder(KnownFolder::ProgramFilesCommon),
        program_data: guard.program_data.clone(),
        public: folder(KnownFolder::Public),
        profiles_dir: guard.profiles_dir.clone(),
        user: RedactUser {
            sid: sid.to_owned(),
            profile: me.root.clone(),
            appdata: me.appdata.clone(),
            local_appdata: me.local_appdata.clone(),
            temp: context
                .env
                .get("TEMP")
                .filter(|s| !s.trim().is_empty())
                .cloned(),
        },
        profiles,
        computer_names,
    })
}

fn available(scan: &Scan) -> Result<&Facts, ErrorObject> {
    scan.agent.as_ref().ok_or_else(|| {
        ErrorObject::runtime("the assistant could not bind this scan to the checked user's folders")
    })
}

fn editable(review: &Review, rev: u32) -> Result<(), ErrorObject> {
    if review.spent {
        return Err(gone(IdKind::Scan));
    }
    if review.live_plan.is_some() {
        return Err(ErrorData::Busy.into());
    }
    if review.rev != rev {
        return Err(ErrorObject::runtime(
            "the assistant's scan revision is stale",
        ));
    }
    Ok(())
}

fn make_view(
    scan_id: ScanId,
    rev: u32,
    doc: &ScanDoc,
    facts: &Facts,
) -> Result<AgentViewResult, ErrorObject> {
    let head = ViewHead {
        scan_id: scan_id.to_string(),
        rev,
        app: facts.app.clone(),
    };
    let (view, map) = agent::view(&head, &doc.items, Some(&facts.residue), &facts.redact);
    view.validate()
        .map_err(|_| ErrorObject::runtime("the assistant's view did not pass validation"))?;
    let refs = map
        .candidates()
        .iter()
        .map(CandidateRef::try_from)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ErrorObject::runtime("the assistant's view has an invalid candidate id"))?;
    Ok(AgentViewResult { view, refs })
}

pub(crate) fn view<H: FlowHandler>(
    ctx: &Ctx<'_, H>,
    params: AgentViewParams,
) -> Result<Value, ErrorObject> {
    let slot = ctx.tables().scans.get(params.scan_id)?;
    let scan = &slot.scan;
    let (rev, doc) = {
        let review = scan.review();
        editable(&review, review.rev)?;
        (review.rev, Arc::clone(&review.doc))
    };
    let result = make_view(params.scan_id, rev, &doc, available(scan)?)?;
    serde_json::to_value(result).map_err(|e| ErrorObject::runtime(e.to_string()))
}

fn fixed_note(verdict: AdviceVerdict, reason: AdviceReason) -> String {
    let opinion = match verdict {
        AdviceVerdict::Windows => "The assistant thinks this is part of Windows.",
        AdviceVerdict::App => "The assistant thinks this belongs to an application.",
        AdviceVerdict::Unknown => "The assistant isn't sure what this belongs to.",
    };
    let reason = match reason {
        AdviceReason::WindowsComponent => "It may be a Windows component.",
        AdviceReason::AnotherApp => "It may belong to another application.",
        AdviceReason::NameMatch => "The name looks like a match.",
        AdviceReason::PathMatch => "A path or registry reference looks like a match.",
        AdviceReason::Structure => "The structure looks like a match.",
        AdviceReason::Uncertain | AdviceReason::Other => return opinion.into(),
    };
    format!("{opinion} {reason}")
}

/// AI notes shown beside the engine's own explanation must be broker-authored fixed text.
pub(crate) fn note_visible(candidate: &Candidate, note: &Evidence) -> bool {
    note.tier != Tier::Ai
        || (note.source.0 == NOTE_SOURCE
            && (note.detail.get("verdict") == Some("windows")
                || (!purge_plan::collapse::is_user_data(candidate)
                    && candidate
                        .decision
                        .as_ref()
                        .is_some_and(|d| d.band == Band::Weak))))
}

fn annotate_item(
    items: &mut [Candidate],
    refs: &HashSet<CandidateRef>,
    residue: &ResidueDoc,
    opinion: &AdviceRef,
) -> Result<(), DropWhy> {
    let id = opinion.id.to_string();
    let candidate = items
        .iter_mut()
        .find(|c| c.id.0 == id)
        .ok_or(DropWhy::NotInScan)?;
    if !refs.contains(&opinion.id) {
        return Err(DropWhy::NotBound);
    }
    let advice = AdviceDoc {
        schema: AdviceSchema,
        scan_id: residue.scan_id.clone(),
        model: NOTE_MODEL.into(),
        items: vec![AdviceItem {
            id,
            item_fp: purge_model::item_fp_text(candidate.item_fp.as_ref()),
            verdict: opinion.verdict,
            confidence: f64::from(opinion.confidence.get()) / 100.0,
            reason: opinion.reason,
            note: fixed_note(opinion.verdict, opinion.reason),
        }],
    };
    if purge_model::bind(&advice, residue, std::slice::from_ref(candidate)).is_empty() {
        return Err(if residue.items.iter().any(|r| r.id == candidate.id.0) {
            DropWhy::Changed
        } else {
            DropWhy::NotBound
        });
    }
    let previous = candidate.evidence.len();
    if purge_model::apply(&advice, residue, std::slice::from_mut(candidate)) == 0 {
        return Err(DropWhy::Repeated);
    }
    // The generic residue API can lower a band through a negative note on a later policy pass.
    // Here every broker opinion is display-only even if someone decides the candidate again.
    for note in &mut candidate.evidence[previous..] {
        note.weight = 0;
    }
    Ok(())
}

pub(crate) fn annotate<H: FlowHandler>(
    ctx: &Ctx<'_, H>,
    params: AnnotateParams,
) -> Result<Value, ErrorObject> {
    let slot = ctx.tables().scans.get(params.scan_id)?;
    let scan = &slot.scan;
    let facts = available(scan)?;
    let _proposal = scan.begin_proposal()?;
    let doc = {
        let mut review = scan.review();
        editable(&review, params.rev)?;
        if review.annotate_calls >= MAX_ANNOTATE_CALLS {
            return Err(ErrorObject::runtime(
                "this scan has reached its annotation limit",
            ));
        }
        review.annotate_calls += 1;
        Arc::clone(&review.doc)
    };
    let refs: HashSet<_> = make_view(params.scan_id, params.rev, &doc, facts)?
        .refs
        .into_iter()
        .collect();
    let mut doc = (*doc).clone();
    let mut result = AnnotateResult {
        rev: params.rev,
        applied: Vec::new(),
        dropped: Vec::new(),
        // An opinion is display-only, including opinions that argue for keeping an item.
        changed: Vec::new(),
    };
    let mut seen = HashSet::new();
    for opinion in params.advice.as_slice() {
        let id = opinion.id;
        let annotated = if seen.insert(id) {
            annotate_item(&mut doc.items, &refs, &facts.residue, opinion)
        } else {
            Err(DropWhy::Repeated)
        };
        match annotated {
            Ok(()) => result.applied.push(id),
            Err(why) => result.dropped.push(Dropped { id, why }),
        }
    }
    result.rev = commit(
        ctx,
        scan,
        params.rev,
        (!result.applied.is_empty()).then_some(doc),
    )?;
    serde_json::to_value(result).map_err(|e| ErrorObject::runtime(e.to_string()))
}

fn commit<H: FlowHandler>(
    ctx: &Ctx<'_, H>,
    scan: &Scan,
    rev: u32,
    doc: Option<ScanDoc>,
) -> Result<u32, ErrorObject> {
    let mut review = scan.review();
    if ctx.cancelled() {
        return Err(ErrorObject::runtime("the request was cancelled"));
    }
    editable(&review, rev)?;
    if let Some(doc) = doc {
        review.doc = Arc::new(doc);
        review.rev += 1; // At most eight successful proposals over the lifetime of this scan.
    }
    Ok(review.rev)
}

pub(crate) fn probes<H: FlowHandler>(
    flow: &Flow,
    ctx: &Ctx<'_, H>,
    params: ProbesParams,
) -> Result<Value, ErrorObject> {
    let slot = ctx.tables().scans.get(params.scan_id)?;
    let scan = &slot.scan;
    let facts = available(scan)?;
    let _proposal = scan.begin_proposal()?;
    let doc = {
        let mut review = scan.review();
        editable(&review, params.rev)?;
        if review.probe_calls >= MAX_PROBE_CALLS {
            return Err(ErrorObject::runtime(
                "this scan has reached its probe limit",
            ));
        }
        review.probe_calls += 1;
        Arc::clone(&review.doc)
    };
    // This is the only progress pulse. The Bridge transport does not serve it.
    let _ = ctx.notify(&ServerNotification::ScanProgress(Progress {
        request: ctx.request(),
        program_id: None,
        phase: "Checking suggestions".into(),
        done: 0,
        total: None,
        grace_wait_secs: None,
    }));
    let scan_ctx = facts
        .context
        .scan(flow.machine().sources(), &scan.fingerprint);
    let decision = facts.context.decide(&scan.user_sid);
    let mut listed = doc.items.clone();
    let top_len = listed.len();
    listed.extend(doc.absorbed.iter().cloned());
    let original_len = listed.len();
    let mut verdicts = Vec::new();
    for (at, proposal) in params.probes.as_slice().iter().enumerate() {
        if ctx.cancelled() {
            break;
        }
        let environment = ProbeEnv {
            scan: &scan_ctx,
            app: &facts.context.app,
            redact: &facts.redact,
            deny: &facts.context.deny,
            listed: &listed,
        };
        let verdict = if at >= agent::MAX_PROBES
            || !scan
                .fingerprint
                .user_sid
                .eq_ignore_ascii_case(&scan.user_sid)
        {
            probe::refusal(PROBE_FORM)
        } else {
            let visible = |id: &purge_model::CandidateId| {
                listed[..top_len]
                    .iter()
                    .chain(&listed[original_len..])
                    .any(|c| &c.id == id)
            };
            match probe::evaluate(&environment, proposal) {
                probe::ProbeOutcome::Candidate(made) => {
                    let (verdict, accepted) = settle(&environment, &decision, *made);
                    let verdict = match &verdict {
                        ProbeVerdict::Duplicate { id } if !visible(id) => probe::refusal(NESTED),
                        _ => verdict,
                    };
                    listed.extend(accepted);
                    verdict
                }
                probe::ProbeOutcome::Verdict(ProbeVerdict::Duplicate { id }) if !visible(&id) => {
                    probe::refusal(NESTED)
                }
                probe::ProbeOutcome::Verdict(verdict) => verdict,
            }
        };
        verdicts.push(ProbeOutcome {
            probe_id: proposal.id,
            verdict,
        });
    }
    let update = if listed.len() > original_len && !ctx.cancelled() {
        let mut doc = (*doc).clone();
        doc.items.extend(listed.drain(original_len..));
        purge_plan::order::sort(&mut doc.items);
        crate::scan::check_unique(&doc)?;
        crate::scan::check_forced(&doc, scan.mode)?;
        doc.plan_hash = purge_plan::hash::plan_hash(&doc.items, &doc.policy_version, doc.mode);
        Some(doc)
    } else {
        None
    };
    ctx.wait_for_probe_answer();
    let rev = commit(ctx, scan, params.rev, update)?;
    serde_json::to_value(ProbesResult { rev, verdicts })
        .map_err(|e| ErrorObject::runtime(e.to_string()))
}

fn settle(
    env: &ProbeEnv<'_>,
    decision: &DecideCtx<'_>,
    made: Candidate,
) -> (ProbeVerdict, Option<Candidate>) {
    let mut input = vec![made];
    purge_scan::x_kb::settle(env.scan, &mut input);
    let Some(made) = input.pop() else {
        return (probe::refusal(PROBE_UNSETTLED), None);
    };
    let decided = decide(
        env.listed.iter().cloned().chain([made.clone()]).collect(),
        decision,
    );
    let Some(candidate) = decided.into_iter().find(|c| c.id == made.id) else {
        return (probe::refusal(PROBE_UNSETTLED), None);
    };
    let verdict = probe::settle(&made, &candidate);
    if !matches!(verdict, ProbeVerdict::Candidate { .. }) {
        return (verdict, None);
    }
    if !candidate
        .decision
        .as_ref()
        .is_some_and(|d| matches!(d.band, Band::Weak | Band::Likely) && !d.preselected)
    {
        return (probe::refusal(PROBE_UNSETTLED), None);
    }
    // Keep both the original decisions and explicit selection. A whole-tree operation must
    // neither take an unticked suggestion with it nor let a suggestion take a listed item.
    if env.listed.iter().any(|listed| {
        (whole_tree(listed) && nests_in(&candidate.target, &listed.target))
            || (whole_tree(&candidate) && nests_in(&listed.target, &candidate.target))
    }) {
        return (probe::refusal(NESTED), None);
    }
    (verdict, Some(candidate))
}

fn whole_tree(candidate: &Candidate) -> bool {
    matches!(
        (&candidate.target, candidate.action),
        (Target::Path { .. }, Action::Quarantine) | (Target::RegKey { .. }, Action::DeleteKey)
    )
}

#[cfg(test)]
mod tests;
