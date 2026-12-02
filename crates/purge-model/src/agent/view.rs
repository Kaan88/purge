//! `agent::view`: the agent view of one scan, built by one pure function in the broker.

use super::redact::Redactor;
use super::{
    AgeStep, AgentApp, AgentView, AgentViewSchema, MAX_VIEW_BLOCKERS, MAX_VIEW_EVIDENCE,
    MAX_VIEW_ITEMS, MAX_VIEW_KEPT, RedactEnv, RedactMap, RedactedPath, SizeStep, ViewBlocker,
    ViewItem, ViewKind,
};
use crate::{
    Band, Blocker, Candidate, EvidenceKind, InstallerKind, Origin, ResidueDoc, ResidueItem,
    ResidueWritten, Target,
};

/// What the broker knows about the scan's program, from its own inventory or fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppFacts {
    /// Its display name.
    pub name: String,
    /// Its publisher.
    pub publisher: Option<String>,
    /// Its version.
    pub version: Option<String>,
    /// Its installer's kind.
    pub installer: InstallerKind,
}

/// The scan a view is made of: its id and revision, and the program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewHead {
    /// The broker's scan id.
    pub scan_id: String,
    /// The scan's revision.
    pub rev: u32,
    /// The program.
    pub app: AppFacts,
}

/// The agent view of one scan, and the map back to the machine's values (docs/M6_PLAN.md §2.2).
///
/// A pure function of its inputs: the candidates as `purge-plan` decided them, the scan's residue
/// (for the shape of residue keys) and the scan user's [`RedactEnv`]. Offered items (any band but
/// Blocked; an undecided one counts as Weak and unticked) go to `items`, Weak first, then Likely, then
/// Safe, each band in the scan's order; Blocked ones go to `kept`. The caps ([`MAX_VIEW_ITEMS`],
/// [`MAX_VIEW_KEPT`]) keep the first ones and count the rest in `omitted`. Ids are `i1`, `i2`, ... over
/// `items` then `kept`; [`RedactMap::candidate`] maps them back.
pub fn view(
    head: &ViewHead,
    candidates: &[Candidate],
    residue: Option<&ResidueDoc>,
    env: &RedactEnv,
) -> (AgentView, RedactMap) {
    let mut r = Redactor::new(env);
    let band_of = |c: &Candidate| c.decision.as_ref().map_or(Band::Weak, |d| d.band);
    let rank = |band: Band| match band {
        Band::Weak => 0,
        Band::Likely => 1,
        Band::Safe => 2,
        Band::Blocked => 3,
    };
    let mut offered: Vec<&Candidate> = candidates
        .iter()
        .filter(|c| band_of(c) != Band::Blocked)
        .collect();
    offered.sort_by_key(|c| rank(band_of(c)));
    let kept: Vec<&Candidate> = candidates
        .iter()
        .filter(|c| band_of(c) == Band::Blocked)
        .collect();
    let omitted =
        offered.len().saturating_sub(MAX_VIEW_ITEMS) + kept.len().saturating_sub(MAX_VIEW_KEPT);

    let build = |list: &[&Candidate], max: usize, r: &mut Redactor<'_>| -> Vec<ViewItem> {
        let mut out = Vec::new();
        for c in list.iter().take(max) {
            let Some(id) = r.map_mut().push_id(c.id.clone()) else {
                break;
            };
            let residue_item = residue.and_then(|doc| doc.items.iter().find(|i| i.id == c.id.0));
            out.push(item(c, id, band_of(c), residue_item, r));
        }
        out
    };
    let items = build(&offered, MAX_VIEW_ITEMS, &mut r);
    let kept = build(&kept, MAX_VIEW_KEPT, &mut r);
    let app = AgentApp {
        name: r.text(&head.app.name),
        publisher: head.app.publisher.as_deref().map(|p| r.text(p)),
        version: head.app.version.as_deref().map(|v| r.text(v)),
        installer: head.app.installer,
    };
    let view = AgentView {
        schema: AgentViewSchema,
        scan_id: head.scan_id.clone(),
        rev: head.rev,
        app,
        items,
        kept,
        omitted: u32::try_from(omitted).unwrap_or(u32::MAX),
    };
    (view, r.into_map())
}

/// One item of the view.
fn item(
    c: &Candidate,
    id: super::ViewId,
    band: Band,
    residue: Option<&ResidueItem>,
    r: &mut Redactor<'_>,
) -> ViewItem {
    let (kind, place, value_name, segment): (ViewKind, RedactedPath, _, _) = match &c.target {
        Target::Path { path } => (ViewKind::Path, r.path(path), None, None),
        Target::RegKey { path } => (ViewKind::Key, r.key(path), None, None),
        Target::RegValue { path, name } | Target::RegValueChanged { path, name, .. } => {
            (ViewKind::Value, r.key(path), Some(r.text(name)), None)
        }
        Target::RegMultiSzSegment {
            path,
            name,
            segment,
            ..
        } => (
            ViewKind::Segment,
            r.key(path),
            Some(r.text(name)),
            Some(r.text(segment)),
        ),
        Target::Service { name } => (ViewKind::Service, r.names(&[name.as_str()]), None, None),
        Target::Task { path } => {
            let segments: Vec<&str> = path.split('\\').filter(|s| !s.is_empty()).collect();
            (ViewKind::Task, r.names(&segments), None, None)
        }
        Target::FirewallRule { id } => {
            (ViewKind::FirewallRule, r.names(&[id.as_str()]), None, None)
        }
        Target::AppxPackage { full_name } => (
            ViewKind::Package,
            r.names(&[full_name.as_str()]),
            None,
            None,
        ),
    };
    let mut evidence: Vec<EvidenceKind> = Vec::new();
    for e in &c.evidence {
        if e.kind != EvidenceKind::Ai
            && !evidence.contains(&e.kind)
            && evidence.len() < MAX_VIEW_EVIDENCE
        {
            evidence.push(e.kind);
        }
    }
    let mut blockers: Vec<ViewBlocker> = Vec::new();
    for b in &c.blockers {
        let app = match b {
            Blocker::ReferencedByOtherApp { app }
            | Blocker::InsideOtherApp { app }
            | Blocker::ContainsOtherApp { app } => Some(r.text(app)),
            _ => None,
        };
        let blocker = ViewBlocker {
            kind: b.name().to_owned(),
            app,
        };
        if !blockers.contains(&blocker) && blockers.len() < MAX_VIEW_BLOCKERS {
            blockers.push(blocker);
        }
    }
    ViewItem {
        id,
        kind,
        place,
        value_name,
        segment,
        name: c.display_name.as_deref().map(|n| r.text(n)),
        band,
        category: c.category,
        harm: c.harm,
        size_step: SizeStep::of(c.size_bytes),
        age_step: age_of(c, residue),
        evidence,
        blockers,
        residue: residue.map(|i| i.why),
        shape: residue.map(|i| i.shape.clone()),
        ticked_by_default: band != Band::Blocked
            && c.decision.as_ref().is_some_and(|d| d.preselected),
        suggested: c.origin == Origin::ProbeAgent,
    }
}

/// The age step: the residue's own reading of the key, else what the evidence and blockers say.
fn age_of(c: &Candidate, residue: Option<&ResidueItem>) -> AgeStep {
    if let Some(item) = residue {
        match item.shape.written {
            ResidueWritten::BeforeInstall => return AgeStep::BeforeInstall,
            ResidueWritten::InWindow => return AgeStep::InWindow,
            ResidueWritten::AfterUninstall => return AgeStep::AfterUninstall,
            ResidueWritten::Unknown => {}
        }
    }
    let has = |kind: EvidenceKind| c.evidence.iter().any(|e| e.kind == kind);
    if has(EvidenceKind::ModifiedAfterUninstall) {
        AgeStep::AfterUninstall
    } else if c
        .blockers
        .iter()
        .any(|b| matches!(b, Blocker::OlderThanInstall | Blocker::ExistedBeforeInstall))
    {
        AgeStep::BeforeInstall
    } else if has(EvidenceKind::TimeWindow) {
        AgeStep::InWindow
    } else {
        AgeStep::Unknown
    }
}
