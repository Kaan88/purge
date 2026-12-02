//! Converts a single observation in a validated trace to evidence on its exact target (M5, T6).

use purge_guard::canon::{canon_key, canon_path};
use purge_model::{
    Evidence, EvidenceKind, Facts, Target, TraceCleared, TraceCreated, TraceDoc, TraceTarget,
};
use purge_policy::explain::TRACE_REMOVED_KEY;

use super::{CandidateBuilder, ScanCtx};

enum Entry<'a> {
    Created(&'a TraceCreated),
    Cleared(&'a TraceCleared),
}

/// A borrowed entry, tied to the document that carries it. The caller reads that document through
/// `Fingerprint::valid_trace` once per scan, rather than validating or searching it per target.
pub(crate) struct TraceObservation<'a> {
    doc: &'a TraceDoc,
    entry: Entry<'a>,
}

impl<'a> TraceObservation<'a> {
    pub(crate) fn entries(doc: &'a TraceDoc) -> impl Iterator<Item = Self> {
        doc.created
            .iter()
            .map(move |entry| Self {
                doc,
                entry: Entry::Created(entry),
            })
            .chain(doc.cleared.iter().map(move |entry| Self {
                doc,
                entry: Entry::Cleared(entry),
            }))
    }

    pub(crate) fn is_cleared(&self) -> bool {
        matches!(self.entry, Entry::Cleared(_))
    }

    /// Use the guard's spelling for the same object. An unresolved short name or a volume/hive
    /// root cannot be a trace target of a removal candidate.
    pub(crate) fn target(&self, ctx: &ScanCtx<'_>) -> Option<Target> {
        let target = match self.entry {
            Entry::Created(entry) => &entry.target,
            Entry::Cleared(entry) => &entry.target,
        };
        match target {
            TraceTarget::Path { path } => {
                let at = canon_path(path, ctx.guard, None).ok()?;
                (!at.needs_long_name && at.path.len() > 3).then_some(Target::Path { path: at.path })
            }
            TraceTarget::RegKey { path } => {
                let at = canon_key(path, None, ctx.guard, None).ok()?;
                (!at.path.is_empty()).then(|| Target::RegKey {
                    path: at.key_path(),
                })
            }
        }
    }
}

impl CandidateBuilder<'_> {
    /// States `Traced` or `TracedCleared` only on the observed target itself, never a parent,
    /// descendant, value or key in another view. X-TRACE checks survival and container eligibility.
    pub(crate) fn trace_evidence(&mut self, observation: &TraceObservation<'_>) -> bool {
        if observation.target(self.ctx).as_ref() != Some(self.target()) {
            return false;
        }
        let (kind, facts) = match observation.entry {
            Entry::Created(_) => (EvidenceKind::Traced, Facts::new()),
            Entry::Cleared(entry) => (
                EvidenceKind::TracedCleared,
                Facts::new().with(TRACE_REMOVED_KEY, entry.removed.to_string()),
            ),
        };
        let Some(evidence) = self.scope().and_then(|scope| {
            Evidence::traced(
                kind,
                scope,
                observation.doc.trust(),
                "trace",
                observation.doc.has_gaps(),
            )
        }) else {
            return false;
        };
        self.push_evidence(evidence.with_detail(facts))
    }
}
