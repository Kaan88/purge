//! Converts a single observation in a validated trace to evidence on its exact target (M5, T6).

use std::collections::HashMap;

use purge_guard::canon::{canon_key, canon_path};
use purge_guard::prefix;
use purge_guard::profiles::other_profile_sid;
use purge_model::{
    Evidence, EvidenceKind, Facts, Fingerprint, Target, TraceCleared, TraceCreated, TraceDoc,
    TraceTarget,
};
use purge_policy::explain::TRACE_REMOVED_KEY;

use super::{CandidateBuilder, ScanCtx};

enum Entry<'a> {
    Created(&'a TraceCreated),
    Cleared(&'a TraceCleared),
}

/// A borrowed entry of a validated trace, before its target is resolved.
pub(crate) struct TraceEntry<'a> {
    doc: &'a TraceDoc,
    entry: Entry<'a>,
}

impl<'a> TraceEntry<'a> {
    /// Validate once, before handing out any entries, including to the evidence constructor.
    /// Cleared containers get first use of the scan budget, ahead of temporary creations.
    pub(crate) fn entries(fp: &'a Fingerprint) -> Option<impl Iterator<Item = Self>> {
        let doc = fp.valid_trace()?;
        if doc.created.is_empty() && doc.cleared.is_empty() {
            return None;
        }
        Some(
            doc.cleared
                .iter()
                .map(move |entry| Self {
                    doc,
                    entry: Entry::Cleared(entry),
                })
                .chain(doc.created.iter().map(move |entry| Self {
                    doc,
                    entry: Entry::Created(entry),
                })),
        )
    }

    pub(crate) fn is_cleared(&self) -> bool {
        matches!(self.entry, Entry::Cleared(_))
    }

    pub(crate) fn bind(
        self,
        ctx: &ScanCtx<'_>,
        paths: &mut TracePaths,
    ) -> Option<TraceObservation<'a>> {
        let target = match self.entry {
            Entry::Created(entry) => &entry.target,
            Entry::Cleared(entry) => &entry.target,
        };
        let target = match target {
            TraceTarget::Path { path } => {
                let path = paths.resolve(path, ctx)?;
                (path.len() > 3).then_some(Target::Path { path })
            }
            TraceTarget::RegKey { path } => {
                let at = canon_key(path, None, ctx.guard, None).ok()?;
                (!at.path.is_empty()).then(|| Target::RegKey {
                    path: at.key_path(),
                })
            }
        }?;
        Some(TraceObservation {
            entry: self,
            target,
        })
    }
}

/// An observation bound to the exact target in the guard's spelling.
pub(crate) struct TraceObservation<'a> {
    entry: TraceEntry<'a>,
    target: Target,
}

impl TraceObservation<'_> {
    pub(crate) fn target(&self) -> &Target {
        &self.target
    }

    pub(crate) fn is_cleared(&self) -> bool {
        self.entry.is_cleared()
    }
}

/// Cache plain-directory checks for one trace pass. Check parents before children because the file
/// source opens the last component itself but can follow a junction on the way there.
#[derive(Default)]
pub(crate) struct TracePaths {
    plain: HashMap<String, bool>,
}

impl TracePaths {
    fn plain(&mut self, path: &str, ctx: &ScanCtx<'_>) -> bool {
        let read = || {
            ctx.fs
                .metadata(path)
                .is_ok_and(|meta| meta.is_dir() && !meta.is_reparse_point())
        };
        // Cache the prefixes common to ordinary paths without letting very long paths pin copies
        // of every prefix in memory. All other reads remain under the observation limit.
        if self.plain.len() >= 4096 || path.len() > 1024 {
            return read();
        }
        *self.plain.entry(prefix::fold(path)).or_insert_with(read)
    }

    pub(crate) fn parents_are_plain(&mut self, path: &str, ctx: &ScanCtx<'_>) -> bool {
        let parents: Vec<_> = prefix::ancestors(path).filter(|at| at.len() > 2).collect();
        parents.into_iter().rev().all(|at| self.plain(at, ctx))
    }

    /// Expand short components through the source, from the root down. Never resolve through an
    /// unchecked ancestor or accept an expansion that changes the parent. Stop at another user's
    /// profile before reading its metadata or resolving anything below it. The caller runs the
    /// remaining guard checks on the result before reading the target itself.
    fn resolve(&mut self, path: &str, ctx: &ScanCtx<'_>) -> Option<String> {
        let at = canon_path(path, ctx.guard, None).ok()?;
        if !at.needs_long_name {
            return Some(at.path);
        }
        let mut parts = prefix::segments(&at.path).peekable();
        let mut resolved = parts.next()?.to_owned();
        while let Some(part) = parts.next() {
            let next = format!(r"{resolved}\{part}");
            let next = canon_path(&next, ctx.guard, None).ok()?;
            if next.needs_long_name {
                let long = ctx.fs.long_path(&next.path).ok()?;
                let long = canon_path(&long, ctx.guard, None).ok()?;
                if long.needs_long_name
                    || !prefix::parent(&long.path).is_some_and(|p| prefix::is_same(p, &resolved))
                {
                    return None;
                }
                resolved = long.path;
            } else {
                resolved = next.path;
            }
            let target = Target::Path {
                path: resolved.clone(),
            };
            if other_profile_sid(&target, ctx.guard, Some(&ctx.fp.user_sid)).is_some()
                || (parts.peek().is_some() && !self.plain(&resolved, ctx))
            {
                return None;
            }
        }
        Some(resolved)
    }
}

impl CandidateBuilder<'_> {
    /// States `Traced` or `TracedCleared` only on the observed target itself, never a parent,
    /// descendant, value or key in another view. X-TRACE checks survival and container eligibility.
    pub(crate) fn trace_evidence(&mut self, observation: &TraceObservation<'_>) -> bool {
        if observation.target() != self.target() {
            return false;
        }
        let (kind, facts) = match observation.entry.entry {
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
                observation.entry.doc.trust(),
                "trace",
                observation.entry.doc.has_gaps(),
            )
        }) else {
            return false;
        };
        self.push_evidence(evidence.with_detail(facts))
    }
}
