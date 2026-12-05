//! Undo of a session (M2-X-UNDO; ENGINE_PLAN.md §7.8).
//!
//! [`undo`] puts back what a finished session changed: all of it, or the items the caller names. It
//! works from the session's journal alone and writes what it does to that journal, one op at a time.
//!
//! # The sequence
//!
//! 1. The store is checked, the session opened, and its journal read against the mark of its index
//!    entry ([`journal::read_indexed`]): a journal cut at a line boundary is refused as damaged. An
//!    unavailable index is a warning, never a guess.
//! 2. The run must have ended (`commit` or `aborted`), no retry of a held item may be in flight, and
//!    no earlier undo run may have stopped short of its `undo_plan`
//!    ([`JournalState::undo_unfinished`]); otherwise the session needs [`crate::recover`] first.
//! 3. The selection is turned into ops. A partial selection pulls in the ops its restores depend on
//!    ([`dependencies`]): a file needs the directories above it that this session removed or moved, a
//!    key or value needs the keys above it that this session deleted.
//! 4. The gate context is filled from the journal's `validated` records only
//!    ([`OpState::validated`], `GateCtx::record`). An op without an accepted record ends as a conflict
//!    in its module.
//! 5. Boot-time moves that are still pending are reconciled first ([`locked::reconcile`]); every
//!    verdict but "still pending" and "cannot be told" is journalled.
//! 6. The ops are undone in the exact reverse order of the journal's `done` records ([`undo_order`]):
//!    every directory comes back before what was below it. Each op is
//!    `undo_intent` -> inverse -> `undo_done` or `undo_conflict`; what is decided without running an
//!    inverse is journalled without an `undo_intent`. A file op whose item lies below a directory that
//!    another op of the session removed or moved, and whose undo has not settled, is a conflict
//!    ([`act_fs::reason::UNDO_PARENT_NOT_RESTORED`]): nothing is put into a directory that is not
//!    known to be the recorded one.
//! 7. The session's standing ([`standing`]) goes into its index entry, and the ops the caller asked
//!    for and got back are written as false-positive labels ([`UndoLabels`]) into the session
//!    directory.
//!
//! # One op
//!
//! | The op | What happens |
//! |---|---|
//! | its undo settled before | skipped, listed in [`UndoOutput::already_undone`] |
//! | neither intent nor `done` | skipped: the journal takes no undo record for it |
//! | `done` without intent | `NothingToUndo` |
//! | data deleted by expiry | conflict `Expired` |
//! | held for a retry, never moved | `NothingToUndo` |
//! | boot-time move still registered | the pair is taken back ([`locked::remove_boot_move`]) |
//! | boot-time move, state cannot be told | `Failed{VerifyFailed}`, to be tried again |
//! | reconcile left it needing attention | the conflict of [`locked::undo_locked`] |
//! | quarantine move that failed or has no `done`, its boot-time move still listed | the pair is taken back first; listed more than once or unreadable: a conflict ([`locked::listed_before_move_back`]) |
//! | file op | [`act_fs::plan_undo_fs`], [`act_fs::undo_fs`] |
//! | registry op | [`act_reg::prepare_undo_reg`] (which reads the backup hash-checked), [`act_reg::run_undo_reg`] |
//! | package removal | [`act_typed::undo_typed`]: an `Irreversible` record, not an error |
//! | service delete | [`act_service::prepare_undo`], [`act_service::run_undo`], over [`UndoEnv::objects`]; the note a restore leaves (a password to set again) is journalled with its `undo_done` |
//! | scheduled task delete | [`act_task::prepare_undo_task`], [`act_task::run_undo_task`] |
//! | firewall rule delete | [`act_firewall::prepare_undo`], [`act_firewall::run_undo`] |
//! | object op without object backends | `Failed{Internal}`, nothing read or changed (to be tried again) |
//!
//! A service, task or firewall rule is created again only when its program lies inside the program
//! roots of the journal header (`Header::program_roots`; none: never). A value or key below a deleted
//! service's `Services\<name>` key depends on that service's undo: a partial selection pulls it in, and
//! the reverse order already puts the service back first.
//!
//! Nothing existing is overwritten and no conflict is forced: those rules live in the modules the
//! inverses belong to. An undo that was interrupted (an `undo_intent` with nothing after it) or that
//! failed is run again in the completing form: a key tree is completed from its backup
//! (`restore_missing`) instead of restored whole.
//!
//! A journal record that cannot be written stops the run at once ([`UndoOutput::stopped`]); every
//! other failure is the result of its op, and the run goes on.

// The store's and the journal's errors carry paths and are over clippy's size threshold wherever
// they are returned in this crate.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use purge_guard::deny::{DenyList, Exemptions};
use purge_guard::prefix;
use purge_model::exec::journal::{ReconcileResult, Record, UndoConflict, UndoOutcome};
use purge_model::exec::op::{ExecOp, FailCode, ItemOutcome, OpId, Sha256Hex};
use purge_model::exec::session::{
    JournalMark, SessionId, SessionIndex, SessionState, SessionSummary, UndoCounts, UndoItemReport,
    UndoReport, UndoReportSchema, UndoResult,
};
use purge_model::{AppRef, Blocker, CandidateId, FileTime, Target};
use serde::{Deserialize, Serialize};

use crate::act_firewall::{self, FwUndoArgs, FwUndoPrepared, FwUndoResult};
use crate::act_fs::{self, FsUndo, FsUndoPlan, Retry};
use crate::act_reg::{self, RegUndoPrepared, RegUndoResult};
use crate::act_service::{self, SvcUndoArgs, SvcUndoPrepared, SvcUndoResult};
use crate::act_task::{self, TaskUndoPrepared};
use crate::act_typed::{self, TypedUndo};
use crate::execute::{self, ObjectBackends};
use crate::gate::{GateCtx, GateItem, GateSetupError};
use crate::journal::{
    self, JournalError, JournalState, JournalWriter, OpState, OpStatus, UndoState, UndoToken,
};
use crate::locked::{
    self, LockUndo, PendingRenames, ReconcileAlert, ReconcileVerdict, StoreLadder,
};
use crate::plan_in::BoundPlan;
use crate::report;
use crate::review;
use crate::storage::{SessionDir, StorageError, StorageRoots, now};

#[cfg(test)]
mod tests;

/// What an undo run works with.
pub struct UndoEnv<'a> {
    /// Purge's store.
    pub roots: &'a StorageRoots,
    /// The deny-list compiled from the live `GuardEnv`.
    pub deny: &'a DenyList,
    /// The boot-time move list (`SystemPendingRenames` in the product).
    pub pending_renames: &'a mut dyn PendingRenames,
    /// How a move back that finds its item in use is retried.
    pub retry: Retry,
    /// The backends of services, scheduled tasks and firewall rules; `None` (the default) in a process
    /// that may not change them, where the undo of such an op fails without changing anything.
    pub objects: Option<ObjectBackends<'a>>,
}

impl<'a> UndoEnv<'a> {
    /// An environment with the standard retries.
    pub fn new(
        roots: &'a StorageRoots,
        deny: &'a DenyList,
        pending_renames: &'a mut dyn PendingRenames,
    ) -> UndoEnv<'a> {
        UndoEnv {
            roots,
            deny,
            pending_renames,
            retry: Retry::standard(),
            objects: None,
        }
    }
}

impl std::fmt::Debug for UndoEnv<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UndoEnv")
            .field("roots", &self.roots)
            .field("retry", &self.retry)
            .finish_non_exhaustive()
    }
}

/// Which items of the session to undo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoSelection {
    /// Every item.
    All,
    /// These items, by candidate id, and what their restores depend on.
    Items(Vec<CandidateId>),
}

/// One undo request (`undo --session <id> [--items ..] [--confirm <plan hash>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoRequest {
    /// The session to undo.
    pub session: SessionId,
    /// What to undo.
    pub selection: UndoSelection,
    /// The plan hash the caller confirmed; when given it must be the one in the session's journal
    /// header, or nothing is done.
    pub plan_hash: Option<Sha256Hex>,
}

/// How an undo run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoOutput {
    /// The report: one entry per op the run covered, in the order they were undone, each result read
    /// back from the journal.
    pub report: UndoReport,
    /// Ops that were not selected and were undone because a selected restore depends on them.
    pub pulled_in: Vec<OpId>,
    /// Selected ops whose undo had settled before this run; nothing was done for them.
    pub already_undone: Vec<OpId>,
    /// Whether the session's index entry states the session's standing now.
    pub index_updated: bool,
    /// The session file the false-positive labels were written to, when there were any.
    pub labels_file: Option<String>,
    /// Set when the run stopped early because the journal could not be written: the error. The ops
    /// after the failure were not touched.
    pub stopped: Option<String>,
    /// Objects reconcile found in quarantine in place of the recorded ones: the client reports them
    /// (review M3-R2 S5).
    pub alerts: Vec<ReconcileAlert>,
}

/// Why an undo run did not start. Nothing was changed.
#[derive(Debug, thiserror::Error)]
pub enum UndoError {
    /// The store refused (integrity, a missing session, I/O).
    #[error(transparent)]
    Store(#[from] StorageError),
    /// The journal cannot be read or opened: it is damaged, cut (its index mark does not fit) or
    /// held by another writer.
    #[error(transparent)]
    Journal(#[from] JournalError),
    /// The gate could not be set up.
    #[error(transparent)]
    Gate(#[from] GateSetupError),
    /// The confirmed plan hash is not the session's.
    #[error("the session executed plan {actual}, not the confirmed plan {confirmed}")]
    PlanMismatch {
        /// The hash the caller confirmed.
        confirmed: Sha256Hex,
        /// The hash in the journal header.
        actual: Sha256Hex,
    },
    /// A named item is not part of the session.
    #[error("item {0:?} is not part of the session")]
    UnknownItem(String),
    /// The run did not end, a retry is in flight, or an undo run was interrupted before it reached
    /// every op of its plan: crash recovery comes first.
    #[error("the session needs recovery first: {0}")]
    NeedsRecovery(String),
    /// The journal changed between reading it and opening it to append.
    #[error("the journal changed while it was being opened")]
    JournalChanged,
    /// The session's plan cannot be bound again from its scan copy and journal.
    #[error("the session's plan cannot be bound again: {0}")]
    PlanUnbound(String),
    /// The run was started with the ops and the journal mark of a preview, and they are not what the
    /// journal says now. Nothing was done.
    #[error("the session is not as it was when the undo was previewed; nothing was done")]
    NotAsShown,
}

/// The schema id of [`UndoLabels`].
pub const LABELS_SCHEMA: &str = "purge.undo-labels/1";

/// The false-positive labels of one undo run (ENGINE_PLAN.md §7.8, "learning signal"): the items the
/// user asked to have back and got back. Written as `undo-labels-<time>.json` into the session
/// directory, through the store; never sent anywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoLabels {
    /// Always [`LABELS_SCHEMA`].
    pub schema: String,
    /// The session.
    pub session: SessionId,
    /// The app id of the plan the session executed.
    pub app: String,
    /// The plan's hash.
    pub plan_hash: Sha256Hex,
    /// The policy version that selected the items.
    pub policy_version: String,
    /// When the undo run started.
    pub at: FileTime,
    /// One label per item.
    pub labels: Vec<UndoLabel>,
}

/// One item the user undid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoLabel {
    /// The op.
    pub op: OpId,
    /// The candidate id of the plan item.
    pub item: CandidateId,
    /// What the item acted on.
    pub target: Target,
    /// How its undo ended: `Restored` or `AlreadyRestored`.
    pub outcome: UndoOutcome,
}

// ---------------------------------------------------------------------------------------------------
// What the journal says about an op
// ---------------------------------------------------------------------------------------------------

/// The outcome an op stands at: its `done` outcome as its `reconcile` records changed it (a retry's
/// outcome replaces `HeldRetry`, a completed boot-time move is `Done`). `None` for an op without a
/// `done`.
pub(crate) fn effective_outcome(op: &OpState) -> Option<ItemOutcome> {
    let mut outcome = op.outcome.clone()?;
    for result in &op.reconciles {
        match result {
            ReconcileResult::Retried { outcome: retried } => outcome = retried.clone(),
            ReconcileResult::Completed => outcome = ItemOutcome::Done,
            _ => {}
        }
    }
    Some(outcome)
}

/// Whether the op left (or may have left) the system changed, so that something stands to be undone:
/// an intent with no `done`, `Done`, `VerifyFailed`, a registered or completed boot-time move, an
/// item reconcile could not put right. Never for an op without an intent.
pub fn stands_changed(op: &OpState) -> bool {
    if op.intent.is_none() {
        return false;
    }
    let of = |outcome: &ItemOutcome| match outcome {
        ItemOutcome::Failed { code, .. } => *code == FailCode::VerifyFailed,
        other => other.changed_system(),
    };
    let mut changed = op.outcome.as_ref().is_none_or(of);
    for result in &op.reconciles {
        changed = match result {
            ReconcileResult::StillPending => changed,
            ReconcileResult::Completed
            | ReconcileResult::MismatchKept { .. }
            | ReconcileResult::Lost { .. } => true,
            ReconcileResult::MismatchMovedBack
            | ReconcileResult::Cancelled
            | ReconcileResult::NotMoved { .. } => false,
            ReconcileResult::Retried { outcome } => of(outcome),
        };
    }
    changed
}

/// Where a restore puts something back.
enum Place<'a> {
    /// A file or directory at this path.
    Path(&'a str),
    /// This key.
    Key(&'a str),
    /// A value or segment inside this key.
    Inside(&'a str),
    /// The service of this name (its `Services\<name>` key).
    Service(&'a str),
}

fn place(op: &ExecOp) -> Option<Place<'_>> {
    Some(match op {
        ExecOp::QuarantineMove { path } | ExecOp::RemoveDirIfEmpty { path } => Place::Path(path),
        ExecOp::DeleteKeyTree { key } | ExecOp::DeleteKeyIfEmpty { key } => Place::Key(key),
        ExecOp::DeleteValue { key, .. } | ExecOp::EditSegment { key, .. } => Place::Inside(key),
        ExecOp::DeleteService { name } => Place::Service(name),
        // A package, a task and a firewall rule hold nothing another op of the session acts on.
        ExecOp::RemovePackage { .. }
        | ExecOp::DeleteTask { .. }
        | ExecOp::DeleteFirewallRule { .. } => return None,
    })
}

/// The service whose `Services\<name>` key `key` is or lies below: `HKLM\SYSTEM\<set>\Services\<name>`
/// with `<set>` `CurrentControlSet` or `ControlSet` and three digits, compared without regard to case.
fn service_of_key(key: &str) -> Option<&str> {
    let mut parts = key.split('\\').filter(|part| !part.is_empty());
    let (hklm, system, set, services, name) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    let control_set = set.eq_ignore_ascii_case("CurrentControlSet")
        || (set.len() == 13
            && set
                .get(..10)
                .is_some_and(|head| head.eq_ignore_ascii_case("ControlSet"))
            && set.bytes().skip(10).all(|b| b.is_ascii_digit()));
    (hklm.eq_ignore_ascii_case("HKLM")
        && system.eq_ignore_ascii_case("SYSTEM")
        && control_set
        && services.eq_ignore_ascii_case("Services"))
    .then_some(name)
}

/// Whether the restore of `of` needs what `dependency` removed to be back first.
pub(crate) fn depends_on(of: &ExecOp, dependency: &ExecOp) -> bool {
    match (place(of), place(dependency)) {
        (Some(Place::Path(path)), Some(Place::Path(above))) => prefix::is_ancestor(above, path),
        (Some(Place::Key(key)), Some(Place::Key(above))) => prefix::is_ancestor(above, key),
        (Some(Place::Inside(key)), Some(Place::Key(above))) => {
            prefix::is_ancestor(above, key) || prefix::is_same(above, key)
        }
        // A key or value below a deleted service's key comes back after the service.
        (Some(Place::Key(key) | Place::Inside(key)), Some(Place::Service(name))) => {
            service_of_key(key).is_some_and(|service| service.eq_ignore_ascii_case(name))
        }
        _ => false,
    }
}

/// The ops outside `selected` that the restores of `selected` depend on: every op of the session
/// that removed, moved or deleted a directory or key above a selected op's item (for a value or
/// segment also the key holding it), still stands changed, and whose undo has not settled. "Above" is
/// transitive, so one pass finds the whole closure.
pub(crate) fn dependencies(ops: &[&OpState], selected: &BTreeSet<OpId>) -> BTreeSet<OpId> {
    fn exec_op<'a>(op: &&'a OpState) -> Option<&'a ExecOp> {
        op.intent.as_ref().map(|intent| &intent.exec_op)
    }
    let wanted: Vec<&ExecOp> = ops
        .iter()
        .filter(|op| selected.contains(&op.op))
        .filter_map(exec_op)
        .collect();
    ops.iter()
        .filter(|op| !selected.contains(&op.op) && !op.undo.is_settled() && stands_changed(op))
        .filter(|op| {
            exec_op(op).is_some_and(|dependency| wanted.iter().any(|of| depends_on(of, dependency)))
        })
        .map(|op| op.op)
        .collect()
}

/// The order `ops` are undone in: the exact reverse of the journal's `done` records (an op with an
/// intent and no `done` counts at its intent). Ops with neither record are left out.
///
/// The run removed and moved inner items before the directories around them (the plan's order check),
/// so the reverse puts every directory back before anything below it: a directory removed after the
/// files in it is recreated before they are moved back, and a directory quarantined whole after an
/// empty directory inside it was removed is moved back before that one is recreated.
pub(crate) fn undo_order(records: &[Record], ops: &BTreeSet<OpId>) -> Vec<OpId> {
    // Per op: where it counts in the journal.
    let mut ranked: BTreeMap<OpId, usize> = BTreeMap::new();
    for (line, record) in records.iter().enumerate() {
        match record {
            Record::Intent(intent) if ops.contains(&intent.op) => {
                ranked.insert(intent.op, line);
            }
            Record::Done(done) if ops.contains(&done.op) => {
                ranked.insert(done.op, line);
            }
            _ => {}
        }
    }
    let mut order: Vec<(OpId, usize)> = ranked.into_iter().collect();
    order.sort_by_key(|&(_, line)| std::cmp::Reverse(line));
    order.into_iter().map(|(op, _)| op).collect()
}

/// An op of `ops` that removed or moved a directory above the item of `op` (by path), still stands
/// changed, and whose undo has not settled: nothing is restored below it, since whatever stands at
/// that path now is not known to be the recorded directory (S1 of the final M2 review).
fn unrestored_ancestor<'a>(ops: impl Iterator<Item = &'a OpState>, op: &OpState) -> Option<OpId> {
    let Some(Place::Path(path)) = op.intent.as_ref().and_then(|i| place(&i.exec_op)) else {
        return None;
    };
    ops.filter(|other| other.op != op.op && stands_changed(other) && !other.undo.is_settled())
        .find(|other| {
            matches!(
                other.intent.as_ref().and_then(|i| place(&i.exec_op)),
                Some(Place::Path(above)) if prefix::is_ancestor(above, path)
            )
        })
        .map(|other| other.op)
}

/// Journals the `undo_plan` of an undo run over `order` (the selected and pulled-in ops in undo order),
/// flushed before the first undo record, so that recovery can finish an interrupted run
/// ([`JournalState::undo_unfinished`]). Nothing is written when every op of `order` is already settled.
/// Returns `order`.
fn plan_undo(journal: &mut JournalWriter, order: &[OpId]) -> Result<Vec<OpId>, JournalError> {
    let unsettled = order.iter().any(|op| {
        journal
            .state()
            .op(*op)
            .is_some_and(|state| !state.undo.is_settled())
    });
    if unsettled {
        journal.undo_plan(now(), order.to_vec())?;
    }
    Ok(order.to_vec())
}

/// Where a session stands after undo records were written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Standing {
    /// `Undone` or `PartiallyUndone` once any op has an undo record; `None` before.
    pub(crate) state: Option<SessionState>,
    /// Ops whose undo ended `Restored` or `AlreadyRestored`.
    pub(crate) undone: u32,
}

/// The standing of a session from its ops: `Undone` when no op that stands changed is left with an
/// unsettled undo, `PartiallyUndone` otherwise; `None` while no op has any undo record.
pub(crate) fn standing<'a>(ops: impl Iterator<Item = &'a OpState>) -> Standing {
    let mut touched = false;
    let mut outstanding = false;
    let mut undone = 0u32;
    for op in ops {
        touched |= op.undo != UndoState::NotStarted;
        if matches!(
            op.undo,
            UndoState::Finished(UndoOutcome::Restored | UndoOutcome::AlreadyRestored)
        ) {
            undone = undone.saturating_add(1);
        }
        outstanding |= stands_changed(op) && !op.undo.is_settled();
    }
    let state = touched.then_some(if outstanding {
        SessionState::PartiallyUndone
    } else {
        SessionState::Undone
    });
    Standing { state, undone }
}

// ---------------------------------------------------------------------------------------------------
// The store and the gate
// ---------------------------------------------------------------------------------------------------

/// The session index, or `None` with a warning when it is unavailable; any other failure is the
/// store's.
pub(crate) fn read_index(
    roots: &StorageRoots,
    warnings: &mut Vec<String>,
) -> Result<Option<SessionIndex>, StorageError> {
    match roots.read_index() {
        Ok(index) => Ok(Some(index)),
        Err(e) if e.is_index_unavailable() => {
            warnings.push(format!(
                "the session index is unavailable ({e}); the journal was not checked against it and \
                 the index was not updated"
            ));
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Why [`gate_ctx`] could not make a gate context.
#[derive(Debug)]
pub(crate) enum CtxError {
    /// The store refused the session's scope.
    Store(StorageError),
    /// The gate could not be set up.
    Gate(GateSetupError),
}

impl From<CtxError> for UndoError {
    fn from(error: CtxError) -> UndoError {
        match error {
            CtxError::Store(e) => UndoError::Store(e),
            CtxError::Gate(e) => UndoError::Gate(e),
        }
    }
}

/// The gate context of an undo or recovery run over `state`: the session's own store scope from the
/// journal header's volumes, the run's user and M1b exemption lists from its `settings` record, and
/// every op's journalled `validated` record, as written. A record the gate does not accept is a
/// warning; its op then has no record and ends as a conflict.
pub(crate) fn gate_ctx(
    roots: &StorageRoots,
    deny: &DenyList,
    session: &SessionDir,
    state: &JournalState,
    warnings: &mut Vec<String>,
) -> Result<GateCtx, CtxError> {
    let exec_ops: Vec<ExecOp> = state
        .ops()
        .filter_map(|op| op.intent.as_ref().map(|intent| intent.exec_op.clone()))
        .collect();
    let volume_roots: Vec<&str> = state
        .header()
        .volumes
        .iter()
        .map(|volume| volume.root.as_str())
        .collect();
    let scope = roots
        .store_scope(session.id(), &volume_roots)
        .map_err(CtxError::Store)?;
    let mut ctx = GateCtx::new(deny.clone(), &exec_ops, scope).map_err(CtxError::Gate)?;
    // The run's user and its M1b exemption lists, from its `settings` record (none in a journal
    // written before the record existed: no user, empty lists).
    if let Some(settings) = state.settings() {
        ctx.bind_user(settings.user_sid.as_deref());
        ctx.set_gone(&crate::plan_in::GoneLists::from_journal(settings));
    }
    for op in state.ops() {
        let Some(intent) = &op.intent else {
            continue;
        };
        let max_files = GateItem::new(&intent.exec_op, Exemptions::default()).max_files;
        if let Err(refusal) = ctx.record(&intent.exec_op, &op.validated(), max_files) {
            warnings.push(format!(
                "the validated record of op {} was not accepted: {refusal}",
                op.op
            ));
        }
    }
    Ok(ctx)
}

/// The index entry `state` calls for: the summary of the journal ([`report::summary`]: standing,
/// undone count, the bytes still kept and their volumes, counts, end, the journal's mark). The owner
/// and the classes expiry marked purged are kept from the existing entry; without one the owner is
/// read from the session's scan copy. `Err` when there is no entry and the scan copy cannot be read.
pub(crate) fn index_entry(
    session: &SessionDir,
    state: &JournalState,
    existing: Option<&SessionSummary>,
) -> Result<SessionSummary, String> {
    let data = report::data_volume(session.roots());
    let entry = match existing {
        Some(existing) => {
            let mut entry =
                report::summary_with_owner(state, existing.owner.clone(), data.as_ref());
            entry.purged = existing.purged.clone();
            report::carry_expired_residue(&mut entry, session, state, existing, data.as_ref());
            entry
        }
        None => {
            let scan = execute::read_scan_copy(session)
                .map_err(|e| format!("the session's scan copy cannot be read ({e})"))?;
            report::summary(state, &scan, data.as_ref())
        }
    };
    Ok(entry)
}

/// Brings the session's index entry up to `state`, whose every line is flushed. Writes only when the
/// entry differs, so a second call changes nothing. Returns whether the entry is current afterwards;
/// a failure is a warning.
pub(crate) fn update_index(
    session: &SessionDir,
    state: &JournalState,
    warnings: &mut Vec<String>,
) -> bool {
    let roots = session.roots();
    let index = match roots.read_index() {
        Ok(index) => index,
        Err(e) => {
            warnings.push(format!("the session index was not updated: {e}"));
            return false;
        }
    };
    let existing = index.get(session.id());
    let entry = match index_entry(session, state, existing) {
        Ok(entry) => entry,
        Err(e) => {
            warnings.push(format!("the session index was not updated: {e}"));
            return false;
        }
    };
    if existing == Some(&entry) {
        return true;
    }
    match roots.update_index(|index| index.upsert(entry)) {
        Ok(_) => true,
        Err(e) => {
            warnings.push(format!("the session index was not updated: {e}"));
            false
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------------------------------

/// The undo records of one op: the token of its `undo_intent` once one is written, and the calls that
/// end it. An inverse runs only under [`Step::token`].
struct Step<'j> {
    journal: &'j mut JournalWriter,
    op: OpId,
    token: Option<UndoToken>,
}

impl Step<'_> {
    /// The token of the op's `undo_intent`, written now if none is open.
    fn token(&mut self) -> Result<&UndoToken, JournalError> {
        let token = match self.token.take() {
            Some(token) => token,
            None => self.journal.undo_intent(self.op)?,
        };
        Ok(self.token.insert(token))
    }

    /// Ends the op's undo with `outcome`: with the token when an intent is open, without an intent
    /// for what is decided without an inverse, and otherwise after an intent written now.
    fn done(mut self, outcome: UndoOutcome, detail: String) -> Result<String, JournalError> {
        let decided = matches!(
            outcome,
            UndoOutcome::NothingToUndo | UndoOutcome::AlreadyRestored
        );
        if self.token.is_none() && decided {
            self.journal.undo_done_without_intent(self.op, outcome)?;
            return Ok(detail);
        }
        self.token()?;
        if let Some(token) = self.token.take() {
            self.journal.undo_done(token, outcome)?;
        }
        Ok(detail)
    }

    /// Ends the op's undo with a conflict.
    fn conflict(self, conflict: UndoConflict, detail: String) -> Result<String, JournalError> {
        match self.token {
            Some(token) => self
                .journal
                .undo_conflict(token, conflict, detail.clone())?,
            None => {
                self.journal
                    .undo_conflict_without_intent(self.op, conflict, detail.clone())?;
            }
        }
        Ok(detail)
    }

    /// [`Step::done`] whose `undo_done` (when it has an intent) also carries `detail` for the report
    /// (`JournalWriter::undo_done_noted`): what an object's restore leaves to do, such as a password
    /// to set again.
    fn done_noted(mut self, outcome: UndoOutcome, detail: String) -> Result<String, JournalError> {
        let decided = matches!(
            outcome,
            UndoOutcome::NothingToUndo | UndoOutcome::AlreadyRestored
        );
        if self.token.is_none() && decided {
            self.journal.undo_done_without_intent(self.op, outcome)?;
            return Ok(detail);
        }
        self.token()?;
        if let Some(token) = self.token.take() {
            self.journal.undo_done_noted(token, outcome, &detail)?;
        }
        Ok(detail)
    }

    fn failed(self, code: FailCode, detail: String) -> Result<String, JournalError> {
        self.done(
            UndoOutcome::Failed {
                code,
                os_error: None,
                detail: detail.clone(),
            },
            detail,
        )
    }
}

/// What a driver run covered.
#[derive(Debug)]
pub(crate) struct Covered {
    /// One entry per op an undo record was written for, in order, each result read back from the
    /// journal.
    pub(crate) items: Vec<UndoItemReport>,
    /// The journal error that stopped the run, when one did.
    pub(crate) stopped: Option<JournalError>,
}

/// The undo of ops of one session: the journal open to append, the gate context filled from its
/// `validated` records, and the boot-time move list. [`undo`] and crash recovery both run it.
pub(crate) struct Driver<'a> {
    pub(crate) session: &'a SessionDir,
    pub(crate) journal: &'a mut JournalWriter,
    pub(crate) ctx: &'a GateCtx,
    pub(crate) pending: &'a mut dyn PendingRenames,
    pub(crate) retry: &'a Retry,
    pub(crate) objects: Option<ObjectBackends<'a>>,
}

impl Driver<'_> {
    /// Reconciles the session's pending boot-time moves and journals what was found. "Still pending"
    /// and "cannot be told" decide nothing and are not journalled, so reconciling twice writes
    /// nothing the second time.
    pub(crate) fn reconcile(
        &mut self,
        warnings: &mut Vec<String>,
        alerts: &mut Vec<ReconcileAlert>,
    ) -> Result<(), JournalError> {
        if self.journal.state().pending_reboot().next().is_none() {
            return Ok(());
        }
        let found = {
            let ladder = StoreLadder::new(self.ctx, self.session);
            locked::reconcile(
                self.journal.state(),
                self.session,
                self.ctx,
                &ladder,
                &*self.pending,
            )
        };
        for reconciled in found {
            if let Some(alert) = &reconciled.alert {
                alerts.push(alert.clone());
                warnings.push(format!(
                    "op {}: another object than the recorded one was found in quarantine at {} ({}): {}",
                    reconciled.op,
                    alert.quarantine_path,
                    if alert.moved_back {
                        "moved back"
                    } else {
                        "kept there"
                    },
                    reconciled.detail
                ));
            }
            match reconciled.verdict {
                ReconcileVerdict::StillPending => {}
                ReconcileVerdict::Indeterminate => warnings.push(format!(
                    "op {}: the state of its boot-time move cannot be told: {}",
                    reconciled.op, reconciled.detail
                )),
                _ => {
                    if let Some(record) = reconciled.record(now()) {
                        self.journal.reconcile(record)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Undoes `order`, op by op, and stops at the first journal error.
    pub(crate) fn run(&mut self, order: &[OpId]) -> Covered {
        let mut items = Vec::new();
        for &id in order {
            let Some(op) = self.journal.state().op(id).cloned() else {
                continue;
            };
            if op.undo.is_settled() || op.status() == OpStatus::Validated {
                continue;
            }
            let detail = match self.undo_op(&op) {
                Ok(detail) => detail,
                Err(e) => {
                    return Covered {
                        items,
                        stopped: Some(e),
                    };
                }
            };
            let state = self.journal.state();
            let result = match state.op(id).map(|after| &after.undo) {
                Some(UndoState::Finished(outcome)) => UndoResult::Finished {
                    outcome: outcome.clone(),
                },
                Some(UndoState::Conflict(conflict)) => UndoResult::Conflict {
                    conflict: conflict.clone(),
                    detail: state.undo_conflict_detail(id).map_or(detail, str::to_owned),
                },
                // `undo_op` returned without ending the op's undo; it never does.
                _ => continue,
            };
            items.push(UndoItemReport {
                op: id,
                item: op.item,
                target: op.target,
                result,
            });
        }
        Covered {
            items,
            stopped: None,
        }
    }

    /// Undoes one op whose undo has not settled and which has an intent or a `done`, ending with its
    /// `undo_done` or `undo_conflict`. Returns the text for the report; `Err` only for the journal.
    fn undo_op(&mut self, op: &OpState) -> Result<String, JournalError> {
        let mut step = Step {
            journal: &mut *self.journal,
            op: op.op,
            token: None,
        };
        let Some(intent) = &op.intent else {
            return step.done(
                UndoOutcome::NothingToUndo,
                "the op was decided before anything was changed".to_owned(),
            );
        };
        if !op.expired.is_empty() {
            let how = if op.deleted_early {
                "was deleted at the user's request before its retention ended"
            } else {
                "was deleted by expiry"
            };
            return step.conflict(
                UndoConflict::Expired,
                format!("the data of op {} {how}; it cannot be put back", op.op),
            );
        }
        // An inverse that may have run in part (interrupted, or failed) is run again in its completing
        // form.
        let again = matches!(
            op.undo,
            UndoState::InProgress | UndoState::Finished(UndoOutcome::Failed { .. })
        );
        if op.undo == UndoState::InProgress {
            step.token = step.journal.resume_undo(op.op);
        }
        match &intent.exec_op {
            ExecOp::QuarantineMove { .. } | ExecOp::RemoveDirIfEmpty { .. } => {
                match locked::undo_locked(op, &*self.pending) {
                    Some(LockUndo::Done(outcome)) => return step.done(outcome, String::new()),
                    Some(LockUndo::Conflict { conflict, detail }) => {
                        return step.conflict(conflict, detail);
                    }
                    Some(LockUndo::ReconcileFirst { detail }) => {
                        // Nothing can be undone before reconcile has decided where the item is; the
                        // conflict is not settled, so a later undo tries again.
                        return step.conflict(
                            UndoConflict::GateBlocked {
                                blocker: Blocker::DenyListed {
                                    rule: locked::reason::BOOT_MOVE_INDETERMINATE.to_owned(),
                                },
                            },
                            detail,
                        );
                    }
                    Some(LockUndo::RemovePair(removal)) => {
                        let outcome =
                            locked::remove_boot_move(removal, step.token()?, &mut *self.pending);
                        step.journal.touch_boot_moves();
                        return step.done(
                            outcome,
                            "the registered boot-time move was taken back".to_owned(),
                        );
                    }
                    None => {}
                }
                // A boot-time move the op may have left registered is taken back before the item is
                // put back, and an op whose pair cannot be told stays unsettled (review M2 M7).
                match locked::listed_before_move_back(op, &*self.pending) {
                    Some(LockUndo::RemovePair(removal)) => {
                        let removed =
                            locked::remove_boot_move(removal, step.token()?, &mut *self.pending);
                        step.journal.touch_boot_moves();
                        match removed {
                            UndoOutcome::Restored | UndoOutcome::AlreadyRestored => {}
                            outcome => {
                                return step.done(
                                    outcome,
                                    "the registered boot-time move could not be taken back; the \
                                     item was not put back"
                                        .to_owned(),
                                );
                            }
                        }
                    }
                    Some(LockUndo::Conflict { conflict, detail }) => {
                        return step.conflict(conflict, detail);
                    }
                    Some(LockUndo::Done(_) | LockUndo::ReconcileFirst { .. }) | None => {}
                }
                let done = effective_outcome(op);
                match act_fs::plan_undo_fs(intent, done.as_ref()) {
                    None => {
                        step.failed(FailCode::Internal, format!("op {} is not a file op", op.op))
                    }
                    Some(FsUndoPlan::Decided(FsUndo::Done { outcome, detail })) => {
                        step.done(outcome, detail)
                    }
                    Some(FsUndoPlan::Decided(FsUndo::Conflict { conflict, detail })) => {
                        step.conflict(conflict, detail)
                    }
                    Some(FsUndoPlan::Run(job)) => {
                        if let Some(above) = unrestored_ancestor(step.journal.state().ops(), op) {
                            return step.conflict(
                                UndoConflict::GateBlocked {
                                    blocker: Blocker::DenyListed {
                                        rule: act_fs::reason::UNDO_PARENT_NOT_RESTORED.to_owned(),
                                    },
                                },
                                format!(
                                    "op {above} removed or moved a directory above this item and \
                                     its undo has not ended restored; nothing is put back below \
                                     whatever stands there now"
                                ),
                            );
                        }
                        let ran =
                            act_fs::undo_fs(self.ctx, self.session, job, self.retry, step.token()?);
                        match ran {
                            Ok(FsUndo::Done { outcome, detail }) => step.done(outcome, detail),
                            Ok(FsUndo::Conflict { conflict, detail }) => {
                                step.conflict(conflict, detail)
                            }
                            Err(e) => step.failed(
                                FailCode::Internal,
                                format!("the store refused the undo of op {}: {e}", op.op),
                            ),
                        }
                    }
                }
            }
            ExecOp::RemovePackage { .. } => {
                match act_typed::undo_typed(&intent.exec_op, &intent.inverse, op.outcome.as_ref()) {
                    Some(TypedUndo::Done(outcome)) => step.done(outcome, String::new()),
                    Some(TypedUndo::Conflict { conflict, detail }) => {
                        step.conflict(conflict, detail)
                    }
                    None => step.failed(
                        FailCode::Internal,
                        format!("op {} is not a typed op", op.op),
                    ),
                }
            }
            ExecOp::DeleteService { .. }
            | ExecOp::DeleteTask { .. }
            | ExecOp::DeleteFirewallRule { .. } => {
                let Some(objects) = self.objects else {
                    return step.failed(
                        FailCode::Internal,
                        format!(
                            "op {} deletes a system object and this process has no backends for \
                             services, scheduled tasks and firewall rules (it is not elevated); nothing \
                             was changed",
                            op.op
                        ),
                    );
                };
                // The roots the run recorded, never anything a file outside the journal says.
                let roots = step.journal.state().header().program_roots.clone();
                Self::undo_object(objects, self.ctx, self.session, step, op, intent, &roots)
            }
            ExecOp::DeleteKeyTree { .. }
            | ExecOp::DeleteKeyIfEmpty { .. }
            | ExecOp::DeleteValue { .. }
            | ExecOp::EditSegment { .. } => {
                let done = match &op.outcome {
                    Some(ItemOutcome::Done) if again => None,
                    other => other.as_ref(),
                };
                // An op whose `Done` recovery's re-probe replaced (`reconcile` `Retried` on a registry
                // op; `crate::durable`) is completed only where its key equals the backup or is the
                // run's own half-deleted tree: a key that exists and differs is somebody else's, and
                // a conflict as in an ordinary undo (review S2). An unconfirmed op that the re-probe
                // found done, or that no restart can have touched, is undone in the ordinary form.
                let reprobed = !again
                    && op
                        .reconciles
                        .iter()
                        .any(|r| matches!(r, ReconcileResult::Retried { .. }));
                match act_reg::prepare_undo_reg_with(self.ctx, self.session, intent, done, reprobed)
                {
                    None => step.failed(
                        FailCode::Internal,
                        format!("op {} is not a registry op", op.op),
                    ),
                    Some(RegUndoPrepared::Decided(RegUndoResult::Done { outcome, detail })) => {
                        step.done(outcome, detail)
                    }
                    Some(RegUndoPrepared::Decided(RegUndoResult::Conflict {
                        conflict,
                        detail,
                    })) => step.conflict(conflict, detail),
                    Some(RegUndoPrepared::Ready(inverse)) => {
                        match act_reg::run_undo_reg(inverse, step.token()?) {
                            RegUndoResult::Done { outcome, detail } => step.done(outcome, detail),
                            RegUndoResult::Conflict { conflict, detail } => {
                                step.conflict(conflict, detail)
                            }
                        }
                    }
                }
            }
        }
    }
}

impl Driver<'_> {
    /// The undo of a service, scheduled task or firewall rule delete through its module, with the
    /// header's `roots`.
    ///
    /// Whether this op's last undo attempt may have created the object already (`own_attempt`) is read
    /// from its undo records: for a service (review R2b S3) its last record is an `undo_intent` with
    /// nothing after it, or an `undo_done` `Failed{VerifyFailed}` (the code every failure after a
    /// successful create ends with); for a firewall rule the op has any `undo_intent`.
    fn undo_object(
        objects: ObjectBackends<'_>,
        ctx: &GateCtx,
        session: &SessionDir,
        mut step: Step<'_>,
        op: &OpState,
        intent: &purge_model::exec::journal::Intent,
        roots: &[String],
    ) -> Result<String, JournalError> {
        let done = effective_outcome(op);
        let env = ctx.deny().env();
        match &intent.exec_op {
            ExecOp::DeleteService { .. } => {
                let own_attempt = matches!(
                    op.undo,
                    UndoState::InProgress
                        | UndoState::Finished(UndoOutcome::Failed {
                            code: FailCode::VerifyFailed,
                            ..
                        })
                );
                let args = SvcUndoArgs {
                    intent,
                    done: done.as_ref(),
                    own_attempt,
                    program_roots: roots,
                };
                let result = match act_service::prepare_undo(objects.services, session, env, &args)
                {
                    SvcUndoPrepared::Decided(result) => result,
                    SvcUndoPrepared::Ready(job) => {
                        act_service::run_undo(objects.services, job, step.token()?)
                    }
                };
                match result {
                    SvcUndoResult::Done { outcome, detail } => step.done_noted(outcome, detail),
                    SvcUndoResult::Conflict { conflict, detail } => step.conflict(conflict, detail),
                }
            }
            ExecOp::DeleteFirewallRule { .. } => {
                let args = FwUndoArgs {
                    intent,
                    done: done.as_ref(),
                    own_attempt: op.undo_attempts > 0,
                    program_roots: roots,
                };
                let result = match act_firewall::prepare_undo(objects.firewall, session, env, &args)
                {
                    FwUndoPrepared::Decided(result) => result,
                    FwUndoPrepared::Ready(job) => {
                        act_firewall::run_undo(objects.firewall, job, step.token()?)
                    }
                };
                match result {
                    FwUndoResult::Done { outcome, detail } => step.done_noted(outcome, detail),
                    FwUndoResult::Conflict { conflict, detail } => step.conflict(conflict, detail),
                }
            }
            ExecOp::DeleteTask { .. } => {
                let prepared = act_task::prepare_undo_task(
                    objects.tasks,
                    ctx,
                    session,
                    intent,
                    done.as_ref(),
                    roots,
                    ctx.user_sid(),
                );
                let result = match prepared {
                    None => {
                        return step.failed(
                            FailCode::Internal,
                            format!("op {} is not a task delete", op.op),
                        );
                    }
                    Some(TaskUndoPrepared::Decided(result)) => result,
                    Some(TaskUndoPrepared::Ready(recreate)) => {
                        act_task::run_undo_task(objects.tasks, *recreate, step.token()?)
                    }
                };
                match result {
                    TypedUndo::Done(outcome) => step.done(outcome, String::new()),
                    TypedUndo::Conflict { conflict, detail } => step.conflict(conflict, detail),
                }
            }
            _ => step.failed(
                FailCode::Internal,
                format!("op {} is not an object op", op.op),
            ),
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------------------------------

/// The ops the request selects: every op with an intent or a `done`, or those of the named items.
fn select(state: &JournalState, selection: &UndoSelection) -> Result<BTreeSet<OpId>, UndoError> {
    match selection {
        UndoSelection::All => Ok(state
            .ops()
            .filter(|op| op.status() != OpStatus::Validated)
            .map(|op| op.op)
            .collect()),
        UndoSelection::Items(items) => items
            .iter()
            .map(|item| {
                state
                    .ops()
                    .find(|op| &op.item == item)
                    .map(|op| op.op)
                    .ok_or_else(|| UndoError::UnknownItem(item.0.clone()))
            })
            .collect(),
    }
}

/// Writes the labels as a new session file and returns its name.
fn write_labels(session: &SessionDir, labels: &UndoLabels) -> Result<String, String> {
    let name = format!("undo-labels-{}.json", labels.at.0);
    let text = serde_json::to_vec_pretty(labels).map_err(|e| e.to_string())?;
    let mut file = session.create_file(&name).map_err(|e| e.to_string())?;
    let written = file
        .write_all(&text)
        .map_err(|e| e.to_string())
        .and_then(|()| file.sync().map_err(|e| e.to_string()))
        .and_then(|()| file.sync_dir().map_err(|e| e.to_string()));
    match written {
        Ok(()) => Ok(name),
        Err(e) => {
            // The file is Purge's own, created a moment ago.
            let _ = file.discard();
            Err(e)
        }
    }
}

/// The run has ended, no retry of a held item is in flight, and no earlier undo run stopped short of
/// its plan: otherwise the session needs recovery first.
fn ready(state: &JournalState) -> Result<(), UndoError> {
    if !state.is_finished() {
        return Err(UndoError::NeedsRecovery(
            "its run ended with neither commit nor aborted".to_owned(),
        ));
    }
    if state.retries_in_flight().next().is_some() {
        return Err(UndoError::NeedsRecovery(
            "a retry of a held item was interrupted".to_owned(),
        ));
    }
    // A new plan would replace the interrupted run's, and the ops that run had not reached would drop
    // off recovery's list.
    if !state.undo_unfinished().is_empty() {
        return Err(UndoError::NeedsRecovery(
            "an undo run was interrupted before it reached every op of its plan".to_owned(),
        ));
    }
    Ok(())
}

/// The ops a selection reaches.
struct Reach {
    /// The ops the selection names.
    requested: BTreeSet<OpId>,
    /// The ops outside it that its restores depend on.
    pulled_in: BTreeSet<OpId>,
    /// The selected ops whose undo had settled before.
    already_undone: Vec<OpId>,
    /// The ops the run goes through: selected or pulled in, with an intent or a `done`, and not
    /// settled. Nothing else is undone.
    covered: BTreeSet<OpId>,
}

fn reach(state: &JournalState, selection: &UndoSelection) -> Result<Reach, UndoError> {
    let requested = select(state, selection)?;
    let ops: Vec<&OpState> = state.ops().collect();
    let pulled_in = dependencies(&ops, &requested);
    let already_undone: Vec<OpId> = ops
        .iter()
        .filter(|op| requested.contains(&op.op) && op.undo.is_settled())
        .map(|op| op.op)
        .collect();
    let covered = ops
        .iter()
        .filter(|op| {
            (requested.contains(&op.op) || pulled_in.contains(&op.op))
                && !op.undo.is_settled()
                && op.status() != OpStatus::Validated
        })
        .map(|op| op.op)
        .collect();
    Ok(Reach {
        requested,
        pulled_in,
        already_undone,
        covered,
    })
}

/// What an undo run would do to the machine right now, for the dialog that asks first
/// ([`preview`]), and the guard that makes the run do exactly that ([`undo_expecting`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoExpect {
    /// The ops the run goes through, in op order: selected or pulled in, not settled, with an
    /// intent or a `done`.
    pub ops: Vec<OpId>,
    /// The journal as the preview read it.
    pub mark: JournalMark,
}

/// The result of [`preview`].
#[derive(Debug, Clone)]
pub struct UndoPreview {
    /// The request that [`undo_expecting`] takes: the confirmed plan hash is the journal's, and a
    /// partial selection names the candidate ids of the ops asked for.
    pub request: UndoRequest,
    /// The app id of the plan the session executed.
    pub app: String,
    /// The app the plan's items belong to, when the index names one.
    pub owner: Option<AppRef>,
    /// The session's plan, bound again from its scan copy and journal.
    pub plan: BoundPlan,
    /// The ops the run puts back, in the order it does: not settled, standing changed, with an
    /// inverse, and with their kept data still there (an op whose quarantined item or backup was
    /// deleted, by expiry or by the user before it, is gone through by the run and ends as the
    /// `Expired` conflict; a prompt must not say it comes back). Every one is an item of `plan` whose
    /// op the journal's intent equals.
    pub put_back: Vec<OpId>,
    /// The ops outside the selection that the restores depend on; the run goes through them too.
    pub pulled_in: Vec<OpId>,
    /// The selected ops whose undo had settled before; nothing is done for them.
    pub already_undone: Vec<OpId>,
    /// The guard for the run.
    pub expect: UndoExpect,
}

/// Reads a session as [`undo`] will and says what it would put back. Changes nothing. `ops` names the
/// ops to undo (the session's own ops; an unknown one is [`UndoError::UnknownItem`]), `None` is all of
/// them.
///
/// # Errors
///
/// The refusals of [`undo`] that come before the first write, and [`UndoError::PlanUnbound`] when the
/// plan cannot be bound again or the journal and the plan disagree about an op.
pub fn preview(
    roots: &StorageRoots,
    session: &SessionId,
    ops: Option<&[OpId]>,
) -> Result<UndoPreview, UndoError> {
    let mut warnings = Vec::new();
    roots.check()?;
    let dir = roots.open_session(session)?;
    let index = read_index(roots, &mut warnings)?;
    let entry = index.as_ref().and_then(|index| index.get(session));
    let read = journal::read_indexed(&dir, entry.and_then(|entry| entry.journal.as_ref()))?;
    let state = &read.state;
    ready(state)?;
    let selection = match ops {
        None => UndoSelection::All,
        Some(ops) => UndoSelection::Items(
            ops.iter()
                .map(|op| {
                    state
                        .op(*op)
                        .map(|state| state.item.clone())
                        .ok_or_else(|| UndoError::UnknownItem(format!("op {op}")))
                })
                .collect::<Result<_, _>>()?,
        ),
    };
    let reach = reach(state, &selection)?;
    let plan = review::bind_session(&dir, state).map_err(UndoError::PlanUnbound)?;
    let covered: Vec<OpId> = reach.covered.iter().copied().collect();
    review::check_intents(&plan, state, &covered).map_err(UndoError::PlanUnbound)?;
    let all: BTreeSet<OpId> = reach.requested.union(&reach.pulled_in).copied().collect();
    let put_back = undo_order(&read.records, &all)
        .into_iter()
        .filter(|op| reach.covered.contains(op))
        .filter(|op| {
            state
                .op(*op)
                .is_some_and(|op| stands_changed(op) && op.expired.is_empty())
        })
        .filter(|op| {
            plan.item(*op)
                .and_then(|item| item.exec_op.as_ref())
                .is_some_and(|exec_op| !exec_op.is_irreversible())
        })
        .collect();
    Ok(UndoPreview {
        request: UndoRequest {
            session: session.clone(),
            selection,
            plan_hash: Some(state.header().plan_hash),
        },
        app: state.header().app.clone(),
        owner: entry.and_then(|entry| entry.owner.clone()),
        plan,
        put_back,
        pulled_in: reach.pulled_in.iter().copied().collect(),
        already_undone: reach.already_undone,
        expect: UndoExpect {
            ops: covered,
            mark: state.mark(),
        },
    })
}

/// [`undo`], started only when the session is as [`preview`] read it: the journal is at the preview's
/// mark and the run goes through exactly the preview's ops. Otherwise [`UndoError::NotAsShown`], before
/// anything is written or changed.
pub fn undo_expecting(
    request: &UndoRequest,
    env: UndoEnv<'_>,
    expect: &UndoExpect,
) -> Result<UndoOutput, UndoError> {
    run_undo(request, env, Some(expect))
}

/// Undoes a session, or the named items of it (see the module docs for every step).
///
/// `Err` means the run did not start: nothing was changed. Otherwise the result is an [`UndoOutput`]
/// whose report lists every op an undo record was written for; conflicts and failures are results in
/// it, never errors.
pub fn undo(request: &UndoRequest, env: UndoEnv<'_>) -> Result<UndoOutput, UndoError> {
    run_undo(request, env, None)
}

fn run_undo(
    request: &UndoRequest,
    env: UndoEnv<'_>,
    expect: Option<&UndoExpect>,
) -> Result<UndoOutput, UndoError> {
    // The store's single writer from the first read on: the journal and index this run reads are
    // the ones no other run changes until it ends.
    let _writer = env.roots.lock_writer()?;
    let started = now();
    let mut warnings = Vec::new();
    let mut alerts = Vec::new();
    env.roots.check()?;
    let session = env.roots.open_session(&request.session)?;
    let index = read_index(env.roots, &mut warnings)?;
    let mark = index
        .as_ref()
        .and_then(|index| index.get(&request.session))
        .and_then(|entry| entry.journal.as_ref());
    let read = journal::read_indexed(&session, mark)?;
    let header = read.state.header();
    if let Some(confirmed) = request.plan_hash {
        if confirmed != header.plan_hash {
            return Err(UndoError::PlanMismatch {
                confirmed,
                actual: header.plan_hash,
            });
        }
    }
    ready(&read.state)?;
    let Reach {
        requested,
        pulled_in,
        already_undone,
        covered,
    } = reach(&read.state, &request.selection)?;
    if let Some(expect) = expect {
        let covered: Vec<OpId> = covered.iter().copied().collect();
        if read.state.mark() != expect.mark || covered != expect.ops {
            return Err(UndoError::NotAsShown);
        }
    }

    let mut journal = JournalWriter::open_append(&session)?;
    if journal.state().mark() != read.state.mark() {
        return Err(UndoError::JournalChanged);
    }
    let ctx = gate_ctx(env.roots, env.deny, &session, &read.state, &mut warnings)?;
    let UndoEnv {
        pending_renames,
        retry,
        objects,
        ..
    } = env;
    let mut driver = Driver {
        session: &session,
        journal: &mut journal,
        ctx: &ctx,
        pending: pending_renames,
        retry: &retry,
        objects,
    };
    let all: BTreeSet<OpId> = requested.union(&pulled_in).copied().collect();
    let covered = match driver
        .reconcile(&mut warnings, &mut alerts)
        .and_then(|()| plan_undo(driver.journal, &undo_order(&read.records, &all)))
    {
        Ok(order) => driver.run(&order),
        Err(e) => Covered {
            items: Vec::new(),
            stopped: Some(e),
        },
    };
    let state = journal.state().clone();
    drop(journal);

    let stopped = covered.stopped.map(|e| e.to_string());
    let index_updated = match (&stopped, &index) {
        (None, Some(_)) => update_index(&session, &state, &mut warnings),
        (Some(e), _) => {
            warnings.push(format!(
                "the undo run stopped because the journal could not be written ({e}); the session \
                 index was not updated"
            ));
            false
        }
        (None, None) => false,
    };

    let labels: Vec<UndoLabel> = covered
        .items
        .iter()
        .filter(|item| requested.contains(&item.op))
        .filter_map(|item| match &item.result {
            UndoResult::Finished {
                outcome: outcome @ (UndoOutcome::Restored | UndoOutcome::AlreadyRestored),
            } => Some(UndoLabel {
                op: item.op,
                item: item.item.clone(),
                target: item.target.clone(),
                outcome: outcome.clone(),
            }),
            _ => None,
        })
        .collect();
    let labels_file = if labels.is_empty() {
        None
    } else {
        let header = state.header();
        let labels = UndoLabels {
            schema: LABELS_SCHEMA.to_owned(),
            session: header.session.clone(),
            app: header.app.clone(),
            plan_hash: header.plan_hash,
            policy_version: header.policy_version.clone(),
            at: started,
            labels,
        };
        match write_labels(&session, &labels) {
            Ok(name) => Some(name),
            Err(e) => {
                warnings.push(format!("the false-positive labels were not written: {e}"));
                None
            }
        }
    };

    let standing = standing(state.ops());
    let mut counts = UndoCounts::default();
    for item in &covered.items {
        counts.record(&item.result);
    }
    Ok(UndoOutput {
        report: UndoReport {
            schema: UndoReportSchema,
            session: request.session.clone(),
            state: standing
                .state
                .unwrap_or_else(|| report::session_state(&state)),
            started,
            finished: now(),
            items: covered.items,
            counts,
            warnings,
        },
        pulled_in: pulled_in.into_iter().collect(),
        already_undone,
        index_updated,
        labels_file,
        stopped,
        alerts,
    })
}
