//! The Leftovers-only closure pass. The broker freezes the discovery results with the plan and
//! passes them here only after its own prompt. The journal never gives recovery closure authority.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

use purge_guard::deny::DenyList;
use purge_model::FileTime;
use purge_model::exec::journal::{FileFacts, ItemFacts};
use purge_model::exec::op::ExecOp;
use purge_model::exec::session::{
    Locker, LockerAction, LockerDisposition, RestartManagerObservation, ServiceStopObservation,
    SessionId,
};
use purge_win::os::Win32Error;
use purge_win::rm::{
    self, AppAttempt, HolderContext, Locker as Holder, RebootReasons, ShutdownResult,
};
use purge_win::scm::stop::{self, StopResult};

use crate::gate::{self, GateCtx, GateItem, GateOutcome, LockerFile, ServiceSelection};
use crate::journal::JournalError;
use crate::plan_in::{BoundPlan, ExecSettings};
use crate::prepare::{LockerQuery, RestartManager};
use crate::storage::StorageRoots;

const HOLDER_BUDGET: Duration = Duration::from_secs(10);
const TOTAL_BUDGET: Duration = Duration::from_secs(60);
const APP_GRACE_BUDGET: Duration = Duration::from_secs(8);
const PREVIEW_BUDGET: Duration = Duration::from_secs(5);
const PREVIEW_BATCH: usize = 256;
const DEADLINE: &str = "The shutdown time limit was reached";

/// Limits pending native calls that can outlive the reply because Windows owns the wait.
pub(crate) struct WindowsWorkers<const LIMIT: usize>(AtomicUsize);

impl<const LIMIT: usize> WindowsWorkers<LIMIT> {
    pub const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    pub fn run<T: Send + 'static>(
        &'static self,
        deadline: Instant,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Win32Error> {
        if Instant::now() >= deadline {
            return Err(Win32Error::TIMEOUT);
        }
        let prior = self.0.fetch_add(1, Ordering::AcqRel);
        let lease = WindowsWorkerLease(&self.0);
        if prior >= LIMIT {
            return Err(Win32Error(170)); // ERROR_BUSY
        }
        let (send, recv) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .spawn(move || {
                let result = if Instant::now() < deadline {
                    Ok(work())
                } else {
                    Err(Win32Error::TIMEOUT)
                };
                drop(lease);
                let _ = send.send(result);
            })
            .map_err(|_| Win32Error(8))?; // ERROR_NOT_ENOUGH_MEMORY
        recv.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => Win32Error::TIMEOUT,
                mpsc::RecvTimeoutError::Disconnected => Win32Error::INVALID_DATA,
            })?
    }
}

struct WindowsWorkerLease(&'static AtomicUsize);
impl Drop for WindowsWorkerLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

static SERVICE_WORKERS: WindowsWorkers<6> = WindowsWorkers::new();
static APP_WORKERS: WindowsWorkers<2> = WindowsWorkers::new();
static INSPECTION_WORKERS: WindowsWorkers<2> = WindowsWorkers::new();

/// A holder discovered for a frozen plan, with its eligibility at the time the plan was made.
#[derive(Debug, Clone)]
pub struct Offer {
    /// Restart Manager's process identity, Windows session, service name, and display name.
    pub holder: Holder,
    /// Verified account and session context for the consent prompt.
    pub context: HolderContext,
    /// Why this holder was excluded from the broker's shutdown consent list, if it was.
    pub refusal: Option<String>,
    /// The named service's frozen configuration and approved protected tree, when applicable.
    pub service: Option<ServiceApproval>,
}

/// Service configuration approved for one protected selected tree.
#[derive(Debug, Clone)]
pub struct ServiceApproval {
    configuration: stop::Configuration,
    tree: ServiceSelection,
}

/// The broker's plan-time holder list. Incomplete discovery confers no authority on omitted holders.
#[derive(Debug, Default)]
pub struct Preview {
    /// Holders from completed and verified queries.
    pub offers: Vec<Offer>,
    /// A discovery deadline expired before the end of the selection.
    pub incomplete: bool,
}

/// Verifies eligibility and closes a single consented holder. Tests implement this without
/// calling Windows shutdown APIs.
pub trait Shutdown {
    /// Normalizes the Windows session from the verified process. Returns whether the holder's
    /// token is the authenticated user's own medium-or-lower token in the broker's session.
    fn identify(&self, holder: &mut Holder) -> HolderContext;
    /// Why this holder should be left alone, based on current machine facts.
    fn refusal(&self, holder: &Holder, deadline: Instant) -> Option<String>;
    /// One shutdown pass. The backend rechecks the token for a user-writable file.
    fn shutdown(
        &self,
        holder: &Holder,
        force: bool,
        admin_tree: bool,
        deadline: Instant,
    ) -> AppAttempt;

    /// Sends the one approved SCM stop, within the same deadline as its discovery.
    fn stop_service(&self, _service: Option<&ServiceApproval>, _deadline: Instant) -> StopResult {
        StopResult {
            process: None,
            outcome: ShutdownResult::Unconfirmed("The service stop could not be verified".into()),
        }
    }
}

impl Shutdown for RestartManager {
    fn identify(&self, holder: &mut Holder) -> HolderContext {
        rm::holder_context(holder, None)
    }

    fn refusal(&self, holder: &Holder, deadline: Instant) -> Option<String> {
        let holder = holder.clone();
        INSPECTION_WORKERS
            .run(deadline, move || rm::shutdown_refusal(&holder))
            .unwrap_or_else(|_| {
                Some("The holder could not be verified within the time limit".into())
            })
    }

    fn shutdown(
        &self,
        holder: &Holder,
        force: bool,
        admin_tree: bool,
        deadline: Instant,
    ) -> AppAttempt {
        let holder = holder.clone();
        // Leave time for the worker to return Restart Manager's cancellation result and status
        // before the caller's hard deadline. The native dispatch sees the earlier cutoff.
        let native_deadline = deadline
            .checked_sub(Duration::from_millis(100))
            .unwrap_or(deadline);
        APP_WORKERS
            .run(deadline, move || {
                rm::shutdown_holder(&holder, force, admin_tree, native_deadline)
            })
            .unwrap_or_else(|error| (worker_outcome(error, "program shutdown"), None))
    }

    fn stop_service(&self, service: Option<&ServiceApproval>, deadline: Instant) -> StopResult {
        let Some(service) = service else {
            return StopResult {
                process: None,
                outcome: ShutdownResult::Unconfirmed(
                    "The service stop could not be verified".into(),
                ),
            };
        };
        let service = service.clone();
        SERVICE_WORKERS
            .run(deadline, move || {
                stop::approved(
                    &service.configuration,
                    |binary| gate::service_tree_for_binary(binary, [&service.tree]).is_some(),
                    deadline,
                )
            })
            .unwrap_or_else(|error| StopResult {
                process: None,
                outcome: worker_outcome(error, "service stop"),
            })
    }
}

fn worker_outcome(error: Win32Error, action: &str) -> ShutdownResult {
    if error == Win32Error::TIMEOUT {
        ShutdownResult::Unresolved(format!(
            "Windows did not finish the {action} before the deadline"
        ))
    } else {
        ShutdownResult::Unconfirmed(format!(
            "The {action} worker was unavailable (Windows error {})",
            error.code()
        ))
    }
}

/// The broker's choice and the same frozen offers used to draw its approved prompt.
#[derive(Clone, Copy)]
pub struct Closure<'a> {
    /// The plan's discovery results.
    pub offers: &'a [Offer],
    /// Whether the prompt approved closing the eligible holders.
    pub close: bool,
    /// The shutdown backend bound by the broker.
    pub backend: &'a dyn Shutdown,
}

/// The read-only preflight for `plan.create`. Uses the same path gate and scan identities as the
/// execution validation. The store scope is calculated without opening a journal or creating a
/// session. Registry and typed object operations are irrelevant to this query.
pub fn preview(
    plan: &BoundPlan,
    settings: &ExecSettings,
    roots: &StorageRoots,
    deny: DenyList,
    query: &dyn LockerQuery,
    shutdown: &dyn Shutdown,
) -> Result<Preview, String> {
    let deadline = Instant::now() + PREVIEW_BUDGET;
    let scope = roots
        .store_scope::<&std::path::Path>(&SessionId::new(FileTime(0), 0), &[])
        .map_err(|e| e.to_string())?;
    let mut ctx = GateCtx::new(deny.clone(), &plan.exec_ops(), scope).map_err(|e| e.to_string())?;
    ctx.bind_user(settings.user_sid.as_deref());
    let facts: Vec<_> = plan
        .items()
        .iter()
        .take_while(|_| Instant::now() < deadline)
        .filter_map(|item| {
            let op = item.exec_op.as_ref()?;
            if !matches!(op, ExecOp::QuarantineMove { .. }) {
                return None;
            }
            let candidate = plan.candidate(item)?;
            let exemptions = purge_plan::decide::deny_exemptions(
                candidate,
                deny.env(),
                settings.user_sid.as_deref(),
                settings.long_names_resolved,
            );
            let check = GateItem::new(op, exemptions).with_scan_identity(candidate.item_fp);
            match gate::validate(&ctx, &check) {
                GateOutcome::Pass(validation) => match validation.facts {
                    ItemFacts::File(facts) => Some(facts),
                    _ => None,
                },
                _ => None,
            }
        })
        .collect();
    let paths = paths_before(facts.iter(), Some(deadline));
    let mut found = Vec::new();
    let discovery = discover_into(query, shutdown, &paths, deadline, PREVIEW_BATCH, &mut found);
    let mut incomplete = match discovery {
        Ok(()) => Instant::now() >= deadline,
        Err(reason) if reason == DEADLINE => true,
        Err(reason) => return Err(reason),
    };
    // A completed batch can still be shown after discovery timed out. Give its eligibility
    // checks a short separate allowance, without starting any more file discovery.
    let eligibility_deadline = Instant::now() + Duration::from_secs(2);
    let mut trees = None;
    let offers = found
        .into_iter()
        .map(|found| {
            let mut refusal = if Instant::now() >= eligibility_deadline {
                incomplete = true;
                Some(DEADLINE.into())
            } else {
                found.refusal(shutdown, eligibility_deadline)
            };
            let mut service = None;
            if refusal.is_none()
                && let Some(name) = &found.holder.service_name
            {
                let trees = trees.get_or_insert_with(|| {
                    let mut seen = std::collections::HashSet::new();
                    paths
                        .iter()
                        .take_while(|_| Instant::now() < eligibility_deadline)
                        .filter(|file| file.matches() && file.admin_only())
                        .map(LockerFile::service_selection)
                        .filter(|selection| seen.insert(*selection))
                        .collect::<Vec<_>>()
                });
                match approve_service(name, trees, eligibility_deadline) {
                    Ok(approved) => service = Some(approved),
                    Err(reason) => refusal = Some(reason),
                }
            }
            Offer {
                holder: found.holder,
                context: found.context,
                refusal,
                service,
            }
        })
        .collect();
    Ok(Preview { offers, incomplete })
}

fn approve_service(
    name: &str,
    trees: &[ServiceSelection],
    deadline: Instant,
) -> Result<ServiceApproval, String> {
    let name = name.to_owned();
    let trees = trees.to_vec();
    INSPECTION_WORKERS
        .run(deadline, move || {
            let configuration = stop::configuration(&name)?;
            let tree = gate::service_tree_for_binary(configuration.executable(), &trees)
                .ok_or("The service program is outside the selected administrator-only items")?;
            Ok(ServiceApproval {
                configuration,
                tree: *tree,
            })
        })
        .map_err(|_| DEADLINE.to_owned())?
}

pub(crate) fn paths<'a>(facts: impl IntoIterator<Item = &'a FileFacts>) -> Vec<LockerFile> {
    paths_before(facts, None)
}

fn paths_before<'a>(
    facts: impl IntoIterator<Item = &'a FileFacts>,
    deadline: Option<Instant>,
) -> Vec<LockerFile> {
    let mut budget = u64::from(purge_plan::decide::Limits::default().max_files) * 2;
    let mut files = Vec::new();
    let expired = || deadline.is_some_and(|at| Instant::now() >= at);
    for facts in facts.into_iter().take_while(|_| !expired()) {
        gate::locker_paths(facts, &mut budget, &mut files, expired);
    }
    files
}

struct Found {
    holder: Holder,
    context: HolderContext,
    admin_tree: bool,
    critical_service: bool,
}

impl Found {
    fn allowed_tree(&self) -> bool {
        self.admin_tree
            || (self.context.own_medium
                && self.holder.service_name.is_none()
                && self.holder.kind != rm::LockerKind::Service)
    }

    fn refusal(&self, shutdown: &dyn Shutdown, deadline: Instant) -> Option<String> {
        if self.critical_service {
            Some("Restart Manager reported a critical service in this selection".into())
        } else if !self.allowed_tree() {
            Some(
                "Closing this holder requires a file in a folder writable only by administrators"
                    .into(),
            )
        } else {
            refusal(shutdown, &self.holder, deadline)
        }
    }
}

fn discover_into(
    query: &dyn LockerQuery,
    shutdown: &dyn Shutdown,
    paths: &[LockerFile],
    deadline: Instant,
    batch_size: usize,
    holders: &mut Vec<Found>,
) -> Result<(), String> {
    // RM only reports membership for a set. Keep protected and writable files in separate
    // sessions so a writable member of a mixed selection cannot authorize a privileged holder.
    let mut protected = Vec::new();
    let mut writable = Vec::new();
    for file in paths {
        check_deadline(Some(deadline))?;
        if file.matches() {
            let files = if file.admin_only() {
                &mut protected
            } else {
                &mut writable
            };
            files.push(file);
        }
    }
    for (admin_tree, files) in [(true, protected), (false, writable)] {
        for files in files.chunks(batch_size) {
            let names: Vec<_> = files.iter().map(|file| file.path.clone()).collect();
            check_deadline(Some(deadline))?;
            let list = query.query(&names, Some(deadline)).map_err(|error| {
                if error == Win32Error::TIMEOUT {
                    DEADLINE.into()
                } else {
                    format!("Restart Manager returned Windows error {}", error.code())
                }
            })?;
            for file in files {
                check_deadline(Some(deadline))?;
                if !file.matches() || (admin_tree && !file.admin_only()) {
                    return Err(
                        "A selected path changed while Windows was checking its holders".into(),
                    );
                }
            }
            for mut holder in list.lockers {
                check_deadline(Some(deadline))?;
                let context = shutdown.identify(&mut holder);
                let critical_service = holder.service_name.is_some()
                    && (holder.kind != rm::LockerKind::Service
                        || list.reboot_reasons.has(RebootReasons::CRITICAL_SERVICE));
                if let Some(seen) = holders
                    .iter_mut()
                    .find(|seen| same_target(&seen.holder, &holder))
                {
                    seen.admin_tree |= admin_tree;
                    seen.context.own_medium &= context.own_medium;
                    seen.critical_service |= critical_service;
                } else {
                    holders.push(Found {
                        holder,
                        context,
                        admin_tree,
                        critical_service,
                    });
                }
            }
        }
    }
    Ok(())
}

fn check_deadline(deadline: Option<Instant>) -> Result<(), String> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Err(DEADLINE.into())
    } else {
        Ok(())
    }
}

fn same_target(one: &Holder, other: &Holder) -> bool {
    match (&one.service_name, &other.service_name) {
        (Some(one), Some(other)) => one.eq_ignore_ascii_case(other),
        (None, None) => one.same_instance(other),
        _ => false,
    }
}

fn refusal(shutdown: &dyn Shutdown, holder: &Holder, deadline: Instant) -> Option<String> {
    use rm::LockerKind::{Critical, Explorer};
    match holder.kind {
        Critical => Some("Windows marked this process as critical".into()),
        Explorer => Some("Windows Explorer is protected".into()),
        _ if holder.pid == std::process::id() => Some("Purge is protected".into()),
        _ => shutdown.refusal(holder, deadline),
    }
}

/// The display name returned by Restart Manager (the service display name for services).
pub fn display(holder: &Holder) -> Locker {
    Locker {
        pid: holder.pid,
        name: if holder.app_name.trim().is_empty() {
            holder
                .service_name
                .clone()
                .unwrap_or_else(|| "Unnamed program".into())
        } else {
            holder.app_name.clone()
        },
        service: holder.service_name.clone(),
    }
}

fn record(holder: &Holder, disposition: LockerDisposition) -> LockerAction {
    LockerAction {
        locker: display(holder),
        start_time: holder.start_time,
        ts_session: holder.ts_session,
        service_stop: holder
            .service_name
            .as_ref()
            .map(|_| ServiceStopObservation::default()),
        restart_manager: Some(RestartManagerObservation {
            application_type: holder.kind.raw(),
            before: holder.status,
            after_graceful: None,
            graceful_error: None,
        }),
        disposition,
    }
}

fn left(reason: impl Into<String>) -> LockerDisposition {
    LockerDisposition::NotClosed {
        reason: reason.into(),
    }
}

pub(crate) fn run(
    closure: Closure<'_>,
    query: &dyn LockerQuery,
    paths: &[LockerFile],
    log: impl FnMut(LockerAction) -> Result<(), JournalError>,
) -> Result<(), JournalError> {
    run_with(
        closure,
        [HOLDER_BUDGET, TOTAL_BUDGET],
        |deadline| {
            let mut found = Vec::new();
            discover_into(
                query,
                closure.backend,
                paths,
                deadline,
                usize::MAX,
                &mut found,
            )?;
            Ok(found)
        },
        log,
    )
}

fn run_with(
    closure: Closure<'_>,
    [holder_budget, total_budget]: [Duration; 2],
    mut discover: impl FnMut(Instant) -> Result<Vec<Found>, String>,
    mut log: impl FnMut(LockerAction) -> Result<(), JournalError>,
) -> Result<(), JournalError> {
    if !closure.close {
        return Ok(());
    }
    let start = Instant::now();
    let overall = start + total_budget;
    let initial_deadline = overall.min(start + holder_budget);
    let initial =
        match check_deadline(Some(initial_deadline)).and_then(|()| discover(initial_deadline)) {
            Ok(found) => found,
            Err(reason) => {
                for offer in closure.offers {
                    log(record(&offer.holder, left(&reason)))?;
                }
                return Ok(());
            }
        };
    let mut eligible = Vec::new();
    for found in &initial {
        let holder = &found.holder;
        let offer = closure
            .offers
            .iter()
            .find(|offer| same_target(&offer.holder, holder));
        let reason = match offer {
            None => Some("This holder was not on the approved list".into()),
            Some(offer) => offer.refusal.clone(),
        };
        if let Some(reason) = reason {
            log(record(
                offer.map_or(holder, |offer| &offer.holder),
                left(reason),
            ))?;
        } else if let Some(offer) = offer {
            eligible.push(offer);
        }
    }
    for offer in closure.offers {
        if !initial
            .iter()
            .any(|found| same_target(&offer.holder, &found.holder))
        {
            log(record(&offer.holder, left(no_membership(&offer.holder))))?;
        }
    }

    let mut late = Vec::<Holder>::new();
    let mut refresh = |approved: &Holder, deadline| -> Result<Found, String> {
        check_deadline(Some(deadline))?;
        let current = discover(deadline)?;
        check_deadline(Some(deadline))?;
        for found in &current {
            let holder = &found.holder;
            if !initial.iter().any(|old| same_target(&old.holder, holder))
                && !closure
                    .offers
                    .iter()
                    .any(|offer| same_target(&offer.holder, holder))
                && !late.iter().any(|old| same_target(old, holder))
            {
                late.push(holder.clone());
            }
        }
        let found = current
            .into_iter()
            .find(|found| same_target(approved, &found.holder))
            .ok_or_else(|| no_membership(approved))?;
        if let Some(reason) = found.refusal(closure.backend, deadline) {
            return Err(reason);
        }
        Ok(found)
    };

    eligible.sort_by_key(|offer| offer.holder.service_name.is_none());
    for offer in eligible {
        let started = Instant::now();
        let holder_deadline = overall.min(started + holder_budget);
        let mut action = record(
            &offer.holder,
            LockerDisposition::Attempting { force: false },
        );
        let is_service = offer.holder.service_name.is_some();
        for force in [false, true] {
            let approved = &offer.holder;
            let deadline = if force || is_service {
                holder_deadline
            } else {
                holder_deadline.min(started + APP_GRACE_BUDGET)
            };
            // The previous attempt can release another holder's file or give it to a new
            // instance. Refresh membership and the trust class before each individual action.
            let found = match refresh(approved, deadline).and_then(|found| {
                check_deadline(Some(deadline))?;
                Ok(found)
            }) {
                Ok(found) => found,
                Err(reason) => {
                    action.disposition = left(reason);
                    break;
                }
            };
            if !force {
                action.restart_manager = Some(RestartManagerObservation {
                    application_type: found.holder.kind.raw(),
                    before: found.holder.status,
                    after_graceful: None,
                    graceful_error: None,
                });
            }
            action.disposition = LockerDisposition::Attempting { force };
            log(action.clone())?;
            let outcome = if let Err(reason) = check_deadline(Some(deadline)) {
                ShutdownResult::Unconfirmed(reason)
            } else if is_service {
                let result = closure
                    .backend
                    .stop_service(offer.service.as_ref(), deadline);
                if let Some(observed) = &mut action.service_stop {
                    observed.pid = result.process.map(|(pid, _)| pid);
                    observed.start_time = result.process.and_then(|(_, start_time)| start_time);
                }
                result.outcome
            } else {
                let (result, observation) =
                    closure
                        .backend
                        .shutdown(&found.holder, force, found.admin_tree, deadline);
                if let Some(observed) = &mut action.restart_manager
                    && !force
                {
                    observed.after_graceful = observation.and_then(|answer| answer.status);
                    observed.graceful_error = observation.and_then(|answer| answer.error);
                }
                result
            };
            action.disposition = match outcome {
                ShutdownResult::Closed if force => LockerDisposition::Forced,
                ShutdownResult::Closed => LockerDisposition::Graceful,
                ShutdownResult::AskedStillRunning(_)
                    if !force && !is_service && found.holder.kind.can_ask() =>
                {
                    continue;
                }
                ShutdownResult::AskedStillRunning(reason) | ShutdownResult::Unconfirmed(reason) => {
                    left(reason)
                }
                ShutdownResult::Unresolved(reason) => LockerDisposition::Unresolved { reason },
            };
            break;
        }
        log(action)?;
    }
    for holder in &late {
        log(record(
            holder,
            left("This holder appeared after execution started"),
        ))?;
    }
    Ok(())
}

fn no_membership(holder: &Holder) -> &'static str {
    if holder.service_name.is_some() {
        "This service no longer holds a selected file"
    } else {
        "This instance no longer holds a selected file"
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use purge_win::rm::{GracefulObservation, LockerKind};

    use super::*;

    #[derive(Default)]
    struct FakeRm(RefCell<Vec<(u32, bool)>>);

    impl Shutdown for FakeRm {
        fn identify(&self, _: &mut Holder) -> HolderContext {
            HolderContext {
                own_medium: true,
                ..HolderContext::default()
            }
        }
        fn refusal(&self, holder: &Holder, _: Instant) -> Option<String> {
            (holder.service_name.as_deref() == Some("Unstoppable"))
                .then(|| "Cannot stop service".into())
        }
        fn shutdown(&self, holder: &Holder, force: bool, _: bool, deadline: Instant) -> AppAttempt {
            assert!(Instant::now() < deadline);
            self.0.borrow_mut().push((holder.pid, force));
            let outcome = match (holder.app_name.as_str(), force) {
                ("Hanging", false) => ShutdownResult::AskedStillRunning("App did not exit".into()),
                ("Cancelled", false) => {
                    ShutdownResult::Unconfirmed("Windows cancelled the request".into())
                }
                ("Timed out", false) => {
                    ShutdownResult::Unresolved("The holder deadline elapsed".into())
                }
                _ => ShutdownResult::Closed,
            };
            (
                outcome,
                (!force).then_some(GracefulObservation {
                    error: match holder.app_name.as_str() {
                        "Hanging" => Some(351),
                        "Cancelled" => Some(1223),
                        _ => None,
                    },
                    status: (holder.app_name != "Cancelled").then_some(1),
                }),
            )
        }

        fn stop_service(&self, _: Option<&ServiceApproval>, _: Instant) -> StopResult {
            self.0.borrow_mut().push((4200, false));
            StopResult {
                process: Some((4200, Some(99))),
                outcome: ShutdownResult::Closed,
            }
        }
    }

    fn holder(pid: u32, name: &str, kind: LockerKind) -> Holder {
        Holder {
            pid,
            start_time: 18,
            app_name: name.into(),
            service_name: None,
            kind,
            restartable: false,
            ts_session: Some(1),
            status: 0,
        }
    }

    fn exercise(
        approved: Vec<Holder>,
        current: Vec<Vec<Holder>>,
        close: bool,
    ) -> (Vec<LockerAction>, Vec<(u32, bool)>) {
        let backend = FakeRm::default();
        let mut lists = VecDeque::from(current);
        let offers = approved
            .into_iter()
            .map(|holder| Offer {
                refusal: refusal(&backend, &holder, Instant::now() + HOLDER_BUDGET),
                context: HolderContext::default(),
                holder,
                service: None,
            })
            .collect::<Vec<_>>();
        let closure = Closure {
            offers: &offers,
            close,
            backend: &backend,
        };
        let mut events = Vec::new();
        run_with(
            closure,
            [HOLDER_BUDGET, TOTAL_BUDGET],
            |_| {
                Ok(lists
                    .pop_front()
                    .unwrap()
                    .into_iter()
                    .map(|holder| Found {
                        holder,
                        context: HolderContext {
                            own_medium: true,
                            ..HolderContext::default()
                        },
                        admin_tree: true,
                        critical_service: false,
                    })
                    .collect())
            },
            |event| {
                events.push(event);
                Ok(())
            },
        )
        .unwrap();
        assert!(lists.is_empty());
        (events, backend.0.into_inner())
    }

    #[test]
    fn a_service_restart_keeps_one_named_outcome_with_both_observations() {
        let approved = Holder {
            service_name: Some("VendorSvc".into()),
            ..holder(4100, "Vendor Service", LockerKind::Service)
        };
        let restarted = Holder {
            pid: 4200,
            start_time: 99,
            ..approved.clone()
        };
        let (events, calls) = exercise(
            vec![approved],
            vec![vec![restarted.clone()], vec![restarted]],
            true,
        );
        assert_eq!(calls, [(4200, false)]);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].locker, events[1].locker);
        assert_eq!(events[1].locker.service.as_deref(), Some("VendorSvc"));
        assert_eq!(events[1].locker.pid, 4100);
        assert_eq!(events[1].start_time, 18);
        assert_eq!(
            events[1].service_stop,
            Some(ServiceStopObservation {
                pid: Some(4200),
                start_time: Some(99)
            })
        );
        assert_eq!(events[1].disposition, LockerDisposition::Graceful);
    }

    #[test]
    fn an_unconfirmed_graceful_attempt_is_reported_without_a_forced_pass() {
        let app = holder(2301, "Cancelled", LockerKind::MainWindow);
        let (events, calls) = exercise(vec![app.clone()], vec![vec![app.clone()], vec![app]], true);
        assert_eq!(calls, [(2301, false)]);
        assert_eq!(events[1].disposition, left("Windows cancelled the request"));
    }

    #[test]
    fn unknown_app_is_graceful_only_and_keeps_its_restart_manager_status() {
        let unknown = holder(2302, "Hanging", LockerKind::Unknown);
        let (events, calls) = exercise(
            vec![unknown.clone()],
            vec![vec![unknown.clone()], vec![unknown]],
            true,
        );
        assert_eq!(calls, [(2302, false)]);
        assert_eq!(
            events[1].restart_manager,
            Some(RestartManagerObservation {
                application_type: LockerKind::Unknown.raw(),
                before: 0,
                after_graceful: Some(1),
                graceful_error: Some(351),
            })
        );
        assert_eq!(events[1].disposition, left("App did not exit"));
    }

    #[test]
    fn services_go_first_and_a_timed_out_holder_does_not_skip_the_next_app() {
        let service = Holder {
            service_name: Some("VendorSvc".into()),
            ..holder(4200, "Service", LockerKind::Service)
        };
        let timeout = holder(4401, "Timed out", LockerKind::MainWindow);
        let last = holder(4402, "Friendly", LockerKind::MainWindow);
        let first_query = vec![timeout.clone(), last.clone(), service.clone()];
        let (events, calls) = exercise(
            first_query.clone(),
            vec![first_query, vec![service], vec![timeout], vec![last]],
            true,
        );
        assert_eq!(calls, [(4200, false), (4401, false), (4402, false)]);
        assert!(matches!(
            events[3].disposition,
            LockerDisposition::Unresolved { .. }
        ));
        assert_eq!(events[5].disposition, LockerDisposition::Graceful);
    }

    #[test]
    fn preview_timeout_keeps_only_completed_holder_batches() {
        use purge_model::exec::op::FileIdHex;
        use purge_win::fs::FileHandle;
        use purge_win::rm::LockerList;
        use std::cell::Cell;
        use std::path::PathBuf;

        struct Partial(Cell<usize>);
        impl LockerQuery for Partial {
            fn query(
                &self,
                files: &[PathBuf],
                deadline: Option<Instant>,
            ) -> Result<LockerList, Win32Error> {
                assert_eq!(files.len(), 1);
                assert!(deadline.is_some());
                let done = self.0.get();
                self.0.set(done + 1);
                if done != 0 {
                    return Err(Win32Error::TIMEOUT);
                }
                Ok(LockerList {
                    lockers: vec![holder(6501, "Seen", LockerKind::MainWindow)],
                    ..LockerList::default()
                })
            }
        }
        // Read the fixture identity only. Both the holder query and any closure are fakes.
        let file = FileHandle::open(&std::env::current_exe().unwrap()).unwrap();
        let meta = file.metadata().unwrap();
        let name = file.final_path().unwrap();
        let facts = FileFacts {
            final_path: name.strip_prefix(r"\\?\").unwrap().into(),
            file_id: FileIdHex(meta.file_id.id),
            volume_serial: meta.file_id.volume_serial,
            reparse_tag: 0,
            attributes: meta.attributes,
            n_links: meta.n_links,
            is_dir: false,
            size: meta.size,
            tree_entries: None,
            tree_bytes: None,
        };
        let files = paths([&facts, &facts]);
        let rm = Partial(Cell::new(0));
        let mut found = Vec::new();
        assert_eq!(
            discover_into(
                &rm,
                &FakeRm::default(),
                &files,
                Instant::now() + PREVIEW_BUDGET,
                1,
                &mut found
            ),
            Err(DEADLINE.into())
        );
        assert_eq!(rm.0.get(), 2);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].holder.pid, 6501);
    }

    #[test]
    fn an_expired_pass_skips_discovery_entirely() {
        let backend = FakeRm::default();
        let offers = [Offer {
            holder: holder(1234, "App", LockerKind::MainWindow),
            context: HolderContext::default(),
            refusal: None,
            service: None,
        }];
        let mut events = Vec::new();
        run_with(
            Closure {
                offers: &offers,
                close: true,
                backend: &backend,
            },
            [Duration::ZERO, TOTAL_BUDGET],
            |_| panic!("expired pass refreshed membership"),
            |event| {
                events.push(event);
                Ok(())
            },
        )
        .unwrap();
        assert!(backend.0.borrow().is_empty());
        assert_eq!(events[0].disposition, left(DEADLINE));
    }

    #[test]
    fn only_the_consented_intersection_is_closed_gracefully_then_forced() {
        let graceful = holder(1001, "Friendly", LockerKind::MainWindow);
        let hanging = holder(1002, "Hanging", LockerKind::MainWindow);
        let reused = holder(1003, "Reused PID", LockerKind::MainWindow);
        let new_instance = Holder {
            start_time: reused.start_time + 1,
            ..reused.clone()
        };
        let moved = holder(1004, "New session", LockerKind::MainWindow);
        let new_session = Holder {
            ts_session: Some(2),
            ..moved.clone()
        };
        let critical = holder(1005, "Critical", LockerKind::Critical);
        let explorer = holder(1006, "Explorer", LockerKind::Explorer);
        let own = holder(std::process::id(), "Purge", LockerKind::MainWindow);
        let service = Holder {
            service_name: Some("Svc".into()),
            ..holder(1007, "Service", LockerKind::Service)
        };
        let changed_service = Holder {
            service_name: Some("NewSvc".into()),
            ..service.clone()
        };
        let unstoppable = Holder {
            service_name: Some("Unstoppable".into()),
            ..holder(1008, "Service", LockerKind::Service)
        };
        let late = holder(1009, "Late", LockerKind::MainWindow);
        let (events, calls) = exercise(
            vec![
                graceful.clone(),
                hanging.clone(),
                reused,
                moved,
                critical.clone(),
                explorer.clone(),
                own.clone(),
                service,
                unstoppable.clone(),
            ],
            vec![
                vec![
                    graceful.clone(),
                    hanging.clone(),
                    new_instance.clone(),
                    new_session,
                    critical,
                    explorer,
                    own,
                    changed_service,
                    unstoppable,
                ],
                vec![graceful],
                vec![hanging.clone(), late],
                vec![hanging],
            ],
            true,
        );
        assert_eq!(calls, [(1001, false), (1002, false), (1002, true)]);
        let disposition = |pid| {
            events
                .iter()
                .rev()
                .find(|e| e.locker.pid == pid)
                .map(|e| &e.disposition)
        };
        assert_eq!(disposition(1001), Some(&LockerDisposition::Graceful));
        assert_eq!(disposition(1002), Some(&LockerDisposition::Forced));
        for event in events
            .iter()
            .filter(|event| event.locker.pid == 1002)
            .skip(1)
        {
            let rm = event.restart_manager.as_ref().unwrap();
            assert_eq!((rm.graceful_error, rm.after_graceful), (Some(351), Some(1)));
        }
        assert!(
            events
                .iter()
                .any(|e| e.start_time == new_instance.start_time
                    && e.disposition == left("This holder was not on the approved list"))
        );
        assert_eq!(
            disposition(1009),
            Some(&left("This holder appeared after execution started"))
        );
    }

    #[test]
    fn deferring_to_restart_skips_discovery_and_the_holder_journal() {
        let app = holder(1010, "Open", LockerKind::MainWindow);
        let (events, calls) = exercise(vec![app], vec![], false);
        assert!(calls.is_empty());
        assert!(events.is_empty());
    }

    #[test]
    fn writable_tree_requires_an_ordinary_holder_with_its_own_medium_token() {
        for admin_tree in [false, true] {
            for (name, own_medium, service) in [
                ("same user and session at low or medium", true, false),
                ("elevated", false, false),
                ("another user", false, false),
                ("another session", false, false),
                ("SYSTEM", false, false),
                ("service with an otherwise eligible token", true, true),
            ] {
                let mut holder = holder(12345, name, LockerKind::MainWindow);
                if service {
                    holder.service_name = Some("VendorSvc".into());
                    holder.kind = LockerKind::Service;
                }
                let found = Found {
                    holder,
                    context: HolderContext {
                        own_medium,
                        ..HolderContext::default()
                    },
                    admin_tree,
                    critical_service: false,
                };
                assert_eq!(
                    found.allowed_tree(),
                    admin_tree || (own_medium && !service),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn a_holder_that_leaves_between_individual_attempts_is_skipped() {
        let first = holder(1801, "Hanging", LockerKind::MainWindow);
        let second = holder(1802, "Friendly", LockerKind::MainWindow);
        let (events, calls) = exercise(
            vec![first.clone(), second.clone()],
            vec![
                vec![first.clone(), second],
                vec![first.clone()],
                vec![],
                vec![],
            ],
            true,
        );
        assert_eq!(calls, [(1801, false)]);
        assert_eq!(
            events
                .iter()
                .filter(|event| event.disposition
                    == left("This instance no longer holds a selected file"))
                .count(),
            2
        );
    }
}
