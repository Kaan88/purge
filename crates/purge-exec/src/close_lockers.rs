//! The Leftovers-only closure pass. The broker freezes the discovery results with the plan and
//! passes them here only after its own prompt. The journal never gives recovery closure authority.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use purge_guard::deny::DenyList;
use purge_model::FileTime;
use purge_model::exec::journal::{FileFacts, ItemFacts};
use purge_model::exec::op::ExecOp;
use purge_model::exec::session::{Locker, LockerAction, LockerDisposition, SessionId};
use purge_win::rm::{self, Locker as Holder, RebootReasons, ShutdownResult};

use crate::gate::{self, GateCtx, GateItem, GateOutcome};
use crate::journal::JournalError;
use crate::plan_in::{BoundPlan, ExecSettings};
use crate::prepare::{LockerQuery, RestartManager};
use crate::storage::StorageRoots;

const GRACEFUL_BUDGET: Duration = Duration::from_secs(15);
const FORCED_BUDGET: Duration = Duration::from_secs(40);

/// A holder discovered for a frozen plan, with its eligibility at the time the plan was made.
#[derive(Debug, Clone)]
pub struct Offer {
    /// Restart Manager's process identity, Windows session, service name, and display name.
    pub holder: Holder,
    /// Why this holder was excluded from the broker's shutdown consent list, if it was.
    pub refusal: Option<String>,
}

/// Verifies eligibility and closes a single consented holder. Tests implement this without
/// calling Windows shutdown APIs.
pub trait Shutdown {
    /// Why this holder should be left alone, based on current machine facts.
    fn refusal(&self, holder: &Holder) -> Option<String>;
    /// One Restart Manager pass on the given process instance.
    fn shutdown(&self, holder: &Holder, force: bool, timeout: Duration) -> ShutdownResult;
}

impl Shutdown for RestartManager {
    fn refusal(&self, holder: &Holder) -> Option<String> {
        rm::shutdown_refusal(holder).map(str::to_owned)
    }

    fn shutdown(&self, holder: &Holder, force: bool, timeout: Duration) -> ShutdownResult {
        rm::shutdown_holder(holder, force, timeout)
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
) -> Result<Vec<Offer>, String> {
    let scope = roots
        .store_scope::<&std::path::Path>(&SessionId::new(FileTime(0), 0), &[])
        .map_err(|e| e.to_string())?;
    let mut ctx = GateCtx::new(deny.clone(), &plan.exec_ops(), scope).map_err(|e| e.to_string())?;
    ctx.bind_user(settings.user_sid.as_deref());
    let facts: Vec<_> = plan
        .items()
        .iter()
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
    let paths = paths(facts.iter());
    let (holders, incomplete) = discover(query, &paths)?;
    Ok(holders
        .into_iter()
        .map(|holder| {
            let refusal = if critical_service(&holder, incomplete) {
                Some("Restart Manager reported a critical service in this selection".into())
            } else {
                refusal(shutdown, &holder)
            };
            Offer { holder, refusal }
        })
        .collect())
}

pub(crate) fn paths<'a>(facts: impl IntoIterator<Item = &'a FileFacts>) -> Vec<PathBuf> {
    let mut budget = u64::from(purge_plan::decide::Limits::default().max_files) * 2;
    let mut files = Vec::new();
    for facts in facts {
        gate::locker_paths(facts, &mut budget, &mut files);
    }
    files.sort_unstable();
    files.dedup();
    files
}

fn discover(
    query: &dyn LockerQuery,
    paths: &[PathBuf],
) -> Result<(Vec<Holder>, RebootReasons), String> {
    if paths.is_empty() {
        return Ok((Vec::new(), RebootReasons::default()));
    }
    let list = query
        .query(paths)
        .map_err(|error| format!("Restart Manager returned Windows error {}", error.code()))?;
    let mut holders = Vec::<Holder>::new();
    for holder in list.lockers {
        if !holders.iter().any(|seen| seen.same_instance(&holder)) {
            holders.push(holder);
        }
    }
    Ok((holders, list.reboot_reasons))
}

fn critical_service(holder: &Holder, reasons: RebootReasons) -> bool {
    holder.service_name.is_some() && reasons.has(RebootReasons::CRITICAL_SERVICE)
}

fn refusal(shutdown: &dyn Shutdown, holder: &Holder) -> Option<String> {
    use rm::LockerKind::{Critical, Explorer};
    match holder.kind {
        Critical => Some("Windows marked this process as critical".into()),
        Explorer => Some("Windows Explorer is protected".into()),
        _ if holder.pid == std::process::id() => Some("Purge is protected".into()),
        _ => shutdown.refusal(holder),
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
    paths: &[PathBuf],
    mut log: impl FnMut(LockerAction) -> Result<(), JournalError>,
) -> Result<(), JournalError> {
    let (current, reasons) = match discover(query, paths) {
        Ok(found) => found,
        Err(reason) => {
            for offer in closure.offers {
                log(record(&offer.holder, left(&reason)))?;
            }
            return Ok(());
        }
    };
    let mut eligible = Vec::new();
    for holder in &current {
        let offer = closure
            .offers
            .iter()
            .find(|offer| offer.holder.same_instance(holder));
        let reason = match offer {
            _ if !closure.close => Some("Closure was not approved for this run".into()),
            None => Some("This holder was not on the approved list".into()),
            Some(offer) if offer.refusal.is_some() => offer.refusal.clone(),
            Some(_) if critical_service(holder, reasons) => {
                Some("Restart Manager reported a critical service in this selection".into())
            }
            Some(_) => refusal(closure.backend, holder),
        };
        if let Some(reason) = reason {
            log(record(holder, left(reason)))?;
        } else if let Some(offer) = offer {
            eligible.push((&offer.holder, holder));
        }
    }
    for offer in closure.offers {
        if !current
            .iter()
            .any(|holder| offer.holder.same_instance(holder))
        {
            log(record(
                &offer.holder,
                left("This instance no longer holds a selected file"),
            ))?;
        }
    }
    let mut retry = Vec::new();
    let started = Instant::now();
    for (approved, current) in eligible {
        let Some(remaining) = GRACEFUL_BUDGET.checked_sub(started.elapsed()) else {
            log(record(
                approved,
                left("The graceful shutdown time limit was reached"),
            ))?;
            continue;
        };
        log(record(
            approved,
            LockerDisposition::Attempting { force: false },
        ))?;
        match closure.backend.shutdown(current, false, remaining) {
            ShutdownResult::Closed => log(record(approved, LockerDisposition::Graceful))?,
            ShutdownResult::StillRunning(_) => retry.push(approved),
            ShutdownResult::Unconfirmed(reason) => log(record(approved, left(reason)))?,
        }
    }
    if retry.is_empty() {
        return Ok(());
    }
    let refreshed = discover(query, paths);
    let started = Instant::now();
    for approved in retry {
        let disposition = match &refreshed {
            Ok((holders, reasons)) => match holders
                .iter()
                .find(|holder| approved.same_instance(holder))
            {
                Some(holder) if !critical_service(holder, *reasons) => {
                    if let Some(reason) = refusal(closure.backend, holder) {
                        left(reason)
                    } else if let Some(remaining) = FORCED_BUDGET.checked_sub(started.elapsed()) {
                        log(record(
                            approved,
                            LockerDisposition::Attempting { force: true },
                        ))?;
                        match closure.backend.shutdown(holder, true, remaining) {
                            ShutdownResult::Closed => LockerDisposition::Forced,
                            ShutdownResult::StillRunning(reason)
                            | ShutdownResult::Unconfirmed(reason) => left(reason),
                        }
                    } else {
                        left("The forced shutdown time limit was reached")
                    }
                }
                Some(_) => left("Restart Manager reported a critical service in this selection"),
                None => left(
                    "The holder disappeared during the graceful pass without a confirmed shutdown",
                ),
            },
            Err(reason) => left(reason),
        };
        log(record(approved, disposition))?;
    }
    if let Ok((holders, _)) = refreshed {
        for holder in &holders {
            if !current.iter().any(|old| old.same_instance(holder))
                && !closure
                    .offers
                    .iter()
                    .any(|offer| offer.holder.same_instance(holder))
            {
                log(record(
                    holder,
                    left("This holder appeared after the graceful pass"),
                ))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use purge_win::os::Win32Error;
    use purge_win::rm::{LockerKind, LockerList};

    use super::*;

    struct FakeRm {
        lists: RefCell<VecDeque<Vec<Holder>>>,
        calls: RefCell<Vec<(u32, bool)>>,
    }

    impl LockerQuery for FakeRm {
        fn query(&self, paths: &[PathBuf]) -> Result<LockerList, Win32Error> {
            assert_eq!(paths, [PathBuf::from(r"C:\Vendor\file.dll")]);
            Ok(LockerList {
                lockers: self.lists.borrow_mut().pop_front().unwrap(),
                reboot_reasons: RebootReasons::default(),
            })
        }
    }

    impl Shutdown for FakeRm {
        fn refusal(&self, holder: &Holder) -> Option<String> {
            (holder.service_name.as_deref() == Some("Unstoppable"))
                .then(|| "Cannot stop service".into())
        }

        fn shutdown(&self, holder: &Holder, force: bool, timeout: Duration) -> ShutdownResult {
            assert!(!timeout.is_zero());
            self.calls.borrow_mut().push((holder.pid, force));
            if holder.app_name == "Hanging" && !force {
                ShutdownResult::StillRunning("Timed out".into())
            } else {
                ShutdownResult::Closed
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
        let backend = FakeRm {
            lists: RefCell::new(current.into()),
            calls: RefCell::default(),
        };
        let offers = approved
            .into_iter()
            .map(|holder| Offer {
                refusal: None,
                holder,
            })
            .collect::<Vec<_>>();
        let closure = Closure {
            offers: &offers,
            close,
            backend: &backend,
        };
        let mut events = Vec::new();
        run(
            closure,
            &backend,
            &[PathBuf::from(r"C:\Vendor\file.dll")],
            |event| {
                events.push(event);
                Ok(())
            },
        )
        .unwrap();
        assert!(backend.lists.into_inner().is_empty());
        (events, backend.calls.into_inner())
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
                    graceful,
                    hanging.clone(),
                    new_instance.clone(),
                    new_session,
                    critical,
                    explorer,
                    own,
                    changed_service,
                    unstoppable,
                ],
                vec![hanging, late],
            ],
            true,
        );
        assert_eq!(calls, [(1001, false), (1002, false), (1002, true)]);
        assert!(
            events
                .iter()
                .any(|e| e.locker.pid == 1001 && e.disposition == LockerDisposition::Graceful)
        );
        assert!(
            events
                .iter()
                .any(|e| e.locker.pid == 1002 && e.disposition == LockerDisposition::Forced)
        );
        assert!(
            events
                .iter()
                .any(|e| e.start_time == new_instance.start_time
                    && e.disposition == left("This holder was not on the approved list"))
        );
        assert!(events.iter().any(|e| e.locker.pid == 1009
            && e.disposition == left("This holder appeared after the graceful pass")));
    }

    #[test]
    fn deferring_to_restart_makes_no_shutdown_call() {
        let app = holder(1010, "Open", LockerKind::MainWindow);
        let (events, calls) = exercise(vec![app.clone()], vec![vec![app]], false);
        assert!(calls.is_empty());
        assert_eq!(
            events[0].disposition,
            left("Closure was not approved for this run")
        );
    }
}
