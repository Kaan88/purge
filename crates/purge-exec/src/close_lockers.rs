//! The Leftovers-only closure pass. The broker freezes the discovery results with the plan and
//! passes them here only after its own prompt. The journal never gives recovery closure authority.

use std::time::{Duration, Instant};

use purge_guard::deny::DenyList;
use purge_model::FileTime;
use purge_model::exec::journal::{FileFacts, ItemFacts};
use purge_model::exec::op::ExecOp;
use purge_model::exec::session::{Locker, LockerAction, LockerDisposition, SessionId};
use purge_win::rm::{self, Locker as Holder, RebootReasons, ShutdownResult};

use crate::gate::{self, GateCtx, GateItem, GateOutcome, LockerFile};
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
    /// Normalizes the Windows session from the verified process. Returns whether the holder's
    /// token is the authenticated user's own medium-or-lower token in the broker's session.
    fn identify(&self, holder: &mut Holder) -> bool;
    /// Why this holder should be left alone, based on current machine facts.
    fn refusal(&self, holder: &Holder) -> Option<String>;
    /// One shutdown pass. The backend rechecks the token for a user-writable file.
    fn shutdown(
        &self,
        holder: &Holder,
        force: bool,
        admin_tree: bool,
        timeout: Duration,
    ) -> ShutdownResult;
}

impl Shutdown for RestartManager {
    fn identify(&self, holder: &mut Holder) -> bool {
        rm::identify_holder(holder)
    }

    fn refusal(&self, holder: &Holder) -> Option<String> {
        rm::shutdown_refusal(holder).map(str::to_owned)
    }

    fn shutdown(
        &self,
        holder: &Holder,
        force: bool,
        admin_tree: bool,
        timeout: Duration,
    ) -> ShutdownResult {
        rm::shutdown_holder(holder, force, admin_tree, timeout)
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
    Ok(discover(query, shutdown, &paths)?
        .into_iter()
        .map(|found| {
            let refusal = found.refusal(shutdown);
            Offer {
                holder: found.holder,
                refusal,
            }
        })
        .collect())
}

pub(crate) fn paths<'a>(facts: impl IntoIterator<Item = &'a FileFacts>) -> Vec<LockerFile> {
    let mut budget = u64::from(purge_plan::decide::Limits::default().max_files) * 2;
    let mut files = Vec::new();
    for facts in facts {
        gate::locker_paths(facts, &mut budget, &mut files);
    }
    files
}

struct Found {
    holder: Holder,
    own_medium: bool,
    admin_tree: bool,
    critical_service: bool,
}

impl Found {
    fn allowed_tree(&self) -> bool {
        self.admin_tree
            || (self.own_medium
                && self.holder.service_name.is_none()
                && self.holder.kind != rm::LockerKind::Service)
    }

    fn refusal(&self, shutdown: &dyn Shutdown) -> Option<String> {
        if self.critical_service {
            Some("Restart Manager reported a critical service in this selection".into())
        } else if !self.allowed_tree() {
            Some(
                "Closing this holder requires a file in a folder writable only by administrators"
                    .into(),
            )
        } else {
            refusal(shutdown, &self.holder)
        }
    }
}

fn discover(
    query: &dyn LockerQuery,
    shutdown: &dyn Shutdown,
    paths: &[LockerFile],
) -> Result<Vec<Found>, String> {
    // RM only reports membership for a set. Keep protected and writable files in separate
    // sessions so a writable member of a mixed selection cannot authorize a privileged holder.
    let (protected, writable): (Vec<_>, Vec<_>) = paths
        .iter()
        .filter(|file| file.matches())
        .partition(|file| file.admin_only());
    let mut holders = Vec::<Found>::new();
    for (admin_tree, files) in [(true, protected), (false, writable)] {
        if files.is_empty() {
            continue;
        }
        let names: Vec<_> = files.iter().map(|file| file.path.clone()).collect();
        let list = query
            .query(&names)
            .map_err(|error| format!("Restart Manager returned Windows error {}", error.code()))?;
        if files
            .iter()
            .any(|file| !file.matches() || (admin_tree && !file.admin_only()))
        {
            return Err("A selected path changed while Windows was checking its holders".into());
        }
        for mut holder in list.lockers {
            let own_medium = shutdown.identify(&mut holder);
            let critical_service = holder.service_name.is_some()
                && list.reboot_reasons.has(RebootReasons::CRITICAL_SERVICE);
            if let Some(seen) = holders
                .iter_mut()
                .find(|seen| seen.holder.same_instance(&holder))
            {
                seen.admin_tree |= admin_tree;
                seen.own_medium &= own_medium;
                seen.critical_service |= critical_service;
            } else {
                holders.push(Found {
                    holder,
                    own_medium,
                    admin_tree,
                    critical_service,
                });
            }
        }
    }
    Ok(holders)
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
    paths: &[LockerFile],
    log: impl FnMut(LockerAction) -> Result<(), JournalError>,
) -> Result<(), JournalError> {
    run_with(closure, || discover(query, closure.backend, paths), log)
}

fn run_with(
    closure: Closure<'_>,
    mut discover: impl FnMut() -> Result<Vec<Found>, String>,
    mut log: impl FnMut(LockerAction) -> Result<(), JournalError>,
) -> Result<(), JournalError> {
    let initial = match discover() {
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
            .find(|offer| offer.holder.same_instance(holder));
        let reason = match offer {
            _ if !closure.close => Some("Closure was not approved for this run".into()),
            None => Some("This holder was not on the approved list".into()),
            Some(offer) => offer
                .refusal
                .clone()
                .or_else(|| found.refusal(closure.backend)),
        };
        if let Some(reason) = reason {
            log(record(holder, left(reason)))?;
        } else if let Some(offer) = offer {
            eligible.push(&offer.holder);
        }
    }
    for offer in closure.offers {
        if !initial
            .iter()
            .any(|found| offer.holder.same_instance(&found.holder))
        {
            log(record(
                &offer.holder,
                left("This instance no longer holds a selected file"),
            ))?;
        }
    }

    let mut late = Vec::<Holder>::new();
    let mut refresh = |approved: &Holder| -> Result<Found, String> {
        let current = discover()?;
        for found in &current {
            let holder = &found.holder;
            if !initial.iter().any(|old| old.holder.same_instance(holder))
                && !closure
                    .offers
                    .iter()
                    .any(|offer| offer.holder.same_instance(holder))
                && !late.iter().any(|old| old.same_instance(holder))
            {
                late.push(holder.clone());
            }
        }
        let found = current
            .into_iter()
            .find(|found| approved.same_instance(&found.holder))
            .ok_or("This instance no longer holds a selected file")?;
        if let Some(reason) = found.refusal(closure.backend) {
            return Err(reason);
        }
        Ok(found)
    };

    let mut retry = Vec::new();
    for (force, budget) in [(false, GRACEFUL_BUDGET), (true, FORCED_BUDGET)] {
        let started = Instant::now();
        for approved in std::mem::take(&mut eligible) {
            // The previous attempt can release another holder's file or give it to a new
            // instance. Refresh membership and the trust class before each individual action.
            let found = match refresh(approved) {
                Ok(found) => found,
                Err(reason) => {
                    log(record(approved, left(reason)))?;
                    continue;
                }
            };
            let Some(remaining) = budget.checked_sub(started.elapsed()) else {
                log(record(
                    approved,
                    left("The shutdown time limit was reached"),
                ))?;
                continue;
            };
            log(record(approved, LockerDisposition::Attempting { force }))?;
            let disposition =
                match closure
                    .backend
                    .shutdown(&found.holder, force, found.admin_tree, remaining)
                {
                    ShutdownResult::Closed if force => LockerDisposition::Forced,
                    ShutdownResult::Closed => LockerDisposition::Graceful,
                    ShutdownResult::StillRunning(_)
                        if !force
                            && found.holder.service_name.is_none()
                            && found.holder.kind != rm::LockerKind::Service =>
                    {
                        retry.push(approved);
                        continue;
                    }
                    ShutdownResult::StillRunning(reason) | ShutdownResult::Unconfirmed(reason) => {
                        left(reason)
                    }
                    ShutdownResult::Unresolved(reason) => LockerDisposition::Unresolved { reason },
                };
            log(record(approved, disposition))?;
        }
        eligible = std::mem::take(&mut retry);
    }
    for holder in &late {
        log(record(
            holder,
            left("This holder appeared after execution started"),
        ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use purge_win::rm::LockerKind;

    use super::*;

    #[derive(Default)]
    struct FakeRm(RefCell<Vec<(u32, bool)>>);

    impl Shutdown for FakeRm {
        fn identify(&self, _: &mut Holder) -> bool {
            true
        }
        fn refusal(&self, holder: &Holder) -> Option<String> {
            (holder.service_name.as_deref() == Some("Unstoppable"))
                .then(|| "Cannot stop service".into())
        }
        fn shutdown(
            &self,
            holder: &Holder,
            force: bool,
            _: bool,
            timeout: Duration,
        ) -> ShutdownResult {
            assert!(!timeout.is_zero());
            self.0.borrow_mut().push((holder.pid, force));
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
        let backend = FakeRm::default();
        let mut lists = VecDeque::from(current);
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
        run_with(
            closure,
            || {
                Ok(lists
                    .pop_front()
                    .unwrap()
                    .into_iter()
                    .map(|holder| Found {
                        holder,
                        own_medium: true,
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
    fn deferring_to_restart_makes_no_shutdown_call() {
        let app = holder(1010, "Open", LockerKind::MainWindow);
        let (events, calls) = exercise(vec![app.clone()], vec![vec![app]], false);
        assert!(calls.is_empty());
        assert_eq!(
            events[0].disposition,
            left("Closure was not approved for this run")
        );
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
                    own_medium,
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
                vec![first],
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
