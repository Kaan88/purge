//! Consent and proposal state stay tied to the visible broker scan and the pipe connection.

use purge_model::agent::{AssistOut, AssistOutSchema, ProbeDoc, ProbeSchema, ViewId};
use purge_model::{AdviceDoc, AdviceItem, AdviceSchema};
use purge_rpc::assist::{
    AgentViewParams, BRIDGE_OFF, BridgeAnnotateResult, BridgeDropped, BridgeProbesResult,
    BridgeScan, BridgeScans, DropWhy, FlagResult,
};
use purge_rpc::error::{ErrorObject, INTERNAL_ERROR};
use purge_rpc::methods::{BridgeCall, CandidateRef, PipeCall, ScanId};
use purge_rpc::table::CallSet;
use serde::Serialize;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use super::{
    Answer, AssistRequest, AssistantUi, BrokerWork, ClientError, Dialog, DiskSettings, Link, Model,
    Reach, Wake,
};
use crate::mcp_bridge::{AuthorizedEpoch, AuthorizedReply, Host, Reply, Request, TransportAudit};
use purge_assist::Delivery;

const SCAN_GONE: &str = "This scan is no longer open for review.";
const CONSENT: &str = "Ask for the leftover list and wait for the user to allow it.";
const DECLINED: &str = "The user declined to share the leftover list.";
const STALE: &str = "The scan changed. Ask for the leftover list again.";
const BUSY: &str = "Purge is working on this scan. Try again when it finishes.";
const PROMPT_INTERVAL: Duration = Duration::from_secs(30);
const LIST_INTERVAL: Duration = Duration::from_secs(1);
const HOST_RETRY_INTERVAL: Duration = Duration::from_secs(5);
// A selector for the currently available scan. The broker's identity is disclosed after approval.
const AVAILABLE_SCAN: ScanId = ScanId::from_bits(0);

use purge_ui_model::assist::settings::OutsideEpoch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ShareScope {
    connection: u64,
    scan: (ScanId, u64),
    rev: u32,
}

struct ShareDraft {
    scope: ShareScope,
    payload: serde_json::Value,
    body: std::sync::Arc<str>,
}

enum AuditNext {
    Route,
    View(Box<Result<Answer, ClientError>>),
    Consent(bool),
    Error(ErrorObject),
    Apply(ShareScope),
    Reply {
        value: serde_json::Value,
        scope: Option<ShareScope>,
        kind: ReplyKind,
    },
}

#[derive(PartialEq, Eq)]
enum ReplyKind {
    Share,
    List,
    Applied,
}

enum AuditError {
    Busy,
    Changed(Box<DiskSettings>),
    Settings(std::io::Error),
    Storage,
}

struct AuthorizedAudit {
    lease: Option<Arc<AuthorizedEpoch>>,
    generation: OutsideEpoch,
    receipt: Option<TransportAudit>,
}

struct AuditFlight {
    next: AuditNext,
    result: Receiver<Result<AuthorizedAudit, AuditError>>,
}

enum AuditResume {
    Finished,
    Route(Request, AuthorizedReply),
    View(Box<Result<Answer, ClientError>>, AuthorizedReply),
    Consent(bool, AuthorizedReply),
    Apply(ShareScope, AuthorizedAudit),
}

type HostStart = Result<(Option<Host>, Option<DiskSettings>), AuditError>;

#[derive(Default)]
pub(super) struct Outside {
    wake: Option<Wake>,
    audit: Option<AuditFlight>,
    starting: Option<Receiver<HostStart>>,
    generation: Option<OutsideEpoch>,
    valid: Option<Arc<AtomicBool>>,
    authority_revision: Option<u32>,
    intent: Option<TransportAudit>,
    proposal: Option<ShareScope>,
    host: Option<Host>,
    retry_at: Option<Instant>,
    pending: Option<Request>,
    awaiting_view: bool,
    annotation: Option<Reply>,
    connection: Option<u64>,
    last_prompt: Option<Instant>,
    last_list: Option<Instant>,
    declined: bool,
    grant: Option<ShareScope>,
    preview: Option<ShareDraft>,
}

fn ready(a: &AssistantUi) -> bool {
    a.ready()
        .is_some_and(|ready| ready.reach == Reach::OutsideClient)
}

fn verify_generation(
    store: Option<&crate::prefs::Store>,
    expected: &OutsideEpoch,
) -> Result<Option<DiskSettings>, AuditError> {
    let Some(store) = store else { return Ok(None) };
    let disk = DiskSettings::read(store).map_err(|error| {
        if error.kind() == std::io::ErrorKind::TimedOut {
            AuditError::Busy
        } else {
            AuditError::Settings(error)
        }
    })?;
    if disk.settings.mode() != purge_ui_model::assist::AssistMode::OutsideClient
        || &disk.settings.outside_epoch() != expected
        || disk.settings.ready().is_none()
    {
        return Err(AuditError::Changed(Box::new(disk)));
    }
    Ok(Some(disk))
}

fn encoded(value: impl Serialize) -> Reply {
    serde_json::to_value(value)
        .map_err(|_| ErrorObject::protocol(INTERNAL_ERROR, "Could not encode the bridge reply"))
}

fn view_id(refs: &[CandidateRef], candidate: &CandidateRef) -> Option<ViewId> {
    refs.iter()
        .position(|id| id == candidate)
        .and_then(|i| ViewId::new(u16::try_from(i + 1).ok()?))
}

impl Outside {
    pub(super) fn with_wake(wake: Wake) -> Self {
        Self {
            wake: Some(wake),
            ..Self::default()
        }
    }

    pub(super) fn submission_connection(&self) -> Option<u64> {
        self.pending.as_ref().map(|request| request.connection)
    }

    pub(super) fn submission_current(&self, connection: u64) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|request| request.connection == connection && self.current(request))
    }

    fn current(&self, request: &Request) -> bool {
        request.current()
            && self.host.as_ref().and_then(Host::connection) == Some(request.connection)
    }

    fn finish(&mut self, body: Reply) {
        self.finish_audited(body, None);
    }

    fn authority(
        &mut self,
        lease: Option<Arc<AuthorizedEpoch>>,
        audit: Option<TransportAudit>,
    ) -> AuthorizedReply {
        let valid = self
            .valid
            .get_or_insert_with(|| Arc::new(AtomicBool::new(true)))
            .clone();
        AuthorizedReply {
            lease,
            audit,
            valid,
        }
    }

    fn finish_audited(&mut self, body: Reply, authority: Option<AuthorizedReply>) {
        self.complete_intent(Delivery::Cancelled);
        self.audit = None;
        self.awaiting_view = false;
        self.annotation = None;
        self.preview = None;
        self.proposal = None;
        if let Some(request) = self.pending.take() {
            request.respond_audited(body, authority);
        }
    }

    pub(super) fn stop(&mut self, a: &mut AssistantUi) {
        self.revoke();
        self.finish(Err(ErrorObject::runtime(BRIDGE_OFF)));
        self.host = None;
        self.starting = None;
        self.generation = None;
        self.retry_at = None;
        self.connection = None;
        self.grant = None;
        self.declined = false;
        if matches!(a.dialog, Some(Dialog::ShareScan { .. })) {
            a.dialog = None;
        }
        a.mcp_connected = false;
    }

    fn revoke(&mut self) {
        if let Some(valid) = self.valid.take() {
            valid.store(false, Ordering::Release);
        }
    }

    fn on_revision(&mut self, revision: Option<u32>) {
        if self.authority_revision != revision {
            self.authority_revision = revision;
            self.revoke();
        }
    }

    fn maintain_host(&mut self, a: &mut AssistantUi, now: Instant) -> bool {
        let epoch = (ready(a) && !a.settings_unreadable && a.settings_unavailable.is_none())
            .then(|| a.settings.outside_epoch());
        let mut changed = self.generation != epoch;
        if changed {
            self.stop(a);
            self.generation = epoch.clone();
        }
        let Some(generation) = epoch else {
            a.mcp_unavailable = false;
            return changed;
        };
        if let Some(start) = &self.starting {
            let result = match start.try_recv() {
                Ok(result) => result,
                Err(TryRecvError::Empty) => return changed,
                Err(TryRecvError::Disconnected) => Err(AuditError::Storage),
            };
            self.starting = None;
            match result {
                Ok((host, _guard)) => {
                    self.host = host;
                }
                Err(AuditError::Changed(disk)) => {
                    a.accept_disk_settings(&disk.settings);
                    self.stop(a);
                    return true;
                }
                Err(AuditError::Settings(error)) => {
                    a.note_settings_failure(&error);
                    self.stop(a);
                    return true;
                }
                Err(_) => {}
            }
            a.mcp_unavailable = self.host.is_none();
            self.retry_at = a.mcp_unavailable.then_some(now + HOST_RETRY_INTERVAL);
            changed = true;
        }
        if !a.sample && self.host.is_none() && self.retry_at.is_none_or(|at| at <= now) {
            let store = a.persisted.clone();
            let wake = self.wake.clone();
            let (send, result) = channel();
            let _worker = std::thread::Builder::new()
                .name("purge-bridge-start".into())
                .spawn(move || {
                    let started = verify_generation(store.as_ref(), &generation).map(|disk| {
                        let host = disk
                            .as_ref()
                            .map(|disk| disk.lease.directory())
                            .zip(wake.as_ref())
                            .and_then(|(folder, wake)| Host::start(folder, wake.clone()).ok());
                        (host, disk)
                    });
                    let _ = send.send(started);
                    if let Some(wake) = wake {
                        wake();
                    }
                });
            self.starting = Some(result);
            changed = true;
        }
        changed
    }

    fn complete_intent(&mut self, outcome: Delivery) {
        if let Some(intent) = self.intent.take() {
            let _worker = std::thread::Builder::new()
                .name("purge-bridge-outcome".into())
                .spawn(move || intent.complete(outcome));
        }
    }

    pub(super) fn finish_annotation(&mut self, a: &AssistantUi) {
        if let Some(reply) = self.annotation.take() {
            self.outcome(a, reply);
        }
    }

    pub(super) fn fail_proposal(&mut self) {
        if self.pending.as_ref().is_some_and(|request| {
            matches!(
                &request.call,
                BridgeCall::BridgeAnnotate(_) | BridgeCall::BridgeProbesSubmit(_)
            )
        }) {
            self.finish(Err(ErrorObject::runtime(BRIDGE_OFF)));
        }
    }

    pub(super) fn reset(&mut self, a: &mut AssistantUi) {
        self.revoke();
        self.authority_revision = None;
        self.declined = false;
        self.grant = None;
        self.finish(Err(ErrorObject::runtime(BRIDGE_OFF)));
        if matches!(a.dialog, Some(Dialog::ShareScan { .. })) {
            a.dialog = None;
        }
    }

    fn settle(&mut self, a: &mut AssistantUi, connection: Option<u64>, now: Instant) -> bool {
        if self.connection != connection {
            self.revoke();
            self.connection = connection;
            self.grant = None;
        }
        if self.pending.as_ref().is_some_and(|request| {
            Some(request.connection) != connection || !request.current_at(now)
        }) {
            self.finish(Err(ErrorObject::runtime(BRIDGE_OFF)));
        }
        if self.pending.is_none() && matches!(a.dialog, Some(Dialog::ShareScan { .. })) {
            a.dialog = None;
            return true;
        }
        false
    }

    fn may_ask(&self, now: Instant) -> Result<(), &'static str> {
        if self.declined {
            Err(DECLINED)
        } else if self.grant.is_none()
            && self
                .last_prompt
                .is_some_and(|at| now.saturating_duration_since(at) < PROMPT_INTERVAL)
        {
            Err("Purge recently asked about sharing. Try again in a moment.")
        } else {
            Ok(())
        }
    }

    fn check_proposal(&self, scope: ShareScope, view_rev: Option<u32>) -> Result<(), &'static str> {
        match self.grant {
            None => Err(CONSENT),
            Some(shared) if shared != scope || view_rev != Some(scope.rev) => Err(STALE),
            Some(_) => Ok(()),
        }
    }

    fn start_audit(&mut self, a: &AssistantUi, kind: &'static str, body: String, next: AuditNext) {
        self.start_check(a, next, Some((kind, body)));
    }

    fn start_check(
        &mut self,
        a: &AssistantUi,
        next: AuditNext,
        record: Option<(&'static str, String)>,
    ) {
        let store = a.persisted.clone();
        let outbox = a.outbox.clone();
        let wake = self.wake.clone();
        let generation = a.settings.outside_epoch();
        let intent = record.as_ref().and_then(|_| self.intent.take());
        let (send, result) = channel();
        let _worker = std::thread::Builder::new()
            .name("purge-bridge-audit".into())
            .spawn(move || {
                if let Some(intent) = intent {
                    intent.complete(Delivery::Processed);
                }
                let result = verify_generation(store.as_ref(), &generation).map(|disk| {
                    let receipt = outbox.zip(record).and_then(|(outbox, (kind, body))| {
                        let attempt = outbox.begin_outside(kind, body).ok()?;
                        Some(TransportAudit { outbox, attempt })
                    });
                    AuthorizedAudit {
                        lease: disk.map(|disk| {
                            Arc::new(AuthorizedEpoch {
                                lease: disk.lease,
                                expected: generation.clone(),
                            })
                        }),
                        generation,
                        receipt,
                    }
                });
                let _ = send.send(result);
                if let Some(wake) = wake {
                    wake();
                }
            });
        self.audit = Some(AuditFlight { next, result });
    }

    fn send_reply(
        &mut self,
        a: &AssistantUi,
        reply: Reply,
        scope: Option<ShareScope>,
        kind: ReplyKind,
    ) {
        let value = match reply {
            Ok(value) => value,
            Err(error) => {
                self.reply_error(a, error);
                return;
            }
        };
        let Some(request) = &self.pending else { return };
        self.start_audit(
            a,
            request.call.method().name(),
            value.to_string(),
            AuditNext::Reply { value, scope, kind },
        );
    }

    fn outcome(&mut self, a: &AssistantUi, reply: Reply) {
        match reply {
            Ok(value) => self.send_reply(a, Ok(value), self.proposal, ReplyKind::Applied),
            Err(error) => {
                self.complete_intent(Delivery::Failed);
                self.reply_error(a, error);
            }
        }
    }

    fn reply_error(&mut self, a: &AssistantUi, error: ErrorObject) {
        if self.pending.is_some() {
            self.start_check(a, AuditNext::Error(error), None);
        }
    }

    fn poll_audit(
        &mut self,
        a: &mut AssistantUi,
        scan: Option<(ScanId, u64)>,
    ) -> Option<AuditResume> {
        let job = self.audit.as_ref()?;
        let result = match job.result.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => Err(AuditError::Storage),
        };
        let step = self.audit.take()?.next;
        let authorization = match result {
            Ok(authorization) if authorization.generation == a.settings.outside_epoch() => {
                authorization
            }
            Err(AuditError::Changed(disk)) => {
                a.accept_disk_settings(&disk.settings);
                self.stop(a);
                return Some(AuditResume::Finished);
            }
            Err(AuditError::Settings(error)) => {
                a.note_settings_failure(&error);
                self.stop(a);
                return Some(AuditResume::Finished);
            }
            Ok(_) => {
                self.stop(a);
                return Some(AuditResume::Finished);
            }
            Err(error) => {
                self.finish(Err(audit_error(error)));
                return Some(AuditResume::Finished);
            }
        };
        let Some(request) = &self.pending else {
            return Some(AuditResume::Finished);
        };
        if !ready(a)
            || !request.current()
            || self.connection != Some(request.connection)
            || self
                .host
                .as_ref()
                .is_some_and(|host| host.connection() != Some(request.connection))
        {
            self.finish(Err(ErrorObject::runtime(BRIDGE_OFF)));
            return Some(AuditResume::Finished);
        }
        let exact = |scope: ShareScope| {
            scan == Some(scope.scan)
                && request.connection == scope.connection
                && a.pane.view().is_some_and(|v| {
                    v.view.rev == scope.rev && v.view.scan_id == scope.scan.0.to_string()
                })
        };
        match step {
            AuditNext::Route => {
                let authority = self.authority(authorization.lease, None);
                return self
                    .pending
                    .take()
                    .map(|request| AuditResume::Route(request, authority));
            }
            AuditNext::View(view) => {
                return Some(AuditResume::View(
                    view,
                    self.authority(authorization.lease, None),
                ));
            }
            AuditNext::Consent(allow) => {
                return Some(AuditResume::Consent(
                    allow,
                    self.authority(authorization.lease, None),
                ));
            }
            AuditNext::Error(error) => {
                let authority = self.authority(authorization.lease, None);
                self.finish_audited(Err(error), Some(authority));
            }
            AuditNext::Apply(scope) if self.grant == Some(scope) && exact(scope) => {
                if authorization.receipt.is_some() {
                    return Some(AuditResume::Apply(scope, authorization));
                }
                let authority = self.authority(authorization.lease, None);
                self.finish_audited(Err(audit_error(AuditError::Storage)), Some(authority));
            }
            AuditNext::Reply {
                mut value,
                scope,
                kind,
            } if scope.is_none_or(|scope| match kind {
                ReplyKind::List => self.grant == Some(scope) && exact(scope),
                ReplyKind::Share => exact(scope),
                ReplyKind::Applied => self.grant == Some(scope) && scan == Some(scope.scan),
            }) =>
            {
                if authorization.receipt.is_none() {
                    if kind == ReplyKind::Applied {
                        value["audit_warning"] =
                            purge_ui_model::assist::text::PROPOSAL_AUDIT_FAILED.into();
                    } else {
                        let authority = self.authority(authorization.lease, None);
                        self.finish_audited(Err(audit_error(AuditError::Storage)), Some(authority));
                        return Some(AuditResume::Finished);
                    }
                }
                if kind == ReplyKind::Share {
                    self.grant = scope;
                    if let (Some(scope), Some(view)) = (scope, a.pane.view()) {
                        a.mcp_last_share = Some(format!(
                            "Last approved · {} · revision {} · {}",
                            view.view.app.name,
                            scope.rev,
                            crate::clock::now().today().d_mmm_yyyy_hh_mm()
                        ));
                    }
                }
                let authority = self.authority(authorization.lease, authorization.receipt);
                self.finish_audited(Ok(value), Some(authority));
            }
            _ => {
                let authority = self.authority(authorization.lease, None);
                self.finish_audited(Err(ErrorObject::runtime(STALE)), Some(authority));
            }
        }
        Some(AuditResume::Finished)
    }

    pub(super) fn proposal_reply(
        &mut self,
        a: &AssistantUi,
        work: BrokerWork,
        result: &Result<Answer, ClientError>,
        queued: bool,
    ) {
        if !ready(a)
            || !self
                .pending
                .as_ref()
                .is_some_and(|request| self.current(request))
        {
            return;
        }
        if matches!(work, BrokerWork::Probes { .. }) && self.annotation.is_some() {
            self.finish_annotation(a);
            return;
        }
        let reply = match (self.pending.as_ref().map(|r| &r.call), work, result) {
            (
                Some(BridgeCall::BridgeAnnotate(args)),
                BrokerWork::Annotate(_),
                Ok(Answer::AgentAnnotated(result)),
            ) => {
                let Some(view) = a.pane.view() else {
                    self.outcome(a, Err(ErrorObject::runtime(STALE)));
                    return;
                };
                let refs = &view.refs;
                let mut seen = std::collections::HashSet::new();
                let mut dropped: Vec<_> = args
                    .advice
                    .as_slice()
                    .iter()
                    .filter_map(|opinion| {
                        let id = opinion.id;
                        let why = if refs.get(id.index()).is_none() {
                            DropWhy::NotInScan
                        } else if !seen.insert(id) {
                            DropWhy::Repeated
                        } else {
                            return None;
                        };
                        Some(BridgeDropped { id, why })
                    })
                    .collect();
                dropped.extend(result.dropped.iter().filter_map(|drop| {
                    Some(BridgeDropped {
                        id: view_id(refs, &drop.id)?,
                        why: drop.why,
                    })
                }));
                encoded(BridgeAnnotateResult {
                    rev: result.rev,
                    audit_warning: None,
                    applied: result
                        .applied
                        .iter()
                        .filter_map(|id| view_id(refs, id))
                        .collect(),
                    changed: result
                        .changed
                        .iter()
                        .filter_map(|id| view_id(refs, id))
                        .collect(),
                    dropped,
                })
            }
            (
                Some(BridgeCall::BridgeProbesSubmit(_)),
                BrokerWork::Probes { .. },
                Ok(Answer::AgentProbes(result)),
            ) => encoded(BridgeProbesResult::from(result)),
            (Some(BridgeCall::BridgeAnnotate(_)), BrokerWork::Annotate(_), _)
            | (Some(BridgeCall::BridgeProbesSubmit(_)), BrokerWork::Probes { .. }, _) => {
                Err(ErrorObject::runtime(
                    "Purge could not apply this proposal. Ask for the leftover list again.",
                ))
            }
            _ => return,
        };
        if queued && reply.is_ok() {
            self.annotation = Some(reply);
        } else {
            self.outcome(a, reply);
        }
    }
}

impl Link {
    pub(crate) fn outside_retry_at(&self) -> Option<Instant> {
        self.assist.outside.retry_at
    }

    pub(super) fn pump_outside(&mut self, model: &mut Model) -> bool {
        self.pump_outside_at(model, Instant::now())
    }

    fn pump_outside_at(&mut self, model: &mut Model, now: Instant) -> bool {
        let a = &mut model.assist;
        let outside = &mut self.assist.outside;
        let unavailable = a.mcp_unavailable;
        if a.settings_reloaded && outside.preview.is_some() {
            outside.finish(Err(ErrorObject::runtime(BRIDGE_OFF)));
        }
        let mut changed = outside.maintain_host(a, now);
        let request = outside.host.as_ref().map(|host| host.requests.try_recv());
        if matches!(request, Some(Err(TryRecvError::Disconnected))) {
            outside.host = None;
            a.mcp_unavailable = true;
            outside.retry_at = Some(now + HOST_RETRY_INTERVAL);
        }
        let connection = outside.host.as_ref().and_then(Host::connection);
        let connected = connection.is_some();
        changed |= a.mcp_connected != connected || unavailable != a.mcp_unavailable;
        a.mcp_connected = connected;
        changed |= outside.settle(a, connection, now);
        outside.on_revision(a.pane.view().map(|view| view.view.rev));
        if let Some(resume) = outside.poll_audit(a, self.assist.scan) {
            match resume {
                AuditResume::Route(request, authority) => {
                    self.route_outside_request(model, request, Some(authority))
                }
                AuditResume::View(view, authority) => {
                    self.route_outside_view(model, *view, Some(authority))
                }
                AuditResume::Consent(allow, authority) => {
                    self.route_outside_consent(model, allow, Some(authority))
                }
                AuditResume::Apply(scope, receipt) => {
                    self.apply_outside_proposal(model, scope, receipt)
                }
                AuditResume::Finished => {}
            }
            changed = true;
        }
        if let Some(Ok(request)) = request {
            if self.assist.outside.current(&request) {
                self.outside_request(model, request);
                changed = true;
            }
        }
        changed
    }

    fn outside_request(&mut self, model: &mut Model, request: Request) {
        let a = &model.assist;
        if a.persisted.is_none() {
            self.route_outside_request(model, request, None);
        } else if !ready(a) || self.assist.outside.pending.is_some() {
            request.respond(Err(ErrorObject::runtime(BRIDGE_OFF)));
        } else {
            let outside = &mut self.assist.outside;
            outside.pending = Some(request);
            outside.start_check(a, AuditNext::Route, None);
        }
    }

    fn route_outside_request(
        &mut self,
        model: &mut Model,
        request: Request,
        authority: Option<AuthorizedReply>,
    ) {
        let a = &mut model.assist;
        if !ready(a) {
            request.respond(Err(ErrorObject::runtime(BRIDGE_OFF)));
            return;
        }
        if matches!(request.call, BridgeCall::BridgeScans(_)) {
            let now = Instant::now();
            let last = &mut self.assist.outside.last_list;
            if last.is_some_and(|at| now.saturating_duration_since(at) < LIST_INTERVAL) {
                request.respond_audited(
                    Err(ErrorObject::runtime(
                        "Wait a moment before listing scans again.",
                    )),
                    authority,
                );
                return;
            }
            *last = Some(now);
        }
        if self.assist.broker.is_some() || self.assist.outside.pending.is_some() {
            request.respond_audited(Err(ErrorObject::runtime(BUSY)), authority);
            return;
        }
        let Some(scan @ (scan_id, _)) = self.assist.scan else {
            if matches!(request.call, BridgeCall::BridgeScans(_)) {
                let outside = &mut self.assist.outside;
                outside.pending = Some(request);
                outside.send_reply(
                    a,
                    encoded(BridgeScans { scans: Vec::new() }),
                    None,
                    ReplyKind::List,
                );
            } else {
                request.respond_audited(Err(ErrorObject::runtime(SCAN_GONE)), authority);
            }
            return;
        };
        if matches!(request.call, BridgeCall::BridgeScans(_)) && self.assist.outside.grant.is_none()
        {
            let outside = &mut self.assist.outside;
            outside.pending = Some(request);
            outside.send_reply(a, availability(), None, ReplyKind::List);
            return;
        }
        if matches!(&request.call, BridgeCall::BridgeView(p) if p.scan_id == scan_id || p.scan_id == AVAILABLE_SCAN)
            && let Err(message) = self.assist.outside.may_ask(Instant::now())
        {
            request.respond_audited(Err(ErrorObject::runtime(message)), authority);
            return;
        }
        let call = match &request.call {
            BridgeCall::BridgeScans(_) => {
                return self.fetch_outside_view(request, scan_id, authority);
            }
            BridgeCall::BridgeView(p) if p.scan_id == scan_id || p.scan_id == AVAILABLE_SCAN => {
                if a.dialog.is_some() || model.flow.dialog_open() {
                    request.respond_audited(Err(ErrorObject::runtime(BUSY)), authority);
                } else {
                    self.fetch_outside_view(request, scan_id, authority);
                }
                return;
            }
            BridgeCall::BridgeAnnotate(p) => (p.scan_id, p.rev),
            BridgeCall::BridgeProbesSubmit(p) => (p.scan_id, p.rev),
            BridgeCall::BridgeFlag(p) => (p.scan_id, p.rev),
            _ => {
                request.respond_audited(Err(ErrorObject::runtime(SCAN_GONE)), authority);
                return;
            }
        };
        let outside = &self.assist.outside;
        let view = a.pane.view();
        if call.0 != scan_id {
            request.respond_audited(Err(ErrorObject::runtime(SCAN_GONE)), authority);
        } else if let Err(message) = outside.check_proposal(
            ShareScope {
                connection: request.connection,
                scan,
                rev: call.1,
            },
            view.map(|v| v.view.rev),
        ) {
            request.respond_audited(Err(ErrorObject::runtime(message)), authority);
        } else {
            let Some((kind, body)) = proposal_intent(&request.call) else {
                request.respond_audited(Err(ErrorObject::runtime(CONSENT)), authority);
                return;
            };
            let scope = ShareScope {
                connection: request.connection,
                scan,
                rev: call.1,
            };
            let outside = &mut self.assist.outside;
            outside.pending = Some(request);
            outside.start_audit(a, kind, body, AuditNext::Apply(scope));
        }
    }

    fn apply_outside_proposal(
        &mut self,
        model: &mut Model,
        scope: ShareScope,
        mut authority: AuthorizedAudit,
    ) {
        let a = &mut model.assist;
        let scan_id = scope.scan.0;
        let outside = &mut self.assist.outside;
        let (Some(view), Some(request)) = (a.pane.view(), outside.pending.as_ref()) else {
            let reply = outside.authority(authority.lease.take(), None);
            outside.finish_audited(Err(ErrorObject::runtime(SCAN_GONE)), Some(reply));
            return;
        };
        outside.proposal = Some(scope);
        outside.intent = authority.receipt.take();
        {
            let mut out = AssistOut {
                schema: AssistOutSchema,
                advice: None,
                probes: None,
                flags: Vec::new(),
                answer: None,
            };
            match &request.call {
                BridgeCall::BridgeAnnotate(p) => {
                    out.advice = Some(AdviceDoc {
                        schema: AdviceSchema,
                        scan_id: scan_id.to_string(),
                        model: "Outside client".into(),
                        items: p
                            .advice
                            .as_slice()
                            .iter()
                            .map(|opinion| AdviceItem {
                                id: opinion.id.to_string(),
                                item_fp: String::new(),
                                verdict: opinion.verdict,
                                reason: opinion.reason,
                                confidence: f64::from(opinion.confidence.get()) / 100.0,
                                note: String::new(),
                            })
                            .collect(),
                    });
                }
                BridgeCall::BridgeProbesSubmit(p) => {
                    out.probes = Some(ProbeDoc {
                        schema: ProbeSchema,
                        scan_id: scan_id.to_string(),
                        model: "Outside client".into(),
                        probes: p.probes.as_slice().to_vec(),
                    });
                }
                BridgeCall::BridgeFlag(p) => out.flags = p.flags.as_slice().to_vec(),
                _ => return,
            }
            let flag_refs = (!out.flags.is_empty()).then(|| view.refs.clone());
            let first = a.pane.cards().len();
            let requests = a.pane.on_outside(&a.settings, &out);
            let task = match &request.call {
                BridgeCall::BridgeAnnotate(_) => "Review uncertain items",
                BridgeCall::BridgeProbesSubmit(_) => "Suggest places to check",
                BridgeCall::BridgeFlag(_) => "Review warnings",
                _ => unreachable!(),
            };
            a.outside_result(
                first,
                task,
                outside.intent.as_ref().map(|audit| audit.attempt.clone()),
            );
            if let Some(refs) = flag_refs {
                let mut unticked = Vec::new();
                for operation in requests {
                    if let AssistRequest::Untick { id } = operation {
                        let changed = model.flow.leftovers.assist_untick(&id);
                        a.pane.on_untick(&id, changed);
                        if changed && let Some(id) = view_id(&refs, &id) {
                            unticked.push(id);
                        }
                    }
                }
                let mut seen = std::collections::HashSet::new();
                let ignored = out
                    .flags
                    .iter()
                    .filter_map(|flag| {
                        (!seen.insert(flag.id) || !unticked.contains(&flag.id)).then_some(flag.id)
                    })
                    .collect();
                outside.outcome(
                    a,
                    encoded(FlagResult {
                        unticked,
                        ignored,
                        audit_warning: None,
                    }),
                );
            } else if requests.is_empty() {
                let reply = outside.authority(authority.lease.take(), None);
                outside.finish_audited(
                    Err(ErrorObject::runtime(
                        "Purge did not accept a proposal for this leftover list.",
                    )),
                    Some(reply),
                );
            } else {
                a.requests.extend(requests);
            }
        }
    }

    fn fetch_outside_view(
        &mut self,
        request: Request,
        scan_id: ScanId,
        authority: Option<AuthorizedReply>,
    ) {
        if self.assist_call(
            PipeCall::AgentView(AgentViewParams { scan_id }),
            BrokerWork::OutsideView,
        ) {
            self.assist.outside.pending = Some(request);
            self.assist.outside.awaiting_view = true;
        } else {
            request.respond_audited(Err(ErrorObject::runtime(BUSY)), authority);
        }
    }

    pub(super) fn outside_view_reply(
        &mut self,
        model: &mut Model,
        result: Result<Answer, ClientError>,
    ) {
        if !std::mem::take(&mut self.assist.outside.awaiting_view) {
            return;
        }
        if model.assist.persisted.is_some() {
            self.assist
                .outside
                .start_check(&model.assist, AuditNext::View(Box::new(result)), None);
        } else {
            self.route_outside_view(model, result, None);
        }
    }

    fn route_outside_view(
        &mut self,
        model: &mut Model,
        result: Result<Answer, ClientError>,
        authority: Option<AuthorizedReply>,
    ) {
        let a = &mut model.assist;
        let outside = &mut self.assist.outside;
        let Some(request) = outside.pending.as_ref() else {
            return;
        };
        if !ready(a) || !outside.current(request) {
            outside.finish(Err(ErrorObject::runtime(BRIDGE_OFF)));
            return;
        }
        let (Some(scan @ (scan_id, _)), Ok(Answer::AgentView(view))) = (self.assist.scan, result)
        else {
            outside.finish_audited(Err(ErrorObject::runtime(SCAN_GONE)), authority);
            return;
        };
        if view.view.scan_id != scan_id.to_string() || view.view.validate().is_err() {
            outside.finish_audited(Err(ErrorObject::runtime(SCAN_GONE)), authority);
            return;
        }
        let scope = ShareScope {
            connection: request.connection,
            scan,
            rev: view.view.rev,
        };
        if matches!(request.call, BridgeCall::BridgeScans(_)) {
            if outside.grant != Some(scope) {
                outside.send_reply(a, availability(), None, ReplyKind::List);
                return;
            }
            let scan = BridgeScan {
                scan_id,
                rev: view.view.rev,
                app: view.view.app.name.clone(),
                items: (view.view.items.len() + view.view.kept.len()) as u32,
            };
            if a.pane.set_outside_view(view) {
                outside.send_reply(
                    a,
                    encoded(BridgeScans { scans: vec![scan] }),
                    Some(scope),
                    ReplyKind::List,
                );
            } else {
                outside.finish_audited(Err(ErrorObject::runtime(STALE)), authority);
            }
        } else {
            let app = view.view.app.name.text.clone();
            let Ok(payload) = encoded(&view.view) else {
                outside.finish_audited(
                    Err(ErrorObject::protocol(
                        INTERNAL_ERROR,
                        "Could not encode the shared scan",
                    )),
                    authority,
                );
                return;
            };
            let body: std::sync::Arc<str> = payload.to_string().into();
            if !a.pane.set_outside_view(view) {
                outside.finish_audited(Err(ErrorObject::runtime(SCAN_GONE)), authority);
            } else if outside.grant == Some(scope) {
                outside.share(
                    a,
                    ShareDraft {
                        scope,
                        payload,
                        body,
                    },
                );
            } else if let Err(message) = outside.may_ask(Instant::now()) {
                outside.finish_audited(Err(ErrorObject::runtime(message)), authority);
            } else if a.dialog.is_none() && !model.flow.dialog_open() {
                outside.last_prompt = Some(Instant::now());
                outside.preview = Some(ShareDraft {
                    scope,
                    payload,
                    body: body.clone(),
                });
                a.dialog = Some(Dialog::ShareScan {
                    app,
                    body,
                    opened: Default::default(),
                });
            } else {
                outside.finish_audited(Err(ErrorObject::runtime(BUSY)), authority);
            }
        }
    }

    pub(crate) fn outside_consent(&mut self, model: &mut Model, allow: bool) {
        if model.assist.persisted.is_some() {
            self.assist
                .outside
                .start_check(&model.assist, AuditNext::Consent(allow), None);
        } else {
            self.route_outside_consent(model, allow, None);
        }
    }

    fn route_outside_consent(
        &mut self,
        model: &mut Model,
        allow: bool,
        authority: Option<AuthorizedReply>,
    ) {
        let scan = model
            .flow
            .leftovers
            .scan()
            .zip(self.broker.session(super::Owner::Leftovers))
            .filter(|_| model.flow.leftovers.phase() == super::LeftoversPhase::Review)
            .map(|(scan, broker)| (scan.scan_id, broker.session()));
        let outside = &mut self.assist.outside;
        let current = outside.pending.as_ref().is_some_and(|r| outside.current(r));
        outside.answer_consent(
            &model.assist,
            allow,
            current && self.assist.scan == scan,
            scan,
            authority,
        );
    }
}

impl Outside {
    fn answer_consent(
        &mut self,
        a: &AssistantUi,
        allow: bool,
        current: bool,
        scan: Option<(ScanId, u64)>,
        authority: Option<AuthorizedReply>,
    ) {
        if current && !allow {
            self.declined = true;
            self.finish_audited(Err(ErrorObject::runtime(DECLINED)), authority);
        } else if let Some(draft) = self.preview.take()
            && current
            && allow
            && ready(a)
            && scan == Some(draft.scope.scan)
            && self
                .pending
                .as_ref()
                .is_some_and(|r| r.connection == draft.scope.connection)
            && a.pane.view().is_some_and(|v| {
                v.view.rev == draft.scope.rev && v.view.scan_id == draft.scope.scan.0.to_string()
            })
        {
            self.share(a, draft);
        } else {
            self.finish_audited(Err(ErrorObject::runtime(CONSENT)), authority);
        }
    }

    fn share(&mut self, a: &AssistantUi, draft: ShareDraft) {
        self.start_audit(
            a,
            "bridge.view",
            draft.body.to_string(),
            AuditNext::Reply {
                value: draft.payload,
                scope: Some(draft.scope),
                kind: ReplyKind::Share,
            },
        );
    }
}

fn availability() -> Reply {
    encoded(BridgeScans {
        scans: vec![BridgeScan {
            scan_id: AVAILABLE_SCAN,
            rev: 0,
            app: purge_model::agent::UntrustedString::unscrubbed("Approval required"),
            items: 0,
        }],
    })
}

fn proposal_intent(call: &BridgeCall) -> Option<(&'static str, String)> {
    let (kind, args) = match call {
        BridgeCall::BridgeAnnotate(args) => ("bridge.annotate.request", encoded(args)),
        BridgeCall::BridgeProbesSubmit(args) => ("bridge.probes_submit.request", encoded(args)),
        BridgeCall::BridgeFlag(args) => ("bridge.flag.request", encoded(args)),
        _ => return None,
    };
    Some((kind, args.ok()?.to_string()))
}

fn audit_error(error: AuditError) -> ErrorObject {
    ErrorObject::runtime(match error {
        AuditError::Changed(_) | AuditError::Settings(_) => BRIDGE_OFF,
        AuditError::Busy => purge_ui_model::assist::text::SETTINGS_READ_BUSY,
        AuditError::Storage => purge_ui_model::assist::text::FAILED_OUTBOX,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_bridge::tests::{McpSession, Profile, WAIT};
    use purge_rpc::assist::{AgentViewResult, BridgeViewParams};
    use purge_rpc::error::ErrorData;
    use purge_ui_model::assist::AssistMode;
    use std::sync::mpsc::Receiver;

    const CONNECTION: u64 = 7;

    fn model() -> Model {
        Model::new(
            crate::prefs::Prefs::default(),
            crate::model::tests::sample_programs(),
            true,
        )
    }

    fn outside_model(profile: &Profile) -> Model {
        let mut model = model();
        model.assist.settings.set_mode(AssistMode::OutsideClient);
        model.assist.settings.on_consent(true);
        model.assist.sample = false;
        model.assist.outbox = Some(std::sync::Arc::new(purge_assist::Outbox::new(
            profile.outbox(),
        )));
        persisted(profile, &mut model.assist);
        model
    }

    fn sharing(now: Instant, lifetime: Duration) -> (Outside, AssistantUi, Receiver<Reply>) {
        let mut a = AssistantUi::new(true);
        a.settings.set_mode(AssistMode::OutsideClient);
        a.settings.on_consent(true);
        let view: AgentViewResult = serde_json::from_str(include_str!(
            "../../../../../crates/purge-rpc/fixtures/pipe.agent.view.result.json"
        ))
        .unwrap();
        let scan_id = view.view.scan_id.parse().unwrap();
        a.pane.show_scan(scan_id);
        let scope = ShareScope {
            scan: (scan_id, 1),
            connection: CONNECTION,
            rev: view.view.rev,
        };
        let payload = encoded(&view.view).unwrap();
        let body: std::sync::Arc<str> = payload.to_string().into();
        assert!(a.pane.set_outside_view(view));
        a.dialog = Some(Dialog::ShareScan {
            app: "Git".into(),
            body: body.clone(),
            opened: Default::default(),
        });
        let (request, replies) = Request::for_test(
            BridgeCall::BridgeView(BridgeViewParams { scan_id }),
            CONNECTION,
            now + lifetime,
        );
        let outside = Outside {
            connection: Some(CONNECTION),
            pending: Some(request),
            last_prompt: Some(now),
            preview: Some(ShareDraft {
                scope,
                payload,
                body,
            }),
            ..Outside::default()
        };
        (outside, a, replies)
    }

    fn refusal(replies: &Receiver<Reply>, expected: &str) {
        let error = replies.try_recv().unwrap().unwrap_err();
        assert!(
            matches!(error.data, Some(ErrorData::Runtime { message, .. }) if message == expected)
        );
    }

    fn wait_audit(
        outside: &mut Outside,
        a: &mut AssistantUi,
        scan: Option<(ScanId, u64)>,
    ) -> AuditResume {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(next) = outside.poll_audit(a, scan) {
                return next;
            }
            assert!(Instant::now() < deadline, "audit did not complete");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn drain_audit(link: &mut Link, model: &mut Model) {
        while link.assist.outside.audit.is_some() {
            match wait_audit(
                &mut link.assist.outside,
                &mut model.assist,
                link.assist.scan,
            ) {
                AuditResume::Apply(scope, receipt) => {
                    link.apply_outside_proposal(model, scope, receipt)
                }
                AuditResume::Route(request, authority) => {
                    link.route_outside_request(model, request, Some(authority))
                }
                _ => {}
            }
        }
    }

    fn wait_start(link: &mut Link, model: &mut Model, at: Instant) {
        let deadline = Instant::now() + WAIT;
        while link.assist.outside.starting.is_some() {
            assert!(Instant::now() < deadline, "bridge start did not complete");
            link.pump_outside_at(model, at);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn allow_grants_only_the_shared_revision_and_records_the_exact_view() {
        let (mut outside, mut a, replies) = sharing(Instant::now(), Duration::from_secs(50));
        let scope = outside.preview.as_ref().unwrap().scope;
        let Some(Dialog::ShareScan { body, .. }) = a.dialog.take() else {
            panic!("a fresh share must have a preview");
        };
        let rev = scope.rev;
        assert_eq!(outside.check_proposal(scope, Some(rev)), Err(CONSENT));
        outside.answer_consent(&a, true, true, Some(scope.scan), None);
        assert!(matches!(replies.try_recv(), Err(TryRecvError::Empty)));
        wait_audit(&mut outside, &mut a, Some(scope.scan));
        let received = replies.try_recv().unwrap().unwrap();
        assert_eq!(received.to_string(), *body);
        let entries = a.outbox.as_ref().unwrap().entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].body, received.to_string());
        assert_eq!(entries[0].outcome, Some(purge_assist::Delivery::Shared));
        assert_eq!(outside.check_proposal(scope, Some(rev)), Ok(()));
        assert_eq!(
            outside.check_proposal(
                ShareScope {
                    rev: rev + 1,
                    ..scope
                },
                Some(rev + 1)
            ),
            Err(STALE)
        );
        assert_eq!(outside.check_proposal(scope, Some(rev + 1)), Err(STALE));
    }

    #[test]
    fn a_share_audited_for_an_obsolete_revision_stays_undelivered() {
        let (mut outside, mut a, replies) = sharing(Instant::now(), WAIT);
        let scope = outside.preview.as_ref().unwrap().scope;
        outside.answer_consent(&a, true, true, Some(scope.scan), None);
        let mut newer = a.pane.view().unwrap().clone();
        newer.view.rev += 1;
        assert!(a.pane.set_outside_view(newer));
        wait_audit(&mut outside, &mut a, Some(scope.scan));
        refusal(&replies, STALE);
        assert!(outside.grant.is_none());
        assert_eq!(
            a.outbox.as_ref().unwrap().entries().unwrap()[0].outcome,
            None
        );
    }

    fn persisted(profile: &Profile, a: &mut AssistantUi) -> crate::prefs::Store {
        let store = profile.store();
        store.save_assistant(&a.settings).unwrap();
        a.settings = store.read_assistant().unwrap();
        a.persisted = Some(store.clone());
        store
    }

    #[test]
    fn restoring_a_different_owner_at_the_same_generation_revokes_the_grant() {
        for replace_id in [true, false] {
            let profile = Profile::new();
            let (mut outside, mut a, replies) = sharing(Instant::now(), WAIT);
            let scope = outside.preview.as_ref().unwrap().scope;
            let store = persisted(&profile, &mut a);
            let binding = store.assistant_binding().unwrap();
            a.settings.set_credential_profile(1, binding.clone());
            store.save_assistant(&a.settings).unwrap();
            a.settings = store.read_assistant().unwrap();
            outside.answer_consent(&a, true, true, Some(scope.scan), None);
            wait_audit(&mut outside, &mut a, Some(scope.scan));
            replies.try_recv().unwrap().unwrap();
            assert_eq!(outside.grant, Some(scope));
            let mut restored = a.settings.clone();
            if replace_id {
                restored.set_credential_profile(2, binding);
            } else {
                restored.set_credential_profile(1, "different-binding".into());
            }
            assert_eq!(
                restored.outside_generation(),
                a.settings.outside_generation()
            );
            store.save_assistant(&restored).unwrap();
            let (request, reply) = Request::for_test(
                BridgeCall::BridgeView(BridgeViewParams {
                    scan_id: scope.scan.0,
                }),
                CONNECTION,
                Instant::now() + WAIT,
            );
            outside.pending = Some(request);
            outside.start_check(&a, AuditNext::Route, None);
            wait_audit(&mut outside, &mut a, Some(scope.scan));
            refusal(&reply, BRIDGE_OFF);
            assert!(outside.grant.is_none());
            assert!(outside.connection.is_none());
        }
    }

    #[test]
    fn restoring_different_ownerless_settings_revokes_a_legacy_grant() {
        let profile = Profile::new();
        let (mut outside, mut a, replies) = sharing(Instant::now(), WAIT);
        let scope = outside.preview.as_ref().unwrap().scope;
        let store = profile.store();
        let path = profile
            .outbox()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("assistant-settings.json");
        store.assistant_directory().unwrap();
        std::fs::write(&path, br#"{"mode":"OutsideClient","client_consent":true}"#).unwrap();
        a.settings = store.read_assistant().unwrap();
        a.persisted = Some(store.clone());
        outside.answer_consent(&a, true, true, Some(scope.scan), None);
        wait_audit(&mut outside, &mut a, Some(scope.scan));
        replies.try_recv().unwrap().unwrap();
        assert_eq!(outside.grant, Some(scope));

        std::fs::write(
            &path,
            br#"{"mode":"OutsideClient","client_consent":true,"next_id":42}"#,
        )
        .unwrap();
        assert_eq!(
            a.settings.outside_generation(),
            store.read_assistant().unwrap().outside_generation()
        );
        let (request, reply) = Request::for_test(
            BridgeCall::BridgeView(BridgeViewParams {
                scan_id: scope.scan.0,
            }),
            CONNECTION,
            Instant::now() + WAIT,
        );
        outside.pending = Some(request);
        outside.start_check(&a, AuditNext::Route, None);
        wait_audit(&mut outside, &mut a, Some(scope.scan));
        refusal(&reply, BRIDGE_OFF);
        assert!(outside.grant.is_none());
        assert!(outside.connection.is_none());
    }

    #[test]
    fn off_then_on_in_another_window_revokes_the_current_connection_grant() {
        let profile = Profile::new();
        let (mut outside, mut a, replies) = sharing(Instant::now(), WAIT);
        let scope = outside.preview.as_ref().unwrap().scope;
        let store = persisted(&profile, &mut a);
        outside.answer_consent(&a, true, true, Some(scope.scan), None);
        wait_audit(&mut outside, &mut a, Some(scope.scan));
        replies.try_recv().unwrap().unwrap();
        assert_eq!(outside.grant, Some(scope));

        let mut other = store.read_assistant().unwrap();
        let old_generation = other.outside_generation();
        {
            let _writer = store.assistant_lock(true).unwrap();
            other.set_mode(AssistMode::Off);
            other.advance_revision();
            store.save_assistant(&other).unwrap();
            other.set_mode(AssistMode::OutsideClient);
            other.advance_revision();
            store.save_assistant(&other).unwrap();
        }
        assert_ne!(old_generation, other.outside_generation());
        let (request, reply) = Request::for_test(
            BridgeCall::BridgeView(BridgeViewParams {
                scan_id: scope.scan.0,
            }),
            CONNECTION,
            Instant::now() + WAIT,
        );
        outside.pending = Some(request);
        let view = encoded(&a.pane.view().unwrap().view).unwrap();
        outside.share(
            &a,
            ShareDraft {
                scope,
                body: view.to_string().into(),
                payload: view,
            },
        );
        wait_audit(&mut outside, &mut a, Some(scope.scan));
        refusal(&reply, BRIDGE_OFF);
        assert!(outside.grant.is_none());
        assert!(outside.connection.is_none());
        assert_eq!(a.settings, store.read_assistant().unwrap());
    }

    #[test]
    fn a_disabled_host_replies_uniformly_before_inspecting_the_scan() {
        for has_scan in [false, true] {
            let profile = Profile::new();
            let mut model = outside_model(&profile);
            let store = persisted(&profile, &mut model.assist);
            let mut link = Link::new(|| {});
            link.pump_outside(&mut model);
            wait_start(&mut link, &mut model, Instant::now());
            assert!(link.assist.outside.host.is_some());
            link.assist.scan = has_scan.then_some((ScanId::from_bits(42), 1));
            let mut mcp = McpSession::start(&profile);
            {
                let _writer = store.assistant_lock(true).unwrap();
                let mut off = store.read_assistant().unwrap();
                off.set_mode(AssistMode::Off);
                off.advance_revision();
                store.save_assistant(&off).unwrap();
            }
            mcp.tool(
                1,
                "get_leftovers",
                serde_json::json!({"scan_id": AVAILABLE_SCAN}),
            );
            let deadline = Instant::now() + WAIT;
            while link.assist.outside.host.is_some() {
                assert!(Instant::now() < deadline, "stale host was not stopped");
                link.pump_outside(&mut model);
                std::thread::sleep(Duration::from_millis(5));
            }
            let reply = mcp.reply();
            assert_eq!(reply["result"]["isError"], true);
            assert_eq!(reply["result"]["content"][0]["text"], BRIDGE_OFF);
            assert!(model.assist.dialog.is_none());
            assert_eq!(model.assist.settings.mode(), AssistMode::Off);
        }
    }

    #[test]
    fn reloading_settings_answers_an_open_share_prompt() {
        let (outside, mut a, reply) = sharing(Instant::now(), WAIT);
        let mut changed = a.settings.clone();
        changed.advance_revision();
        a.accept_disk_settings(&changed);
        let mut link = Link::new(|| {});
        link.assist.outside = outside;
        let mut model = model();
        model.assist = a;
        link.pump_outside(&mut model);
        refusal(&reply, BRIDGE_OFF);
        assert!(link.assist.outside.preview.is_none());
        assert!(model.assist.dialog.is_none());
    }

    #[test]
    fn resetting_while_a_preflight_is_pending_answers_disabled() {
        let (mut outside, mut a, replies) = sharing(Instant::now(), WAIT);
        outside.start_check(&a, AuditNext::Route, None);
        outside.reset(&mut a);
        refusal(&replies, BRIDGE_OFF);
        assert!(a.dialog.is_none());
        assert!(outside.audit.is_none());
    }

    #[test]
    fn timed_exit_releases_a_queued_audit_lease_before_waiting_for_persistence() {
        let profile = Profile::new();
        let (mut outside, mut a, reply) = sharing(Instant::now(), WAIT);
        let scope = outside.preview.as_ref().unwrap().scope;
        let store = persisted(&profile, &mut a);
        outside.answer_consent(&a, true, true, Some(scope.scan), None);
        let audit = outside.audit.as_mut().unwrap();
        let authorized = audit.result.recv_timeout(WAIT).unwrap();
        let (send, queued) = channel();
        send.send(authorized).ok().unwrap();
        audit.result = queued;
        assert!(store.assistant_lock_for(true, Duration::ZERO).is_err());

        let (send, save) = channel();
        let mut next = a.settings.clone();
        next.set_mode(AssistMode::Off);
        next.advance_revision();
        let worker = std::thread::spawn(move || {
            let result = store
                .assistant_lock(true)
                .map_err(|_| ())
                .and_then(|_writer| store.save_assistant(&next).map_err(|_| ()));
            let _ = send.send(result);
        });
        let mut link = Link::new(|| {});
        link.assist.outside = outside;
        // Every exit, including --seconds, quiesces before waiting for this channel.
        link.quiesce_assist(&mut a);
        refusal(&reply, BRIDGE_OFF);
        assert_eq!(save.recv_timeout(Duration::from_secs(1)).unwrap(), Ok(()));
        worker.join().unwrap();
    }

    #[test]
    fn a_new_revision_or_broker_session_requires_a_fresh_preview() {
        for change_revision in [true, false] {
            let now = Instant::now();
            let (mut outside, mut assistant, initial_reply) = sharing(now, WAIT);
            let scope = outside.preview.as_ref().unwrap().scope;
            assistant.dialog.take();
            outside.answer_consent(&assistant, true, true, Some(scope.scan), None);
            wait_audit(&mut outside, &mut assistant, Some(scope.scan));
            initial_reply.try_recv().unwrap().unwrap();
            outside.last_prompt = Some(now - PROMPT_INTERVAL);

            let mut view = assistant.pane.view().unwrap().clone();
            let mut scan = scope.scan;
            if change_revision {
                view.view.rev += 1;
            } else {
                scan.1 += 1;
            }
            let profile = Profile::new();
            let host = profile.host();
            let mut mcp = McpSession::start(&profile);
            mcp.tool(
                1,
                "get_leftovers",
                serde_json::json!({"scan_id": AVAILABLE_SCAN}),
            );
            let request = host.requests.recv_timeout(WAIT).unwrap();
            outside.grant.as_mut().unwrap().connection = request.connection;
            outside.connection = Some(request.connection);
            outside.host = Some(host);
            outside.pending = Some(request);
            outside.awaiting_view = true;
            let mut model = model();
            model.assist = assistant;
            let mut link = Link::new(|| {});
            link.assist.scan = Some(scan);
            link.assist.outside = outside;
            link.outside_view_reply(&mut model, Ok(Answer::AgentView(view)));

            assert!(matches!(
                model.assist.dialog,
                Some(Dialog::ShareScan { .. })
            ));
            assert!(link.assist.outside.pending.is_some());
            assert_eq!(
                model
                    .assist
                    .outbox
                    .as_ref()
                    .unwrap()
                    .entries()
                    .unwrap()
                    .len(),
                1
            );
        }
    }

    #[test]
    fn listings_offer_only_an_opaque_selector_before_approval_and_after_decline() {
        let now = Instant::now();
        for declined in [false, true] {
            let (mut outside, assistant, _) = sharing(now, WAIT);
            let scan = outside.preview.as_ref().unwrap().scope.scan;
            let mut model = model();
            let mut link = Link::new(|| {});
            model.assist = assistant;
            link.assist.scan = Some(scan);
            if declined {
                model.assist.dialog.take();
                outside.answer_consent(&model.assist, false, true, Some(scan), None);
            } else {
                outside.pending = None;
            }
            link.assist.outside = outside;
            let (request, reply) = Request::for_test(
                BridgeCall::BridgeScans(purge_rpc::methods::NoParams {}),
                CONNECTION,
                now + WAIT,
            );
            link.outside_request(&mut model, request);
            drain_audit(&mut link, &mut model);
            let result: BridgeScans =
                serde_json::from_value(reply.try_recv().unwrap().unwrap()).unwrap();
            assert_eq!(result.scans.len(), 1);
            let item = &result.scans[0];
            assert_eq!((item.scan_id, item.rev, item.items), (AVAILABLE_SCAN, 0, 0));
            assert_eq!(item.app.text, "Approval required");
        }
    }

    #[test]
    fn not_now_and_dismissing_the_dialog_remember_the_decline_until_scan_change() {
        let now = Instant::now();
        let (mut outside, mut a, replies) = sharing(now, Duration::from_secs(50));
        // Both the Not now button and Escape call the same consent callback with allow = false.
        a.dialog.take();
        outside.answer_consent(&a, false, true, None, None);
        refusal(&replies, DECLINED);
        assert_eq!(
            outside.may_ask(now + Duration::from_secs(60)),
            Err(DECLINED)
        );
        outside.reset(&mut a);
        assert!(outside.may_ask(now + Duration::from_secs(29)).is_err());
        assert_eq!(outside.may_ask(now + Duration::from_secs(30)), Ok(()));
    }

    #[test]
    fn a_disconnect_or_expiry_closes_the_dialog() {
        let now = Instant::now();
        // The runtime timeout is 50 seconds. Also exercise the earlier 90-second boundary.
        for lifetime in [Duration::from_secs(50), Duration::from_secs(90)] {
            let (mut outside, mut a, replies) = sharing(now, lifetime);
            assert!(!outside.settle(
                &mut a,
                Some(CONNECTION),
                now + lifetime - Duration::from_millis(1)
            ));
            assert!(outside.settle(&mut a, Some(CONNECTION), now + lifetime));
            assert!(a.dialog.is_none());
            refusal(&replies, BRIDGE_OFF);
        }
        let (mut outside, mut a, replies) = sharing(now, Duration::from_secs(50));
        assert!(outside.settle(&mut a, None, now));
        assert!(a.dialog.is_none());
        refusal(&replies, BRIDGE_OFF);
    }

    #[test]
    fn a_reconnect_and_a_new_scan_each_drop_the_grant() {
        let now = Instant::now();
        for reconnect in [false, true] {
            let (mut outside, mut a, replies) = sharing(now, Duration::from_secs(50));
            let scope = outside.preview.as_ref().unwrap().scope;
            let rev = scope.rev;
            outside.answer_consent(&a, true, true, Some(scope.scan), None);
            wait_audit(&mut outside, &mut a, Some(scope.scan));
            replies.try_recv().unwrap().unwrap();
            if reconnect {
                outside.settle(&mut a, Some(CONNECTION + 1), now);
            } else {
                outside.reset(&mut a);
            }
            assert_eq!(outside.check_proposal(scope, Some(rev)), Err(CONSENT));
            assert!(outside.may_ask(now).is_err());
            assert_eq!(outside.may_ask(now + PROMPT_INTERVAL), Ok(()));
        }
    }

    #[test]
    fn real_mcp_client_lists_scans_over_the_windows_bridge() {
        let profile = Profile::new();
        let mut model = outside_model(&profile);
        let mut link = Link::new(|| {});
        assert!(link.assist.outside.host.is_none());
        link.pump_outside(&mut model);
        wait_start(&mut link, &mut model, Instant::now());
        let host = link.assist.outside.host.take().unwrap();
        let mut mcp = McpSession::start(&profile);
        mcp.tool(1, "list_scans", serde_json::json!({}));
        let request = host.requests.recv_timeout(WAIT).unwrap();
        link.assist.outside.connection = Some(request.connection);
        link.assist.outside.host = Some(host);
        link.outside_request(&mut model, request);
        drain_audit(&mut link, &mut model);

        let reply = mcp.reply();
        let scans = serde_json::json!({"scans": []});
        assert_eq!(reply["id"], 1);
        assert_eq!(reply["result"]["structuredContent"], scans);
        let entries = model.assist.outbox.as_ref().unwrap().entries().unwrap();
        assert_eq!(entries[0].body, scans.to_string());
        let deadline = Instant::now() + WAIT;
        let outbox = model.assist.outbox.as_ref().unwrap();
        while outbox.entries().unwrap()[0].outcome != Some(purge_assist::Delivery::Shared) {
            assert!(
                Instant::now() < deadline,
                "a pipe write did not record handoff"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn real_mcp_client_refuses_a_wrong_announcement_secret() {
        let profile = Profile::new();
        let (wake, events) = std::sync::mpsc::channel();
        let host = Host::start(
            profile.store().assistant_directory().unwrap(),
            std::sync::Arc::new(move || {
                let _ = wake.send(());
            }),
        )
        .unwrap();
        profile.replace_secret();
        let mut mcp = McpSession::start(&profile);
        mcp.tool(1, "list_scans", serde_json::json!({}));
        let reply = mcp.reply();
        assert_eq!(reply["id"], 1);
        assert_eq!(reply["result"]["isError"], true);
        assert_eq!(reply["result"]["content"][0]["text"], BRIDGE_OFF);
        events
            .recv_timeout(WAIT)
            .expect("the client reached the listener");
        assert!(matches!(host.requests.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn cancelling_and_reconnecting_cannot_override_a_decline() {
        let profile = Profile::new();
        let now = Instant::now();
        let (mut outside, mut assistant, _) = sharing(now, WAIT);
        let scan_id: ScanId = assistant.pane.view().unwrap().view.scan_id.parse().unwrap();
        let host = profile.host();
        let mut mcp = McpSession::start(&profile);

        mcp.tool(1, "get_leftovers", serde_json::json!({"scan_id": scan_id}));
        let view_request = host.requests.recv_timeout(WAIT).unwrap();
        let old_connection = view_request.connection;
        outside.connection = Some(old_connection);
        outside.pending = Some(view_request);
        assistant.dialog.take();
        outside.answer_consent(&assistant, false, true, None, None);
        let first = mcp.reply();
        assert_eq!(first["id"], 1);
        assert_eq!(first["result"]["content"][0]["text"], DECLINED);

        mcp.tool(2, "list_scans", serde_json::json!({}));
        let waiting = host.requests.recv_timeout(WAIT).unwrap();
        assert_eq!(waiting.connection, old_connection);
        outside.pending = Some(waiting);
        mcp.cancel(2);
        let deadline = Instant::now() + WAIT;
        while host.connection().is_some() {
            assert!(
                Instant::now() < deadline,
                "cancellation did not close the bridge"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        outside.settle(&mut assistant, None, Instant::now());
        assert!(outside.pending.is_none());

        mcp.tool(3, "get_leftovers", serde_json::json!({"scan_id": scan_id}));
        let request = host.requests.recv_timeout(WAIT).unwrap();
        assert_ne!(request.connection, old_connection);
        outside.settle(&mut assistant, Some(request.connection), Instant::now());
        let mut model = model();
        model.assist = assistant;
        let mut link = Link::new(|| {});
        link.assist.scan = Some((scan_id, 1));
        outside.host = Some(host);
        link.assist.outside = outside;
        link.outside_request(&mut model, request);

        let reply = mcp.reply();
        assert_eq!(reply["id"], 3, "the cancelled call must not get a reply");
        assert_eq!(reply["result"]["isError"], true);
        assert_eq!(reply["result"]["content"][0]["text"], DECLINED);
        assert!(model.assist.dialog.is_none());
    }

    #[test]
    fn a_failed_host_claim_retries_on_schedule() {
        let profile = Profile::new();
        let owner = profile.host();
        let mut model = outside_model(&profile);
        let mut link = Link::new(|| {});
        let now = Instant::now();
        assert!(link.pump_outside_at(&mut model, now));
        wait_start(&mut link, &mut model, now);
        assert!(model.assist.mcp_unavailable);
        assert_eq!(link.outside_retry_at(), Some(now + HOST_RETRY_INTERVAL));

        drop(owner);
        let deadline = Instant::now() + WAIT;
        while profile
            .outbox()
            .with_file_name(purge_rpc::assist::BRIDGE_FILE)
            .exists()
        {
            assert!(
                Instant::now() < deadline,
                "previous bridge did not release its lease"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!link.pump_outside_at(&mut model, now + Duration::from_secs(1)));
        assert!(link.assist.outside.host.is_none());
        assert!(link.pump_outside_at(&mut model, now + HOST_RETRY_INTERVAL));
        wait_start(&mut link, &mut model, now + HOST_RETRY_INTERVAL);
        assert!(!model.assist.mcp_unavailable);
        assert!(link.assist.outside.host.is_some());
        assert!(link.outside_retry_at().is_none());
    }

    #[test]
    fn proposal_intent_is_required_and_a_late_outbox_failure_preserves_the_outcome() {
        let (mut outside, mut assistant, replies) = sharing(Instant::now(), WAIT);
        let view = assistant.pane.view().unwrap();
        let scan_id: ScanId = view.view.scan_id.parse().unwrap();
        let rev = view.view.rev;
        outside.answer_consent(&assistant, true, true, Some((scan_id, 1)), None);
        wait_audit(&mut outside, &mut assistant, Some((scan_id, 1)));
        replies.try_recv().unwrap().unwrap();
        assistant.dialog.take();
        let mut model = model();
        model.assist = assistant;
        let mut link = Link::new(|| {});
        link.assist.scan = Some((scan_id, 1));
        link.assist.outside = outside;
        let flag = BridgeCall::BridgeFlag(
            serde_json::from_value(serde_json::json!({
                "scan_id": scan_id, "rev": rev, "flags": [{"id": "i1", "reason": "user_data"}]
            }))
            .unwrap(),
        );

        let outbox = model.assist.outbox.take().unwrap();
        let (request, refused) = Request::for_test(flag.clone(), CONNECTION, Instant::now() + WAIT);
        link.outside_request(&mut model, request);
        drain_audit(&mut link, &mut model);
        refusal(&refused, purge_ui_model::assist::text::FAILED_OUTBOX);
        assert!(model.assist.requests.is_empty());
        assert_eq!(outbox.entries().unwrap().len(), 1);

        model.assist.outbox = Some(outbox.clone());
        let (request, accepted) =
            Request::for_test(flag.clone(), CONNECTION, Instant::now() + WAIT);
        link.outside_request(&mut model, request);
        drain_audit(&mut link, &mut model);
        let outcome = accepted.try_recv().unwrap().unwrap();
        let entries = outbox.entries().unwrap();
        assert_eq!(entries[0].kind, "bridge.flag");
        assert_eq!(entries[0].body, outcome.to_string());
        assert_eq!(entries[1].kind, "bridge.flag.request");
        assert_eq!(entries[1].outcome, Some(Delivery::Processed));
        assert_eq!(entries[2].kind, "bridge.view");

        model.assist.outbox = None;
        let (request, late) = Request::for_test(flag, CONNECTION, Instant::now() + WAIT);
        link.assist.outside.pending = Some(request);
        link.assist.outside.proposal = Some(ShareScope {
            connection: CONNECTION,
            scan: (scan_id, 1),
            rev,
        });
        let applied = serde_json::json!({"unticked": ["i1"], "ignored": []});
        link.assist.outside.outcome(&model.assist, Ok(applied));
        drain_audit(&mut link, &mut model);
        let result: FlagResult = serde_json::from_value(late.try_recv().unwrap().unwrap()).unwrap();
        assert_eq!(result.unticked, vec![ViewId::new(1).unwrap()]);
        assert!(result.audit_warning.is_some());
    }

    #[test]
    fn an_outbox_failure_shares_nothing_and_does_not_grant_access() {
        let (mut outside, mut a, replies) = sharing(Instant::now(), Duration::from_secs(50));
        let scope = outside.preview.as_ref().unwrap().scope;
        let rev = scope.rev;
        let old = a.outbox.take().unwrap();
        let profile = Profile::new();
        a.outbox = Some(std::sync::Arc::new(purge_assist::Outbox::with_cap(
            profile.outbox(),
            1,
        )));
        outside.answer_consent(&a, true, true, Some(scope.scan), None);
        wait_audit(&mut outside, &mut a, Some(scope.scan));
        refusal(&replies, purge_ui_model::assist::text::FAILED_OUTBOX);
        assert!(old.entries().unwrap().is_empty());
        assert_eq!(outside.check_proposal(scope, Some(rev)), Err(CONSENT));
    }
}
