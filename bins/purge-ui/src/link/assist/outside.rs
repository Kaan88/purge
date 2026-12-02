//! Consent and proposal state stay tied to the visible broker scan and the pipe connection.

use purge_model::agent::{AssistOut, AssistOutSchema, ProbeDoc, ProbeSchema, ViewId};
use purge_model::{AdviceDoc, AdviceItem, AdviceSchema};
use purge_rpc::assist::{
    AgentViewParams, BRIDGE_OFF, BRIDGE_PROTOCOL, BridgeAnnotateResult, BridgeDropped, BridgeHello,
    BridgeProbesResult, BridgeScan, BridgeScans, DropWhy, FlagResult,
};
use purge_rpc::error::{ErrorObject, INTERNAL_ERROR};
use purge_rpc::methods::{BridgeCall, CandidateRef, PipeCall, ScanId};
use serde::Serialize;

use super::{
    Answer, AssistRequest, AssistantUi, BrokerWork, ClientError, Dialog, Link, Model, Reach,
};
use crate::mcp_bridge::{Host, Reply, Request};

const SCAN_GONE: &str = "This scan is no longer open for review.";
const CONSENT: &str = "Ask for the leftover list and wait for the user to allow it.";
const DECLINED: &str = "The user declined to share the leftover list.";
const STALE: &str = "The scan changed. Ask for the leftover list again.";
const BUSY: &str = "Purge is working on this scan. Try again when it finishes.";

#[derive(Default)]
pub(super) struct Outside {
    host: Option<Host>,
    pending: Option<Request>,
    annotation: Option<Reply>,
    // These are cleared when the scan/session, mode or connection changes.
    allowed: Option<u64>,
    shared_rev: Option<u32>,
}

fn ready(a: &AssistantUi) -> bool {
    a.ready()
        .is_some_and(|ready| ready.reach == Reach::OutsideClient)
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
        self.annotation = None;
        if let Some(request) = self.pending.take() {
            request.respond(body);
        }
    }

    pub(super) fn finish_annotation(&mut self) {
        if let Some(reply) = self.annotation.take() {
            self.finish(reply);
        }
    }

    pub(super) fn reset(&mut self, a: &mut AssistantUi) {
        self.allowed = None;
        self.shared_rev = None;
        self.finish(Err(ErrorObject::runtime(SCAN_GONE)));
        if matches!(a.dialog, Some(Dialog::ShareScan { .. })) {
            a.dialog = None;
        }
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
            self.finish_annotation();
            return;
        }
        let reply = match (self.pending.as_ref().map(|r| &r.call), work, result) {
            (
                Some(BridgeCall::BridgeAnnotate(args)),
                BrokerWork::Annotate(_),
                Ok(Answer::AgentAnnotated(result)),
            ) => {
                let Some(view) = a.pane.view() else {
                    self.finish(Err(ErrorObject::runtime(STALE)));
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
            self.finish(reply);
        }
    }
}

impl Link {
    pub(super) fn pump_outside(&mut self, model: &mut Model) -> bool {
        let a = &mut model.assist;
        let outside = &mut self.assist.outside;
        let enabled = ready(a);
        let unavailable = a.mcp_unavailable;
        if !enabled {
            outside.host = None;
            outside.finish(Err(ErrorObject::runtime(BRIDGE_OFF)));
            outside.allowed = None;
            outside.shared_rev = None;
            a.mcp_unavailable = false;
        } else if !a.sample && outside.host.is_none() && !a.mcp_unavailable {
            outside.host = a.outbox.as_ref().and_then(|outbox| {
                Host::start(outbox.path().parent()?, self.assist.wake.clone()).ok()
            });
            a.mcp_unavailable = outside.host.is_none();
        }
        let connection = outside.host.as_ref().and_then(Host::connection);
        let connected = connection.is_some();
        let mut changed = a.mcp_connected != connected || unavailable != a.mcp_unavailable;
        a.mcp_connected = connected;
        if outside.allowed != connection {
            outside.allowed = None;
            outside.shared_rev = None;
        }
        if outside
            .pending
            .as_ref()
            .is_some_and(|r| Some(r.connection) != connection || !r.current())
        {
            outside.finish(Err(ErrorObject::runtime(CONSENT)));
        }
        if outside.pending.is_none() && matches!(a.dialog, Some(Dialog::ShareScan { .. })) {
            a.dialog = None;
            changed = true;
        }
        let request = outside
            .host
            .as_ref()
            .and_then(|host| host.requests.try_recv().ok());
        if let Some(request) = request {
            if Some(request.connection) == connection && request.current() {
                self.outside_request(model, request);
                changed = true;
            }
        }
        changed
    }

    fn outside_request(&mut self, model: &mut Model, request: Request) {
        let a = &mut model.assist;
        if matches!(request.call, BridgeCall::BridgeHello(_)) {
            request.respond(encoded(BridgeHello {
                version: env!("CARGO_PKG_VERSION").into(),
                protocol: BRIDGE_PROTOCOL,
                ready: ready(a),
            }));
            return;
        }
        if !ready(a) {
            request.respond(Err(ErrorObject::runtime(BRIDGE_OFF)));
            return;
        }
        let Some((scan_id, _)) = self.assist.scan else {
            let reply = if matches!(request.call, BridgeCall::BridgeScans(_)) {
                logged(a, "bridge.scans", BridgeScans { scans: Vec::new() })
            } else {
                Err(ErrorObject::runtime(SCAN_GONE))
            };
            request.respond(reply);
            return;
        };
        if self.assist.broker.is_some() || self.assist.outside.pending.is_some() {
            request.respond(Err(ErrorObject::runtime(BUSY)));
            return;
        }
        let call = match &request.call {
            BridgeCall::BridgeScans(_) => return self.fetch_outside_view(request, scan_id),
            BridgeCall::BridgeView(p) if p.scan_id == scan_id => {
                if a.dialog.is_some() || model.flow.dialog_open() {
                    request.respond(Err(ErrorObject::runtime(BUSY)));
                } else {
                    self.fetch_outside_view(request, scan_id);
                }
                return;
            }
            BridgeCall::BridgeAnnotate(p) => (p.scan_id, p.rev),
            BridgeCall::BridgeProbesSubmit(p) => (p.scan_id, p.rev),
            BridgeCall::BridgeFlag(p) => (p.scan_id, p.rev),
            _ => {
                request.respond(Err(ErrorObject::runtime(SCAN_GONE)));
                return;
            }
        };
        let outside = &self.assist.outside;
        let view = a.pane.view();
        if call.0 != scan_id {
            request.respond(Err(ErrorObject::runtime(SCAN_GONE)));
        } else if outside.allowed != Some(request.connection) || outside.shared_rev.is_none() {
            request.respond(Err(ErrorObject::runtime(CONSENT)));
        } else if outside.shared_rev != Some(call.1) || view.is_none_or(|v| v.view.rev != call.1) {
            request.respond(Err(ErrorObject::runtime(STALE)));
        } else if let Some(view) = view {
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
            let requests = a.pane.on_outside(&a.settings, &out);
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
                request.respond(encoded(FlagResult { unticked, ignored }));
            } else if requests.is_empty() {
                request.respond(Err(ErrorObject::runtime(
                    "Purge did not accept a proposal for this leftover list.",
                )));
            } else {
                self.assist.outside.pending = Some(request);
                a.requests.extend(requests);
            }
        }
    }

    fn fetch_outside_view(&mut self, request: Request, scan_id: ScanId) {
        if self.assist_call(
            PipeCall::AgentView(AgentViewParams { scan_id }),
            BrokerWork::OutsideView,
        ) {
            self.assist.outside.pending = Some(request);
        } else {
            request.respond(Err(ErrorObject::runtime(BUSY)));
        }
    }

    pub(super) fn outside_view_reply(
        &mut self,
        model: &mut Model,
        result: Result<Answer, ClientError>,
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
        let (Some((scan_id, _)), Ok(Answer::AgentView(view))) = (self.assist.scan, result) else {
            outside.finish(Err(ErrorObject::runtime(SCAN_GONE)));
            return;
        };
        if view.view.scan_id != scan_id.to_string() || view.view.validate().is_err() {
            outside.finish(Err(ErrorObject::runtime(SCAN_GONE)));
            return;
        }
        if matches!(request.call, BridgeCall::BridgeScans(_)) {
            let scan = BridgeScan {
                scan_id,
                rev: view.view.rev,
                app: view.view.app.name,
                items: (view.view.items.len() + view.view.kept.len()) as u32,
            };
            outside.finish(logged(a, "bridge.scans", BridgeScans { scans: vec![scan] }));
        } else {
            let app = view.view.app.name.text.clone();
            if !a.pane.set_outside_view(view) {
                outside.finish(Err(ErrorObject::runtime(SCAN_GONE)));
            } else if outside.allowed == Some(request.connection) {
                outside.share(a);
            } else if a.dialog.is_none() && !model.flow.dialog_open() {
                a.dialog = Some(Dialog::ShareScan {
                    app,
                    opened: Default::default(),
                });
            } else {
                outside.finish(Err(ErrorObject::runtime(BUSY)));
            }
        }
    }

    pub(crate) fn outside_consent(&mut self, model: &mut Model, allow: bool) {
        let scan = model
            .flow
            .leftovers
            .scan()
            .zip(self.broker.session(super::Owner::Leftovers))
            .filter(|_| model.flow.leftovers.phase() == super::LeftoversPhase::Review)
            .map(|(scan, broker)| (scan.scan_id, broker.session()));
        let outside = &mut self.assist.outside;
        if !allow {
            outside.finish(Err(ErrorObject::runtime(DECLINED)));
        } else if ready(&model.assist) && scan.is_some() && self.assist.scan == scan {
            outside.share(&model.assist);
        } else {
            outside.finish(Err(ErrorObject::runtime(SCAN_GONE)));
        }
    }
}

impl Outside {
    fn share(&mut self, a: &AssistantUi) {
        let Some(request) = self.pending.as_ref().filter(|r| self.current(r)) else {
            self.finish(Err(ErrorObject::runtime(CONSENT)));
            return;
        };
        let Some(view) = a.pane.view() else {
            self.finish(Err(ErrorObject::runtime(SCAN_GONE)));
            return;
        };
        let body = logged(a, "bridge.view", &view.view);
        if body.is_ok() {
            self.allowed = Some(request.connection);
            self.shared_rev = Some(view.view.rev);
        }
        self.finish(body);
    }
}

fn logged(a: &AssistantUi, kind: &str, value: impl Serialize) -> Reply {
    let result = encoded(value)?;
    if a.outbox
        .as_ref()
        .is_some_and(|outbox| outbox.record_outside(kind, result.to_string()).is_ok())
    {
        Ok(result)
    } else {
        Err(ErrorObject::runtime(
            purge_ui_model::assist::text::FAILED_OUTBOX,
        ))
    }
}
