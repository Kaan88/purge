//! The assistant listener lives on a worker. The window alone owns consent and broker work.

use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use purge_client::Wake;
use purge_rpc::assist::{
    BRIDGE_OFF, BRIDGE_PROTOCOL, BRIDGE_REQUEST_BYTES, BRIDGE_RESPONSE_BYTES, BridgeHello,
    bridge_hex, bridge_proof, probe_answer_delay,
};
use purge_rpc::error::ErrorObject;
use purge_rpc::frame::{FrameReader, FrameWriter, RequestId, Response};
use purge_rpc::methods::BridgeCall;
use purge_rpc::table::{Routed, route};
use purge_win::pipe::{PipeError, PipeOptions, PipeServer};
use serde_json::{Value, json};

const POLL: Duration = Duration::from_millis(200);
const REPLY_TIMEOUT: Duration = Duration::from_secs(50);
const READ_TIMEOUT: Duration = Duration::from_secs(300);

pub type Reply = Result<Value, ErrorObject>;

pub(crate) struct TransportAudit {
    pub outbox: Arc<purge_assist::Outbox>,
    pub attempt: String,
}

impl TransportAudit {
    pub(crate) fn complete(self, outcome: purge_assist::Delivery) {
        let _ = self.outbox.complete_outside(self.attempt, outcome);
    }
}

pub(crate) struct AuthorizedReply {
    pub lease: Option<Arc<AuthorizedEpoch>>,
    pub audit: Option<TransportAudit>,
    pub valid: Arc<AtomicBool>,
}

pub(crate) struct AuthorizedEpoch {
    pub lease: crate::prefs::AssistantLease,
    pub expected: purge_ui_model::assist::settings::OutsideEpoch,
}

impl AuthorizedEpoch {
    fn current(&self) -> bool {
        self.lease.read().is_ok_and(|settings| {
            settings.mode() == purge_ui_model::assist::AssistMode::OutsideClient
                && settings.ready().is_some()
                && settings.outside_epoch() == self.expected
                && self.lease.check_current().is_ok()
        })
    }
}

impl AuthorizedReply {
    fn complete(self, handed_off: bool) {
        drop(self.lease);
        if let Some(audit) = self.audit {
            audit.complete(if handed_off {
                purge_assist::Delivery::Shared
            } else {
                purge_assist::Delivery::Failed
            });
        }
    }
}

struct ReplyEnvelope {
    body: Reply,
    authority: Option<AuthorizedReply>,
}

enum ReplySender {
    Bridge(Sender<ReplyEnvelope>),
    #[cfg(test)]
    Test(Sender<Reply>),
}

pub struct Request {
    pub call: BridgeCall,
    pub connection: u64,
    deadline: Instant,
    reply: ReplySender,
}

impl Request {
    pub fn current(&self) -> bool {
        self.current_at(Instant::now())
    }

    pub fn current_at(&self, time: Instant) -> bool {
        time < self.deadline
    }

    pub fn respond(self, reply: Reply) {
        self.respond_audited(reply, None);
    }

    pub fn respond_audited(self, body: Reply, authority: Option<AuthorizedReply>) {
        match self.reply {
            ReplySender::Bridge(reply) => {
                let _ = reply.send(ReplyEnvelope { body, authority });
            }
            #[cfg(test)]
            ReplySender::Test(reply) => {
                if let Some(authority) = authority {
                    authority.complete(body.is_ok());
                }
                let _ = reply.send(body);
            }
        }
    }

    #[cfg(test)]
    pub fn for_test(
        call: BridgeCall,
        connection: u64,
        deadline: Instant,
    ) -> (Self, Receiver<Reply>) {
        let (reply, rx) = mpsc::channel();
        (
            Self {
                call,
                connection,
                deadline,
                reply: ReplySender::Test(reply),
            },
            rx,
        )
    }
}

pub struct Host {
    stop: Arc<AtomicBool>,
    connected: Arc<AtomicU64>,
    pub requests: Receiver<Request>,
}

/// An exclusive share-mode lease keeps startup cleanup from removing a live window's descriptor.
struct Announcement {
    dir: Arc<crate::prefs::AssistantRoot>,
    _lease: fs::File,
}

impl Announcement {
    fn claim(dir: Arc<crate::prefs::AssistantRoot>) -> io::Result<Self> {
        let lease = dir.bridge_lock()?;
        dir.check_current()?;
        dir.remove_bridge()?;
        Ok(Self { dir, _lease: lease })
    }

    fn publish(&self, staging: &str, bytes: &[u8]) -> io::Result<()> {
        self.dir.publish_bridge(staging, bytes)
    }
}

impl Drop for Announcement {
    fn drop(&mut self) {
        let _ = self.dir.remove_bridge();
    }
}

pub fn clear_stale_at_start(dir: Arc<crate::prefs::AssistantRoot>) {
    if dir.check_current().is_ok() && dir.has_bridge() {
        let _ = Announcement::claim(dir);
    }
}

impl Host {
    pub fn start(dir: Arc<crate::prefs::AssistantRoot>, wake: Wake) -> io::Result<Self> {
        let name = format!(
            "{:016x}{:016x}",
            purge_win::os::random_u64()?,
            purge_win::os::random_u64()?
        );
        let sid = purge_win::sid::current_user_sid()?;
        let mut secret = [0; 32];
        for block in secret.chunks_exact_mut(8) {
            block.copy_from_slice(&purge_win::os::random_u64()?.to_le_bytes());
        }
        let announcement = Announcement::claim(dir)?;
        let pipe = PipeServer::create_assist(
            &name,
            &sid,
            PipeOptions {
                write_timeout: Duration::from_secs(3),
                ..PipeOptions::default()
            },
        )?;
        let descriptor =
            serde_json::to_vec(&json!({"pipe": pipe.path(), "secret": bridge_hex(&secret)}))?;
        let staging = format!("bridge-{name}.tmp");
        announcement.publish(&staging, &descriptor)?;
        let (tx, requests) = mpsc::channel();
        let host = Self {
            stop: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicU64::new(0)),
            requests,
        };
        let stop = host.stop.clone();
        let connected = host.connected.clone();
        std::thread::Builder::new()
            .name("purge-mcp-bridge".into())
            .spawn(move || {
                listen(pipe, &stop, &connected, &tx, &wake, &secret);
                drop(announcement);
                drop(tx);
                wake();
            })?;
        Ok(host)
    }

    pub fn connection(&self) -> Option<u64> {
        let id = self.connected.load(Ordering::Acquire);
        (id != 0).then_some(id)
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

fn listen(
    mut pipe: PipeServer,
    stop: &AtomicBool,
    connected: &AtomicU64,
    tx: &Sender<Request>,
    wake: &Wake,
    secret: &[u8; 32],
) {
    let mut next = 0_u64;
    while !stop.load(Ordering::Acquire) {
        match pipe.wait_for_client(Some(POLL)) {
            Ok(()) => {
                next = next.wrapping_add(1).max(1);
                connected.store(next, Ordering::Release);
                wake();
                serve(&pipe, stop, next, tx, wake, secret);
                let disconnected = pipe.disconnect();
                connected.store(0, Ordering::Release);
                wake();
                if disconnected.is_err() {
                    break;
                }
            }
            Err(PipeError::TimedOut | PipeError::Disconnected) => {}
            Err(_) => break,
        }
    }
}

struct PipeReader<'a> {
    pipe: &'a PipeServer,
    stop: &'a AtomicBool,
    deadline: Instant,
}

impl Read for PipeReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        while !self.stop.load(Ordering::Acquire) && Instant::now() < self.deadline {
            match self.pipe.read_with_timeout(bytes, Some(POLL)) {
                Err(PipeError::TimedOut) => {}
                result => return Ok(result?),
            }
        }
        Ok(0)
    }
}

struct PipeWriter<'a> {
    pipe: &'a PipeServer,
    stop: &'a AtomicBool,
    gate: Option<WriteGate>,
    blocked: bool,
}

struct WriteGate {
    valid: Arc<AtomicBool>,
    deadline: Instant,
    epoch: Option<Arc<AuthorizedEpoch>>,
}

impl PipeWriter<'_> {
    fn permits(&self, valid: &AtomicBool, deadline: Instant) -> bool {
        valid.load(Ordering::Acquire)
            && Instant::now() < deadline
            && !self.stop.load(Ordering::Acquire)
            && self.pipe.client_connected()
    }
}

impl Write for PipeWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // FrameWriter encodes the response before calling this write.
        if self.gate.as_ref().is_some_and(|gate| {
            !self.permits(&gate.valid, gate.deadline)
                || gate.epoch.as_ref().is_some_and(|epoch| !epoch.current())
        }) {
            self.blocked = true;
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.pipe
            .write_all_with_timeout(bytes, self.pipe.options().write_timeout)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serve(
    pipe: &PipeServer,
    stop: &AtomicBool,
    connection: u64,
    tx: &Sender<Request>,
    wake: &Wake,
    secret: &[u8; 32],
) {
    // Reuse one buffered reader per client and set a whole-frame deadline, even for partial input.
    let reader = PipeReader {
        pipe,
        stop,
        deadline: Instant::now() + READ_TIMEOUT,
    };
    let mut reader = FrameReader::new(BufReader::new(reader), BRIDGE_REQUEST_BYTES);
    let mut writer = FrameWriter::new(
        PipeWriter {
            pipe,
            stop,
            gate: None,
            blocked: false,
        },
        BRIDGE_RESPONSE_BYTES,
    );
    let mut challenged = false;
    while !stop.load(Ordering::Acquire) {
        reader.get_mut().get_mut().deadline = Instant::now() + READ_TIMEOUT;
        let Ok(Some(line)) = reader.read_line() else {
            break;
        };
        let started = Instant::now();
        let (mut response, probe, delivery) = match route::<BridgeCall>(line) {
            Routed::Call {
                id,
                call: BridgeCall::BridgeHello(params),
            } => {
                let body = serde_json::to_value(BridgeHello {
                    version: env!("CARGO_PKG_VERSION").into(),
                    protocol: BRIDGE_PROTOCOL,
                    ready: !stop.load(Ordering::Acquire),
                    proof: bridge_hex(&bridge_proof(secret, &params.nonce, pipe.path())),
                })
                .map_err(|_| ErrorObject::runtime(BRIDGE_OFF));
                challenged = body.is_ok();
                (Response { id: Some(id), body }, false, None)
            }
            Routed::Call { id, call } => {
                let probe = matches!(call, BridgeCall::BridgeProbesSubmit(_));
                let (response, delivery) = if challenged {
                    dispatch(id, call, stop, connection, tx, wake, pipe)
                } else {
                    (
                        Response {
                            id: Some(id),
                            body: Err(ErrorObject::runtime(BRIDGE_OFF)),
                        },
                        None,
                    )
                };
                (response, probe, delivery)
            }
            Routed::Reply(reply) => {
                let probes = serde_json::from_slice::<Value>(line).is_ok_and(|v| {
                    v.get("method").and_then(Value::as_str) == Some("bridge.probes_submit")
                });
                (reply, probes, None)
            }
            _ => continue,
        };
        if probe {
            std::thread::sleep(probe_answer_delay(started.elapsed()));
        }
        let writer_pipe = writer.get_mut();
        writer_pipe.gate = None;
        writer_pipe.blocked = false;
        if let Some((authority, deadline)) = &delivery {
            if let Some(authority) = authority
                && writer_pipe.permits(&authority.valid, *deadline)
            {
                writer_pipe.gate = Some(WriteGate {
                    valid: authority.valid.clone(),
                    deadline: *deadline,
                    epoch: authority.lease.clone(),
                });
            } else if authority.is_some() || response.body.is_ok() {
                response.body = Err(ErrorObject::runtime(BRIDGE_OFF));
            }
        }
        let written = writer.send(&response).is_ok();
        let blocked = writer.get_mut().blocked;
        writer.get_mut().gate = None;
        if blocked {
            response.body = Err(ErrorObject::runtime(BRIDGE_OFF));
            let _ = writer.send(&response);
        }
        if let Some((Some(authority), _)) = delivery {
            authority.complete(written && response.body.is_ok());
        }
        if !written {
            break;
        }
    }
}

fn dispatch(
    id: RequestId,
    call: BridgeCall,
    stop: &AtomicBool,
    connection: u64,
    tx: &Sender<Request>,
    wake: &Wake,
    pipe: &PipeServer,
) -> (Response, Option<(Option<AuthorizedReply>, Instant)>) {
    let deadline = Instant::now() + REPLY_TIMEOUT;
    let (reply, rx) = mpsc::channel();
    let failure = |message| ReplyEnvelope {
        body: Err(ErrorObject::runtime(message)),
        authority: None,
    };
    let envelope = if tx
        .send(Request {
            call,
            connection,
            deadline,
            reply: ReplySender::Bridge(reply),
        })
        .is_ok()
    {
        wake();
        loop {
            if stop.load(Ordering::Acquire) || !pipe.client_connected() {
                break failure(BRIDGE_OFF);
            }
            if Instant::now() >= deadline {
                eprintln!(
                    "Purge: outside-client request timed out waiting for the scan or consent"
                );
                break failure(BRIDGE_OFF);
            }
            match rx.recv_timeout(POLL) {
                Ok(body) => break body,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break failure(BRIDGE_OFF);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    } else {
        failure(BRIDGE_OFF)
    };
    wake();
    (
        Response {
            id: Some(id),
            body: envelope.body,
        },
        Some((envelope.authority, deadline)),
    )
}

pub fn config() -> Option<String> {
    let exe = std::env::current_exe()
        .ok()?
        .with_file_name("purge-mcp.exe");
    if !exe.is_file() {
        return None;
    }
    serde_json::to_string_pretty(&json!({"mcpServers": {"purge": {"command": exe}}})).ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use purge_rpc::assist::{BRIDGE_FILE, bridge_unhex};
    use purge_rpc::frame::{RequestLine, ServerMessage, parse_server_line};
    use std::fs::OpenOptions;
    use std::io::BufRead;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::PathBuf;

    pub(crate) const WAIT: Duration = Duration::from_secs(5);

    pub(crate) struct Profile(PathBuf);

    impl Profile {
        pub(crate) fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "purge-mcp-test-{:016x}",
                purge_win::os::random_u64().unwrap()
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }

        pub(crate) fn outbox(&self) -> PathBuf {
            purge_assist::Outbox::default_path(&self.0)
        }

        pub(crate) fn host(&self) -> Host {
            Host::start(self.store().assistant_directory().unwrap(), Arc::new(|| {})).unwrap()
        }

        pub(crate) fn store(&self) -> crate::prefs::Store {
            crate::prefs::Store::at(self.0.join("Purge").join("ui-settings.ini"))
        }

        pub(crate) fn replace_secret(&self) {
            let file = self.outbox().with_file_name(BRIDGE_FILE);
            let mut value: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
            let mut wrong = bridge_unhex(value["secret"].as_str().unwrap()).unwrap();
            wrong[0] ^= 1;
            value["secret"] = json!(bridge_hex(&wrong));
            fs::write(file, value.to_string()).unwrap();
        }
    }

    impl Drop for Profile {
        fn drop(&mut self) {
            let outbox = self.outbox();
            for file in [&outbox, &outbox.with_file_name("bridge.lock")] {
                let _ = fs::remove_file(file);
            }
            let _ = fs::remove_dir(outbox.parent().unwrap());
            let _ = fs::remove_dir(self.0.join("Purge"));
            let _ = fs::remove_dir(&self.0);
        }
    }

    pub(crate) struct McpSession {
        input: io::PipeWriter,
        replies: Receiver<Value>,
    }

    impl McpSession {
        pub(crate) fn start(profile: &Profile) -> Self {
            let (requests, input) = io::pipe().unwrap();
            let (output, replies) = io::pipe().unwrap();
            let root = profile.0.clone();
            std::thread::spawn(move || {
                purge_mcp::serve(BufReader::new(requests), replies, Some(&root)).unwrap();
            });
            let (send, replies) = mpsc::channel();
            std::thread::spawn(move || {
                for line in BufReader::new(output).lines() {
                    let reply = serde_json::from_str(&line.unwrap()).unwrap();
                    if send.send(reply).is_err() {
                        break;
                    }
                }
            });
            Self { input, replies }
        }

        pub(crate) fn tool(&mut self, id: u32, name: &str, arguments: Value) {
            self.send(json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {}
                    },
                    "name": name, "arguments": arguments
                }
            }));
        }

        pub(crate) fn cancel(&mut self, id: u32) {
            self.send(json!({
                "jsonrpc": "2.0", "method": "notifications/cancelled",
                "params": {"requestId": id}
            }));
        }

        fn send(&mut self, message: Value) {
            writeln!(self.input, "{message}").unwrap();
        }

        pub(crate) fn reply(&self) -> Value {
            self.replies.recv_timeout(WAIT).unwrap()
        }
    }

    #[test]
    fn revoked_authorization_blocks_scan_replies_and_errors_without_an_audit_receipt() {
        let profile = Profile::new();
        let host = profile.host();
        let mut mcp = McpSession::start(&profile);
        let replies = [
            Ok(json!({"scans": []})),
            Err(ErrorObject::runtime("scan-specific failure")),
        ];
        for (id, response) in (1..).zip(replies) {
            mcp.tool(id, "list_scans", json!({}));
            let request = host.requests.recv_timeout(WAIT).unwrap();
            request.respond_audited(
                response,
                Some(AuthorizedReply {
                    lease: None,
                    audit: None,
                    valid: Arc::new(AtomicBool::new(false)),
                }),
            );
            let reply = mcp.reply();
            assert_eq!(reply["result"]["isError"], true);
            assert_eq!(reply["result"]["content"][0]["text"], BRIDGE_OFF);
        }
    }

    #[test]
    fn a_same_directory_restore_to_off_blocks_an_authorized_reply_at_the_pipe_write() {
        use purge_ui_model::assist::{AssistMode, AssistSettings};

        let profile = Profile::new();
        let store = profile.store();
        let mut on = AssistSettings::new();
        on.set_mode(AssistMode::OutsideClient);
        on.on_consent(true);
        store.save_assistant(&on).unwrap();
        let host = profile.host();
        let mut mcp = McpSession::start(&profile);
        mcp.tool(1, "list_scans", json!({}));
        let request = host.requests.recv_timeout(WAIT).unwrap();
        let lease = store.assistant_lock(false).unwrap();
        let expected = lease.read().unwrap().outside_epoch();
        let restore = profile
            .outbox()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("assistant-settings.json");
        fs::write(restore, br#"{"mode":"Off"}"#).unwrap();
        request.respond_audited(
            Ok(json!({"scans": [{"rev": 42}]})),
            Some(AuthorizedReply {
                lease: Some(Arc::new(AuthorizedEpoch { lease, expected })),
                audit: None,
                valid: Arc::new(AtomicBool::new(true)),
            }),
        );
        let reply = mcp.reply();
        assert_eq!(reply["result"]["isError"], true);
        assert_eq!(reply["result"]["content"][0]["text"], BRIDGE_OFF);
        assert!(reply["result"]["structuredContent"].is_null());
    }

    #[test]
    fn local_pipe_routes_a_view_to_the_window_and_delivers_its_refusal() {
        let dir = std::env::temp_dir().join(format!(
            "purge-mcp-bridge-test-{:016x}",
            purge_win::os::random_u64().unwrap()
        ));
        let root = crate::prefs::Store::at(dir.join("ui-settings.ini"))
            .assistant_directory()
            .unwrap();
        let host = Host::start(root.clone(), Arc::new(|| {})).unwrap();
        let dir = dir.join("assistant");
        let path: Value =
            serde_json::from_slice(&fs::read(dir.join(BRIDGE_FILE)).unwrap()).unwrap();
        let secret = bridge_unhex(path["secret"].as_str().unwrap()).unwrap();
        let pipe = path["pipe"].as_str().unwrap();
        assert!(pipe.starts_with(purge_rpc::assist::BRIDGE_PIPE_PREFIX));
        let sd = purge_win::secure::open_for_security(&dir.join(BRIDGE_FILE)).unwrap();
        let sd = purge_win::secure::handle_security(&sd).unwrap();
        let sid = purge_win::sid::current_user_sid().unwrap();
        assert!(sd.dacl_protected);
        assert_eq!(sd.owner.as_deref(), Some(sid.as_str()));
        assert_eq!(sd.aces().len(), 1);
        assert!(sd.aces()[0].is_allow());
        assert_eq!(sd.aces()[0].sid.as_deref(), Some(sid.as_str()));
        assert!(
            Announcement::claim(root.clone()).is_err(),
            "startup respects the live lease"
        );
        let file = OpenOptions::new()
            .access_mode(purge_win::pipe::CLIENT_ACCESS & !4)
            .security_qos_flags(0x0010_0000)
            .open(pipe)
            .unwrap();
        let nonce = [11; 32];
        FrameWriter::new(&file, BRIDGE_REQUEST_BYTES)
            .send(&RequestLine {
                id: RequestId(1),
                method: "bridge.hello",
                params: Some(&json!({"nonce": nonce})),
            })
            .unwrap();
        let mut reader = FrameReader::new(BufReader::new(&file), BRIDGE_RESPONSE_BYTES);
        let ServerMessage::Response(hello) =
            parse_server_line(reader.read_line().unwrap().unwrap()).unwrap()
        else {
            panic!("hello response")
        };
        let hello: BridgeHello = serde_json::from_value(hello.body.unwrap()).unwrap();
        assert_eq!(
            hello.proof,
            bridge_hex(&bridge_proof(&secret, &nonce, pipe))
        );
        let id = RequestId(2);
        FrameWriter::new(&file, BRIDGE_REQUEST_BYTES)
            .send(&RequestLine {
                id,
                method: "bridge.view",
                params: Some(&json!({"scan_id": "s-0123456789abcdef"})),
            })
            .unwrap();
        let request = host.requests.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(matches!(request.call, BridgeCall::BridgeView(_)));
        assert_eq!(host.connection(), Some(request.connection));
        let error = ErrorObject::runtime("Scan sharing was declined.");
        request.respond(Err(error.clone()));
        let response = parse_server_line(reader.read_line().unwrap().unwrap()).unwrap();
        assert_eq!(
            response,
            ServerMessage::Response(Response {
                id: Some(id),
                body: Err(error)
            })
        );
        // Cancellation in purge-mcp closes its pipe while the view request is still waiting.
        FrameWriter::new(&file, BRIDGE_REQUEST_BYTES)
            .send(&RequestLine {
                id: RequestId(3),
                method: "bridge.view",
                params: Some(&json!({"scan_id": "s-0123456789abcdef"})),
            })
            .unwrap();
        let waiting = host.requests.recv_timeout(Duration::from_secs(3)).unwrap();
        drop(file);
        let by = Instant::now() + Duration::from_secs(3);
        while host.connection().is_some() {
            assert!(
                Instant::now() < by,
                "the cancelled request kept the pipe connected"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(waiting);
        host.stop.store(true, Ordering::Release);
        assert!(matches!(
            host.requests.recv_timeout(Duration::from_secs(3)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        drop(host);
        let deadline = Instant::now() + WAIT;
        while dir.join(BRIDGE_FILE).exists() {
            assert!(
                Instant::now() < deadline,
                "bridge did not remove its announcement"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!dir.join(BRIDGE_FILE).exists());
        fs::write(dir.join(BRIDGE_FILE), "stale").unwrap();
        drop(Announcement::claim(root).unwrap());
        assert!(!dir.join(BRIDGE_FILE).exists());
        fs::remove_file(dir.join("bridge.lock")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
