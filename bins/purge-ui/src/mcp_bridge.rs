//! The assistant listener lives on a worker. The window alone owns consent and broker work.

use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use purge_client::Wake;
use purge_rpc::assist::{
    BRIDGE_FILE, BRIDGE_OFF, BRIDGE_REQUEST_BYTES, BRIDGE_RESPONSE_BYTES, probe_answer_delay,
};
use purge_rpc::error::ErrorObject;
use purge_rpc::frame::{FrameReader, FrameWriter, RequestId, Response};
use purge_rpc::methods::BridgeCall;
use purge_rpc::table::{Routed, route};
use purge_win::pipe::{PipeError, PipeOptions, PipeServer};
use serde_json::{Value, json};

const POLL: Duration = Duration::from_millis(200);
const REPLY_TIMEOUT: Duration = Duration::from_secs(90);
const READ_TIMEOUT: Duration = Duration::from_secs(300);

pub type Reply = Result<Value, ErrorObject>;

pub struct Request {
    pub call: BridgeCall,
    pub connection: u64,
    deadline: Instant,
    reply: Sender<Reply>,
}

impl Request {
    pub fn current(&self) -> bool {
        Instant::now() < self.deadline
    }

    pub fn respond(self, reply: Reply) {
        let _ = self.reply.send(reply);
    }
}

pub struct Host {
    stop: Arc<AtomicBool>,
    connected: Arc<AtomicU64>,
    pub requests: Receiver<Request>,
    announcement: PathBuf,
    descriptor: Vec<u8>,
}

impl Host {
    pub fn start(dir: &Path, wake: Wake) -> io::Result<Self> {
        let name = format!(
            "{:016x}{:016x}",
            purge_win::os::random_u64()?,
            purge_win::os::random_u64()?
        );
        let sid = purge_win::sid::current_user_sid()?;
        let pipe = PipeServer::create_assist(
            &name,
            &sid,
            PipeOptions {
                write_timeout: Duration::from_secs(3),
                ..PipeOptions::default()
            },
        )?;
        let descriptor = serde_json::to_vec(&json!({"pipe": pipe.path()}))?;
        let announcement = dir.join(BRIDGE_FILE);
        let staging = dir.join(format!("bridge-{name}.tmp"));
        fs::create_dir_all(dir)?;
        fs::write(&staging, &descriptor)?;
        if let Err(error) = fs::rename(&staging, &announcement) {
            let _ = fs::remove_file(&staging);
            return Err(error);
        }
        let (tx, requests) = mpsc::channel();
        let host = Self {
            stop: Arc::new(AtomicBool::new(false)),
            connected: Arc::new(AtomicU64::new(0)),
            requests,
            announcement,
            descriptor,
        };
        let stop = host.stop.clone();
        let connected = host.connected.clone();
        std::thread::Builder::new()
            .name("purge-mcp-bridge".into())
            .spawn(move || {
                listen(pipe, &stop, &connected, &tx, &wake);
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
        // A second Purge window can have replaced the announcement.
        if fs::read(&self.announcement).is_ok_and(|bytes| bytes == self.descriptor) {
            let _ = fs::remove_file(&self.announcement);
        }
    }
}

fn listen(
    mut pipe: PipeServer,
    stop: &AtomicBool,
    connected: &AtomicU64,
    tx: &Sender<Request>,
    wake: &Wake,
) {
    let mut next = 0_u64;
    while !stop.load(Ordering::Acquire) {
        match pipe.wait_for_client(Some(POLL)) {
            Ok(()) => {
                next = next.wrapping_add(1).max(1);
                connected.store(next, Ordering::Release);
                wake();
                serve(&pipe, stop, next, tx, wake);
                connected.store(0, Ordering::Release);
                wake();
                if pipe.disconnect().is_err() {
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

struct PipeWriter<'a>(&'a PipeServer);

impl Write for PipeWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .write_all_with_timeout(bytes, self.0.options().write_timeout)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serve(pipe: &PipeServer, stop: &AtomicBool, connection: u64, tx: &Sender<Request>, wake: &Wake) {
    // Reuse one buffered reader per client and set a whole-frame deadline, even for partial input.
    let reader = PipeReader {
        pipe,
        stop,
        deadline: Instant::now() + READ_TIMEOUT,
    };
    let mut reader = FrameReader::new(BufReader::new(reader), BRIDGE_REQUEST_BYTES);
    let mut writer = FrameWriter::new(PipeWriter(pipe), BRIDGE_RESPONSE_BYTES);
    while !stop.load(Ordering::Acquire) {
        reader.get_mut().get_mut().deadline = Instant::now() + READ_TIMEOUT;
        let Ok(Some(line)) = reader.read_line() else {
            break;
        };
        let started = Instant::now();
        let (response, probe) = match route::<BridgeCall>(line) {
            Routed::Call { id, call } => {
                let probe = matches!(call, BridgeCall::BridgeProbesSubmit(_));
                (dispatch(id, call, stop, connection, tx, wake, pipe), probe)
            }
            Routed::Reply(reply) => {
                let probes = serde_json::from_slice::<Value>(line).is_ok_and(|v| {
                    v.get("method").and_then(Value::as_str) == Some("bridge.probes_submit")
                });
                (reply, probes)
            }
            _ => continue,
        };
        if probe {
            std::thread::sleep(probe_answer_delay(started.elapsed()));
        }
        if writer.send(&response).is_err() {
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
) -> Response {
    let deadline = Instant::now() + REPLY_TIMEOUT;
    let (reply, rx) = mpsc::channel();
    let body = if tx
        .send(Request {
            call,
            connection,
            deadline,
            reply,
        })
        .is_ok()
    {
        wake();
        loop {
            if stop.load(Ordering::Acquire) || !pipe.client_connected() {
                break Err(ErrorObject::runtime(BRIDGE_OFF));
            }
            if Instant::now() >= deadline {
                break Err(ErrorObject::runtime(
                    "Purge timed out waiting for the scan or consent.",
                ));
            }
            match rx.recv_timeout(POLL) {
                Ok(body) => break body,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(ErrorObject::runtime(BRIDGE_OFF));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    } else {
        Err(ErrorObject::runtime(BRIDGE_OFF))
    };
    wake();
    Response { id: Some(id), body }
}

pub fn config() -> Option<String> {
    let exe = std::env::current_exe()
        .ok()?
        .with_file_name("purge-mcp.exe");
    serde_json::to_string_pretty(&json!({"mcpServers": {"purge": {"command": exe}}})).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use purge_rpc::frame::{RequestLine, ServerMessage, parse_server_line};
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn local_pipe_routes_a_view_to_the_window_and_delivers_its_refusal() {
        let dir = std::env::temp_dir().join(format!(
            "purge-mcp-bridge-test-{:016x}",
            purge_win::os::random_u64().unwrap()
        ));
        let host = Host::start(&dir, Arc::new(|| {})).unwrap();
        let path: Value =
            serde_json::from_slice(&fs::read(dir.join(BRIDGE_FILE)).unwrap()).unwrap();
        let path = path["pipe"].as_str().unwrap();
        assert!(path.starts_with(purge_rpc::assist::BRIDGE_PIPE_PREFIX));
        let file = OpenOptions::new()
            .access_mode(purge_win::pipe::CLIENT_ACCESS)
            .security_qos_flags(0x0010_0000)
            .open(path)
            .unwrap();
        let id = RequestId(1);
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
        let mut reader = FrameReader::new(BufReader::new(file), BRIDGE_RESPONSE_BYTES);
        let response = parse_server_line(reader.read_line().unwrap().unwrap()).unwrap();
        assert_eq!(
            response,
            ServerMessage::Response(Response {
                id: Some(id),
                body: Err(error)
            })
        );
        drop(host);
        assert!(!dir.join(BRIDGE_FILE).exists());
        fs::remove_dir(dir).unwrap();
    }
}
