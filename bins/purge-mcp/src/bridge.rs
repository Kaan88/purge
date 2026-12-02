//! Connect only to the local assistant namespace. A proposal is never retried after sending it.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use purge_rpc::assist::{
    BRIDGE_ANNOUNCEMENT_BYTES, BRIDGE_FILE, BRIDGE_OFF, BRIDGE_PIPE_PREFIX, BRIDGE_PROTOCOL,
    BRIDGE_REQUEST_BYTES, BRIDGE_RESPONSE_BYTES, BridgeHello, bridge_proof, bridge_unhex,
};
use purge_rpc::error::ErrorData;
use purge_rpc::frame::{
    FrameReader, FrameWriter, RequestId, RequestLine, ServerMessage, parse_server_line,
};
use purge_rpc::table::Method;
use serde_json::Value;

mod windows;

type Pipe = Connection<BufReader<PipeInput>, File>;

const HELLO_TIMEOUT: Duration = Duration::from_secs(3);
const TOOL_TIMEOUT: Duration = Duration::from_secs(55);

pub struct Client {
    announcement: Option<PathBuf>,
    pipe: Option<Pipe>,
}

impl Client {
    pub fn new(local_app_data: Option<&Path>) -> Self {
        Self {
            announcement: local_app_data
                .map(|path| path.join("Purge").join("assistant").join(BRIDGE_FILE)),
            pipe: None,
        }
    }

    pub fn call(
        &mut self,
        method: Method,
        params: Value,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Value, String> {
        if !self
            .pipe
            .as_mut()
            .is_some_and(|pipe| windows::bytes_available(pipe.writer.get_mut()).is_ok())
        {
            self.pipe = self
                .announcement
                .as_deref()
                .and_then(|path| connect_at(path, cancelled));
        }
        let pipe = self.pipe.as_mut().ok_or(BRIDGE_OFF)?;
        pipe.reader
            .get_mut()
            .get_mut()
            .set_request(cancelled, TOOL_TIMEOUT);
        if cancelled.load(Ordering::Acquire) {
            self.pipe = None;
            return Err(BRIDGE_OFF.into());
        }
        let result = pipe.call(method, &params);
        if let Some(body) = result
            && !cancelled.load(Ordering::Acquire)
        {
            return body;
        }
        self.pipe = None;
        Err(BRIDGE_OFF.into())
    }
}

fn read_announcement(input: impl Read) -> Option<(String, [u8; 32])> {
    let mut announcement = Vec::new();
    input
        .take((BRIDGE_ANNOUNCEMENT_BYTES + 1) as u64)
        .read_to_end(&mut announcement)
        .ok()?;
    if announcement.len() > BRIDGE_ANNOUNCEMENT_BYTES {
        return None;
    }
    let value: Value = serde_json::from_slice(&announcement).ok()?;
    let name = value.as_object()?.get("pipe")?.as_str()?;
    let suffix = name.strip_prefix(BRIDGE_PIPE_PREFIX)?;
    if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let secret = bridge_unhex(value.get("secret")?.as_str()?)?;
    Some((name.into(), secret))
}

fn connect_at(path: &Path, cancelled: &Arc<AtomicBool>) -> Option<Pipe> {
    let (name, secret) = read_announcement(File::open(path).ok()?)?;
    let file = OpenOptions::new()
        // Request specific duplex rights and clear FILE_CREATE_PIPE_INSTANCE (0x4).
        .access_mode(0x0012_019b)
        // The server does not impersonate this client.
        .security_qos_flags(0x0010_0000)
        .open(&name)
        .ok()?;
    windows::same_user(&file)?;
    let reader = BufReader::new(PipeInput {
        file: file.try_clone().ok()?,
        cancelled: cancelled.clone(),
        deadline: Instant::now() + HELLO_TIMEOUT,
    });
    let mut pipe = Connection::new(reader, file);
    pipe.authenticate(&secret, &windows::nonce()?, &name)
        .then_some(pipe)
}

struct PipeInput {
    file: File,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}

impl PipeInput {
    fn set_request(&mut self, cancelled: &Arc<AtomicBool>, timeout: Duration) {
        self.cancelled = cancelled.clone();
        self.deadline = Instant::now() + timeout;
    }
}

impl Read for PipeInput {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        // Read only bytes known to be ready so cancellation can close the connection promptly.
        while !self.cancelled.load(Ordering::Acquire) && Instant::now() < self.deadline {
            let count = windows::bytes_available(&self.file)?.min(buffer.len());
            if count != 0 {
                return self.file.read(&mut buffer[..count]);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(0)
    }
}

struct Connection<R, W> {
    reader: FrameReader<R>,
    writer: FrameWriter<W>,
    id: u64,
}

impl<R: std::io::BufRead, W: Write> Connection<R, W> {
    fn new(reader: R, writer: W) -> Self {
        Self {
            reader: FrameReader::new(reader, BRIDGE_RESPONSE_BYTES),
            writer: FrameWriter::new(writer, BRIDGE_REQUEST_BYTES),
            id: 0,
        }
    }

    fn authenticate(&mut self, secret: &[u8; 32], nonce: &[u8; 32], name: &str) -> bool {
        self.call(Method::BridgeHello, &serde_json::json!({"nonce": nonce}))
            .and_then(Result::ok)
            .and_then(|result| serde_json::from_value::<BridgeHello>(result).ok())
            .filter(|hello| hello.protocol == BRIDGE_PROTOCOL && hello.ready)
            .and_then(|hello| bridge_unhex(&hello.proof))
            .is_some_and(|proof| proofs_match(&proof, &bridge_proof(secret, nonce, name)))
    }

    fn call(&mut self, method: Method, params: &Value) -> Option<Result<Value, String>> {
        self.id = self.id.checked_add(1)?;
        let id = RequestId(self.id);
        self.writer
            .send(&RequestLine {
                id,
                method: method.name(),
                params: Some(params),
            })
            .ok()?;
        let line = self.reader.read_line().ok()??;
        let ServerMessage::Response(reply) = parse_server_line(line).ok()? else {
            return None;
        };
        (reply.id == Some(id)).then(|| {
            reply.body.map_err(|error| match error.data {
                Some(ErrorData::Runtime { message, .. }) => message,
                _ => error.message,
            })
        })
    }
}

fn proofs_match(received: &[u8; 32], expected: &[u8; 32]) -> bool {
    let mut difference = 0;
    for (&a, &b) in received.iter().zip(expected) {
        // Keep each byte comparison on the same path, even if an earlier byte differed.
        difference = std::hint::black_box(difference | (a ^ b));
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use purge_rpc::assist::bridge_hex;

    #[test]
    fn a_missing_ui_announcement_cannot_open_a_bridge() {
        let path = std::env::temp_dir()
            .join(format!("purge-mcp-missing-{}", std::process::id()))
            .join(BRIDGE_FILE);
        assert!(connect_at(&path, &Arc::default()).is_none());
    }

    #[test]
    fn fake_ui_refuses_a_view_without_consent() {
        let secret = [5; 32];
        let nonce = [6; 32];
        let input = format!(
            "{}\n{}\n",
            hello(bridge_proof(&secret, &nonce, "test-pipe")),
            r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Scan sharing was declined"}}"#
        );
        let mut pipe = Connection::new(input.as_bytes(), Vec::new());
        assert!(pipe.authenticate(&secret, &nonce, "test-pipe"));
        let args = serde_json::json!({"scan_id":"s-0123456789abcdef"});
        assert_eq!(
            pipe.call(Method::BridgeView, &args),
            Some(Err("Scan sharing was declined".into()))
        );
        let sent = String::from_utf8(pipe.writer.get_mut().clone()).unwrap();
        assert!(sent.contains(r#""method":"bridge.view""#));
        assert!(!sent.contains(&bridge_hex(&secret)));
    }

    fn hello(proof: [u8; 32]) -> Value {
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "result": {
                "version": "1", "protocol": BRIDGE_PROTOCOL, "ready": true, "proof": bridge_hex(&proof)
            }
        })
    }

    #[test]
    fn an_incorrect_or_replayed_proof_fails_authentication() {
        for proof in [
            [0; 32],
            bridge_proof(&[5; 32], &[7; 32], "test-pipe"),
            bridge_proof(&[5; 32], &[6; 32], "another-pipe"),
        ] {
            let input = format!("{}\n", hello(proof));
            let mut pipe = Connection::new(input.as_bytes(), Vec::new());
            assert!(!pipe.authenticate(&[5; 32], &[6; 32], "test-pipe"));
        }
    }

    #[test]
    fn hostile_announcements_are_refused_before_opening_a_pipe() {
        let secret = bridge_hex(&[5; 32]);
        let valid = format!("{BRIDGE_PIPE_PREFIX}{}", "a".repeat(32));
        let good = serde_json::json!({"pipe": valid, "secret": secret}).to_string();
        assert!(read_announcement(good.as_bytes()).is_some());
        for bad in [
            serde_json::json!({"pipe": format!(r"\\evil\pipe\purge-assist-{}", "a".repeat(32)), "secret": secret}).to_string(),
            serde_json::json!({"pipe": format!("{BRIDGE_PIPE_PREFIX}{}", "a".repeat(31)), "secret": secret}).to_string(),
            serde_json::json!({"pipe": valid}).to_string(),
            format!("{good}{}", " ".repeat(BRIDGE_ANNOUNCEMENT_BYTES)),
        ] {
            assert!(read_announcement(bad.as_bytes()).is_none());
        }
    }
}
