//! Connect only to the local assistant namespace. A proposal is never retried after sending it.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;

use purge_rpc::assist::{
    BRIDGE_FILE, BRIDGE_OFF, BRIDGE_PIPE_PREFIX, BRIDGE_PROTOCOL, BRIDGE_REQUEST_BYTES,
    BRIDGE_RESPONSE_BYTES, BridgeHello,
};
use purge_rpc::error::ErrorData;
use purge_rpc::frame::{
    FrameReader, FrameWriter, RequestId, RequestLine, ServerMessage, parse_server_line,
};
use purge_rpc::table::Method;
use serde_json::Value;

type Pipe = Connection<BufReader<File>, File>;

#[derive(Default)]
pub struct Client {
    pipe: Option<Pipe>,
}

impl Client {
    pub fn call(&mut self, method: Method, params: Value) -> Result<Value, String> {
        // Check liveness before sending, so an idle, closed pipe can be replaced safely.
        if !self.pipe.as_mut().is_some_and(Connection::ready) {
            self.pipe = connect();
        }
        let result = self.pipe.as_mut().ok_or(BRIDGE_OFF)?.call(method, &params);
        match result {
            Some(body) => body,
            None => {
                self.pipe = None;
                Err(BRIDGE_OFF.into())
            }
        }
    }
}

fn connect() -> Option<Pipe> {
    let path = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
        .join("Purge")
        .join("assistant")
        .join(BRIDGE_FILE);
    connect_at(&path)
}

fn connect_at(path: &std::path::Path) -> Option<Pipe> {
    let mut announcement = Vec::new();
    File::open(path)
        .ok()?
        .take(512)
        .read_to_end(&mut announcement)
        .ok()?;
    let value: Value = serde_json::from_slice(&announcement).ok()?;
    let name = value.as_object()?.get("pipe")?.as_str()?;
    let suffix = name.strip_prefix(BRIDGE_PIPE_PREFIX)?;
    if suffix.len() != 32 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let file = OpenOptions::new()
        // Specific duplex rights omit FILE_CREATE_PIPE_INSTANCE. The server has no need to
        // impersonate this client (SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS).
        .access_mode(0x0012_019f)
        .security_qos_flags(0x0010_0000)
        .open(name)
        .ok()?;
    let reader = BufReader::new(file.try_clone().ok()?);
    let mut pipe = Connection::new(reader, file);
    pipe.ready().then_some(pipe)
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

    fn ready(&mut self) -> bool {
        self.call(Method::BridgeHello, &serde_json::json!({}))
            .and_then(Result::ok)
            .and_then(|result| serde_json::from_value::<BridgeHello>(result).ok())
            .is_some_and(|hello| hello.protocol == BRIDGE_PROTOCOL && hello.ready)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_ui_announcement_cannot_open_a_bridge() {
        let path = std::env::temp_dir()
            .join(format!("purge-mcp-missing-{}", std::process::id()))
            .join(BRIDGE_FILE);
        assert!(connect_at(&path).is_none());
    }

    #[test]
    fn fake_ui_refuses_a_view_without_consent() {
        let input = br#"{"jsonrpc":"2.0","id":1,"result":{"version":"1","protocol":1,"ready":true}}
{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"Scan sharing was declined"}}
"#;
        let mut pipe = Connection::new(&input[..], Vec::new());
        assert!(pipe.ready());
        let args = serde_json::json!({"scan_id":"s-0123456789abcdef"});
        assert_eq!(
            pipe.call(Method::BridgeView, &args),
            Some(Err("Scan sharing was declined".into()))
        );
        let sent = String::from_utf8(pipe.writer.get_mut().clone()).unwrap();
        assert!(sent.contains(r#""method":"bridge.view""#));
    }
}
