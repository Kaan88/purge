//! A small agent view for the tests: two offered items (`i1` unticked, `i2` ticked) and one kept item
//! (`i3`), in the spellings of `purge-rpc`'s `agent.view` fixture.

use purge_model::agent::AgentView;
use serde_json::json;

/// The scan id of [`sample_view`].
pub(crate) const SCAN: &str = "s-0123456789abcdef";

/// The view.
pub(crate) fn sample_view() -> AgentView {
    let value = json!({
        "schema": "purge.agent-view/1",
        "scan_id": SCAN,
        "rev": 2,
        "app": {
            "name": { "text": "Git" },
            "publisher": { "text": "The Git Development Community" },
            "version": { "text": "2.47.1" },
            "installer": "Inno"
        },
        "items": [
            {
                "id": "i1",
                "kind": "path",
                "place": { "base": "%APPDATA%", "rest": [ { "text": "Git" } ] },
                "band": "Weak",
                "category": "AppData",
                "harm": "Low",
                "size_step": "small",
                "age_step": "in_window",
                "evidence": ["NameTokenExact"],
                "blockers": [],
                "ticked_by_default": false
            },
            {
                "id": "i2",
                "kind": "key",
                "place": { "base": "HKCU\\Software", "rest": [ { "text": "GitForWindows" } ] },
                "band": "Likely",
                "category": "Registration",
                "harm": "Medium",
                "size_step": "unknown",
                "age_step": "unknown",
                "evidence": ["PointsIntoInstallRoot"],
                "blockers": [],
                "ticked_by_default": true
            }
        ],
        "kept": [
            {
                "id": "i3",
                "kind": "path",
                "place": {
                    "base": "%PROGRAMFILES%",
                    "rest": [ { "text": "Common Files" }, { "text": "Git" } ]
                },
                "band": "Blocked",
                "category": "AppFiles",
                "harm": "Low",
                "size_step": "medium",
                "age_step": "before_install",
                "evidence": [],
                "blockers": [ { "kind": "ReferencedByOtherApp", "app": { "text": "GitHub Desktop" } } ],
                "ticked_by_default": false
            }
        ],
        "omitted": 0
    });
    let view: AgentView = serde_json::from_value(value).expect("the sample view reads");
    view.validate().expect("the sample view is valid");
    view
}

// -----------------------------------------------------------------------------------------------------------
// A test server on 127.0.0.1 (plain std::net; no outside host is ever contacted)
// -----------------------------------------------------------------------------------------------------------

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// One request as the server received it.
#[derive(Debug, Clone)]
pub(crate) struct Recorded {
    pub method: String,
    pub path: String,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// What the server answers to one connection.
#[derive(Debug, Clone)]
pub(crate) enum Reply {
    /// A status and a JSON body.
    Json(u16, String),
    /// A redirect to `location`.
    Redirect(u16, String),
    /// Wait (in small steps), then the reply.
    Slow(Duration, Box<Reply>),
    /// A 200 with this many bytes of body.
    Huge(usize),
}

pub(crate) struct Server {
    pub addr: SocketAddr,
    log: Arc<Mutex<Vec<Recorded>>>,
    connections: Arc<Mutex<usize>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// A server that answers its connections with `replies`, in order (a connection after the last
    /// one is recorded and closed).
    pub fn start(replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1");
        let addr = listener.local_addr().expect("local addr");
        listener.set_nonblocking(true).expect("nonblocking");
        let log = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(0usize));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (log, connections, stop) = (log.clone(), connections.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut replies = replies.into_iter();
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            *connections.lock().unwrap_or_else(PoisonError::into_inner) += 1;
                            let reply = replies.next();
                            serve(stream, reply, &log, &stop);
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
        };
        Self {
            addr,
            log,
            connections,
            stop,
            thread: Some(thread),
        }
    }

    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.log
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn connections(&self) -> usize {
        *self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Recorded> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    while raw.len() < head_end + len {
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let body = raw[head_end..(head_end + len).min(raw.len())].to_vec();
    Some(Recorded {
        method,
        path,
        headers,
        body,
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        529 => "Overloaded",
        _ => "Status",
    }
}

fn serve(
    mut stream: TcpStream,
    reply: Option<Reply>,
    log: &Mutex<Vec<Recorded>>,
    stop: &AtomicBool,
) {
    let _ = stream.set_nonblocking(false);
    let Some(req) = read_request(&mut stream) else {
        return;
    };
    log.lock().unwrap_or_else(PoisonError::into_inner).push(req);
    let mut reply = reply;
    loop {
        match reply {
            None => return,
            Some(Reply::Slow(wait, then)) => {
                let until = Instant::now() + wait;
                while Instant::now() < until && !stop.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                reply = Some(*then);
            }
            Some(Reply::Json(status, body)) => {
                let head = format!(
                    "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reason(status),
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body.as_bytes());
                let _ = stream.flush();
                return;
            }
            Some(Reply::Redirect(status, location)) => {
                let head = format!(
                    "HTTP/1.1 {status} {}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    reason(status)
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.flush();
                return;
            }
            Some(Reply::Huge(n)) => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(head.as_bytes());
                let chunk = vec![b'a'; 64 * 1024];
                let mut left = n;
                while left > 0 {
                    let k = left.min(chunk.len());
                    if stream.write_all(&chunk[..k]).is_err() {
                        return;
                    }
                    left -= k;
                }
                return;
            }
        }
    }
}

/// A folder of its own under the temporary folder, removed when dropped.
pub(crate) struct TempDir(pub std::path::PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "purge-assist-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
