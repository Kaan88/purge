//! HTTP through WinHTTP (docs/M6_PLAN.md §2.5; invariant A9): the system's TLS, certificate store and
//! proxy. One of the crate's two `unsafe` modules (with `cred`).
//!
//! - **Certificate checks are never relaxed**: no `WINHTTP_OPTION_SECURITY_FLAGS` is ever set, and a
//!   TLS failure is [`Failure::Tls`]. TLS 1.2 and 1.3 only.
//! - **Redirects are off** (`WINHTTP_OPTION_REDIRECT_POLICY_NEVER` and `WINHTTP_DISABLE_REDIRECTS`):
//!   a 3xx is returned as it is and the caller fails with [`Failure::Redirected`], so a key never
//!   follows a redirect to another host and no second request is made.
//! - **`https` unless the host is this PC** ([`Endpoint`] refuses `http` for any other host). A host
//!   on this PC is reached without a proxy; any other through the system's automatic proxy.
//! - Windows' own credentials are never sent (`WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH` and
//!   `WINHTTP_DISABLE_AUTHENTICATION`, which also answers no proxy's 407 with them), cookies are off,
//!   no compression is asked for. Certificate revocation is not checked (WinHTTP's check fails hard
//!   when the revocation server cannot be reached; the system's own TLS policy still applies).
//! - **One request at a time**, crate-wide: a request handle closed by "Stop" may still be named by
//!   its worker's next call, so no other request may open a handle (which could get the same value)
//!   until that worker has returned. Before each call the worker checks that its handle is still
//!   open.
//! - The answer is capped at [`MAX_RESPONSE_BYTES`]; the caller's time limit is set on every WinHTTP
//!   timeout, and [`Cancel`] closes the request handle from another thread, which aborts a blocking
//!   WinHTTP call (the documented way to end a synchronous request).

use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Networking::WinHttp::{
    ERROR_WINHTTP_CANNOT_CONNECT, ERROR_WINHTTP_CONNECTION_ERROR, ERROR_WINHTTP_NAME_NOT_RESOLVED,
    ERROR_WINHTTP_OPERATION_CANCELLED, ERROR_WINHTTP_SECURE_FAILURE, ERROR_WINHTTP_TIMEOUT,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
    WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH, WINHTTP_DISABLE_AUTHENTICATION, WINHTTP_DISABLE_COOKIES,
    WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2,
    WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3, WINHTTP_OPTION_AUTOLOGON_POLICY,
    WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_OPTION_REDIRECT_POLICY,
    WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WINHTTP_OPTION_SECURE_PROTOCOLS,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect,
    WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
    WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
};

use crate::cred::{Secret, wipe_wide};
use crate::task::{Cancel, Failure};

/// Most bytes of an answer read from a service.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Most bytes of a request body.
pub const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

// -----------------------------------------------------------------------------------------------------------
// Endpoint
// -----------------------------------------------------------------------------------------------------------

/// Why an address is not usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    /// Not `http://…` or `https://…`.
    #[error("the address must start with https:// (or http:// for this PC)")]
    Scheme,
    /// `http` for a host that is not this PC.
    #[error("only an address on this PC may use http://; others need https://")]
    NotSecure,
    /// The host is missing or holds characters a host name cannot.
    #[error("the address has no usable host name")]
    Host,
    /// The port is not a number from 1 to 65535.
    #[error("the address has an unusable port")]
    Port,
    /// User and password in the address, a query or a fragment, or characters a path cannot hold.
    #[error("the address may hold only a host, a port and a path")]
    Form,
}

/// A service's base address: `https://api.openai.com/v1`, `http://127.0.0.1:11434`. Only `https`, or
/// `http` to this PC (`127.0.0.0/8`, `::1`, `localhost`); no user, password, query or fragment.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    secure: bool,
    host: String,
    port: u16,
    /// Empty or `/…` without a trailing `/`.
    path: String,
}

impl Endpoint {
    /// Whether the host is this PC (a loopback address or `localhost`).
    pub fn is_local(&self) -> bool {
        is_local_host(&self.host)
    }

    /// Whether the connection uses TLS.
    pub fn is_secure(&self) -> bool {
        self.secure
    }

    /// The host name or address (an IPv6 address without brackets).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The path below the host (empty or `/v1`, ...).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The address as one text, the form consent is given for (`https://api.openai.com/v1`).
    pub fn address(&self) -> String {
        let scheme = if self.secure { "https" } else { "http" };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.secure { 443 } else { 80 };
        if self.port == default {
            format!("{scheme}://{host}{}", self.path)
        } else {
            format!("{scheme}://{host}:{}{}", self.port, self.path)
        }
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Endpoint({})", self.address())
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.address())
    }
}

fn is_local_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

impl FromStr for Endpoint {
    type Err = EndpointError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (secure, rest) = if let Some(r) = strip_prefix_ci(s, "https://") {
            (true, r)
        } else if let Some(r) = strip_prefix_ci(s, "http://") {
            (false, r)
        } else {
            return Err(EndpointError::Scheme);
        };
        if rest.contains(['?', '#', '@', '\\']) || rest.chars().any(|c| c.is_whitespace()) {
            return Err(EndpointError::Form);
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
            let (h, after) = inner.split_once(']').ok_or(EndpointError::Host)?;
            if h.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(EndpointError::Host);
            }
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':').ok_or(EndpointError::Port)?),
            };
            (h.to_ascii_lowercase(), port)
        } else {
            let (h, p) = match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            };
            let ok = !h.is_empty()
                && h.len() <= 253
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                && !h.starts_with(['.', '-'])
                && !h.ends_with('-');
            if !ok {
                return Err(EndpointError::Host);
            }
            (h.to_ascii_lowercase(), p)
        };
        let port = match port {
            None => {
                if secure {
                    443
                } else {
                    80
                }
            }
            Some(p) => {
                if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(EndpointError::Port);
                }
                match p.parse::<u16>() {
                    Ok(n) if n > 0 => n,
                    _ => return Err(EndpointError::Port),
                }
            }
        };
        let path = path.trim_end_matches('/');
        let path_ok = path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
            && !path.split('/').any(|seg| seg == "." || seg == "..");
        if !path_ok {
            return Err(EndpointError::Form);
        }
        if !secure && !is_local_host(&host) {
            return Err(EndpointError::NotSecure);
        }
        Ok(Self {
            secure,
            host,
            port,
            path: path.to_owned(),
        })
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

// -----------------------------------------------------------------------------------------------------------
// Requests
// -----------------------------------------------------------------------------------------------------------

/// The method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    Get,
    Post,
}

/// One header's value: plain text, or the key.
pub(crate) enum Value<'a> {
    Plain(&'a str),
    /// `Bearer <key>` or the bare key, built only while the header line exists.
    Key {
        prefix: &'static str,
        key: &'a Secret,
    },
}

/// One request.
pub(crate) struct Request<'a> {
    pub method: Method,
    pub endpoint: &'a Endpoint,
    /// Below the endpoint's path: `/chat/completions`, `/api/tags?x=1`.
    pub path: &'a str,
    pub headers: &'a [(&'static str, Value<'a>)],
    pub body: &'a [u8],
}

/// What a service answered.
#[derive(Debug)]
pub(crate) struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// A WinHTTP handle closed when dropped.
struct Handle(*mut core::ffi::c_void);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a handle WinHTTP returned and nothing else closes.
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

/// The request handle, shared with the [`Cancel`] stopper: whoever takes it closes it, once.
#[derive(Clone)]
struct Shared(Arc<Mutex<Option<usize>>>);

impl Shared {
    fn take_and_close(&self) {
        let raw = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(raw) = raw {
            // SAFETY: the request handle, taken out of the slot so that it is closed only here.
            unsafe { WinHttpCloseHandle(raw as *mut core::ffi::c_void) };
        }
    }

    /// The handle while it is open.
    fn get(&self) -> Option<*mut core::ffi::c_void> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map(|raw| raw as *mut core::ffi::c_void)
    }
}

/// Held for the whole of one request (see the module docs).
static ONE_REQUEST: Mutex<()> = Mutex::new(());

/// Waits for [`ONE_REQUEST`], giving up on "Stop" or at the deadline.
fn one_request(
    cancel: &Cancel,
    deadline: Instant,
) -> Result<std::sync::MutexGuard<'static, ()>, Failure> {
    loop {
        match ONE_REQUEST.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::Poisoned(p)) => return Ok(p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
        if let Some(stopped) = cancel.failure() {
            return Err(stopped);
        }
        if Instant::now() >= deadline {
            return Err(Failure::TimedOut);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> u32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .map_or(0, |c| c as u32)
}

/// The failure for a WinHTTP error code, when the request was not stopped.
fn failure_for(code: u32, endpoint: &Endpoint, cancel: &Cancel) -> Failure {
    if let Some(stopped) = cancel.failure() {
        return stopped;
    }
    let service = endpoint.address();
    match code {
        ERROR_WINHTTP_SECURE_FAILURE => Failure::Tls { service },
        ERROR_WINHTTP_TIMEOUT => Failure::TimedOut,
        ERROR_WINHTTP_OPERATION_CANCELLED => Failure::Cancelled,
        ERROR_WINHTTP_CANNOT_CONNECT => Failure::Offline {
            service,
            detail: "the connection was refused".into(),
        },
        ERROR_WINHTTP_NAME_NOT_RESOLVED => Failure::Offline {
            service,
            detail: "the host name was not found".into(),
        },
        ERROR_WINHTTP_CONNECTION_ERROR => Failure::Offline {
            service,
            detail: "the connection was reset".into(),
        },
        other => Failure::Offline {
            service,
            detail: format!("WinHTTP error {other}"),
        },
    }
}

fn set_u32(handle: *mut core::ffi::c_void, option: u32, value: u32) -> bool {
    // SAFETY: `handle` is open; the buffer is a live u32 of the stated size.
    unsafe {
        WinHttpSetOption(
            handle,
            option,
            (&raw const value).cast(),
            std::mem::size_of::<u32>() as u32,
        ) != 0
    }
}

/// Sends one request and reads the answer. Stops early (closing the handle) when `cancel` is stopped;
/// every WinHTTP timeout is the time left before `deadline`.
pub(crate) fn send(
    req: &Request<'_>,
    cancel: &Cancel,
    deadline: Instant,
) -> Result<Response, Failure> {
    if let Some(stopped) = cancel.failure() {
        return Err(stopped);
    }
    if req.body.len() > MAX_REQUEST_BYTES {
        return Err(Failure::TooLarge);
    }
    let _one = one_request(cancel, deadline)?;
    let endpoint = req.endpoint;
    let fail = |code: u32| failure_for(code, endpoint, cancel);
    let left = deadline.saturating_duration_since(Instant::now());
    let ms = i32::try_from(left.as_millis()).unwrap_or(i32::MAX).max(1);

    let agent = wide("Purge-Assist/1");
    let access = if endpoint.is_local() {
        WINHTTP_ACCESS_TYPE_NO_PROXY
    } else {
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
    };
    // SAFETY: `agent` is NUL-terminated; null proxy names are allowed; flags 0 = synchronous.
    let session = Handle(unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            access,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    });
    if session.0.is_null() {
        return Err(fail(last_error()));
    }
    if !set_u32(
        session.0,
        WINHTTP_OPTION_SECURE_PROTOCOLS,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
    ) && !set_u32(
        session.0,
        WINHTTP_OPTION_SECURE_PROTOCOLS,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2,
    ) {
        return Err(fail(last_error()));
    }
    // SAFETY: `session` is open.
    if unsafe { WinHttpSetTimeouts(session.0, ms, ms, ms, ms) } == 0 {
        return Err(fail(last_error()));
    }

    let host = wide(endpoint.host());
    // SAFETY: `session` is open and `host` NUL-terminated.
    let connect = Handle(unsafe { WinHttpConnect(session.0, host.as_ptr(), endpoint.port(), 0) });
    if connect.0.is_null() {
        return Err(fail(last_error()));
    }

    let verb = wide(match req.method {
        Method::Get => "GET",
        Method::Post => "POST",
    });
    let object = wide(&format!("{}{}", endpoint.path(), req.path));
    let flags = if endpoint.is_secure() {
        WINHTTP_FLAG_SECURE
    } else {
        0
    };
    // SAFETY: `connect` is open; the strings are NUL-terminated; null version, referrer and accept
    // types are allowed (HTTP/1.1, none, none).
    let raw = unsafe {
        WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            object.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
        )
    };
    if raw.is_null() {
        return Err(fail(last_error()));
    }
    let request = Shared(Arc::new(Mutex::new(Some(raw as usize))));
    let result = exchange(req, &request, cancel, &fail);
    cancel.disarm();
    request.take_and_close();
    drop(connect);
    drop(session);
    result
}

/// Options, headers, send, receive and read, on an open request handle.
fn exchange(
    req: &Request<'_>,
    request: &Shared,
    cancel: &Cancel,
    fail: &dyn Fn(u32) -> Failure,
) -> Result<Response, Failure> {
    // The handle, checked to be still open before each call (see the module docs).
    let live = || {
        request
            .get()
            .ok_or_else(|| cancel.failure().unwrap_or(Failure::Cancelled))
    };
    let handle = live()?;
    // Header values are checked before any key is written into the block.
    for (name, value) in req.headers {
        if let Value::Plain(v) = value
            && v.chars().any(|c| c.is_control())
        {
            return Err(Failure::Config(format!("header {name} holds a line break")));
        }
    }
    // Redirects and Windows logon are refused before anything is sent; failing to set either is
    // failing the request (fail closed).
    let options = [
        (
            WINHTTP_OPTION_REDIRECT_POLICY,
            WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
        ),
        (
            WINHTTP_OPTION_DISABLE_FEATURE,
            WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION,
        ),
        (
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
        ),
    ];
    for (option, value) in options {
        if !set_u32(handle, option, value) {
            return Err(fail(last_error()));
        }
    }

    let stopper = request.clone();
    if !cancel.arm(move || stopper.take_and_close()) {
        return Err(cancel.failure().unwrap_or(Failure::Cancelled));
    }

    // The header block; the line that carries the key exists only for this call and is wiped. Both
    // buffers are sized up front, so no reallocation leaves a copy of the key behind.
    let size: usize = req
        .headers
        .iter()
        .map(|(name, value)| {
            name.len()
                + 4
                + match value {
                    Value::Plain(v) => v.len(),
                    Value::Key { prefix, key } => prefix.len() + key.expose().len(),
                }
        })
        .sum();
    let mut block = String::with_capacity(size);
    for (name, value) in req.headers {
        block.push_str(name);
        block.push_str(": ");
        match value {
            Value::Plain(v) => block.push_str(v),
            Value::Key { prefix, key } => {
                block.push_str(prefix);
                block.push_str(key.expose());
            }
        }
        block.push_str("\r\n");
    }
    // UTF-16 never needs more units than UTF-8 has bytes.
    let mut headers: Vec<u16> = Vec::with_capacity(block.len());
    headers.extend(block.encode_utf16());
    // SAFETY: the bytes are overwritten with zeros, which keeps the String valid UTF-8.
    crate::cred::wipe(unsafe { block.as_bytes_mut() });
    drop(block);
    let (Ok(body_len), Ok(headers_len)) =
        (u32::try_from(req.body.len()), u32::try_from(headers.len()))
    else {
        wipe_wide(&mut headers);
        return Err(Failure::TooLarge);
    };
    let handle = match live() {
        Ok(h) => h,
        Err(e) => {
            wipe_wide(&mut headers);
            return Err(e);
        }
    };
    // SAFETY: `handle` is open (or closed by "Stop", which makes the call fail); `headers` holds
    // `headers_len` UTF-16 units; the body pointer and both lengths describe `req.body`, which
    // outlives the synchronous call.
    let sent = unsafe {
        WinHttpSendRequest(
            handle,
            if headers.is_empty() {
                std::ptr::null()
            } else {
                headers.as_ptr()
            },
            headers_len,
            if req.body.is_empty() {
                std::ptr::null()
            } else {
                req.body.as_ptr().cast()
            },
            body_len,
            body_len,
            0,
        )
    };
    let code = last_error();
    wipe_wide(&mut headers);
    if sent == 0 {
        return Err(fail(code));
    }
    let handle = live()?;
    // SAFETY: as above; the reserved pointer must be null.
    if unsafe { WinHttpReceiveResponse(handle, std::ptr::null_mut()) } == 0 {
        return Err(fail(last_error()));
    }
    let handle = live()?;
    let mut status: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: with WINHTTP_QUERY_FLAG_NUMBER the buffer is one u32 of `size` bytes; null name and
    // index are allowed.
    let queried = unsafe {
        WinHttpQueryHeaders(
            handle,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&raw mut status).cast(),
            &mut size,
            std::ptr::null_mut(),
        )
    };
    if queried == 0 {
        return Err(fail(last_error()));
    }
    let status = u16::try_from(status).unwrap_or(0);
    if (300..400).contains(&status) {
        // Never followed and never read: the caller fails with `Redirected`.
        return Ok(Response {
            status,
            body: Vec::new(),
        });
    }
    let mut body = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        if let Some(stopped) = cancel.failure() {
            return Err(stopped);
        }
        let handle = live()?;
        let mut read: u32 = 0;
        // SAFETY: `chunk` is a live buffer of the stated length; `read` receives the count.
        let ok = unsafe {
            WinHttpReadData(
                handle,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read,
            )
        };
        if ok == 0 {
            return Err(fail(last_error()));
        }
        if read == 0 {
            break;
        }
        let read = (read as usize).min(chunk.len());
        if body.len() + read > MAX_RESPONSE_BYTES {
            return Err(Failure::BadAnswer(format!(
                "the answer is larger than {} MB",
                MAX_RESPONSE_BYTES / (1024 * 1024)
            )));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok(Response { status, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_need_https_unless_local() {
        let e: Endpoint = "https://api.openai.com/v1/".parse().unwrap();
        assert_eq!(e.address(), "https://api.openai.com/v1");
        assert!(!e.is_local() && e.is_secure());
        assert_eq!(e.port(), 443);

        let e: Endpoint = "http://127.0.0.1:11434".parse().unwrap();
        assert!(e.is_local());
        assert_eq!(e.address(), "http://127.0.0.1:11434");
        let e: Endpoint = "HTTP://LocalHost:1234/v1".parse().unwrap();
        assert_eq!(e.address(), "http://localhost:1234/v1");
        let e: Endpoint = "http://[::1]:8080".parse().unwrap();
        assert_eq!(e.host(), "::1");
        assert_eq!(e.address(), "http://[::1]:8080");
        assert!("http://127.8.9.10".parse::<Endpoint>().unwrap().is_local());

        assert_eq!(
            "http://api.openai.com/v1".parse::<Endpoint>(),
            Err(EndpointError::NotSecure)
        );
        assert_eq!(
            "http://192.168.1.5:11434".parse::<Endpoint>(),
            Err(EndpointError::NotSecure)
        );
        assert_eq!(
            "http://localhost.evil.com".parse::<Endpoint>(),
            Err(EndpointError::NotSecure)
        );
        assert_eq!("ftp://x".parse::<Endpoint>(), Err(EndpointError::Scheme));
        for bad in [
            "https://user:pw@host/v1",
            "https://host/v1?x=1",
            "https://host/v1#f",
            "https://host/a b",
            "https://host/../x",
            "https://host\\x",
        ] {
            assert_eq!(bad.parse::<Endpoint>(), Err(EndpointError::Form), "{bad}");
        }
        assert_eq!("https://:443".parse::<Endpoint>(), Err(EndpointError::Host));
        assert_eq!(
            "https://host:0".parse::<Endpoint>(),
            Err(EndpointError::Port)
        );
        assert_eq!(
            "https://host:99999".parse::<Endpoint>(),
            Err(EndpointError::Port)
        );
        assert_eq!(
            "https://[nothost]".parse::<Endpoint>(),
            Err(EndpointError::Host)
        );
    }
}
