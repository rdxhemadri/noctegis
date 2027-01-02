//! Phase 1 local egress firewall: a policy-enforcing HTTP/CONNECT proxy.
//!
//! Plain HTTP requests are fully inspectable, so the proxy applies egress
//! policy, outbound secret DLP, and body-size limits. HTTPS is tunnelled via
//! CONNECT and therefore receives host-level egress policy only; TLS
//! interception is explicitly out of scope for this phase.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::audit::{AuditEvent, append_event};
use crate::dlp::scan_secrets;
use crate::egress::EgressEngine;
use crate::error::{Error, Result};
use crate::home::NoctegisHome;
use crate::policy::Policy;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_TARGET_BYTES: usize = 8 * 1024;
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(15);
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(60);
const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Local HTTP/CONNECT proxy bound to a socket address.
pub struct ProxyServer {
    listener: TcpListener,
    engine: EgressEngine,
    home: NoctegisHome,
    block_secrets: bool,
    max_body_bytes: usize,
    max_connections: usize,
}

/// Decrements the in-flight connection counter even if a handler panics.
struct ConnectionSlot {
    in_flight: Arc<AtomicUsize>,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ProxyServer {
    pub fn bind(listen: SocketAddr, policy: &Policy, home: NoctegisHome) -> Result<Self> {
        let engine = EgressEngine::from_policy(policy)?;
        let listener = TcpListener::bind(listen)
            .map_err(|e| Error::Proxy(format!("cannot bind {listen}: {e}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| Error::Proxy(format!("cannot configure listener: {e}")))?;
        Ok(Self {
            listener,
            engine,
            home,
            block_secrets: policy.dlp.block_secrets,
            max_body_bytes: policy.dlp.max_inspect_body_bytes,
            max_connections: policy.proxy.max_connections,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.listener
            .local_addr()
            .map_err(|e| Error::Proxy(format!("cannot read listener address: {e}")))
    }

    /// Accept connections until `shutdown` is set. Each admitted connection is
    /// handled on its own thread, up to `proxy.max_connections`.
    pub fn serve(self, shutdown: Arc<AtomicBool>) -> Result<()> {
        let in_flight = Arc::new(AtomicUsize::new(0));
        while !shutdown.load(Ordering::Relaxed) {
            match self.listener.accept() {
                Ok((stream, _peer)) => {
                    // Reserve a slot before spawning; over-capacity clients get
                    // a fast 503 instead of an unbounded thread/fd allocation.
                    if in_flight.fetch_add(1, Ordering::AcqRel) >= self.max_connections {
                        in_flight.fetch_sub(1, Ordering::AcqRel);
                        reject_overloaded(stream);
                        continue;
                    }
                    let slot = ConnectionSlot {
                        in_flight: Arc::clone(&in_flight),
                    };
                    let engine = self.engine.clone();
                    let home = self.home.clone();
                    let block_secrets = self.block_secrets;
                    let max_body_bytes = self.max_body_bytes;
                    thread::spawn(move || {
                        let _slot = slot;
                        let _ = handle_connection(
                            stream,
                            &engine,
                            &home,
                            block_secrets,
                            max_body_bytes,
                        );
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Proxy(format!("accept failed: {e}"))),
            }
        }
        Ok(())
    }
}

/// Answer an over-capacity client without spawning another thread.
fn reject_overloaded(mut stream: TcpStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = respond(
        &mut stream,
        "503 Service Unavailable",
        "Proxy connection limit reached; retry shortly.\n",
        &[("Retry-After", "1")],
    );
    let _ = stream.shutdown(Shutdown::Both);
}

fn handle_connection(
    mut stream: TcpStream,
    engine: &EgressEngine,
    home: &NoctegisHome,
    block_secrets: bool,
    max_body_bytes: usize,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(CLIENT_READ_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_WRITE_TIMEOUT))?;

    let (head, extra) = match read_head(&mut stream)? {
        HeadRead::Complete { head, extra } => (head, extra),
        HeadRead::Eof => return Ok(()),
        HeadRead::TooLarge => {
            let _ = respond(
                &mut stream,
                "431 Request Header Fields Too Large",
                "Request headers exceed Noctegis's limit.\n",
                &[],
            );
            return Ok(());
        }
        HeadRead::Bad => {
            let _ = respond(
                &mut stream,
                "400 Bad Request",
                "Malformed request headers.\n",
                &[],
            );
            return Ok(());
        }
    };

    let request = match RequestHead::parse(&head) {
        Ok(request) => request,
        Err(message) => {
            let _ = respond(&mut stream, "400 Bad Request", &format!("{message}\n"), &[]);
            return Ok(());
        }
    };

    if request.method == "CONNECT" {
        handle_connect(stream, request, extra, engine, home)
    } else {
        handle_http(
            stream,
            request,
            extra,
            engine,
            home,
            block_secrets,
            max_body_bytes,
        )
    }
}

// ---------------------------------------------------------------------------
// Request parsing
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct RequestHead {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

impl RequestHead {
    fn parse(raw: &[u8]) -> std::result::Result<Self, &'static str> {
        if raw.is_empty() {
            return Err("empty request");
        }
        let text = std::str::from_utf8(raw).map_err(|_| "request headers are not valid UTF-8")?;
        let mut lines = text.split("\r\n");
        let first = lines.next().ok_or("missing request line")?;
        // Request-line = method SP request-target SP HTTP-version. Be strict
        // about single-space separators so ambiguous targets are not accepted.
        let parts: Vec<&str> = first.split(' ').collect();
        if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
            return Err("malformed request line");
        }

        let method = parts[0];
        if method.is_empty()
            || method.len() > 16
            || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        {
            return Err("unsupported HTTP method");
        }

        let target = parts[1];
        if target.is_empty()
            || target.len() > MAX_TARGET_BYTES
            || !target.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err("malformed request target");
        }

        let version = parts[2];
        if version != "HTTP/1.1" && version != "HTTP/1.0" {
            return Err("unsupported HTTP version");
        }

        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                return Err("unexpected empty header line");
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                return Err("obsolete header line folding is not supported");
            }
            let (name, value) = line.split_once(':').ok_or("malformed header line")?;
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty() || !name.bytes().all(is_header_name_char) {
                return Err("invalid header name");
            }
            let value = value.trim();
            if value.len() > 8192 || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                return Err("invalid header value");
            }
            headers.push((name, value.to_string()));
            if headers.len() > MAX_HEADERS {
                return Err("too many headers");
            }
        }

        if headers.iter().filter(|(name, _)| name == "host").count() > 1 {
            return Err("multiple Host headers");
        }

        Ok(Self {
            method: method.to_string(),
            target: target.to_string(),
            version: version.to_string(),
            headers,
        })
    }

    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// RFC 9110 §5.6.2 `tchar`: the complete set of characters allowed in an HTTP
/// field name. Anything else (including whitespace, separators, controls, and
/// non-ASCII bytes) is rejected by the parser.
fn is_header_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Parse a `Content-Length` value strictly as ASCII decimal digits.
///
/// `str::parse` would accept a leading `+` (`+5`), which other HTTP stacks
/// reject or interpret differently. Ambiguous framing must fail closed here
/// instead of being forwarded downstream (T-EG-05).
fn parse_content_length(value: &str) -> Option<usize> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<usize>().ok()
}

/// The only expectation this proxy understands (RFC 9110 §10.1.1).
enum Expectation {
    None,
    Continue,
}

/// Parse `Expect` header values. Only a single `100-continue` token is
/// accepted; anything else fails closed with `417 Expectation Failed`.
fn parse_expectation(request: &RequestHead) -> std::result::Result<Expectation, &'static str> {
    let values = request.header_values("expect");
    if values.is_empty() {
        return Ok(Expectation::None);
    }
    let tokens: Vec<&str> = values
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .collect();
    if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("100-continue") {
        Ok(Expectation::Continue)
    } else {
        Err("unsupported Expect header value")
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

enum HeadRead {
    Complete { head: Vec<u8>, extra: Vec<u8> },
    Eof,
    TooLarge,
    Bad,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn read_head(stream: &mut TcpStream) -> io::Result<HeadRead> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = find_header_end(&buf) {
            if end - 4 > MAX_HEADER_BYTES {
                return Ok(HeadRead::TooLarge);
            }
            return Ok(HeadRead::Complete {
                head: buf[..end - 4].to_vec(),
                extra: buf[end..].to_vec(),
            });
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Ok(HeadRead::TooLarge);
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(HeadRead::Eof);
            }
            return Ok(HeadRead::Bad);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

// ---------------------------------------------------------------------------
// CONNECT (HTTPS tunnel)
// ---------------------------------------------------------------------------

fn handle_connect(
    mut stream: TcpStream,
    request: RequestHead,
    extra: Vec<u8>,
    engine: &EgressEngine,
    home: &NoctegisHome,
) -> io::Result<()> {
    if !request.header_values("expect").is_empty() {
        let _ = respond(
            &mut stream,
            "417 Expectation Failed",
            "Expect is not supported for CONNECT requests.\n",
            &[],
        );
        return Ok(());
    }

    let (host, port) = match parse_authority(&request.target, Some(443)) {
        Ok(parsed) => parsed,
        Err(message) => {
            let _ = respond(
                &mut stream,
                "400 Bad Request",
                &format!("Invalid CONNECT target: {message}\n"),
                &[],
            );
            return Ok(());
        }
    };

    let decision = engine.evaluate(&host);
    let target = format_host_port(&decision.host, port);

    if !decision.allowed() {
        if !audit_or_fail(
            &mut stream,
            home,
            "CONNECT",
            &target,
            "deny",
            decision.reason,
        )? {
            return Ok(());
        }
        let _ = respond(
            &mut stream,
            "403 Forbidden",
            &format!(
                "Blocked by Noctegis egress policy: {} ({target})\n",
                decision.reason
            ),
            &[("X-Noctegis-Decision", "deny")],
        );
        return Ok(());
    }

    let upstream = match connect_host(&decision.host, port, UPSTREAM_CONNECT_TIMEOUT) {
        Ok(stream) => stream,
        Err(e) => {
            let _ = append_event(
                home,
                &AuditEvent::new(
                    "egress",
                    "proxy",
                    "CONNECT",
                    &target,
                    "error",
                    "upstream_unreachable",
                ),
            );
            let _ = respond(
                &mut stream,
                "502 Bad Gateway",
                &format!("Cannot connect to {target}: {e}\n"),
                &[],
            );
            return Ok(());
        }
    };

    if !audit_or_fail(
        &mut stream,
        home,
        "CONNECT",
        &target,
        "allow",
        decision.reason,
    )? {
        return Ok(());
    }

    stream.set_read_timeout(Some(TUNNEL_IDLE_TIMEOUT))?;
    stream.set_write_timeout(Some(TUNNEL_IDLE_TIMEOUT))?;
    upstream.set_read_timeout(Some(TUNNEL_IDLE_TIMEOUT))?;
    upstream.set_write_timeout(Some(TUNNEL_IDLE_TIMEOUT))?;

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Noctegis/0.1\r\n\r\n")?;
    stream.flush()?;
    relay(stream, upstream, &extra)
}

fn relay(client: TcpStream, upstream: TcpStream, extra: &[u8]) -> io::Result<()> {
    let mut client_read = client.try_clone()?;
    let mut client_write = client;
    let mut upstream_read = upstream.try_clone()?;
    let mut upstream_write = upstream;

    if !extra.is_empty() {
        upstream_write.write_all(extra)?;
    }

    let upload = thread::spawn(move || {
        let _ = io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(Shutdown::Write);
    });

    let _ = io::copy(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let _ = upload.join();
    Ok(())
}

// ---------------------------------------------------------------------------
// Plain HTTP
// ---------------------------------------------------------------------------

fn handle_http(
    mut stream: TcpStream,
    request: RequestHead,
    extra: Vec<u8>,
    engine: &EgressEngine,
    home: &NoctegisHome,
    block_secrets: bool,
    max_body_bytes: usize,
) -> io::Result<()> {
    // "//host/path" is ambiguous: some stacks treat it as an authority even in
    // origin-form. Refuse it outright instead of forwarding it (T-EG-05).
    if request.target.starts_with("//") {
        let _ = respond(
            &mut stream,
            "400 Bad Request",
            "Origin-form request targets must not start with \"//\".\n",
            &[],
        );
        return Ok(());
    }

    let lower_target = request.target.to_ascii_lowercase();
    let (host, port, origin_path) = if lower_target.starts_with("http://") {
        match parse_absolute_http(&request.target) {
            Ok((host, port, origin)) => (host, port, origin),
            Err(message) => {
                let _ = respond(
                    &mut stream,
                    "400 Bad Request",
                    &format!("Invalid request target: {message}\n"),
                    &[],
                );
                return Ok(());
            }
        }
    } else if lower_target.starts_with("https://") {
        let _ = respond(
            &mut stream,
            "400 Bad Request",
            "HTTPS requests must use the CONNECT method.\n",
            &[],
        );
        return Ok(());
    } else if request.target.starts_with('/') {
        let host_headers = request.header_values("host");
        if host_headers.len() != 1 {
            let _ = respond(
                &mut stream,
                "400 Bad Request",
                "Origin-form requests require exactly one Host header.\n",
                &[],
            );
            return Ok(());
        }
        match parse_authority(host_headers[0], Some(80)) {
            Ok((host, port)) => (host, port, request.target.clone()),
            Err(message) => {
                let _ = respond(
                    &mut stream,
                    "400 Bad Request",
                    &format!("Invalid Host header: {message}\n"),
                    &[],
                );
                return Ok(());
            }
        }
    } else {
        let _ = respond(
            &mut stream,
            "400 Bad Request",
            "Unsupported request target.\n",
            &[],
        );
        return Ok(());
    };

    // An absolute-form path that begins with "//" would be forwarded upstream
    // and could be re-interpreted as an authority there. Reject it too.
    if origin_path.starts_with("//") {
        let _ = respond(
            &mut stream,
            "400 Bad Request",
            "Request path must not start with \"//\".\n",
            &[],
        );
        return Ok(());
    }

    let decision = engine.evaluate(&host);
    let target = format_host_port(&decision.host, port);
    let action = request.method.clone();

    if !decision.allowed() {
        if !audit_or_fail(&mut stream, home, &action, &target, "deny", decision.reason)? {
            return Ok(());
        }
        let _ = respond(
            &mut stream,
            "403 Forbidden",
            &format!(
                "Blocked by Noctegis egress policy: {} ({target})\n",
                decision.reason
            ),
            &[("X-Noctegis-Decision", "deny")],
        );
        return Ok(());
    }

    // Request bodies must be fully inspectable. Unsupported transfer encodings
    // and oversized bodies fail closed rather than passing through unexamined.
    let content_lengths = request.header_values("content-length");
    if content_lengths.len() > 1 {
        let _ = respond(
            &mut stream,
            "400 Bad Request",
            "Multiple Content-Length headers are not allowed.\n",
            &[],
        );
        return Ok(());
    }
    if !request.header_values("transfer-encoding").is_empty() {
        if !audit_or_fail(
            &mut stream,
            home,
            &action,
            &target,
            "deny",
            "unsupported_transfer_encoding",
        )? {
            return Ok(());
        }
        let _ = respond(
            &mut stream,
            "501 Not Implemented",
            "Request bodies using Transfer-Encoding are not supported by Noctegis's proxy.\n",
            &[],
        );
        return Ok(());
    }

    let content_length: Option<usize> = match content_lengths.first() {
        Some(value) => match parse_content_length(value) {
            Some(n) if n <= max_body_bytes => Some(n),
            Some(_) => {
                if !audit_or_fail(
                    &mut stream,
                    home,
                    &action,
                    &target,
                    "deny",
                    "body_too_large",
                )? {
                    return Ok(());
                }
                let _ = respond(
                    &mut stream,
                    "413 Payload Too Large",
                    &format!(
                        "Request body exceeds the inspectable limit of {max_body_bytes} bytes.\n"
                    ),
                    &[("X-Noctegis-Decision", "deny")],
                );
                return Ok(());
            }
            None => {
                let _ = respond(
                    &mut stream,
                    "400 Bad Request",
                    "Invalid Content-Length header.\n",
                    &[],
                );
                return Ok(());
            }
        },
        None => None,
    };

    let expectation = match parse_expectation(&request) {
        Ok(expectation) => expectation,
        Err(message) => {
            if !audit_or_fail(
                &mut stream,
                home,
                &action,
                &target,
                "deny",
                "unsupported_expectation",
            )? {
                return Ok(());
            }
            let _ = respond(
                &mut stream,
                "417 Expectation Failed",
                &format!("{message}.\n"),
                &[("X-Noctegis-Decision", "deny")],
            );
            return Ok(());
        }
    };

    // Validate framing and policy before inviting the client to send the body,
    // so an oversized or denied request gets its final error without a stall.
    if matches!(expectation, Expectation::Continue) && request.version == "HTTP/1.1" {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        stream.flush()?;
    }

    let mut body = Vec::new();
    if let Some(length) = content_length {
        body.reserve(length);
        let from_extra = length.min(extra.len());
        body.extend_from_slice(&extra[..from_extra]);
        if body.len() < length {
            let mut rest = vec![0u8; length - body.len()];
            stream.read_exact(&mut rest)?;
            body.extend_from_slice(&rest);
        }
    }

    if block_secrets {
        let hits = scan_secrets(&build_scan_buffer(&request, &body));
        if !hits.is_empty() {
            let reason = format!("dlp_block:{}", hits.join(","));
            if !audit_or_fail(&mut stream, home, &action, &target, "deny", &reason)? {
                return Ok(());
            }
            let _ = respond(
                &mut stream,
                "403 Forbidden",
                &format!(
                    "Blocked by Noctegis DLP: outbound request contains {}\n",
                    hits.join(", ")
                ),
                &[("X-Noctegis-Decision", "deny")],
            );
            return Ok(());
        }
    }

    // Bytes beyond the declared body are ambiguous framing (and could be a
    // smuggling attempt); reject them rather than silently discarding them.
    if extra.len() > content_length.unwrap_or(0) {
        let _ = respond(
            &mut stream,
            "400 Bad Request",
            "Unexpected bytes after the request body.\n",
            &[],
        );
        return Ok(());
    }

    // Build the outbound request: origin-form request line, no hop-by-hop
    // headers, exactly one Host header derived from the evaluated authority,
    // and Connection: close so the response is delimited by EOF.
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(
        format!("{} {} {}\r\n", request.method, origin_path, request.version).as_bytes(),
    );
    for (name, value) in &request.headers {
        // `Expect` is consumed by the proxy; it is never forwarded upstream.
        if name == "host" || name == "expect" || is_hop_by_hop(name) {
            continue;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(
        format!("host: {}\r\n", host_header_for(&decision.host, port)).as_bytes(),
    );
    out.extend_from_slice(b"connection: close\r\n\r\n");
    out.extend_from_slice(&body);

    let mut upstream = match connect_host(&decision.host, port, UPSTREAM_CONNECT_TIMEOUT) {
        Ok(stream) => stream,
        Err(e) => {
            let _ = append_event(
                home,
                &AuditEvent::new(
                    "egress",
                    "proxy",
                    &action,
                    &target,
                    "error",
                    "upstream_unreachable",
                ),
            );
            let _ = respond(
                &mut stream,
                "502 Bad Gateway",
                &format!("Cannot connect to {target}: {e}\n"),
                &[],
            );
            return Ok(());
        }
    };

    if !audit_or_fail(
        &mut stream,
        home,
        &action,
        &target,
        "allow",
        decision.reason,
    )? {
        return Ok(());
    }

    upstream.set_read_timeout(Some(UPSTREAM_IO_TIMEOUT))?;
    upstream.set_write_timeout(Some(UPSTREAM_IO_TIMEOUT))?;
    upstream.write_all(&out)?;
    upstream.flush()?;

    io::copy(&mut upstream, &mut stream)?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn build_scan_buffer(request: &RequestHead, body: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(body.len() + 512);
    buf.extend_from_slice(
        format!(
            "{} {} {}\r\n",
            request.method, request.target, request.version
        )
        .as_bytes(),
    );
    for (name, value) in &request.headers {
        // Proxy credentials are consumed by the proxy and never forwarded.
        if name == "proxy-authorization" || name == "proxy-connection" {
            continue;
        }
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(b": ");
        buf.extend_from_slice(value.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"\r\n");
    buf.extend_from_slice(body);
    buf
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn audit_or_fail(
    stream: &mut TcpStream,
    home: &NoctegisHome,
    action: &str,
    target: &str,
    decision: &str,
    reason: &str,
) -> io::Result<bool> {
    let event = AuditEvent::new("egress", "proxy", action, target, decision, reason);
    if append_event(home, &event).is_ok() {
        Ok(true)
    } else {
        respond(
            stream,
            "503 Service Unavailable",
            "Audit log unavailable; request blocked (fail closed).\n",
            &[],
        )?;
        Ok(false)
    }
}

fn respond(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra_headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.push_str(body);
    stream.write_all(out.as_bytes())?;
    stream.flush()
}

fn format_host(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn format_host_port(host: &str, port: u16) -> String {
    format!("{}:{port}", format_host(host))
}

fn host_header_for(host: &str, port: u16) -> String {
    if port == 80 {
        format_host(host)
    } else {
        format_host_port(host, port)
    }
}

fn parse_authority(
    authority: &str,
    default_port: Option<u16>,
) -> std::result::Result<(String, u16), &'static str> {
    let authority = authority.trim();
    if authority.is_empty() {
        return Err("empty authority");
    }
    if authority
        .bytes()
        .any(|b| matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\'))
    {
        return Err("authority contains invalid characters");
    }

    let (host, port_part) = if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']').ok_or("unterminated IPv6 literal")?;
        if inside.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid IPv6 literal");
        }
        let port = if after.is_empty() {
            None
        } else if let Some(port) = after.strip_prefix(':') {
            Some(port)
        } else {
            return Err("unexpected characters after IPv6 literal");
        };
        (inside.to_string(), port)
    } else if authority.matches(':').count() > 1 {
        return Err("IPv6 literals must be enclosed in brackets");
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_string(), Some(port))
    } else {
        (authority.to_string(), None)
    };

    if host.is_empty() {
        return Err("empty host");
    }
    if host
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("host contains whitespace or control characters");
    }

    let port = match port_part {
        Some(port) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid port");
            }
            let port: u16 = port.parse().map_err(|_| "invalid port")?;
            if port == 0 {
                return Err("port must be non-zero");
            }
            port
        }
        None => default_port.ok_or("missing port")?,
    };

    Ok((host, port))
}

fn parse_absolute_http(target: &str) -> std::result::Result<(String, u16, String), &'static str> {
    let rest = &target["http://".len()..];
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let tail = &rest[end..];
    let (host, port) = parse_authority(authority, Some(80))?;
    let origin = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    Ok((host, port, origin))
}

fn connect_host(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let addrs = (host, port).to_socket_addrs()?;
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no addresses resolved");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = e,
        }
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_name_validation_accepts_exactly_rfc9110_tchar() {
        for &b in b"aZ0!#$%&'*+-.^_`|~0123456789" {
            assert!(is_header_name_char(b), "tchar {:?} rejected", b as char);
        }
        for b in [
            b':', b'/', b' ', b'\t', b'@', b'(', b')', b'[', b']', b'?', b'=', b'{', b'}', b'"',
            b'\\', b',', b';', b'<', b'>', b'\r', b'\n', 0x00, 0x7f, 0x80, 0xc3,
        ] {
            assert!(!is_header_name_char(b), "non-tchar {b:#04x} accepted");
        }
    }

    #[test]
    fn content_length_requires_canonical_digits() {
        assert_eq!(parse_content_length("0"), Some(0));
        assert_eq!(parse_content_length("5"), Some(5));
        assert_eq!(parse_content_length("0005"), Some(5));
        for bad in [
            "",
            "+5",
            "-1",
            "0x5",
            "5 ",
            " 5",
            "5,5",
            "5 5",
            "18446744073709551616",
        ] {
            assert_eq!(parse_content_length(bad), None, "{bad:?}");
        }
    }
}
