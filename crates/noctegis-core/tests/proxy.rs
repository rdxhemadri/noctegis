use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use noctegis_core::audit::read_tail;
use noctegis_core::home::NoctegisHome;
use noctegis_core::policy::Policy;
use noctegis_core::proxy::ProxyServer;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempHome {
    home: NoctegisHome,
    root: PathBuf,
}

impl TempHome {
    fn new(policy: Option<Policy>) -> Self {
        let root = std::env::temp_dir().join(format!(
            "noctegis-proxy-test-{}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let home = NoctegisHome::from_root(&root);
        home.initialize(false).unwrap();
        if let Some(policy) = policy {
            fs::write(home.policy_path(), policy.to_pretty_json().unwrap()).unwrap();
        }
        Self { home, root }
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct RunningProxy {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RunningProxy {
    fn start(home: &NoctegisHome) -> Self {
        let policy = home.load_policy().unwrap();
        let server =
            ProxyServer::bind("127.0.0.1:0".parse().unwrap(), &policy, home.clone()).unwrap();
        let addr = server.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        let handle = thread::spawn(move || {
            server.serve(flag).unwrap();
        });
        Self {
            addr,
            shutdown,
            handle: Some(handle),
        }
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn send_raw(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    match stream.read_to_end(&mut response) {
        Ok(_) => {}
        // A rejected request may leave unread bytes in the socket buffer, so
        // the kernel can reset the connection after the error response.
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => panic!("failed to read proxy response: {e}"),
    }
    String::from_utf8_lossy(&response).into_owned()
}

fn spawn_http_upstream(body: &'static str) -> (SocketAddr, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let content_length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&buf).to_string());
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    });
    (addr, rx)
}

fn spawn_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 4];
            if stream.read_exact(&mut buf).is_ok() {
                let _ = stream.write_all(&buf);
                let _ = stream.flush();
            }
        }
    });
    addr
}

fn read_connect_header(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 4096 {
        let n = stream.read(&mut byte).unwrap();
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn allows_plain_http_and_rewrites_absolute_form() {
    let temp = TempHome::new(None);
    let (upstream, rx) = spawn_http_upstream("hello from upstream");
    let proxy = RunningProxy::start(&temp.home);

    let request = format!(
        "GET http://{upstream}/hello?x=1 HTTP/1.1\r\nHost: wrong.example\r\nProxy-Connection: keep-alive\r\nX-Test: yes\r\n\r\n"
    );
    let response = send_raw(proxy.addr, &request);
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("hello from upstream"), "{response}");

    let received = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    assert!(
        received.starts_with("GET /hello?x=1 HTTP/1.1\r\n"),
        "{received}"
    );
    let lower = received.to_ascii_lowercase();
    assert!(lower.contains(&format!("host: {upstream}")), "{received}");
    assert!(!lower.contains("wrong.example"), "{received}");
    assert!(!lower.contains("proxy-connection"), "{received}");
    assert!(lower.contains("x-test: yes"), "{received}");
    assert!(lower.contains("connection: close"), "{received}");

    let events = read_tail(&temp.home, 10).unwrap();
    let event = events
        .iter()
        .find(|e| e.kind == "egress" && e.target == upstream.to_string())
        .expect("egress audit event");
    assert_eq!(event.action, "GET");
    assert_eq!(event.decision, "allow");
    assert_eq!(event.reason, "default_allow");
}

#[test]
fn blocks_telemetry_hosts() {
    let temp = TempHome::new(None);
    let proxy = RunningProxy::start(&temp.home);

    let request = "GET http://www.google-analytics.com/collect?v=1 HTTP/1.1\r\nHost: www.google-analytics.com\r\n\r\n";
    let response = send_raw(proxy.addr, request);
    assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
    assert!(response.contains("telemetry_block"), "{response}");

    let events = read_tail(&temp.home, 10).unwrap();
    let event = events.last().expect("audit event");
    assert_eq!(event.kind, "egress");
    assert_eq!(event.action, "GET");
    assert_eq!(event.target, "www.google-analytics.com:80");
    assert_eq!(event.decision, "deny");
    assert_eq!(event.reason, "telemetry_block");
}

#[test]
fn blocks_secret_in_plain_http_body_and_never_logs_it() {
    let temp = TempHome::new(None);
    let proxy = RunningProxy::start(&temp.home);

    let fake_token = format!("ghp_{}", "A".repeat(36));
    let body = format!("token={fake_token}");
    let request = format!(
        "POST http://127.0.0.1:9/upload HTTP/1.1\r\nHost: 127.0.0.1:9\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let response = send_raw(proxy.addr, &request);
    assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
    assert!(response.contains("github-token"), "{response}");
    assert!(!response.contains(&fake_token), "secret leaked in response");

    let events = read_tail(&temp.home, 10).unwrap();
    let event = events.last().expect("audit event");
    assert_eq!(event.decision, "deny");
    assert_eq!(event.reason, "dlp_block:github-token");
    assert_eq!(event.target, "127.0.0.1:9");

    let audit_raw = fs::read_to_string(temp.home.audit_path()).unwrap();
    assert!(
        !audit_raw.contains(&fake_token) && !audit_raw.contains("ghp_AAAA"),
        "secret leaked into audit log"
    );
}

#[test]
fn blocks_secret_in_request_headers() {
    let temp = TempHome::new(None);
    let proxy = RunningProxy::start(&temp.home);

    let fake_key = format!("sk-proj-{}", "a".repeat(32));
    let request = format!(
        "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Api-Key: {fake_key}\r\n\r\n"
    );
    let response = send_raw(proxy.addr, &request);
    assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
    assert!(response.contains("openai-anthropic-key"), "{response}");
    assert!(!response.contains(&fake_key));

    let events = read_tail(&temp.home, 10).unwrap();
    let event = events.last().unwrap();
    assert_eq!(event.reason, "dlp_block:openai-anthropic-key");
    let audit_raw = fs::read_to_string(temp.home.audit_path()).unwrap();
    assert!(!audit_raw.contains(&fake_key));
}

#[test]
fn denies_connect_to_telemetry_host() {
    let temp = TempHome::new(None);
    let proxy = RunningProxy::start(&temp.home);

    let request = "CONNECT www.google-analytics.com:443 HTTP/1.1\r\nHost: www.google-analytics.com:443\r\n\r\n";
    let response = send_raw(proxy.addr, request);
    assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
    assert!(response.contains("telemetry_block"), "{response}");

    let events = read_tail(&temp.home, 10).unwrap();
    let event = events.last().unwrap();
    assert_eq!(event.action, "CONNECT");
    assert_eq!(event.target, "www.google-analytics.com:443");
    assert_eq!(event.decision, "deny");
    assert_eq!(event.reason, "telemetry_block");
}

#[test]
fn connect_tunnel_relays_bytes_when_allowed() {
    let temp = TempHome::new(None);
    let echo = spawn_echo_upstream();
    let proxy = RunningProxy::start(&temp.home);

    let mut stream = TcpStream::connect(proxy.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();

    let header = read_connect_header(&mut stream);
    assert!(
        header.starts_with("HTTP/1.1 200 Connection Established"),
        "{header}"
    );

    stream.write_all(b"ping").unwrap();
    stream.flush().unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"ping");
    drop(stream);

    let events = read_tail(&temp.home, 10).unwrap();
    let event = events
        .iter()
        .find(|e| e.action == "CONNECT" && e.target == echo.to_string())
        .expect("CONNECT audit event");
    assert_eq!(event.decision, "allow");
    assert_eq!(event.reason, "default_allow");
}

#[test]
fn rejects_transfer_encoding_bodies_and_audits_denial() {
    let temp = TempHome::new(None);
    let proxy = RunningProxy::start(&temp.home);

    let request = "POST http://127.0.0.1:9/upload HTTP/1.1\r\nHost: 127.0.0.1:9\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let response = send_raw(proxy.addr, request);
    assert!(
        response.starts_with("HTTP/1.1 501 Not Implemented"),
        "{response}"
    );

    let events = read_tail(&temp.home, 10).unwrap();
    let event = events.last().unwrap();
    assert_eq!(event.decision, "deny");
    assert_eq!(event.reason, "unsupported_transfer_encoding");
}

#[test]
fn rejects_oversized_plain_http_bodies() {
    let mut policy = Policy::default();
    policy.dlp.max_inspect_body_bytes = 1024;
    let temp = TempHome::new(Some(policy));
    let proxy = RunningProxy::start(&temp.home);

    let request = "POST http://127.0.0.1:9/upload HTTP/1.1\r\nHost: 127.0.0.1:9\r\nContent-Length: 2048\r\n\r\n";
    let response = send_raw(proxy.addr, request);
    assert!(
        response.starts_with("HTTP/1.1 413 Payload Too Large"),
        "{response}"
    );

    let events = read_tail(&temp.home, 10).unwrap();
    let event = events.last().unwrap();
    assert_eq!(event.decision, "deny");
    assert_eq!(event.reason, "body_too_large");
}

#[test]
fn rejects_malformed_requests_without_reaching_upstream() {
    let temp = TempHome::new(None);
    let proxy = RunningProxy::start(&temp.home);

    let response = send_raw(
        proxy.addr,
        "GET / HTTP/1.1\r\nHost: example.com\r\nNotAHeader\r\n\r\n",
    );
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request"),
        "{response}"
    );

    let response = send_raw(
        proxy.addr,
        "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
    );
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request"),
        "{response}"
    );
}

#[test]
fn rejects_noncanonical_content_length_without_reaching_upstream() {
    let temp = TempHome::new(None);
    let (upstream, rx) = spawn_http_upstream("should not be reached");
    let proxy = RunningProxy::start(&temp.home);

    for value in ["+5", "-1", "0x5", "5 5", "5,5", ""] {
        let request = format!(
            "POST http://{upstream}/upload HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: {value}\r\n\r\nhello"
        );
        let response = send_raw(proxy.addr, &request);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "Content-Length {value:?} produced: {response}"
        );
    }
    assert!(
        rx.try_recv().is_err(),
        "an ambiguous Content-Length request reached the upstream"
    );

    let response = send_raw(
        proxy.addr,
        &format!(
            "POST http://{upstream}/upload HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
        ),
    );
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request"),
        "duplicate Content-Length produced: {response}"
    );
    assert!(
        rx.try_recv().is_err(),
        "a duplicate Content-Length request reached the upstream"
    );
}

#[test]
fn answers_expect_100_continue_and_strips_expect_header() {
    let temp = TempHome::new(None);
    let (upstream, rx) = spawn_http_upstream("uploaded");
    let proxy = RunningProxy::start(&temp.home);

    let mut stream = TcpStream::connect(proxy.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let head = format!(
        "POST http://{upstream}/upload HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: 11\r\nExpect: 100-continue\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.flush().unwrap();

    let interim = read_connect_header(&mut stream);
    assert_eq!(interim, "HTTP/1.1 100 Continue\r\n\r\n");

    // Nothing may reach the upstream until the body has been sent and inspected.
    thread::sleep(Duration::from_millis(100));
    assert!(
        rx.try_recv().is_err(),
        "request was forwarded before the body was sent"
    );

    stream.write_all(b"hello world").unwrap();
    stream.flush().unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("uploaded"), "{response}");

    let received = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    assert!(
        received.starts_with("POST /upload HTTP/1.1\r\n"),
        "{received}"
    );
    assert!(received.ends_with("\r\n\r\nhello world"), "{received}");
    assert!(
        !received.to_ascii_lowercase().contains("expect"),
        "Expect header was forwarded upstream: {received}"
    );
}

#[test]
fn expect_100_continue_is_not_sent_to_http_1_0_clients() {
    let temp = TempHome::new(None);
    let (upstream, rx) = spawn_http_upstream("ok");
    let proxy = RunningProxy::start(&temp.home);

    let request = format!(
        "POST http://{upstream}/upload HTTP/1.0\r\nHost: {upstream}\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello"
    );
    let response = send_raw(proxy.addr, &request);
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(!response.contains("100 Continue"), "{response}");
    let received = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    assert!(received.ends_with("\r\n\r\nhello"), "{received}");
    assert!(
        !received.to_ascii_lowercase().contains("expect"),
        "{received}"
    );
}

#[test]
fn rejects_unsupported_expectation_without_reaching_upstream() {
    let temp = TempHome::new(None);
    let (upstream, rx) = spawn_http_upstream("should not be reached");
    let proxy = RunningProxy::start(&temp.home);

    for value in ["something-else", "100-continue, 100-continue", ""] {
        let request = format!(
            "POST http://{upstream}/upload HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: 5\r\nExpect: {value}\r\n\r\nhello"
        );
        let response = send_raw(proxy.addr, &request);
        assert!(
            response.starts_with("HTTP/1.1 417 Expectation Failed"),
            "Expect {value:?} produced: {response}"
        );
    }
    assert!(
        rx.try_recv().is_err(),
        "an unsupported Expect request reached the upstream"
    );

    let response = send_raw(
        proxy.addr,
        "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nExpect: 100-continue\r\n\r\n",
    );
    assert!(
        response.starts_with("HTTP/1.1 417 Expectation Failed"),
        "{response}"
    );

    let events = read_tail(&temp.home, 20).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.decision == "deny" && e.reason == "unsupported_expectation"),
        "{events:?}"
    );
}

#[test]
fn enforces_connection_cap_and_releases_slots() {
    let mut policy = Policy::default();
    policy.proxy.max_connections = 1;
    let temp = TempHome::new(Some(policy));
    let proxy = RunningProxy::start(&temp.home);

    // Hold the only slot open with a partial request so the handler is still
    // reading headers.
    let mut held = TcpStream::connect(proxy.addr).unwrap();
    held.set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    held.write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n")
        .unwrap();
    held.flush().unwrap();
    thread::sleep(Duration::from_millis(150));

    let response = send_raw(
        proxy.addr,
        "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(
        response.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{response}"
    );
    assert!(
        response.to_ascii_lowercase().contains("retry-after: 1"),
        "{response}"
    );

    // Closing the first connection frees the slot; the proxy must recover.
    drop(held);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let response = send_raw(
            proxy.addr,
            "CONNECT www.google-analytics.com:443 HTTP/1.1\r\nHost: www.google-analytics.com:443\r\n\r\n",
        );
        if response.starts_with("HTTP/1.1 403 Forbidden") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connection slot was not released; last response: {response}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn malformed_and_ambiguous_request_corpus_never_reaches_upstream() {
    let temp = TempHome::new(None);
    let (upstream, rx) = spawn_http_upstream("corpus upstream must not be reached");
    let proxy = RunningProxy::start(&temp.home);

    let origin = format!("http://{upstream}");
    let too_many_headers: String = (0..129).map(|i| format!("X-H{i}: v\r\n")).collect();
    let huge_header_value = "a".repeat(8200);
    let huge_header_block = "a".repeat(70_000);

    let cases: Vec<(&str, String, &str)> = vec![
        (
            "duplicate Host on absolute-form",
            format!("GET {origin}/ HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "duplicate Host on origin-form",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "missing Host on origin-form",
            "GET / HTTP/1.1\r\n\r\n".into(),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "obsolete line folding",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nX-Test: a\r\n b\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "header name with space",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nBad Header: x\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "header name with parentheses",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nX(Bad): x\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "header name with DEL",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nX-Bad\u{7f}: x\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "empty header name",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\n: value\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "header without colon",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nNotAHeader\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "control byte in header value",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nX-Test: bad\u{1}value\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "DEL in header value",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nX-Test: bad\u{7f}value\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "oversized header value",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nX-Test: {huge_header_value}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "too many headers",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\n{too_many_headers}\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "oversized header block",
            format!("GET / HTTP/1.1\r\nHost: {upstream}\r\nX-Big: {huge_header_block}\r\n\r\n"),
            "HTTP/1.1 431 Request Header Fields Too Large",
        ),
        (
            "double space in request line",
            format!("GET  {origin}/ HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "missing HTTP version",
            format!("GET {origin}/\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "space inside request target",
            format!("GET {origin}/a b HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "raw NUL in target",
            format!("GET {origin}/\u{0} HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "lowercase method",
            format!("get {origin}/ HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "unsupported HTTP version",
            format!("GET {origin}/ HTTP/2.0\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "origin-form path starting with //",
            format!("GET //evil.example/path HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "absolute-form path starting with //",
            format!("GET {origin}//evil/path HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "userinfo in absolute-form authority",
            format!("GET http://user@{upstream}/ HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "userinfo in Host header",
            format!("GET / HTTP/1.1\r\nHost: user@{upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "https in absolute-form",
            format!("GET https://{upstream}/ HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "unsupported scheme",
            format!("GET ftp://{upstream}/ HTTP/1.1\r\nHost: {upstream}\r\n\r\n"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "zero port",
            "GET http://127.0.0.1:0/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "out-of-range port",
            "GET http://127.0.0.1:70000/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "non-canonical Content-Length",
            format!(
                "POST {origin}/ HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: +5\r\n\r\nhello"
            ),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "negative Content-Length",
            format!(
                "POST {origin}/ HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: -1\r\n\r\nhello"
            ),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "duplicate Content-Length",
            format!(
                "POST {origin}/ HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
            ),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "Transfer-Encoding body",
            format!(
                "POST {origin}/ HTTP/1.1\r\nHost: {upstream}\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            ),
            "HTTP/1.1 501 Not Implemented",
        ),
        (
            "body without Content-Length",
            format!("POST {origin}/ HTTP/1.1\r\nHost: {upstream}\r\n\r\nhello"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            "surplus bytes after Content-Length body",
            format!(
                "POST {origin}/ HTTP/1.1\r\nHost: {upstream}\r\nContent-Length: 5\r\n\r\nhelloEXTRA"
            ),
            "HTTP/1.1 400 Bad Request",
        ),
    ];

    for (name, request, expected) in cases {
        let response = send_raw(proxy.addr, &request);
        assert!(
            response.starts_with(expected),
            "case {name:?}: expected {expected}, got {response:?}"
        );
    }

    assert!(
        rx.try_recv().is_err(),
        "a malformed or ambiguous request reached the upstream"
    );
}

#[test]
fn accepts_rfc9110_token_header_names() {
    let temp = TempHome::new(None);
    let (upstream, rx) = spawn_http_upstream("ok");
    let proxy = RunningProxy::start(&temp.home);

    let request = format!(
        "GET http://{upstream}/ HTTP/1.1\r\nHost: {upstream}\r\nX-Odd_Name!#$%&'*+.^_`|~: token-value\r\n\r\n"
    );
    let response = send_raw(proxy.addr, &request);
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    let received = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let lower = received.to_ascii_lowercase();
    assert!(
        lower.contains("x-odd_name!#$%&'*+.^_`|~: token-value"),
        "{received}"
    );
}
