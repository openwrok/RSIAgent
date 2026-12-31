//! Integration tests for `rsia serve` maintenance-window 30-second graceful
//! shutdown (`plan2:RV-39`, `plan2:A0A-08`).

#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const AGENT_TOKEN: &str = "shutdown-test-agent-token-0123456789";

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-shutdown-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private scratch dir");
        Self(path.canonicalize().expect("canonicalize scratch dir"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn free_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);
    addr
}

fn spawn_serve(addr: SocketAddr, data: &Path, timeout_ms: Option<&str>) -> Child {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.args([
        "serve",
        "--bind",
        &addr.to_string(),
        "--data",
        data.to_str().unwrap(),
    ])
    .env("RSIA_HTTP_TOKEN", AGENT_TOKEN)
    .env_remove("RSIA_SHUTDOWN_TIMEOUT_MS")
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    if let Some(ms) = timeout_ms {
        cmd.env("RSIA_SHUTDOWN_TIMEOUT_MS", ms);
    }
    cmd.spawn().expect("spawn rsia serve")
}

fn wait_ready(child: &mut Child, addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("rsia serve exited before ready: {status}");
        }
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            if stream.write_all(req.as_bytes()).is_ok() {
                let mut buf = String::new();
                let _ = stream.read_to_string(&mut buf);
                if buf.starts_with("HTTP/1.1 200") {
                    return;
                }
            }
        }
        assert!(Instant::now() < deadline, "timed out waiting for {addr}");
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn wait_listener_closed(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "listener on {addr} kept accepting new connections after shutdown signal"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .args([signal, &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill {signal} {pid} failed");
}

fn wait_exit_bounded(mut child: Child, limit: Duration) -> (Option<i32>, String) {
    let deadline = Instant::now() + limit;
    loop {
        if child.try_wait().unwrap().is_some() {
            let out = child.wait_with_output().unwrap();
            return (
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            );
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            panic!(
                "rsia serve did not exit within {limit:?}; stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn read_http_head_and_body(stream: &mut TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut out = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if let Ok(text) = std::str::from_utf8(&out)
                    && text.contains("\r\n\r\n")
                    && (text.contains("}") || text.contains("Content-Length: 0"))
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn in_flight_request_completes_cleanly_while_new_connections_refused_and_healthz_is_503() {
    let scratch = Scratch::new("drain-ok");
    let data = scratch.0.join("rsia.sqlite3");
    let addr = free_addr();
    let mut child = spawn_serve(addr, &data, None);
    wait_ready(&mut child, addr);

    // Open connection A and start an in-flight POST (headers sent, body pending).
    // Using `prepare` ensures a real SQLite write completes during drain before
    // the clean store close checkpoints the WAL.
    let mut in_flight = TcpStream::connect(addr).unwrap();
    let body = br#"{"request_key":"drain-ok-1","goal":"verify clean drain"}"#;
    let headers = format!(
        "POST /v1/tools/prepare HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    in_flight.write_all(headers.as_bytes()).unwrap();
    in_flight.flush().unwrap();

    // Open connection B, confirm `/healthz` is 200 before shutdown, then start
    // an in-flight `GET /healthz` with `Transfer-Encoding: chunked` (headers
    // complete so hyper dispatches the request to Axum, while Axum awaits the
    // terminating `0\r\n\r\n` zero-byte chunk before invoking `healthz`).
    let mut health_probe = TcpStream::connect(addr).unwrap();
    let probe_before =
        format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: keep-alive\r\n\r\n");
    health_probe.write_all(probe_before.as_bytes()).unwrap();
    health_probe.flush().unwrap();
    let before_resp = read_http_head_and_body(&mut health_probe);
    assert!(
        before_resp.starts_with("HTTP/1.1 200"),
        "expected 200 before shutdown: {before_resp}"
    );
    let in_flight_probe = format!(
        "GET /healthz HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    health_probe.write_all(in_flight_probe.as_bytes()).unwrap();
    health_probe.flush().unwrap();
    // Allow hyper to accept the headers and hand the request to Axum before SIGTERM.
    std::thread::sleep(Duration::from_millis(50));

    // Send 1st SIGTERM: listener must stop accepting new connections immediately.
    send_signal(child.id(), "-TERM");
    wait_listener_closed(addr);

    // Finish the empty chunked body for `/healthz` during drain: must answer 503 shutting_down.
    health_probe.write_all(b"0\r\n\r\n").unwrap();
    health_probe.flush().unwrap();
    let during_resp = read_http_head_and_body(&mut health_probe);
    assert!(
        during_resp.starts_with("HTTP/1.1 503") && during_resp.contains("shutting_down"),
        "expected 503 shutting_down during drain: {during_resp}"
    );
    drop(health_probe);

    // Finish sending the in-flight request body; server must answer completely and exit 0.
    in_flight.write_all(body).unwrap();
    in_flight.flush().unwrap();
    let final_resp = read_http_head_and_body(&mut in_flight);
    assert!(
        final_resp.starts_with("HTTP/1.1 200"),
        "in-flight request should finish cleanly with 200: {final_resp}"
    );
    drop(in_flight);

    let (code, stderr) = wait_exit_bounded(child, Duration::from_secs(5));
    assert_eq!(code, Some(0), "expected clean exit 0; stderr={stderr}");
    let wal = PathBuf::from(format!("{}-wal", data.display()));
    let wal_len = fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        wal_len, 0,
        "clean graceful shutdown must leave no non-empty WAL"
    );
}

#[test]
fn stalled_in_flight_request_times_out_and_forces_exit_code_124() {
    let scratch = Scratch::new("drain-timeout");
    let data = scratch.0.join("rsia.sqlite3");
    let addr = free_addr();
    let mut child = spawn_serve(addr, &data, Some("400"));
    wait_ready(&mut child, addr);

    // Hold a partial HTTP request open forever.
    let mut stalled = TcpStream::connect(addr).unwrap();
    let headers = format!(
        "POST /v1/tools/inspect HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n"
    );
    stalled.write_all(headers.as_bytes()).unwrap();
    stalled.flush().unwrap();

    let started = Instant::now();
    send_signal(child.id(), "-TERM");
    let (code, stderr) = wait_exit_bounded(child, Duration::from_secs(5));
    let elapsed = started.elapsed();
    drop(stalled);

    assert_eq!(
        code,
        Some(124),
        "expected forced timeout exit code 124; stderr={stderr}"
    );
    assert!(
        elapsed >= Duration::from_millis(300) && elapsed < Duration::from_secs(4),
        "unexpected timeout duration {elapsed:?}; stderr={stderr}"
    );
    assert!(
        stderr.contains("timed out") && stderr.contains("124"),
        "expected timeout diagnostic in stderr: {stderr}"
    );
}

#[test]
fn second_signal_during_drain_forces_immediate_exit() {
    for (label, second_sig, expected_code) in [("term", "-TERM", 143), ("int", "-INT", 130)] {
        let scratch = Scratch::new(&format!("second-{label}"));
        let data = scratch.0.join("rsia.sqlite3");
        let addr = free_addr();
        // Default 30s timeout: second signal must stop far sooner than 30s.
        let mut child = spawn_serve(addr, &data, None);
        wait_ready(&mut child, addr);

        let mut stalled = TcpStream::connect(addr).unwrap();
        let headers = format!(
            "POST /v1/tools/inspect HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n"
        );
        stalled.write_all(headers.as_bytes()).unwrap();
        stalled.flush().unwrap();

        send_signal(child.id(), "-TERM");
        wait_listener_closed(addr);

        let started = Instant::now();
        send_signal(child.id(), second_sig);
        let (code, stderr) = wait_exit_bounded(child, Duration::from_secs(4));
        let elapsed = started.elapsed();
        drop(stalled);

        assert_eq!(
            code,
            Some(expected_code),
            "expected exit code {expected_code} on second {second_sig}; stderr={stderr}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "second signal did not exit immediately ({elapsed:?}); stderr={stderr}"
        );
    }
}

#[test]
fn invalid_shutdown_timeout_env_refuses_startup() {
    for bad in ["0", "50", "300001", "not-a-number", "-1"] {
        let scratch = Scratch::new("bad-timeout");
        let data = scratch.0.join("rsia.sqlite3");
        let addr = free_addr();
        let child = spawn_serve(addr, &data, Some(bad));
        let (code, stderr) = wait_exit_bounded(child, Duration::from_secs(5));
        assert_ne!(
            code,
            Some(0),
            "RSIA_SHUTDOWN_TIMEOUT_MS={bad} should be refused; stderr={stderr}"
        );
        assert!(
            !data.exists(),
            "invalid timeout must fail before opening DB"
        );
    }
}

#[test]
fn first_sigint_also_drains_cleanly_to_exit_0() {
    let scratch = Scratch::new("first-sigint");
    let data = scratch.0.join("rsia.sqlite3");
    let addr = free_addr();
    let mut child = spawn_serve(addr, &data, None);
    wait_ready(&mut child, addr);

    send_signal(child.id(), "-INT");
    let (code, stderr) = wait_exit_bounded(child, Duration::from_secs(5));
    assert_eq!(
        code,
        Some(0),
        "expected clean exit 0 on SIGINT; stderr={stderr}"
    );
    assert!(
        stderr.contains("SIGINT"),
        "expected SIGINT diagnostic in stderr: {stderr}"
    );
}
