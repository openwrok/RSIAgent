//! Integration tests for `rsia serve` maintenance-window 30-second graceful
//! shutdown (`plan2:RV-39`, `plan2:A0A-08`).

#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const AGENT_TOKEN: &str = "shutdown-test-agent-token-0123456789";
const ADMIN_TOKEN: &str = "shutdown-test-admin-token-0123456789";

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

struct ServeChild {
    child: Child,
    addr: SocketAddr,
    stderr_buf: Arc<std::sync::Mutex<String>>,
    stderr_reader: std::thread::JoinHandle<String>,
}

impl ServeChild {
    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }

    fn wait_stderr_contains(&mut self, needle: &str, limit: Duration) {
        let deadline = Instant::now() + limit;
        loop {
            if self.stderr_buf.lock().unwrap().contains(needle) {
                return;
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                let flush_deadline = Instant::now() + Duration::from_millis(200);
                while Instant::now() < flush_deadline {
                    if self.stderr_buf.lock().unwrap().contains(needle) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                let snapshot = self.stderr_buf.lock().unwrap().clone();
                panic!(
                    "rsia serve exited ({status}) before emitting {needle:?}; stderr={snapshot}"
                );
            }
            if Instant::now() >= deadline {
                let snapshot = self.stderr_buf.lock().unwrap().clone();
                panic!("timed out waiting {limit:?} for stderr {needle:?}; stderr={snapshot}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn kill_and_wait(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = self.stderr_reader.join();
    }

    fn wait_exit_bounded(mut self, limit: Duration) -> (Option<i32>, String) {
        let deadline = Instant::now() + limit;
        let status = loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                let stderr = self.stderr_reader.join().unwrap_or_default();
                panic!("rsia serve did not exit within {limit:?}; stderr={stderr}");
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        let stderr = self.stderr_reader.join().unwrap_or_default();
        (status.code(), stderr)
    }
}

fn spawn_serve_cmd_ready(mut cmd: Command) -> ServeChild {
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn rsia serve");
    let stderr_pipe = child.stderr.take().expect("child stderr");
    let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let stderr_buf = Arc::new(std::sync::Mutex::new(String::new()));
    let stderr_buf_writer = Arc::clone(&stderr_buf);
    let stderr_reader = std::thread::spawn(move || {
        let mut collected = String::new();
        let mut reader = BufReader::new(stderr_pipe);
        let mut line = String::new();
        let mut sent = false;
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if !sent
                        && let Some(rest) = line.trim().strip_prefix("rsia http listening on ")
                        && let Ok(parsed) = rest.parse::<SocketAddr>()
                    {
                        let _ = addr_tx.send(parsed);
                        sent = true;
                    }
                    stderr_buf_writer.lock().unwrap().push_str(&line);
                    collected.push_str(&line);
                }
                Err(_) => break,
            }
        }
        collected
    });

    let deadline = Instant::now() + Duration::from_secs(15);
    let addr = loop {
        if let Ok(addr) = addr_rx.recv_timeout(Duration::from_millis(25)) {
            break addr;
        }
        if let Some(status) = child.try_wait().unwrap() {
            let stderr = stderr_reader.join().unwrap_or_default();
            panic!("rsia serve exited before listening: {status}; stderr={stderr}");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let stderr = stderr_reader.join().unwrap_or_default();
            panic!("timed out waiting for rsia serve listening line; stderr={stderr}");
        }
    };

    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let stderr = stderr_reader.join().unwrap_or_default();
            panic!("rsia serve exited before /healthz 200: {status}; stderr={stderr}");
        }
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            if stream.write_all(req.as_bytes()).is_ok() {
                let mut buf = String::new();
                let _ = stream.read_to_string(&mut buf);
                if buf.starts_with("HTTP/1.1 200") {
                    return ServeChild {
                        child,
                        addr,
                        stderr_buf,
                        stderr_reader,
                    };
                }
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let stderr = stderr_reader.join().unwrap_or_default();
            panic!("timed out waiting for /healthz 200 on {addr}; stderr={stderr}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn read_http_100_continue(stream: &mut TcpStream) -> Result<(), String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(format!(
                    "connection closed before HTTP/1.1 100 Continue: {:?}",
                    String::from_utf8_lossy(&head)
                ));
            }
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
                if head.len() > 4096 {
                    return Err(format!(
                        "oversized interim response waiting for 100 Continue: {:?}",
                        String::from_utf8_lossy(&head)
                    ));
                }
            }
            Err(err) => {
                return Err(format!(
                    "read error waiting for HTTP/1.1 100 Continue ({err}): {:?}",
                    String::from_utf8_lossy(&head)
                ));
            }
        }
    }
    let text = String::from_utf8_lossy(&head);
    if !text.starts_with("HTTP/1.1 100") {
        return Err(format!("expected HTTP/1.1 100 Continue, got: {text:?}"));
    }
    Ok(())
}

fn wait_http_100_continue(stream: &mut TcpStream) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout for 100 Continue");
    read_http_100_continue(stream).expect("must receive HTTP/1.1 100 Continue before SIGTERM");
}

fn spawn_serve_ready(data: &Path, timeout_ms: Option<&str>, with_admin: bool) -> ServeChild {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--data",
        data.to_str().unwrap(),
    ])
    .env("RSIA_HTTP_TOKEN", AGENT_TOKEN)
    .env_remove("RSIA_SHUTDOWN_TIMEOUT_MS");
    if with_admin {
        cmd.env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN);
    } else {
        cmd.env_remove("RSIA_ADMIN_TOKEN");
    }
    if let Some(ms) = timeout_ms {
        cmd.env("RSIA_SHUTDOWN_TIMEOUT_MS", ms);
    }
    spawn_serve_cmd_ready(cmd)
}

fn spawn_serve_raw(data: &Path, timeout_ms: Option<&str>) -> Child {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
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
    let child = spawn_serve_ready(&data, None, false);
    let addr = child.addr();

    // Open connection A and start an in-flight POST (headers sent, body pending).
    // `Expect: 100-continue` guarantees hyper has accepted the connection and
    // Axum has started reading the request body before SIGTERM is sent.
    let mut in_flight = TcpStream::connect(addr).unwrap();
    let body = br#"{"request_key":"drain-ok-1","goal":"verify clean drain"}"#;
    let headers = format!(
        "POST /v1/tools/prepare HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
        body.len()
    );
    in_flight.write_all(headers.as_bytes()).unwrap();
    in_flight.flush().unwrap();
    wait_http_100_continue(&mut in_flight);

    // Open connection B, confirm `/healthz` is 200 before shutdown, then start
    // an in-flight `GET /healthz` with `Transfer-Encoding: chunked` and
    // `Expect: 100-continue` (reading `HTTP/1.1 100 Continue` proves Axum's
    // `Bytes` body extractor is already awaiting the terminating `0\r\n\r\n`
    // chunk before SIGTERM is sent).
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
        "GET /healthz HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
    );
    health_probe.write_all(in_flight_probe.as_bytes()).unwrap();
    health_probe.flush().unwrap();
    wait_http_100_continue(&mut health_probe);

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

    let (code, stderr) = child.wait_exit_bounded(Duration::from_secs(5));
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
    let child = spawn_serve_ready(&data, Some("400"), false);
    let addr = child.addr();

    // Hold a partial HTTP request open forever. Wait for `HTTP/1.1 100 Continue`
    // so the request is guaranteed in-flight inside Axum before SIGTERM is sent.
    let mut stalled = TcpStream::connect(addr).unwrap();
    let headers = format!(
        "POST /v1/tools/inspect HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 64\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
    );
    stalled.write_all(headers.as_bytes()).unwrap();
    stalled.flush().unwrap();
    wait_http_100_continue(&mut stalled);

    let started = Instant::now();
    send_signal(child.id(), "-TERM");
    let (code, stderr) = child.wait_exit_bounded(Duration::from_secs(5));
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
        // Default 30s timeout: second signal must stop far sooner than 30s.
        let child = spawn_serve_ready(&data, None, false);
        let addr = child.addr();

        // Wait for `HTTP/1.1 100 Continue` so hyper has accepted the socket and
        // Axum has started reading the request body before SIGTERM is delivered.
        let mut stalled = TcpStream::connect(addr).unwrap();
        let headers = format!(
            "POST /v1/tools/inspect HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 64\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
        );
        stalled.write_all(headers.as_bytes()).unwrap();
        stalled.flush().unwrap();
        wait_http_100_continue(&mut stalled);

        send_signal(child.id(), "-TERM");
        wait_listener_closed(addr);

        let started = Instant::now();
        send_signal(child.id(), second_sig);
        let (code, stderr) = child.wait_exit_bounded(Duration::from_secs(4));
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
        let child = spawn_serve_raw(&data, Some(bad));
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
    let child = spawn_serve_ready(&data, None, false);

    send_signal(child.id(), "-INT");
    let (code, stderr) = child.wait_exit_bounded(Duration::from_secs(5));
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

fn send_prepare_write_with_timeout(
    addr: SocketAddr,
    request_key: &str,
    goal: &str,
    read_timeout: Duration,
    on_flushed: Option<&AtomicBool>,
) -> Result<String, String> {
    let body = serde_json::json!({
        "request_key": request_key,
        "goal": goal,
    })
    .to_string();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("connect: {e}"))?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_read_timeout(Some(read_timeout));
    if let Some(flag) = on_flushed {
        let headers = format!(
            "POST /v1/tools/prepare HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(headers.as_bytes())
            .map_err(|e| format!("write headers: {e}"))?;
        stream.flush().map_err(|e| format!("flush headers: {e}"))?;
        read_http_100_continue(&mut stream)?;
        stream
            .write_all(body.as_bytes())
            .map_err(|e| format!("write body: {e}"))?;
        stream.flush().map_err(|e| format!("flush body: {e}"))?;
        flag.store(true, Ordering::SeqCst);
    } else {
        let req = format!(
            "POST /v1/tools/prepare HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("write: {e}"))?;
        stream.flush().map_err(|e| format!("flush: {e}"))?;
    }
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
    let resp = String::from_utf8_lossy(&out).into_owned();
    if resp.starts_with("HTTP/1.1 200") {
        Ok(resp)
    } else {
        Err(resp)
    }
}

fn send_prepare_write(addr: SocketAddr, request_key: &str, goal: &str) -> Result<String, String> {
    send_prepare_write_with_timeout(addr, request_key, goal, Duration::from_secs(3), None)
}

fn parse_http_json_body(resp: &str) -> serde_json::Value {
    let (_, body) = resp
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("missing HTTP body separator in response: {resp}"));
    serde_json::from_str(body.trim())
        .unwrap_or_else(|e| panic!("invalid JSON body in HTTP response ({e}): {body}"))
}

fn probe_inspect_timed_out(addr: SocketAddr, read_timeout: Duration) -> bool {
    let body = br#"{"kind":"run","id":"nonexistent-lock-probe"}"#;
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) else {
        return false;
    };
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let _ = stream.set_read_timeout(Some(read_timeout));
    let req = format!(
        "POST /v1/tools/inspect HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    if stream.write_all(req.as_bytes()).is_err()
        || stream.write_all(body).is_err()
        || stream.flush().is_err()
    {
        return false;
    }
    let mut buf = [0u8; 64];
    matches!(
        stream.read(&mut buf),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            )
    )
}

fn healthz_is_200(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(200)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }
    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    buf.starts_with("HTTP/1.1 200")
}

/// Hold an external SQLite `BEGIN IMMEDIATE` write lock on `data` in a
/// background runtime thread until `release_tx` is triggered or dropped.
fn hold_external_sqlite_write_lock(
    data: &Path,
) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let data = data.to_path_buf();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            use evo_storage::sqlx::{
                Connection as _, Executor as _, SqliteConnection,
                sqlite::{SqliteConnectOptions, SqliteJournalMode},
            };
            let mut conn = SqliteConnection::connect_with(
                &SqliteConnectOptions::new()
                    .filename(&data)
                    .journal_mode(SqliteJournalMode::Wal)
                    .busy_timeout(Duration::from_secs(5)),
            )
            .await
            .expect("open external sqlite write-lock connection");
            conn.execute("BEGIN IMMEDIATE")
                .await
                .expect("acquire external BEGIN IMMEDIATE write lock");
            let _ = ready_tx.send(());
            let _ = release_rx.recv();
            let _ = conn.execute("ROLLBACK").await;
            let _ = conn.close().await;
        });
    });
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("external sqlite write lock must be acquired");
    (release_tx, handle)
}

fn ensure_pool_lock_blob(data: &Path) -> String {
    let bytes = vec![b'a'; 320 * 1024];
    let digest = evo_core::hash(&bytes);
    let ns_hash = evo_core::hash(b"default");
    let blobs_root = data.parent().expect("data parent").join("blobs");
    let ns_dir = blobs_root.join(&ns_hash);
    for dir in [&blobs_root, &ns_dir] {
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            let _ = builder.create(dir);
        }
    }
    let blob_path = ns_dir.join(&digest);
    if !blob_path.exists() {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&blob_path).expect("create pool-lock blob");
        f.write_all(&bytes).expect("write pool-lock blob");
        f.flush().expect("flush pool-lock blob");
    }
    digest
}

fn query_management_job_state(data: &Path, job_id: &str) -> Option<String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        use evo_storage::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new().filename(data).read_only(true),
        )
        .await
        .expect("open sqlite read-only for job state");
        let state: Option<String> = evo_storage::sqlx::query_scalar(
            "SELECT json_extract(body, '$.state') FROM objects WHERE namespace = 'default' AND kind = 'job' AND id = ?1",
        )
        .bind(job_id)
        .fetch_optional(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        state
    })
}

fn wait_management_job_terminal(data: &Path, job_id: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(state) = query_management_job_state(data, job_id)
            && state != "queued"
            && state != "running"
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!(
        "management job {job_id} did not reach terminal state within {timeout:?}; state={:?}",
        query_management_job_state(data, job_id)
    );
}

/// Deterministically stall `rsia serve`'s sole SQLite `max_connections(1)` pool
/// connection inside SQLite's 5s `busy_timeout` against an external
/// `BEGIN IMMEDIATE` write lock.
///
/// `Store::session()` opens `BEGIN DEFERRED` (where read-to-write upgrade under
/// WAL returns `SQLITE_BUSY` immediately without waiting for `busy_timeout`),
/// whereas `Store::registered_blob_write_session()` (used by `import.register`
/// after reading blobs outside SQLite) executes `BEGIN IMMEDIATE`, which waits
/// the full 5s `busy_timeout` while holding both the sole `PoolConnection` and
/// `Store::blob_lock`.
fn lock_serve_sqlite_pool_via_external_begin_immediate(
    addr: SocketAddr,
    data: &Path,
) -> (
    std::sync::mpsc::Sender<()>,
    std::thread::JoinHandle<()>,
    String,
) {
    let blob_digest = ensure_pool_lock_blob(data);
    let sources: Vec<serde_json::Value> = (0..200_u32)
        .map(|i| {
            serde_json::json!({
                "source_id": format!("src-{i:03}"),
                "blob_digest": blob_digest,
                "reader": "rsia_trace_v1",
            })
        })
        .collect();
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    for attempt in 0..3_u32 {
        let req_body = serde_json::json!({
            "schema_version": "rsia.management.import_register.v1",
            "request_key": format!("pool-lock-{unique}-{attempt}"),
            "sources": sources,
        })
        .to_string();
        let mut stream = TcpStream::connect(addr).expect("connect for import.register");
        let req = format!(
            "POST /v1/manage/import.register HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
            req_body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let resp = read_http_head_and_body(&mut stream);
        drop(stream);
        assert!(
            resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.1 202"),
            "expected 200/202 for import.register: {resp}"
        );
        let resp_json = parse_http_json_body(&resp);
        let job_id = resp_json["id"]
            .as_str()
            .expect("import.register response must include job id")
            .to_owned();

        // Wait until `claim_or_close` has committed `state == "running"` so
        // `run_import_register` is reading/hashing blobs outside SQLite.
        let claim_deadline = Instant::now() + Duration::from_secs(5);
        let mut running = false;
        while Instant::now() < claim_deadline {
            match query_management_job_state(data, &job_id).as_deref() {
                Some("running") => {
                    running = true;
                    break;
                }
                Some("queued") | None => std::thread::sleep(Duration::from_millis(1)),
                Some(_) => break,
            }
        }
        if !running {
            continue;
        }

        // Acquire external BEGIN IMMEDIATE before `run_import_register` enters
        // `registered_blob_write_session()` (`BEGIN IMMEDIATE`).
        let (release_lock, lock_thread) = hold_external_sqlite_write_lock(data);
        if query_management_job_state(data, &job_id).as_deref() != Some("running") {
            let _ = release_lock.send(());
            lock_thread.join().expect("join external lock thread");
            continue;
        }

        // While `prepare_management_registration` is still reading blobs,
        // read-only `inspect` returns 200 OK immediately (`false`). Once
        // `run_import_register` enters `BEGIN IMMEDIATE`, it checks out the
        // sole `PoolConnection` and `inspect` times out (`true`).
        let pool_deadline = Instant::now() + Duration::from_secs(4);
        let mut pool_blocked = false;
        while Instant::now() < pool_deadline {
            if probe_inspect_timed_out(addr, Duration::from_millis(80)) {
                pool_blocked = true;
                break;
            }
            if query_management_job_state(data, &job_id).as_deref() != Some("running") {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if pool_blocked {
            assert!(
                healthz_is_200(addr),
                "rsia serve HTTP loop must still answer /healthz 200 while SQLite write is blocked"
            );
            return (release_lock, lock_thread, job_id);
        }

        let _ = release_lock.send(());
        lock_thread.join().expect("join external lock thread");
    }

    panic!("failed to stall rsia serve SQLite pool on external BEGIN IMMEDIATE after 3 attempts");
}

/// Start a real `POST /v1/tools/prepare` request against `addr` after
/// `lock_serve_sqlite_pool_via_external_begin_immediate` has blocked `rsia serve`'s
/// sole SQLite pool connection, and assert the request has entered `rsia serve`
/// and remains genuinely in-flight waiting on the store lock.
fn start_prepare_blocked_on_sqlite_lock(
    addr: SocketAddr,
    request_key: &str,
    goal: &str,
) -> (
    Arc<AtomicBool>,
    std::thread::JoinHandle<Result<String, String>>,
) {
    let flushed = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));
    let flushed_bg = Arc::clone(&flushed);
    let finished_bg = Arc::clone(&finished);
    let key = request_key.to_owned();
    let goal = goal.to_owned();
    let handle = std::thread::spawn(move || {
        let res = send_prepare_write_with_timeout(
            addr,
            &key,
            &goal,
            Duration::from_secs(10),
            Some(&flushed_bg),
        );
        finished_bg.store(true, Ordering::SeqCst);
        res
    });

    let flush_deadline = Instant::now() + Duration::from_secs(3);
    while !flushed.load(Ordering::SeqCst) && Instant::now() < flush_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        flushed.load(Ordering::SeqCst),
        "in-flight prepare request must finish HTTP 100-continue handshake and write request bytes"
    );
    assert!(
        healthz_is_200(addr),
        "rsia serve HTTP loop must still answer /healthz 200 while prepare is blocked on SQLite lock"
    );
    assert!(
        !finished.load(Ordering::SeqCst),
        "in-flight prepare must still be waiting inside rsia serve on the SQLite write lock"
    );
    (finished, handle)
}

#[test]
fn forced_exit_paths_still_close_store_and_checkpoint_wal() {
    // Regression guard: both forced-exit paths (124 drain timeout and 143 second SIGTERM)
    // must still run bounded `mounted_store.close()` before exiting so uncheckpointed WAL
    // frames from prior writes are flushed and `-wal`/`-shm` are cleaned up.
    for (label, timeout_ms, send_second_sig, expected_code) in [
        ("timeout-124", Some("350"), false, 124),
        ("second-sigterm-143", None, true, 143),
    ] {
        let scratch = Scratch::new(&format!("forced-close-{label}"));
        let data = scratch.0.join("rsia.sqlite3");
        let wal = PathBuf::from(format!("{}-wal", data.display()));
        let shm = PathBuf::from(format!("{}-shm", data.display()));
        let child = spawn_serve_ready(&data, timeout_ms, false);
        let addr = child.addr();

        // Execute a real SQLite write and prove the WAL is non-empty while serve is open.
        send_prepare_write(addr, &format!("wal-dirty-{label}"), "populate wal")
            .expect("baseline prepare write must succeed");
        let wal_len_during = fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
        assert!(
            wal_len_during > 0,
            "{label}: expected non-empty WAL after write before forced exit"
        );

        // Hold an unparsed partial request open so HTTP drain cannot finish cleanly.
        // Wait for `HTTP/1.1 100 Continue` so hyper has accepted the socket and
        // Axum has started reading the request body before SIGTERM is delivered.
        let mut stalled = TcpStream::connect(addr).unwrap();
        let headers = format!(
            "POST /v1/tools/inspect HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 64\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
        );
        stalled.write_all(headers.as_bytes()).unwrap();
        stalled.flush().unwrap();
        wait_http_100_continue(&mut stalled);

        send_signal(child.id(), "-TERM");
        wait_listener_closed(addr);
        if send_second_sig {
            send_signal(child.id(), "-TERM");
        }
        let (code, stderr) = child.wait_exit_bounded(Duration::from_secs(6));
        drop(stalled);

        assert_eq!(
            code,
            Some(expected_code),
            "{label}: unexpected exit code; stderr={stderr}"
        );
        let wal_len_after = fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
        assert_eq!(
            wal_len_after, 0,
            "{label}: forced-exit store close must checkpoint/clear WAL (was {wal_len_during} bytes)"
        );
        assert!(
            !shm.exists(),
            "{label}: forced-exit store close must remove -shm sidecar"
        );
    }
}

#[test]
fn forced_exit_during_active_writes_recovers_cleanly_on_restart_without_partial_records() {
    let scratch = Scratch::new("mid-write-restart");
    let data = scratch.0.join("rsia.sqlite3");
    let wal = PathBuf::from(format!("{}-wal", data.display()));
    let mut child1 = spawn_serve_ready(&data, None, true);
    let addr1 = child1.addr();

    // 1. Commit three baseline writes before forced exit.
    let mut committed_keys: Vec<String> = Vec::new();
    for i in 0..3 {
        let key = format!("baseline-write-{i}");
        send_prepare_write(addr1, &key, "committed baseline write")
            .expect("baseline write must succeed");
        committed_keys.push(key);
    }

    // 1b. Control proof: hold `rsia serve`'s sole SQLite pool connection via an
    // external `BEGIN IMMEDIATE` write lock, start a real `service.prepare`,
    // verify it stays blocked inside `rsia serve`, and prove releasing the
    // external lock lets that exact request complete with HTTP 200.
    {
        let (ctrl_release, ctrl_lock_thread, ctrl_job_id) =
            lock_serve_sqlite_pool_via_external_begin_immediate(addr1, &data);
        let (ctrl_finished, ctrl_writer) = start_prepare_blocked_on_sqlite_lock(
            addr1,
            "unblocked-control-prepare",
            "proves service.prepare genuinely blocks on locked store",
        );
        // Fixed 80ms hold is required to prove a negative property: the blocked
        // control `service.prepare` stays unfinished while external `BEGIN IMMEDIATE`
        // holds the SQLite write lock before `ctrl_release` unblocks it.
        std::thread::sleep(Duration::from_millis(80));
        assert!(
            !ctrl_finished.load(Ordering::SeqCst),
            "control service.prepare must stay stalled while external BEGIN IMMEDIATE is held"
        );
        let _ = ctrl_release.send(());
        ctrl_lock_thread.join().expect("join control lock thread");
        let ctrl_resp = ctrl_writer
            .join()
            .expect("join control prepare thread")
            .expect("control service.prepare must complete HTTP 200 once external lock releases");
        assert!(
            ctrl_resp.starts_with("HTTP/1.1 200"),
            "expected HTTP 200 for unblocked control prepare: {ctrl_resp}"
        );
        committed_keys.push("unblocked-control-prepare".into());
        wait_management_job_terminal(&data, &ctrl_job_id, Duration::from_secs(5));
    }

    // 2. Hold `rsia serve`'s SQLite pool on external `BEGIN IMMEDIATE` again so
    // a real `service.prepare` request enters `rsia serve` and is genuinely
    // stalled in-flight at the moment forced shutdown occurs.
    let (release_lock, lock_thread, _stalled_job_id) =
        lock_serve_sqlite_pool_via_external_begin_immediate(addr1, &data);

    let stalled_key = "stalled-inflight-prepare";
    let stalled_goal = "blocked on sqlite write lock";
    let (stalled_finished, stalled_writer) =
        start_prepare_blocked_on_sqlite_lock(addr1, stalled_key, stalled_goal);

    // Also hold a half-written prepare request body open to verify it never persists.
    // Wait for `HTTP/1.1 100 Continue` before writing the partial body so the
    // request is guaranteed in-flight inside Axum before SIGTERM is sent.
    let mut half_stream = TcpStream::connect(addr1).unwrap();
    let half_body = br#"{"request_key":"half-written-req","goal":"truncated mid-json"#;
    let half_headers = format!(
        "POST /v1/tools/prepare HTTP/1.1\r\nHost: {addr1}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 160\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
    );
    half_stream.write_all(half_headers.as_bytes()).unwrap();
    half_stream.flush().unwrap();
    wait_http_100_continue(&mut half_stream);
    half_stream.write_all(half_body).unwrap();
    half_stream.flush().unwrap();

    // 3. Send 1st SIGTERM and prove the stalled write keeps HTTP drain open.
    send_signal(child1.id(), "-TERM");
    wait_listener_closed(addr1);
    child1.wait_stderr_contains("rsia http shutdown requested", Duration::from_secs(5));
    // Fixed 100ms hold after shutdown begins is required to prove a negative
    // property: rsia serve remains parked in HTTP drain rather than exiting 0
    // while `service.prepare` is blocked on the SQLite write lock.
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        child1.try_wait().unwrap().is_none(),
        "rsia serve must still be draining while in-flight prepare is blocked on SQLite write lock"
    );
    assert!(
        !stalled_finished.load(Ordering::SeqCst),
        "stalled prepare must still be in-flight inside rsia serve at forced exit"
    );

    // Force-stop mid-write with 2nd SIGTERM (exit 143) while external write lock is still held.
    send_signal(child1.id(), "-TERM");
    let (code1, stderr1) = child1.wait_exit_bounded(Duration::from_secs(6));
    let stalled_result = stalled_writer.join().expect("join stalled prepare thread");
    drop(half_stream);

    assert_eq!(
        code1,
        Some(143),
        "expected forced exit 143 on second SIGTERM; stderr={stderr1}"
    );
    assert!(
        stalled_result.is_err(),
        "stalled in-flight prepare must not report HTTP 200 across forced exit: {stalled_result:?}"
    );
    assert!(
        stderr1.contains("store close timed out after 2000ms"),
        "forced exit while SQLite write lock is held must hit 2s store-close bound; stderr={stderr1}"
    );

    // Verify forced exit left uncheckpointed WAL on disk, inspect pre-restart
    // DB state read-only, and keep that read-only handle open while releasing
    // the external writer lock so SQLite does not auto-checkpoint WAL before
    // `child2` starts up directly on the uncheckpointed WAL.
    assert!(
        fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0,
        "forced exit hitting 2s store-close bound must leave uncheckpointed WAL on disk"
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pre_restart_ro_conn = rt.block_on(async {
        use evo_storage::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&data)
                .read_only(true),
        )
        .await
        .expect("open pre-restart sqlite read-only");
        let pre_keys: Vec<String> = evo_storage::sqlx::query_scalar(
            "SELECT request_key FROM idempotency WHERE operation = 'service.prepare'",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(
            pre_keys.len(),
            4,
            "only the 4 acknowledged writes (3 baseline + 1 unblocked control) may exist before retry: {pre_keys:?}"
        );
        assert!(
            !pre_keys.iter().any(|k| k == stalled_key),
            "interrupted stalled write must not be persisted before retry"
        );
        conn
    });

    let _ = release_lock.send(());
    lock_thread.join().expect("join external lock thread");
    assert!(
        fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0,
        "uncheckpointed WAL must remain present for restarted rsia serve to recover"
    );

    // 4. Restart `rsia serve` directly on the uncheckpointed WAL and retry the
    // interrupted write with the exact same idempotency key.
    let child2 = spawn_serve_ready(&data, None, true);
    let addr2 = child2.addr();
    rt.block_on(async {
        use evo_storage::sqlx::Connection as _;
        pre_restart_ro_conn.close().await.unwrap();
    });

    let retry_resp = send_prepare_write(addr2, stalled_key, stalled_goal)
        .expect("retrying interrupted prepare with same idempotency key must succeed");
    let retry_json = parse_http_json_body(&retry_resp);
    let retried_run_id = retry_json["run"]["id"]
        .as_str()
        .expect("retried prepare response must include run.id")
        .to_owned();
    committed_keys.push(stalled_key.into());

    // Confirm a second replay of the same key returns the exact same single run.
    let replay_resp = send_prepare_write(addr2, stalled_key, stalled_goal)
        .expect("replaying retried prepare with same idempotency key must succeed");
    let replay_json = parse_http_json_body(&replay_resp);
    assert_eq!(
        replay_json["run"]["id"].as_str(),
        Some(retried_run_id.as_str()),
        "same-key replay must return the exact same run id"
    );

    send_prepare_write(
        addr2,
        "post-restart-write",
        "verify writable after recovery",
    )
    .expect("write after restart must succeed");
    committed_keys.push("post-restart-write".into());

    // Stop restarted server cleanly so WAL checkpoints to 0 bytes.
    send_signal(child2.id(), "-TERM");
    let (code2, stderr2) = child2.wait_exit_bounded(Duration::from_secs(5));
    assert_eq!(
        code2,
        Some(0),
        "restarted server must drain cleanly to exit 0; stderr={stderr2}"
    );
    assert_eq!(fs::metadata(&wal).map(|m| m.len()).unwrap_or(0), 0);

    // 5. Inspect SQLite read-only: integrity OK, all JSON valid, forward AND
    // reverse (snapshot -> run) 1-to-1 correspondence, and exactly one run for
    // the retried idempotency key.
    rt.block_on(async {
        use evo_storage::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};

        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&data)
                .read_only(true),
        )
        .await
        .expect("open recovered sqlite read-only");

        let integrity: String = evo_storage::sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(integrity, "ok", "database integrity_check must pass");

        let fk_violations: Vec<(String, i64, String, i64)> =
            evo_storage::sqlx::query_as("PRAGMA foreign_key_check")
                .fetch_all(&mut conn)
                .await
                .unwrap();
        assert!(
            fk_violations.is_empty(),
            "unexpected foreign key violations: {fk_violations:?}"
        );

        let object_rows: Vec<(String, String, String)> =
            evo_storage::sqlx::query_as("SELECT kind, id, body FROM objects")
                .fetch_all(&mut conn)
                .await
                .unwrap();
        let mut run_ids = std::collections::BTreeSet::new();
        let mut snapshot_to_run = std::collections::BTreeMap::new();
        for (kind, id, body) in &object_rows {
            let parsed: serde_json::Value = serde_json::from_str(body)
                .unwrap_or_else(|e| panic!("corrupt object JSON for {kind}/{id}: {e}"));
            assert_eq!(parsed["id"].as_str(), Some(id.as_str()));
            if kind == "artifact" && id.starts_with("run-snapshot-") {
                let snap_run_id = parsed["run_id"]
                    .as_str()
                    .unwrap_or_else(|| panic!("snapshot {id} missing run_id: {parsed}"))
                    .to_owned();
                snapshot_to_run.insert(id.clone(), snap_run_id);
            } else if kind == "artifact" && id.starts_with("run-") {
                assert!(
                    parsed["snapshot_id"].is_string() && parsed["goal"].is_string(),
                    "run object {id} missing required fields: {parsed}"
                );
                run_ids.insert(id.clone());
            }
        }

        let idemp_rows: Vec<(String, String, String)> = evo_storage::sqlx::query_as(
            "SELECT request_key, subject_id, response FROM idempotency WHERE operation = 'service.prepare'",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(
            idemp_rows.len(),
            committed_keys.len(),
            "expected exact {} persisted prepare records (including 1 for retried key), found {}",
            committed_keys.len(),
            idemp_rows.len()
        );
        let mut stored_keys = std::collections::BTreeSet::new();
        let mut idemp_run_ids = std::collections::BTreeSet::new();
        let mut retried_matches = 0usize;
        for (request_key, subject_id, response) in &idemp_rows {
            let parsed: serde_json::Value = serde_json::from_str(response)
                .unwrap_or_else(|e| panic!("corrupt idempotency JSON for {request_key}: {e}"));
            assert_eq!(parsed["run"]["id"].as_str(), Some(subject_id.as_str()));
            assert_ne!(
                request_key, "half-written-req",
                "truncated half-written request must never persist"
            );
            if request_key == stalled_key {
                assert_eq!(subject_id, &retried_run_id);
                retried_matches += 1;
            }
            stored_keys.insert(request_key.clone());
            idemp_run_ids.insert(subject_id.clone());
        }
        assert_eq!(
            retried_matches, 1,
            "retried stalled idempotency key must map to exactly one run"
        );

        let audit_rows: Vec<String> =
            evo_storage::sqlx::query_scalar("SELECT payload FROM audit")
                .fetch_all(&mut conn)
                .await
                .unwrap();
        assert!(!audit_rows.is_empty());
        for payload in &audit_rows {
            let parsed: serde_json::Value = serde_json::from_str(payload)
                .expect("every audit row payload must be valid JSON");
            assert!(
                !parsed.to_string().contains("half-written-req"),
                "truncated request must not leak into audit"
            );
        }

        // Forward atomicity check (run <-> idempotency, run -> snapshot).
        assert_eq!(
            run_ids, idemp_run_ids,
            "every persisted prepare must have both run object and idempotency row"
        );
        for (kind, id, body) in &object_rows {
            if kind == "artifact" && run_ids.contains(id) {
                let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                let snap = parsed["snapshot_id"].as_str().unwrap();
                assert!(
                    snapshot_to_run.contains_key(snap),
                    "persisted run {id} references missing snapshot {snap}"
                );
            }
        }
        // Reverse check (snapshot -> run): every committed snapshot belongs to a persisted run.
        assert_eq!(
            snapshot_to_run.len(),
            run_ids.len(),
            "reverse snapshot->run check: unexpected orphan snapshot count (snapshots={snapshot_to_run:?}, runs={run_ids:?})"
        );
        for (snap_id, snap_run_id) in &snapshot_to_run {
            assert!(
                run_ids.contains(snap_run_id),
                "reverse snapshot->run check: snapshot {snap_id} references missing run {snap_run_id}"
            );
        }
        for key in &committed_keys {
            assert!(
                stored_keys.contains(key),
                "acknowledged write {key:?} missing after forced-exit restart"
            );
        }

        conn.close().await.unwrap();
    });
}

#[test]
fn retry_with_same_key_adopts_committed_snapshot_while_unretried_snapshot_remains_unreferenced() {
    // `service.prepare` commits `run-snapshot-*` in a first transaction before
    // committing `run-*` + `idempotency` in a second transaction. Verify that
    // if a forced stop falls between those two commits:
    // 1. Retrying with the same idempotency key and inputs adopts the committed
    //    snapshot and succeeds with exactly one run (no duplicate snapshot/run).
    // 2. An unretried snapshot remains unreferenced (documented known limit)
    //    without affecting startup, integrity, or retries.
    let scratch = Scratch::new("mid-prepare-snapshot");
    let data = scratch.0.join("rsia.sqlite3");

    // Bootstrap the DB via one clean `rsia serve` lifecycle so the HTTP
    // structural surface and migrations match production startup identically.
    let child1 = spawn_serve_ready(&data, None, false);
    send_signal(child1.id(), "-TERM");
    let (code1, stderr1) = child1.wait_exit_bounded(Duration::from_secs(5));
    assert_eq!(code1, Some(0), "bootstrap serve exit 0; stderr={stderr1}");

    let retried_key = "mid-prepare-retried";
    let retried_goal = "retry adopts pre-committed snapshot";
    let abandoned_key = "mid-prepare-abandoned";
    let abandoned_goal = "never retried after mid-prepare stop";

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (retried_run_id, retried_snap_id, abandoned_snap_id) = rt.block_on(async {
        use evo_core::contract::{CapabilityLevel, HostCapabilities, SystemSnapshot};
        use evo_core::prepare_contract::CompleteHostPrepareConfig;
        use evo_core::{Context, Role, hash};
        use evo_engine::release_store::{CompletePrepareRunRequest, ReleaseStore};
        use evo_engine::service::HostPrepareConfig;
        use evo_storage::Store;
        use std::collections::BTreeSet;

        let store = Store::open(&data).await.expect("open bootstrapped store");
        let host_ctx = Context::new("default", "reference-host-gateway", Role::Host).unwrap();
        let base_cfg = HostPrepareConfig {
            profile_id: "default".into(),
            system_snapshot: SystemSnapshot {
                schema_version: "rsia.system_snapshot.v2".into(),
                profile_id: "default".into(),
                host_id: "rsia-http-structural-gateway".into(),
                host_version: "1.0.0".into(),
                model_id: "disabled".into(),
                tools: vec![],
                mandatory_context_digest: hash(b"reference-host-mandatory-context-v1"),
            },
            host_surface_id: "rsia-http-structural-surface-v3".into(),
            host_capabilities: HostCapabilities {
                available: ["fs_read".into()].into_iter().collect::<BTreeSet<_>>(),
                granted: ["fs_read".into()].into_iter().collect::<BTreeSet<_>>(),
            },
            evolution_enabled: true,
            capability_level: CapabilityLevel::ToolOnly,
        };
        let complete_cfg = CompleteHostPrepareConfig::from_producer(
            &base_cfg,
            evo_http::typed_route_tool_source().expect("http tool source"),
        )
        .expect("build complete http prepare config");

        let make_run_id = |key: &str| {
            let digest = hash(format!("default\0http-agent\0prepare.v3\0{key}").as_bytes());
            format!("run-{}", &digest[..24])
        };

        let retried_run_id = make_run_id(retried_key);
        let retried_snap = ReleaseStore::prepare_complete_run(
            &host_ctx,
            &store,
            CompletePrepareRunRequest {
                run_id: retried_run_id.clone(),
                profile_id: complete_cfg.profile_id.clone(),
                system_snapshot: complete_cfg.system_snapshot.clone(),
                host_surface_id: complete_cfg.host_surface_id.clone(),
                host_capabilities: complete_cfg.host_capabilities.clone(),
                task_input_digest: hash(retried_goal.as_bytes()),
                evolution_enabled: complete_cfg.evolution_enabled,
                capability_level: complete_cfg.capability_level,
            },
        )
        .await
        .expect("commit first-tx snapshot for retried key");

        let abandoned_run_id = make_run_id(abandoned_key);
        let abandoned_snap = ReleaseStore::prepare_complete_run(
            &host_ctx,
            &store,
            CompletePrepareRunRequest {
                run_id: abandoned_run_id,
                profile_id: complete_cfg.profile_id.clone(),
                system_snapshot: complete_cfg.system_snapshot.clone(),
                host_surface_id: complete_cfg.host_surface_id.clone(),
                host_capabilities: complete_cfg.host_capabilities.clone(),
                task_input_digest: hash(abandoned_goal.as_bytes()),
                evolution_enabled: complete_cfg.evolution_enabled,
                capability_level: complete_cfg.capability_level,
            },
        )
        .await
        .expect("commit first-tx snapshot for abandoned key");

        store.close().await;
        (
            retried_run_id,
            retried_snap.id.clone(),
            abandoned_snap.id.clone(),
        )
    });

    // Reverse check BEFORE restart: both snapshots exist without any run or idempotency row.
    rt.block_on(async {
        use evo_storage::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&data)
                .read_only(true),
        )
        .await
        .unwrap();
        let snaps: Vec<String> = evo_storage::sqlx::query_scalar(
            "SELECT id FROM objects WHERE kind = 'artifact' AND id LIKE 'run-snapshot-%'",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        let runs: Vec<String> = evo_storage::sqlx::query_scalar(
            "SELECT id FROM objects WHERE kind = 'artifact' AND id LIKE 'run-%' AND id NOT LIKE 'run-snapshot-%'",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(snaps.len(), 2, "expected 2 pre-committed snapshots: {snaps:?}");
        assert!(runs.is_empty(), "expected 0 runs before retry: {runs:?}");
        conn.close().await.unwrap();
    });

    // Start `rsia serve` and retry `retried_key` with the exact same idempotency key and goal.
    let child2 = spawn_serve_ready(&data, None, false);
    let addr2 = child2.addr();

    let retry_resp = send_prepare_write(addr2, retried_key, retried_goal)
        .expect("same-key retry must adopt pre-committed snapshot and succeed");
    let retry_json = parse_http_json_body(&retry_resp);
    assert_eq!(
        retry_json["run"]["id"].as_str(),
        Some(retried_run_id.as_str()),
        "same-key retry must produce the exact run id bound to the pre-committed snapshot"
    );
    assert_eq!(
        retry_json["run"]["snapshot_id"].as_str(),
        Some(retried_snap_id.as_str()),
        "same-key retry must reuse the pre-committed snapshot without creating a duplicate"
    );

    send_signal(child2.id(), "-TERM");
    let (code2, stderr2) = child2.wait_exit_bounded(Duration::from_secs(5));
    assert_eq!(code2, Some(0), "clean exit 0 after retry; stderr={stderr2}");

    // Reverse check (snapshot -> run) AFTER retry: retried snapshot is bound
    // 1-to-1 to its single run, while abandoned snapshot remains unreferenced.
    rt.block_on(async {
        use evo_storage::sqlx::{Connection as _, SqliteConnection, sqlite::SqliteConnectOptions};
        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new().filename(&data).read_only(true),
        )
        .await
        .unwrap();
        let integrity: String = evo_storage::sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(integrity, "ok");

        let rows: Vec<(String, String)> = evo_storage::sqlx::query_as(
            "SELECT id, body FROM objects WHERE kind = 'artifact' AND id LIKE 'run-%'",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        let mut runs = std::collections::BTreeSet::new();
        let mut orphans = std::collections::BTreeSet::new();
        let mut snap_to_run = std::collections::BTreeMap::new();
        for (id, body) in &rows {
            let v: serde_json::Value = serde_json::from_str(body).unwrap();
            if id.starts_with("run-snapshot-") {
                snap_to_run.insert(id.clone(), v["run_id"].as_str().unwrap().to_owned());
            } else {
                runs.insert(id.clone());
            }
        }
        for (snap_id, run_id) in &snap_to_run {
            if !runs.contains(run_id) {
                orphans.insert(snap_id.clone());
            }
        }
        assert_eq!(
            runs,
            std::collections::BTreeSet::from([retried_run_id.clone()]),
            "exactly one run must exist for the retried key"
        );
        assert_eq!(
            snap_to_run.len(),
            2,
            "no duplicate snapshots may be created on same-key retry"
        );
        assert_eq!(
            orphans,
            std::collections::BTreeSet::from([abandoned_snap_id.clone()]),
            "only the unretried pre-committed snapshot may remain unreferenced"
        );
        conn.close().await.unwrap();
    });
}

#[test]
fn process_registers_shutdown_signals_before_tcp_bind() {
    // Process-level guard against binding the HTTP TCP listener before
    // installing SIGTERM/SIGINT handlers at the `Command::Serve` callsite.
    //
    // We boot `rsia serve` against an already-occupied TCP port while a
    // recovered 64 MiB `import.register` job holds `Store::blob_lock` across
    // `finalize_serve_shutdown(Err(bind_err), mounted_store.close(), ...)`,
    // creating a ~140ms park window inside `mounted_store.close()` after
    // `TcpListener::bind` fails with EADDRINUSE:
    // - Correct order (`register_signals_then_bind`): SIGTERM handler is
    //   already installed before `bind` fails, so SIGTERM delivered during
    //   `mounted_store.close()` is caught and the process exits cleanly with
    //   code 1 and `failed to bind`.
    // - Mutated order (`bind` before `register`): `bind` returns Err before
    //   `ShutdownSignals::register()` ever runs, leaving SIGTERM at SIG_DFL,
    //   so SIGTERM kills the process with signal 15 (`status.signal() == Some(15)`).
    use std::os::unix::fs::OpenOptionsExt as _;

    let scratch = Scratch::new("sig-before-bind-proc");

    let write_private_file = |path: &Path, bytes: &[u8]| {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut f = opts.open(path).expect("open private file");
        f.write_all(bytes).expect("write private file");
        f.flush().expect("flush private file");
    };
    let mkdir_private = |path: &Path| {
        if !path.exists() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(path)
                .expect("create private dir");
        }
    };

    let tok_file = scratch.0.join("agent.tok");
    write_private_file(&tok_file, AGENT_TOKEN.as_bytes());
    let id_file = scratch.0.join("identities.json");
    let id_doc = serde_json::json!({
        "schema": "rsia.identities.v1",
        "namespace": "default",
        "identities": [{
            "role": "agent",
            "actor": "agent-live",
            "token_file": tok_file.to_str().unwrap(),
            "host_class": "test-host",
            "ingress": "http",
        }]
    })
    .to_string();
    write_private_file(&id_file, id_doc.as_bytes());

    let multi_cmd = |bind: &str, db: &Path| -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
        cmd.args(["serve", "--bind", bind, "--data", db.to_str().unwrap()])
            .env("RSIA_AGENT_IDENTITIES_FILE", &id_file)
            .env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN)
            .env_remove("RSIA_HTTP_TOKEN")
            .env_remove("RSIA_SHUTDOWN_TIMEOUT_MS");
        cmd
    };
    let spawn_multi = |addr: SocketAddr, db: &Path| -> Child {
        let mut cmd = multi_cmd(&addr.to_string(), db);
        cmd.stdout(Stdio::null()).stderr(Stdio::piped());
        cmd.spawn().expect("spawn multi-identity rsia serve")
    };
    let spawn_multi_ready =
        |db: &Path| -> ServeChild { spawn_serve_cmd_ready(multi_cmd("127.0.0.1:0", db)) };

    // Prepare seed directory with a single 64 MiB regular blob and a real
    // `queued` (generation=0) `import.register` job persisted in SQLite.
    let ns_hash = evo_core::hash(b"default");
    let blob_bytes = vec![b'a'; 64 * 1024 * 1024];
    let blob_digest = evo_core::hash(&blob_bytes);
    let seed_dir = scratch.0.join("seed");
    let seed_db = seed_dir.join("rsia.sqlite3");
    let mut seeded = false;
    for attempt in 0..3_u32 {
        let _ = fs::remove_dir_all(&seed_dir);
        mkdir_private(&seed_dir);
        let blobs_root = seed_dir.join("blobs");
        let ns_dir = blobs_root.join(&ns_hash);
        mkdir_private(&blobs_root);
        mkdir_private(&ns_dir);
        write_private_file(&ns_dir.join(&blob_digest), &blob_bytes);

        let seed_child = spawn_multi_ready(&seed_db);
        let seed_addr = seed_child.addr();

        let req_body = serde_json::json!({
            "schema_version": "rsia.management.import_register.v1",
            "request_key": format!("queued-import-64m-{attempt}"),
            "sources": [{
                "source_id": "src-000",
                "blob_digest": blob_digest,
                "reader": "rsia_trace_v1",
            }],
        })
        .to_string();
        let mut stream = TcpStream::connect(seed_addr).expect("connect to seed serve");
        let req = format!(
            "POST /v1/manage/import.register HTTP/1.1\r\nHost: {seed_addr}\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
            req_body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let resp = read_http_head_and_body(&mut stream);
        drop(stream);
        seed_child.kill_and_wait();
        assert!(
            resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.1 202"),
            "expected 200/202 for seed import.register: {resp}"
        );
        let job_id = parse_http_json_body(&resp)["id"]
            .as_str()
            .expect("seed job id")
            .to_owned();
        if query_management_job_state(&seed_db, &job_id).as_deref() == Some("queued") {
            seeded = true;
            break;
        }
    }
    assert!(
        seeded,
        "failed to persist a queued import.register job in seed database"
    );

    let copy_seed_into = |dst_dir: &Path| {
        let _ = fs::remove_dir_all(dst_dir);
        mkdir_private(dst_dir);
        let dst_blobs = dst_dir.join("blobs");
        let dst_ns = dst_blobs.join(&ns_hash);
        mkdir_private(&dst_blobs);
        mkdir_private(&dst_ns);
        for entry in fs::read_dir(&seed_dir).expect("read seed dir") {
            let entry = entry.expect("seed dir entry");
            let name = entry.file_name();
            if name == ".rsia.lock" || !entry.file_type().expect("file type").is_file() {
                continue;
            }
            fs::copy(entry.path(), dst_dir.join(name)).expect("copy seed db file");
        }
        let dst_blob = dst_ns.join(&blob_digest);
        fs::copy(
            seed_dir.join("blobs").join(&ns_hash).join(&blob_digest),
            &dst_blob,
        )
        .expect("copy seed 64 MiB blob");
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dst_blob, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 copied blob");
    };

    // Hold an occupied port so `TcpListener::bind(occupied_addr)` fails with EADDRINUSE.
    let occupied = TcpListener::bind("127.0.0.1:0").expect("bind occupied probe port");
    let occupied_addr = occupied.local_addr().expect("occupied local_addr");

    // 1. Wait deterministically for `rsia shutdown signals registered` on stderr
    // before delivering SIGTERM across 3 occupied-port trials.
    // - Correct order (`register` before `bind`): `rsia shutdown signals registered`
    //   is emitted first, SIGTERM is caught cleanly, and bind failure exits with
    //   code 1 (`failed to bind`).
    // - Mutated order (`bind` before `register`): bind fails and exits BEFORE
    //   emitting `rsia shutdown signals registered`, failing the test immediately.
    let run_occupied_trial = |trial_dir: &Path| -> (bool, std::process::ExitStatus, String) {
        copy_seed_into(trial_dir);
        let trial_db = trial_dir.join("rsia.sqlite3");
        let mut child = spawn_multi(occupied_addr, &trial_db);
        let pid = child.id();
        let stderr_pipe = child.stderr.take().expect("child stderr");
        let (reg_tx, reg_rx) = std::sync::mpsc::channel::<()>();
        let stderr_reader = std::thread::spawn(move || {
            let mut collected = String::new();
            let mut reader = BufReader::new(stderr_pipe);
            let mut line = String::new();
            let mut notified = false;
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if !notified && line.trim() == "rsia shutdown signals registered" {
                            let _ = reg_tx.send(());
                            notified = true;
                        }
                        collected.push_str(&line);
                    }
                    Err(_) => break,
                }
            }
            collected
        });

        let saw_registered = reg_rx.recv_timeout(Duration::from_secs(10)).is_ok();
        if saw_registered && child.try_wait().unwrap().is_none() {
            let kill_status = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status()
                .expect("run kill -TERM");
            if !kill_status.success() {
                assert!(
                    child.try_wait().unwrap().is_some(),
                    "kill -TERM {pid} failed while child was still alive"
                );
            }
        }

        let wait_deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() >= wait_deadline {
                let _ = child.kill();
                break child.wait().unwrap();
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let stderr = stderr_reader.join().unwrap_or_default();
        let _ = fs::remove_dir_all(trial_dir);
        (saw_registered, status, stderr)
    };

    for trial in 0..3_u32 {
        let trial_dir = scratch.0.join(format!("trial-{trial}"));
        let (saw_registered, status, stderr) = run_occupied_trial(&trial_dir);
        assert!(
            saw_registered,
            "trial {trial}: rsia serve exited before emitting 'rsia shutdown signals registered' (TcpListener::bind ran before ShutdownSignals::register); status={status:?}; stderr={stderr}"
        );
        assert_eq!(
            status.signal(),
            None,
            "trial {trial}: SIGTERM killed rsia serve with default disposition after registration line; status={status:?}; stderr={stderr}"
        );
        assert_eq!(
            status.code(),
            Some(1),
            "trial {trial}: expected clean exit code 1 after catching SIGTERM on bind failure; status={status:?}; stderr={stderr}"
        );
        assert!(
            stderr.contains("failed to bind"),
            "trial {trial}: expected failed-to-bind diagnostic after catching SIGTERM; stderr={stderr}"
        );
    }
    drop(occupied);

    // 3. Also verify normal startup on a free port still exits 0 gracefully on SIGTERM.
    let normal_dir = scratch.0.join("normal");
    mkdir_private(&normal_dir);
    let normal_db = normal_dir.join("rsia.sqlite3");
    let normal_child = spawn_multi_ready(&normal_db);
    send_signal(normal_child.id(), "-TERM");
    let (normal_code, normal_stderr) = normal_child.wait_exit_bounded(Duration::from_secs(5));
    assert_eq!(
        normal_code,
        Some(0),
        "normal startup must drain cleanly to exit 0 on SIGTERM; stderr={normal_stderr}"
    );
    assert!(
        normal_stderr.contains("rsia http shutdown requested (SIGTERM)"),
        "normal startup must log graceful SIGTERM shutdown; stderr={normal_stderr}"
    );
}

#[test]
fn second_signal_during_post_drain_store_close_forces_immediate_exit() {
    // Process-level guard against disconnecting `recv_second_signal` at the
    // `finalize_serve_shutdown` callsite in `Command::Serve`.
    for (label, second_sig, expected_code) in [("term", "-TERM", 143), ("int", "-INT", 130)] {
        let scratch = Scratch::new(&format!("sig-during-close-{label}"));
        let data = scratch.0.join("rsia.sqlite3");
        let mut child = spawn_serve_ready(&data, Some("150"), true);
        let addr = child.addr();

        let (release_lock, lock_thread, _job_id) =
            lock_serve_sqlite_pool_via_external_begin_immediate(addr, &data);
        let (_finished, writer_thread) = start_prepare_blocked_on_sqlite_lock(
            addr,
            &format!("close-sig-{label}"),
            "stall store close after drain timeout",
        );

        // 1st SIGTERM: 150ms HTTP drain times out -> logs timeout line and enters
        // `finalize_serve_shutdown` `close_store_bounded(..., FORCED_STORE_CLOSE_TIMEOUT=2s)`
        // while SQLite worker is still blocked in 5s busy_timeout.
        send_signal(child.id(), "-TERM");
        wait_listener_closed(addr);
        child.wait_stderr_contains(
            "rsia http shutdown timed out after 150ms; forcing exit",
            Duration::from_secs(5),
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "{label}: rsia serve must still be inside post-drain store close"
        );

        let started = Instant::now();
        send_signal(child.id(), second_sig);
        let (code, stderr) = child.wait_exit_bounded(Duration::from_secs(4));
        let elapsed = started.elapsed();

        let _ = release_lock.send(());
        lock_thread.join().expect("join external lock thread");
        let _ = writer_thread.join();

        assert_eq!(
            code,
            Some(expected_code),
            "{label}: second {second_sig} during store close must exit {expected_code} (not 124); stderr={stderr}"
        );
        assert!(
            elapsed < Duration::from_millis(1200),
            "{label}: second {second_sig} during store close must interrupt immediately ({elapsed:?}); stderr={stderr}"
        );
        assert!(
            stderr.contains("during store close; forcing immediate exit"),
            "{label}: expected store-close second-signal diagnostic; stderr={stderr}"
        );
    }
}

#[test]
fn post_drain_and_forced_store_close_timeouts_bound_stalled_close() {
    // Subcase 1: Process-level guard for `FORCED_STORE_CLOSE_TIMEOUT` (2s) at
    // `finalize_serve_shutdown` callsite (`ServeExit::DrainTimedOut`).
    {
        let scratch = Scratch::new("forced-close-2s-bound");
        let data = scratch.0.join("rsia.sqlite3");
        let child = spawn_serve_ready(&data, Some("150"), true);
        let addr = child.addr();

        let (release_lock, lock_thread, _job_id) =
            lock_serve_sqlite_pool_via_external_begin_immediate(addr, &data);
        let (_finished, writer_thread) = start_prepare_blocked_on_sqlite_lock(
            addr,
            "forced-close-timeout-key",
            "hold sqlite busy_timeout past 2s forced close bound",
        );

        let started = Instant::now();
        send_signal(child.id(), "-TERM");
        let (code, stderr) = child.wait_exit_bounded(Duration::from_secs(7));
        let elapsed = started.elapsed();

        let _ = release_lock.send(());
        lock_thread.join().expect("join external lock thread");
        let _ = writer_thread.join();

        assert_eq!(
            code,
            Some(124),
            "forced store close timeout must exit 124; stderr={stderr}"
        );
        assert!(
            elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_millis(3600),
            "forced store close must time out near 2.15s (not wait 5s busy_timeout or 3600s); elapsed={elapsed:?}; stderr={stderr}"
        );
        assert!(
            stderr.contains("rsia http store close timed out after 2000ms"),
            "expected 2000ms store-close timeout diagnostic; stderr={stderr}"
        );
    }

    // Subcase 2: Process-level guard for `STORE_CLOSE_TIMEOUT` (5s) at
    // `finalize_serve_shutdown` callsite (`ServeExit::DrainedAfterSignal`).
    // A self-calibrated `budget.calls.list_open` background job holds `rsia serve`'s
    // sole `PoolConnection` well past 5s while 0 HTTP connections are open:
    // - Unmutated (5s): `DrainedAfterSignal` hits `STORE_CLOSE_TIMEOUT` at ~5s -> exit 124.
    // - Mutated (3600s): `list_open` finishes cleanly, `Store::close()` returns -> exit 0.
    {
        let scratch = Scratch::new("clean-drain-close-5s-bound");
        let data = scratch.0.join("rsia.sqlite3");

        // Bootstrap DB once and seed `root_budgets` + initial 8,000 `uncertain` rows
        // (`execution_closed = 1` so startup recovery skips them immediately).
        let init_child = spawn_serve_ready(&data, None, true);
        send_signal(init_child.id(), "-TERM");
        let (init_code, init_stderr) = init_child.wait_exit_bounded(Duration::from_secs(5));
        assert_eq!(
            init_code,
            Some(0),
            "init serve exit 0; stderr={init_stderr}"
        );

        let insert_budget_call_rows = |start_idx: u32, end_idx: u32, seed_root: bool| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                use evo_storage::sqlx::{
                    Connection as _, Executor as _, SqliteConnection,
                    sqlite::{SqliteConnectOptions, SqliteJournalMode},
                };
                let mut conn = SqliteConnection::connect_with(
                    &SqliteConnectOptions::new()
                        .filename(&data)
                        .journal_mode(SqliteJournalMode::Wal)
                        .busy_timeout(Duration::from_secs(5)),
                )
                .await
                .unwrap();
                let digest64 = "a".repeat(64);
                conn.execute("BEGIN IMMEDIATE").await.unwrap();
                if seed_root {
                    evo_storage::sqlx::query(
                        "INSERT INTO root_budgets (
                            billing_scope, root_budget_id, authorizing_namespace, currency,
                            pricing_version, payment_subject, authorization_receipt_digest,
                            per_call_cap_micros, total_limit_micros, spent_micros, reserved_micros,
                            concurrency_limit, stopped, created_at
                         ) VALUES ('scope-slow', 'rb-slow', 'default', 'USD', 'v1', 'acct-test', ?1, 1000, 100000000, 0, 0, 1, 0, 1000)",
                    )
                    .bind(&digest64)
                    .execute(&mut conn)
                    .await
                    .unwrap();
                    conn.execute(
                        "INSERT INTO root_budget_namespaces (billing_scope, namespace) VALUES ('scope-slow', 'default')",
                    )
                    .await
                    .unwrap();
                    conn.execute(
                        "INSERT INTO root_budget_dispatch_groups (
                            billing_scope, dispatch_group_id, owner_namespace, stopped, created_at
                         ) VALUES ('scope-slow', 'group-slow', 'default', 0, 1000)",
                    )
                    .await
                    .unwrap();
                }
                for i in start_idx..end_idx {
                    let call_id = format!("call-{i:06}");
                    evo_storage::sqlx::query(
                        "INSERT INTO root_budget_calls (
                            billing_scope, call_id, dispatch_group_id, namespace, stage,
                            actual_input_digest, reserved_micros, state, lease_token,
                            lease_epoch, lease_until, execution_closed, created_at
                         ) VALUES ('scope-slow', ?1, 'group-slow', 'default', 'ranking', ?2, 100, 'uncertain', 'lease-1', 1, 2000, 1, 1000)",
                    )
                    .bind(&call_id)
                    .bind(&digest64)
                    .execute(&mut conn)
                    .await
                    .unwrap();
                }
                conn.execute("COMMIT").await.unwrap();
                conn.close().await.unwrap();
            });
        };

        let initial_rows = 8_000_u32;
        insert_budget_call_rows(0, initial_rows, true);

        let submit_list_open = |addr: SocketAddr, request_key: &str| -> String {
            let req_body = serde_json::json!({
                "schema_version": "rsia.management.budget_calls_list_open.v1",
                "request_key": request_key,
                "billing_scope": "scope-slow",
                "page_size": 100,
            })
            .to_string();
            let mut stream = TcpStream::connect(addr).unwrap();
            let req = format!(
                "POST /v1/manage/budget.calls.list_open HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
                req_body.len()
            );
            stream.write_all(req.as_bytes()).unwrap();
            stream.flush().unwrap();
            let resp = read_http_head_and_body(&mut stream);
            drop(stream);
            assert!(
                resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.1 202"),
                "expected 200/202 for budget.calls.list_open: {resp}"
            );
            parse_http_json_body(&resp)["id"]
                .as_str()
                .expect("management job response must include id")
                .to_owned()
        };

        // Default 30s drain timeout: exit 124 at ~5s proves post-drain store-close timeout.
        let child = spawn_serve_ready(&data, None, true);
        let addr = child.addr();

        // Self-calibrate scan speed on this host targeting ~17s so even if
        // parallel test contention drops mid-test, the scan comfortably exceeds
        // the 5s STORE_CLOSE_TIMEOUT while still finishing < 28s under mutation.
        let cal_started = Instant::now();
        let cal_job_id = submit_list_open(addr, "calibrate-list-open");
        wait_management_job_terminal(&data, &cal_job_id, Duration::from_secs(15));
        let cal_ms = cal_started.elapsed().as_millis().max(20) as u64;
        if cal_ms < 14_000 {
            let target_rows =
                ((17_000_u64 * u64::from(initial_rows)) / cal_ms).clamp(16_000, 500_000) as u32;
            insert_budget_call_rows(initial_rows, target_rows, false);
        }

        // Submit the calibrated async job; HTTP returns 200/202 and closes immediately (0 open HTTP conns).
        let job_id = submit_list_open(addr, "slow-list-open-close-timeout");

        // Poll SQLite read-only (no HTTP probe) until worker enters running state.
        let claim_deadline = Instant::now() + Duration::from_secs(5);
        let mut claimed_running = false;
        while Instant::now() < claim_deadline {
            if query_management_job_state(&data, &job_id).as_deref() == Some("running") {
                claimed_running = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            claimed_running,
            "background budget.calls.list_open job must enter running state"
        );

        // Send 1st SIGTERM with 0 open HTTP connections -> `ServeExit::DrainedAfterSignal`
        // enters `close_store_bounded(..., STORE_CLOSE_TIMEOUT = 5s)` immediately.
        let started = Instant::now();
        send_signal(child.id(), "-TERM");
        let (code, stderr) = child.wait_exit_bounded(Duration::from_secs(28));
        let elapsed = started.elapsed();

        assert_eq!(
            code,
            Some(124),
            "post-drain STORE_CLOSE_TIMEOUT (5s) must force exit 124 (mutating to 3600s lets list_open finish and exits 0); elapsed={elapsed:?}; stderr={stderr}"
        );
        assert!(
            elapsed >= Duration::from_millis(4500) && elapsed < Duration::from_millis(7500),
            "expected post-drain store close timeout near 5s; elapsed={elapsed:?}; stderr={stderr}"
        );
        assert!(
            stderr.contains("rsia http store close timed out after 5000ms"),
            "expected 5000ms store-close timeout diagnostic; stderr={stderr}"
        );
    }
}
