//! Integration tests for `rsia serve` maintenance-window 30-second graceful
//! shutdown (`plan2:RV-39`, `plan2:A0A-08`).

#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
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

fn send_prepare_write(addr: SocketAddr, request_key: &str, goal: &str) -> Result<String, String> {
    let body = serde_json::json!({
        "request_key": request_key,
        "goal": goal,
    })
    .to_string();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("connect: {e}"))?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let req = format!(
        "POST /v1/tools/prepare HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    let resp = read_http_head_and_body(&mut stream);
    if resp.starts_with("HTTP/1.1 200") {
        Ok(resp)
    } else {
        Err(resp)
    }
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
        let addr = free_addr();
        let mut child = spawn_serve(addr, &data, timeout_ms);
        wait_ready(&mut child, addr);

        // Execute a real SQLite write and prove the WAL is non-empty while serve is open.
        send_prepare_write(addr, &format!("wal-dirty-{label}"), "populate wal")
            .expect("baseline prepare write must succeed");
        let wal_len_during = fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
        assert!(
            wal_len_during > 0,
            "{label}: expected non-empty WAL after write before forced exit"
        );

        // Hold an unparsed partial request open so HTTP drain cannot finish cleanly.
        let mut stalled = TcpStream::connect(addr).unwrap();
        let headers = format!(
            "POST /v1/tools/inspect HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n"
        );
        stalled.write_all(headers.as_bytes()).unwrap();
        stalled.flush().unwrap();

        send_signal(child.id(), "-TERM");
        wait_listener_closed(addr);
        if send_second_sig {
            send_signal(child.id(), "-TERM");
        }
        let (code, stderr) = wait_exit_bounded(child, Duration::from_secs(6));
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
    let addr1 = free_addr();
    let mut child1 = spawn_serve(addr1, &data, Some("300"));
    wait_ready(&mut child1, addr1);

    // 1. Commit three baseline writes before forced exit.
    let mut committed_keys: Vec<String> = Vec::new();
    for i in 0..3 {
        let key = format!("baseline-write-{i}");
        send_prepare_write(addr1, &key, "committed baseline write")
            .expect("baseline write must succeed");
        committed_keys.push(key);
    }

    // 2. Open a half-written prepare request body that will never complete.
    let mut half_stream = TcpStream::connect(addr1).unwrap();
    let half_body = br#"{"request_key":"half-written-req","goal":"truncated mid-json"#;
    let half_headers = format!(
        "POST /v1/tools/prepare HTTP/1.1\r\nHost: {addr1}\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 160\r\nConnection: close\r\n\r\n"
    );
    half_stream.write_all(half_headers.as_bytes()).unwrap();
    half_stream.write_all(half_body).unwrap();
    half_stream.flush().unwrap();

    // 3. Spawn a concurrent writer continuously committing writes while we force-stop.
    let stop_flag = Arc::new(AtomicBool::new(false));
    let started_count = Arc::new(AtomicUsize::new(0));
    let acked = Arc::new(Mutex::new(Vec::<String>::new()));

    let stop_bg = Arc::clone(&stop_flag);
    let started_bg = Arc::clone(&started_count);
    let acked_bg = Arc::clone(&acked);
    let writer = std::thread::spawn(move || {
        let mut seq = 0usize;
        while !stop_bg.load(Ordering::Relaxed) && seq < 40 {
            let key = format!("concurrent-write-{seq}");
            started_bg.fetch_add(1, Ordering::SeqCst);
            if send_prepare_write(addr1, &key, "concurrent write during forced stop").is_ok() {
                acked_bg.lock().unwrap().push(key);
            } else {
                break;
            }
            seq += 1;
        }
    });

    // Wait until the background writer has issued at least two concurrent writes.
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while started_count.load(Ordering::SeqCst) < 2 && Instant::now() < wait_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }

    // Force-stop mid-write with back-to-back SIGTERM (exit 143).
    send_signal(child1.id(), "-TERM");
    wait_listener_closed(addr1);
    send_signal(child1.id(), "-TERM");
    let (code1, stderr1) = wait_exit_bounded(child1, Duration::from_secs(6));
    stop_flag.store(true, Ordering::Relaxed);
    let _ = writer.join();
    drop(half_stream);

    assert_eq!(
        code1,
        Some(143),
        "expected forced exit 143 on second SIGTERM; stderr={stderr1}"
    );
    committed_keys.extend(acked.lock().unwrap().iter().cloned());

    // 4. Restart `rsia serve` on the exact same data directory and confirm recovery.
    let addr2 = free_addr();
    let mut child2 = spawn_serve(addr2, &data, None);
    wait_ready(&mut child2, addr2);
    // Confirm the restarted server still serves writes cleanly.
    send_prepare_write(
        addr2,
        "post-restart-write",
        "verify writable after recovery",
    )
    .expect("write after restart must succeed");
    committed_keys.push("post-restart-write".into());

    // Stop restarted server cleanly so WAL checkpoints to 0 bytes.
    send_signal(child2.id(), "-TERM");
    let (code2, stderr2) = wait_exit_bounded(child2, Duration::from_secs(5));
    assert_eq!(
        code2,
        Some(0),
        "restarted server must drain cleanly to exit 0; stderr={stderr2}"
    );
    let wal = PathBuf::from(format!("{}-wal", data.display()));
    assert_eq!(fs::metadata(&wal).map(|m| m.len()).unwrap_or(0), 0);

    // 5. Inspect SQLite read-only: integrity OK, all JSON valid, zero half-written records.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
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
        let mut snapshot_ids = std::collections::BTreeSet::new();
        for (kind, id, body) in &object_rows {
            let parsed: serde_json::Value = serde_json::from_str(body)
                .unwrap_or_else(|e| panic!("corrupt object JSON for {kind}/{id}: {e}"));
            assert_eq!(parsed["id"].as_str(), Some(id.as_str()));
            if kind == "artifact" && id.starts_with("run-snapshot-") {
                snapshot_ids.insert(id.clone());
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
        assert!(
            idemp_rows.len() >= committed_keys.len(),
            "expected at least {} persisted prepare records, found {}",
            committed_keys.len(),
            idemp_rows.len()
        );
        let mut stored_keys = std::collections::BTreeSet::new();
        let mut idemp_run_ids = std::collections::BTreeSet::new();
        for (request_key, subject_id, response) in &idemp_rows {
            let parsed: serde_json::Value = serde_json::from_str(response)
                .unwrap_or_else(|e| panic!("corrupt idempotency JSON for {request_key}: {e}"));
            assert_eq!(parsed["run"]["id"].as_str(), Some(subject_id.as_str()));
            assert_ne!(
                request_key, "half-written-req",
                "truncated half-written request must never persist"
            );
            stored_keys.insert(request_key.clone());
            idemp_run_ids.insert(subject_id.clone());
        }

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

        // Atomicity check: 1-to-1 correspondence between prepare idempotency rows and run objects,
        // and every persisted run references a persisted snapshot object.
        assert_eq!(
            run_ids, idemp_run_ids,
            "every persisted prepare must have both run object and idempotency row (no half-written records)"
        );
        for (kind, id, body) in &object_rows {
            if kind == "artifact" && run_ids.contains(id) {
                let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                let snap = parsed["snapshot_id"].as_str().unwrap();
                assert!(
                    snapshot_ids.contains(snap),
                    "persisted run {id} references missing snapshot {snap}"
                );
            }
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
