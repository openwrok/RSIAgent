//! Integration tests for `rsia-bench` `views` and `mixed` workloads
//! (`plan2:D-45`, `plan2:H1-07`, `plan2:H3-03`).

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_rsia-bench");

#[derive(Clone, Default)]
struct MockConfig {
    oversize_view: Option<String>,
    fail_view: Option<String>,
    bad_shape_view: Option<String>,
    /// Delay applied to every Nth view request (e.g. `(50, 8ms)` delays 2% of view calls by 8ms).
    view_slow_every_n: Option<(usize, Duration)>,
    /// Delay applied to every Nth `/v1/tools/prepare` request.
    prepare_slow_every_n: Option<(usize, Duration)>,
    /// Drop the TCP connection right after replying on every Nth request (simulates idle keep-alive close).
    drop_after_reply_every_n: Option<usize>,
    /// Drop the TCP connection cleanly BEFORE replying on the Nth request once (forces keep-alive retry).
    drop_idle_before_reply_on_seq: Option<usize>,
    /// Truncate response body mid-stream on this view (non-retryable cut-off -> must fail).
    cutoff_mid_body_view: Option<String>,
}

#[derive(Default)]
struct Recorded {
    paths: BTreeMap<String, usize>,
    page_sizes: Vec<(String, Option<u64>)>,
    prepare_request_keys: Vec<String>,
    auth_headers: usize,
}

fn spawn_mock_server(config: MockConfig) -> (String, Arc<Mutex<Recorded>>, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let recorded = Arc::new(Mutex::new(Recorded::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let view_seq = Arc::new(AtomicUsize::new(0));
    let prepare_seq = Arc::new(AtomicUsize::new(0));
    let req_seq = Arc::new(AtomicUsize::new(0));
    let idle_drop_fired = Arc::new(AtomicBool::new(false));

    let rec_bg = Arc::clone(&recorded);
    let stop_bg = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let rec_c = Arc::clone(&rec_bg);
                    let cfg_c = config.clone();
                    let vseq = Arc::clone(&view_seq);
                    let pseq = Arc::clone(&prepare_seq);
                    let rseq = Arc::clone(&req_seq);
                    let dfired = Arc::clone(&idle_drop_fired);
                    thread::spawn(move || {
                        handle_conn(stream, rec_c, cfg_c, vseq, pseq, rseq, dfired)
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    (format!("http://{addr}"), recorded, stop)
}

fn view_ok_body(view_name: &str) -> String {
    match view_name {
        "view.candidate.diff" => {
            r#"{"as_of_ms":1700000000000,"candidate_id":"cand-1","bundle_digest":null,"parent_digest":null,"edit_manifest_digest":null,"items":[],"next_cursor":null,"truncated":false}"#.to_owned()
        }
        "view.releases.chain" => {
            r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null,"pointer":{"active_release_id":null,"epoch":null},"truncated":false,"uncertified":null}"#.to_owned()
        }
        "view.budget.summary" => {
            r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null,"routing_binding":null}"#.to_owned()
        }
        "view.findings.list" => {
            r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null,"truncated_kinds":[]}"#.to_owned()
        }
        _ => r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null}"#.to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_conn(
    mut stream: std::net::TcpStream,
    recorded: Arc<Mutex<Recorded>>,
    config: MockConfig,
    view_seq: Arc<AtomicUsize>,
    prepare_seq: Arc<AtomicUsize>,
    req_seq: Arc<AtomicUsize>,
    idle_drop_fired: Arc<AtomicBool>,
) {
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut conn_requests = 0usize;
    loop {
        let mut req_line = String::new();
        match reader.read_line(&mut req_line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return;
        }
        let path = parts[1].to_owned();
        let mut content_len: usize = 0;
        let mut has_auth = false;
        let mut close_conn = false;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim();
                if kl == "content-length" {
                    content_len = vl.parse().unwrap_or(0);
                } else if kl == "authorization" && vl.starts_with("Bearer ") {
                    has_auth = true;
                } else if kl == "connection" && vl.eq_ignore_ascii_case("close") {
                    close_conn = true;
                }
            }
        }
        let mut body_buf = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
            return;
        }
        let parsed_req: Value = serde_json::from_slice(&body_buf).unwrap_or(Value::Null);
        let global_n = req_seq.fetch_add(1, Ordering::Relaxed) + 1;
        conn_requests += 1;

        // Simulate idle keep-alive close BEFORE replying on a reused connection.
        if let Some(target_seq) = config.drop_idle_before_reply_on_seq
            && conn_requests > 1
            && global_n >= target_seq
            && !idle_drop_fired.swap(true, Ordering::Relaxed)
        {
            return;
        }

        {
            let mut rec = recorded.lock().unwrap();
            *rec.paths.entry(path.clone()).or_insert(0) += 1;
            if path.starts_with("/v1/manage/view.") {
                let ps = parsed_req.get("page_size").and_then(Value::as_u64);
                rec.page_sizes.push((path.clone(), ps));
            } else if path == "/v1/tools/prepare"
                && let Some(rk) = parsed_req.get("request_key").and_then(Value::as_str)
            {
                rec.prepare_request_keys.push(rk.to_owned());
            }
            if has_auth {
                rec.auth_headers += 1;
            }
        }

        let view_name = path.strip_prefix("/v1/manage/").unwrap_or("");
        if path.starts_with("/v1/manage/view.") {
            let vn = view_seq.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some((every, delay)) = config.view_slow_every_n
                && every > 0
                && vn.is_multiple_of(every)
            {
                thread::sleep(delay);
            }
        } else if path == "/v1/tools/prepare" {
            let pn = prepare_seq.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some((every, delay)) = config.prepare_slow_every_n
                && every > 0
                && pn.is_multiple_of(every)
            {
                thread::sleep(delay);
            }
        }

        if config.cutoff_mid_body_view.as_deref() == Some(view_name) {
            let partial = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: keep-alive\r\n\r\n{\"as_of_ms\":";
            let _ = stream.write_all(partial.as_bytes());
            let _ = stream.flush();
            return;
        }

        let (status, resp_body) = if config.fail_view.as_deref() == Some(view_name) {
            (
                "500 Internal Server Error",
                r#"{"error":{"code":"internal"}}"#.to_owned(),
            )
        } else if config.oversize_view.as_deref() == Some(view_name) {
            // 458_753 bytes (exact 1 byte over 448 KiB = 458_752 bytes)
            let pad = "a".repeat(458_743);
            ("200 OK", format!(r#"{{"pad":"{pad}"}}"#))
        } else if config.bad_shape_view.as_deref() == Some(view_name) {
            // 200 OK, small, valid JSON, but missing required view envelope keys.
            ("200 OK", r#"{"unexpected":true}"#.to_owned())
        } else if path == "/v1/tools/prepare" {
            (
                "200 OK",
                r#"{"run":{"id":"bench-run-1","snapshot_id":"snap-1"}}"#.to_owned(),
            )
        } else if path.starts_with("/v1/tools/") {
            ("200 OK", r#"{"ok":true}"#.to_owned())
        } else {
            ("200 OK", view_ok_body(view_name))
        };

        if let Some(every) = config.drop_after_reply_every_n
            && every > 0
            && global_n.is_multiple_of(every)
        {
            close_conn = true;
        }

        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            resp_body.len(),
            if close_conn { "close" } else { "keep-alive" }
        );
        if stream.write_all(header.as_bytes()).is_err()
            || stream.write_all(resp_body.as_bytes()).is_err()
            || stream.flush().is_err()
        {
            return;
        }
        if close_conn {
            return;
        }
    }
}

fn write_token_file(dir: &std::path::Path, name: &str, token: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{token}\n")).unwrap();
    path
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rsia-bench-test-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn parse_stdout_json(out: &std::process::Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.trim())
        .unwrap_or_else(|e| panic!("invalid stdout JSON ({e}): stdout={text}"))
}

fn has_reason(report: &Value, reason: &str) -> bool {
    report["failure_reasons"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(reason)))
}

#[test]
fn views_bench_round_robins_h1_and_h3_with_metadata_and_no_passed_field() {
    let dir = temp_dir("h1h3");
    let tok = write_token_file(&dir, "obs.tok", "obs-token-0123456789");
    let (url, recorded, stop) = spawn_mock_server(MockConfig::default());

    // 1. Stage H-1: 1,008 requests (9 views × 112 -> 56 default=25 and 56 max per view).
    let out_h1 = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h1",
            "--requests",
            "1008",
            "--profile-id",
            "default",
            "--candidate-id",
            "cand-1",
            "--query",
            "skill",
        ])
        .output()
        .unwrap();
    assert!(
        out_h1.status.success(),
        "h1 views bench failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_h1.stdout),
        String::from_utf8_lossy(&out_h1.stderr)
    );
    let rep_h1 = parse_stdout_json(&out_h1);
    assert!(
        rep_h1.get("passed").is_none(),
        "must not emit `passed`: {rep_h1}"
    );
    assert_eq!(rep_h1["contract_verdict"], "not_evaluated");
    assert_eq!(rep_h1["thresholds_met"], true);
    assert_eq!(rep_h1["stage"], "h1");
    assert_eq!(rep_h1["views_count"], 9);
    assert_eq!(rep_h1["requests"], 1008);
    assert_eq!(rep_h1["insufficient_samples"], false);
    assert_eq!(rep_h1["page_size_mix_balanced"], true);
    assert_eq!(rep_h1["failures"], 0);
    assert_eq!(rep_h1["shape_violations"], 0);
    assert_eq!(rep_h1["retries"], 0);
    assert_eq!(rep_h1["thresholds"]["p99_limit_ms"], 200.0);
    assert_eq!(rep_h1["thresholds"]["min_view_requests"], 1000);
    assert!(rep_h1["environment"]["debug_build"].is_boolean());
    assert!(rep_h1["environment"]["os"].is_string());
    assert!(rep_h1["environment"]["arch"].is_string());

    {
        let rec = recorded.lock().unwrap();
        assert_eq!(
            rec.paths.len(),
            9,
            "expected exact 9 H-1 views: {:?}",
            rec.paths
        );
        assert!(!rec.paths.contains_key("/v1/manage/view.findings.list"));
        assert!(rec.paths.values().all(|&c| c == 112), "{:?}", rec.paths);
        let jobs_ps: Vec<Option<u64>> = rec
            .page_sizes
            .iter()
            .filter(|(p, _)| p == "/v1/manage/view.jobs.list")
            .map(|(_, ps)| *ps)
            .collect();
        assert_eq!(jobs_ps.iter().filter(|&&ps| ps == Some(25)).count(), 56);
        assert_eq!(jobs_ps.iter().filter(|&&ps| ps == Some(100)).count(), 56);
        let skills_ps: Vec<Option<u64>> = rec
            .page_sizes
            .iter()
            .filter(|(p, _)| p == "/v1/manage/view.skills.list")
            .map(|(_, ps)| *ps)
            .collect();
        assert_eq!(skills_ps.iter().filter(|&&ps| ps == Some(25)).count(), 56);
        assert_eq!(skills_ps.iter().filter(|&&ps| ps == Some(50)).count(), 56);
    }

    // 2. Stage H-3: 1,000 requests (10 views × 100 -> 50 default + 50 max per view).
    recorded.lock().unwrap().paths.clear();
    let out_h3 = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--requests",
            "1000",
        ])
        .output()
        .unwrap();
    assert!(
        out_h3.status.success(),
        "h3 views bench failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_h3.stdout),
        String::from_utf8_lossy(&out_h3.stderr)
    );
    let rep_h3 = parse_stdout_json(&out_h3);
    assert_eq!(rep_h3["stage"], "h3");
    assert_eq!(rep_h3["views_count"], 10);
    assert_eq!(rep_h3["requests"], 1000);
    assert_eq!(rep_h3["thresholds_met"], true);
    assert_eq!(rep_h3["contract_verdict"], "not_evaluated");
    {
        let rec = recorded.lock().unwrap();
        assert_eq!(rec.paths.len(), 10);
        assert_eq!(rec.paths.get("/v1/manage/view.findings.list"), Some(&100));
    }

    stop.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn views_bench_rejects_insufficient_samples_and_non_finite_or_non_positive_thresholds() {
    let dir = temp_dir("bounds");
    let tok = write_token_file(&dir, "obs.tok", "obs-token-0123456789");
    let agent_tok = write_token_file(&dir, "agent.tok", "agent-token-0123456789");
    let (url, _rec, stop) = spawn_mock_server(MockConfig::default());

    // 1. Views < 1,000 requests -> exit 1, thresholds_met=false, insufficient_samples=true.
    let out_small = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--requests",
            "100",
        ])
        .output()
        .unwrap();
    assert_eq!(out_small.status.code(), Some(1));
    let rep_small = parse_stdout_json(&out_small);
    assert_eq!(rep_small["thresholds_met"], false);
    assert_eq!(rep_small["insufficient_samples"], true);
    assert!(has_reason(&rep_small, "insufficient_samples"));

    // 2. Non-finite / non-positive threshold flags rejected with exit code 2 across views & mixed.
    for bad in ["inf", "-inf", "nan", "NaN", "0", "-5"] {
        let out_v = Command::new(BIN)
            .args([
                "views",
                "--endpoint",
                &url,
                "--observer-token-file",
                tok.to_str().unwrap(),
                "--p99-limit-ms",
                bad,
            ])
            .output()
            .unwrap();
        assert_eq!(out_v.status.code(), Some(2), "views --p99-limit-ms {bad}");

        for flag in [
            "--p99-limit-ms",
            "--prepare-p95-limit-ms",
            "--max-degradation-pct",
        ] {
            let out_m = Command::new(BIN)
                .args([
                    "mixed",
                    "--endpoint",
                    &url,
                    "--observer-token-file",
                    tok.to_str().unwrap(),
                    "--agent-token-file",
                    agent_tok.to_str().unwrap(),
                    flag,
                    bad,
                ])
                .output()
                .unwrap();
            assert_eq!(out_m.status.code(), Some(2), "mixed {flag} {bad}");
        }
    }

    stop.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn views_bench_fails_on_p99_exceeded_oversize_non_200_bad_shape_cutoff_and_reports_retries() {
    let dir = temp_dir("fail");
    let tok = write_token_file(&dir, "obs.tok", "obs-token-0123456789");

    // 1. P99 over limit (1,000 requests, 2% delayed by 8ms -> p99 >= 8ms > 2ms limit).
    let (url_slow, _r0, stop0) = spawn_mock_server(MockConfig {
        view_slow_every_n: Some((50, Duration::from_millis(8))),
        ..Default::default()
    });
    let out_slow = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url_slow,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--requests",
            "1000",
            "--p99-limit-ms",
            "2.0",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_slow.status.code(),
        Some(1),
        "views P99 over limit must fail"
    );
    let rep_slow = parse_stdout_json(&out_slow);
    assert_eq!(rep_slow["thresholds_met"], false);
    assert_eq!(rep_slow["insufficient_samples"], false);
    assert!(has_reason(&rep_slow, "p99_exceeded"), "{rep_slow}");
    assert!(rep_slow["p99_ms"].as_f64().unwrap() > 2.0, "{rep_slow}");
    stop0.store(true, Ordering::Relaxed);

    // 2. Response > 448 KiB (458,753 B) -> response_size_violations > 0, exit 1.
    let (url_big, _r1, stop1) = spawn_mock_server(MockConfig {
        oversize_view: Some("view.jobs.list".into()),
        ..Default::default()
    });
    let out_big = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url_big,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h1",
            "--requests",
            "18",
        ])
        .output()
        .unwrap();
    assert_eq!(out_big.status.code(), Some(1));
    let rep_big = parse_stdout_json(&out_big);
    assert_eq!(rep_big["response_size_violations"], 2);
    assert!(has_reason(&rep_big, "response_size_violations"));
    stop1.store(true, Ordering::Relaxed);

    // 3. Non-200 HTTP response -> failures counted, exit 1.
    let (url_err, _r2, stop2) = spawn_mock_server(MockConfig {
        fail_view: Some("view.reports.list".into()),
        ..Default::default()
    });
    let out_err = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url_err,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h1",
            "--requests",
            "18",
        ])
        .output()
        .unwrap();
    assert_eq!(out_err.status.code(), Some(1));
    let rep_err = parse_stdout_json(&out_err);
    assert_eq!(rep_err["failures"], 2);
    stop2.store(true, Ordering::Relaxed);

    // 4. 200 OK JSON that does not match view response shape -> shape_violations > 0, exit 1.
    let (url_shape, _r3, stop3) = spawn_mock_server(MockConfig {
        bad_shape_view: Some("view.findings.list".into()),
        ..Default::default()
    });
    let out_shape = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url_shape,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--requests",
            "20",
        ])
        .output()
        .unwrap();
    assert_eq!(out_shape.status.code(), Some(1));
    let rep_shape = parse_stdout_json(&out_shape);
    assert_eq!(rep_shape["shape_violations"], 2);
    assert_eq!(rep_shape["failures"], 2);
    assert!(has_reason(&rep_shape, "shape_violations"));
    stop3.store(true, Ordering::Relaxed);

    // 5. Mid-body connection cut-off -> counted as failure (never silently retried away).
    let (url_cut, _r4, stop4) = spawn_mock_server(MockConfig {
        cutoff_mid_body_view: Some("view.jobs.list".into()),
        ..Default::default()
    });
    let out_cut = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url_cut,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h1",
            "--requests",
            "18",
        ])
        .output()
        .unwrap();
    assert_eq!(out_cut.status.code(), Some(1));
    let rep_cut = parse_stdout_json(&out_cut);
    assert_eq!(rep_cut["failures"], 2);
    stop4.store(true, Ordering::Relaxed);

    // 6. Idle keep-alive close before reply -> retried and explicitly recorded in `retries`.
    let (url_retry, _r5, stop5) = spawn_mock_server(MockConfig {
        drop_idle_before_reply_on_seq: Some(5),
        ..Default::default()
    });
    let out_retry = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url_retry,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--requests",
            "1000",
        ])
        .output()
        .unwrap();
    assert!(
        out_retry.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out_retry.stdout)
    );
    let rep_retry = parse_stdout_json(&out_retry);
    assert!(
        rep_retry["retries"].as_u64().unwrap() >= 1,
        "retry must be recorded in report: {rep_retry}"
    );
    stop5.store(true, Ordering::Relaxed);

    // 7. Non-loopback endpoint -> refused with exit code 2 without sending any request.
    let out_remote = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            "http://example.com:7788",
            "--observer-token-file",
            tok.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_remote.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mixed_bench_uses_distinct_keys_isolated_instances_and_fails_on_p95_or_degradation() {
    let dir = temp_dir("mixed");
    let obs_tok = write_token_file(&dir, "obs.tok", "obs-token-0123456789");
    let agent_tok = write_token_file(&dir, "agent.tok", "agent-token-0123456789");

    // 1. Valid isolated baseline + concurrent endpoints, 1,000 view & 2,000 mixed requests.
    let (base_url, base_rec, base_stop) = spawn_mock_server(MockConfig::default());
    let (conc_url, conc_rec, conc_stop) = spawn_mock_server(MockConfig::default());

    let out_ok = Command::new(BIN)
        .args([
            "mixed",
            "--baseline-endpoint",
            &base_url,
            "--endpoint",
            &conc_url,
            "--observer-token-file",
            obs_tok.to_str().unwrap(),
            "--agent-token-file",
            agent_tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--view-requests",
            "1000",
            "--mixed-requests",
            "2000",
            "--max-degradation-pct",
            "1000.0",
        ])
        .output()
        .unwrap();
    assert!(
        out_ok.status.success(),
        "mixed bench failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ok.stdout),
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let rep_ok = parse_stdout_json(&out_ok);
    assert!(
        rep_ok.get("passed").is_none(),
        "must not emit `passed`: {rep_ok}"
    );
    assert_eq!(rep_ok["report_kind"], "mixed_benchmark");
    assert_eq!(rep_ok["contract_verdict"], "not_evaluated");
    assert_eq!(rep_ok["thresholds_met"], true);
    assert_eq!(rep_ok["baseline_isolated"], true);
    assert_eq!(rep_ok["views_covered_mixed"], true);
    assert_eq!(rep_ok["insufficient_samples"], false);
    assert_eq!(rep_ok["degradation_status"], "within_limit");
    assert!(rep_ok["degradation_pct"].is_number());
    assert_eq!(rep_ok["baseline_prepare_samples"], 1000);
    assert_eq!(rep_ok["concurrent_prepare_samples"], 1000);
    assert_eq!(rep_ok["view_failures"], 0);
    assert_eq!(rep_ok["mixed_failures"], 0);

    // Verify 4:2:1:1 ratio on both endpoints and strictly disjoint request_key sets!
    {
        let br = base_rec.lock().unwrap();
        let cr = conc_rec.lock().unwrap();
        assert_eq!(br.paths.get("/v1/tools/prepare"), Some(&1000));
        assert_eq!(br.paths.get("/v1/tools/feedback"), Some(&500));
        assert_eq!(br.paths.get("/v1/tools/propose"), Some(&250));
        assert_eq!(br.paths.get("/v1/tools/inspect"), Some(&250));
        assert_eq!(cr.paths.get("/v1/tools/prepare"), Some(&1000));
        assert_eq!(cr.paths.get("/v1/tools/feedback"), Some(&500));
        assert_eq!(cr.paths.get("/v1/tools/propose"), Some(&250));
        assert_eq!(cr.paths.get("/v1/tools/inspect"), Some(&250));
        let base_keys: BTreeSet<&str> =
            br.prepare_request_keys.iter().map(String::as_str).collect();
        let conc_keys: BTreeSet<&str> =
            cr.prepare_request_keys.iter().map(String::as_str).collect();
        assert_eq!(base_keys.len(), 300);
        assert_eq!(conc_keys.len(), 300);
        assert!(
            base_keys.is_disjoint(&conc_keys),
            "baseline and concurrent prepare request_keys must be disjoint"
        );
    }
    base_stop.store(true, Ordering::Relaxed);
    conc_stop.store(true, Ordering::Relaxed);

    // 2. Mixed prepare P95 over `--prepare-p95-limit-ms` -> exit 1, reason includes prepare_p95_exceeded.
    let (b2_url, _, b2_stop) = spawn_mock_server(MockConfig {
        prepare_slow_every_n: Some((15, Duration::from_millis(6))),
        ..Default::default()
    });
    let (c2_url, _, c2_stop) = spawn_mock_server(MockConfig {
        prepare_slow_every_n: Some((15, Duration::from_millis(6))),
        ..Default::default()
    });
    let out_p95 = Command::new(BIN)
        .args([
            "mixed",
            "--baseline-endpoint",
            &b2_url,
            "--endpoint",
            &c2_url,
            "--observer-token-file",
            obs_tok.to_str().unwrap(),
            "--agent-token-file",
            agent_tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--view-requests",
            "1000",
            "--mixed-requests",
            "2000",
            "--prepare-p95-limit-ms",
            "2.0",
            "--max-degradation-pct",
            "1000.0",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_p95.status.code(),
        Some(1),
        "prepare p95 over limit must fail"
    );
    let rep_p95 = parse_stdout_json(&out_p95);
    assert_eq!(rep_p95["thresholds_met"], false);
    assert_eq!(rep_p95["insufficient_samples"], false);
    assert!(has_reason(&rep_p95, "prepare_p95_exceeded"), "{rep_p95}");
    b2_stop.store(true, Ordering::Relaxed);
    c2_stop.store(true, Ordering::Relaxed);

    // 3. Degradation > 10% (fast baseline vs delayed concurrent prepares) -> exit 1, degradation_exceeded.
    let (b3_url, _, b3_stop) = spawn_mock_server(MockConfig::default());
    let (c3_url, _, c3_stop) = spawn_mock_server(MockConfig {
        prepare_slow_every_n: Some((15, Duration::from_millis(5))),
        ..Default::default()
    });
    let out_deg = Command::new(BIN)
        .args([
            "mixed",
            "--baseline-endpoint",
            &b3_url,
            "--endpoint",
            &c3_url,
            "--observer-token-file",
            obs_tok.to_str().unwrap(),
            "--agent-token-file",
            agent_tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--view-requests",
            "1000",
            "--mixed-requests",
            "2000",
            "--prepare-p95-limit-ms",
            "500.0",
            "--max-degradation-pct",
            "10.0",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_deg.status.code(),
        Some(1),
        "degradation > 10% must fail"
    );
    let rep_deg = parse_stdout_json(&out_deg);
    assert_eq!(rep_deg["thresholds_met"], false);
    assert_eq!(rep_deg["insufficient_samples"], false);
    assert_eq!(rep_deg["degradation_status"], "exceeded");
    assert!(
        rep_deg["degradation_pct"].as_f64().unwrap() > 10.0,
        "{rep_deg}"
    );
    assert!(has_reason(&rep_deg, "degradation_exceeded"), "{rep_deg}");
    b3_stop.store(true, Ordering::Relaxed);
    c3_stop.store(true, Ordering::Relaxed);

    // 4. Shared endpoint (no --baseline-endpoint) -> baseline_isolated=false, degradation_pct=null, exit 1.
    let (s4_url, _, s4_stop) = spawn_mock_server(MockConfig::default());
    let out_shared = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &s4_url,
            "--observer-token-file",
            obs_tok.to_str().unwrap(),
            "--agent-token-file",
            agent_tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--view-requests",
            "40",
            "--mixed-requests",
            "32",
        ])
        .output()
        .unwrap();
    assert_eq!(out_shared.status.code(), Some(1));
    let rep_shared = parse_stdout_json(&out_shared);
    assert_eq!(rep_shared["thresholds_met"], false);
    assert_eq!(rep_shared["baseline_isolated"], false);
    assert_eq!(rep_shared["insufficient_samples"], true);
    assert!(rep_shared["degradation_pct"].is_null(), "{rep_shared}");
    assert_eq!(rep_shared["degradation_status"], "not_measured");
    assert_eq!(rep_shared["thresholds"]["max_degradation_pct"], 10.0);
    assert!(has_reason(&rep_shared, "baseline_not_isolated"));
    assert!(has_reason(&rep_shared, "insufficient_samples"));
    s4_stop.store(true, Ordering::Relaxed);

    let _ = std::fs::remove_dir_all(&dir);
}
