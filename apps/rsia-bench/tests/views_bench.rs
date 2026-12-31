//! Integration tests for `rsia-bench views` workload
//! (`plan2:D-45`, `plan2:H1-07`, `plan2:H3-03`).

use serde_json::{Value, json};
use std::collections::BTreeMap;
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
    /// Views configured to return a valid envelope with empty `items: []`.
    empty_views: Vec<String>,
    /// Delay applied to every Nth view request (e.g. `(50, 8ms)` delays 2% of view calls by 8ms).
    view_slow_every_n: Option<(usize, Duration)>,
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
    auth_headers: usize,
}

fn spawn_mock_server(config: MockConfig) -> (String, Arc<Mutex<Recorded>>, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let recorded = Arc::new(Mutex::new(Recorded::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let view_seq = Arc::new(AtomicUsize::new(0));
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
                    let rseq = Arc::clone(&req_seq);
                    let dfired = Arc::clone(&idle_drop_fired);
                    thread::spawn(move || handle_conn(stream, rec_c, cfg_c, vseq, rseq, dfired));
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

fn view_ok_body(view_name: &str, empty: bool) -> String {
    match (view_name, empty) {
        ("view.candidate.diff", true) => {
            r#"{"as_of_ms":1700000000000,"candidate_id":"cand-1","bundle_digest":null,"parent_digest":null,"edit_manifest_digest":null,"items":[],"next_cursor":null,"truncated":false}"#.to_owned()
        }
        ("view.candidate.diff", false) => {
            r#"{"as_of_ms":1700000000000,"candidate_id":"cand-1","bundle_digest":"sha256:0001","parent_digest":null,"edit_manifest_digest":null,"items":[{"path":"skills/a.md","unified_diff":"@@ -1 +1 @@\n-old\n+new\n"}],"next_cursor":null,"truncated":false}"#.to_owned()
        }
        ("view.releases.chain", true) => {
            r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null,"pointer":{"active_release_id":null,"epoch":null},"truncated":false,"uncertified":null}"#.to_owned()
        }
        ("view.releases.chain", false) => {
            r#"{"as_of_ms":1700000000000,"items":[{"id":"rel-1","candidate_id":"cand-1","bundle_digest":"sha256:0001"}],"next_cursor":null,"pointer":{"active_release_id":"rel-1","epoch":1},"truncated":false,"uncertified":null}"#.to_owned()
        }
        ("view.budget.summary", true) => {
            r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null,"routing_binding":null}"#.to_owned()
        }
        ("view.budget.summary", false) => {
            r#"{"as_of_ms":1700000000000,"items":[{"billing_scope":"ns:default","root_budget_id":"rb-1"}],"next_cursor":null,"routing_binding":null}"#.to_owned()
        }
        ("view.findings.list", true) => {
            r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null,"truncated_kinds":[]}"#.to_owned()
        }
        ("view.findings.list", false) => {
            r#"{"as_of_ms":1700000000000,"items":[{"finding_key":"fk-1","kind":"budget_low","severity":"warn","acked":false}],"next_cursor":null,"truncated_kinds":[]}"#.to_owned()
        }
        (_, true) => r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null}"#.to_owned(),
        ("view.candidates.list", false) => {
            r#"{"as_of_ms":1700000000000,"items":[{"candidate_id":"cand-1","state":"staged"}],"next_cursor":null}"#.to_owned()
        }
        ("view.candidates.pending", false) => {
            r#"{"as_of_ms":1700000000000,"items":[{"candidate_id":"cand-1"}],"next_cursor":null}"#.to_owned()
        }
        ("view.reports.list", false) => {
            r#"{"as_of_ms":1700000000000,"items":[{"report_id":"rep-1","record_kind":"evaluation_report","report_kind":"formal"}],"next_cursor":null}"#.to_owned()
        }
        ("view.skills.list", false) => {
            r#"{"as_of_ms":1700000000000,"items":[{"skill_id":"skill-1","digest":"sha256:0002","content_bytes":128}],"next_cursor":null}"#.to_owned()
        }
        ("view.skills.search", false) => {
            r#"{"as_of_ms":1700000000000,"items":[{"skill_id":"skill-1","score":100}],"next_cursor":null}"#.to_owned()
        }
        ("view.jobs.list", false) => {
            r#"{"as_of_ms":1700000000000,"items":[{"job_id":"job-1","operation":"cleanup.continue","state":"succeeded"}],"next_cursor":null}"#.to_owned()
        }
        (_, false) => r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null}"#.to_owned(),
    }
}

fn handle_conn(
    mut stream: std::net::TcpStream,
    recorded: Arc<Mutex<Recorded>>,
    config: MockConfig,
    view_seq: Arc<AtomicUsize>,
    req_seq: Arc<AtomicUsize>,
    idle_drop_fired: Arc<AtomicBool>,
) {
    let _ = stream.set_nodelay(true);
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
        } else {
            let empty = config.empty_views.iter().any(|v| v == view_name);
            ("200 OK", view_ok_body(view_name, empty))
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
    assert_eq!(rep_h1["empty_views"], json!([]));
    assert_eq!(rep_h1["empty_view_responses"], 0);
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
    assert_eq!(rep_h3["empty_views"], json!([]));
    assert_eq!(rep_h3["empty_view_responses"], 0);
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
fn views_bench_rejects_insufficient_samples_non_finite_thresholds_and_unknown_subcommand() {
    let dir = temp_dir("bounds");
    let tok = write_token_file(&dir, "obs.tok", "obs-token-0123456789");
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

    // 2. Non-finite / non-positive threshold flags rejected with exit code 2.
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
    }

    // 3. Unsupported subcommands (including removed `mixed`) rejected with exit code 2.
    let out_mixed = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url,
            "--observer-token-file",
            tok.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_mixed.status.code(), Some(2));

    stop.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn views_bench_fails_when_any_view_returns_empty_items_and_names_each_empty_view() {
    let dir = temp_dir("empty-items");
    let tok = write_token_file(&dir, "obs.tok", "obs-token-0123456789");

    // 1. Single empty view on a full 1,000-request fast H-3 run MUST fail thresholds_met.
    let (url_one, _r1, stop1) = spawn_mock_server(MockConfig {
        empty_views: vec!["view.jobs.list".into()],
        ..Default::default()
    });
    let out_one = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url_one,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--requests",
            "1000",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_one.status.code(),
        Some(1),
        "empty view items must fail even on a fast 1000-request run"
    );
    let rep_one = parse_stdout_json(&out_one);
    assert_eq!(rep_one["thresholds_met"], false);
    assert_eq!(rep_one["insufficient_samples"], false);
    assert_eq!(rep_one["failures"], 0);
    assert_eq!(rep_one["empty_views"], json!(["view.jobs.list"]));
    assert_eq!(rep_one["empty_view_responses"], 100);
    assert!(
        has_reason(&rep_one, "empty_view:view.jobs.list"),
        "{rep_one}"
    );
    stop1.store(true, Ordering::Relaxed);

    // 2. Multiple empty views MUST all be named deterministically in failure_reasons.
    let (url_two, _r2, stop2) = spawn_mock_server(MockConfig {
        empty_views: vec!["view.findings.list".into(), "view.candidates.list".into()],
        ..Default::default()
    });
    let out_two = Command::new(BIN)
        .args([
            "views",
            "--endpoint",
            &url_two,
            "--observer-token-file",
            tok.to_str().unwrap(),
            "--stage",
            "h3",
            "--requests",
            "1000",
        ])
        .output()
        .unwrap();
    assert_eq!(out_two.status.code(), Some(1));
    let rep_two = parse_stdout_json(&out_two);
    assert_eq!(rep_two["thresholds_met"], false);
    assert_eq!(
        rep_two["empty_views"],
        json!(["view.candidates.list", "view.findings.list"])
    );
    assert_eq!(rep_two["empty_view_responses"], 200);
    assert!(
        has_reason(&rep_two, "empty_view:view.candidates.list"),
        "{rep_two}"
    );
    assert!(
        has_reason(&rep_two, "empty_view:view.findings.list"),
        "{rep_two}"
    );
    stop2.store(true, Ordering::Relaxed);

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
