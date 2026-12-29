//! Integration tests for `rsia-bench` `views` and `mixed` workloads
//! (`plan2:D-45`, `plan2:H1-07`, `plan2:H3-03`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

const BIN: &str = env!("CARGO_BIN_EXE_rsia-bench");

#[derive(Clone, Default)]
struct MockConfig {
    oversize_view: Option<String>,
    fail_view: Option<String>,
}

#[derive(Default)]
struct Recorded {
    paths: BTreeMap<String, usize>,
    page_sizes: Vec<(String, Option<u64>)>,
    auth_headers: usize,
}

fn spawn_mock_server(
    config: MockConfig,
) -> (
    String,
    Arc<Mutex<Recorded>>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let recorded = Arc::new(Mutex::new(Recorded::default()));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let rec_bg = Arc::clone(&recorded);
    let stop_bg = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let rec_c = Arc::clone(&rec_bg);
                    let cfg_c = config.clone();
                    thread::spawn(move || handle_conn(stream, rec_c, cfg_c));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    (format!("http://{addr}"), recorded, stop)
}

fn extract_page_size(body: &str) -> Option<u64> {
    let needle = "\"page_size\":";
    let idx = body.find(needle)? + needle.len();
    let rest = body[idx..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn handle_conn(
    mut stream: std::net::TcpStream,
    recorded: Arc<Mutex<Recorded>>,
    config: MockConfig,
) {
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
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
        let body_str = String::from_utf8_lossy(&body_buf).into_owned();
        {
            let mut rec = recorded.lock().unwrap();
            *rec.paths.entry(path.clone()).or_insert(0) += 1;
            if path.starts_with("/v1/manage/view.") {
                rec.page_sizes
                    .push((path.clone(), extract_page_size(&body_str)));
            }
            if has_auth {
                rec.auth_headers += 1;
            }
        }

        let view_name = path.strip_prefix("/v1/manage/").unwrap_or("");
        let (status, resp_body) = if config.fail_view.as_deref() == Some(view_name) {
            (
                "500 Internal Server Error",
                r#"{"error":{"code":"internal"}}"#.to_owned(),
            )
        } else if config.oversize_view.as_deref() == Some(view_name) {
            // 458_753 bytes (exact 1 byte over 448 KiB = 458_752 bytes)
            let pad = "a".repeat(458_743);
            ("200 OK", format!(r#"{{"pad":"{pad}"}}"#))
        } else if path == "/v1/tools/prepare" {
            (
                "200 OK",
                r#"{"run_id":"bench-run-1","status":"ok"}"#.to_owned(),
            )
        } else {
            (
                "200 OK",
                r#"{"as_of_ms":1700000000000,"items":[],"next_cursor":null}"#.to_owned(),
            )
        };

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

#[test]
fn views_bench_round_robins_9_h1_and_10_h3_views_with_half_default_and_half_max_page_size() {
    let dir = temp_dir("h1h3");
    let tok = write_token_file(&dir, "obs.tok", "obs-token-0123456789");
    let (url, recorded, stop) = spawn_mock_server(MockConfig::default());

    // 1. Stage H-1: 9 views, 90 requests -> 10 per view, 5 with page_size=25 and 5 with max page_size (100 or 50).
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
            "90",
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
    let stdout_h1 = String::from_utf8_lossy(&out_h1.stdout);
    assert!(stdout_h1.contains("\"stage\":\"h1\""), "{stdout_h1}");
    assert!(stdout_h1.contains("\"views_count\":9"), "{stdout_h1}");
    assert!(stdout_h1.contains("\"requests\":90"), "{stdout_h1}");
    assert!(stdout_h1.contains("\"failures\":0"), "{stdout_h1}");

    {
        let rec = recorded.lock().unwrap();
        assert_eq!(
            rec.paths.len(),
            9,
            "expected exact 9 H-1 views: {:?}",
            rec.paths
        );
        assert!(!rec.paths.contains_key("/v1/manage/view.findings.list"));
        assert!(rec.paths.values().all(|&c| c == 10), "{:?}", rec.paths);
        // Check page_size split on view.jobs.list (max 100) and view.skills.list (max 50).
        let jobs_ps: Vec<Option<u64>> = rec
            .page_sizes
            .iter()
            .filter(|(p, _)| p == "/v1/manage/view.jobs.list")
            .map(|(_, ps)| *ps)
            .collect();
        assert_eq!(jobs_ps.iter().filter(|&&ps| ps == Some(25)).count(), 5);
        assert_eq!(jobs_ps.iter().filter(|&&ps| ps == Some(100)).count(), 5);
        let skills_ps: Vec<Option<u64>> = rec
            .page_sizes
            .iter()
            .filter(|(p, _)| p == "/v1/manage/view.skills.list")
            .map(|(_, ps)| *ps)
            .collect();
        assert_eq!(skills_ps.iter().filter(|&&ps| ps == Some(25)).count(), 5);
        assert_eq!(skills_ps.iter().filter(|&&ps| ps == Some(50)).count(), 5);
    }

    // 2. Stage H-3: 10 views (adds view.findings.list), 100 requests -> 10 per view.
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
            "100",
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
        out_h3.status.success(),
        "h3 views bench failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_h3.stdout),
        String::from_utf8_lossy(&out_h3.stderr)
    );
    let stdout_h3 = String::from_utf8_lossy(&out_h3.stdout);
    assert!(stdout_h3.contains("\"stage\":\"h3\""), "{stdout_h3}");
    assert!(stdout_h3.contains("\"views_count\":10"), "{stdout_h3}");
    assert!(stdout_h3.contains("\"requests\":100"), "{stdout_h3}");
    assert!(stdout_h3.contains("\"failures\":0"), "{stdout_h3}");
    {
        let rec = recorded.lock().unwrap();
        assert_eq!(
            rec.paths.len(),
            10,
            "expected exact 10 H-3 views: {:?}",
            rec.paths
        );
        assert_eq!(rec.paths.get("/v1/manage/view.findings.list"), Some(&10));
    }

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn views_bench_fails_immediately_when_any_response_exceeds_448_kib_or_returns_non_200() {
    let dir = temp_dir("fail");
    let tok = write_token_file(&dir, "obs.tok", "obs-token-0123456789");

    // 1. Response > 448 KiB (458,752 B) -> MUST exit non-zero and report response_size_violations > 0.
    let (url_big, _rec1, stop1) = spawn_mock_server(MockConfig {
        oversize_view: Some("view.jobs.list".into()),
        fail_view: None,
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
    assert!(!out_big.status.success(), "response > 448 KiB must fail");
    let stdout_big = String::from_utf8_lossy(&out_big.stdout);
    assert!(
        stdout_big.contains("\"response_size_violations\":2"),
        "{stdout_big}"
    );
    stop1.store(true, std::sync::atomic::Ordering::Relaxed);

    // 2. Non-200 HTTP response -> counted as failure (+inf latency) and exits non-zero.
    let (url_err, _rec2, stop2) = spawn_mock_server(MockConfig {
        oversize_view: None,
        fail_view: Some("view.reports.list".into()),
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
    assert!(!out_err.status.success(), "non-200 view response must fail");
    let stdout_err = String::from_utf8_lossy(&out_err.stdout);
    assert!(stdout_err.contains("\"failures\":2"), "{stdout_err}");
    stop2.store(true, std::sync::atomic::Ordering::Relaxed);

    // 3. Non-loopback endpoint -> refused with exit code 2 without sending any request.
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
fn mixed_bench_runs_phase1_baseline_and_concurrent_views_with_4_2_1_1_ratio() {
    let dir = temp_dir("mixed");
    let obs_tok = write_token_file(&dir, "obs.tok", "obs-token-0123456789");
    let agent_tok = write_token_file(&dir, "agent.tok", "agent-token-0123456789");
    let (url, recorded, stop) = spawn_mock_server(MockConfig::default());

    let out = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url,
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
    assert!(
        out.status.success(),
        "mixed bench failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"report_kind\":\"mixed_benchmark\""),
        "{stdout}"
    );
    assert!(stdout.contains("\"view_failures\":0"), "{stdout}");
    assert!(stdout.contains("\"mixed_failures\":0"), "{stdout}");
    // 32 mixed requests × 2 passes (baseline + concurrent) = 64 tool calls in 4:2:1:1 ratio ->
    // 32 prepare, 16 feedback, 8 propose, 8 inspect + 40 view requests.
    let rec = recorded.lock().unwrap();
    assert_eq!(rec.paths.get("/v1/tools/prepare"), Some(&32));
    assert_eq!(rec.paths.get("/v1/tools/feedback"), Some(&16));
    assert_eq!(rec.paths.get("/v1/tools/propose"), Some(&8));
    assert_eq!(rec.paths.get("/v1/tools/inspect"), Some(&8));

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
}
