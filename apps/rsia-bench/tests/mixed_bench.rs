//! Integration tests for `rsia-bench mixed` multi-actor workload
//! (`plan2:MT-02`, `plan2:D-45`, `plan2:AM-43`, `plan2:MT-08`).

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_rsia-bench");

const LIVE_ACTORS: [(&str, &str); 3] = [
    ("agent-alpha", "tok_bench_mixed_alpha_0123456789abcdef"),
    ("agent-beta", "tok_bench_mixed_beta_0123456789abcdef0"),
    ("agent-gamma", "tok_bench_mixed_gamma_0123456789abcdef"),
];
const LIVE_ADMIN_TOKEN: &str = "tok_bench_mixed_admin_0123456789abcdef";
const LIVE_EVAL_TOKEN: &str = "tok_bench_mixed_eval_0123456789abcdef0";

fn write_mode_0600(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
        #[cfg(unix)]
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn free_loopback_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("127.0.0.1:{}", addr.port())
}

fn locate_rsia_bin() -> PathBuf {
    let exe_name = format!("rsia{}", std::env::consts::EXE_SUFFIX);
    let sibling = Path::new(BIN)
        .parent()
        .expect("rsia-bench executable must have a parent directory")
        .join(&exe_name);
    assert!(
        sibling.is_file(),
        "rsia binary missing at {}; run `cargo build --locked -p rsia` first",
        sibling.display()
    );
    sibling
}

fn parse_stdout_json(output: &std::process::Output) -> Value {
    let text = String::from_utf8(output.stdout.clone()).expect("stdout must be utf-8");
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "stdout was not valid JSON ({e}):\nstdout:\n{text}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn has_reason(report: &Value, expected: &str) -> bool {
    report["failure_reasons"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(expected)))
}

fn assert_monotone_percentiles(node: &Value, label: &str) {
    let p50 = node["p50_ms"]
        .as_f64()
        .unwrap_or_else(|| panic!("{label}: missing finite p50_ms in {node}"));
    let p95 = node["p95_ms"]
        .as_f64()
        .unwrap_or_else(|| panic!("{label}: missing finite p95_ms in {node}"));
    let p99 = node["p99_ms"]
        .as_f64()
        .unwrap_or_else(|| panic!("{label}: missing finite p99_ms in {node}"));
    let max = node["max_ms"]
        .as_f64()
        .unwrap_or_else(|| panic!("{label}: missing finite max_ms in {node}"));
    assert!(
        p50 >= 0.0 && p50 <= p95 && p95 <= p99 && p99 <= max,
        "{label}: non-monotone latencies p50={p50} p95={p95} p99={p99} max={max}"
    );
}

fn http_get_ready(addr: &str, path: &str) -> bool {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut line).is_ok() && line.contains(" 200 ")
}

struct LiveServe {
    child: Child,
    base_url: String,
    token_files: Vec<PathBuf>,
    _dir: tempfile::TempDir,
}

impl Drop for LiveServe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl LiveServe {
    fn start() -> Self {
        let dir = tempfile::tempdir().expect("create tempdir");
        #[cfg(unix)]
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let tok_dir = dir.path().join("tokens");
        fs::create_dir_all(&tok_dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&tok_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let mut identities = Vec::new();
        let mut token_files = Vec::new();
        for (actor, token) in LIVE_ACTORS {
            let tf = tok_dir.join(format!("{actor}.tok"));
            write_mode_0600(&tf, format!("{token}\n").as_bytes());
            identities.push(json!({
                "role": "agent",
                "actor": actor,
                "token_file": tf.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "http"
            }));
            token_files.push(tf);
        }

        let id_file = dir.path().join("identities.json");
        let id_doc = json!({
            "schema": "rsia.identities.v1",
            "namespace": "default",
            "identities": identities
        });
        write_mode_0600(&id_file, id_doc.to_string().as_bytes());

        let bind = free_loopback_addr();
        let base_url = format!("http://{bind}");
        let stderr_path = dir.path().join("serve.stderr.log");
        let stderr_file = fs::File::create(&stderr_path).unwrap();
        let db_path = data_dir.join("rsia.sqlite3");

        let child = Command::new(locate_rsia_bin())
            .args([
                "serve",
                "--bind",
                &bind,
                "--data",
                db_path.to_str().unwrap(),
                "--namespace",
                "default",
            ])
            .env_remove("RSIA_HTTP_TOKEN")
            .env_remove("RSIA_HOST_TOKEN")
            .env_remove("RSIA_ADMIN_TOKEN_SHA256")
            .env("RSIA_AGENT_IDENTITIES_FILE", &id_file)
            .env("RSIA_ADMIN_TOKEN", LIVE_ADMIN_TOKEN)
            .env("RSIA_EVALUATOR_TOKEN", LIVE_EVAL_TOKEN)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .expect("spawn rsia serve");

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if http_get_ready(&bind, "/healthz") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "rsia serve failed to become ready; stderr={}",
                fs::read_to_string(&stderr_path).unwrap_or_default()
            );
            thread::sleep(Duration::from_millis(50));
        }

        Self {
            child,
            base_url,
            token_files,
            _dir: dir,
        }
    }
}

#[test]
fn mixed_bench_against_real_rsia_serve_three_actors_is_self_consistent() {
    let serve = LiveServe::start();

    // Concurrent 3-actor run against real rsia serve (CI asserts completion
    // and report self-consistency without gating on wall-clock 500 ms).
    let out = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &serve.base_url,
            "--agent-token-file",
            serve.token_files[0].to_str().unwrap(),
            "--agent-token-file",
            serve.token_files[1].to_str().unwrap(),
            "--agent-token-file",
            serve.token_files[2].to_str().unwrap(),
            "--requests",
            "240",
            "--prepare-keys",
            "30",
        ])
        .output()
        .expect("run rsia-bench mixed");

    assert!(
        out.status.success(),
        "expected exit 0 against live rsia serve; status={:?}\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    for (_, token) in LIVE_ACTORS {
        assert!(!stdout_str.contains(token), "token leaked in stdout");
        assert!(!stderr_str.contains(token), "token leaked in stderr");
    }

    let rep = parse_stdout_json(&out);
    assert_eq!(rep["report_kind"], "mixed_benchmark");
    assert_eq!(rep["contract_verdict"], "not_evaluated");
    assert_eq!(rep["functional_ok"], true, "{rep}");
    assert_eq!(rep["actors"], 3);
    assert_eq!(rep["concurrency"], 3);
    assert_eq!(rep["requests"], 240);
    assert_eq!(rep["min_mixed_requests"], 2000);
    assert_eq!(rep["insufficient_samples"], true);
    assert_eq!(rep["prepare_key_pool"], 30);
    assert_eq!(rep["distinct_runs_created"], 30);
    assert_eq!(rep["prepare_replays"], 90);
    assert_eq!(rep["successes"], 240);
    assert_eq!(rep["failures"], 0);
    assert_eq!(rep["shape_violations"], 0);
    assert_eq!(rep["response_size_violations"], 0);
    assert_eq!(rep["attribution_mismatches"], 0);
    assert_eq!(rep["replay_mismatches"], 0);
    assert_eq!(rep["thresholds"]["ratio_exact"], true);
    assert_eq!(rep["thresholds"]["prepare_p95_limit_ms"], 500.0);

    let by_tool = &rep["by_tool"];
    assert_eq!(by_tool["prepare"]["requests"], 120);
    assert_eq!(by_tool["prepare"]["successes"], 120);
    assert_eq!(by_tool["prepare"]["failures"], 0);
    assert_eq!(by_tool["prepare"]["new_runs"], 30);
    assert_eq!(by_tool["prepare"]["replays"], 90);
    assert_eq!(by_tool["feedback"]["requests"], 60);
    assert_eq!(by_tool["feedback"]["successes"], 60);
    assert_eq!(by_tool["propose"]["requests"], 30);
    assert_eq!(by_tool["propose"]["successes"], 30);
    assert_eq!(by_tool["inspect"]["requests"], 30);
    assert_eq!(by_tool["inspect"]["successes"], 30);

    assert_monotone_percentiles(&rep, "overall");
    for tool in ["prepare", "feedback", "propose", "inspect"] {
        assert_monotone_percentiles(&by_tool[tool], tool);
    }

    let by_actor = rep["by_actor"].as_array().expect("by_actor array");
    assert_eq!(by_actor.len(), 3);
    let actor_names: Vec<&str> = by_actor
        .iter()
        .map(|a| a["authenticated_actor"].as_str().unwrap())
        .collect();
    assert_eq!(
        actor_names,
        vec!["agent-alpha", "agent-beta", "agent-gamma"]
    );
    let actor_req_sum: u64 = by_actor
        .iter()
        .map(|a| a["requests"].as_u64().unwrap())
        .sum();
    assert_eq!(actor_req_sum, 240);
    let actor_runs_sum: u64 = by_actor
        .iter()
        .map(|a| a["distinct_runs"].as_u64().unwrap())
        .sum();
    assert_eq!(actor_runs_sum, 30);

    let env_obj = &rep["environment"];
    assert!(!env_obj["machine"].as_str().unwrap_or("").is_empty());
    assert!(!env_obj["os"].as_str().unwrap_or("").is_empty());
    assert!(!env_obj["arch"].as_str().unwrap_or("").is_empty());
    assert!(env_obj["cpu_cores"].as_u64().unwrap_or(0) >= 1);

    // Sequential interleaved mode (--concurrency 1) against the same live serve.
    let out_seq = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &serve.base_url,
            "--agent-token-file",
            serve.token_files[0].to_str().unwrap(),
            "--agent-token-file",
            serve.token_files[1].to_str().unwrap(),
            "--agent-token-file",
            serve.token_files[2].to_str().unwrap(),
            "--requests",
            "48",
            "--prepare-keys",
            "6",
            "--key-prefix",
            "seq-m",
            "--concurrency",
            "1",
        ])
        .output()
        .expect("run sequential mixed");
    assert!(out_seq.status.success(), "{out_seq:?}");
    let rep_seq = parse_stdout_json(&out_seq);
    assert_eq!(rep_seq["functional_ok"], true, "{rep_seq}");
    assert_eq!(rep_seq["concurrency"], 1);
    assert_eq!(rep_seq["distinct_runs_created"], 6);
    assert_eq!(rep_seq["prepare_replays"], 18);
    assert_eq!(rep_seq["attribution_mismatches"], 0);
    assert_eq!(rep_seq["replay_mismatches"], 0);
}

#[derive(Clone, Default)]
struct MockMixedConfig {
    token_to_actor: BTreeMap<String, String>,
    health_role: Option<String>,
    health_null_caller: bool,
    health_status: Option<u16>,
    wrong_owner_on_path: Option<String>,
    bad_shape_on_path: Option<String>,
    oversize_on_path: Option<String>,
    fail_status_on_path: Option<String>,
    cutoff_mid_body_on_path: Option<String>,
    corrupt_replay_run_id: bool,
    collapse_all_keys_same_run_id: bool,
    collapse_run_id_across_actors: bool,
    fail_nth_prepare: Option<usize>,
    prepare_delay: Option<Duration>,
    /// Close one connection, once, before answering a request at or after this global
    /// sequence number. Only a connection that already answered a request qualifies: the
    /// client retries a dropped reused connection, never a dropped fresh one.
    drop_idle_before_reply_on_seq: Option<usize>,
    /// Close one brand-new tool connection (`answered_on_conn == 0`), once, before
    /// answering its first `/v1/tools/*` request. Used to verify the client never
    /// retries a fresh-connection disconnect and records exactly one failure.
    drop_fresh_tool_before_reply_once: bool,
}

#[derive(Default)]
struct MockRecorded {
    paths: BTreeMap<String, usize>,
    prepare_keys: BTreeSet<String>,
    health_requests: usize,
    tool_requests: usize,
}

type KeyRunsMap = Arc<Mutex<BTreeMap<(String, String), (String, String)>>>;

fn spawn_mock_mixed_server(
    config: MockMixedConfig,
) -> (String, Arc<Mutex<MockRecorded>>, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let recorded = Arc::new(Mutex::new(MockRecorded::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let req_seq = Arc::new(AtomicUsize::new(0));
    let prepare_seq = Arc::new(AtomicUsize::new(0));
    let idle_drop_fired = Arc::new(AtomicBool::new(false));
    let fresh_drop_fired = Arc::new(AtomicBool::new(false));
    let key_runs: KeyRunsMap = Arc::new(Mutex::new(BTreeMap::new()));
    let run_owners: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let next_id = Arc::new(AtomicUsize::new(1));

    let rec_bg = Arc::clone(&recorded);
    let stop_bg = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let rec_c = Arc::clone(&rec_bg);
                    let cfg_c = config.clone();
                    let rseq = Arc::clone(&req_seq);
                    let pseq = Arc::clone(&prepare_seq);
                    let dfired = Arc::clone(&idle_drop_fired);
                    let ffired = Arc::clone(&fresh_drop_fired);
                    let kr = Arc::clone(&key_runs);
                    let ro = Arc::clone(&run_owners);
                    let nid = Arc::clone(&next_id);
                    thread::spawn(move || {
                        handle_mock_conn(
                            stream, rec_c, cfg_c, rseq, pseq, dfired, ffired, kr, ro, nid,
                        );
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

#[allow(clippy::too_many_arguments)]
fn handle_mock_conn(
    mut stream: TcpStream,
    recorded: Arc<Mutex<MockRecorded>>,
    config: MockMixedConfig,
    req_seq: Arc<AtomicUsize>,
    prepare_seq: Arc<AtomicUsize>,
    idle_drop_fired: Arc<AtomicBool>,
    fresh_drop_fired: Arc<AtomicBool>,
    key_runs: KeyRunsMap,
    run_owners: Arc<Mutex<BTreeMap<String, String>>>,
    next_id: Arc<AtomicUsize>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut answered_on_conn = 0usize;
    loop {
        let mut reader = BufReader::new(match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        });
        let mut req_line = String::new();
        match reader.read_line(&mut req_line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let path = parts.next().unwrap_or("").to_owned();

        let mut content_len = 0usize;
        let mut token = String::new();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                } else if k.eq_ignore_ascii_case("authorization")
                    && let Some(tok) = v.trim().strip_prefix("Bearer ")
                {
                    token = tok.to_owned();
                }
            }
        }
        let mut body_bytes = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body_bytes).is_err() {
            return;
        }
        drop(reader);

        let seq = req_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let was_fresh_conn = answered_on_conn == 0;
        if let Some(target_seq) = config.drop_idle_before_reply_on_seq
            && seq >= target_seq
            && answered_on_conn > 0
            && !idle_drop_fired.swap(true, Ordering::Relaxed)
        {
            return;
        }
        answered_on_conn += 1;

        let actor = config.token_to_actor.get(&token).cloned();
        if method == "GET" && path == "/v2/health" {
            recorded.lock().unwrap().health_requests += 1;
            let status = config.health_status.unwrap_or(200);
            let body = if status != 200 {
                json!({"code": "invalid_bearer_token", "message": "unauthorized"}).to_string()
            } else if config.health_null_caller {
                json!({"schema": "rsia.health.v2", "caller": Value::Null}).to_string()
            } else if let Some(actor_name) = actor {
                let role = config.health_role.as_deref().unwrap_or("agent");
                json!({
                    "schema": "rsia.health.v2",
                    "caller": {"role": role, "actor": actor_name, "host_class": "claude-code", "ingress": "http"}
                })
                .to_string()
            } else {
                let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"code\":\"invalid_bearer_token\"}";
                let _ = stream.write_all(resp.as_bytes());
                return;
            };
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            if stream.write_all(resp.as_bytes()).is_err() {
                return;
            }
            continue;
        }

        {
            let mut rec = recorded.lock().unwrap();
            *rec.paths.entry(path.clone()).or_default() += 1;
            rec.tool_requests += 1;
        }

        if config.drop_fresh_tool_before_reply_once
            && was_fresh_conn
            && !fresh_drop_fired.swap(true, Ordering::Relaxed)
        {
            return;
        }

        let Some(actor_name) = actor else {
            let body = r#"{"code":"invalid_bearer_token"}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            return;
        };

        if config.cutoff_mid_body_on_path.as_deref() == Some(path.as_str()) {
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 120\r\nConnection: close\r\n\r\n{\"partial\":";
            let _ = stream.write_all(resp.as_bytes());
            return;
        }

        if config.fail_status_on_path.as_deref() == Some(path.as_str()) {
            let body = r#"{"code":"internal_error"}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            if stream.write_all(resp.as_bytes()).is_err() {
                return;
            }
            continue;
        }

        if config.oversize_on_path.as_deref() == Some(path.as_str()) {
            let pad = "x".repeat(458_800);
            let body = json!({"id": "big", "owner": actor_name, "pad": pad}).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            return;
        }

        if config.bad_shape_on_path.as_deref() == Some(path.as_str()) {
            let body = "{}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                body.len()
            );
            if stream.write_all(resp.as_bytes()).is_err() {
                return;
            }
            continue;
        }

        let req_json: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
        let resp_owner = if config.wrong_owner_on_path.as_deref() == Some(path.as_str()) {
            "wrong-actor".to_owned()
        } else {
            actor_name.clone()
        };

        let body = match path.as_str() {
            "/v1/tools/prepare" => {
                if let Some(delay) = config.prepare_delay {
                    thread::sleep(delay);
                }
                let p_num = prepare_seq.fetch_add(1, Ordering::Relaxed) + 1;
                if config.fail_nth_prepare == Some(p_num) {
                    let err_body = r#"{"code":"internal_error"}"#;
                    let resp = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{err_body}",
                        err_body.len()
                    );
                    if stream.write_all(resp.as_bytes()).is_err() {
                        return;
                    }
                    continue;
                }
                let rk = req_json["request_key"].as_str().unwrap_or("").to_owned();
                recorded.lock().unwrap().prepare_keys.insert(rk.clone());
                let (map_actor, map_rk) = if config.collapse_all_keys_same_run_id {
                    (String::new(), String::new())
                } else if config.collapse_run_id_across_actors {
                    let slot_suffix = rk.rsplit('-').next().unwrap_or("").to_owned();
                    (String::new(), slot_suffix)
                } else {
                    (actor_name.clone(), rk)
                };
                let mut map = key_runs.lock().unwrap();
                let (run_id, snap_id) = if let Some((existing_run, existing_snap)) =
                    map.get(&(map_actor.clone(), map_rk.clone()))
                {
                    if config.corrupt_replay_run_id {
                        (format!("{existing_run}-mutated"), existing_snap.clone())
                    } else {
                        (existing_run.clone(), existing_snap.clone())
                    }
                } else {
                    let id_num = next_id.fetch_add(1, Ordering::Relaxed);
                    let run_id = format!("run-{id_num}");
                    let snap_id = format!("snap-{id_num}");
                    map.insert((map_actor, map_rk), (run_id.clone(), snap_id.clone()));
                    run_owners
                        .lock()
                        .unwrap()
                        .insert(run_id.clone(), actor_name.clone());
                    (run_id, snap_id)
                };
                json!({
                    "run": {
                        "id": run_id,
                        "owner": resp_owner,
                        "snapshot_id": snap_id
                    },
                    "skills": []
                })
                .to_string()
            }
            "/v1/tools/feedback" => {
                let id_num = next_id.fetch_add(1, Ordering::Relaxed);
                let run_id = req_json["run_id"].as_str().unwrap_or("");
                json!({
                    "id": format!("fb-{id_num}"),
                    "owner": resp_owner,
                    "run_id": run_id
                })
                .to_string()
            }
            "/v1/tools/propose" => {
                let id_num = next_id.fetch_add(1, Ordering::Relaxed);
                json!({
                    "id": format!("cand-{id_num}"),
                    "owner": resp_owner
                })
                .to_string()
            }
            "/v1/tools/inspect" => {
                let id = req_json["id"].as_str().unwrap_or("");
                json!({
                    "id": id,
                    "owner": resp_owner
                })
                .to_string()
            }
            _ => {
                let body = r#"{"code":"not_found"}"#;
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                continue;
            }
        };

        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(resp.as_bytes()).is_err() {
            return;
        }
    }
}

fn write_three_mock_tokens(dir: &Path) -> (Vec<PathBuf>, BTreeMap<String, String>) {
    let mut paths = Vec::new();
    let mut map = BTreeMap::new();
    for (actor, token) in LIVE_ACTORS {
        let p = dir.join(format!("{actor}.tok"));
        fs::write(&p, format!("{token}\n")).unwrap();
        paths.push(p);
        map.insert(token.to_owned(), actor.to_owned());
    }
    (paths, map)
}

#[test]
fn mixed_bench_mock_accept_and_reject_matrix() {
    let dir = tempfile::tempdir().unwrap();
    let (toks, token_map) = write_three_mock_tokens(dir.path());

    // 1. CLI validation rejections against a live mock server (all exit 2,
    // zero /v2/health and zero tool requests, specific stderr diagnostic).
    let (url_cli, rec_cli, stop_cli) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        ..Default::default()
    });
    for bad_endpoint in [
        "http://example.com:7788",
        "http://localhost:7788",
        "https://127.0.0.1:7788",
        "http://127.0.0.1:7788/v1",
    ] {
        let out = Command::new(BIN)
            .args([
                "mixed",
                "--endpoint",
                bad_endpoint,
                "--agent-token-file",
                toks[0].to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "endpoint {bad_endpoint}");
    }

    // Inline token flag forbidden (MT-08).
    let out_inline = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_cli,
            "--agent-token",
            "secret-should-be-rejected",
        ])
        .output()
        .unwrap();
    assert_eq!(out_inline.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_inline.stderr).contains("unknown flag: --agent-token"),
        "{}",
        String::from_utf8_lossy(&out_inline.stderr)
    );

    // Missing token file.
    let out_no_tok = Command::new(BIN)
        .args(["mixed", "--endpoint", &url_cli])
        .output()
        .unwrap();
    assert_eq!(out_no_tok.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_no_tok.stderr).contains("--agent-token-file"));

    // Duplicate bearer tokens across multiple files.
    let dup_tok = dir.path().join("dup.tok");
    fs::write(&dup_tok, format!("{}\n", LIVE_ACTORS[0].1)).unwrap();
    let out_dup = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_cli,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--agent-token-file",
            dup_tok.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_dup.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_dup.stderr).contains("duplicate bearer token"),
        "{}",
        String::from_utf8_lossy(&out_dup.stderr)
    );

    // prepare-keys < actors, concurrency out of bounds, bad key-prefix, too few prepares for actors.
    let out_bad_keys = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_cli,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--agent-token-file",
            toks[1].to_str().unwrap(),
            "--prepare-keys",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad_keys.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_bad_keys.stderr).contains("--prepare-keys"),
        "{}",
        String::from_utf8_lossy(&out_bad_keys.stderr)
    );

    let out_bad_conc = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_cli,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--concurrency",
            "6",
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad_conc.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_bad_conc.stderr).contains("--concurrency must be in 1..="),
        "{}",
        String::from_utf8_lossy(&out_bad_conc.stderr)
    );

    let out_bad_prefix = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_cli,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--key-prefix",
            "bad/prefix",
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad_prefix.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_bad_prefix.stderr).contains("--key-prefix"),
        "{}",
        String::from_utf8_lossy(&out_bad_prefix.stderr)
    );

    let tok_fourth = dir.path().join("agent-delta.tok");
    fs::write(&tok_fourth, "tok_bench_mixed_delta_0123456789abcdef\n").unwrap();
    let out_too_few_prep = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_cli,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--agent-token-file",
            toks[1].to_str().unwrap(),
            "--agent-token-file",
            toks[2].to_str().unwrap(),
            "--agent-token-file",
            tok_fourth.to_str().unwrap(),
            "--requests",
            "4",
            "--prepare-keys",
            "4",
        ])
        .output()
        .unwrap();
    assert_eq!(out_too_few_prep.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_too_few_prep.stderr).contains("prepare calls"),
        "{}",
        String::from_utf8_lossy(&out_too_few_prep.stderr)
    );

    {
        let rec = rec_cli.lock().unwrap();
        assert_eq!(
            rec.health_requests, 0,
            "CLI rejections must not probe /v2/health"
        );
        assert_eq!(rec.tool_requests, 0, "CLI rejections must not invoke tools");
    }
    stop_cli.store(true, Ordering::Relaxed);

    // 2. Full plan2:D-45 2,000-request 3-actor run against fast mock with --enforce-thresholds -> exit 0.
    let (url_ok, rec_ok, stop_ok) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        drop_idle_before_reply_on_seq: Some(7),
        ..Default::default()
    });
    let out_ok = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_ok,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--agent-token-file",
            toks[1].to_str().unwrap(),
            "--agent-token-file",
            toks[2].to_str().unwrap(),
            "--enforce-thresholds",
        ])
        .output()
        .unwrap();
    assert!(
        out_ok.status.success(),
        "full 2000-req mock failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ok.stdout),
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let rep_ok = parse_stdout_json(&out_ok);
    assert_eq!(rep_ok["functional_ok"], true);
    assert_eq!(rep_ok["thresholds_met"], true, "{rep_ok}");
    assert_eq!(rep_ok["insufficient_samples"], false);
    assert_eq!(rep_ok["requests"], 2000);
    assert_eq!(rep_ok["distinct_runs_created"], 300);
    assert_eq!(rep_ok["prepare_replays"], 700);
    assert_eq!(rep_ok["by_tool"]["prepare"]["requests"], 1000);
    assert_eq!(rep_ok["by_tool"]["feedback"]["requests"], 500);
    assert_eq!(rep_ok["by_tool"]["propose"]["requests"], 250);
    assert_eq!(rep_ok["by_tool"]["inspect"]["requests"], 250);
    assert!(rep_ok["retries"].as_u64().unwrap() >= 1, "{rep_ok}");
    {
        let rec = rec_ok.lock().unwrap();
        assert_eq!(rec.prepare_keys.len(), 300);
        for a in 0..3 {
            assert!(rec.prepare_keys.contains(&format!("bench-m-{a}-0")));
            assert!(rec.prepare_keys.contains(&format!("bench-m-{a}-99")));
        }
    }
    stop_ok.store(true, Ordering::Relaxed);

    // 3. Preflight /v2/health rejections: non-agent role & multi-actor against single-identity null caller.
    let (url_role, rec_role, stop_role) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        health_role: Some("observer".to_owned()),
        ..Default::default()
    });
    let out_role = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_role,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "8",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out_role.status.code(), Some(2));
    assert_eq!(rec_role.lock().unwrap().tool_requests, 0);
    stop_role.store(true, Ordering::Relaxed);

    let (url_null, rec_null, stop_null) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        health_null_caller: true,
        ..Default::default()
    });
    let out_null = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_null,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--agent-token-file",
            toks[1].to_str().unwrap(),
            "--requests",
            "8",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out_null.status.code(), Some(2));
    assert_eq!(rec_null.lock().unwrap().tool_requests, 0);
    stop_null.store(true, Ordering::Relaxed);

    // 401 on /v2/health -> fails fast with exit 2, zero tool requests, zero token leak.
    let (url_401, rec_401, stop_401) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        health_status: Some(401),
        ..Default::default()
    });
    let out_401 = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_401,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "8",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out_401.status.code(), Some(2));
    assert_eq!(rec_401.lock().unwrap().tool_requests, 0);
    let err_401 = String::from_utf8_lossy(&out_401.stderr);
    assert!(
        !err_401.contains(LIVE_ACTORS[0].1),
        "token leaked in 401 stderr"
    );
    stop_401.store(true, Ordering::Relaxed);

    // Distinct tokens resolving to the same authenticated actor on /v2/health -> exit 2, zero tool requests.
    let mut dup_actor_map = BTreeMap::new();
    dup_actor_map.insert(LIVE_ACTORS[0].1.to_owned(), "agent-same".to_owned());
    dup_actor_map.insert(LIVE_ACTORS[1].1.to_owned(), "agent-same".to_owned());
    let (url_dup_actor, rec_dup_actor, stop_dup_actor) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: dup_actor_map,
        ..Default::default()
    });
    let out_dup_actor = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_dup_actor,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--agent-token-file",
            toks[1].to_str().unwrap(),
            "--requests",
            "8",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out_dup_actor.status.code(), Some(2));
    assert_eq!(rec_dup_actor.lock().unwrap().tool_requests, 0);
    stop_dup_actor.store(true, Ordering::Relaxed);

    // 4. Attribution mismatch -> functional_ok=false, exit 1.
    let (url_attr, _, stop_attr) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        wrong_owner_on_path: Some("/v1/tools/feedback".to_owned()),
        ..Default::default()
    });
    let out_attr = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_attr,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--agent-token-file",
            toks[1].to_str().unwrap(),
            "--agent-token-file",
            toks[2].to_str().unwrap(),
            "--requests",
            "24",
            "--prepare-keys",
            "6",
        ])
        .output()
        .unwrap();
    assert_eq!(out_attr.status.code(), Some(1));
    let rep_attr = parse_stdout_json(&out_attr);
    assert_eq!(rep_attr["functional_ok"], false);
    assert!(rep_attr["attribution_mismatches"].as_u64().unwrap() >= 1);
    assert!(has_reason(&rep_attr, "attribution_mismatches"));
    stop_attr.store(true, Ordering::Relaxed);

    // 5. Replay run_id mismatch -> replay_mismatches >= 1, exit 1.
    let (url_rep, _, stop_rep) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        corrupt_replay_run_id: true,
        ..Default::default()
    });
    let out_rep = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_rep,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "16",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out_rep.status.code(), Some(1));
    let rep_rep = parse_stdout_json(&out_rep);
    assert_eq!(rep_rep["functional_ok"], false);
    assert!(rep_rep["replay_mismatches"].as_u64().unwrap() >= 1);
    assert!(has_reason(&rep_rep, "replay_mismatches"));
    stop_rep.store(true, Ordering::Relaxed);

    // 6. Malformed response shape -> shape_violations >= 1, exit 1.
    let (url_shape, _, stop_shape) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        bad_shape_on_path: Some("/v1/tools/propose".to_owned()),
        ..Default::default()
    });
    let out_shape = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_shape,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "16",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out_shape.status.code(), Some(1));
    let rep_shape = parse_stdout_json(&out_shape);
    assert_eq!(rep_shape["functional_ok"], false);
    assert!(rep_shape["shape_violations"].as_u64().unwrap() >= 1);
    assert!(has_reason(&rep_shape, "shape_violations"));
    stop_shape.store(true, Ordering::Relaxed);

    // 7. Oversize response (> 448 KiB) -> response_size_violations >= 1, exit 1.
    let (url_big, _, stop_big) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        oversize_on_path: Some("/v1/tools/inspect".to_owned()),
        ..Default::default()
    });
    let out_big = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_big,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "16",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out_big.status.code(), Some(1));
    let rep_big = parse_stdout_json(&out_big);
    assert_eq!(rep_big["functional_ok"], false);
    assert!(rep_big["response_size_violations"].as_u64().unwrap() >= 1);
    assert!(has_reason(&rep_big, "response_size_violations"));
    stop_big.store(true, Ordering::Relaxed);

    // 8. HTTP 500 & mid-body cutoff -> failures >= 1, exit 1.
    let (url_500, _, stop_500) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        fail_status_on_path: Some("/v1/tools/feedback".to_owned()),
        ..Default::default()
    });
    let out_500 = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_500,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "16",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out_500.status.code(), Some(1));
    let rep_500 = parse_stdout_json(&out_500);
    assert_eq!(rep_500["functional_ok"], false);
    assert!(rep_500["failures"].as_u64().unwrap() >= 1);
    stop_500.store(true, Ordering::Relaxed);

    let (url_cut, _, stop_cut) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        cutoff_mid_body_on_path: Some("/v1/tools/propose".to_owned()),
        ..Default::default()
    });
    let out_cut = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_cut,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "16",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(out_cut.status.code(), Some(1));
    let rep_cut = parse_stdout_json(&out_cut);
    assert_eq!(rep_cut["functional_ok"], false);
    assert!(rep_cut["failures"].as_u64().unwrap() >= 1);
    stop_cut.store(true, Ordering::Relaxed);

    // 9. Slow prepare latency: informational exit 0 by default, exit 1 with --enforce-thresholds.
    let (url_slow, _, stop_slow) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map,
        prepare_delay: Some(Duration::from_millis(6)),
        ..Default::default()
    });
    let out_slow_info = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_slow,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "16",
            "--prepare-keys",
            "2",
            "--prepare-p95-limit-ms",
            "1.0",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_slow_info.status.code(),
        Some(0),
        "default mode must not fail CI on wall-clock p95: {}",
        String::from_utf8_lossy(&out_slow_info.stdout)
    );
    let rep_slow_info = parse_stdout_json(&out_slow_info);
    assert_eq!(rep_slow_info["functional_ok"], true);
    assert_eq!(rep_slow_info["thresholds_met"], false);
    assert_eq!(
        rep_slow_info["thresholds"]["prepare_p95_within_limit"],
        false
    );
    assert!(has_reason(&rep_slow_info, "prepare_p95_exceeded"));

    let out_slow_enforced = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_slow,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "16",
            "--prepare-keys",
            "2",
            "--prepare-p95-limit-ms",
            "1.0",
            "--enforce-thresholds",
        ])
        .output()
        .unwrap();
    assert_eq!(out_slow_enforced.status.code(), Some(1));
    let rep_slow_enforced = parse_stdout_json(&out_slow_enforced);
    assert_eq!(rep_slow_enforced["thresholds_met"], false);
    assert!(has_reason(&rep_slow_enforced, "prepare_p95_exceeded"));
    stop_slow.store(true, Ordering::Relaxed);
}

#[test]
fn mixed_bench_rejects_duplicate_run_ids_across_keys_and_actors_and_failed_prepare_p95() {
    let dir = tempfile::tempdir().unwrap();
    let mut token_map = BTreeMap::new();
    let mut toks = Vec::new();
    for (actor, tok) in LIVE_ACTORS {
        let p = dir.path().join(format!("{actor}.tok"));
        write_mode_0600(&p, format!("{tok}\n").as_bytes());
        token_map.insert(tok.to_owned(), actor.to_owned());
        toks.push(p);
    }

    // 1. Different keys returning the exact same run_id (all keys collapsed to 1 run) ->
    //    must fail with exit 1, functional_ok=false, distinct_runs_created=1 (not 6),
    //    duplicate_run_ids >= 1.
    let (url_dup_key, _, stop_dup_key) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        collapse_all_keys_same_run_id: true,
        ..Default::default()
    });
    let out_dup_key = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_dup_key,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--agent-token-file",
            toks[1].to_str().unwrap(),
            "--agent-token-file",
            toks[2].to_str().unwrap(),
            "--requests",
            "48",
            "--prepare-keys",
            "6",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_dup_key.status.code(),
        Some(1),
        "duplicate run_id across distinct keys must exit non-zero: {}",
        String::from_utf8_lossy(&out_dup_key.stdout)
    );
    let rep_dup_key = parse_stdout_json(&out_dup_key);
    assert_eq!(rep_dup_key["functional_ok"], false, "{rep_dup_key}");
    assert_eq!(rep_dup_key["thresholds_met"], false, "{rep_dup_key}");
    assert_eq!(rep_dup_key["distinct_runs_created"], 1, "{rep_dup_key}");
    assert!(
        rep_dup_key["duplicate_run_ids"].as_u64().unwrap_or(0) >= 1,
        "expected duplicate_run_ids >= 1: {rep_dup_key}"
    );
    assert!(
        has_reason(&rep_dup_key, "duplicate_run_ids"),
        "expected duplicate_run_ids failure reason: {rep_dup_key}"
    );
    // 1b. Single-actor case (2 distinct keys for 1 actor both returning the same run_id) ->
    //     proves intra-actor deduplication catches duplicates without cross-actor overlap.
    let out_dup_single = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_dup_key,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "16",
            "--prepare-keys",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_dup_single.status.code(),
        Some(1),
        "single-actor duplicate run_id across distinct keys must exit non-zero: {}",
        String::from_utf8_lossy(&out_dup_single.stdout)
    );
    let rep_dup_single = parse_stdout_json(&out_dup_single);
    assert_eq!(rep_dup_single["functional_ok"], false, "{rep_dup_single}");
    assert_eq!(
        rep_dup_single["distinct_runs_created"], 1,
        "{rep_dup_single}"
    );
    assert!(
        rep_dup_single["duplicate_run_ids"].as_u64().unwrap_or(0) >= 1,
        "{rep_dup_single}"
    );
    assert!(
        has_reason(&rep_dup_single, "duplicate_run_ids"),
        "{rep_dup_single}"
    );
    stop_dup_key.store(true, Ordering::Relaxed);

    // 2. Different actors receiving identical run_ids across distinct keys ->
    //    must fail with exit 1, functional_ok=false, distinct_runs_created=2 (not 4),
    //    duplicate_run_ids >= 2.
    let (url_dup_actor, _, stop_dup_actor) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map.clone(),
        collapse_run_id_across_actors: true,
        ..Default::default()
    });
    let out_dup_actor = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_dup_actor,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--agent-token-file",
            toks[1].to_str().unwrap(),
            "--requests",
            "32",
            "--prepare-keys",
            "4",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_dup_actor.status.code(),
        Some(1),
        "duplicate run_id across distinct actors must exit non-zero: {}",
        String::from_utf8_lossy(&out_dup_actor.stdout)
    );
    let rep_dup_actor = parse_stdout_json(&out_dup_actor);
    assert_eq!(rep_dup_actor["functional_ok"], false, "{rep_dup_actor}");
    assert_eq!(rep_dup_actor["distinct_runs_created"], 2, "{rep_dup_actor}");
    assert!(
        rep_dup_actor["duplicate_run_ids"].as_u64().unwrap_or(0) >= 2,
        "expected cross-actor duplicate_run_ids >= 2: {rep_dup_actor}"
    );
    assert!(
        has_reason(&rep_dup_actor, "duplicate_run_ids"),
        "expected duplicate_run_ids failure reason: {rep_dup_actor}"
    );
    stop_dup_actor.store(true, Ordering::Relaxed);

    // 3. Single prepare failure (< 5% of prepares, 1/40) must NOT report
    //    `prepare_p95_within_limit == true` even when all 39 successes are fast.
    let (url_fail_one, _, stop_fail_one) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map,
        fail_nth_prepare: Some(40),
        ..Default::default()
    });
    let out_fail_one = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url_fail_one,
            "--agent-token-file",
            toks[0].to_str().unwrap(),
            "--requests",
            "80",
            "--prepare-keys",
            "4",
            "--prepare-p95-limit-ms",
            "500.0",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_fail_one.status.code(),
        Some(1),
        "failed prepare must exit non-zero: {}",
        String::from_utf8_lossy(&out_fail_one.stdout)
    );
    let rep_fail_one = parse_stdout_json(&out_fail_one);
    assert_eq!(rep_fail_one["functional_ok"], false, "{rep_fail_one}");
    assert_eq!(rep_fail_one["by_tool"]["prepare"]["requests"], 40);
    assert_eq!(rep_fail_one["by_tool"]["prepare"]["successes"], 39);
    assert_eq!(rep_fail_one["by_tool"]["prepare"]["failures"], 1);
    assert_eq!(
        rep_fail_one["thresholds"]["prepare_p95_within_limit"], false,
        "any prepare failure must disqualify prepare_p95_within_limit: {rep_fail_one}"
    );
    assert!(
        has_reason(&rep_fail_one, "prepare_p95_exceeded"),
        "expected prepare_p95_exceeded when prepare fails: {rep_fail_one}"
    );
    stop_fail_one.store(true, Ordering::Relaxed);
}

#[test]
fn mixed_bench_fresh_connection_disconnect_does_not_retry_and_records_one_failure() {
    let dir = tempfile::tempdir().unwrap();
    let mut token_map = BTreeMap::new();
    let (actor, tok) = LIVE_ACTORS[0];
    let tok_path = dir.path().join(format!("{actor}.tok"));
    write_mode_0600(&tok_path, format!("{tok}\n").as_bytes());
    token_map.insert(tok.to_owned(), actor.to_owned());

    let (url, recorded, stop) = spawn_mock_mixed_server(MockMixedConfig {
        token_to_actor: token_map,
        drop_fresh_tool_before_reply_once: true,
        ..Default::default()
    });
    let out = Command::new(BIN)
        .args([
            "mixed",
            "--endpoint",
            &url,
            "--agent-token-file",
            tok_path.to_str().unwrap(),
            "--requests",
            "16",
            "--prepare-keys",
            "2",
            "--concurrency",
            "1",
        ])
        .output()
        .unwrap();
    stop.store(true, Ordering::Relaxed);

    assert_eq!(
        out.status.code(),
        Some(1),
        "fresh-connection disconnect must fail with exit 1: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let rep = parse_stdout_json(&out);
    assert_eq!(rep["functional_ok"], false, "{rep}");
    assert_eq!(rep["requests"], 16, "{rep}");
    assert_eq!(rep["successes"], 15, "{rep}");
    assert_eq!(rep["failures"], 1, "{rep}");
    assert_eq!(
        rep["retries"], 0,
        "client must never retry a disconnect on a fresh connection: {rep}"
    );
    assert_eq!(
        recorded.lock().unwrap().tool_requests,
        16,
        "server must observe exactly 16 tool attempts (zero retries)"
    );
}
