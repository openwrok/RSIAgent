//! Integration tests for `rsia-bench cas` (`plan2:P1-5`, `plan2:D-45`,
//! `plan2:A1-06`, `plan2:A1-12`, `plan2:A1-20`).
//!
//! Every mock HTTP response in this file serializes the real RSIAgent wire
//! types (`HealthResponseV1`, `HealthResponseV2`, `CreateBankResponse`,
//! `ConfigureBankResponse`, `Prepared`, `IngestResponse`, `FeedbackRecord`,
//! `Candidate`, `Run`) and every incoming `POST /v1/host/memory/ingest_trace`
//! request is validated by `evo_engine::memory_ingest::parse_ingest_request`.

use evo_core::contract::CapabilityLevel;
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{
    ArtifactKind, Candidate, CandidateState, FailureClass, Feedback, FeedbackRecord, Outcome,
    Prepared, Proposal, Role, Run, ServiceRunIngress, hash,
};
use evo_engine::memory_ingest::parse_ingest_request;
use evo_http::{
    AuthRole, CredentialReachability, HealthCaller, HealthResponseV1, HealthResponseV2,
};
use evo_storage::memory::banks::{ConfigureBankResponse, CreateBankResponse};
use evo_storage::memory::ingest::{IngestResponse, IngestStatus, IngestedRecord};
use rsia_bench::cas::{
    BenchMode, CasConfig, LoadProfile, execute_http_cas_workload, parse_loopback_endpoint,
    run_http_cas, run_storage_cas, run_storage_cas_with_permit,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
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

const ADMIN_TOKEN: &str = "tok_cas_admin_0123456789abcdef0123";
const HOST_TOKEN: &str = "tok_cas_host_0123456789abcdef01234";
const AGENT_TOKENS: [(&str, &str); 3] = [
    ("agent-alpha", "tok_cas_alpha_0123456789abcdef0123"),
    ("agent-beta", "tok_cas_beta_0123456789abcdef01234"),
    ("agent-gamma", "tok_cas_gamma_0123456789abcdef0123"),
];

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
    admin_token_file: PathBuf,
    host_token_file: PathBuf,
    agent_token_files: Vec<PathBuf>,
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

        let admin_token_file = tok_dir.join("admin.tok");
        write_mode_0600(&admin_token_file, format!("{ADMIN_TOKEN}\n").as_bytes());
        let host_token_file = tok_dir.join("host.tok");
        write_mode_0600(&host_token_file, format!("{HOST_TOKEN}\n").as_bytes());

        let mut identities = vec![json!({
            "role": "host",
            "actor": "host-claude",
            "token_file": host_token_file.to_str().unwrap(),
            "host_class": "claude-code"
        })];
        let mut agent_token_files = Vec::new();
        for (actor, token) in AGENT_TOKENS {
            let tf = tok_dir.join(format!("{actor}.tok"));
            write_mode_0600(&tf, format!("{token}\n").as_bytes());
            identities.push(json!({
                "role": "agent",
                "actor": actor,
                "token_file": tf.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "http"
            }));
            agent_token_files.push(tf);
        }

        let id_file = dir.path().join("identities.json");
        write_mode_0600(
            &id_file,
            json!({
                "schema": "rsia.identities.v1",
                "namespace": "default",
                "identities": identities
            })
            .to_string()
            .as_bytes(),
        );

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
            .env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("RSIA_EVALUATOR_TOKEN", "tok_cas_eval_0123456789abcdef0123")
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
            admin_token_file,
            host_token_file,
            agent_token_files,
            _dir: dir,
        }
    }
}

#[derive(Clone, Default)]
struct RealWireMockConfig {
    /// Leave `extraction_enabled = false` in `memory.bank.configure` response.
    leave_extraction_disabled: bool,
    /// Return legacy fake top-level `{"id": ..., "snapshot_id": ...}` on `/v1/tools/prepare`.
    legacy_flat_prepare_shape: bool,
    /// Return legacy fake `{"ok": true}` on `/v1/tools/feedback`, `/v1/tools/propose`, `/v1/tools/inspect`.
    legacy_ok_mixed_shape: bool,
    /// Simulate a lost write by returning `replayed: false` on replay for the first ingest.
    drop_first_ingest_on_replay: bool,
    /// Return 503 `extraction_budget_exceeded` on every measured ingest.
    fail_ingests_503: bool,
}

#[derive(Default)]
struct RealWireMockRecorded {
    bank_creates: usize,
    bank_configures: usize,
    bank_extraction_enabled: BTreeMap<String, bool>,
    ingest_parse_errors: Vec<String>,
    ingest_requests: usize,
    replay_checks: usize,
    paths: BTreeMap<String, usize>,
}

type IngestsMap = Arc<Mutex<BTreeMap<(String, String, String), IngestResponse>>>;

fn spawn_real_wire_mock(
    cfg: RealWireMockConfig,
) -> (String, Arc<Mutex<RealWireMockRecorded>>, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let recorded = Arc::new(Mutex::new(RealWireMockRecorded::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let banks_map: Arc<Mutex<BTreeMap<String, (String, String)>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let prepare_map: Arc<Mutex<BTreeMap<(String, String), Run>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let run_by_id: Arc<Mutex<BTreeMap<String, Run>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let ingests_map: IngestsMap = Arc::new(Mutex::new(BTreeMap::new()));
    let dropped_once = Arc::new(AtomicBool::new(false));
    let seq = Arc::new(AtomicUsize::new(1));

    let rec_bg = Arc::clone(&recorded);
    let stop_bg = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let rec_c = Arc::clone(&rec_bg);
                    let cfg_c = cfg.clone();
                    let bm = Arc::clone(&banks_map);
                    let pm = Arc::clone(&prepare_map);
                    let rm = Arc::clone(&run_by_id);
                    let im = Arc::clone(&ingests_map);
                    let dro = Arc::clone(&dropped_once);
                    let sq = Arc::clone(&seq);
                    thread::spawn(move || {
                        handle_real_wire_conn(stream, rec_c, cfg_c, bm, pm, rm, im, dro, sq);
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

fn auth_caller(token: &str) -> Option<(AuthRole, String)> {
    if token == ADMIN_TOKEN {
        return Some((AuthRole::Core(Role::Admin), "service-admin".to_owned()));
    }
    if token == HOST_TOKEN {
        return Some((
            AuthRole::Core(Role::Host),
            "reference-host-gateway".to_owned(),
        ));
    }
    for (actor, tok) in AGENT_TOKENS {
        if token == tok {
            return Some((AuthRole::Core(Role::Agent), actor.to_owned()));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn handle_real_wire_conn(
    mut stream: TcpStream,
    recorded: Arc<Mutex<RealWireMockRecorded>>,
    cfg: RealWireMockConfig,
    banks_map: Arc<Mutex<BTreeMap<String, (String, String)>>>,
    prepare_map: Arc<Mutex<BTreeMap<(String, String), Run>>>,
    run_by_id: Arc<Mutex<BTreeMap<String, Run>>>,
    ingests_map: IngestsMap,
    dropped_once: Arc<AtomicBool>,
    seq: Arc<AtomicUsize>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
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

        *recorded
            .lock()
            .unwrap()
            .paths
            .entry(path.clone())
            .or_default() += 1;

        let Some((role, actor)) = auth_caller(&token) else {
            let body = r#"{"error":{"code":"unauthorized"}}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            return;
        };

        let (status, resp_body) = match (method.as_str(), path.as_str()) {
            // Exact real HealthResponseV1 wire shape (NO `capacity` field!).
            ("GET", "/v1/health") => {
                let h = HealthResponseV1 {
                    version: "0.2.0".to_owned(),
                    git_sha: "0000000000000000000000000000000000000000".to_owned(),
                    schema_digests: BTreeMap::new(),
                    guarantee_tier: "default_local_single_tenant".to_owned(),
                    capability_level: CapabilityLevel::ToolOnly,
                    host_claims: "none".to_owned(),
                    bank_epoch_id: None,
                    enabled_capabilities: vec![],
                };
                (200, serde_json::to_string(&h).unwrap())
            }
            // Exact real HealthResponseV2 wire shape.
            ("GET", "/v2/health") => {
                let h = HealthResponseV2 {
                    version: "0.2.0".to_owned(),
                    git_sha: "0000000000000000000000000000000000000000".to_owned(),
                    schema_digests: BTreeMap::new(),
                    guarantee_tier: "default_local_single_tenant".to_owned(),
                    capability_level: CapabilityLevel::ToolOnly,
                    host_claims: "none".to_owned(),
                    bank_epoch_id: None,
                    enabled_capabilities: vec![],
                    caller: Some(HealthCaller {
                        actor: actor.clone(),
                        role,
                        host_class: (role == AuthRole::Core(Role::Agent))
                            .then(|| "claude-code".to_owned()),
                        ingress: (role == AuthRole::Core(Role::Agent)).then(|| "http".to_owned()),
                    }),
                    credential_isolation: "none".to_owned(),
                    self_approval_prevented: false,
                    credential_reachability: CredentialReachability::Unmeasured,
                    eval_arm_sha256: None,
                    memory_banks: None,
                    delivery_mismatch: None,
                };
                (200, serde_json::to_string(&h).unwrap())
            }
            ("POST", "/v1/manage/memory.bank.create") => {
                let req: Value = serde_json::from_slice(&body_bytes).unwrap();
                let rk = req["request_key"].as_str().unwrap().to_owned();
                let mut map = banks_map.lock().unwrap();
                let (bank_id, epoch_id, replayed) = if let Some((b, e)) = map.get(&rk) {
                    (b.clone(), e.clone(), true)
                } else {
                    let n = seq.fetch_add(1, Ordering::Relaxed);
                    let b = format!("bank_{:032x}", n);
                    let e = format!("epoch_{:032x}", n);
                    map.insert(rk, (b.clone(), e.clone()));
                    let mut rec = recorded.lock().unwrap();
                    rec.bank_creates += 1;
                    rec.bank_extraction_enabled.insert(b.clone(), false);
                    (b, e, false)
                };
                let wire = CreateBankResponse {
                    bank_id,
                    bank_epoch_id: epoch_id,
                    replayed,
                };
                (200, serde_json::to_string(&wire).unwrap())
            }
            ("POST", "/v1/manage/memory.bank.configure") => {
                let req: Value = serde_json::from_slice(&body_bytes).unwrap();
                let bank_id = req["bank_id"].as_str().unwrap().to_owned();
                let requested = req["extraction_enabled"].as_bool().unwrap_or(false);
                let effective = if cfg.leave_extraction_disabled {
                    false
                } else {
                    requested
                };
                {
                    let mut rec = recorded.lock().unwrap();
                    rec.bank_configures += 1;
                    rec.bank_extraction_enabled
                        .insert(bank_id.clone(), effective);
                }
                let wire = ConfigureBankResponse {
                    bank_id,
                    allow_host_scope_promotion: false,
                    extraction_enabled: effective,
                    replayed: false,
                };
                (200, serde_json::to_string(&wire).unwrap())
            }
            ("POST", "/v1/tools/prepare") => {
                let req: Value = serde_json::from_slice(&body_bytes).unwrap();
                let rk = req["request_key"].as_str().unwrap().to_owned();
                let goal = req["goal"].as_str().unwrap().to_owned();
                let run = {
                    let mut pm = prepare_map.lock().unwrap();
                    if let Some(existing) = pm.get(&(actor.clone(), rk.clone())) {
                        existing.clone()
                    } else {
                        let n = seq.fetch_add(1, Ordering::Relaxed);
                        let run = Run {
                            id: format!("run-{n}"),
                            owner: actor.clone(),
                            goal,
                            snapshot_id: format!("snap-{n}"),
                            improver_version: "unavailable".to_owned(),
                            capabilities: vec![],
                            status: "prepared".to_owned(),
                            source: "trusted_host_snapshot".to_owned(),
                            created_at: 1_700_000_000 + n as i64,
                            host_class: Some("claude-code".to_owned()),
                            ingress: Some(ServiceRunIngress::Http),
                            host_registration: None,
                            session_id: None,
                            host_model: None,
                            eval_arm_sha256: None,
                        };
                        pm.insert((actor.clone(), rk), run.clone());
                        run_by_id
                            .lock()
                            .unwrap()
                            .insert(run.id.clone(), run.clone());
                        run
                    }
                };
                if cfg.legacy_flat_prepare_shape {
                    (
                        200,
                        json!({"id": run.id, "snapshot_id": run.snapshot_id}).to_string(),
                    )
                } else {
                    let wire = Prepared {
                        run,
                        skills: vec![],
                        limitations: vec![],
                    };
                    (200, serde_json::to_string(&wire).unwrap())
                }
            }
            ("POST", "/v1/host/memory/ingest_trace") => {
                match serde_json::from_slice::<Value>(&body_bytes) {
                    Err(e) => {
                        recorded
                            .lock()
                            .unwrap()
                            .ingest_parse_errors
                            .push(format!("invalid json: {e}"));
                        (400, r#"{"error":{"code":"invalid_input"}}"#.to_owned())
                    }
                    Ok(raw) => match parse_ingest_request(&raw) {
                        Err(err) => {
                            recorded
                                .lock()
                                .unwrap()
                                .ingest_parse_errors
                                .push(format!("{err:?}"));
                            (400, r#"{"error":{"code":"invalid_input"}}"#.to_owned())
                        }
                        Ok(parsed) => {
                            // Enforce bank extraction_enabled == true!
                            let enabled = recorded
                                .lock()
                                .unwrap()
                                .bank_extraction_enabled
                                .get(&parsed.bank_id)
                                .copied()
                                .unwrap_or(false);
                            if !enabled {
                                (
                                    409,
                                    r#"{"error":{"code":"extraction_disabled"}}"#.to_owned(),
                                )
                            } else if cfg.fail_ingests_503
                                && !parsed.ingest_id.starts_with("preload-")
                            {
                                (
                                    503,
                                    r#"{"error":{"code":"extraction_budget_exceeded"}}"#.to_owned(),
                                )
                            } else {
                                let key = (
                                    parsed.bank_id.clone(),
                                    parsed.bank_epoch_id.clone(),
                                    parsed.ingest_id.clone(),
                                );
                                let mut im = ingests_map.lock().unwrap();
                                if let Some(first) = im.get(&key) {
                                    recorded.lock().unwrap().replay_checks += 1;
                                    let mut replay = first.clone();
                                    replay.replayed = !(cfg.drop_first_ingest_on_replay
                                        && !dropped_once.swap(true, Ordering::Relaxed));
                                    (200, serde_json::to_string(&replay).unwrap())
                                } else {
                                    recorded.lock().unwrap().ingest_requests += 1;
                                    let n = seq.fetch_add(1, Ordering::Relaxed) as u64;
                                    let recs: Vec<IngestedRecord> = parsed
                                        .trace_events
                                        .iter()
                                        .enumerate()
                                        .map(|(idx, _)| IngestedRecord {
                                            record_id: format!("rec_{n}_{idx}"),
                                            lineage_id: format!("lin_{n}_{idx}"),
                                            scope_id: parsed.scope_id.clone(),
                                            state: "active".to_owned(),
                                            supersedes: None,
                                            content_sha256: hash(
                                                format!("sig-{n}-{idx}").as_bytes(),
                                            ),
                                        })
                                        .collect();
                                    let resp = IngestResponse {
                                        status: IngestStatus::Committed,
                                        ingest_id: parsed.ingest_id.clone(),
                                        bank_epoch_id: parsed.bank_epoch_id.clone(),
                                        commit_seq_range: Some([n, n + recs.len() as u64 - 1]),
                                        records: recs,
                                        thread_id: None,
                                        round_seq: None,
                                        redactions: BTreeMap::new(),
                                        echo_spans_truncated: false,
                                        gap_reasons: vec![],
                                        replayed: false,
                                    };
                                    im.insert(key, resp.clone());
                                    (200, serde_json::to_string(&resp).unwrap())
                                }
                            }
                        }
                    },
                }
            }
            ("POST", "/v1/tools/feedback") => {
                if cfg.legacy_ok_mixed_shape {
                    (200, r#"{"ok":true}"#.to_owned())
                } else {
                    let req: Value = serde_json::from_slice(&body_bytes).unwrap();
                    let n = seq.fetch_add(1, Ordering::Relaxed);
                    let wire = FeedbackRecord {
                        id: format!("fb-{n}"),
                        owner: actor.clone(),
                        request: Feedback {
                            request_key: req["request_key"].as_str().unwrap().to_owned(),
                            run_id: req["run_id"].as_str().unwrap().to_owned(),
                            outcome: Outcome::Success,
                            details: req["details"].as_str().unwrap().to_owned(),
                            failure_class: FailureClass::default(),
                        },
                        verification: "recorded".to_owned(),
                    };
                    (200, serde_json::to_string(&wire).unwrap())
                }
            }
            ("POST", "/v1/tools/propose") => {
                if cfg.legacy_ok_mixed_shape {
                    (200, r#"{"ok":true}"#.to_owned())
                } else {
                    let req: Value = serde_json::from_slice(&body_bytes).unwrap();
                    let n = seq.fetch_add(1, Ordering::Relaxed);
                    let proposal = Proposal {
                        request_key: req["request_key"].as_str().unwrap().to_owned(),
                        run_id: req["run_id"].as_str().unwrap().to_owned(),
                        kind: ArtifactKind::Skill,
                        parent_snapshot: req["parent_snapshot"].as_str().unwrap().to_owned(),
                        hypothesis: req["hypothesis"].as_str().unwrap().to_owned(),
                        applicability: req["applicability"].as_str().unwrap().to_owned(),
                        counterexample: req["counterexample"].as_str().unwrap().to_owned(),
                        content: req["content"].as_str().unwrap().to_owned(),
                        evidence_refs: vec![],
                        required_capabilities: vec![],
                        dependencies: vec![],
                    };
                    let wire = Candidate {
                        id: format!("cand-{n}"),
                        owner: actor.clone(),
                        digest: hash(format!("cand-{n}").as_bytes()),
                        proposal,
                        state: CandidateState::Proposed,
                        improver_version: "unavailable".to_owned(),
                        evaluation_id: None,
                        approved_by: None,
                        created_at: 1_700_000_000 + n as i64,
                    };
                    (200, serde_json::to_string(&wire).unwrap())
                }
            }
            ("POST", "/v1/tools/inspect") => {
                if cfg.legacy_ok_mixed_shape {
                    (200, r#"{"ok":true}"#.to_owned())
                } else {
                    let req: Value = serde_json::from_slice(&body_bytes).unwrap();
                    let id = req["id"].as_str().unwrap();
                    let run = run_by_id.lock().unwrap().get(id).cloned();
                    match run {
                        Some(r) => (200, serde_json::to_string(&r).unwrap()),
                        None => (404, r#"{"error":{"code":"not_found"}}"#.to_owned()),
                    }
                }
            }
            _ => (404, r#"{"error":{"code":"not_found"}}"#.to_owned()),
        };

        let resp = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
            resp_body.len()
        );
        if stream.write_all(resp.as_bytes()).is_err() {
            return;
        }
    }
}

fn mock_http_cfg(url: &str, concurrent_mixed: bool) -> CasConfig {
    CasConfig {
        mode: BenchMode::Http,
        load_profile: LoadProfile::A1V1Substitute,
        concurrent_mixed,
        endpoint: Some(parse_loopback_endpoint(url).unwrap()),
        admin_token: Some(ADMIN_TOKEN.to_owned()),
        host_token: Some(HOST_TOKEN.to_owned()),
        agent_tokens: AGENT_TOKENS.iter().map(|(_, t)| (*t).to_owned()).collect(),
        workers: 2,
        attempts: 10,
        read_requests: 9,
        read_keys: 6,
        mixed_requests: 16,
        mixed_prepare_keys: 6,
        preload_runs: 2,
        actors: 3,
        ..CasConfig::default()
    }
}

#[test]
fn http_mode_errors_immediately_when_v1_health_lacks_capacity_on_mock_and_live_rsia_serve() {
    // 1) Mock serving exact real HealthResponseV1 (which has no `capacity` field).
    let (url, _rec, stop) = spawn_real_wire_mock(RealWireMockConfig::default());
    let cfg = mock_http_cfg(&url, false);
    let err = run_http_cas(&cfg).unwrap_err();
    assert!(
        err.contains("capacity"),
        "missing capacity on /v1/health must error instead of falling back to 0: {err}"
    );
    stop.store(true, Ordering::Relaxed);

    // 2) Live `rsia serve` subprocess via CLI binary: must exit 1 with capacity diagnostic.
    let serve = LiveServe::start();
    let out = Command::new(BIN)
        .args([
            "cas",
            "--mode",
            "http",
            "--endpoint",
            &serve.base_url,
            "--admin-token-file",
            serve.admin_token_file.to_str().unwrap(),
            "--host-token-file",
            serve.host_token_file.to_str().unwrap(),
            "--agent-token-file",
            serve.agent_token_files[0].to_str().unwrap(),
            "--agent-token-file",
            serve.agent_token_files[1].to_str().unwrap(),
            "--agent-token-file",
            serve.agent_token_files[2].to_str().unwrap(),
            "--workers",
            "2",
            "--attempts",
            "4",
            "--reads",
            "6",
            "--read-keys",
            "3",
            "--preload-runs",
            "2",
        ])
        .output()
        .expect("run rsia-bench cas against live rsia serve");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("capacity"),
        "live rsia serve /v1/health missing capacity must fail closed: {stderr}"
    );
    assert!(
        !stderr.contains(ADMIN_TOKEN) && !stderr.contains(HOST_TOKEN),
        "tokens must never leak to stderr"
    );
}

#[test]
fn http_protocol_configures_banks_sends_valid_engine_ingest_schema_and_marks_unmeasured_metrics() {
    let (url, rec, stop) = spawn_real_wire_mock(RealWireMockConfig::default());
    let cfg = mock_http_cfg(&url, true);
    let (report, passed) = execute_http_cas_workload(&cfg, None).unwrap();
    stop.store(true, Ordering::Relaxed);

    let r = rec.lock().unwrap();
    assert_eq!(r.bank_creates, 2);
    assert_eq!(
        r.bank_configures, 2,
        "must call memory.bank.configure on both banks"
    );
    assert!(
        r.ingest_parse_errors.is_empty(),
        "every HTTP ingest_trace body must pass real evo_engine::memory_ingest::parse_ingest_request: {:?}",
        r.ingest_parse_errors
    );
    // 2 preload runs * 4 batches + 10 measured writes = 18 distinct ingests.
    assert_eq!(r.ingest_requests, 18);
    // Every measured write is replayed once after workers finish.
    assert_eq!(r.replay_checks, 10);

    // Scaled-down params => valid=false, passed=false, contract_verdict="invalid".
    assert!(
        !passed,
        "HTTP run with scaled params / unmeasured metrics must never pass: {report}"
    );
    assert_eq!(report["verdict"]["valid"], json!(false));
    assert_eq!(report["verdict"]["passed"], json!(false));
    assert_eq!(report["contract_verdict"], json!("invalid"));

    // HTTP mode must NEVER hardcode 0 for unobservable SQLite metrics.
    assert_eq!(report["cas_writes"]["lost_writes"], json!("not_measured"));
    assert_eq!(report["cas_writes"]["deadlocks"], json!("not_measured"));
    assert_eq!(
        report["cas_writes"]["lock_held_p99_ms"],
        json!("not_measured")
    );
    assert_eq!(report["cas_writes"]["stage3_p99_ms"], json!("not_measured"));
    assert_eq!(report["cas_writes"]["succeeded"], json!(10));
    assert_eq!(
        report["cas_writes"]["http_replay_verified_ingests"],
        json!(10)
    );
    assert_eq!(report["cas_writes"]["http_replay_lost_ingests"], json!(0));
    assert_eq!(report["reads"]["failures"], json!(0));
    assert_eq!(report["mixed"]["failures"], json!(0));

    // Full-capacity profile over HTTP also keeps exact 20% hot / 60% warm / 20% new lineages.
    let (url_fc, _rec_fc, stop_fc) = spawn_real_wire_mock(RealWireMockConfig::default());
    let fc_http_cfg = CasConfig {
        load_profile: LoadProfile::A1FullCapacity,
        full_capacity_shared_active: 30,
        ..mock_http_cfg(&url_fc, false)
    };
    let (fc_rep, fc_passed) = execute_http_cas_workload(&fc_http_cfg, None).unwrap();
    stop_fc.store(true, Ordering::Relaxed);
    assert!(!fc_passed);
    assert_eq!(fc_rep["cas_writes"]["planned_hot_updates"], json!(2));
    assert_eq!(fc_rep["cas_writes"]["planned_warm_updates"], json!(6));
    assert_eq!(fc_rep["cas_writes"]["planned_new_lineages"], json!(2));
    assert_eq!(fc_rep["cas_writes"]["new_lineage_ratio"], json!(0.2));
}

#[test]
fn http_protocol_rejects_disabled_extraction_fake_shapes_and_detects_lost_write_on_replay() {
    // 1) memory.bank.configure leaving extraction_enabled=false must error immediately.
    let (url1, _, stop1) = spawn_real_wire_mock(RealWireMockConfig {
        leave_extraction_disabled: true,
        ..Default::default()
    });
    let err1 = execute_http_cas_workload(&mock_http_cfg(&url1, false), None).unwrap_err();
    assert!(err1.contains("extraction_enabled=false"), "{err1}");
    stop1.store(true, Ordering::Relaxed);

    // 2) Legacy flat {"id": ..., "snapshot_id": ...} on /v1/tools/prepare must error (zero fallback).
    let (url2, _, stop2) = spawn_real_wire_mock(RealWireMockConfig {
        legacy_flat_prepare_shape: true,
        ..Default::default()
    });
    let err2 = execute_http_cas_workload(&mock_http_cfg(&url2, false), None).unwrap_err();
    assert!(err2.contains("missing `run` object"), "{err2}");
    stop2.store(true, Ordering::Relaxed);

    // 3) Legacy {"ok": true} on feedback/propose/inspect must fail mixed workload.
    let (url3, _, stop3) = spawn_real_wire_mock(RealWireMockConfig {
        legacy_ok_mixed_shape: true,
        ..Default::default()
    });
    let (rep3, passed3) = execute_http_cas_workload(&mock_http_cfg(&url3, true), None).unwrap();
    stop3.store(true, Ordering::Relaxed);
    assert!(!passed3);
    assert!(
        rep3["mixed"]["failures"].as_u64().unwrap() >= 8,
        "legacy ok shape on feedback/propose/inspect must be counted as failures: {rep3}"
    );

    // 4) Dropped ingest detected on HTTP replay reports concrete lost_writes=1 (not 0 or not_measured).
    let (url4, _, stop4) = spawn_real_wire_mock(RealWireMockConfig {
        drop_first_ingest_on_replay: true,
        ..Default::default()
    });
    let (rep4, passed4) = execute_http_cas_workload(&mock_http_cfg(&url4, false), None).unwrap();
    stop4.store(true, Ordering::Relaxed);
    assert!(!passed4);
    assert_eq!(rep4["cas_writes"]["lost_writes"], json!(1));
    assert_eq!(rep4["cas_writes"]["http_replay_lost_ingests"], json!(1));

    // 5) 503 on measured ingests counts all 10 as final_failures.
    let (url5, _, stop5) = spawn_real_wire_mock(RealWireMockConfig {
        fail_ingests_503: true,
        ..Default::default()
    });
    let (rep5, passed5) = execute_http_cas_workload(&mock_http_cfg(&url5, false), None).unwrap();
    stop5.store(true, Ordering::Relaxed);
    assert!(!passed5);
    assert_eq!(rep5["cas_writes"]["final_failures"], json!(10));
}

#[test]
fn cli_rejects_attempts_zero_with_exit_code_2() {
    let out = Command::new(BIN)
        .args(["cas", "--attempts", "0"])
        .output()
        .expect("run rsia-bench cas --attempts 0");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--attempts must be >= 1"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn storage_cas_fails_closed_while_kill_switch_is_closed() {
    let cfg = CasConfig {
        mode: BenchMode::StorageCas,
        workers: 2,
        attempts: 10,
        read_requests: 6,
        read_keys: 3,
        preload_runs: 2,
        ..CasConfig::default()
    };
    let err = run_storage_cas(&cfg).await.unwrap_err();
    assert!(err.contains("extraction_disabled"), "{err}");
}

#[tokio::test]
async fn storage_cas_uses_real_host_service_for_prepare_and_mixed_and_verifies_full_capacity() {
    // 1) Normal profile with concurrent mixed workload routed through real HostService.
    let cfg = CasConfig {
        mode: BenchMode::StorageCas,
        load_profile: LoadProfile::A1V1Substitute,
        concurrent_mixed: true,
        workers: 4,
        attempts: 40,
        read_requests: 18,
        read_keys: 6,
        mixed_requests: 24,
        mixed_prepare_keys: 6,
        preload_runs: 2,
        actors: 3,
        ..CasConfig::default()
    };
    let (report, passed) = run_storage_cas_with_permit(&cfg, || {
        Some(ExtractionPermit::test_only_bypass_kill_switch())
    })
    .await
    .unwrap();

    // Non-default parameters must ALWAYS set valid=false and passed=false.
    assert!(!passed, "non-default parameters must not pass: {report}");
    assert_eq!(report["verdict"]["valid"], json!(false));
    assert_eq!(report["verdict"]["passed"], json!(false));
    assert_eq!(report["contract_verdict"], json!("invalid"));

    // All writes, reads, and mixed operations through real HostService must succeed with 0 lost writes.
    assert_eq!(report["cas_writes"]["succeeded"], json!(40));
    assert_eq!(report["cas_writes"]["final_failures"], json!(0));
    assert_eq!(report["cas_writes"]["lost_writes"], json!(0));
    assert_eq!(report["cas_writes"]["deadlocks"], json!(0));
    assert_eq!(report["cas_writes"]["planned_new_lineages"], json!(8));
    assert_eq!(report["cas_writes"]["new_lineage_ratio"], json!(0.2));
    assert_eq!(report["reads"]["failures"], json!(0));
    assert_eq!(report["mixed"]["failures"], json!(0));

    // Real HostService::prepare, feedback, propose, and inspect must persist Run, Feedback, and Skill rows!
    let end_runs = report["capacity_counts"]["end"]["runs"].as_u64().unwrap();
    let end_skills = report["capacity_counts"]["end"]["skills"].as_u64().unwrap();
    assert_eq!(
        end_runs,
        (2 + 6 + 6) as u64,
        "preload(2) + read_keys(6) + mixed_keys(6) real HostService runs: {report}"
    );
    assert_eq!(
        report["mixed"]["persisted_feedback_rows"],
        json!(6),
        "24 mixed ops @ 4:2:1:1 => 6 real HostService feedback rows persisted in SQLite: {report}"
    );
    assert_eq!(report["mixed"]["feedback_succeeded"], json!(6));
    assert_eq!(report["mixed"]["propose_succeeded"], json!(3));
    assert_eq!(report["mixed"]["inspect_succeeded"], json!(3));
    assert_eq!(
        end_skills, 3,
        "24 mixed ops @ 4:2:1:1 => 3 real HostService propose skill candidates: {report}"
    );

    // 2) Full-capacity fixture profile (scaled for fast CI) verifies exact 20% new-lineage ratio
    //    and zero bank-counter / lost-write drift against pre-seeded shared/session/inactive rows.
    let fc_cfg = CasConfig {
        mode: BenchMode::StorageCas,
        load_profile: LoadProfile::A1FullCapacity,
        concurrent_mixed: false,
        workers: 4,
        attempts: 50,
        read_requests: 12,
        read_keys: 6,
        preload_runs: 2,
        actors: 3,
        full_capacity_runs: 20,
        full_capacity_shared_active: 30,
        full_capacity_session_active: 10,
        full_capacity_inactive_postings: 10,
        full_capacity_total_records: 80,
        ..CasConfig::default()
    };
    let (fc_report, fc_passed) = run_storage_cas_with_permit(&fc_cfg, || {
        Some(ExtractionPermit::test_only_bypass_kill_switch())
    })
    .await
    .unwrap();
    assert!(
        !fc_passed,
        "scaled full-capacity fixture must not pass: {fc_report}"
    );
    assert_eq!(fc_report["verdict"]["valid"], json!(false));
    assert_eq!(fc_report["capacity_counts"]["start"]["runs"], json!(20));
    assert_eq!(
        fc_report["capacity_counts"]["end"]["runs"],
        json!(20 + 2 + 6)
    );
    assert_eq!(fc_report["cas_writes"]["succeeded"], json!(50));
    assert_eq!(fc_report["cas_writes"]["lost_writes"], json!(0));
    assert_eq!(fc_report["cas_writes"]["planned_hot_updates"], json!(10));
    assert_eq!(fc_report["cas_writes"]["planned_warm_updates"], json!(30));
    assert_eq!(fc_report["cas_writes"]["planned_new_lineages"], json!(10));
    assert_eq!(fc_report["cas_writes"]["new_lineage_ratio"], json!(0.2));
}
