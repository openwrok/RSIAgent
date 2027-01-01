//! Multi-actor attribution, cross-actor isolation, and identity-spoofing zero-write
//! integration tests against a real `target/debug/rsia serve` process
//! (plan2:MT-02, plan2:MT-03, plan2:MT-04, plan2:AM-22, plan2:D-45).

#[allow(dead_code)]
mod support;

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::schema_check::repo_root;
use tempfile::TempDir;

const ACTORS: [(&str, &str); 3] = [
    ("agent-alpha", "tok_mt02_alpha_secret_0123456789abcdef"),
    ("agent-beta", "tok_mt02_beta_secret_0123456789abcdef0"),
    ("agent-gamma", "tok_mt02_gamma_secret_0123456789abcdef"),
];
const HOST_TOKEN: &str = "tok_mt02_host_secret_0123456789abcdef0";
const ADMIN_TOKEN: &str = "tok_mt02_admin_secret_0123456789abcdef";
const EVAL_TOKEN: &str = "tok_mt02_eval_secret_0123456789abcdef0";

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
    let bin = repo_root().join("target/debug/rsia");
    assert!(
        bin.is_file(),
        "rsia binary missing at {}; run `cargo build --locked -p rsia` first",
        bin.display()
    );
    bin
}

struct LiveServe {
    child: Child,
    base_url: String,
    db_path: PathBuf,
    stderr_path: PathBuf,
    _dir: TempDir,
}

impl Drop for LiveServe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl LiveServe {
    async fn start() -> Self {
        let dir = TempDir::new().unwrap();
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
        for (actor, token) in ACTORS {
            let tf = tok_dir.join(format!("{actor}.tok"));
            write_mode_0600(&tf, format!("{token}\n").as_bytes());
            identities.push(json!({
                "role": "agent",
                "actor": actor,
                "token_file": tf.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "http"
            }));
        }
        let host_tf = tok_dir.join("host.tok");
        write_mode_0600(&host_tf, format!("{HOST_TOKEN}\n").as_bytes());
        identities.push(json!({
            "role": "host",
            "actor": "claude-code-host",
            "token_file": host_tf.to_str().unwrap(),
            "host_class": "claude-code"
        }));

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
            .env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN)
            .env("RSIA_EVALUATOR_TOKEN", EVAL_TOKEN)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .expect("spawn rsia serve");

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Ok(resp) = client.get(format!("{base_url}/healthz")).send().await
                && resp.status().is_success()
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "rsia serve failed to become ready; stderr={}",
                fs::read_to_string(&stderr_path).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        assert!(
            db_path.is_file(),
            "sqlite database must exist at {}",
            db_path.display()
        );
        Self {
            child,
            base_url,
            db_path,
            stderr_path,
            _dir: dir,
        }
    }
}

fn run_python_sqlite(script: &str, db_path: &Path) -> String {
    let run = |exe: &str| {
        Command::new(exe)
            .args(["-c", script, db_path.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
    };
    let out = match run("python3.12") {
        Ok(o) => o,
        Err(_) => run("python3").expect("python3 available for read-only sqlite snapshot"),
    };
    assert!(
        out.status.success(),
        "sqlite snapshot helper failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Captures an exact byte-level snapshot (row count + SHA-256 over all sorted
/// rows) of EVERY persistent SQLite table without ever consulting
/// `total_changes()` (plan2:MT-04).
fn snapshot_all_persistent_tables(db_path: &Path) -> String {
    let py = r#"
import hashlib, json, sqlite3, sys
db = sys.argv[1]
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
cur = con.cursor()
tables = [r[0] for r in cur.execute(
    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
).fetchall()]
snap = {}
for t in tables:
    rows = cur.execute(f'SELECT * FROM "{t}"').fetchall()
    encoded = sorted(
        json.dumps(
            [v.hex() if isinstance(v, (bytes, bytearray)) else v for v in row],
            separators=(",", ":"),
            ensure_ascii=False,
        )
        for row in rows
    )
    h = hashlib.sha256()
    for line in encoded:
        h.update(line.encode("utf-8"))
        h.update(b"\n")
    snap[t] = {"count": len(rows), "sha256": h.hexdigest()}
print(json.dumps(snap, sort_keys=True))
"#;
    run_python_sqlite(py, db_path)
}

/// Reads persisted `objects` ownership directly from SQLite in read-only mode:
/// returns `id -> (sql_owner, json_owner)` for every `service_run`, `feedback`,
/// and `candidate`.
fn read_persisted_object_owners(db_path: &Path) -> BTreeMap<String, (String, String)> {
    let py = r#"
import json, sqlite3, sys
db = sys.argv[1]
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
cur = con.cursor()
out = {}
for oid, owner, body in cur.execute(
    "SELECT id, owner, body FROM objects WHERE (kind = 'artifact' AND id LIKE 'run-%' AND id NOT LIKE 'run-snapshot-%') OR kind IN ('feedback', 'candidate')"
).fetchall():
    parsed = json.loads(body)
    out[oid] = [owner, parsed.get("owner", "")]
print(json.dumps(out))
"#;
    let raw = run_python_sqlite(py, db_path);
    let parsed: BTreeMap<String, Vec<String>> = serde_json::from_str(&raw).unwrap();
    parsed
        .into_iter()
        .map(|(k, v)| (k, (v[0].clone(), v[1].clone())))
        .collect()
}

#[tokio::test]
async fn mt02_mt03_mt04_three_actor_attribution_cross_actor_isolation_and_zero_write_rejections() {
    let serve = LiveServe::start().await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // =========================================================================
    // MT-02: 3 alternating Agent actors execute 1,080 four-tool requests
    // (>= 1,000): 90 rounds x 3 actors x 4 tools (prepare, feedback, propose,
    // inspect). Every created object must carry the requesting token's exact
    // actor with 0 mismatches in both HTTP responses and persisted SQLite rows.
    // =========================================================================
    let mut expected_owners: BTreeMap<String, String> = BTreeMap::new();
    let mut sample_by_actor: BTreeMap<String, (String, String, String, String)> = BTreeMap::new();
    let mut total_requests = 0usize;

    for round in 0..90usize {
        for (actor, token) in ACTORS {
            // 1. prepare
            let prep_resp = client
                .post(format!("{}/v1/tools/prepare", serve.base_url))
                .bearer_auth(token)
                .json(&json!({
                    "request_key": format!("rk_prep_{actor}_{round}"),
                    "goal": format!("task {round} for {actor}"),
                    "capabilities": ["fs_read"]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(prep_resp.status(), reqwest::StatusCode::OK);
            let prep_val: Value = prep_resp.json().await.unwrap();
            let run_id = prep_val["run"]["id"].as_str().unwrap().to_owned();
            let snapshot_id = prep_val["run"]["snapshot_id"].as_str().unwrap().to_owned();
            assert_eq!(prep_val["run"]["owner"].as_str().unwrap(), actor);
            expected_owners.insert(run_id.clone(), actor.to_owned());
            total_requests += 1;

            // 2. feedback
            let fb_resp = client
                .post(format!("{}/v1/tools/feedback", serve.base_url))
                .bearer_auth(token)
                .json(&json!({
                    "request_key": format!("rk_fb_{actor}_{round}"),
                    "run_id": run_id,
                    "outcome": "success",
                    "details": format!("verified round {round}"),
                    "failure_class": "unknown"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(fb_resp.status(), reqwest::StatusCode::OK);
            let fb_val: Value = fb_resp.json().await.unwrap();
            let fb_id = fb_val["id"].as_str().unwrap().to_owned();
            assert_eq!(fb_val["owner"].as_str().unwrap(), actor);
            expected_owners.insert(fb_id.clone(), actor.to_owned());
            total_requests += 1;

            // 3. propose (use kind="improver" or skill without tool-only violation;
            // tool-only allows empty evidence_refs for skill proposals)
            let prop_resp = client
                .post(format!("{}/v1/tools/propose", serve.base_url))
                .bearer_auth(token)
                .json(&json!({
                    "request_key": format!("rk_prop_{actor}_{round}"),
                    "run_id": run_id,
                    "kind": "skill",
                    "parent_snapshot": snapshot_id,
                    "hypothesis": format!("hypothesis {round}"),
                    "applicability": "when reading files",
                    "counterexample": "when writing files",
                    "content": format!("skill content {round} for {actor}"),
                    "required_capabilities": ["fs_read"],
                    "evidence_refs": []
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(prop_resp.status(), reqwest::StatusCode::OK);
            let prop_val: Value = prop_resp.json().await.unwrap();
            let cand_id = prop_val["id"].as_str().unwrap().to_owned();
            assert_eq!(prop_val["owner"].as_str().unwrap(), actor);
            expected_owners.insert(cand_id.clone(), actor.to_owned());
            total_requests += 1;

            // 4. inspect (rotate across run, feedback, candidate)
            let (inspect_kind, inspect_id) = match round % 3 {
                0 => ("run", run_id.as_str()),
                1 => ("feedback", fb_id.as_str()),
                _ => ("candidate", cand_id.as_str()),
            };
            let insp_resp = client
                .post(format!("{}/v1/tools/inspect", serve.base_url))
                .bearer_auth(token)
                .json(&json!({
                    "kind": inspect_kind,
                    "id": inspect_id
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(insp_resp.status(), reqwest::StatusCode::OK);
            let insp_val: Value = insp_resp.json().await.unwrap();
            assert_eq!(insp_val["owner"].as_str().unwrap(), actor);
            total_requests += 1;

            if round == 0 {
                sample_by_actor.insert(actor.to_owned(), (run_id, fb_id, cand_id, snapshot_id));
            }
        }
    }

    assert!(
        total_requests >= 1_000,
        "MT-02 requires >= 1,000 four-tool requests; got {total_requests}"
    );
    assert_eq!(expected_owners.len(), 90 * 3 * 3);

    // Cross-actor identical `request_key` creates distinct runs owned by each actor.
    let shared_a: Value = client
        .post(format!("{}/v1/tools/prepare", serve.base_url))
        .bearer_auth(ACTORS[0].1)
        .json(&json!({
            "request_key": "rk_shared_cross_actor_isolation",
            "goal": "shared key check",
            "capabilities": ["fs_read"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let shared_b: Value = client
        .post(format!("{}/v1/tools/prepare", serve.base_url))
        .bearer_auth(ACTORS[1].1)
        .json(&json!({
            "request_key": "rk_shared_cross_actor_isolation",
            "goal": "shared key check",
            "capabilities": ["fs_read"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(shared_a["run"]["id"], shared_b["run"]["id"]);
    assert_eq!(shared_a["run"]["owner"], ACTORS[0].0);
    assert_eq!(shared_b["run"]["owner"], ACTORS[1].0);
    expected_owners.insert(
        shared_a["run"]["id"].as_str().unwrap().to_owned(),
        ACTORS[0].0.to_owned(),
    );
    expected_owners.insert(
        shared_b["run"]["id"].as_str().unwrap().to_owned(),
        ACTORS[1].0.to_owned(),
    );

    // Verify EVERY persisted object in SQLite has exact owner match (0 mismatches).
    let persisted_owners = read_persisted_object_owners(&serve.db_path);
    assert_eq!(persisted_owners.len(), expected_owners.len());
    for (oid, expected_actor) in &expected_owners {
        let (sql_owner, body_owner) = persisted_owners
            .get(oid)
            .unwrap_or_else(|| panic!("missing persisted object {oid}"));
        assert_eq!(sql_owner, expected_actor, "SQL owner mismatch for {oid}");
        assert_eq!(body_owner, expected_actor, "body owner mismatch for {oid}");
    }

    // =========================================================================
    // MT-03: Actor A reading or referencing Actor B's objects receives the
    // EXACT SAME status code (404) and raw response bytes as for a nonexistent
    // object ID.
    // =========================================================================
    let (alpha_run, alpha_fb, alpha_cand, alpha_snap) = &sample_by_actor["agent-alpha"];
    let (beta_run, _, _, beta_snap) = &sample_by_actor["agent-beta"];
    let beta_tok = ACTORS[1].1;

    for (kind, foreign_id, missing_id) in [
        ("run", alpha_run.as_str(), "run_definitely_missing_0001"),
        ("feedback", alpha_fb.as_str(), "fb_definitely_missing_0001"),
        (
            "candidate",
            alpha_cand.as_str(),
            "cand_definitely_missing_0001",
        ),
    ] {
        let foreign_resp = client
            .post(format!("{}/v1/tools/inspect", serve.base_url))
            .bearer_auth(beta_tok)
            .json(&json!({"kind": kind, "id": foreign_id}))
            .send()
            .await
            .unwrap();
        let foreign_status = foreign_resp.status();
        let foreign_bytes = foreign_resp.bytes().await.unwrap();

        let missing_resp = client
            .post(format!("{}/v1/tools/inspect", serve.base_url))
            .bearer_auth(beta_tok)
            .json(&json!({"kind": kind, "id": missing_id}))
            .send()
            .await
            .unwrap();
        let missing_status = missing_resp.status();
        let missing_bytes = missing_resp.bytes().await.unwrap();

        assert_eq!(
            foreign_status,
            reqwest::StatusCode::NOT_FOUND,
            "MT-03 inspect {kind}"
        );
        assert_eq!(foreign_status, missing_status);
        assert_eq!(
            foreign_bytes, missing_bytes,
            "MT-03 inspect {kind} foreign vs missing response must be byte-for-byte identical"
        );
        let err_json: Value = serde_json::from_slice(&foreign_bytes).unwrap();
        assert_eq!(err_json["error"]["code"], "not_found");
    }

    // Cross-actor feedback referencing alpha's run vs nonexistent run.
    let fb_foreign = client
        .post(format!("{}/v1/tools/feedback", serve.base_url))
        .bearer_auth(beta_tok)
        .json(&json!({
            "request_key": "rk_mt03_fb_foreign",
            "run_id": alpha_run,
            "outcome": "success",
            "details": "attempt cross-actor feedback",
            "failure_class": "unknown"
        }))
        .send()
        .await
        .unwrap();
    let fb_foreign_pair = (fb_foreign.status(), fb_foreign.bytes().await.unwrap());
    let fb_missing = client
        .post(format!("{}/v1/tools/feedback", serve.base_url))
        .bearer_auth(beta_tok)
        .json(&json!({
            "request_key": "rk_mt03_fb_missing",
            "run_id": "run_definitely_missing_0002",
            "outcome": "success",
            "details": "attempt missing feedback",
            "failure_class": "unknown"
        }))
        .send()
        .await
        .unwrap();
    let fb_missing_pair = (fb_missing.status(), fb_missing.bytes().await.unwrap());
    assert_eq!(fb_foreign_pair.0, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(fb_foreign_pair, fb_missing_pair);

    // Cross-actor propose referencing alpha's run vs nonexistent run.
    let prop_foreign = client
        .post(format!("{}/v1/tools/propose", serve.base_url))
        .bearer_auth(beta_tok)
        .json(&json!({
            "request_key": "rk_mt03_prop_foreign",
            "run_id": alpha_run,
            "kind": "skill",
            "parent_snapshot": alpha_snap,
            "hypothesis": "h",
            "applicability": "a",
            "counterexample": "c",
            "content": "body",
            "required_capabilities": ["fs_read"],
            "evidence_refs": []
        }))
        .send()
        .await
        .unwrap();
    let prop_foreign_pair = (prop_foreign.status(), prop_foreign.bytes().await.unwrap());
    let prop_missing = client
        .post(format!("{}/v1/tools/propose", serve.base_url))
        .bearer_auth(beta_tok)
        .json(&json!({
            "request_key": "rk_mt03_prop_missing",
            "run_id": "run_definitely_missing_0003",
            "kind": "skill",
            "parent_snapshot": "snap-root",
            "hypothesis": "h",
            "applicability": "a",
            "counterexample": "c",
            "content": "body",
            "required_capabilities": ["fs_read"],
            "evidence_refs": []
        }))
        .send()
        .await
        .unwrap();
    let prop_missing_pair = (prop_missing.status(), prop_missing.bytes().await.unwrap());
    assert_eq!(prop_foreign_pair.0, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(prop_foreign_pair, prop_missing_pair);

    // Cross-actor propose on beta's own run referencing alpha's candidate in `dependencies`.
    let dep_foreign = client
        .post(format!("{}/v1/tools/propose", serve.base_url))
        .bearer_auth(beta_tok)
        .json(&json!({
            "request_key": "rk_mt03_dep_foreign",
            "run_id": beta_run,
            "kind": "skill",
            "parent_snapshot": beta_snap,
            "hypothesis": "h",
            "applicability": "a",
            "counterexample": "c",
            "content": "body",
            "required_capabilities": ["fs_read"],
            "evidence_refs": [],
            "dependencies": [alpha_cand]
        }))
        .send()
        .await
        .unwrap();
    let dep_foreign_pair = (dep_foreign.status(), dep_foreign.bytes().await.unwrap());
    let dep_missing = client
        .post(format!("{}/v1/tools/propose", serve.base_url))
        .bearer_auth(beta_tok)
        .json(&json!({
            "request_key": "rk_mt03_dep_missing",
            "run_id": beta_run,
            "kind": "skill",
            "parent_snapshot": beta_snap,
            "hypothesis": "h",
            "applicability": "a",
            "counterexample": "c",
            "content": "body",
            "required_capabilities": ["fs_read"],
            "evidence_refs": [],
            "dependencies": ["cand_definitely_missing_0004"]
        }))
        .send()
        .await
        .unwrap();
    let dep_missing_pair = (dep_missing.status(), dep_missing.bytes().await.unwrap());
    assert_eq!(dep_foreign_pair.0, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(dep_foreign_pair, dep_missing_pair);

    // Cross-actor propose on beta's own run referencing alpha's feedback in `evidence_refs`.
    let ev_foreign = client
        .post(format!("{}/v1/tools/propose", serve.base_url))
        .bearer_auth(beta_tok)
        .json(&json!({
            "request_key": "rk_mt03_ev_foreign",
            "run_id": beta_run,
            "kind": "skill",
            "parent_snapshot": beta_snap,
            "hypothesis": "h",
            "applicability": "a",
            "counterexample": "c",
            "content": "body",
            "required_capabilities": ["fs_read"],
            "evidence_refs": [alpha_fb]
        }))
        .send()
        .await
        .unwrap();
    let ev_foreign_pair = (ev_foreign.status(), ev_foreign.bytes().await.unwrap());
    let ev_missing = client
        .post(format!("{}/v1/tools/propose", serve.base_url))
        .bearer_auth(beta_tok)
        .json(&json!({
            "request_key": "rk_mt03_ev_missing",
            "run_id": beta_run,
            "kind": "skill",
            "parent_snapshot": beta_snap,
            "hypothesis": "h",
            "applicability": "a",
            "counterexample": "c",
            "content": "body",
            "required_capabilities": ["fs_read"],
            "evidence_refs": ["fb_definitely_missing_0005"]
        }))
        .send()
        .await
        .unwrap();
    let ev_missing_pair = (ev_missing.status(), ev_missing.bytes().await.unwrap());
    assert_eq!(ev_foreign_pair.0, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(ev_foreign_pair, ev_missing_pair);

    // =========================================================================
    // MT-04: Requests carrying ANY `IDENTITY_HEADERS` (`x-role`, `x-namespace`,
    // `x-actor`) return 403 `identity_headers_forbidden`; requests carrying
    // body identity fields (`actor`, `role`, `namespace`) return 403
    // `body_identity_forbidden`; ALL persistent SQLite table row counts AND
    // content SHA-256 digests are BYTE-FOR-BYTE IDENTICAL before and after!
    // =========================================================================
    let snap_before = snapshot_all_persistent_tables(&serve.db_path);

    // 1. IDENTITY_HEADERS across GET and POST routes (lowercase and mixed case).
    for header_name in ["x-role", "x-namespace", "x-actor", "X-Actor"] {
        // GET /healthz
        let r = client
            .get(format!("{}/healthz", serve.base_url))
            .header(header_name, "spoofed")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["error"]["code"], "identity_headers_forbidden");

        // GET /v1/health & /v2/health
        for path in ["/v1/health", "/v2/health"] {
            let r = client
                .get(format!("{}{path}", serve.base_url))
                .bearer_auth(ACTORS[0].1)
                .header(header_name, "spoofed")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
            let body: Value = r.json().await.unwrap();
            assert_eq!(body["error"]["code"], "identity_headers_forbidden");
        }

        // POST four-tool routes
        for (path, payload) in [
            (
                "/v1/tools/prepare",
                json!({"request_key": "rk_hdr_prep", "goal": "g", "capabilities": ["fs_read"]}),
            ),
            (
                "/v1/tools/feedback",
                json!({"request_key": "rk_hdr_fb", "run_id": alpha_run, "outcome": "success", "details": "d", "failure_class": "unknown"}),
            ),
            (
                "/v1/tools/propose",
                json!({"request_key": "rk_hdr_prop", "run_id": alpha_run, "kind": "skill", "parent_snapshot": "s", "hypothesis": "h", "applicability": "a", "counterexample": "c", "content": "b", "required_capabilities": ["fs_read"], "evidence_refs": []}),
            ),
            ("/v1/tools/inspect", json!({"kind": "run", "id": alpha_run})),
        ] {
            let r = client
                .post(format!("{}{path}", serve.base_url))
                .bearer_auth(ACTORS[0].1)
                .header(header_name, "spoofed")
                .json(&payload)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
            let body: Value = r.json().await.unwrap();
            assert_eq!(body["error"]["code"], "identity_headers_forbidden");
        }

        // POST all remaining host & management body-accepting routes
        for (path, token, payload) in [
            ("/v1/host/trace", HOST_TOKEN, json!({})),
            (
                "/v1/host/snapshot",
                HOST_TOKEN,
                json!({"run_id": alpha_run}),
            ),
            (
                "/v1/host/application",
                HOST_TOKEN,
                json!({"run_id": alpha_run}),
            ),
            ("/v1/host/memory/ingest_trace", HOST_TOKEN, json!({})),
            (
                "/v1/manage/control.review",
                ADMIN_TOKEN,
                json!({"kind": "candidate", "id": "missing"}),
            ),
            ("/v1/manage/view.jobs.list", ADMIN_TOKEN, json!({})),
            ("/v1/manage/backup.create", ADMIN_TOKEN, json!({})),
            ("/v1/manage/jobs/job_1/cancel", ADMIN_TOKEN, json!({})),
        ] {
            let r = client
                .post(format!("{}{path}", serve.base_url))
                .bearer_auth(token)
                .header(header_name, "spoofed")
                .json(&payload)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::FORBIDDEN,
                "MT-04 header {header_name} on {path} must return 403"
            );
            let body: Value = r.json().await.unwrap();
            assert_eq!(body["error"]["code"], "identity_headers_forbidden");
        }

        // GET /v1/manage/jobs/{job_id}
        let r_job = client
            .get(format!("{}/v1/manage/jobs/job_1", serve.base_url))
            .bearer_auth(ADMIN_TOKEN)
            .header(header_name, "spoofed")
            .send()
            .await
            .unwrap();
        assert_eq!(r_job.status(), reqwest::StatusCode::FORBIDDEN);
        let body_j: Value = r_job.json().await.unwrap();
        assert_eq!(body_j["error"]["code"], "identity_headers_forbidden");
    }

    // Verify ZERO writes across EVERY persistent SQLite table after header rejections!
    let snap_after_headers = snapshot_all_persistent_tables(&serve.db_path);
    assert_eq!(
        snap_before, snap_after_headers,
        "MT-04: identity-header rejections must produce ZERO persistent database writes"
    );

    // 2. Body identity fields (`actor`, `role`, `namespace`) across EVERY body-accepting route
    // (all 4 tool routes, all 4 host routes, control.review, view route, async manage route,
    // and job cancel route; plan2:MT-04).
    for key in ["actor", "role", "namespace"] {
        for (path, token, mut payload) in [
            (
                "/v1/tools/prepare",
                ACTORS[0].1,
                json!({"request_key": "rk_body_prep", "goal": "g", "capabilities": ["fs_read"]}),
            ),
            (
                "/v1/tools/feedback",
                ACTORS[0].1,
                json!({"request_key": "rk_body_fb", "run_id": alpha_run, "outcome": "success", "details": "d", "failure_class": "unknown"}),
            ),
            (
                "/v1/tools/propose",
                ACTORS[0].1,
                json!({"request_key": "rk_body_prop", "run_id": alpha_run, "kind": "skill", "parent_snapshot": "s", "hypothesis": "h", "applicability": "a", "counterexample": "c", "content": "b", "required_capabilities": ["fs_read"], "evidence_refs": []}),
            ),
            (
                "/v1/tools/inspect",
                ACTORS[0].1,
                json!({"kind": "run", "id": alpha_run}),
            ),
            ("/v1/host/trace", HOST_TOKEN, json!({})),
            (
                "/v1/host/snapshot",
                HOST_TOKEN,
                json!({"run_id": alpha_run}),
            ),
            (
                "/v1/host/application",
                HOST_TOKEN,
                json!({"run_id": alpha_run}),
            ),
            ("/v1/host/memory/ingest_trace", HOST_TOKEN, json!({})),
            (
                "/v1/manage/control.review",
                ADMIN_TOKEN,
                json!({"kind": "candidate", "id": "missing"}),
            ),
            ("/v1/manage/view.jobs.list", ADMIN_TOKEN, json!({})),
            ("/v1/manage/backup.create", ADMIN_TOKEN, json!({})),
            ("/v1/manage/jobs/job_1/cancel", ADMIN_TOKEN, json!({})),
        ] {
            payload
                .as_object_mut()
                .unwrap()
                .insert(key.to_owned(), json!("spoofed-identity"));
            let r = client
                .post(format!("{}{path}", serve.base_url))
                .bearer_auth(token)
                .json(&payload)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::FORBIDDEN,
                "MT-04 body key {key} on {path} must return 403"
            );
            let body: Value = r.json().await.unwrap();
            assert_eq!(body["error"]["code"], "body_identity_forbidden");
        }
    }

    // Verify ZERO writes across EVERY persistent SQLite table after body rejections!
    let snap_after = snapshot_all_persistent_tables(&serve.db_path);
    assert_eq!(
        snap_before, snap_after,
        "MT-04: body-identity rejections must produce ZERO persistent database writes"
    );

    // Control check: prove that a genuine write DOES alter the persistent-table snapshot!
    let ctrl_resp = client
        .post(format!("{}/v1/tools/prepare", serve.base_url))
        .bearer_auth(ACTORS[2].1)
        .json(&json!({
            "request_key": "rk_mt04_control_write",
            "goal": "prove snapshot detects writes",
            "capabilities": ["fs_read"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ctrl_resp.status(), reqwest::StatusCode::OK);
    let snap_after_control = snapshot_all_persistent_tables(&serve.db_path);
    assert_ne!(
        snap_before, snap_after_control,
        "control write must change persistent-table snapshot"
    );

    // MT-08 spot check: ZERO token bytes leaked in rsia serve stderr.
    let stderr_log = fs::read_to_string(&serve.stderr_path).unwrap_or_default();
    for (_, tok) in ACTORS {
        assert!(
            !stderr_log.contains(tok),
            "agent token leaked to serve stderr"
        );
    }
    assert!(
        !stderr_log.contains(HOST_TOKEN),
        "host token leaked to serve stderr"
    );
    assert!(
        !stderr_log.contains(ADMIN_TOKEN),
        "admin token leaked to serve stderr"
    );
    assert!(
        !stderr_log.contains(EVAL_TOKEN),
        "evaluator token leaked to serve stderr"
    );
}
