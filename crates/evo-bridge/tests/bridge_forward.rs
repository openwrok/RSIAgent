//! Contract tests for `evo_bridge::bridge` MCP stdio tool forwarding,
//! v1 pass-through, v2 default-fill & `notices` stripping, cancellation, and
//! `serve_unreachable` handling (plan2:MT-05, plan2:MT-07, plan2:MT-09,
//! plan2:AM-54, plan2:D-106, plan2:RV-88).

#[allow(dead_code)]
mod support;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use evo_bridge::bridge::{
    BridgeConfig, BridgeServer, ExpectedHealthIdentity, serve_bridge_strict, startup_check_with_env,
};
use evo_bridge::scope::derive_session_id;
use serde_json::{Value, json};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use support::mock_serve::{MockBank, MockConfig, MockFaults, MockIdentity, RunningMock};
use support::schema_check::migration_schema_digests;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};

const AGENT_BRIDGE_TOKEN: &str = "tok_fwd_bridge_agent_secret_0123456789ab";

fn write_token_file(dir: &Path, name: &str, content: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, content.as_bytes()).expect("write token file");
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    path
}

fn default_expected() -> ExpectedHealthIdentity {
    ExpectedHealthIdentity {
        version: env!("CARGO_PKG_VERSION").to_string(),
        git_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
        schema_digests: migration_schema_digests(),
    }
}

fn mock_config(banks: Option<Vec<MockBank>>, expected: &ExpectedHealthIdentity) -> MockConfig {
    MockConfig {
        namespace: "default".into(),
        identities: vec![MockIdentity {
            token: AGENT_BRIDGE_TOKEN.into(),
            namespace: "default".into(),
            actor: "claude-code".into(),
            role: "agent".into(),
            host_class: Some("claude-code".into()),
            ingress: Some("mcp_bridge".into()),
        }],
        version: expected.version.clone(),
        git_sha: expected.git_sha.clone(),
        schema_digests: expected.schema_digests.clone(),
        allowed_capabilities: ["fs_read".to_string()].into_iter().collect(),
        banks,
        faults: MockFaults::default(),
    }
}

struct RawMcpClient {
    writer: tokio::io::WriteHalf<DuplexStream>,
    reader: BufReader<tokio::io::ReadHalf<DuplexStream>>,
    next_id: i64,
}

impl RawMcpClient {
    fn new(stream: DuplexStream) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            writer: w,
            reader: BufReader::new(r),
            next_id: 1,
        }
    }

    async fn send_raw(&mut self, line: &str) {
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.write_all(b"\n").await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn send_json(&mut self, value: &Value) {
        self.send_raw(&serde_json::to_string(value).unwrap()).await;
    }

    async fn read_json(&mut self) -> Value {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line))
            .await
            .expect("timed out waiting for MCP response")
            .expect("read line");
        assert!(n > 0, "unexpected EOF on MCP stdout");
        serde_json::from_str(line.trim_end()).expect("valid JSON-RPC response")
    }

    async fn initialize(&mut self) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "raw-test-client", "version": "0.1.0"}
            }
        }))
        .await;
        let resp = self.read_json().await;
        assert_eq!(resp["id"], json!(id));
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .await;
        resp
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .await;
        let resp = self.read_json().await;
        assert_eq!(resp["id"], json!(id));
        resp
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
            .await
    }

    async fn close(mut self) {
        let _ = self.writer.shutdown().await;
    }
}

fn spawn_bridge_duplex(
    server: BridgeServer,
) -> (RawMcpClient, tokio::task::JoinHandle<Result<(), String>>) {
    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let handle = tokio::spawn(async move {
        serve_bridge_strict(server, server_read, server_write)
            .await
            .map_err(|e| e.to_string())
    });
    (RawMcpClient::new(client_stream), handle)
}

#[tokio::test]
async fn tools_list_matches_v1_goldens_byte_for_byte_and_blocks_admin_tools() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let mock = RunningMock::spawn(mock_config(None, &expected)).await;
    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint: mock.base_url.clone(),
        token_file: tok,
        bank_id: None,
        scopes: vec![],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup).unwrap());

    let init = client.initialize().await;
    assert_eq!(init["result"]["serverInfo"]["name"], "rsia");
    assert_eq!(init["result"]["serverInfo"]["version"], "0.2.0");

    let list_resp = client.request("tools/list", json!({})).await;
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 4);

    let single_source = evo_mcp_schema::v1_tool_descriptors().unwrap();
    assert_eq!(
        serde_json::to_vec(tools).unwrap(),
        serde_json::to_vec(&single_source).unwrap(),
        "bridge tools/list must match evo-mcp-schema single source byte-for-byte"
    );

    let golden_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/contracts/v1");
    for (idx, name) in ["evo_feedback", "evo_inspect", "evo_prepare", "evo_propose"]
        .into_iter()
        .enumerate()
    {
        let golden = fs::read(golden_dir.join(format!("tool_{name}.json"))).unwrap();
        let actual = serde_json::to_vec(&tools[idx]).unwrap();
        assert!(actual.len() <= 2000);
        assert_eq!(actual, golden, "tool {name} drifted from v1 golden");
    }

    // Management and unknown tools return JSON-RPC error without touching serve.
    for forbidden in [
        "evaluation.start",
        "source.revoke",
        "release.activate",
        "evo_unknown",
    ] {
        let resp = client.call_tool(forbidden, json!({})).await;
        assert!(
            resp.get("error").is_some(),
            "forbidden tool {forbidden} must return JSON-RPC error, got {resp}"
        );
    }

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn direct_and_bridge_parity_for_four_tools_replay_conflict_and_errors() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let mock = RunningMock::spawn(mock_config(None, &expected)).await;
    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint: mock.base_url.clone(),
        token_file: tok,
        bank_id: None,
        scopes: vec![],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup).unwrap());
    client.initialize().await;

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let post_direct = |path: &str, body: Value| {
        let http = http.clone();
        let url = format!("{}{path}", mock.base_url);
        async move {
            let resp = http
                .post(url)
                .bearer_auth(AGENT_BRIDGE_TOKEN)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let json: Value = resp.json().await.unwrap();
            (status, json)
        }
    };

    // 1. evo_prepare: bridge call == direct HTTP replay (same request_key, same payload).
    let prep_args = json!({
        "request_key": "parity-prep-1",
        "goal": "verify bridge forwarding parity",
        "capabilities": ["fs_read"]
    });
    let bridge_prep = client.call_tool("evo_prepare", prep_args.clone()).await;
    assert_eq!(bridge_prep["result"]["isError"], json!(false));
    let bridge_prep_body = bridge_prep["result"]["structuredContent"].clone();
    let (status, direct_prep_body) = post_direct("/v1/tools/prepare", prep_args.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bridge_prep_body, direct_prep_body);

    // Same request_key, DIFFERENT payload -> both return `conflict`.
    let prep_conflict = json!({
        "request_key": "parity-prep-1",
        "goal": "different goal for same key",
        "capabilities": ["fs_read"]
    });
    let bridge_conflict = client.call_tool("evo_prepare", prep_conflict.clone()).await;
    assert_eq!(bridge_conflict["result"]["isError"], json!(true));
    let (c_status, direct_conflict) = post_direct("/v1/tools/prepare", prep_conflict).await;
    assert_eq!(c_status, StatusCode::CONFLICT);
    assert_eq!(
        bridge_conflict["result"]["structuredContent"]["error"]["code"],
        direct_conflict["error"]["code"]
    );
    assert_eq!(direct_conflict["error"]["code"], "conflict");

    let run_id = bridge_prep_body["run"]["id"].as_str().unwrap().to_owned();
    let snapshot_id = bridge_prep_body["run"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. evo_feedback parity & replay.
    let fb_args = json!({
        "request_key": "parity-fb-1",
        "run_id": run_id,
        "outcome": "failure",
        "details": "bridge feedback parity",
        "failure_class": "reasoning"
    });
    let bridge_fb = client.call_tool("evo_feedback", fb_args.clone()).await;
    assert_eq!(bridge_fb["result"]["isError"], json!(false));
    let (fb_status, direct_fb) = post_direct("/v1/tools/feedback", fb_args).await;
    assert_eq!(fb_status, StatusCode::OK);
    assert_eq!(bridge_fb["result"]["structuredContent"], direct_fb);
    let fb_id = direct_fb["id"].as_str().unwrap().to_owned();

    // 3. evo_propose parity & replay.
    let prop_args = json!({
        "request_key": "parity-prop-1",
        "run_id": run_id,
        "kind": "skill",
        "parent_snapshot": snapshot_id,
        "hypothesis": "bridge proposal parity",
        "applicability": "all bridge calls",
        "counterexample": "not applicable outside bridge",
        "content": "keep forwarding untouched for v1",
        "evidence_refs": [fb_id],
        "required_capabilities": ["fs_read"],
        "dependencies": []
    });
    let bridge_prop = client.call_tool("evo_propose", prop_args.clone()).await;
    assert_eq!(bridge_prop["result"]["isError"], json!(false));
    let (prop_status, direct_prop) = post_direct("/v1/tools/propose", prop_args).await;
    assert_eq!(prop_status, StatusCode::OK);
    assert_eq!(bridge_prop["result"]["structuredContent"], direct_prop);
    let cand_id = direct_prop["id"].as_str().unwrap().to_owned();

    // 4. evo_inspect parity (allow + not_found).
    let inspect_args = json!({"kind": "candidate", "id": cand_id});
    let bridge_ins = client.call_tool("evo_inspect", inspect_args.clone()).await;
    assert_eq!(bridge_ins["result"]["isError"], json!(false));
    let (ins_status, direct_ins) = post_direct("/v1/tools/inspect", inspect_args).await;
    assert_eq!(ins_status, StatusCode::OK);
    assert_eq!(bridge_ins["result"]["structuredContent"], direct_ins);

    let missing_ins = json!({"kind": "candidate", "id": "cand-does-not-exist"});
    let bridge_miss = client.call_tool("evo_inspect", missing_ins.clone()).await;
    assert_eq!(bridge_miss["result"]["isError"], json!(true));
    let (m_status, direct_miss) = post_direct("/v1/tools/inspect", missing_ins).await;
    assert_eq!(m_status, StatusCode::NOT_FOUND);
    assert_eq!(
        bridge_miss["result"]["structuredContent"]["error"]["code"],
        direct_miss["error"]["code"]
    );
    assert_eq!(direct_miss["error"]["code"], "not_found");

    // 5. Forbidden body identity field (`actor`) & invalid input error code parity.
    let bad_body_id = json!({
        "request_key": "parity-bad-id",
        "goal": "spoof",
        "capabilities": ["fs_read"],
        "actor": "someone-else"
    });
    let bridge_forb = client.call_tool("evo_prepare", bad_body_id.clone()).await;
    assert_eq!(bridge_forb["result"]["isError"], json!(true));
    let (f_status, direct_forb) = post_direct("/v1/tools/prepare", bad_body_id).await;
    assert_eq!(f_status, StatusCode::FORBIDDEN);
    assert_eq!(
        bridge_forb["result"]["structuredContent"]["error"]["code"],
        direct_forb["error"]["code"]
    );

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
}

#[tokio::test]
async fn v1_never_rewrites_while_v2_fills_defaults_strips_notices_and_retries_epoch_once() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let epoch_version = Arc::new(AtomicUsize::new(1));
    let prepare_calls = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());

    let exp_health = expected.clone();
    let epoch_health = epoch_version.clone();
    let cap_route = captured_bodies.clone();
    let epoch_prep = epoch_version.clone();
    let calls_prep = prepare_calls.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_health.clone();
                let ev = epoch_health.clone();
                async move {
                    let ep = format!("epoch-00{}", ev.load(Ordering::SeqCst));
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": [{
                            "bank_id": "bank-solo",
                            "repo_id": "repo-1",
                            "bank_label": "main",
                            "bank_epoch_id": ep,
                            "state": "active"
                        }],
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |body: Bytes| {
                let cap = cap_route.clone();
                let ev = epoch_prep.clone();
                let cnt = calls_prep.clone();
                async move {
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    cap.lock().unwrap().push(parsed.clone());
                    let call_no = cnt.fetch_add(1, Ordering::SeqCst);
                    // Trigger a single 409 epoch_mismatch on call index 3 (the epoch-retry case).
                    if parsed["request_key"] == "v2-epoch-retry" && call_no == 3 {
                        ev.store(2, Ordering::SeqCst);
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({"error": {"code": "epoch_mismatch"}})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "run": {"id": "run-test", "goal": parsed["goal"]},
                            "skills": [],
                            "notices": [{"id": "n-1", "text": "must be stripped by bridge"}]
                        })),
                    )
                }
            }),
        );

    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None, // auto-discovers single active bank `bank-solo`
        scopes: vec!["proj:custom1".into()],
    };
    let startup = startup_check_with_env(&cfg, &expected, |k| {
        (k == "CLAUDE_CODE_SESSION_ID").then(|| "sid-defaults-test".to_string())
    })
    .await
    .expect("startup");
    let expected_sid = derive_session_id(
        evo_bridge::mcp_config::Tool::ClaudeCode,
        "sid-defaults-test",
    )
    .unwrap();

    let diagnostics: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let diag_sink = diagnostics.clone();
    let bridge = BridgeServer::new(startup)
        .unwrap()
        .with_stderr_sink(Arc::new(move |line: &str| {
            diag_sink.lock().unwrap().push(line.to_owned());
        }));
    let (mut client, handle) = spawn_bridge_duplex(bridge);
    client.initialize().await;

    // 1. v1 request (no protocol_version): NEVER rewritten, notices stripped on response, NO prepare_defaults line!
    let v1_req = json!({
        "request_key": "v1-pass-through",
        "goal": "strict v1 pass through",
        "capabilities": ["fs_read"]
    });
    let v1_resp = client.call_tool("evo_prepare", v1_req.clone()).await;
    assert_eq!(v1_resp["result"]["isError"], json!(false));
    assert!(
        v1_resp["result"]["structuredContent"]
            .get("notices")
            .is_none(),
        "bridge must strip `notices` from evo_prepare result (plan2:AM-54)"
    );
    assert_eq!(captured_bodies.lock().unwrap()[0], v1_req);
    assert!(
        diagnostics.lock().unwrap().is_empty(),
        "v1 request must not emit prepare_defaults"
    );

    // 2. v2 request missing `session_id` and `memory`: bridge fills both and logs SHA-256 digests without leaking sid/token.
    let v2_missing = json!({
        "protocol_version": 2,
        "request_key": "v2-fill",
        "goal": "fill defaults",
        "capabilities": ["fs_read"]
    });
    let v2_resp = client.call_tool("evo_prepare", v2_missing).await;
    assert_eq!(v2_resp["result"]["isError"], json!(false));
    assert!(
        v2_resp["result"]["structuredContent"]
            .get("notices")
            .is_none()
    );
    let sent_v2 = captured_bodies.lock().unwrap()[1].clone();
    assert_eq!(sent_v2["session_id"], expected_sid.as_str());
    assert_eq!(sent_v2["memory"]["bank_id"], "bank-solo");
    assert_eq!(sent_v2["memory"]["bank_epoch_id"], "epoch-001");
    assert_eq!(sent_v2["memory"]["scope_chain"], json!(["proj:custom1"]));
    let diag_line = diagnostics.lock().unwrap().last().unwrap().clone();
    assert!(
        !diag_line.contains(expected_sid.as_str()),
        "prepare_defaults leaked session_id"
    );
    assert!(
        !diag_line.contains(AGENT_BRIDGE_TOKEN),
        "prepare_defaults leaked bearer token"
    );
    let diag_json: Value = serde_json::from_str(&diag_line).unwrap();
    assert_eq!(diag_json["event"], "prepare_defaults");
    assert_ne!(diag_json["before"], diag_json["after"]);
    assert_eq!(diag_json["filled"], json!(["session_id", "memory"]));

    // 3. v2 request already supplying `session_id` and `memory`: bridge leaves them completely untouched!
    let v2_explicit = json!({
        "protocol_version": 2,
        "request_key": "v2-explicit",
        "goal": "keep explicit fields",
        "capabilities": ["fs_read"],
        "session_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "memory": {"bank_id": "custom-bank", "bank_epoch_id": "ep-x", "scope_chain": ["team:a"]}
    });
    let _ = client.call_tool("evo_prepare", v2_explicit.clone()).await;
    assert_eq!(captured_bodies.lock().unwrap()[2], v2_explicit);

    // 4. v2 auto-filled request hits 409 epoch_mismatch once -> re-reads /v2/health and succeeds with epoch-002!
    let v2_retry = json!({
        "protocol_version": 2,
        "request_key": "v2-epoch-retry",
        "goal": "retry epoch once",
        "capabilities": ["fs_read"]
    });
    let retry_resp = client.call_tool("evo_prepare", v2_retry).await;
    assert_eq!(retry_resp["result"]["isError"], json!(false));
    {
        let bodies = captured_bodies.lock().unwrap();
        assert_eq!(bodies[3]["memory"]["bank_epoch_id"], "epoch-001");
        assert_eq!(bodies[4]["memory"]["bank_epoch_id"], "epoch-002");
    }

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn mcp_cancel_closes_http_connection_within_1s_and_session_stays_usable() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();

    struct DropSignal(Option<oneshot::Sender<Instant>>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(Instant::now());
            }
        }
    }

    let entered = Arc::new(Notify::new());
    let (drop_tx, drop_rx) = oneshot::channel::<Instant>();
    let drop_slot = Arc::new(Mutex::new(Some(drop_tx)));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());

    let exp_h = expected.clone();
    let ent = entered.clone();
    let dslot = drop_slot.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                async move {
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": null,
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |body: Bytes| {
                let ent = ent.clone();
                let dslot = dslot.clone();
                async move {
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    if parsed["request_key"] == "slow-cancel-me" {
                        let _guard = DropSignal(dslot.lock().unwrap().take());
                        ent.notify_one();
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Json(json!({"run": {"id": "run-after-cancel"}, "skills": []}))
                }
            }),
        );

    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec![],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup).unwrap());
    client.initialize().await;

    // Send slow tools/call with explicit id = 42.
    client
        .send_json(&json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "evo_prepare",
                "arguments": {
                    "request_key": "slow-cancel-me",
                    "goal": "cancel me while in flight",
                    "capabilities": ["fs_read"]
                }
            }
        }))
        .await;

    // Wait until the HTTP server receives the in-flight request.
    tokio::time::timeout(Duration::from_secs(3), entered.notified())
        .await
        .expect("server must receive slow request");

    let cancel_sent_at = Instant::now();
    client
        .send_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 42, "reason": "user_cancelled"}
        }))
        .await;

    let dropped_at = tokio::time::timeout(Duration::from_secs(1), drop_rx)
        .await
        .expect("HTTP connection must close within 1 second of MCP cancel (plan2:MT-09)")
        .expect("drop signal");
    assert!(
        dropped_at.saturating_duration_since(cancel_sent_at) < Duration::from_secs(1),
        "cancellation drop exceeded 1s budget"
    );

    // Bridge session stays healthy for subsequent calls.
    let next = client
        .call_tool(
            "evo_prepare",
            json!({
                "request_key": "after-cancel",
                "goal": "confirm bridge healthy",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(next["result"]["isError"], json!(false));
    assert_eq!(
        next["result"]["structuredContent"]["run"]["id"],
        "run-after-cancel"
    );

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn serve_unreachable_returns_structured_error_without_retry_or_duplicate_key_bypass() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let mock = RunningMock::spawn(mock_config(None, &expected)).await;
    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint: mock.base_url.clone(),
        token_file: tok,
        bank_id: None,
        scopes: vec![],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");

    // 1. Live session -> stop mock server -> next call returns `serve_unreachable` without retry.
    let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup.clone()).unwrap());
    client.initialize().await;
    drop(mock);
    // Brief yield for listener teardown.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "request_key": "unreachable-1",
                "goal": "serve stopped",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(resp["result"]["isError"], json!(true));
    assert_eq!(
        resp["result"]["structuredContent"],
        json!({"error": {"code": "serve_unreachable"}})
    );
    client.close().await;
    handle.await.unwrap().expect("clean shutdown");

    // 2. Verify zero retries by pointing to a TCP listener that immediately drops every accepted socket.
    let drop_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let drop_ep = format!(
        "http://127.0.0.1:{}",
        drop_listener.local_addr().unwrap().port()
    );
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_task = accepts.clone();
    let accept_loop = tokio::spawn(async move {
        while let Ok((sock, _)) = drop_listener.accept().await {
            accepts_task.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });
    let mut dropped_startup = startup.clone();
    dropped_startup.endpoint = drop_ep;
    let (mut client2, handle2) = spawn_bridge_duplex(BridgeServer::new(dropped_startup).unwrap());
    client2.initialize().await;
    let resp2 = client2
        .call_tool(
            "evo_prepare",
            json!({
                "request_key": "no-retry",
                "goal": "must not retry",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(resp2["result"]["isError"], json!(true));
    assert_eq!(
        resp2["result"]["structuredContent"],
        json!({"error": {"code": "serve_unreachable"}})
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "bridge must attempt exactly once and never retry serve_unreachable"
    );
    client2.close().await;
    handle2.await.unwrap().expect("clean shutdown");
    accept_loop.abort();

    // 3. Duplicate JSON key in raw MCP stdin frame is rejected before dispatch (0 HTTP requests).
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_r = hits.clone();
    let dup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dup_ep = format!(
        "http://127.0.0.1:{}",
        dup_listener.local_addr().unwrap().port()
    );
    let dup_srv = tokio::spawn(async move {
        let app = Router::new().route(
            "/v1/tools/prepare",
            post(move || {
                let h = hits_r.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let _ = axum::serve(dup_listener, app).await;
    });
    let mut dup_startup = startup;
    dup_startup.endpoint = dup_ep;
    let (mut client3, handle3) =
        spawn_bridge_duplex(BridgeServer::new(dup_startup.clone()).unwrap());
    client3.initialize().await;
    client3
        .send_raw(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"evo_prepare","arguments":{"request_key":"a","request_key":"b","goal":"dup","capabilities":[]}}}"#,
        )
        .await;
    client3.close().await;
    let err = handle3
        .await
        .unwrap()
        .expect_err("duplicate key frame must error");
    assert!(err.contains("duplicate"), "unexpected frame error: {err}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 4. Oversized frame (> 64 KiB) is rejected before dispatch (0 HTTP requests).
    let mut over_startup = dup_startup;
    over_startup.endpoint = format!(
        "http://127.0.0.1:{}",
        TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    );
    let (mut client4, handle4) = spawn_bridge_duplex(BridgeServer::new(over_startup).unwrap());
    client4.initialize().await;
    let huge = "x".repeat(evo_bridge::bridge::MCP_MAX_FRAME_BYTES + 128);
    client4
        .send_raw(&format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"evo_prepare","arguments":{{"request_key":"over","goal":"{huge}","capabilities":[]}}}}}}"#
        ))
        .await;
    client4.close().await;
    let err4 = handle4
        .await
        .unwrap()
        .expect_err("oversized frame must error");
    assert!(err4.contains("65536"), "unexpected oversized error: {err4}");

    dup_srv.abort();
}

#[tokio::test]
async fn v2_default_fill_derives_project_scope_from_cwd_when_scopes_omitted() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_r = captured.clone();
    let exp_h = expected.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                async move {
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": [{
                            "bank_id": "bank-cwd",
                            "repo_id": "repo-1",
                            "bank_label": "main",
                            "bank_epoch_id": "epoch-cwd",
                            "state": "active"
                        }],
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |body: Bytes| {
                let cap = cap_r.clone();
                async move {
                    cap.lock().unwrap().push(serde_json::from_slice(&body).unwrap());
                    Json(json!({"run": {"id": "run-cwd"}, "skills": []}))
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec![],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let expected_proj = evo_bridge::scope::derive_project_scope_from_cwd(dir.path()).unwrap();
    let bridge = BridgeServer::new(startup)
        .unwrap()
        .with_cwd(dir.path().to_path_buf())
        .with_stderr_sink(Arc::new(|_| {}));
    let (mut client, handle) = spawn_bridge_duplex(bridge);
    client.initialize().await;
    let resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "protocol_version": 2,
                "request_key": "cwd-scope-1",
                "goal": "derive proj scope",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(resp["result"]["isError"], json!(false));
    let sent = captured.lock().unwrap()[0].clone();
    assert_eq!(
        sent["memory"]["scope_chain"],
        json!([expected_proj.as_str()])
    );
    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn forward_ignores_http_https_all_proxy_env_vars() {
    const CHILD_ENDPOINT_ENV: &str = "RSIA_BRIDGE_FWD_PROXY_TEST_ENDPOINT";
    const CHILD_TOKEN_FILE_ENV: &str = "RSIA_BRIDGE_FWD_PROXY_TEST_TOKEN_FILE";

    if let (Ok(endpoint), Ok(token_file)) = (
        std::env::var(CHILD_ENDPOINT_ENV),
        std::env::var(CHILD_TOKEN_FILE_ENV),
    ) {
        let expected = default_expected();
        let cfg = BridgeConfig {
            tool: Some("claude-code".into()),
            endpoint,
            token_file: PathBuf::from(token_file),
            bank_id: None,
            scopes: vec![],
        };
        let startup = startup_check_with_env(&cfg, &expected, |_| None)
            .await
            .expect("startup under proxy env");
        let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup).unwrap());
        client.initialize().await;
        let resp = client
            .call_tool(
                "evo_prepare",
                json!({
                    "request_key": "proxy-bypass-fwd-1",
                    "goal": "forward without proxy",
                    "capabilities": ["fs_read"]
                }),
            )
            .await;
        assert_eq!(resp["result"]["isError"], json!(false));
        client.close().await;
        handle.await.unwrap().expect("clean shutdown");
        return;
    }

    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let mock = RunningMock::spawn(mock_config(None, &expected)).await;
    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!(
        "http://127.0.0.1:{}",
        proxy_listener.local_addr().unwrap().port()
    );
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_task = proxy_hits.clone();
    let proxy_task = tokio::spawn(async move {
        loop {
            if let Ok((mut stream, _)) = proxy_listener.accept().await {
                proxy_hits_task.fetch_add(1, Ordering::SeqCst);
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut stream,
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            }
        }
    });

    let endpoint = mock.base_url.clone();
    let tok_str = tok.to_string_lossy().into_owned();
    let proxy_url_child = proxy_url.clone();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "forward_ignores_http_https_all_proxy_env_vars",
                "--nocapture",
            ])
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("HTTP_PROXY", &proxy_url_child)
            .env("HTTPS_PROXY", &proxy_url_child)
            .env("ALL_PROXY", &proxy_url_child)
            .env("http_proxy", &proxy_url_child)
            .env("https_proxy", &proxy_url_child)
            .env("all_proxy", &proxy_url_child)
            .env(CHILD_ENDPOINT_ENV, &endpoint)
            .env(CHILD_TOKEN_FILE_ENV, &tok_str)
            .output()
            .expect("spawn child forward proxy test")
    })
    .await
    .unwrap();
    proxy_task.abort();

    assert!(
        output.status.success(),
        "forward child failed under proxy env vars:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "bridge forwarding must never contact HTTP_PROXY/HTTPS_PROXY/ALL_PROXY"
    );
}

#[tokio::test]
async fn forward_refuses_307_and_302_redirects_without_forwarding_token() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);

    let second_hits = Arc::new(AtomicUsize::new(0));
    let second_saw_token = Arc::new(AtomicUsize::new(0));
    let sh_post = second_hits.clone();
    let st_post = second_saw_token.clone();
    let sh_get = second_hits.clone();
    let st_get = second_saw_token.clone();
    let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_base = format!(
        "http://127.0.0.1:{}",
        second_listener.local_addr().unwrap().port()
    );
    let second_app = Router::new().route(
        "/v1/tools/prepare",
        post(move |headers: HeaderMap| {
            let sh = sh_post.clone();
            let st = st_post.clone();
            async move {
                sh.fetch_add(1, Ordering::SeqCst);
                if headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.contains(AGENT_BRIDGE_TOKEN))
                {
                    st.fetch_add(1, Ordering::SeqCst);
                }
                Json(json!({"run": {"id": "run-redirected"}, "skills": []}))
            }
        })
        .get(move |headers: HeaderMap| {
            let sh = sh_get.clone();
            let st = st_get.clone();
            async move {
                sh.fetch_add(1, Ordering::SeqCst);
                if headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.contains(AGENT_BRIDGE_TOKEN))
                {
                    st.fetch_add(1, Ordering::SeqCst);
                }
                Json(json!({"run": {"id": "run-redirected-get"}, "skills": []}))
            }
        }),
    );
    let second_srv = tokio::spawn(async move {
        let _ = axum::serve(second_listener, second_app).await;
    });

    for status in [StatusCode::TEMPORARY_REDIRECT, StatusCode::FOUND] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let exp_h = expected.clone();
        let loc = format!("{second_base}/v1/tools/prepare");
        let app = Router::new()
            .route(
                "/v2/health",
                get(move || {
                    let exp = exp_h.clone();
                    async move {
                        Json(json!({
                            "version": exp.version,
                            "git_sha": exp.git_sha,
                            "schema_digests": exp.schema_digests,
                            "guarantee_tier": "default_local_single_tenant",
                            "capability_level": "tool_only",
                            "host_claims": "none (reference_host_structural_only)",
                            "bank_epoch_id": null,
                            "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                            "caller": {
                                "actor": "claude-code",
                                "role": "agent",
                                "host_class": "claude-code",
                                "ingress": "mcp_bridge"
                            },
                            "credential_isolation": "attribution_only",
                            "self_approval_prevented": false,
                            "credential_reachability": {"status": "unmeasured"},
                            "eval_arm_sha256": null,
                            "memory_banks": null,
                            "delivery_mismatch": null
                        }))
                    }
                }),
            )
            .route(
                "/v1/tools/prepare",
                post(move || {
                    let loc = loc.clone();
                    async move { (status, [("location", loc)], "") }
                }),
            );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = BridgeConfig {
            tool: Some("claude-code".into()),
            endpoint,
            token_file: tok.clone(),
            bank_id: None,
            scopes: vec![],
        };
        let startup = startup_check_with_env(&cfg, &expected, |_| None)
            .await
            .expect("startup");
        let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup).unwrap());
        client.initialize().await;
        let resp = client
            .call_tool(
                "evo_prepare",
                json!({
                    "request_key": format!("redir-{}", status.as_u16()),
                    "goal": "never follow redirect",
                    "capabilities": ["fs_read"]
                }),
            )
            .await;
        assert_eq!(
            resp["result"]["isError"],
            json!(true),
            "redirect {status} must fail tool call"
        );
        client.close().await;
        handle.await.unwrap().expect("clean shutdown");
        srv.abort();
    }

    second_srv.abort();
    assert_eq!(
        second_hits.load(Ordering::SeqCst),
        0,
        "redirect target must receive 0 requests on forwarded 307/302"
    );
    assert_eq!(
        second_saw_token.load(Ordering::SeqCst),
        0,
        "bearer token must never be forwarded to redirect target"
    );
}

#[tokio::test]
async fn epoch_mismatch_persistent_409_posts_exact_counts_for_autofill_vs_explicit_bank() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let post_count = Arc::new(AtomicUsize::new(0));
    let health_count = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let exp_h = expected.clone();
    let hc = health_count.clone();
    let pc = post_count.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                let hc = hc.clone();
                async move {
                    let n = hc.fetch_add(1, Ordering::SeqCst) + 1;
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": [{
                            "bank_id": "bank-solo",
                            "repo_id": "repo-1",
                            "bank_label": "main",
                            "bank_epoch_id": format!("epoch-{n:03}"),
                            "state": "active"
                        }],
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move || {
                let pc = pc.clone();
                async move {
                    pc.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CONFLICT,
                        Json(json!({"error": {"code": "epoch_mismatch"}})),
                    )
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec!["proj:custom1".into()],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let bridge = BridgeServer::new(startup)
        .unwrap()
        .with_stderr_sink(Arc::new(|_| {}));
    let (mut client, handle) = spawn_bridge_duplex(bridge);
    client.initialize().await;

    let auto_resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "protocol_version": 2,
                "request_key": "persist-409-auto",
                "goal": "autofilled bank persistent 409",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(auto_resp["result"]["isError"], json!(true));
    assert_eq!(
        auto_resp["result"]["structuredContent"]["error"]["code"],
        "epoch_mismatch"
    );
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        2,
        "auto-filled bank_id must send exactly 2 POSTs on persistent 409"
    );
    assert_eq!(
        health_count.load(Ordering::SeqCst),
        2,
        "startup + exactly 1 health refresh"
    );

    post_count.store(0, Ordering::SeqCst);
    health_count.store(0, Ordering::SeqCst);
    let explicit_resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "protocol_version": 2,
                "request_key": "persist-409-explicit",
                "goal": "explicit bank persistent 409",
                "capabilities": ["fs_read"],
                "memory": {
                    "bank_id": "bank-caller-supplied",
                    "bank_epoch_id": "epoch-caller",
                    "scope_chain": ["proj:custom1"]
                }
            }),
        )
        .await;
    assert_eq!(explicit_resp["result"]["isError"], json!(true));
    assert_eq!(
        explicit_resp["result"]["structuredContent"]["error"]["code"],
        "epoch_mismatch"
    );
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        1,
        "caller-supplied bank_id must send exactly 1 POST with zero retries"
    );
    assert_eq!(
        health_count.load(Ordering::SeqCst),
        0,
        "caller-supplied bank_id must not re-read /v2/health"
    );

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

async fn assert_epoch_refresh_rejects_tampered_health(
    case_name: &str,
    tamper: impl Fn(&mut Value) + Send + Sync + 'static,
    expected_error_code: &str,
) {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let post_count = Arc::new(AtomicUsize::new(0));
    let health_calls = Arc::new(AtomicUsize::new(0));
    let tamper = Arc::new(tamper);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let exp_h = expected.clone();
    let hc = health_calls.clone();
    let pc = post_count.clone();
    let tamper_h = tamper.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                let hc = hc.clone();
                let tamper = tamper_h.clone();
                async move {
                    let call_idx = hc.fetch_add(1, Ordering::SeqCst);
                    let mut body = json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": [{
                            "bank_id": "bank-solo",
                            "repo_id": "repo-1",
                            "bank_label": "main",
                            "bank_epoch_id": if call_idx == 0 { "epoch-001" } else { "epoch-002" },
                            "state": "active"
                        }],
                        "delivery_mismatch": null
                    });
                    if call_idx >= 1 {
                        tamper(&mut body);
                    }
                    Json(body)
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move || {
                let pc = pc.clone();
                async move {
                    pc.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "error": {
                                "code": "epoch_mismatch",
                                "details": {"source": "first_409_verbatim"}
                            }
                        })),
                    )
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec!["proj:custom1".into()],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let stderr_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sl = stderr_lines.clone();
    let bridge = BridgeServer::new(startup)
        .unwrap()
        .with_stderr_sink(Arc::new(move |line: &str| {
            sl.lock().unwrap().push(line.to_owned());
        }));
    let (mut client, handle) = spawn_bridge_duplex(bridge);
    client.initialize().await;

    let resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "protocol_version": 2,
                "request_key": format!("tamper-{case_name}"),
                "goal": "reject tampered refresh health",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(
        resp["result"]["isError"],
        json!(true),
        "{case_name}: must return structured error"
    );
    assert_eq!(
        resp["result"]["structuredContent"]["error"]["code"], "epoch_mismatch",
        "{case_name}: non-unreachable refresh failure must return original epoch_mismatch error code"
    );
    assert_eq!(
        resp["result"]["structuredContent"]["error"]["details"]["source"], "first_409_verbatim",
        "{case_name}: must preserve verbatim details from first 409 response"
    );
    let resp_str = resp.to_string();
    assert!(
        !resp_str.contains(AGENT_BRIDGE_TOKEN),
        "{case_name}: MCP response must never leak token"
    );
    let logged = stderr_lines.lock().unwrap().join("\n");
    assert!(
        logged.contains(expected_error_code),
        "{case_name}: stderr must record specific refresh failure reason {expected_error_code:?}, got {logged:?}"
    );
    assert!(
        !logged.contains(AGENT_BRIDGE_TOKEN),
        "{case_name}: stderr must never leak token"
    );
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        1,
        "{case_name}: must NOT send a second POST when re-read health identity differs"
    );
    assert_eq!(
        health_calls.load(Ordering::SeqCst),
        2,
        "{case_name}: must have probed health once at startup and once on 409"
    );

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn epoch_refresh_rechecks_version_field_and_blocks_second_post() {
    assert_epoch_refresh_rejects_tampered_health(
        "version",
        |body| {
            body["version"] = json!("9.9.9");
        },
        "health_version_or_digest_mismatch",
    )
    .await;
}

#[tokio::test]
async fn epoch_refresh_rechecks_git_sha_field_and_blocks_second_post() {
    assert_epoch_refresh_rejects_tampered_health(
        "git_sha",
        |body| {
            body["git_sha"] = json!("ffffffffffffffffffffffffffffffffffffffff");
        },
        "health_version_or_digest_mismatch",
    )
    .await;
}

#[tokio::test]
async fn epoch_refresh_rechecks_schema_digests_field_and_blocks_second_post() {
    assert_epoch_refresh_rejects_tampered_health(
        "schema_digests",
        |body| {
            body["schema_digests"]["0001_runtime.sql"] = json!("0".repeat(64));
        },
        "health_version_or_digest_mismatch",
    )
    .await;
}

#[tokio::test]
async fn epoch_refresh_rechecks_caller_absent_and_blocks_second_post() {
    assert_epoch_refresh_rejects_tampered_health(
        "caller_null",
        |body| {
            body["caller"] = Value::Null;
        },
        "auth_or_caller_rejected",
    )
    .await;
}

#[tokio::test]
async fn epoch_refresh_rechecks_caller_role_field_and_blocks_second_post() {
    assert_epoch_refresh_rejects_tampered_health(
        "caller_role",
        |body| {
            body["caller"]["role"] = json!("admin");
        },
        "auth_or_caller_rejected",
    )
    .await;
}

#[tokio::test]
async fn epoch_refresh_rechecks_caller_actor_field_and_blocks_second_post() {
    assert_epoch_refresh_rejects_tampered_health(
        "caller_actor",
        |body| {
            body["caller"]["actor"] = json!("other-actor");
        },
        "auth_or_caller_rejected",
    )
    .await;
}

#[tokio::test]
async fn epoch_refresh_rechecks_caller_host_class_field_and_blocks_second_post() {
    assert_epoch_refresh_rejects_tampered_health(
        "caller_host_class",
        |body| {
            body["caller"]["host_class"] = json!("codex");
        },
        "auth_or_caller_rejected",
    )
    .await;
}

#[tokio::test]
async fn epoch_refresh_rechecks_caller_ingress_field_and_blocks_second_post() {
    assert_epoch_refresh_rejects_tampered_health(
        "caller_ingress",
        |body| {
            body["caller"]["ingress"] = json!("http");
        },
        "auth_or_caller_rejected",
    )
    .await;
}

#[tokio::test]
async fn epoch_refresh_bank_unavailable_returns_original_epoch_mismatch_and_logs_stderr() {
    assert_epoch_refresh_rejects_tampered_health(
        "bank_unavailable",
        |body| {
            body["memory_banks"] = json!([]);
        },
        "bank_unavailable",
    )
    .await;
}

#[tokio::test]
async fn epoch_refresh_serve_unreachable_returns_serve_unreachable_without_second_post() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let health_calls = Arc::new(AtomicUsize::new(0));
    let post_count = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let exp_h = expected.clone();
    let hc = health_calls.clone();
    let pc = post_count.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                let hc = hc.clone();
                async move {
                    let call_idx = hc.fetch_add(1, Ordering::SeqCst);
                    if call_idx >= 1 {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": {"code": "service_unavailable"}})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "version": exp.version,
                            "git_sha": exp.git_sha,
                            "schema_digests": exp.schema_digests,
                            "guarantee_tier": "default_local_single_tenant",
                            "capability_level": "tool_only",
                            "host_claims": "none (reference_host_structural_only)",
                            "bank_epoch_id": null,
                            "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                            "caller": {
                                "actor": "claude-code",
                                "role": "agent",
                                "host_class": "claude-code",
                                "ingress": "mcp_bridge"
                            },
                            "credential_isolation": "attribution_only",
                            "self_approval_prevented": false,
                            "credential_reachability": {"status": "unmeasured"},
                            "eval_arm_sha256": null,
                            "memory_banks": [{
                                "bank_id": "bank-solo",
                                "repo_id": "repo-1",
                                "bank_label": "main",
                                "bank_epoch_id": "epoch-001",
                                "state": "active"
                            }],
                            "delivery_mismatch": null
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move || {
                let pc = pc.clone();
                async move {
                    pc.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CONFLICT,
                        Json(json!({"error": {"code": "epoch_mismatch"}})),
                    )
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec!["proj:custom1".into()],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let stderr_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sl = stderr_lines.clone();
    let bridge = BridgeServer::new(startup)
        .unwrap()
        .with_stderr_sink(Arc::new(move |line: &str| {
            sl.lock().unwrap().push(line.to_owned());
        }));
    let (mut client, handle) = spawn_bridge_duplex(bridge);
    client.initialize().await;

    let resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "protocol_version": 2,
                "request_key": "refresh-unreachable",
                "goal": "serve unreachable during epoch refresh",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(resp["result"]["isError"], json!(true));
    assert_eq!(
        resp["result"]["structuredContent"]["error"]["code"],
        "serve_unreachable"
    );
    assert!(!resp.to_string().contains(AGENT_BRIDGE_TOKEN));
    let logged = stderr_lines.lock().unwrap().join("\n");
    assert!(!logged.contains(AGENT_BRIDGE_TOKEN));
    assert_eq!(post_count.load(Ordering::SeqCst), 1);
    assert_eq!(health_calls.load(Ordering::SeqCst), 2);

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn duplicate_inflight_jsonrpc_id_returns_error_immediately_without_second_post() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let post_count = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let exp_h = expected.clone();
    let pc = post_count.clone();
    let ent = entered.clone();
    let rel = release.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                async move {
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": null,
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |body: Bytes| {
                let pc = pc.clone();
                let ent = ent.clone();
                let rel = rel.clone();
                async move {
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    let n = pc.fetch_add(1, Ordering::SeqCst) + 1;
                    if parsed["request_key"] == "inflight-first" {
                        ent.notify_one();
                        rel.notified().await;
                    }
                    Json(json!({
                        "run": {"id": format!("run-{n}"), "goal": parsed["goal"]},
                        "skills": []
                    }))
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec![],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup).unwrap());
    client.initialize().await;

    // 1. Send first request with id=77; wait until mock serve holds it in flight.
    client
        .send_json(&json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": {
                "name": "evo_prepare",
                "arguments": {
                    "request_key": "inflight-first",
                    "goal": "first call",
                    "capabilities": ["fs_read"]
                }
            }
        }))
        .await;
    tokio::time::timeout(Duration::from_secs(3), entered.notified())
        .await
        .expect("first request must reach serve");
    assert_eq!(post_count.load(Ordering::SeqCst), 1);

    // 2. Send a second concurrent request with the SAME id=77.
    client
        .send_json(&json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": {
                "name": "evo_prepare",
                "arguments": {
                    "request_key": "inflight-duplicate",
                    "goal": "duplicate call must not post",
                    "capabilities": ["fs_read"]
                }
            }
        }))
        .await;
    let dup_err = tokio::time::timeout(Duration::from_secs(2), client.read_json())
        .await
        .expect("duplicate id must get an immediate error response while first is still blocked");
    assert_eq!(dup_err["id"], json!(77));
    assert!(
        dup_err.get("error").is_some(),
        "duplicate in-flight id must return a JSON-RPC error: {dup_err}"
    );
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        1,
        "duplicate in-flight id must NOT trigger a second HTTP POST"
    );

    // 3. Release the first request -> it must still complete and deliver its normal result.
    release.notify_one();
    let first_resp = tokio::time::timeout(Duration::from_secs(2), client.read_json())
        .await
        .expect("first request must still receive its response");
    assert_eq!(first_resp["id"], json!(77));
    assert_eq!(first_resp["result"]["isError"], json!(false));
    assert_eq!(
        first_resp["result"]["structuredContent"]["run"]["goal"],
        "first call"
    );
    assert_eq!(post_count.load(Ordering::SeqCst), 1);

    // 4. After id=77 finishes, reusing id=77 sequentially succeeds cleanly.
    client
        .send_json(&json!({
            "jsonrpc": "2.0",
            "id": 77,
            "method": "tools/call",
            "params": {
                "name": "evo_prepare",
                "arguments": {
                    "request_key": "after-complete-reuse-id",
                    "goal": "sequential reuse ok",
                    "capabilities": ["fs_read"]
                }
            }
        }))
        .await;
    let reused_resp = tokio::time::timeout(Duration::from_secs(2), client.read_json())
        .await
        .expect("reused id after completion must succeed");
    assert_eq!(reused_resp["id"], json!(77));
    assert_eq!(reused_resp["result"]["isError"], json!(false));
    assert_eq!(post_count.load(Ordering::SeqCst), 2);

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn forward_enforces_1_mib_tool_response_body_cap() {
    const MAX_TOOL_RESPONSE_BYTES: usize = 1024 * 1024;
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let exp_h = expected.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                async move {
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": null,
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(|body: Bytes| async move {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                let mut payload =
                    serde_json::to_vec(&json!({"run": {"id": "run-cap"}, "skills": []})).unwrap();
                if parsed["request_key"] == "resp-exact-cap" {
                    payload.resize(MAX_TOOL_RESPONSE_BYTES, b' ');
                } else {
                    payload.resize(MAX_TOOL_RESPONSE_BYTES + 1, b' ');
                }
                (
                    StatusCode::OK,
                    [("content-type", "application/json")],
                    payload,
                )
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec![],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup).unwrap());
    client.initialize().await;

    // 1. Exact 1 MiB response succeeds.
    let ok_resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "request_key": "resp-exact-cap",
                "goal": "exact 1 MiB",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(ok_resp["result"]["isError"], json!(false));
    assert_eq!(
        ok_resp["result"]["structuredContent"]["run"]["id"],
        "run-cap"
    );

    // 2. 1 MiB + 1 byte response is rejected with structured internal_error.
    let over_resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "request_key": "resp-over-cap",
                "goal": "over 1 MiB",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(over_resp["result"]["isError"], json!(true));
    assert_eq!(
        over_resp["result"]["structuredContent"],
        json!({"error": {"code": "internal_error"}})
    );

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn forward_strips_top_level_notices_only_on_evo_prepare() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let exp_h = expected.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                async move {
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": null,
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(|| async {
                Json(json!({
                    "run": {"id": "run-n", "notices": ["keep-nested"]},
                    "skills": [],
                    "notices": [{"code": "strip-top-level"}]
                }))
            }),
        )
        .route(
            "/v1/tools/feedback",
            post(|| async {
                Json(json!({
                    "id": "fb-n",
                    "notices": [{"code": "keep-feedback-notices"}]
                }))
            }),
        )
        .route(
            "/v1/tools/propose",
            post(|| async {
                Json(json!({
                    "id": "cand-n",
                    "notices": [{"code": "keep-propose-notices"}]
                }))
            }),
        )
        .route(
            "/v1/tools/inspect",
            post(|| async {
                Json(json!({
                    "id": "run-n",
                    "notices": [{"code": "keep-inspect-notices"}]
                }))
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec![],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup).unwrap());
    client.initialize().await;

    // evo_prepare strips top-level `notices` while preserving nested fields.
    let prep = client
        .call_tool(
            "evo_prepare",
            json!({"request_key": "n-prep", "goal": "strip top", "capabilities": []}),
        )
        .await;
    assert_eq!(prep["result"]["isError"], json!(false));
    assert!(
        prep["result"]["structuredContent"].get("notices").is_none(),
        "evo_prepare must strip top-level notices"
    );
    assert_eq!(
        prep["result"]["structuredContent"]["run"]["notices"],
        json!(["keep-nested"])
    );

    // Other three tools must NOT have `notices` stripped.
    for (tool, args, expected_code) in [
        (
            "evo_feedback",
            json!({"request_key": "n-fb", "run_id": "run-n", "outcome": "success", "details": "ok", "failure_class": "unknown"}),
            "keep-feedback-notices",
        ),
        (
            "evo_propose",
            json!({"request_key": "n-prop", "run_id": "run-n", "kind": "skill", "parent_snapshot": "snap", "hypothesis": "h", "applicability": "a", "counterexample": "c", "content": "x"}),
            "keep-propose-notices",
        ),
        (
            "evo_inspect",
            json!({"kind": "run", "id": "run-n"}),
            "keep-inspect-notices",
        ),
    ] {
        let resp = client.call_tool(tool, args).await;
        assert_eq!(resp["result"]["isError"], json!(false), "{tool}");
        assert_eq!(
            resp["result"]["structuredContent"]["notices"][0]["code"],
            json!(expected_code),
            "{tool} must preserve top-level notices"
        );
    }

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn epoch_refresh_rejects_non_active_bank_state_non_200_status_and_oversized_health() {
    // 1. Bank with matching bank_id & new epoch but state != "active" must be rejected on refresh.
    assert_epoch_refresh_rejects_tampered_health(
        "non_active_bank_state",
        |body| {
            body["memory_banks"][0]["state"] = json!("archived");
        },
        "bank_unavailable",
    )
    .await;

    // 2. Non-200 HTTP status on refresh (401, 403, 400, 404) even with a valid JSON body
    //    must block the second POST and log the exact mapped refresh error code.
    for (refresh_status, expected_reason) in [
        (StatusCode::UNAUTHORIZED, "auth_or_caller_rejected"),
        (StatusCode::FORBIDDEN, "auth_or_caller_rejected"),
        (StatusCode::BAD_REQUEST, "health_version_or_digest_mismatch"),
        (StatusCode::NOT_FOUND, "health_version_or_digest_mismatch"),
    ] {
        let dir = TempDir::new().unwrap();
        let expected = default_expected();
        let health_calls = Arc::new(AtomicUsize::new(0));
        let post_count = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let exp_h = expected.clone();
        let hc = health_calls.clone();
        let pc = post_count.clone();
        let app = Router::new()
            .route(
                "/v2/health",
                get(move || {
                    let exp = exp_h.clone();
                    let hc = hc.clone();
                    async move {
                        let call_idx = hc.fetch_add(1, Ordering::SeqCst);
                        let status = if call_idx == 0 {
                            StatusCode::OK
                        } else {
                            refresh_status
                        };
                        (
                            status,
                            Json(json!({
                                "version": exp.version,
                                "git_sha": exp.git_sha,
                                "schema_digests": exp.schema_digests,
                                "guarantee_tier": "default_local_single_tenant",
                                "capability_level": "tool_only",
                                "host_claims": "none (reference_host_structural_only)",
                                "bank_epoch_id": null,
                                "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                                "caller": {
                                    "actor": "claude-code",
                                    "role": "agent",
                                    "host_class": "claude-code",
                                    "ingress": "mcp_bridge"
                                },
                                "credential_isolation": "attribution_only",
                                "self_approval_prevented": false,
                                "credential_reachability": {"status": "unmeasured"},
                                "eval_arm_sha256": null,
                                "memory_banks": [{
                                    "bank_id": "bank-solo",
                                    "repo_id": "repo-1",
                                    "bank_label": "main",
                                    "bank_epoch_id": if call_idx == 0 { "epoch-001" } else { "epoch-002" },
                                    "state": "active"
                                }],
                                "delivery_mismatch": null
                            })),
                        )
                    }
                }),
            )
            .route(
                "/v1/tools/prepare",
                post(move || {
                    let pc = pc.clone();
                    async move {
                        pc.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::CONFLICT,
                            Json(json!({"error": {"code": "epoch_mismatch"}})),
                        )
                    }
                }),
            );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
        let cfg = BridgeConfig {
            tool: Some("claude-code".into()),
            endpoint,
            token_file: tok,
            bank_id: None,
            scopes: vec!["proj:custom1".into()],
        };
        let startup = startup_check_with_env(&cfg, &expected, |_| None)
            .await
            .expect("startup");
        let stderr_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sl = stderr_lines.clone();
        let bridge = BridgeServer::new(startup)
            .unwrap()
            .with_stderr_sink(Arc::new(move |line: &str| {
                sl.lock().unwrap().push(line.to_owned());
            }));
        let (mut client, handle) = spawn_bridge_duplex(bridge);
        client.initialize().await;

        let resp = client
            .call_tool(
                "evo_prepare",
                json!({
                    "protocol_version": 2,
                    "request_key": format!("refresh-status-{}", refresh_status.as_u16()),
                    "goal": "reject non-200 refresh health",
                    "capabilities": ["fs_read"]
                }),
            )
            .await;
        assert_eq!(resp["result"]["isError"], json!(true));
        assert_eq!(
            resp["result"]["structuredContent"]["error"]["code"],
            "epoch_mismatch"
        );
        assert_eq!(
            post_count.load(Ordering::SeqCst),
            1,
            "refresh HTTP {refresh_status} must NOT trigger a second POST"
        );
        assert_eq!(health_calls.load(Ordering::SeqCst), 2);
        let logged = stderr_lines.lock().unwrap().join("\n");
        assert!(
            logged.contains(expected_reason),
            "refresh HTTP {refresh_status} expected {expected_reason} in stderr, got {logged:?}"
        );

        client.close().await;
        handle.await.unwrap().expect("clean shutdown");
        srv.abort();
    }

    // 3. Oversized (> 256 KiB) 200 OK health body on refresh must block the second POST.
    const MAX_HEALTH_BODY_BYTES: usize = 256 * 1024;
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let health_calls = Arc::new(AtomicUsize::new(0));
    let post_count = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let exp_h = expected.clone();
    let hc = health_calls.clone();
    let pc = post_count.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                let hc = hc.clone();
                async move {
                    let call_idx = hc.fetch_add(1, Ordering::SeqCst);
                    let mut raw = serde_json::to_vec(&json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": [{
                            "bank_id": "bank-solo",
                            "repo_id": "repo-1",
                            "bank_label": "main",
                            "bank_epoch_id": if call_idx == 0 { "epoch-001" } else { "epoch-002" },
                            "state": "active"
                        }],
                        "delivery_mismatch": null
                    }))
                    .unwrap();
                    if call_idx >= 1 {
                        raw.resize(MAX_HEALTH_BODY_BYTES + 1, b' ');
                    }
                    (StatusCode::OK, [("content-type", "application/json")], raw)
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move || {
                let pc = pc.clone();
                async move {
                    pc.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::CONFLICT,
                        Json(json!({"error": {"code": "epoch_mismatch"}})),
                    )
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec!["proj:custom1".into()],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let stderr_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sl = stderr_lines.clone();
    let bridge = BridgeServer::new(startup)
        .unwrap()
        .with_stderr_sink(Arc::new(move |line: &str| {
            sl.lock().unwrap().push(line.to_owned());
        }));
    let (mut client, handle) = spawn_bridge_duplex(bridge);
    client.initialize().await;

    let resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "protocol_version": 2,
                "request_key": "refresh-oversized-health",
                "goal": "reject oversized refresh health",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(resp["result"]["isError"], json!(true));
    assert_eq!(
        resp["result"]["structuredContent"]["error"]["code"],
        "epoch_mismatch"
    );
    assert_eq!(post_count.load(Ordering::SeqCst), 1);
    assert_eq!(health_calls.load(Ordering::SeqCst), 2);
    assert!(
        stderr_lines
            .lock()
            .unwrap()
            .join("\n")
            .contains("health_version_or_digest_mismatch")
    );
    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn forward_multiple_active_banks_without_bank_id_does_not_autofill_memory() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let captured: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_r = captured.clone();
    let exp_h = expected.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                async move {
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": [
                            {
                                "bank_id": "bank-active-a",
                                "repo_id": "repo-1",
                                "bank_label": "a",
                                "bank_epoch_id": "epoch-a",
                                "state": "active"
                            },
                            {
                                "bank_id": "bank-active-b",
                                "repo_id": "repo-1",
                                "bank_label": "b",
                                "bank_epoch_id": "epoch-b",
                                "state": "active"
                            }
                        ],
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |body: Bytes| {
                let cap = cap_r.clone();
                async move {
                    cap.lock().unwrap().push(serde_json::from_slice(&body).unwrap());
                    Json(json!({"run": {"id": "run-multi-bank"}, "skills": []}))
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec!["proj:multi1".into()],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let bridge = BridgeServer::new(startup)
        .unwrap()
        .with_stderr_sink(Arc::new(|_| {}));
    let (mut client, handle) = spawn_bridge_duplex(bridge);
    client.initialize().await;

    let resp = client
        .call_tool(
            "evo_prepare",
            json!({
                "protocol_version": 2,
                "request_key": "multi-bank-no-autofill",
                "goal": "do not pick first active bank",
                "capabilities": ["fs_read"]
            }),
        )
        .await;
    assert_eq!(resp["result"]["isError"], json!(false));
    let sent = captured.lock().unwrap()[0].clone();
    assert!(
        sent.get("memory").is_none(),
        "multiple active banks without --bank-id must NOT auto-fill memory: {sent}"
    );

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}

#[tokio::test]
async fn notifications_cancelled_releases_inflight_id_for_immediate_reuse() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();

    struct DropSignal(Option<oneshot::Sender<()>>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    let entered = Arc::new(Notify::new());
    let (drop_tx, drop_rx) = oneshot::channel::<()>();
    let drop_slot = Arc::new(Mutex::new(Some(drop_tx)));
    let post_count = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let exp_h = expected.clone();
    let ent = entered.clone();
    let dslot = drop_slot.clone();
    let pc = post_count.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let exp = exp_h.clone();
                async move {
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": null,
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |body: Bytes| {
                let ent = ent.clone();
                let dslot = dslot.clone();
                let pc = pc.clone();
                async move {
                    pc.fetch_add(1, Ordering::SeqCst);
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    if parsed["request_key"] == "cancel-release-id-first" {
                        let _guard = DropSignal(dslot.lock().unwrap().take());
                        ent.notify_one();
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                    Json(json!({
                        "run": {"id": "run-reused-id-88", "goal": parsed["goal"]},
                        "skills": []
                    }))
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tok = write_token_file(dir.path(), "agent.tok", AGENT_BRIDGE_TOKEN);
    let cfg = BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file: tok,
        bank_id: None,
        scopes: vec![],
    };
    let startup = startup_check_with_env(&cfg, &expected, |_| None)
        .await
        .expect("startup");
    let (mut client, handle) = spawn_bridge_duplex(BridgeServer::new(startup).unwrap());
    client.initialize().await;

    // 1. Send slow request with explicit id = 88 and wait until server holds it.
    client
        .send_json(&json!({
            "jsonrpc": "2.0",
            "id": 88,
            "method": "tools/call",
            "params": {
                "name": "evo_prepare",
                "arguments": {
                    "request_key": "cancel-release-id-first",
                    "goal": "first slow call",
                    "capabilities": ["fs_read"]
                }
            }
        }))
        .await;
    tokio::time::timeout(Duration::from_secs(3), entered.notified())
        .await
        .expect("first call must reach server");

    // 2. Cancel id = 88; wait until HTTP connection drops (rmcp emits no response for cancelled id).
    client
        .send_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 88, "reason": "user_cancelled"}
        }))
        .await;
    tokio::time::timeout(Duration::from_secs(2), drop_rx)
        .await
        .expect("cancel must close in-flight HTTP call")
        .expect("drop signal");

    // 3. Reuse THE SAME id = 88 immediately: must NOT fail with -32600 duplicate in-flight id.
    client
        .send_json(&json!({
            "jsonrpc": "2.0",
            "id": 88,
            "method": "tools/call",
            "params": {
                "name": "evo_prepare",
                "arguments": {
                    "request_key": "cancel-release-id-reused",
                    "goal": "reused id 88 after cancel",
                    "capabilities": ["fs_read"]
                }
            }
        }))
        .await;
    let resp = tokio::time::timeout(Duration::from_secs(2), client.read_json())
        .await
        .expect("reused id after notifications/cancelled must receive a response");
    assert_eq!(resp["id"], json!(88));
    assert!(
        resp.get("error").is_none(),
        "notifications/cancelled must release in-flight id 88, got error: {resp}"
    );
    assert_eq!(resp["result"]["isError"], json!(false));
    assert_eq!(
        resp["result"]["structuredContent"]["run"]["id"],
        "run-reused-id-88"
    );
    assert_eq!(post_count.load(Ordering::SeqCst), 2);

    client.close().await;
    handle.await.unwrap().expect("clean shutdown");
    srv.abort();
}
