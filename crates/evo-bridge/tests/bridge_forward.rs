//! Contract tests for `evo_bridge::bridge` MCP stdio tool forwarding,
//! v1 pass-through, v2 default-fill & `notices` stripping, cancellation, and
//! `serve_unreachable` handling (plan2:MT-05, plan2:MT-07, plan2:MT-09,
//! plan2:AM-54, plan2:D-106, plan2:RV-88).

#[allow(dead_code)]
mod support;

use axum::body::Bytes;
use axum::http::StatusCode;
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
