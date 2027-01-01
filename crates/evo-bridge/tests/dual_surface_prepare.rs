//! Real-process end-to-end tests for dual-surface multi-identity `rsia serve`
//! bootstrap, 4-identity unregistered prepare field verification, single-identity
//! baseline compatibility, and real `rsia mcp-bridge` -> `rsia serve` MT-07
//! verification (plan2:D-59, plan2:MT-07, plan2:MT-10, plan2:MT-20, plan2:MT-21).

#![cfg(unix)]

#[allow(dead_code)]
mod support;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use support::schema_check::repo_root;
use tempfile::TempDir;

const TOK_HCA_HTTP: &str = "tok_e2e_hca_http_secret_0123456789abcdef";
const TOK_HCA_MCP: &str = "tok_e2e_hca_mcp_secret_0123456789abcdef0";
const TOK_HCB_HTTP: &str = "tok_e2e_hcb_http_secret_0123456789abcdef";
const TOK_HCB_MCP: &str = "tok_e2e_hcb_mcp_secret_0123456789abcdef0";
const TOK_CLAUDE_MCP: &str = "tok_e2e_claude_mcp_secret_0123456789abcd";
const TOK_SINGLE_HTTP: &str = "tok_e2e_single_http_secret_0123456789abc";
const TOK_ADMIN: &str = "tok_e2e_admin_secret_0123456789abcdef012";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn rsia_binary() -> PathBuf {
    let bin = repo_root().join("target/debug/rsia");
    assert!(
        bin.is_file(),
        "missing built binary at {}; run `cargo build --locked -p rsia` first",
        bin.display()
    );
    bin
}

fn free_loopback_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.local_addr().unwrap().to_string()
}

fn write_0600(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn sqlite_query_json(db_path: &Path, sql: &str) -> Value {
    let script = r#"
import json, sqlite3, sys
conn = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
rows = conn.execute(sys.argv[2]).fetchall()
conn.close()
print(json.dumps(rows))
"#;
    let out = Command::new("python3")
        .args(["-c", script, db_path.to_str().unwrap(), sql])
        .output()
        .expect("run python3 sqlite3 query");
    assert!(
        out.status.success(),
        "sqlite3 query failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse sqlite3 json")
}

async fn wait_healthz(bind: &str) {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(resp) = client.get(format!("http://{bind}/healthz")).send().await
            && resp.status().is_success()
        {
            return;
        }
        assert!(Instant::now() < deadline, "rsia serve failed healthz");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn run_mcp_session_tools_list_and_optional_prepare(
    mut child: Child,
    call_prepare: bool,
) -> (Value, Option<Value>) {
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let mut send = |msg: &Value| {
        writeln!(stdin, "{}", serde_json::to_string(msg).unwrap()).unwrap();
        stdin.flush().unwrap();
    };
    let mut recv = || -> Value {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read MCP line");
        assert!(n > 0, "unexpected EOF on MCP stdout");
        serde_json::from_str(&line).expect("parse MCP JSON-RPC response")
    };

    send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "mt07-test", "version": "1.0.0"}
        }
    }));
    let init = recv();
    assert!(init.get("result").is_some(), "init failed: {init}");
    send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));
    let list_resp = recv();
    assert!(
        list_resp.get("result").is_some(),
        "tools/list failed: {list_resp}"
    );

    let prepare_resp = if call_prepare {
        send(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "evo_prepare",
                "arguments": {
                    "request_key": "mt07-real-bridge-prepare",
                    "goal": "verify MCP ToolSource over real rsia serve",
                    "capabilities": ["fs_read"]
                }
            }
        }));
        Some(recv())
    } else {
        None
    };

    drop(stdin);
    let status = child.wait().expect("wait MCP child");
    assert!(status.success(), "MCP child exited with {status}");
    (list_resp["result"].clone(), prepare_resp)
}

#[tokio::test]
async fn mt20_and_mt07_real_serve_dual_gateway_four_identities_bridge_parity_and_single_identity_baseline()
 {
    let dir = TempDir::new().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

    // --- Part A: Multi-identity real rsia serve with 2 host classes x 2 ingresses + claude-code ---
    let data_dir = dir.path().join("multi-data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let tok_dir = dir.path().join("tokens");
    let f_hca_http = tok_dir.join("hca-http.tok");
    let f_hca_mcp = tok_dir.join("hca-mcp.tok");
    let f_hcb_http = tok_dir.join("hcb-http.tok");
    let f_hcb_mcp = tok_dir.join("hcb-mcp.tok");
    let f_claude_mcp = tok_dir.join("claude-mcp.tok");
    write_0600(&f_hca_http, TOK_HCA_HTTP.as_bytes());
    write_0600(&f_hca_mcp, TOK_HCA_MCP.as_bytes());
    write_0600(&f_hcb_http, TOK_HCB_HTTP.as_bytes());
    write_0600(&f_hcb_mcp, TOK_HCB_MCP.as_bytes());
    write_0600(&f_claude_mcp, TOK_CLAUDE_MCP.as_bytes());

    let id_file = dir.path().join("identities.json");
    write_0600(
        &id_file,
        serde_json::to_string(&json!({
            "schema": "rsia.identities.v1",
            "namespace": "mt20-ns",
            "identities": [
                {"role": "agent", "actor": "hca-http", "host_class": "hc-a", "ingress": "http", "token_file": f_hca_http.to_str().unwrap()},
                {"role": "agent", "actor": "hca-mcp", "host_class": "hc-a", "ingress": "mcp_bridge", "token_file": f_hca_mcp.to_str().unwrap()},
                {"role": "agent", "actor": "hcb-http", "host_class": "hc-b", "ingress": "http", "token_file": f_hcb_http.to_str().unwrap()},
                {"role": "agent", "actor": "hcb-mcp", "host_class": "hc-b", "ingress": "mcp_bridge", "token_file": f_hcb_mcp.to_str().unwrap()},
                {"role": "agent", "actor": "claude-mcp", "host_class": "claude-code", "ingress": "mcp_bridge", "token_file": f_claude_mcp.to_str().unwrap()},
            ]
        }))
        .unwrap()
        .as_bytes(),
    );

    let bind = free_loopback_addr();
    let serve = ChildGuard(
        Command::new(rsia_binary())
            .args([
                "serve",
                "--bind",
                &bind,
                "--data",
                db_path.to_str().unwrap(),
                "--namespace",
                "mt20-ns",
            ])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RSIA_AGENT_IDENTITIES_FILE", &id_file)
            .env("RSIA_ADMIN_TOKEN", TOK_ADMIN)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn multi-identity rsia serve"),
    );
    wait_healthz(&bind).await;

    // 1. Both HTTP and MCP gateway surfaces are registered on multi-identity bootstrap.
    let surface_rows = sqlite_query_json(
        &db_path,
        "SELECT id FROM objects WHERE kind='artifact' AND json_extract(body,'$.schema_version')='rsia.host_surface_record.v2' ORDER BY id",
    );
    assert_eq!(
        surface_rows,
        json!([
            ["rsia-http-structural-surface-v3"],
            ["rsia-mcp-structural-surface-v3"]
        ])
    );

    // 2. All 4 (hc-a/hc-b x http/mcp_bridge) prepare cleanly with exact unregistered fields.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let expected_mandatory = sha256_hex(b"reference-host-mandatory-context-v1");
    let expected_mcp_source =
        serde_json::to_value(evo_mcp_schema::v1_tool_source().unwrap()).unwrap();

    for (tok, key, profile, host_id, surface_id, domain) in [
        (
            TOK_HCA_HTTP,
            "k-hca-http",
            "default:hc-a:http",
            "rsia-http-structural-gateway",
            "rsia-http-structural-surface-v3",
            "http_protocol",
        ),
        (
            TOK_HCA_MCP,
            "k-hca-mcp",
            "default:hc-a:mcp_bridge",
            "rsia-mcp-structural-gateway",
            "rsia-mcp-structural-surface-v3",
            "mcp_protocol",
        ),
        (
            TOK_HCB_HTTP,
            "k-hcb-http",
            "default:hc-b:http",
            "rsia-http-structural-gateway",
            "rsia-http-structural-surface-v3",
            "http_protocol",
        ),
        (
            TOK_HCB_MCP,
            "k-hcb-mcp",
            "default:hc-b:mcp_bridge",
            "rsia-mcp-structural-gateway",
            "rsia-mcp-structural-surface-v3",
            "mcp_protocol",
        ),
    ] {
        let resp = client
            .post(format!("http://{bind}/v1/tools/prepare"))
            .bearer_auth(tok)
            .json(&json!({
                "request_key": key,
                "goal": "mt20 unregistered field check",
                "capabilities": ["fs_read"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["skills"], json!([]));
        let snapshot_id = body["run"]["snapshot_id"].as_str().unwrap();
        let snap_rows = sqlite_query_json(
            &db_path,
            &format!("SELECT body FROM objects WHERE kind='artifact' AND id='{snapshot_id}'"),
        );
        let snap: Value = serde_json::from_str(snap_rows[0][0].as_str().unwrap()).unwrap();
        assert_eq!(snap["profile_id"], profile);
        assert_eq!(snap["host_surface_id"], surface_id);
        assert_eq!(
            snap["system_snapshot"]["schema_version"],
            "rsia.system_snapshot.v3"
        );
        assert_eq!(snap["system_snapshot"]["profile_id"], profile);
        assert_eq!(snap["system_snapshot"]["host_id"], host_id);
        assert_eq!(snap["system_snapshot"]["host_version"], "1.0.0");
        assert_eq!(snap["system_snapshot"]["model_id"], "disabled");
        assert_eq!(
            snap["system_snapshot"]["mandatory_context_digest"],
            expected_mandatory
        );
        assert_eq!(snap["system_snapshot"]["tool_source"]["domain"], domain);
        if domain == "mcp_protocol" {
            assert_eq!(snap["system_snapshot"]["tool_source"], expected_mcp_source);
        }
        assert_eq!(
            snap["host_capabilities"],
            json!({"available": ["fs_read"], "granted": ["fs_read"]})
        );
        assert_eq!(snap["evolution_enabled"], true);
        assert_eq!(snap["capability_level"], "tool_only");
    }

    // 3. MT-07 second half: real `rsia mcp-bridge` connected to real multi-identity `rsia serve`.
    let bridge_child = Command::new(rsia_binary())
        .args([
            "mcp-bridge",
            "--tool",
            "claude-code",
            "--endpoint",
            &format!("http://{bind}"),
            "--token-file",
            f_claude_mcp.to_str().unwrap(),
        ])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn rsia mcp-bridge");
    let (bridge_tools_list, bridge_prep_opt) =
        run_mcp_session_tools_list_and_optional_prepare(bridge_child, true);
    let bridge_prep = bridge_prep_opt.unwrap();
    let structured = &bridge_prep["result"]["structuredContent"];
    assert!(
        bridge_prep["result"]["isError"] != json!(true),
        "bridge evo_prepare failed: {bridge_prep}"
    );
    let bridge_snap_id = structured["run"]["snapshot_id"].as_str().unwrap();
    let bridge_snap_rows = sqlite_query_json(
        &db_path,
        &format!("SELECT body FROM objects WHERE kind='artifact' AND id='{bridge_snap_id}'"),
    );
    let bridge_snap: Value =
        serde_json::from_str(bridge_snap_rows[0][0].as_str().unwrap()).unwrap();
    assert_eq!(bridge_snap["profile_id"], "default:claude-code:mcp_bridge");
    assert_eq!(
        bridge_snap["system_snapshot"]["tool_source"],
        expected_mcp_source
    );
    assert_eq!(
        bridge_snap["system_snapshot"]["host_id"],
        "rsia-mcp-structural-gateway"
    );
    assert_eq!(
        bridge_snap["host_surface_id"],
        "rsia-mcp-structural-surface-v3"
    );
    assert!(
        structured["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "MT-07: unregistered claude-code over mcp-bridge must carry uncertified_host: {structured}"
    );
    assert!(
        !structured.to_string().contains("uncertified-"),
        "MT-07: uncertified- host prefix must never appear in response"
    );

    // Zero occurrences of `uncertified-` across all persisted objects in SQLite.
    let uncertified_hits = sqlite_query_json(
        &db_path,
        "SELECT COUNT(*) FROM objects WHERE instr(body, 'uncertified-') > 0",
    );
    assert_eq!(uncertified_hits[0][0], json!(0));

    drop(serve);

    // 4. Compare `tools/list` byte-for-byte with in-process `rsia mcp`.
    let inproc_dir = dir.path().join("inproc-mcp");
    fs::create_dir_all(&inproc_dir).unwrap();
    fs::set_permissions(&inproc_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let inproc_db = inproc_dir.join("rsia.sqlite3");
    let inproc_child = Command::new(rsia_binary())
        .args([
            "mcp",
            "--data",
            inproc_db.to_str().unwrap(),
            "--namespace",
            "mt07-inproc",
            "--actor",
            "stdio-agent",
        ])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn in-process rsia mcp");
    let (inproc_tools_list, _) =
        run_mcp_session_tools_list_and_optional_prepare(inproc_child, false);
    assert_eq!(
        serde_json::to_vec(&bridge_tools_list).unwrap(),
        serde_json::to_vec(&inproc_tools_list).unwrap(),
        "bridge tools/list must match in-process rsia mcp byte-for-byte"
    );

    // --- Part B: Single-identity baseline stays unchanged (HTTP gateway only, 9-key v1 Run) ---
    let single_dir = dir.path().join("single-data");
    fs::create_dir_all(&single_dir).unwrap();
    fs::set_permissions(&single_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let single_db = single_dir.join("rsia.sqlite3");
    let single_bind = free_loopback_addr();
    let single_serve = ChildGuard(
        Command::new(rsia_binary())
            .args([
                "serve",
                "--bind",
                &single_bind,
                "--data",
                single_db.to_str().unwrap(),
                "--namespace",
                "single-ns",
            ])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("RSIA_HTTP_TOKEN", TOK_SINGLE_HTTP)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn single-identity rsia serve"),
    );
    wait_healthz(&single_bind).await;

    let single_surfaces = sqlite_query_json(
        &single_db,
        "SELECT id FROM objects WHERE kind='artifact' AND json_extract(body,'$.schema_version')='rsia.host_surface_record.v2' ORDER BY id",
    );
    assert_eq!(
        single_surfaces,
        json!([["rsia-http-structural-surface-v3"]])
    );

    let resp = client
        .post(format!("http://{single_bind}/v1/tools/prepare"))
        .bearer_auth(TOK_SINGLE_HTTP)
        .json(&json!({
            "request_key": "single-baseline-key",
            "goal": "single identity v1 run shape check",
            "capabilities": ["fs_read"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert!(
        !body["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "single-identity baseline must not add uncertified_host: {body}"
    );
    let run_obj = body["run"].as_object().unwrap();
    let mut keys: Vec<&str> = run_obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "capabilities",
            "created_at",
            "goal",
            "id",
            "improver_version",
            "owner",
            "snapshot_id",
            "source",
            "status"
        ]
    );
    let single_snap_id = body["run"]["snapshot_id"].as_str().unwrap();
    let single_snap_rows = sqlite_query_json(
        &single_db,
        &format!("SELECT body FROM objects WHERE kind='artifact' AND id='{single_snap_id}'"),
    );
    let single_snap: Value =
        serde_json::from_str(single_snap_rows[0][0].as_str().unwrap()).unwrap();
    assert_eq!(single_snap["profile_id"], "default");
    assert_eq!(
        single_snap["host_surface_id"],
        "rsia-http-structural-surface-v3"
    );
    assert_eq!(
        single_snap["system_snapshot"]["host_id"],
        "rsia-http-structural-gateway"
    );

    drop(single_serve);
}
