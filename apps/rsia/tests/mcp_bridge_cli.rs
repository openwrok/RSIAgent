//! Real-process CLI tests for `rsia mcp-bridge` startup checks, exit codes
//! 0 and 2..=7, zero token echo, zero data-directory access, and zero file
//! writes (plan2:MT-05, plan2:MT-06, plan2:MT-08, plan2:MT-15, plan2:MT-16,
//! plan2:RV-88).

use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use evo_bridge::scope::{RANDOM_SESSION_ID_DIAGNOSTIC, derive_session_id};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpListener;

const BRIDGE_AGENT_TOKEN: &str = "tok_cli_bridge_agent_secret_0123456789ab";
const HTTP_AGENT_TOKEN: &str = "tok_cli_http_agent_secret_0123456789abcd";
const WRONG_TOKEN: &str = "tok_cli_wrong_secret_value_0123456789abc";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("rsia-mcp-bridge-cli-{tag}-{pid}-{seq}"));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rsia_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rsia"))
}

fn write_token_file(dir: &Path, name: &str, content: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, content.as_bytes()).expect("write token file");
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod token file");
    let _ = mode;
    path
}

fn dir_snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut entries = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                entries.insert(path.clone(), fs::read(&path).expect("read file"));
            }
        }
    }
    entries
}

#[derive(Clone)]
struct HealthServerConfig {
    version: String,
    git_sha: String,
    schema_digests: BTreeMap<String, String>,
    memory_banks: Value,
}

impl HealthServerConfig {
    fn matching() -> Self {
        let id = evo_http::expected_health_identity();
        Self {
            version: id.version,
            git_sha: id.git_sha,
            schema_digests: id.schema_digests,
            memory_banks: Value::Null,
        }
    }
}

async fn spawn_health_server(cfg: HealthServerConfig) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = Router::new().route(
        "/v2/health",
        get(move |headers: HeaderMap| {
            let cfg = cfg.clone();
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let caller = if auth == format!("Bearer {BRIDGE_AGENT_TOKEN}") {
                    json!({
                        "actor": "claude-code",
                        "role": "agent",
                        "host_class": "claude-code",
                        "ingress": "mcp_bridge"
                    })
                } else if auth == format!("Bearer {HTTP_AGENT_TOKEN}") {
                    json!({
                        "actor": "http-agent",
                        "role": "agent",
                        "host_class": "claude-code",
                        "ingress": "http"
                    })
                } else {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error": {"code": "invalid_bearer_token"}})),
                    );
                };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "version": cfg.version,
                            "git_sha": cfg.git_sha,
                            "schema_digests": cfg.schema_digests,
                            "guarantee_tier": "default_local_single_tenant",
                            "capability_level": "tool_only",
                            "host_claims": "none (reference_host_structural_only)",
                            "bank_epoch_id": null,
                            "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                            "caller": caller,
                            "credential_isolation": "attribution_only",
                            "self_approval_prevented": false,
                            "credential_reachability": {"status": "unmeasured"},
                            "eval_arm_sha256": null,
                            "memory_banks": cfg.memory_banks,
                            "delivery_mismatch": null
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(|| async { Json(json!({"run": {"id": "run-cli-1"}, "skills": []})) }),
        )
        .route(
            "/v1/tools/feedback",
            post(|| async { Json(json!({"id": "fb-cli-1", "verification": "self_reported_unverified"})) }),
        )
        .route(
            "/v1/tools/propose",
            post(|| async { Json(json!({"id": "cand-cli-1", "state": "proposed"})) }),
        )
        .route(
            "/v1/tools/inspect",
            post(|| async { Json(json!({"id": "cand-cli-1", "kind": "candidate"})) }),
        );
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (endpoint, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_bridge_cli_covers_exit_codes_0_and_2_to_7_without_data_dir_or_writes() {
    let work_dir = TempDirGuard::new("workdir");
    let tok_dir = TempDirGuard::new("tokens");
    let valid_tok = write_token_file(tok_dir.path(), "bridge.tok", BRIDGE_AGENT_TOKEN, 0o600);
    let http_tok = write_token_file(tok_dir.path(), "http.tok", HTTP_AGENT_TOKEN, 0o600);
    let wrong_tok = write_token_file(tok_dir.path(), "wrong.tok", WRONG_TOKEN, 0o600);
    let bad_mode_tok = write_token_file(tok_dir.path(), "mode644.tok", BRIDGE_AGENT_TOKEN, 0o644);

    let (endpoint, handle) = spawn_health_server(HealthServerConfig::matching()).await;
    let before_work = dir_snapshot(work_dir.path());
    let before_tok = dir_snapshot(tok_dir.path());

    // Exit 0 (normal startup + stdin EOF) in empty cwd with no data directory (MT-16, MT-05),
    // random session ID emits `session_id_source=random` without leaking token bytes.
    let out_0 = Command::new(rsia_bin())
        .current_dir(work_dir.path())
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .args([
            "mcp-bridge",
            "--tool",
            "claude-code",
            "--endpoint",
            &endpoint,
            "--token-file",
            valid_tok.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsia mcp-bridge");
    assert_eq!(
        out_0.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_0.stderr)
    );
    let stderr_0 = String::from_utf8_lossy(&out_0.stderr);
    assert!(
        stderr_0.contains(RANDOM_SESSION_ID_DIAGNOSTIC),
        "expected random session diagnostic: {stderr_0}"
    );
    assert!(
        stderr_0.contains("project_scope=proj:"),
        "expected RV-84 project_scope stderr diagnostic when --scope omitted: {stderr_0}"
    );
    assert!(!stderr_0.contains(BRIDGE_AGENT_TOKEN));

    // With CLAUDE_CODE_SESSION_ID set: exit 0, no `session_id_source=random`, no derived session_id leaked.
    let expected_sid =
        derive_session_id(evo_bridge::mcp_config::Tool::ClaudeCode, "cli-host-session").unwrap();
    let out_0_env = Command::new(rsia_bin())
        .current_dir(work_dir.path())
        .env("CLAUDE_CODE_SESSION_ID", "cli-host-session")
        .args([
            "mcp-bridge",
            "--tool",
            "claude-code",
            "--endpoint",
            &endpoint,
            "--token-file",
            valid_tok.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsia mcp-bridge");
    assert_eq!(out_0_env.status.code(), Some(0));
    let stderr_env = String::from_utf8_lossy(&out_0_env.stderr);
    assert!(!stderr_env.contains(RANDOM_SESSION_ID_DIAGNOSTIC));
    assert!(!stderr_env.contains(expected_sid.as_str()));
    assert!(!stderr_env.contains(BRIDGE_AGENT_TOKEN));

    // Exit 2: missing --tool, unknown --tool, bad token permissions.
    // MT-06(7): capture process table before/after EVERY exit class (2..=7) to
    // prove zero new `rsia serve` processes are ever spawned by `rsia mcp-bridge`.
    for args in [
        vec![
            "mcp-bridge".into(),
            "--endpoint".into(),
            endpoint.clone(),
            "--token-file".into(),
            valid_tok.to_string_lossy().into_owned(),
        ],
        vec![
            "mcp-bridge".into(),
            "--tool".into(),
            "not-a-tool".into(),
            "--endpoint".into(),
            endpoint.clone(),
            "--token-file".into(),
            valid_tok.to_string_lossy().into_owned(),
        ],
        vec![
            "mcp-bridge".into(),
            "--tool".into(),
            "claude-code".into(),
            "--endpoint".into(),
            endpoint.clone(),
            "--token-file".into(),
            bad_mode_tok.to_string_lossy().into_owned(),
        ],
    ] {
        let before_serve_pids = snapshot_rsia_serve_pids();
        let out = Command::new(rsia_bin())
            .current_dir(work_dir.path())
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .expect("spawn exit 2 case");
        assert_eq!(out.status.code(), Some(2), "args {args:?} must exit 2");
        assert!(!String::from_utf8_lossy(&out.stderr).contains(BRIDGE_AGENT_TOKEN));
        assert_no_new_rsia_serve_pids(&before_serve_pids, "exit 2");
    }

    // Exit 3: unreachable loopback port.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let before_serve_pids = snapshot_rsia_serve_pids();
    let out_3 = Command::new(rsia_bin())
        .current_dir(work_dir.path())
        .args([
            "mcp-bridge",
            "--tool",
            "claude-code",
            "--endpoint",
            &format!("http://127.0.0.1:{closed_port}"),
            "--token-file",
            valid_tok.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn exit 3 case");
    assert_eq!(out_3.status.code(), Some(3));
    assert!(!String::from_utf8_lossy(&out_3.stderr).contains(BRIDGE_AGENT_TOKEN));
    assert_no_new_rsia_serve_pids(&before_serve_pids, "exit 3");

    // Exit 4: version mismatch on /v2/health.
    let mut bad_cfg = HealthServerConfig::matching();
    bad_cfg.version = "0.0.0-mismatch".into();
    let (ep_bad_ver, h_bad_ver) = spawn_health_server(bad_cfg).await;
    let before_serve_pids = snapshot_rsia_serve_pids();
    let out_4 = Command::new(rsia_bin())
        .current_dir(work_dir.path())
        .args([
            "mcp-bridge",
            "--tool",
            "claude-code",
            "--endpoint",
            &ep_bad_ver,
            "--token-file",
            valid_tok.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn exit 4 case");
    h_bad_ver.abort();
    assert_eq!(out_4.status.code(), Some(4));
    assert_no_new_rsia_serve_pids(&before_serve_pids, "exit 4");

    // Exit 5: localhost endpoint rejected BEFORE reading missing token file.
    let missing_tok = tok_dir.path().join("absent.tok");
    let before_serve_pids = snapshot_rsia_serve_pids();
    let out_5 = Command::new(rsia_bin())
        .current_dir(work_dir.path())
        .args([
            "mcp-bridge",
            "--tool",
            "claude-code",
            "--endpoint",
            "http://localhost:7788",
            "--token-file",
            missing_tok.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn exit 5 case");
    assert_eq!(out_5.status.code(), Some(5));
    assert_no_new_rsia_serve_pids(&before_serve_pids, "exit 5");

    // Exit 6: rejected bearer token and non-mcp_bridge ingress agent.
    for (tok_file, secret) in [(&wrong_tok, WRONG_TOKEN), (&http_tok, HTTP_AGENT_TOKEN)] {
        let before_serve_pids = snapshot_rsia_serve_pids();
        let out_6 = Command::new(rsia_bin())
            .current_dir(work_dir.path())
            .args([
                "mcp-bridge",
                "--tool",
                "claude-code",
                "--endpoint",
                &endpoint,
                "--token-file",
                tok_file.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("spawn exit 6 case");
        assert_eq!(out_6.status.code(), Some(6));
        assert!(!String::from_utf8_lossy(&out_6.stderr).contains(secret));
        assert_no_new_rsia_serve_pids(&before_serve_pids, "exit 6");
    }

    // Exit 7: --bank-id with memory_banks == null (pre-A-1) -> exit 7.
    let before_serve_pids = snapshot_rsia_serve_pids();
    let out_7 = Command::new(rsia_bin())
        .current_dir(work_dir.path())
        .args([
            "mcp-bridge",
            "--tool",
            "claude-code",
            "--endpoint",
            &endpoint,
            "--token-file",
            valid_tok.to_str().unwrap(),
            "--bank-id",
            "bank-alpha",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn exit 7 case");
    assert_eq!(out_7.status.code(), Some(7));
    assert_no_new_rsia_serve_pids(&before_serve_pids, "exit 7");

    // Zero files created or modified in work_dir or tok_dir (MT-05).
    assert_eq!(dir_snapshot(work_dir.path()), before_work);
    assert_eq!(dir_snapshot(tok_dir.path()), before_tok);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_bridge_cli_keeps_zero_data_dir_or_token_fds_open_and_rejects_token_flags() {
    let tok_dir = TempDirGuard::new("fds");
    let valid_tok = write_token_file(tok_dir.path(), "bridge.tok", BRIDGE_AGENT_TOKEN, 0o600);
    let (endpoint, handle) = spawn_health_server(HealthServerConfig::matching()).await;

    // 1. Static MT-08 check: help text exposes only `--token-file`, never a raw token value flag.
    let help = Command::new(rsia_bin())
        .args(["mcp-bridge", "--help"])
        .output()
        .expect("run mcp-bridge --help");
    assert_eq!(help.status.code(), Some(0));
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("--token-file"));
    for forbidden in [
        "--auth-token",
        "--bearer-token",
        "--host-token",
        "--admin-token",
    ] {
        assert!(
            !help_text.contains(forbidden),
            "unexpected token flag {forbidden} in help"
        );
    }

    let secret = "secret-cli-argv-must-never-echo-9876543210";
    for flag in ["--token", "--auth-token", "--bearer-token"] {
        let out = Command::new(rsia_bin())
            .args([
                "mcp-bridge",
                "--tool",
                "claude-code",
                "--endpoint",
                &endpoint,
                "--token-file",
                valid_tok.to_str().unwrap(),
                flag,
                secret,
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run rejected token flag");
        assert_eq!(out.status.code(), Some(2));
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(secret),
            "CLI echoed rejected secret for {flag}"
        );
    }

    // 2. While running (stdin held open), verify no open FD references `.rsia.lock`,
    //    `.sqlite3`, or the token file BOTH after startup AND after calling all four
    //    MCP tools (plan2:MT-05, plan2:MT-07).
    let before_tok = dir_snapshot(tok_dir.path());
    let mut child = Command::new(rsia_bin())
        .current_dir(tok_dir.path())
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .args([
            "mcp-bridge",
            "--tool",
            "claude-code",
            "--endpoint",
            &endpoint,
            "--token-file",
            valid_tok.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn live mcp-bridge");

    let assert_no_forbidden_fds = |pid: u32, stage: &str| {
        #[cfg(target_os = "linux")]
        {
            let fd_dir = format!("/proc/{pid}/fd");
            for entry in fs::read_dir(&fd_dir).expect("read /proc/<pid>/fd") {
                let entry = entry.expect("fd entry");
                if let Ok(target) = fs::read_link(entry.path()) {
                    let s = target.to_string_lossy();
                    assert!(
                        !s.contains(".rsia.lock"),
                        "{stage}: bridge held lock fd: {s}"
                    );
                    assert!(
                        !s.contains(".sqlite3"),
                        "{stage}: bridge held sqlite fd: {s}"
                    );
                    assert!(
                        !s.contains("bridge.tok"),
                        "{stage}: bridge kept token file open: {s}"
                    );
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            if let Ok(lsof) = Command::new("/usr/sbin/lsof")
                .args(["-Fn", "-p", &pid.to_string()])
                .output()
                && lsof.status.success()
            {
                let list = String::from_utf8_lossy(&lsof.stdout);
                for line in list.lines() {
                    assert!(
                        !line.contains(".rsia.lock"),
                        "{stage}: bridge held lock fd: {line}"
                    );
                    assert!(
                        !line.contains(".sqlite3"),
                        "{stage}: bridge held sqlite fd: {line}"
                    );
                    assert!(
                        !line.contains("bridge.tok"),
                        "{stage}: bridge kept token file open: {line}"
                    );
                }
            }
        }
    };

    // Give the bridge a moment to complete GET /v2/health and check FDs post-startup.
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    assert!(
        child.try_wait().unwrap().is_none(),
        "bridge should stay alive while stdin is open"
    );
    assert_no_forbidden_fds(child.id(), "post-startup");

    // Drive a real MCP handshake, verify `tools/list` equals in-process `evo_mcp`
    // byte-for-byte (plan2:MT-07), and invoke all 4 tools.
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    fn send_recv(
        stdin: &mut std::process::ChildStdin,
        reader: &mut BufReader<std::process::ChildStdout>,
        req: Value,
    ) -> Value {
        writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read stdout line");
        assert!(n > 0, "unexpected EOF from rsia mcp-bridge");
        serde_json::from_str(line.trim_end()).expect("valid JSON-RPC response")
    }

    let init_resp = send_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "cli-test", "version": "0.1.0"}
            }
        }),
    );
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "rsia");
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    let list_resp = send_recv(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }),
    );
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);
    assert_eq!(
        serde_json::to_vec(tools).unwrap(),
        serde_json::to_vec(&evo_mcp::tool_descriptors().unwrap()).unwrap()
    );

    for (id, name, args) in [
        (
            3,
            "evo_prepare",
            json!({"request_key": "k1", "goal": "g", "capabilities": []}),
        ),
        (
            4,
            "evo_feedback",
            json!({"request_key": "k2", "run_id": "run-cli-1", "outcome": "success", "details": "ok", "failure_class": "unknown"}),
        ),
        (
            5,
            "evo_propose",
            json!({"request_key": "k3", "run_id": "run-cli-1", "kind": "skill", "parent_snapshot": "snap", "hypothesis": "h", "applicability": "a", "counterexample": "c", "content": "x", "evidence_refs": [], "required_capabilities": [], "dependencies": []}),
        ),
        (
            6,
            "evo_inspect",
            json!({"kind": "candidate", "id": "cand-cli-1"}),
        ),
    ] {
        let resp = send_recv(
            &mut stdin,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {"name": name, "arguments": args}
            }),
        );
        assert_eq!(
            resp["result"]["isError"],
            json!(false),
            "tool {name} failed: {resp}"
        );
    }

    // Second FD check AFTER calling all 4 tools (plan2:MT-05).
    assert_no_forbidden_fds(child.id(), "post-four-tools");

    // Close stdin -> bridge exits 0 cleanly without creating/modifying any files.
    drop(stdin);
    let status = child.wait().expect("wait bridge exit");
    assert_eq!(status.code(), Some(0));
    assert_eq!(dir_snapshot(tok_dir.path()), before_tok);
    handle.abort();
}

/// Returns `true` when an argv command line launches the `rsia` binary in
/// `serve` mode (used by MT-06(7) to assert zero newly spawned `rsia serve`
/// processes across all 6 bridge startup failure exit codes).
fn is_rsia_serve_cmdline(args: &str) -> bool {
    let mut parts = args.split_whitespace();
    let Some(argv0) = parts.next() else {
        return false;
    };
    let basename = Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(argv0);
    if basename != "rsia" {
        return false;
    }
    matches!(parts.next(), Some("serve"))
}

fn snapshot_rsia_serve_pids() -> std::collections::BTreeSet<u32> {
    let mut pids = std::collections::BTreeSet::new();
    #[cfg(target_os = "linux")]
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if let Ok(raw) = fs::read(entry.path().join("cmdline")) {
                let joined = raw
                    .split(|b| *b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s))
                    .collect::<Vec<_>>()
                    .join(" ");
                if is_rsia_serve_cmdline(&joined) {
                    pids.insert(pid);
                }
            }
        }
        return pids;
    }
    let out = Command::new("ps")
        .args(["-axo", "pid=,args="])
        .stdin(Stdio::null())
        .output()
        .expect("ps process table snapshot for MT-06(7)");
    assert!(
        out.status.success(),
        "ps failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        let Some((pid_str, args)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        if let Ok(pid) = pid_str.trim().parse::<u32>()
            && is_rsia_serve_cmdline(args.trim())
        {
            pids.insert(pid);
        }
    }
    pids
}

fn assert_no_new_rsia_serve_pids(before: &std::collections::BTreeSet<u32>, label: &str) {
    let after = snapshot_rsia_serve_pids();
    let spawned: Vec<u32> = after.difference(before).copied().collect();
    assert!(
        spawned.is_empty(),
        "MT-06(7) ({label}): rsia mcp-bridge must never spawn rsia serve, found new PIDs: {spawned:?}"
    );
}

#[test]
fn mt06_item7_process_table_scanner_detects_rsia_serve_and_ignores_mcp_bridge() {
    assert!(is_rsia_serve_cmdline(
        "/workspace/target/debug/rsia serve --bind 127.0.0.1:0 --data /tmp/db"
    ));
    assert!(is_rsia_serve_cmdline("rsia serve --bind 127.0.0.1:7788"));
    assert!(!is_rsia_serve_cmdline(
        "/workspace/target/debug/rsia mcp-bridge --tool claude-code --endpoint http://127.0.0.1:7788"
    ));
    assert!(!is_rsia_serve_cmdline(
        "cargo test --test mcp_bridge_cli rsia serve"
    ));
    assert!(!is_rsia_serve_cmdline(""));
}
