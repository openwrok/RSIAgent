//! End-to-end subprocess tests driving the real `rsia` binary (plus real Node
//! execution of `adapters/opencode/plugin.mjs` and `adapters/pi/extension.mjs`)
//! against a local loopback axum mock `rsia serve` across all five required
//! host tools (`claude-code`, `codex`, `antigravity`, `opencode`, `pi`)
//! (plan2:P2-8, plan2:AM-24, plan2:D-96, plan2:D-97, plan2:D-115,
//! plan2:A2-12, plan2:A2-27, plan2:A2-29).

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use evo_bridge::capture::attestation_digest;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct LocalTempDir(PathBuf);

impl LocalTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rsia-host-adapters-e2e-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test tempdir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for LocalTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const AGENT_TOKEN: &str = "tok_e2e_agent_0123456789abcdef0123456789";
const HOST_TOKEN: &str = "tok_e2e_host_0123456789abcdef0123456789a";

#[derive(Default)]
struct MockServeState {
    prepares: Vec<Value>,
    ingests: Vec<Value>,
    promotes: Vec<Value>,
    traces: Vec<Value>,
}

async fn spawn_mock_serve() -> (String, Arc<Mutex<MockServeState>>) {
    let state = Arc::new(Mutex::new(MockServeState::default()));
    let s_prep = state.clone();
    let s_ing = state.clone();
    let s_prom = state.clone();
    let s_trace = state.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let (role, ingress) = if auth == format!("Bearer {AGENT_TOKEN}") {
                    ("agent", Some("mcp_bridge"))
                } else if auth == format!("Bearer {HOST_TOKEN}") {
                    ("host", None)
                } else {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error":{"code":"invalid_bearer_token"}})),
                    );
                };
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": { "role": role, "ingress": ingress },
                        "memory_banks": [{
                            "bank_id": "bank_e2e",
                            "bank_epoch_id": "epoch_e2e",
                            "state": "active"
                        }]
                    })),
                )
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |Json(body): Json<Value>| {
                let st = s_prep.clone();
                async move {
                    let mut guard = st.lock().unwrap();
                    let idx = guard.prepares.len() + 1;
                    guard.prepares.push(body);
                    let run_id = format!("run_e2e_{idx}");
                    let mem_inner = "\nfix: run cargo test --lib\n";
                    let digest = sha256_hex(mem_inner.as_bytes());
                    let mem_text = format!(
                        "<rsia_memory_context watermark=\"rsia-derived:{digest}\">{mem_inner}</rsia_memory_context>"
                    );
                    (
                        StatusCode::OK,
                        Json(json!({
                            "run": { "id": run_id },
                            "skills": [],
                            "memory_context": {
                                "receipt_id": format!("rcpt_e2e_{idx}"),
                                "text": mem_text
                            }
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |Json(body): Json<Value>| {
                let st = s_ing.clone();
                async move {
                    st.lock().unwrap().ingests.push(body);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": "committed",
                            "records": [{
                                "record_id": "mrec_fix_1",
                                "state": "active",
                                "content_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            }]
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/memory/promote_scope",
            post(move |Json(body): Json<Value>| {
                let st = s_prom.clone();
                async move {
                    st.lock().unwrap().promotes.push(body);
                    (StatusCode::OK, Json(json!({ "status": "committed" })))
                }
            }),
        )
        .route(
            "/v1/host/trace",
            post(move |Json(body): Json<Value>| {
                let st = s_trace.clone();
                async move {
                    st.lock().unwrap().traces.push(body);
                    (StatusCode::OK, Json(json!({ "status": "recorded" })))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (endpoint, state)
}

fn sha256_hex(bytes: &[u8]) -> String {
    attestation_digest(bytes)
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn adapters_dir() -> PathBuf {
    repo_root().join("crates/evo-bridge/adapters")
}

fn write_mode_0600(path: &Path, bytes: &[u8]) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn run_rsia(subcmd: &str, args: &[&str], stdin_bytes: &[u8], cwd: &Path) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .current_dir(cwd)
        .arg(subcmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rsia");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    let out = child.wait_with_output().expect("wait rsia");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn age_all_files_back_40_min(dir: &Path) {
    // Use standard touch -t via Python os.utime so tests need zero extra crates.
    let script = r#"
import os, sys, time
root = sys.argv[1]
past = time.time() - 40 * 60
for name in os.listdir(root):
    p = os.path.join(root, name)
    if os.path.isfile(p):
        os.utime(p, (past, past))
"#;
    let status = Command::new("python3")
        .args(["-c", script, dir.to_str().unwrap()])
        .status()
        .expect("age state files");
    assert!(status.success(), "aging state files failed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_code_samples_and_full_fix_session_capture_and_trusted_trace_end_to_end() {
    let (endpoint, state) = spawn_mock_serve().await;
    let tmp = LocalTempDir::new("cc");
    let work = tmp.path();
    let state_dir = work.join("state");
    let agent_tok = work.join("agent.tok");
    let host_tok = work.join("host.tok");
    write_mode_0600(&agent_tok, AGENT_TOKEN.as_bytes());
    write_mode_0600(&host_tok, HOST_TOKEN.as_bytes());

    let scope = "proj:00000000000000000000000000000001";
    let ad = adapters_dir();

    // 1. Recall on UserPromptSubmit sample -> obtains run_id and wrapped additionalContext.
    let recall_in = fs::read(ad.join("claude-code/samples/user-prompt-submit.json")).unwrap();
    let (rc, stdout, stderr) = run_rsia(
        "recall",
        &[
            "--tool",
            "claude-code",
            "--part",
            "all",
            "--endpoint",
            &endpoint,
            "--token-file",
            agent_tok.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--scope",
            scope,
        ],
        &recall_in,
        work,
    );
    assert_eq!(rc, 0, "stderr={stderr}");
    let out_val: Value = serde_json::from_str(&stdout).expect("claude-code JSON recall output");
    assert_eq!(
        out_val["hookSpecificOutput"]["hookEventName"],
        json!("UserPromptSubmit")
    );
    assert!(
        out_val["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("<rsia_memory_context")
    );

    // 2. Capture lifecycle using adapter samples: start -> fail Bash -> Edit -> ok Bash -> flush -> end.
    for (phase, sample) in [
        ("start", "claude-code/samples/session-start-startup.json"),
        (
            "event",
            "claude-code/samples/post-tool-use-failure-bash.json",
        ),
        ("event", "claude-code/samples/post-tool-use-edit.json"),
        ("event", "claude-code/samples/post-tool-use-bash-ok.json"),
        ("flush", "claude-code/samples/stop.json"),
        ("end", "claude-code/samples/session-end.json"),
    ] {
        let bytes = fs::read(ad.join(sample)).unwrap();
        let args = [
            "--tool",
            "claude-code",
            "--phase",
            phase,
            "--endpoint",
            endpoint.as_str(),
            "--host-token-file",
            host_tok.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--scope",
            scope,
            "--no-diff",
        ];
        let (code, out, err) = run_rsia("capture", &args, &bytes, work);
        assert_eq!(code, 0, "phase={phase} sample={sample} stderr={err}");
        assert!(out.is_empty(), "claude-code capture stdout must be empty");
        assert!(err.is_empty(), "unexpected stderr for {sample}: {err}");
    }

    let guard = state.lock().unwrap();
    assert_eq!(guard.ingests.len(), 1);
    assert_eq!(guard.promotes.len(), 1);
    assert_eq!(guard.traces.len(), 1);
    assert_eq!(
        guard.traces[0]["record"]["parent_family"],
        json!("rsia-capture-sessions")
    );
    assert!(
        guard.traces[0]["record"]["id"]
            .as_str()
            .unwrap()
            .starts_with("strace-")
    );
    assert_eq!(guard.traces[0]["trace"]["outcome"], json!("success"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_antigravity_and_opencode_end_to_end_recall_and_legacy_sweep_capture() {
    let (endpoint, state) = spawn_mock_serve().await;
    let tmp = LocalTempDir::new("cc");
    let work = tmp.path();
    let state_dir = work.join("state");
    let agent_tok = work.join("agent.tok");
    let host_tok = work.join("host.tok");
    write_mode_0600(&agent_tok, AGENT_TOKEN.as_bytes());
    write_mode_0600(&host_tok, HOST_TOKEN.as_bytes());
    let scope = "proj:00000000000000000000000000000002";
    let ad = adapters_dir();

    // --- A. Codex: recall + fail exec + apply_patch + ok exec + Stop + 30m legacy sweep on next start ---
    {
        let recall_in = fs::read(ad.join("codex/samples/user-prompt-submit.json")).unwrap();
        let (rc, stdout, stderr) = run_rsia(
            "recall",
            &[
                "--tool",
                "codex",
                "--part",
                "all",
                "--endpoint",
                &endpoint,
                "--token-file",
                agent_tok.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--scope",
                scope,
            ],
            &recall_in,
            work,
        );
        assert_eq!(rc, 0, "codex recall stderr={stderr}");
        let v: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            v["hookSpecificOutput"]["hookEventName"],
            json!("UserPromptSubmit")
        );

        for (phase, sample) in [
            ("start", "codex/samples/session-start-startup.json"),
            ("event", "codex/samples/post-tool-use-bash-error.json"),
            ("event", "codex/samples/post-tool-use-apply-patch.json"),
            ("event", "codex/samples/post-tool-use-bash-ok.json"),
            ("flush", "codex/samples/stop.json"),
        ] {
            let bytes = fs::read(ad.join(sample)).unwrap();
            let (c, _o, err) = run_rsia(
                "capture",
                &[
                    "--tool",
                    "codex",
                    "--phase",
                    phase,
                    "--endpoint",
                    &endpoint,
                    "--host-token-file",
                    host_tok.to_str().unwrap(),
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--scope",
                    scope,
                    "--no-diff",
                ],
                &bytes,
                work,
            );
            assert_eq!(c, 0, "codex {phase} stderr={err}");
            assert!(err.is_empty(), "codex {phase} unexpected stderr: {err}");
        }

        // Age codex state files >30 min and start a second session to trigger legacy sweep!
        age_all_files_back_40_min(&state_dir.join("codex"));
        let sess2_start = br#"{"session_id":"codex-sample-session-002","hook_event_name":"SessionStart","source":"startup","cwd":"/tmp/sample-repo"}"#;
        let (c, _o, err) = run_rsia(
            "capture",
            &[
                "--tool",
                "codex",
                "--phase",
                "start",
                "--endpoint",
                &endpoint,
                "--host-token-file",
                host_tok.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--scope",
                scope,
                "--no-diff",
            ],
            sess2_start,
            work,
        );
        assert_eq!(c, 0, "codex legacy sweep stderr={err}");
        let guard = state.lock().unwrap();
        assert_eq!(
            guard.ingests.len(),
            1,
            "codex legacy sweep must commit ingest"
        );
        assert_eq!(
            guard.traces.len(),
            1,
            "codex legacy sweep must submit trusted trace"
        );
    }

    // --- B. Antigravity: PreInvocation + SessionStart + PostToolUse (err/edit/ok) + Stop (`decision: allow`) + legacy sweep ---
    {
        let recall_in =
            fs::read(ad.join("antigravity/samples/pre-invocation-turn-start.json")).unwrap();
        let (rc, stdout, stderr) = run_rsia(
            "recall",
            &[
                "--tool",
                "antigravity",
                "--part",
                "all",
                "--endpoint",
                &endpoint,
                "--token-file",
                agent_tok.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--scope",
                scope,
            ],
            &recall_in,
            work,
        );
        assert_eq!(rc, 0, "antigravity recall stderr={stderr}");
        let v: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(v["terminationBehavior"], json!(""));
        assert!(
            v["injectSteps"][0]["systemMessage"]["systemMessage"]
                .as_str()
                .unwrap()
                .contains("<rsia_memory_context")
        );

        for (phase, sample, expect_decision) in [
            ("start", "antigravity/samples/session-start.json", false),
            (
                "event",
                "antigravity/samples/post-tool-use-command-error.json",
                false,
            ),
            (
                "event",
                "antigravity/samples/post-tool-use-edit.json",
                false,
            ),
            (
                "event",
                "antigravity/samples/post-tool-use-command-ok.json",
                false,
            ),
            ("flush", "antigravity/samples/stop.json", true),
        ] {
            let bytes = fs::read(ad.join(sample)).unwrap();
            let (c, out, err) = run_rsia(
                "capture",
                &[
                    "--tool",
                    "antigravity",
                    "--phase",
                    phase,
                    "--endpoint",
                    &endpoint,
                    "--host-token-file",
                    host_tok.to_str().unwrap(),
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--scope",
                    scope,
                    "--no-diff",
                ],
                &bytes,
                work,
            );
            assert_eq!(c, 0, "antigravity {phase} stderr={err}");
            assert!(
                err.is_empty(),
                "antigravity {phase} unexpected stderr: {err}"
            );
            let parsed_out: Value = serde_json::from_str(&out).unwrap_or_else(|e| {
                panic!("antigravity {phase} stdout must be JSON ({out:?}): {e}")
            });
            if expect_decision {
                assert_eq!(
                    parsed_out["decision"],
                    json!("allow"),
                    "Antigravity Stop hook must emit decision field (plan2:D-96, plan2:D-115)"
                );
            } else {
                assert_eq!(parsed_out, json!({}));
            }
        }

        age_all_files_back_40_min(&state_dir.join("antigravity"));
        let sess2_start = br#"{"conversationId":"agy-sample-conv-002","workspacePaths":["/tmp/sample-repo"],"hookEventName":"SessionStart","cwd":"/tmp/sample-repo"}"#;
        let (c, _o, err) = run_rsia(
            "capture",
            &[
                "--tool",
                "antigravity",
                "--phase",
                "start",
                "--endpoint",
                &endpoint,
                "--host-token-file",
                host_tok.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--scope",
                scope,
                "--no-diff",
            ],
            sess2_start,
            work,
        );
        assert_eq!(c, 0, "antigravity legacy sweep stderr={err}");
        let guard = state.lock().unwrap();
        assert_eq!(
            guard.ingests.len(),
            2,
            "antigravity legacy sweep must commit ingest"
        );
        assert_eq!(
            guard.traces.len(),
            2,
            "antigravity legacy sweep must submit trusted trace"
        );
    }

    // --- C. OpenCode V1 plugin.mjs driving real rsia binary + legacy sweep ---
    if Command::new("node").arg("--version").output().is_ok() {
        let driver = r#"
import assert from "node:assert/strict";
const { createRsiaOpenCodePlugin } = await import(process.argv[2]);

const hooks = createRsiaOpenCodePlugin(
  { worktree: process.argv[3] },
  {
    rsiaBin: process.argv[4],
    endpoint: process.argv[5],
    agentTokenFile: process.argv[6],
    hostTokenFile: process.argv[7],
    stateDir: process.argv[8],
    scopes: [process.argv[9]],
  },
);

await hooks["chat.message"](
  { sessionID: "oc-e2e-1", model: { providerID: "p", modelID: "model-fixture-v1" } },
  { parts: [{ type: "text", text: "Fix the failing unit test" }] },
);
const systemArr = ["Base prompt"];
const out = { system: systemArr };
await hooks["experimental.chat.system.transform"]({ sessionID: "oc-e2e-1" }, out);
assert.strictEqual(out.system, systemArr, "in-place mutation required");
assert.equal(out.system.length, 2);
assert.ok(out.system[1].includes("<rsia_memory_context"));
// Second model call in the same turn reuses cached context without re-running recall.
const out2 = { system: ["Base prompt 2"] };
await hooks["experimental.chat.system.transform"]({ sessionID: "oc-e2e-1" }, out2);
assert.equal(out2.system.length, 2);
assert.equal(out2.system[1], out.system[1]);
// Missing sessionID must not inherit oc-e2e-1's cached recall.
const outMissing = { system: ["Base missing"] };
await hooks["experimental.chat.system.transform"]({}, outMissing);
assert.deepEqual(outMissing.system, ["Base missing"]);

await hooks["tool.execute.after"](
  { tool: "bash", sessionID: "oc-e2e-1", callID: "oc-c1", args: { command: "cargo test" } },
  { title: "test", output: "failed", metadata: { exit: 101 } },
);
await hooks["tool.execute.after"](
  { tool: "edit", sessionID: "oc-e2e-1", callID: "oc-c2", args: { filePath: "/tmp/sample-repo/src/lib.rs" } },
  { title: "edit", output: "ok", metadata: {} },
);
await hooks["tool.execute.after"](
  { tool: "bash", sessionID: "oc-e2e-1", callID: "oc-c3", args: { command: "cargo test" } },
  { title: "test", output: "ok", metadata: { exit: 0 } },
);
await hooks.event({ event: { type: "session.idle", properties: { sessionID: "oc-e2e-1" } } });
"#;
        let plugin_url = format!("file://{}", ad.join("opencode/plugin.mjs").display());
        let driver_path = work.join("run_opencode_e2e.mjs");
        fs::write(&driver_path, driver).unwrap();
        let out = Command::new("node")
            .arg(&driver_path)
            .arg(&plugin_url)
            .arg(work)
            .arg(env!("CARGO_BIN_EXE_rsia"))
            .arg(&endpoint)
            .arg(&agent_tok)
            .arg(&host_tok)
            .arg(&state_dir)
            .arg(scope)
            .output()
            .expect("run opencode plugin e2e");
        assert!(
            out.status.success(),
            "opencode plugin e2e failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        age_all_files_back_40_min(&state_dir.join("opencode"));
        let sess2_start =
            br#"{"sessionID":"oc-e2e-2","cwd":"/tmp/sample-repo","event":"session_start"}"#;
        let (c, _o, err) = run_rsia(
            "capture",
            &[
                "--tool",
                "opencode",
                "--phase",
                "start",
                "--endpoint",
                &endpoint,
                "--host-token-file",
                host_tok.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--scope",
                scope,
                "--no-diff",
            ],
            sess2_start,
            work,
        );
        assert_eq!(c, 0, "opencode legacy sweep stderr={err}");
        let guard = state.lock().unwrap();
        assert_eq!(
            guard.ingests.len(),
            3,
            "opencode legacy sweep must commit ingest"
        );
        assert_eq!(
            guard.traces.len(),
            3,
            "opencode legacy sweep must submit trusted trace"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pi_extension_and_native_capture_threshold_and_shutdown_end_to_end() {
    let (endpoint, state) = spawn_mock_serve().await;
    let tmp = LocalTempDir::new("cc");
    let work = tmp.path();
    let state_dir = work.join("state");
    let agent_tok = work.join("agent.tok");
    let host_tok = work.join("host.tok");
    write_mode_0600(&agent_tok, AGENT_TOKEN.as_bytes());
    write_mode_0600(&host_tok, HOST_TOKEN.as_bytes());
    let scope = "proj:00000000000000000000000000000003";
    let ad = adapters_dir();

    // 1. Real pi/extension.mjs driving real rsia binary (omitting --phase on capture!)
    if Command::new("node").arg("--version").output().is_ok() {
        let driver = r#"
import assert from "node:assert/strict";
const { createRsiaPiExtension } = await import(process.argv[2]);

const handlers = new Map();
createRsiaPiExtension(
  { on: (name, fn) => handlers.set(name, fn) },
  {
    rsiaBin: process.argv[4],
    endpoint: process.argv[5],
    agentTokenFile: process.argv[6],
    hostTokenFile: process.argv[7],
    stateDir: process.argv[8],
    scopes: [process.argv[9]],
  },
);

const ctx = {
  cwd: process.argv[3],
  model: { id: "model-fixture-v1" },
  sessionManager: { getSessionId: () => "pi-e2e-ext-1" },
};

const startRes = await handlers.get("before_agent_start")(
  { prompt: "Fix failing test", systemPrompt: "Pi base prompt" },
  ctx,
);
assert.ok(startRes && startRes.systemPrompt.includes("<rsia_memory_context"));

await handlers.get("tool_result")(
  {
    toolName: "bash",
    toolCallId: "pi-c1",
    input: { command: "cargo test" },
    content: [{ type: "text", text: "failed" }],
    details: { exitCode: 101 },
    isError: true,
  },
  ctx,
);
await handlers.get("tool_result")(
  {
    toolName: "edit",
    toolCallId: "pi-c2",
    input: { path: "/tmp/sample-repo/src/lib.rs" },
    content: [{ type: "text", text: "edited" }],
    details: {},
    isError: false,
  },
  ctx,
);
await handlers.get("tool_result")(
  {
    toolName: "bash",
    toolCallId: "pi-c3",
    input: { command: "cargo test" },
    content: [{ type: "text", text: "ok" }],
    details: { exitCode: 0 },
    isError: false,
  },
  ctx,
);
await handlers.get("session_compact")({ reason: "threshold" }, ctx);
await handlers.get("session_shutdown")({}, ctx);
"#;
        let ext_url = format!("file://{}", ad.join("pi/extension.mjs").display());
        let driver_path = work.join("run_pi_e2e.mjs");
        fs::write(&driver_path, driver).unwrap();
        let out = Command::new("node")
            .arg(&driver_path)
            .arg(&ext_url)
            .arg(work)
            .arg(env!("CARGO_BIN_EXE_rsia"))
            .arg(&endpoint)
            .arg(&agent_tok)
            .arg(&host_tok)
            .arg(&state_dir)
            .arg(scope)
            .output()
            .expect("run pi extension e2e");
        assert!(
            out.status.success(),
            "pi extension e2e failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let guard = state.lock().unwrap();
        assert_eq!(
            guard.ingests.len(),
            1,
            "pi session_shutdown must commit ingest"
        );
        assert_eq!(guard.promotes.len(), 1, "pi session_shutdown must promote");
        assert_eq!(
            guard.traces.len(),
            1,
            "pi session_shutdown must submit trusted trace"
        );
    }

    // 2. Native pi sample payloads passed directly to `rsia recall --tool pi` and `rsia capture --tool pi` (no --phase!).
    let pi_recall_in = fs::read(ad.join("pi/samples/before-agent-start.json")).unwrap();
    let (rc, stdout, stderr) = run_rsia(
        "recall",
        &[
            "--tool",
            "pi",
            "--part",
            "all",
            "--endpoint",
            &endpoint,
            "--token-file",
            agent_tok.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--scope",
            scope,
        ],
        &pi_recall_in,
        work,
    );
    assert_eq!(rc, 0, "native pi recall stderr={stderr}");
    assert!(stdout.contains("<rsia_memory_context"));

    for sample in [
        "pi/samples/tool-result-bash-error.json",
        "pi/samples/tool-result-edit.json",
        "pi/samples/tool-result-bash-ok.json",
        "pi/samples/session-compact.json",
        "pi/samples/session-shutdown.json",
    ] {
        let bytes = fs::read(ad.join(sample)).unwrap();
        let (c, _o, err) = run_rsia(
            "capture",
            &[
                "--tool",
                "pi",
                "--endpoint",
                &endpoint,
                "--host-token-file",
                host_tok.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--scope",
                scope,
                "--no-diff",
            ],
            &bytes,
            work,
        );
        assert_eq!(c, 0, "native pi capture sample={sample} stderr={err}");
        assert!(
            err.is_empty(),
            "native pi capture {sample} unexpected stderr={err}"
        );
    }

    let guard = state.lock().unwrap();
    let expected = if Command::new("node").arg("--version").output().is_ok() {
        2
    } else {
        1
    };
    assert_eq!(guard.ingests.len(), expected);
    assert_eq!(guard.traces.len(), expected);
}
