//! Contract tests for `crates/evo-bridge/adapters/` snippets, sanitized hook
//! samples, per-tool recall/capture conversions, fail-closed rejections,
//! OpenCode V1 plugin & pi extension Node suites, and `planned-tests.p2-8.json`
//! (plan2:P2-8, plan2:AM-24, plan2:AM-55, plan2:D-96, plan2:D-97,
//! plan2:D-106, plan2:D-115, plan2:MT-18, plan2:RV-72, plan2:RV-73,
//! plan2:RV-77, plan2:RV-80, plan2:UV-07, plan2:UV-21, plan2:UV-22,
//! plan2:UV-25, plan2:UV-26, plan2:UV-32).

use axum::{
    Json, Router,
    http::StatusCode,
    routing::{get, post},
};
use evo_bridge::capture::{
    CaptureError, EventKind, Outcome, StatePaths, ToolClass, TripwireSet, parse_capture_cli_args,
    read_buffer_events, run_event_phase,
};
use evo_bridge::mcp_config::{
    Error as McpError, HOOKS_AVAILABLE, OpenCodeGeneration, Part, Request, Tool, render,
    render_hooks,
};
use evo_bridge::recall::{
    RecallPart, RecallRequestOptions, read_compactions, run_recall, wrap_tool_stdout,
};
use evo_bridge::scope::derive_session_id;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn adapters_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("adapters")
}

fn args_values() -> Value {
    let raw = fs::read_to_string(repo_root().join("conformance-vectors/mcp-config/args.json"))
        .expect("read args.json");
    serde_json::from_str::<Value>(&raw).expect("parse args.json")["values"].clone()
}

fn base_req(tool: Tool, part: Part) -> Request {
    let values = args_values();
    Request {
        tool,
        part,
        endpoint: values["endpoint"].as_str().unwrap().to_owned(),
        token_file: values["token-file"].as_str().unwrap().to_owned(),
        host_token_file: None,
        state_dir: None,
        opencode_generation: None,
        bank_id: None,
        scopes: Vec::new(),
    }
}

fn write_token_0600(dir: &Path, name: &str, token: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, token.as_bytes()).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

#[test]
fn all_adapter_snippets_match_renderer_and_conformance_vectors_byte_for_byte() {
    const {
        assert!(
            !HOOKS_AVAILABLE,
            "HOOKS_AVAILABLE must remain false before v2 (plan2:D-106, plan2:MT-18)"
        );
    }
    let values = args_values();
    let host_tok = values["host-token-file"].as_str().unwrap().to_owned();
    let state_dir = values["state-dir"].as_str().unwrap().to_owned();
    let ad = adapters_dir();
    let vec_dir = repo_root().join("conformance-vectors/mcp-config");

    // 1. All 8 tools' MCP snippets match both mcp_config::render and conformance-vectors/mcp-config/.
    let mcp_files: &[(Tool, Option<OpenCodeGeneration>, &str, Option<&str>)] = &[
        (
            Tool::ClaudeCode,
            None,
            "claude-code/mcp.json",
            Some("claude-code.mcp.json"),
        ),
        (Tool::Codex, None, "codex/mcp.toml", Some("codex.mcp.toml")),
        (
            Tool::Antigravity,
            None,
            "antigravity/mcp.json",
            Some("antigravity.mcp.json"),
        ),
        (
            Tool::OpenCode,
            Some(OpenCodeGeneration::V1),
            "opencode/mcp.v1.json",
            Some("opencode.mcp.json"),
        ),
        (
            Tool::OpenCode,
            Some(OpenCodeGeneration::V2),
            "opencode/mcp.v2.json",
            Some("opencode.v2.mcp.json"),
        ),
        (Tool::Pi, None, "pi/mcp.json", Some("pi.mcp.json")),
        (
            Tool::GeminiCli,
            None,
            "gemini-cli/mcp.json",
            Some("gemini-cli.mcp.json"),
        ),
        (
            Tool::Cursor,
            None,
            "cursor/mcp.json",
            Some("cursor.mcp.json"),
        ),
        (Tool::Generic, None, "generic/mcp.json", None),
    ];

    for &(tool, generation, adapter_rel, vector_opt) in mcp_files {
        let mut req = base_req(tool, Part::Mcp);
        req.opencode_generation = generation;
        let rendered = render(&req).unwrap_or_else(|e| panic!("render mcp {tool}: {e}"));
        let on_disk = fs::read_to_string(ad.join(adapter_rel))
            .unwrap_or_else(|e| panic!("read {adapter_rel}: {e}"));
        assert_eq!(rendered, on_disk, "MCP snippet drift for {adapter_rel}");
        if let Some(vec_name) = vector_opt {
            let pinned = fs::read_to_string(vec_dir.join(vec_name)).unwrap();
            assert_eq!(on_disk, pinned, "vector drift for {adapter_rel}");
        }
    }

    // Codex TOML parses structurally with real TOML parser.
    let codex_toml: toml::Value =
        toml::from_str(&fs::read_to_string(ad.join("codex/mcp.toml")).unwrap())
            .expect("codex/mcp.toml must parse cleanly");
    assert_eq!(
        codex_toml["mcp_servers"]["rsiagent"]["command"].as_str(),
        Some("rsia")
    );

    // 2. Full & read-only hooks snippets match mcp_config::render_hooks byte-for-byte.
    let hooks_cases: &[(Tool, bool, &str)] = &[
        (Tool::ClaudeCode, true, "claude-code/hooks.json"),
        (Tool::ClaudeCode, false, "claude-code/hooks.read-only.json"),
        (Tool::Codex, true, "codex/hooks.json"),
        (Tool::Codex, false, "codex/hooks.read-only.json"),
        (Tool::Antigravity, true, "antigravity/hooks.json"),
        (Tool::Antigravity, false, "antigravity/hooks.read-only.json"),
        (Tool::GeminiCli, false, "gemini-cli/hooks.read-only.json"),
        (Tool::Cursor, false, "cursor/hooks.read-only.json"),
        (Tool::Generic, true, "generic/hooks.json"),
        (Tool::Generic, false, "generic/hooks.read-only.json"),
    ];

    for &(tool, with_host, rel) in hooks_cases {
        let mut req = base_req(tool, Part::Hooks);
        req.state_dir = Some(state_dir.clone());
        if with_host {
            req.host_token_file = Some(host_tok.clone());
        }
        let rendered =
            render_hooks(&req).unwrap_or_else(|e| panic!("render_hooks {tool} ({rel}): {e}"));
        let on_disk =
            fs::read_to_string(ad.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert_eq!(rendered, on_disk, "hooks snippet drift for {rel}");

        // Public render() MUST stay gated before v2.
        assert_eq!(render(&req), Err(McpError::HooksNotAvailableBeforeV2));
    }

    // 3. Structural invariants on Codex, Antigravity, Gemini CLI, Cursor hooks JSON.
    let codex_full: Value =
        serde_json::from_str(&fs::read_to_string(ad.join("codex/hooks.json")).unwrap()).unwrap();
    assert_eq!(
        codex_full["hooks"]["UserPromptSubmit"][0]["hooks"][0]["additionalContextLimit"],
        json!(7500),
        "Codex recall hook must set additionalContextLimit = 7500"
    );
    assert!(
        codex_full["hooks"].get("SessionEnd").is_none(),
        "Codex hooks must omit SessionEnd (plan2:D-115)"
    );
    assert_eq!(
        codex_full["hooks"]["SessionStart"][1]["matcher"],
        json!("startup|clear|fork")
    );

    let agy_full: Value =
        serde_json::from_str(&fs::read_to_string(ad.join("antigravity/hooks.json")).unwrap())
            .unwrap();
    // Flat arrays for PreInvocation, SessionStart, Stop; grouped matcher array for PostToolUse.
    assert!(
        agy_full["rsiagent"]["PreInvocation"][0]
            .get("command")
            .is_some(),
        "Antigravity PreInvocation must be a flat handler array"
    );
    assert!(
        agy_full["rsiagent"]["SessionStart"][0]
            .get("command")
            .is_some(),
        "Antigravity SessionStart must be a flat handler array"
    );
    assert!(
        agy_full["rsiagent"]["Stop"][0].get("command").is_some(),
        "Antigravity Stop must be a flat handler array"
    );
    assert_eq!(
        agy_full["rsiagent"]["PostToolUse"][0]["matcher"],
        json!("*"),
        "Antigravity PostToolUse must use grouped matcher wrapper"
    );
    assert!(
        agy_full["rsiagent"]["PostToolUse"][0]["hooks"][0]
            .get("command")
            .is_some()
    );
    assert!(agy_full["rsiagent"].get("SessionEnd").is_none());

    let gemini_ro: Value = serde_json::from_str(
        &fs::read_to_string(ad.join("gemini-cli/hooks.read-only.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        gemini_ro["hooks"]["BeforeAgent"][0]["hooks"][0]["timeout"],
        json!(5000),
        "Gemini CLI timeout must be in milliseconds (5000 ms)"
    );

    let cursor_ro: Value =
        serde_json::from_str(&fs::read_to_string(ad.join("cursor/hooks.read-only.json")).unwrap())
            .unwrap();
    assert_eq!(cursor_ro["version"], json!(1));
    assert!(
        cursor_ro["hooks"]["sessionStart"][0]
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| c.contains("--tool cursor"))
    );

    // 4. Multi-scope write hooks must exit 2 for all write-hook-supporting tools.
    for tool in [
        Tool::ClaudeCode,
        Tool::Codex,
        Tool::Antigravity,
        Tool::Generic,
    ] {
        let mut req = base_req(tool, Part::Hooks);
        req.state_dir = Some(state_dir.clone());
        req.host_token_file = Some(host_tok.clone());
        req.scopes = vec![
            "proj:00000000000000000000000000000000".into(),
            "proj:11111111111111111111111111111111".into(),
        ];
        let err = render_hooks(&req).expect_err("multi-scope write hooks must fail");
        assert_eq!(err, McpError::MultipleScopesWithWriteHooks { count: 2 });
        assert_eq!(err.cli_exit_code(), 2);
    }

    // 5. Missing --state-dir on --part hooks exits 2.
    let missing_state = base_req(Tool::ClaudeCode, Part::Hooks);
    assert_eq!(render(&missing_state).unwrap_err().cli_exit_code(), 2);
}

#[test]
fn optional_recall_only_tools_refuse_write_hooks_and_capture_closed() {
    let values = args_values();
    let host_tok = values["host-token-file"].as_str().unwrap().to_owned();
    let state_dir = values["state-dir"].as_str().unwrap().to_owned();

    // 1. Gemini CLI and Cursor refuse --host-token-file write hooks closed (exit 1),
    // and OpenCode / pi refuse static --part hooks closed (they use plugin.mjs / extension.mjs).
    for tool in [Tool::GeminiCli, Tool::Cursor] {
        let mut req = base_req(tool, Part::Hooks);
        req.state_dir = Some(state_dir.clone());
        req.host_token_file = Some(host_tok.clone());
        let err =
            render_hooks(&req).expect_err("optional recall-only tool must reject write hooks");
        assert_eq!(err, McpError::HooksFormatNotAvailable(tool));
        assert_eq!(err.cli_exit_code(), 1);
    }
    for tool in [Tool::OpenCode, Tool::Pi] {
        let mut req = base_req(tool, Part::Hooks);
        req.state_dir = Some(state_dir.clone());
        let err = render_hooks(&req).expect_err("plugin/extension tool has no static hooks JSON");
        assert_eq!(err, McpError::HooksFormatNotAvailable(tool));
        assert_eq!(err.cli_exit_code(), 1);
    }

    // 2. Capture event phase refuses Gemini CLI and Cursor closed with PayloadSchemaChanged.
    let tmp = TempDir::new().unwrap();
    let st = tmp.path().join("state");
    let tripwire = TripwireSet::compiled();
    let sample = br#"{"session_id":"opt-1","hook_event_name":"PostToolUse","cwd":"/tmp","tool_name":"Bash"}"#;
    for tool in [Tool::GeminiCli, Tool::Cursor] {
        let err = run_event_phase(
            &st,
            tool,
            sample,
            Some("/tmp"),
            &tripwire,
            Duration::from_secs(1),
        )
        .expect_err("optional recall-only tool must refuse capture event phase");
        assert_eq!(err, CaptureError::PayloadSchemaChanged);
    }

    // 3. Cursor stdout wraps snake_case `additional_context` (and empty context -> "").
    let ctx = "<rsia_memory_context watermark=\"rsia-derived:00\">\nhi\n</rsia_memory_context>";
    let cursor_wrapped: Value =
        serde_json::from_str(&wrap_tool_stdout(Tool::Cursor, ctx)).expect("cursor JSON stdout");
    assert_eq!(cursor_wrapped, json!({ "additional_context": ctx }));
    assert_eq!(wrap_tool_stdout(Tool::Cursor, ""), "");
}

#[tokio::test]
async fn antigravity_cursor_opencode_and_pi_recall_inputs_and_envelopes_follow_documented_contracts()
 {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("state");
    let tok = write_token_0600(
        tmp.path(),
        "agent.tok",
        "tok_adapter_recall_0123456789abcdef",
    );
    let tripwire = TripwireSet::compiled();
    let prepare_calls = Arc::new(AtomicUsize::new(0));
    let last_prepare_body = Arc::new(std::sync::Mutex::new(Value::Null));

    let calls_c = prepare_calls.clone();
    let body_c = last_prepare_body.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                Json(json!({
                    "caller": { "role": "agent", "ingress": "mcp_bridge" },
                    "memory_banks": [{
                        "bank_id": "bank_1",
                        "bank_epoch_id": "epoch_1",
                        "state": "active"
                    }]
                }))
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |Json(payload): Json<Value>| {
                let calls = calls_c.clone();
                let body = body_c.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    *body.lock().unwrap() = payload;
                    (
                        StatusCode::OK,
                        Json(json!({
                            "run": { "id": "run_adapter_1" },
                            "skills": [],
                            "memory_context": {
                                "receipt_id": "rcpt_1",
                                "text": "<rsia_memory_context watermark=\"rsia-derived:1111111111111111111111111111111111111111111111111111111111111111\">\nfix: check timeout units\n</rsia_memory_context>"
                            }
                        })),
                    )
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Antigravity PreInvocation: invocationNum=0 injects strict protojson injectSteps;
    //    invocationNum=2 debounces with 0 network calls and empty stdout!
    let agy_followup =
        fs::read(adapters_dir().join("antigravity/samples/pre-invocation-followup.json")).unwrap();
    let agy_opts = RecallRequestOptions {
        endpoint: endpoint.clone(),
        token_file: tok.clone(),
        tool: Tool::Antigravity,
        part: RecallPart::All,
        state_dir: state_root.clone(),
        bank_id: Some("bank_1".into()),
        scopes: vec!["proj:00000000000000000000000000000000".into()],
    };
    let res_followup =
        run_recall(&agy_opts, &agy_followup, &tripwire, Duration::from_secs(2)).await;
    assert_eq!(res_followup.exit_code, 0);
    assert!(
        res_followup.stdout.is_empty(),
        "invocationNum > 0 must emit empty stdout"
    );
    assert_eq!(
        prepare_calls.load(Ordering::SeqCst),
        0,
        "invocationNum > 0 must make 0 prepare requests"
    );

    let agy_turn_start =
        fs::read(adapters_dir().join("antigravity/samples/pre-invocation-turn-start.json"))
            .unwrap();
    let res_agy = run_recall(
        &agy_opts,
        &agy_turn_start,
        &tripwire,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(res_agy.exit_code, 0);
    let agy_out: Value = serde_json::from_str(&res_agy.stdout).expect("Antigravity JSON stdout");
    assert_eq!(agy_out["terminationBehavior"], json!(""));
    let sys_msg = agy_out["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("injectSteps[0].systemMessage.systemMessage string");
    assert!(sys_msg.contains("<rsia_memory_context"));
    assert_eq!(prepare_calls.load(Ordering::SeqCst), 1);

    // 2. Cursor sessionStart uses mode=recent, goal="session_start", and snake_case additional_context.
    let cursor_sample = fs::read(adapters_dir().join("cursor/samples/session-start.json")).unwrap();
    let cursor_opts = RecallRequestOptions {
        tool: Tool::Cursor,
        ..agy_opts.clone()
    };
    let res_cursor = run_recall(
        &cursor_opts,
        &cursor_sample,
        &tripwire,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(res_cursor.exit_code, 0);
    let cursor_out: Value = serde_json::from_str(&res_cursor.stdout).expect("Cursor JSON stdout");
    assert!(
        cursor_out["additional_context"]
            .as_str()
            .is_some_and(|s| s.contains("<rsia_memory_context"))
    );
    {
        let last = last_prepare_body.lock().unwrap();
        assert_eq!(last["goal"], json!("session_start"));
        assert_eq!(last["memory"]["mode"], json!("recent"));
    }

    // 3. Native pi before_agent_start & session_compact samples convert cleanly in --tool pi recall.
    let pi_sample = fs::read(adapters_dir().join("pi/samples/before-agent-start.json")).unwrap();
    let pi_opts = RecallRequestOptions {
        tool: Tool::Pi,
        ..agy_opts.clone()
    };
    let res_pi = run_recall(&pi_opts, &pi_sample, &tripwire, Duration::from_secs(2)).await;
    assert_eq!(res_pi.exit_code, 0);
    assert!(res_pi.stdout.contains("<rsia_memory_context"));

    let pi_compact = fs::read(adapters_dir().join("pi/samples/session-compact.json")).unwrap();
    let calls_before_compact = prepare_calls.load(Ordering::SeqCst);
    let res_pi_compact = run_recall(&pi_opts, &pi_compact, &tripwire, Duration::from_secs(2)).await;
    assert_eq!(res_pi_compact.exit_code, 0);
    assert!(res_pi_compact.stdout.is_empty());
    assert_eq!(prepare_calls.load(Ordering::SeqCst), calls_before_compact);
    let pi_sid = derive_session_id(Tool::Pi, "pi-sample-session-001").unwrap();
    let pi_paths = StatePaths::new(&state_root, Tool::Pi, &pi_sid);
    assert_eq!(read_compactions(&pi_paths.compact), 1);

    // 4. OpenCode chat-message sample converts cleanly in --tool opencode recall.
    let oc_sample = fs::read(adapters_dir().join("opencode/samples/chat-message.json")).unwrap();
    let oc_opts = RecallRequestOptions {
        tool: Tool::OpenCode,
        ..agy_opts
    };
    let res_oc = run_recall(&oc_opts, &oc_sample, &tripwire, Duration::from_secs(2)).await;
    assert_eq!(res_oc.exit_code, 0);
    assert!(res_oc.stdout.contains("<rsia_memory_context"));
    {
        let last = last_prepare_body.lock().unwrap();
        assert_eq!(last["host_model"], json!("provider-a/model-fixture-v1"));
    }
}

#[test]
fn adapter_samples_convert_and_unverified_payloads_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let state_root = tmp.path().join("state");
    let tripwire = TripwireSet::compiled();
    let ad = adapters_dir();

    // 1. Codex positive samples convert; unstructured tool_response FAILS CLOSED without guessing.
    for (sample, expected_class, expected_outcome, expected_code) in [
        (
            "codex/samples/post-tool-use-bash-error.json",
            ToolClass::Exec,
            Outcome::Error,
            Some(101),
        ),
        (
            "codex/samples/post-tool-use-apply-patch.json",
            ToolClass::Edit,
            Outcome::Ok,
            None,
        ),
        (
            "codex/samples/post-tool-use-bash-ok.json",
            ToolClass::Exec,
            Outcome::Ok,
            Some(0),
        ),
    ] {
        let bytes = fs::read(ad.join(sample)).unwrap();
        let out = run_event_phase(
            &state_root,
            Tool::Codex,
            &bytes,
            Some("/tmp/sample-repo"),
            &tripwire,
            Duration::from_secs(1),
        )
        .unwrap_or_else(|e| panic!("codex sample {sample} failed: {e}"));
        assert_eq!(out.appended_events, 2);
        let paths = StatePaths::new(&state_root, Tool::Codex, &out.session_id);
        let evs = read_buffer_events(&paths, Duration::from_secs(1)).unwrap();
        let last = evs.last().unwrap();
        assert_eq!(last.kind, EventKind::ToolResult);
        assert_eq!(last.tool_class, Some(expected_class));
        assert_eq!(last.outcome, Some(expected_outcome));
        assert_eq!(last.exit_code, expected_code);
    }

    let codex_reject =
        fs::read(ad.join("codex/samples/post-tool-use-unverified-response.reject.json")).unwrap();
    assert_eq!(
        run_event_phase(
            &state_root,
            Tool::Codex,
            &codex_reject,
            Some("/tmp/sample-repo"),
            &tripwire,
            Duration::from_secs(1),
        ),
        Err(CaptureError::PayloadSchemaChanged),
        "unstructured Codex tool_response must fail closed with payload_schema_changed"
    );

    // 2. Antigravity positive samples convert (run_command error/ok + edit_file).
    for (sample, expected_class, expected_outcome, expected_code) in [
        (
            "antigravity/samples/post-tool-use-command-error.json",
            ToolClass::Exec,
            Outcome::Error,
            Some(101),
        ),
        (
            "antigravity/samples/post-tool-use-edit.json",
            ToolClass::Edit,
            Outcome::Ok,
            None,
        ),
        (
            "antigravity/samples/post-tool-use-command-ok.json",
            ToolClass::Exec,
            Outcome::Ok,
            Some(0),
        ),
    ] {
        let bytes = fs::read(ad.join(sample)).unwrap();
        let out = run_event_phase(
            &state_root,
            Tool::Antigravity,
            &bytes,
            Some("/tmp/sample-repo"),
            &tripwire,
            Duration::from_secs(1),
        )
        .unwrap_or_else(|e| panic!("antigravity sample {sample} failed: {e}"));
        assert_eq!(out.appended_events, 2);
        let paths = StatePaths::new(&state_root, Tool::Antigravity, &out.session_id);
        let evs = read_buffer_events(&paths, Duration::from_secs(1)).unwrap();
        let last = evs.last().unwrap();
        assert_eq!(last.tool_class, Some(expected_class));
        assert_eq!(last.outcome, Some(expected_outcome));
        assert_eq!(last.exit_code, expected_code);
    }

    // 3. OpenCode positive samples convert; ambiguous bash sample fails closed.
    for (sample, expected_class, expected_outcome, expected_code) in [
        (
            "opencode/samples/tool-execute-after-bash-error.json",
            ToolClass::Exec,
            Outcome::Error,
            Some(101),
        ),
        (
            "opencode/samples/tool-execute-after-edit.json",
            ToolClass::Edit,
            Outcome::Ok,
            None,
        ),
        (
            "opencode/samples/tool-execute-after-bash-ok.json",
            ToolClass::Exec,
            Outcome::Ok,
            Some(0),
        ),
    ] {
        let bytes = fs::read(ad.join(sample)).unwrap();
        let out = run_event_phase(
            &state_root,
            Tool::OpenCode,
            &bytes,
            Some("/tmp/sample-repo"),
            &tripwire,
            Duration::from_secs(1),
        )
        .unwrap_or_else(|e| panic!("opencode sample {sample} failed: {e}"));
        assert_eq!(out.appended_events, 2);
        let paths = StatePaths::new(&state_root, Tool::OpenCode, &out.session_id);
        let evs = read_buffer_events(&paths, Duration::from_secs(1)).unwrap();
        let last = evs.last().unwrap();
        assert_eq!(last.tool_class, Some(expected_class));
        assert_eq!(last.outcome, Some(expected_outcome));
        assert_eq!(last.exit_code, expected_code);
    }

    let oc_reject =
        fs::read(ad.join("opencode/samples/tool-execute-after-ambiguous.reject.json")).unwrap();
    assert_eq!(
        run_event_phase(
            &state_root,
            Tool::OpenCode,
            &oc_reject,
            Some("/tmp/sample-repo"),
            &tripwire,
            Duration::from_secs(1),
        ),
        Err(CaptureError::PayloadSchemaChanged),
        "ambiguous OpenCode bash payload must fail closed with payload_schema_changed"
    );

    // 4. pi native samples convert and `--tool pi` CLI allows omitted --phase.
    let pi_cli_args: Vec<String> = [
        "--tool",
        "pi",
        "--endpoint",
        "http://127.0.0.1:7788",
        "--host-token-file",
        "/tmp/host.tok",
        "--state-dir",
        "/tmp/state",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let parsed_pi = parse_capture_cli_args(&pi_cli_args)
        .expect("rsia capture --tool pi must allow omitted --phase (plan2:D-96, plan2:D-115)");
    assert_eq!(parsed_pi.tool, Tool::Pi);
    assert_eq!(parsed_pi.phase, None);

    for (sample, expected_class, expected_outcome, expected_code) in [
        (
            "pi/samples/tool-result-bash-error.json",
            ToolClass::Exec,
            Outcome::Error,
            Some(101),
        ),
        (
            "pi/samples/tool-result-edit.json",
            ToolClass::Edit,
            Outcome::Ok,
            None,
        ),
        (
            "pi/samples/tool-result-bash-ok.json",
            ToolClass::Exec,
            Outcome::Ok,
            Some(0),
        ),
    ] {
        let bytes = fs::read(ad.join(sample)).unwrap();
        let out = run_event_phase(
            &state_root,
            Tool::Pi,
            &bytes,
            Some("/tmp/sample-repo"),
            &tripwire,
            Duration::from_secs(1),
        )
        .unwrap_or_else(|e| panic!("pi sample {sample} failed: {e}"));
        assert_eq!(out.appended_events, 2);
        let paths = StatePaths::new(&state_root, Tool::Pi, &out.session_id);
        let evs = read_buffer_events(&paths, Duration::from_secs(1)).unwrap();
        let last = evs.last().unwrap();
        assert_eq!(last.tool_class, Some(expected_class));
        assert_eq!(last.outcome, Some(expected_outcome));
        assert_eq!(last.exit_code, expected_code);
    }
}

#[test]
fn planned_tests_p2_8_manifest_is_schema_valid_and_present_entries_exist() {
    let raw = fs::read_to_string(adapters_dir().join("planned-tests.p2-8.json"))
        .expect("read planned-tests.p2-8.json");
    let doc: Value = serde_json::from_str(&raw).expect("valid planned-tests.p2-8.json");
    assert_eq!(doc["schema"], json!("rsia.planned_tests.v1"));
    assert_eq!(doc["anchor"], json!("plan2:P2-8"));

    let tests = doc["tests"].as_array().expect("tests array");
    assert!(tests.len() >= 8);

    let mut seen_funcs = HashSet::new();
    let mut acceptances = HashSet::new();
    let root = repo_root();

    for entry in tests {
        let clause = entry["clause"].as_str().expect("clause");
        let acc = entry["acceptance"].as_str().expect("acceptance");
        let file = entry["file"].as_str().expect("file");
        let func = entry["function"].as_str().expect("function");
        let state = entry["state"].as_str().expect("state");
        let stage = entry["stage"].as_str().expect("stage");
        let asserts = entry["asserts"].as_array().expect("asserts");

        assert!(clause.starts_with("plan2:"));
        assert!(acc.starts_with("plan2:"));
        assert_eq!(stage, "A-2");
        assert!(!asserts.is_empty());
        assert!(seen_funcs.insert(func.to_owned()), "duplicate {func}");
        acceptances.insert(acc.to_owned());

        match state {
            "present" => {
                let src = fs::read_to_string(root.join(file))
                    .unwrap_or_else(|e| panic!("missing test file {file}: {e}"));
                assert!(
                    src.contains(&format!("fn {func}(")),
                    "present test `{func}` not found in {file}"
                );
            }
            "planned" => {}
            other => panic!("unexpected state {other}"),
        }
    }

    for required_acc in ["plan2:A2-12", "plan2:A2-27", "plan2:A2-28", "plan2:A2-29"] {
        assert!(
            acceptances.contains(required_acc),
            "planned-tests.p2-8.json missing acceptance {required_acc}"
        );
    }
}

#[test]
fn opencode_plugin_and_pi_extension_pass_node_syntax_and_unit_tests() {
    let node_ok = Command::new("node").arg("--version").output().is_ok();
    if !node_ok {
        if std::env::var_os("RSIA_REQUIRE_NODE").is_some() {
            panic!("node is required when RSIA_REQUIRE_NODE is set");
        }
        return;
    }

    let ad = adapters_dir();
    let scripts = [
        ad.join("opencode/plugin.mjs"),
        ad.join("opencode/plugin.test.mjs"),
        ad.join("pi/extension.mjs"),
        ad.join("pi/extension.test.mjs"),
    ];
    for script in &scripts {
        let out = Command::new("node")
            .arg("--check")
            .arg(script)
            .output()
            .expect("run node --check");
        assert!(
            out.status.success(),
            "node --check failed for {}: {}",
            script.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let test_out = Command::new("node")
        .arg("--test")
        .arg(ad.join("opencode/plugin.test.mjs"))
        .arg(ad.join("pi/extension.test.mjs"))
        .output()
        .expect("run node --test");
    assert!(
        test_out.status.success(),
        "node --test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
}
