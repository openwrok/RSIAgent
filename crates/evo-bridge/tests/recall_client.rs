//! Contract tests for `evo_bridge::recall` idempotency keys, output formatting,
//! watermarks, notice dedup, bank selection, gate persistence, `--tool generic`,
//! total 2-second timeout, and never-exit-2 CLI parsing (plan2:AM-24,
//! plan2:AM-54, plan2:AM-55, plan2:D-95, plan2:D-106, plan2:D-115,
//! plan2:ER-15, plan2:RV-72, plan2:RV-81, plan2:RV-86, plan2:RV-88).

#[allow(dead_code)]
mod support;

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use evo_bridge::capture::TripwireSet;
use evo_bridge::mcp_config::Tool;
use evo_bridge::recall::{
    NoticeItem, RECALL_TOTAL_TIMEOUT, RecallPart, RecallRequestOptions, RecallRunResult,
    derive_recall_request_key, format_notices_block, format_skills_block, join_recall_segments,
    parse_generic_hook_input, parse_recall_cli_args, run_recall, wrap_tool_stdout,
};
use evo_bridge::recall_gate::{MAX_SKILL_BODY_UTF16, SKILL_TOO_LONG};
use evo_bridge::scope::derive_session_id;
use serde_json::{Value, json};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use support::schema_check::migration_schema_digests;
use tempfile::TempDir;
use tokio::net::TcpListener;

const AGENT_TOKEN: &str = "tok_recall_bridge_agent_secret_0123456789";

fn norms_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/phase2/norms/n8-client-local-formats")
}

fn load_vector(name: &str) -> Value {
    let path = norms_dir().join("vectors").join(name);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("missing norm vector {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid vector JSON")
}

fn write_token_file(dir: &Path, name: &str, token: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, token.as_bytes()).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    p
}

fn test_tripwire() -> TripwireSet {
    TripwireSet::compiled()
}

fn test_github_secret() -> String {
    format!("ghp_{}", "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz123")
}

#[test]
fn recall_keys_match_all_8_norm_vectors_and_redact_before_truncating() {
    let vec_json = load_vector("recall-keys.json");
    let cases = vec_json["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);

    let empty_rules = TripwireSet::compiled();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let sid = case["session_id"].as_str().unwrap();
        let compactions = case["compactions"].as_u64().unwrap();
        let expected_n = case["n"].as_u64().unwrap();
        let expected_bytes = case["goal_utf8_bytes"].as_u64().unwrap() as usize;
        let expected_key = case["key"].as_str().unwrap();

        let mut raw_goal = String::new();
        for part in case["goal_parts"].as_array().unwrap() {
            let text = part["text"].as_str().unwrap();
            let repeat = part["repeat"].as_u64().unwrap() as usize;
            for _ in 0..repeat {
                raw_goal.push_str(text);
            }
        }

        let derived = derive_recall_request_key(sid, compactions, &raw_goal, &empty_rules);
        assert_eq!(derived.n, expected_n, "n mismatch for {name}");
        assert_eq!(
            derived.sanitized_goal.len(),
            expected_bytes,
            "byte len mismatch for {name}"
        );
        assert_eq!(derived.key, expected_key, "key mismatch for {name}");
    }

    // Secret straddling 4,096-byte boundary MUST be redacted BEFORE truncation.
    let rules = test_tripwire();
    let secret = test_github_secret();
    let straddling = format!("{}{secret}", "a".repeat(4085));
    let derived =
        derive_recall_request_key("80e1389982d550e59904e270c13f226e", 0, &straddling, &rules);
    assert!(derived.sanitized_goal.len() <= 4096);
    assert!(
        !derived.sanitized_goal.contains(&secret[..12]),
        "partial secret leaked across truncation boundary"
    );
    assert!(derived.sanitized_goal.contains("[REDACTED:"));

    // Also verify a boundary-straddling secret whose replacement fits inside 4,096 bytes preserves
    // the exact compiled rule_id placeholder.
    let straddling_full_tag = format!("{}{secret}", "a".repeat(4070));
    let derived_full_tag = derive_recall_request_key(
        "80e1389982d550e59904e270c13f226e",
        0,
        &straddling_full_tag,
        &rules,
    );
    assert!(derived_full_tag.sanitized_goal.len() <= 4096);
    assert!(!derived_full_tag.sanitized_goal.contains(&secret[..12]));
    assert!(
        derived_full_tag
            .sanitized_goal
            .contains("[REDACTED:github_token]")
    );
}

#[test]
fn recall_output_watermarks_dedup_joining_and_tool_wrappers_match_all_norm_vectors() {
    let vec_json = load_vector("recall-output.json");

    // 1. skills_cases
    for case in vec_json["skills_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let body = case["skill_body"].as_str().unwrap();
        let expected = case["text"].as_str().unwrap();
        let actual = format_skills_block(body).expect("skill body fits");
        assert_eq!(actual, expected, "skills_case `{name}` mismatch");
    }

    // Over 4,400 UTF-16 code units -> omitted cleanly (None).
    let too_long_skill = "a".repeat(MAX_SKILL_BODY_UTF16 + 1);
    assert_eq!(format_skills_block(&too_long_skill), None);

    // 2. notice_cases
    for case in vec_json["notice_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let findings: Vec<NoticeItem> = case["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| NoticeItem {
                severity: f["severity"].as_str().unwrap().into(),
                kind: f["kind"].as_str().unwrap().into(),
                summary: f["summary"].as_str().unwrap().into(),
                finding_key: f["finding_key"].as_str().unwrap().into(),
            })
            .collect();
        let already: Vec<String> = case["already_output"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().into())
            .collect();

        let rendered = format_notices_block(&findings, &already);
        if let Some(expected) = case["text"].as_str() {
            let (block, newly_emitted) = rendered.expect("expected non-empty notice block");
            assert_eq!(block, expected, "notice_case `{name}` mismatch");
            assert!(!newly_emitted.is_empty());
        } else {
            assert!(rendered.is_none(), "notice_case `{name}` must be empty");
        }
    }

    // 3. join_cases
    for case in vec_json["join_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let segs = case["segments"].as_array().unwrap();
        let joined = join_recall_segments(
            segs[0].as_str().unwrap(),
            segs[1].as_str().unwrap(),
            segs[2].as_str().unwrap(),
        );
        assert_eq!(
            joined,
            case["joined"].as_str().unwrap(),
            "join_case `{name}` mismatch"
        );
    }

    // 4. wrapper_cases
    for case in vec_json["wrapper_cases"]["valid"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let tool: Tool = case["tool"].as_str().unwrap().parse().unwrap();
        let ctx = case["context"].as_str().unwrap();
        let wrapped = wrap_tool_stdout(tool, ctx);
        let parsed: Value = serde_json::from_str(&wrapped).unwrap();
        assert_eq!(parsed, case["stdout_json"], "wrapper `{name}` mismatch");
    }
    // Generic outputs plain text without JSON wrapper, and empty context always yields empty stdout.
    assert_eq!(wrap_tool_stdout(Tool::Generic, "hello"), "hello");
    assert_eq!(wrap_tool_stdout(Tool::ClaudeCode, ""), "");
}

#[test]
fn recall_cli_parser_and_generic_hook_input_never_return_exit_2() {
    let ok_args = [
        "--endpoint",
        "http://127.0.0.1:7788",
        "--token-file",
        "/tmp/t",
        "--tool",
        "claude-code",
        "--part",
        "all",
        "--state-dir",
        "/tmp/state",
        "--scope",
        "proj:abc",
    ];
    let parsed = parse_recall_cli_args(&ok_args).expect("valid recall args");
    assert_eq!(parsed.tool, Tool::ClaudeCode);
    assert_eq!(parsed.part, RecallPart::All);
    assert_eq!(parsed.scopes.len(), 1);

    // Every invalid CLI invocation returns exit code 1, NEVER 2!
    for bad in [
        vec![
            "--endpoint",
            "http://localhost:7788",
            "--token-file",
            "/tmp/t",
            "--tool",
            "claude-code",
            "--part",
            "all",
            "--state-dir",
            "/tmp/s",
        ],
        vec![
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--tool",
            "unknown",
            "--part",
            "all",
            "--state-dir",
            "/tmp/s",
        ],
        vec![
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--tool",
            "claude-code",
            "--part",
            "bogus",
            "--state-dir",
            "/tmp/s",
        ],
        vec![
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--tool",
            "claude-code",
            "--part",
            "all",
            "--state-dir",
            "/tmp/s",
            "--scope",
            "sess:abc",
        ],
        vec![
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--tool",
            "claude-code",
            "--part",
            "all",
            "--state-dir",
            "/tmp/s",
            "--token",
            "secret1234567890",
        ],
        vec!["--unknown-flag"],
    ] {
        let err = parse_recall_cli_args(&bad).expect_err(&format!("must fail: {bad:?}"));
        assert_eq!(
            err.cli_exit_code(),
            1,
            "recall MUST NEVER return 2: {bad:?}"
        );
        assert!(!format!("{err}").contains("secret1234567890"));
    }

    // Strict rsia.hook_input.v1 validation.
    let valid_generic = json!({
        "schema": "rsia.hook_input.v1",
        "session_id": "s-1",
        "prompt": "fix failing test",
        "event": "user_prompt",
        "cwd": "/home/u/repo",
        "host_model": "model-a",
        "host_version": "1.0.0"
    });
    assert!(parse_generic_hook_input(valid_generic.to_string().as_bytes()).is_ok());

    for bad_json in [
        br#"{"schema":"rsia.hook_input.v1","session_id":"s-1","prompt":"x","event":"user_prompt","cwd":"/a","host_model":null,"host_version":null,"extra":1}"#.as_slice(),
        br#"{"schema":"rsia.hook_input.v1","session_id":"s-1","prompt":"x","event":"user_prompt","cwd":"relative","host_model":null,"host_version":null}"#.as_slice(),
        br#"{"schema":"rsia.hook_input.v1","session_id":"s-1","prompt":"x","event":"bad_event","cwd":"/a","host_model":null,"host_version":null}"#.as_slice(),
        br#"{"schema":"rsia.hook_input.v1","session_id":"s-1","prompt":"x","event":"user_prompt","cwd":"/a"}"#.as_slice(),
        &[0xff, 0xfe],
    ] {
        let err = parse_generic_hook_input(bad_json).expect_err("bad hook_input must fail");
        assert_eq!(err.cli_exit_code(), 1);
    }
}

#[tokio::test]
async fn recall_end_to_end_delivers_three_segments_persists_state_handles_compaction_recent_and_errors()
 {
    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("state");
    let tok_file = write_token_file(dir.path(), "agent.tok", AGENT_TOKEN);
    let rules = test_tripwire();

    let captured_prepares: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let banks_mode = Arc::new(AtomicUsize::new(1)); // 1 = single active bank, 2 = two banks, 0 = null
    let prepare_mode = Arc::new(AtomicUsize::new(0)); // 0 = normal 3-part, 1 = oversized skill, 2 = 409 conflict

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let bm = banks_mode.clone();
    let pm = prepare_mode.clone();
    let cap = captured_prepares.clone();
    let digests = migration_schema_digests();

    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let bm = bm.clone();
                let digests = digests.clone();
                async move {
                    let banks = match bm.load(Ordering::SeqCst) {
                        1 => json!([{
                            "bank_id": "bank-one",
                            "repo_id": "repo-1",
                            "bank_label": "main",
                            "bank_epoch_id": "epoch-1",
                            "state": "active"
                        }]),
                        2 => json!([
                            {"bank_id": "bank-a", "repo_id": "r", "bank_label": "a", "bank_epoch_id": "e1", "state": "active"},
                            {"bank_id": "bank-b", "repo_id": "r", "bank_label": "b", "bank_epoch_id": "e2", "state": "active"}
                        ]),
                        _ => Value::Null,
                    };
                    Json(json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "git_sha": "0123456789abcdef0123456789abcdef01234567",
                        "schema_digests": digests,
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
                        "memory_banks": banks,
                        "delivery_mismatch": null
                    }))
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |body: Bytes| {
                let cap = cap.clone();
                let pm = pm.clone();
                async move {
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    cap.lock().unwrap().push(parsed.clone());
                    let mode = pm.load(Ordering::SeqCst);
                    if mode == 2 {
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({"error": {"code": "delivery_environment_mismatch"}})),
                        );
                    }
                    let skill_content = if mode == 1 {
                        "s".repeat(MAX_SKILL_BODY_UTF16 + 10)
                    } else {
                        "fake skill body".to_string()
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "run": {"id": "run-recall-1"},
                            "skills": [{"content": skill_content}],
                            "memory_context": {
                                "receipt_id": "rcpt-1",
                                "text": "<rsia_memory_context watermark=\"rsia-derived:0000\">\nmem line\n</rsia_memory_context>"
                            },
                            "notices": [{
                                "severity": "warn",
                                "kind": "fake_kind",
                                "summary": "fake-summary 1",
                                "finding_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            }]
                        })),
                    )
                }
            }),
        );
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1. Generic user_prompt with single active bank -> outputs notices + skills + memory in exact order,
    //    redacts goal secret, persists 0600 state WITHOUT prompt text, emits generic status=delivered!
    let secret = test_github_secret();
    let generic_in = json!({
        "schema": "rsia.hook_input.v1",
        "session_id": "sess-e2e-1",
        "prompt": format!("fix bug {secret}"),
        "event": "user_prompt",
        "cwd": dir.path().to_str().unwrap(),
        "host_model": "host-m",
        "host_version": "1.0"
    });
    let opts = RecallRequestOptions {
        endpoint: endpoint.clone(),
        token_file: tok_file.clone(),
        tool: Tool::Generic,
        part: RecallPart::All,
        state_dir: state_root.clone(),
        bank_id: None,
        scopes: vec!["proj:3d6616fc5184f154f01ace6a707c2465".into()],
    };
    let res1: RecallRunResult = run_recall(
        &opts,
        generic_in.to_string().as_bytes(),
        &rules,
        RECALL_TOTAL_TIMEOUT,
    )
    .await;
    assert_eq!(res1.exit_code, 0);
    let idx_notice = res1.stdout.find("<rsia_notice ").expect("notice segment");
    let idx_skill = res1
        .stdout
        .find("<rsia_skill_context ")
        .expect("skill segment");
    let idx_mem = res1
        .stdout
        .find("<rsia_memory_context ")
        .expect("memory segment");
    assert!(
        idx_notice < idx_skill && idx_skill < idx_mem,
        "must order notices -> skills -> memory"
    );
    let status1: Value = serde_json::from_str(res1.stderr_lines.last().unwrap()).unwrap();
    assert_eq!(status1["status"], "delivered");

    // Verify sent prepare payload redacted goal secret and sent v2 memory block with mode="relevance".
    {
        let sent = &captured_prepares.lock().unwrap()[0];
        assert_eq!(sent["protocol_version"], 2);
        assert_eq!(sent["capabilities"], json!(["fs_read"]));
        assert_eq!(sent["memory"]["bank_id"], "bank-one");
        assert_eq!(sent["memory"]["mode"], "relevance");
        assert!(!sent["goal"].as_str().unwrap().contains(&secret));
        assert!(
            sent["goal"]
                .as_str()
                .unwrap()
                .contains("[REDACTED:github_token]")
        );
    }

    // Verify state file is 0600 and contains ZERO prompt text.
    let sid = derive_session_id(Tool::Generic, "sess-e2e-1").unwrap();
    let state_path = state_root
        .join("generic")
        .join(format!("{}.recall.json", sid.as_str()));
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&state_path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let state_text = fs::read_to_string(&state_path).unwrap();
    assert!(!state_text.contains("fix bug"));
    assert!(!state_text.contains("TOP_SECRET"));

    // 2. Second prompt in same `n=1` after `delivered` -> gate blocks network, empty stdout!
    let count_before = captured_prepares.lock().unwrap().len();
    let res2 = run_recall(
        &opts,
        generic_in.to_string().as_bytes(),
        &rules,
        RECALL_TOTAL_TIMEOUT,
    )
    .await;
    assert_eq!(res2.exit_code, 0);
    assert!(res2.stdout.is_empty());
    assert_eq!(captured_prepares.lock().unwrap().len(), count_before);

    // 3. `post_compact` increments `<sid>.compact.json` without network -> `n` becomes 2 -> next prompt fetches again,
    //    AND dedups already-emitted notice finding_key `aaa...`!
    let compact_in = json!({
        "schema": "rsia.hook_input.v1",
        "session_id": "sess-e2e-1",
        "prompt": "",
        "event": "post_compact",
        "cwd": dir.path().to_str().unwrap(),
        "host_model": null,
        "host_version": null
    });
    let res_c = run_recall(
        &opts,
        compact_in.to_string().as_bytes(),
        &rules,
        RECALL_TOTAL_TIMEOUT,
    )
    .await;
    assert_eq!(res_c.exit_code, 0);
    assert!(res_c.stdout.is_empty());
    let status_c: Value = serde_json::from_str(res_c.stderr_lines.last().unwrap()).unwrap();
    assert_eq!(status_c["status"], "counted");
    assert_eq!(captured_prepares.lock().unwrap().len(), count_before);

    let res3 = run_recall(
        &opts,
        generic_in.to_string().as_bytes(),
        &rules,
        RECALL_TOTAL_TIMEOUT,
    )
    .await;
    assert_eq!(res3.exit_code, 0);
    assert!(
        !res3.stdout.contains("<rsia_notice "),
        "duplicate finding_key must not be emitted twice in the same session"
    );
    assert!(res3.stdout.contains("<rsia_memory_context "));
    assert_eq!(captured_prepares.lock().unwrap().len(), count_before + 1);

    // 4. `session_start` with empty prompt -> mode="recent", goal="session_start".
    let recent_in = json!({
        "schema": "rsia.hook_input.v1",
        "session_id": "sess-recent-1",
        "prompt": "",
        "event": "session_start",
        "cwd": dir.path().to_str().unwrap(),
        "host_model": null,
        "host_version": null
    });
    let res_recent = run_recall(
        &opts,
        recent_in.to_string().as_bytes(),
        &rules,
        RECALL_TOTAL_TIMEOUT,
    )
    .await;
    assert_eq!(res_recent.exit_code, 0);
    {
        let sent = captured_prepares.lock().unwrap().last().unwrap().clone();
        assert_eq!(sent["goal"], "session_start");
        assert_eq!(sent["memory"]["mode"], "recent");
    }

    // 5. Two active banks + no `--bank-id` -> emits `bank_not_selected` and falls back to v1 prepare!
    banks_mode.store(2, Ordering::SeqCst);
    let claude_in = json!({
        "session_id": "sess-two-banks",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "hello",
        "cwd": dir.path().to_str().unwrap()
    });
    let claude_opts = RecallRequestOptions {
        endpoint: endpoint.clone(),
        token_file: tok_file.clone(),
        tool: Tool::ClaudeCode,
        part: RecallPart::All,
        state_dir: state_root.clone(),
        bank_id: None,
        scopes: vec![],
    };
    let res_two = run_recall(
        &claude_opts,
        claude_in.to_string().as_bytes(),
        &rules,
        RECALL_TOTAL_TIMEOUT,
    )
    .await;
    assert_eq!(res_two.exit_code, 0);
    assert!(
        res_two
            .stderr_lines
            .iter()
            .any(|l| l == "bank_not_selected")
    );
    {
        let sent = captured_prepares.lock().unwrap().last().unwrap().clone();
        assert!(
            sent.get("protocol_version").is_none(),
            "must send v1 prepare when bank not selected"
        );
    }

    // 6. Oversized skill (> 4,400 UTF-16) emits `skill_exceeds_hook_limit` and omits skill segment.
    banks_mode.store(1, Ordering::SeqCst);
    prepare_mode.store(1, Ordering::SeqCst);
    let claude_big = json!({
        "session_id": "sess-big-skill",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "hello",
        "cwd": dir.path().to_str().unwrap()
    });
    let res_big = run_recall(
        &claude_opts,
        claude_big.to_string().as_bytes(),
        &rules,
        RECALL_TOTAL_TIMEOUT,
    )
    .await;
    assert_eq!(res_big.exit_code, 0);
    assert!(res_big.stderr_lines.iter().any(|l| l == SKILL_TOO_LONG));
    assert!(!res_big.stdout.contains("<rsia_skill_context "));

    // 7. 409 delivery_environment_mismatch -> exit 0, empty stdout, does NOT consume attempts or failures!
    prepare_mode.store(2, Ordering::SeqCst);
    let claude_409 = json!({
        "session_id": "sess-409",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "hello",
        "cwd": dir.path().to_str().unwrap()
    });
    for _ in 0..3 {
        let res_409 = run_recall(
            &claude_opts,
            claude_409.to_string().as_bytes(),
            &rules,
            RECALL_TOTAL_TIMEOUT,
        )
        .await;
        assert_eq!(res_409.exit_code, 0);
        assert!(res_409.stdout.is_empty());
    }
    prepare_mode.store(0, Ordering::SeqCst);
    let res_409_after = run_recall(
        &claude_opts,
        claude_409.to_string().as_bytes(),
        &rules,
        RECALL_TOTAL_TIMEOUT,
    )
    .await;
    assert_eq!(res_409_after.exit_code, 0);
    assert!(
        res_409_after.stdout.contains("<rsia_memory_context "),
        "409 conflict must not exhaust attempts or failure cap: {res_409_after:?}"
    );

    // 8. Unreachable / stalled serve -> exit 0, empty stdout, returns within 2s budget!
    let stall_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_ep = format!("http://127.0.0.1:{}", stall_l.local_addr().unwrap().port());
    let stall_srv = tokio::spawn(async move {
        let app = Router::new().route(
            "/v2/health",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                StatusCode::OK
            }),
        );
        let _ = axum::serve(stall_l, app).await;
    });
    let stall_in = json!({
        "schema": "rsia.hook_input.v1",
        "session_id": "sess-stall-1",
        "prompt": "hello stalled serve",
        "event": "user_prompt",
        "cwd": dir.path().to_str().unwrap(),
        "host_model": null,
        "host_version": null
    });
    let stall_opts = RecallRequestOptions {
        endpoint: stall_ep,
        token_file: tok_file,
        tool: Tool::Generic,
        part: RecallPart::All,
        state_dir: state_root,
        bank_id: None,
        scopes: vec![],
    };
    let t0 = Instant::now();
    let res_stall = run_recall(
        &stall_opts,
        stall_in.to_string().as_bytes(),
        &rules,
        RECALL_TOTAL_TIMEOUT,
    )
    .await;
    let elapsed = t0.elapsed();
    assert_eq!(res_stall.exit_code, 0);
    assert!(res_stall.stdout.is_empty());
    assert!(
        elapsed >= Duration::from_millis(1_800) && elapsed < Duration::from_secs(3),
        "recall must honor 2s budget: {elapsed:?}"
    );
    let status_s: Value = serde_json::from_str(res_stall.stderr_lines.last().unwrap()).unwrap();
    assert_eq!(status_s["status"], "failed");

    stall_srv.abort();
    srv.abort();
}

#[test]
fn compact_count_state_file_matches_state_counters_norm_vectors() {
    use evo_bridge::recall::{HOOK_COMPACT_COUNT_SCHEMA, read_compactions};
    use evo_bridge::recall_gate::request_n;

    let raw = std::fs::read_to_string(
        support::schema_check::repo_root()
            .join("docs/phase2/norms/n8-client-local-formats/vectors/state-counters.json"),
    )
    .expect("read state-counters.json");
    let vec_doc: Value = serde_json::from_str(&raw).expect("parse state-counters.json");

    let dir = TempDir::new().unwrap();
    for case in vec_doc["compact_count"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let path = dir.path().join(format!("{name}.compact.json"));
        if let Some(body) = case["file_utf8"].as_str() {
            std::fs::write(&path, body).unwrap();
        }
        let expected_n = case["n"].as_u64().unwrap();
        let actual_n = read_compactions(&path);
        assert_eq!(actual_n, expected_n, "compact_count vector {name}");
        if let Some(expected_key_n) = case.get("key_n").and_then(Value::as_u64) {
            assert_eq!(request_n(actual_n), expected_key_n, "key_n for {name}");
        }
    }

    // Wrong schema or unknown keys must fail closed to 0.
    let bad_schema = dir.path().join("bad_schema.compact.json");
    std::fs::write(&bad_schema, r#"{"n":5,"schema":"rsia.wrong.v1"}"#).unwrap();
    assert_eq!(read_compactions(&bad_schema), 0);

    let extra_key = dir.path().join("extra_key.compact.json");
    std::fs::write(
        &extra_key,
        format!(r#"{{"n":5,"schema":"{HOOK_COMPACT_COUNT_SCHEMA}","extra":1}}"#),
    )
    .unwrap();
    assert_eq!(read_compactions(&extra_key), 0);

    // Written compact count matches the exact wire serialization in state-counters.json.
    let expected_wire = vec_doc["compact_count"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "three")
        .unwrap()["file_utf8"]
        .as_str()
        .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let state_root = dir.path().join("state");
    let opts = RecallRequestOptions {
        endpoint: "http://127.0.0.1:1".into(),
        token_file: dir.path().join("tok"),
        tool: Tool::Generic,
        part: RecallPart::All,
        state_dir: state_root.clone(),
        bank_id: None,
        scopes: vec![],
    };
    let rules = TripwireSet::compiled();
    let compact_in = json!({
        "schema": "rsia.hook_input.v1",
        "session_id": "sess-compact-vec",
        "prompt": "",
        "event": "post_compact",
        "cwd": dir.path().to_str().unwrap(),
        "host_model": null,
        "host_version": null
    });
    for _ in 0..3 {
        let res = rt.block_on(run_recall(
            &opts,
            compact_in.to_string().as_bytes(),
            &rules,
            RECALL_TOTAL_TIMEOUT,
        ));
        assert_eq!(res.exit_code, 0);
    }
    let sid = evo_bridge::scope::derive_session_id(Tool::Generic, "sess-compact-vec").unwrap();
    let compact_path = state_root
        .join("generic")
        .join(format!("{}.compact.json", sid.as_str()));
    let written = std::fs::read_to_string(&compact_path).unwrap();
    assert_eq!(written, expected_wire);
}

const RECALL_PROXY_CHILD_ENDPOINT: &str = "RSIA_TEST_RECALL_PROXY_ENDPOINT";
const RECALL_PROXY_CHILD_TOKEN_FILE: &str = "RSIA_TEST_RECALL_PROXY_TOKEN_FILE";
const RECALL_PROXY_CHILD_STATE_DIR: &str = "RSIA_TEST_RECALL_PROXY_STATE_DIR";

#[tokio::test]
async fn recall_ignores_http_https_all_proxy_env_vars() {
    use axum::http::header;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    if let (Ok(ep), Ok(tok_file), Ok(state_dir)) = (
        std::env::var(RECALL_PROXY_CHILD_ENDPOINT),
        std::env::var(RECALL_PROXY_CHILD_TOKEN_FILE),
        std::env::var(RECALL_PROXY_CHILD_STATE_DIR),
    ) {
        let rules = TripwireSet::compiled();
        let opts = RecallRequestOptions {
            endpoint: ep,
            token_file: PathBuf::from(tok_file),
            tool: Tool::Generic,
            part: RecallPart::All,
            state_dir: PathBuf::from(&state_dir),
            bank_id: None,
            scopes: vec!["proj:testscope".into()],
        };
        let input = json!({
            "schema": "rsia.hook_input.v1",
            "session_id": "sess-proxy-child-1",
            "prompt": "direct loopback",
            "event": "user_prompt",
            "cwd": state_dir,
            "host_model": null,
            "host_version": null
        });
        let res = run_recall(
            &opts,
            input.to_string().as_bytes(),
            &rules,
            RECALL_TOTAL_TIMEOUT,
        )
        .await;
        assert_eq!(res.exit_code, 0);
        assert!(
            res.stdout.contains("<rsia_memory_context "),
            "recall child must reach direct serve ignoring proxy env vars: {res:?}"
        );
        return;
    }

    let tok = "tok_recall_proxy_secret_0123456789abcdef";
    let dir = TempDir::new().unwrap();
    let tok_file = write_token_file(dir.path(), "agent.tok", &format!("{tok}\n"));
    let state_root = dir.path().join("st-proxy");

    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_tok_hits = Arc::new(AtomicUsize::new(0));
    let ph = proxy_hits.clone();
    let pth = proxy_tok_hits.clone();
    let proxy_app = Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
        let ph = ph.clone();
        let pth = pth.clone();
        async move {
            ph.fetch_add(1, Ordering::SeqCst);
            if req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains(tok))
            {
                pth.fetch_add(1, Ordering::SeqCst);
            }
            StatusCode::BAD_GATEWAY
        }
    });
    let proxy_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://127.0.0.1:{}", proxy_l.local_addr().unwrap().port());
    let proxy_srv = tokio::spawn(async move {
        let _ = axum::serve(proxy_l, proxy_app).await;
    });

    let direct_hits = Arc::new(AtomicUsize::new(0));
    let dh = direct_hits.clone();
    let direct_app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let dh = dh.clone();
                async move {
                    dh.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "caller": {"role": "agent", "ingress": "mcp_bridge"},
                            "memory_banks": [{"bank_id": "bank_1", "bank_epoch_id": "bep_1", "state": "active"}]
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "run": {"id": "run_proxy_direct_1"},
                        "skills": [],
                        "memory_context": {
                            "receipt_id": "rcpt_proxy_1",
                            "text": "<rsia_memory_context watermark=\"rsia-derived:0000000000000000000000000000000000000000000000000000000000000000\">\nok\n</rsia_memory_context>"
                        }
                    })),
                )
            }),
        );
    let direct_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_ep = format!("http://127.0.0.1:{}", direct_l.local_addr().unwrap().port());
    let direct_srv = tokio::spawn(async move {
        let _ = axum::serve(direct_l, direct_app).await;
    });

    let tok_str = tok_file.to_string_lossy().into_owned();
    let st_str = state_root.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "recall_ignores_http_https_all_proxy_env_vars",
                "--nocapture",
            ])
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("HTTP_PROXY", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("all_proxy", &proxy_url)
            .env(RECALL_PROXY_CHILD_ENDPOINT, &direct_ep)
            .env(RECALL_PROXY_CHILD_TOKEN_FILE, &tok_str)
            .env(RECALL_PROXY_CHILD_STATE_DIR, &st_str)
            .output()
            .expect("spawn child recall proxy test")
    })
    .await
    .unwrap();

    assert!(
        out.status.success(),
        "recall proxy child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(direct_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "recall must never contact HTTP_PROXY/HTTPS_PROXY/ALL_PROXY"
    );
    assert_eq!(
        proxy_tok_hits.load(Ordering::SeqCst),
        0,
        "recall must never send token to proxy"
    );

    direct_srv.abort();
    proxy_srv.abort();
}

#[tokio::test]
async fn recall_refuses_307_and_302_redirects_without_forwarding_token() {
    use axum::http::header;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tok = "tok_recall_redir_secret_0123456789abcdef";
    let dir = TempDir::new().unwrap();
    let tok_file = write_token_file(dir.path(), "agent.tok", &format!("{tok}\n"));
    let rules = TripwireSet::compiled();

    let second_hits = Arc::new(AtomicUsize::new(0));
    let second_tok_hits = Arc::new(AtomicUsize::new(0));
    let sh = second_hits.clone();
    let sth = second_tok_hits.clone();
    let second_app = Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
        let sh = sh.clone();
        let sth = sth.clone();
        async move {
            sh.fetch_add(1, Ordering::SeqCst);
            if req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains(tok))
            {
                sth.fetch_add(1, Ordering::SeqCst);
            }
            StatusCode::OK
        }
    });
    let second_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_url = format!("http://127.0.0.1:{}", second_l.local_addr().unwrap().port());
    let second_srv = tokio::spawn(async move {
        let _ = axum::serve(second_l, second_app).await;
    });

    for code in [StatusCode::TEMPORARY_REDIRECT, StatusCode::FOUND] {
        let target = format!("{second_url}/v2/health");
        let redir_app = Router::new().fallback(move || {
            let target = target.clone();
            async move { (code, [(header::LOCATION, target)], "") }
        });
        let redir_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_ep = format!("http://127.0.0.1:{}", redir_l.local_addr().unwrap().port());
        let redir_srv = tokio::spawn(async move {
            let _ = axum::serve(redir_l, redir_app).await;
        });

        let st = dir.path().join(format!("st-redir-{}", code.as_u16()));
        let opts = RecallRequestOptions {
            endpoint: redir_ep,
            token_file: tok_file.clone(),
            tool: Tool::Generic,
            part: RecallPart::All,
            state_dir: st,
            bank_id: None,
            scopes: vec!["proj:testscope".into()],
        };
        let input = json!({
            "schema": "rsia.hook_input.v1",
            "session_id": format!("sess-redir-{}", code.as_u16()),
            "prompt": "check redirect",
            "event": "user_prompt",
            "cwd": dir.path().to_str().unwrap(),
            "host_model": null,
            "host_version": null
        });
        let res = run_recall(
            &opts,
            input.to_string().as_bytes(),
            &rules,
            RECALL_TOTAL_TIMEOUT,
        )
        .await;
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.is_empty());
        assert_eq!(
            second_hits.load(Ordering::SeqCst),
            0,
            "recall must not follow {code} redirect to second address"
        );
        assert_eq!(
            second_tok_hits.load(Ordering::SeqCst),
            0,
            "recall must not leak token across {code} redirect"
        );
        redir_srv.abort();
    }

    second_srv.abort();
}
