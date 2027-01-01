//! Contract tests for `evo_bridge::capture` event conversion, path
//! normalization, G-1 redaction/truncation, state-dir locking, buffering,
//! batching, and `--print-request` (plan2:AM-24, plan2:AM-32, plan2:AM-42,
//! plan2:D-97, plan2:D-115, plan2:D-120, plan2:RV-73, plan2:RV-77,
//! plan2:RV-80).

use evo_bridge::capture::{
    BufferEvent, CaptureError, CapturePhase, EventKind, FlushDecision, Outcome,
    PrintRequestOptions, StatePaths, ToolClass, TraceEvent, TripwireSet, append_buffer_events,
    attestation_digest, build_print_request, claude_tool_class, convert_claude_code_hook,
    convert_generic_hook_event, derive_ingest_id, derive_intent_id, derive_trace_id,
    ensure_state_dir, normalize_worktree_paths, parse_claude_first_line_exit_code,
    parse_generic_hook_event, plan_batches, prepare_flush_batch, prune_stale_state_files,
    redact_and_truncate_event, run_compact_phase, run_event_phase, should_flush_on_tool_result,
    validate_capture_scopes,
};
use evo_bridge::mcp_config::Tool;
use evo_bridge::scope::derive_session_id;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::TempDir;

fn norms_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/phase2/norms/n8-client-local-formats")
}

fn load_vector(name: &str) -> Value {
    let path = norms_dir().join("vectors").join(name);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed reading norm vector {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid norm vector JSON")
}

fn test_tripwire() -> TripwireSet {
    TripwireSet::compiled()
}

fn test_github_secret() -> String {
    format!("ghp_{}", "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz123")
}

fn test_stripe_secret() -> String {
    format!("s{}_live_{}", "k", "aB3dE5fG7hJ9kL1mN2pQ4rS6")
}

#[test]
fn path_normalization_matches_all_12_norm_vectors_including_exact_tags() {
    let vec_json = load_vector("path-normalization.json");
    let root = vec_json["worktree_root"].as_str().unwrap();
    let cases = vec_json["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 12);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let expected = case["output"].as_str().unwrap();
        let actual = normalize_worktree_paths(input, root);
        assert_eq!(
            actual, expected,
            "path-normalization vector `{name}` failed"
        );
    }

    // Verify `<rsia_skill_context` protected span as well and nested non-root prefix boundary.
    let skill_case = "see /home/u/repo/a.rs\n<rsia_skill_context watermark=\"x\">\n/home/u/repo/b.rs\n</rsia_skill_context>\n/home/u/repo/c.rs";
    assert_eq!(
        normalize_worktree_paths(skill_case, "/home/u/repo"),
        "see a.rs\n<rsia_skill_context watermark=\"x\">\n/home/u/repo/b.rs\n</rsia_skill_context>\nc.rs"
    );
    assert_eq!(
        normalize_worktree_paths("/other/home/u/repo/a.rs", "/home/u/repo"),
        "/other/home/u/repo/a.rs"
    );
}

#[test]
fn capture_lines_jcs_serialization_matches_norm_vectors_byte_for_byte() {
    let vec_json = load_vector("capture-lines.json");
    let cases = vec_json["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let ev: TraceEvent = serde_json::from_value(case["event"].clone()).unwrap();
        let expected_event_line = case["event_line_utf8"].as_str().unwrap();
        let expected_buffer_line = case["buffer_line_utf8"].as_str().unwrap();

        assert_eq!(
            ev.to_event_line_utf8(),
            expected_event_line,
            "event_line_utf8 mismatch for {name}"
        );
        let buf: BufferEvent = ev.into();
        assert_eq!(
            buf.to_buffer_line_utf8(),
            expected_buffer_line,
            "buffer_line_utf8 mismatch for {name}"
        );
    }
}

#[test]
fn claude_code_conversion_matches_norm_vectors_and_rejects_schema_drift() {
    let vec_json = load_vector("claude-code-conversion.json");

    for entry in vec_json["tool_class"].as_array().unwrap() {
        let tool_name = entry["tool_name"].as_str().unwrap();
        let expected_class = entry["tool_class"].as_str().unwrap();
        assert_eq!(
            claude_tool_class(tool_name).as_str(),
            expected_class,
            "tool_class mismatch for {tool_name}"
        );
    }

    for entry in vec_json["outcome"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let hook_event = entry["hook_event"].as_str().unwrap();
        let expected_outcome = entry["outcome"].as_str().unwrap();
        let expected_code = entry["exit_code"].as_i64();

        if let Some(err_text) = entry["error"].as_str() {
            assert_eq!(
                parse_claude_first_line_exit_code(err_text),
                expected_code,
                "exit code mismatch for {name}"
            );
        }

        let payload = if hook_event == "PostToolUse" {
            json!({
                "session_id": "example-host-session-0001",
                "hook_event_name": "PostToolUse",
                "cwd": "/home/u/repo",
                "tool_name": "Bash",
                "tool_use_id": "call-1",
                "tool_input": {"command": "cargo test"},
                "tool_response": {"stdout": "ok"}
            })
        } else {
            json!({
                "session_id": "example-host-session-0001",
                "hook_event_name": "PostToolUseFailure",
                "cwd": "/home/u/repo",
                "tool_name": "Bash",
                "tool_use_id": "call-2",
                "tool_input": {"command": "cargo test"},
                "error": entry["error"]
            })
        };

        let converted = convert_claude_code_hook(payload.to_string().as_bytes())
            .unwrap_or_else(|e| panic!("case {name} failed: {e}"));
        assert_eq!(converted.events.len(), 2);
        assert_eq!(converted.events[0].kind, EventKind::ToolCall);
        assert_eq!(converted.events[1].kind, EventKind::ToolResult);
        assert_eq!(
            converted.events[1].outcome.map(Outcome::as_str),
            Some(expected_outcome)
        );
        assert_eq!(converted.events[1].exit_code, expected_code);
    }

    // Schema drift / missing required fields MUST fail with `payload_schema_changed`, never guess.
    for drifted in [
        r#"{"session_id":"s1","tool_name":"Bash"}"#,
        r#"{"hook_event_name":"PostToolUse","tool_name":"Bash"}"#,
        r#"{"session_id":"s1","hook_event_name":"PostToolUse"}"#,
        r#"{"session_id":"s1","hook_event_name":"UnknownHook","tool_name":"Bash"}"#,
        r#"not json"#,
    ] {
        let err = convert_claude_code_hook(drifted.as_bytes())
            .expect_err(&format!("drifted payload must fail: {drifted}"));
        assert_eq!(err.code(), "payload_schema_changed");
        assert!(matches!(err, CaptureError::PayloadSchemaChanged));
    }
}

#[test]
fn generic_hook_event_v1_strict_validation_and_conversion() {
    // Valid tool_result event converts into [tool_call, tool_result].
    let valid_tool_result = json!({
        "schema": "rsia.hook_event.v1",
        "session_id": "host-sid-1",
        "event": "tool_result",
        "cwd": "/home/u/repo",
        "payload": {
            "tool_class": "exec",
            "call_id": "c-1",
            "command": "cargo test /home/u/repo/src/lib.rs",
            "path": "/home/u/repo/src/lib.rs",
            "outcome": "ok",
            "exit_code": 0,
            "content": "passed"
        }
    });
    let (phase, converted) =
        convert_generic_hook_event(valid_tool_result.to_string().as_bytes()).unwrap();
    assert_eq!(phase, CapturePhase::Event);
    assert_eq!(converted.events.len(), 2);
    assert_eq!(converted.events[0].kind, EventKind::ToolCall);
    assert_eq!(converted.events[1].kind, EventKind::ToolResult);
    assert_eq!(converted.events[1].tool_class, Some(ToolClass::Exec));
    assert_eq!(converted.events[1].exit_code, Some(0));

    // All 5 event values map to exact CapturePhase values.
    for (ev_name, expected_phase) in [
        ("session_start", CapturePhase::Start),
        ("assistant_turn", CapturePhase::Flush),
        ("pre_compact", CapturePhase::Compact),
        ("session_end", CapturePhase::End),
    ] {
        let body = json!({
            "schema": "rsia.hook_event.v1",
            "session_id": "host-sid-1",
            "event": ev_name,
            "cwd": "/home/u/repo"
        });
        let parsed = parse_generic_hook_event(body.to_string().as_bytes()).unwrap();
        assert_eq!(parsed.phase(), expected_phase);
    }

    // Rejections: unknown key, missing key, duplicate key, >1 MiB, invalid UTF-8, relative cwd,
    // unknown event, missing payload on tool_result, missing field inside payload.
    let too_big = format!(
        r#"{{"schema":"rsia.hook_event.v1","session_id":"s","event":"session_end","cwd":"/a","extra":"{}"}}"#,
        "x".repeat(1_048_577)
    );
    for (label, raw) in [
        (
            "unknown_key",
            br#"{"schema":"rsia.hook_event.v1","session_id":"s","event":"session_end","cwd":"/a","bogus":1}"#.as_slice(),
        ),
        (
            "missing_cwd",
            br#"{"schema":"rsia.hook_event.v1","session_id":"s","event":"session_end"}"#.as_slice(),
        ),
        (
            "duplicate_key",
            br#"{"schema":"rsia.hook_event.v1","session_id":"s","session_id":"s2","event":"session_end","cwd":"/a"}"#.as_slice(),
        ),
        ("oversized", too_big.as_bytes()),
        ("invalid_utf8", &[0xff, 0xfe, 0xfd]),
        (
            "relative_cwd",
            br#"{"schema":"rsia.hook_event.v1","session_id":"s","event":"session_end","cwd":"rel/dir"}"#.as_slice(),
        ),
        (
            "unknown_event",
            br#"{"schema":"rsia.hook_event.v1","session_id":"s","event":"turn_finish","cwd":"/a"}"#.as_slice(),
        ),
        (
            "wrong_schema",
            br#"{"schema":"rsia.hook_event.v2","session_id":"s","event":"session_end","cwd":"/a"}"#.as_slice(),
        ),
        (
            "tool_result_missing_payload",
            br#"{"schema":"rsia.hook_event.v1","session_id":"s","event":"tool_result","cwd":"/a"}"#.as_slice(),
        ),
        (
            "tool_result_missing_payload_field",
            br#"{"schema":"rsia.hook_event.v1","session_id":"s","event":"tool_result","cwd":"/a","payload":{"tool_class":"exec","call_id":"1","command":null,"path":null,"outcome":"ok","exit_code":0}}"#.as_slice(),
        ),
    ] {
        let err = parse_generic_hook_event(raw)
            .expect_err(&format!("generic input case `{label}` must be rejected"));
        assert_eq!(err.cli_exit_code(), 1, "capture generic error must exit 1, never 2");
    }
}

#[test]
fn capture_ids_batching_and_state_filenames_match_all_norm_vectors() {
    // 1. capture-ids.json
    let ids = load_vector("capture-ids.json");
    for case in ids["cases"].as_array().unwrap() {
        let kind = case["kind"].as_str().unwrap();
        let sid = case["input"]["session_id"].as_str().unwrap();
        let batch = case["input"]["batch"].as_u64().unwrap();
        let expected = case["value"].as_str().unwrap();
        let actual = match kind {
            "ingest_id" => derive_ingest_id(sid, batch),
            "intent_id" => derive_intent_id(sid, batch),
            "trace_id" => derive_trace_id(sid, batch),
            other => panic!("unexpected id kind {other}"),
        };
        assert_eq!(actual, expected, "{kind} batch={batch} sid={sid}");
    }
    let att_body = ids["attestation"]["body_utf8"].as_str().unwrap();
    let att_sha = ids["attestation"]["sha256"].as_str().unwrap();
    assert_eq!(attestation_digest(att_body.as_bytes()), att_sha);

    // 2. capture-batching.json
    let batching = load_vector("capture-batching.json");
    for case in batching["cases"].as_array().unwrap() {
        let buffered = case["buffered"].as_u64().unwrap() as usize;
        let expected_sizes: Vec<usize> = case["batch_sizes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as usize)
            .collect();
        let expected_diff_batch = case["diff_on_batch"].as_u64().map(|v| v as usize);
        let plan = plan_batches(buffered);
        assert_eq!(plan.batch_sizes, expected_sizes);
        assert_eq!(plan.diff_on_batch, expected_diff_batch);
    }
    for pi_case in batching["pi_tool_result_cases"].as_array().unwrap() {
        let name = pi_case["name"].as_str().unwrap();
        let tool: Tool = pi_case["tool"].as_str().unwrap().parse().unwrap();
        let events = pi_case["buffered_events"].as_u64().unwrap() as usize;
        let bytes = pi_case["buffered_bytes"].as_u64().unwrap() as usize;
        let expected_net = pi_case["network"].as_bool().unwrap();
        assert_eq!(
            should_flush_on_tool_result(tool, events, bytes),
            expected_net,
            "pi_tool_result_cases `{name}` mismatch"
        );
    }

    // 3. state-filenames.json
    let filenames = load_vector("state-filenames.json");
    for case in filenames["cases"].as_array().unwrap() {
        let root = Path::new(case["state_dir"].as_str().unwrap());
        let tool: Tool = case["tool"].as_str().unwrap().parse().unwrap();
        let host_sid = case["host_session_id"].as_str().unwrap();
        let expected_sid = case["session_id"].as_str().unwrap();
        let sid = derive_session_id(tool, host_sid).unwrap();
        assert_eq!(sid.as_str(), expected_sid);

        let paths = StatePaths::new(root, tool, &sid);
        assert_eq!(
            paths.tool_dir,
            PathBuf::from(case["directory"].as_str().unwrap())
        );
        let files = case["files"].as_object().unwrap();
        assert_eq!(
            paths.recall_all,
            PathBuf::from(files["recall_all"].as_str().unwrap())
        );
        assert_eq!(
            paths.recall_memory,
            PathBuf::from(files["recall_memory"].as_str().unwrap())
        );
        assert_eq!(
            paths.recall_skills,
            PathBuf::from(files["recall_skills"].as_str().unwrap())
        );
        assert_eq!(
            paths.recall_notices,
            PathBuf::from(files["recall_notices"].as_str().unwrap())
        );
        assert_eq!(
            paths.compact,
            PathBuf::from(files["compact"].as_str().unwrap())
        );
        assert_eq!(
            paths.events,
            PathBuf::from(files["events"].as_str().unwrap())
        );
        assert_eq!(paths.lock, PathBuf::from(files["lock"].as_str().unwrap()));
        assert_eq!(
            paths.pending(1),
            paths
                .tool_dir
                .join(format!("{expected_sid}.1.pending.json"))
        );
    }
}

#[test]
fn g1_redacts_before_truncating_keeps_error_head_tail_and_uses_compiled_rules() {
    // 1. Compiled-in tripwire rules work without reading any file from disk.
    let rules = test_tripwire();
    let gh = test_github_secret();
    let stripe = test_stripe_secret();

    // 2. Redaction happens BEFORE truncation: secret straddling truncation boundary is fully redacted.
    let error_event = BufferEvent {
        call_id: Some("c1".into()),
        command: Some("pytest /home/u/repo/tests/test_x.py".into()),
        content: Some(format!(
            "FIRST_ERR_LINE: failed with {gh}\n{}\nLAST_ERR_LINE: AssertionError {stripe}",
            "middle noise line\n".repeat(40)
        )),
        exit_code: Some(1),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Error),
        path: Some("/home/u/repo/tests/test_x.py".into()),
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    let processed = redact_and_truncate_event(&error_event, Some("/home/u/repo"), &rules, 220);
    assert_eq!(processed.exit_code, Some(1));
    assert_eq!(processed.outcome, Some(Outcome::Error));
    assert_eq!(processed.path.as_deref(), Some("tests/test_x.py"));
    let content = processed.content.as_deref().unwrap();
    assert!(
        content.len() <= 220,
        "truncated content exceeded cap: {}",
        content.len()
    );
    assert!(!content.contains(&gh), "secret leaked!");
    assert!(!content.contains(&stripe), "api key leaked!");
    assert!(
        content.contains("FIRST_ERR_LINE"),
        "error first line lost: {content}"
    );
    assert!(
        content.contains("LAST_ERR_LINE"),
        "error last line lost: {content}"
    );
    assert!(content.contains("[REDACTED:github_token]"));

    // 3. Item 8 (kills M14): secrets physically straddling the exact truncation
    //    boundary on BOTH Outcome::Ok and Outcome::Error. If truncation ran
    //    before redaction, only a short prefix/suffix would survive, failing
    //    regex length minimums and leaking raw secret bytes.
    let ok_prefix = "ok-pad-".repeat(6); // 42 bytes
    let ok_event = BufferEvent {
        call_id: Some("c-straddle-ok".into()),
        command: None,
        content: Some(format!("{ok_prefix}{gh} trailing text after cut")),
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    // Cap at 60 bytes so the 40-byte `ghp_...` token (bytes 42..82) straddles byte 60.
    let ok_proc = redact_and_truncate_event(&ok_event, None, &rules, 60);
    let ok_out = ok_proc.content.as_deref().unwrap();
    assert!(ok_out.len() <= 60, "len={}", ok_out.len());
    assert!(
        !ok_out.contains(&gh[..16]),
        "raw secret prefix leaked across Ok truncation cut: {ok_out}"
    );
    assert!(
        ok_out.contains("[REDACTED:github_"),
        "expected redaction marker in Ok truncated output: {ok_out}"
    );

    // Error head+tail truncation: place `gh` straddling the head cut (~byte 60)
    // and `stripe` straddling the tail cut inside a long multi-line error body.
    let err_head_prefix = "FIRST_ERR_HEAD:".to_owned() + &"x".repeat(45); // 60 bytes
    let err_tail_suffix = "y".repeat(40) + ":END";
    let err_straddle = BufferEvent {
        call_id: Some("c-straddle-err".into()),
        command: None,
        content: Some(format!(
            "{err_head_prefix}{gh}\n{}\n{stripe}{err_tail_suffix}",
            "middle-noise-line\n".repeat(30)
        )),
        exit_code: Some(1),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Error),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    let err_proc = redact_and_truncate_event(&err_straddle, None, &rules, 140);
    let err_out = err_proc.content.as_deref().unwrap();
    assert!(err_out.len() <= 140, "len={}", err_out.len());
    assert!(
        !err_out.contains(&gh[..12]),
        "raw github secret prefix leaked across Error head cut: {err_out}"
    );
    assert!(
        !err_out.contains(&stripe[stripe.len() - 12..]),
        "raw stripe secret suffix leaked across Error tail cut: {err_out}"
    );
}

#[test]
fn buffer_locking_event_compact_flush_and_print_request_enforce_zero_network_and_safety() {
    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("state");
    let sid = derive_session_id(Tool::ClaudeCode, "session-lock-test").unwrap();
    let paths = StatePaths::new(&state_root, Tool::ClaudeCode, &sid);
    let rules = test_tripwire();

    // 1. `event` phase creates 0700 state dirs and 0600 events.jsonl without any network call.
    let gh = test_github_secret();
    let hook_payload = json!({
        "session_id": "session-lock-test",
        "hook_event_name": "PostToolUse",
        "cwd": "/home/u/repo",
        "tool_name": "Bash",
        "tool_use_id": "c-1",
        "tool_input": {"command": "cargo test /home/u/repo/src/a.rs"},
        "tool_response": {"stdout": format!("ok {gh}")}
    });
    let appended = run_event_phase(
        &state_root,
        Tool::ClaudeCode,
        hook_payload.to_string().as_bytes(),
        Some("/home/u/repo"),
        &rules,
        Duration::from_millis(200),
    )
    .expect("event phase must succeed");
    assert_eq!(appended.appended_events, 2);
    assert!(!appended.should_flush);
    #[cfg(unix)]
    {
        assert_eq!(
            fs::metadata(&state_root).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(&paths.tool_dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(&paths.events).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
    let raw_buf = fs::read_to_string(&paths.events).unwrap();
    assert!(!raw_buf.contains(&gh));
    assert!(raw_buf.contains("[REDACTED:github_token]"));
    assert!(raw_buf.contains("cargo test src/a.rs"));

    // 2. `compact` phase does NOT touch `.compact.json` and does NOT touch network.
    run_compact_phase(&state_root, Tool::ClaudeCode).expect("compact is a safe no-op");
    assert!(!paths.compact.exists());

    // 3. Held exclusive lock on `<session_id>.lock` -> append fails with LockContended and
    //    leaves `<session_id>.events.jsonl` byte-for-byte untouched!
    let before_bytes = fs::read(&paths.events).unwrap();
    let held_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&paths.lock)
        .unwrap();
    held_lock.try_lock().expect("acquire exclusive test lock");

    let lock_err = append_buffer_events(
        &paths,
        &[BufferEvent {
            call_id: Some("blocked".into()),
            command: None,
            content: Some("must not write".into()),
            exit_code: Some(0),
            kind: EventKind::ToolResult,
            outcome: Some(Outcome::Ok),
            path: None,
            role: None,
            tool_class: Some(ToolClass::Other),
        }],
        Duration::from_millis(60),
    )
    .expect_err("contended lock must refuse write");
    assert!(matches!(lock_err, CaptureError::LockContended));
    assert_eq!(fs::read(&paths.events).unwrap(), before_bytes);
    drop(held_lock);

    // 4. `flush` below threshold returns BelowThreshold and leaves buffer intact.
    let flush_below = prepare_flush_batch(&paths, Duration::from_millis(200)).unwrap();
    assert!(matches!(
        flush_below,
        FlushDecision::BelowThreshold {
            buffered_events: 2,
            ..
        }
    ));
    assert_eq!(fs::read(&paths.events).unwrap(), before_bytes);

    // 5. `--print-request`: valid ONLY with `--phase end`, zero network, zero pending files,
    //    valid `rsia.memory_ingest.v1` JSON with `role_tag="main"` and `event_index=0..n`.
    let bad_phase = build_print_request(
        &paths,
        &PrintRequestOptions {
            phase: CapturePhase::Event,
            bank_id: "bank-1".into(),
            bank_epoch_id: "epoch-1".into(),
            run_id: "run-1".into(),
            target_scope: "proj:3d6616fc5184f154f01ace6a707c2465".into(),
            batch: 1,
            workspace_diff: None,
        },
        Duration::from_millis(200),
    )
    .expect_err("--print-request outside end phase must fail");
    assert_eq!(bad_phase.cli_exit_code(), 1);

    let printed = build_print_request(
        &paths,
        &PrintRequestOptions {
            phase: CapturePhase::End,
            bank_id: "bank-1".into(),
            bank_epoch_id: "epoch-1".into(),
            run_id: "run-1".into(),
            target_scope: "proj:3d6616fc5184f154f01ace6a707c2465".into(),
            batch: 1,
            workspace_diff: None,
        },
        Duration::from_millis(200),
    )
    .expect("--print-request with end phase must succeed");
    assert!(!printed.trimmed);
    assert!(
        !paths.pending(1).exists(),
        "--print-request must never write pending file"
    );
    let req_json: Value = serde_json::from_str(&printed.json).unwrap();
    assert_eq!(req_json["schema_version"], "rsia.memory_ingest.v1");
    assert_eq!(req_json["role_tag"], "main");
    assert_eq!(
        req_json["scope_id"],
        "proj:3d6616fc5184f154f01ace6a707c2465"
    );
    assert_eq!(req_json["ingest_id"], derive_ingest_id(sid.as_str(), 1));
    assert_eq!(req_json["trace_events"].as_array().unwrap().len(), 2);
    assert_eq!(req_json["trace_events"][0]["event_index"], 0);
    assert_eq!(req_json["trace_events"][1]["event_index"], 1);

    // 6. Multi-scope and reserved `sess:` / `@session` rejected strictly.
    assert!(validate_capture_scopes(&[]).is_ok());
    assert!(validate_capture_scopes(&["proj:3d6616fc5184f154f01ace6a707c2465".into()]).is_ok());
    assert!(validate_capture_scopes(&["a".into(), "b".into()]).is_err());
    assert!(validate_capture_scopes(&["sess:deadbeef".into()]).is_err());
    assert!(validate_capture_scopes(&["@session".into()]).is_err());

    // 7. Insecure state dir permissions (0755) or symlink rejected with zero writes.
    #[cfg(unix)]
    {
        let bad_dir = dir.path().join("bad_mode_dir");
        fs::create_dir(&bad_dir).unwrap();
        fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            ensure_state_dir(&bad_dir),
            Err(CaptureError::StateDirInvalid)
        ));

        let link_dir = dir.path().join("link_dir");
        symlink(&state_root, &link_dir).unwrap();
        assert!(matches!(
            ensure_state_dir(&link_dir),
            Err(CaptureError::StateDirInvalid)
        ));
    }

    // 8. 30-day pruning removes only stale session files and leaves unrelated files untouched.
    let unrelated = paths.tool_dir.join("keep-me.txt");
    fs::write(&unrelated, b"unrelated").unwrap();
    let pruned = prune_stale_state_files(&paths.tool_dir, Duration::from_secs(0)).unwrap();
    assert!(pruned >= 1);
    assert!(unrelated.exists(), "unrelated file must never be pruned");
}

#[test]
fn g1_print_request_drops_diff_trims_long_ok_outputs_first_and_head_drops_over_2mib() {
    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("state");
    let sid = derive_session_id(Tool::ClaudeCode, "session-2mib-test").unwrap();
    let paths = StatePaths::new(&state_root, Tool::ClaudeCode, &sid);
    ensure_state_dir(&state_root).unwrap();
    ensure_state_dir(&paths.tool_dir).unwrap();

    // Populate > 2 MiB: 30 huge `ok` exec events (80 KiB each = ~2.4 MiB) + 1 small error event at end.
    let mut events = Vec::new();
    for i in 0..30 {
        events.push(BufferEvent {
            call_id: Some(format!("ok-{i}")),
            command: Some(format!("cat big-{i}.log")),
            content: Some("O".repeat(80 * 1024)),
            exit_code: Some(0),
            kind: EventKind::ToolResult,
            outcome: Some(Outcome::Ok),
            path: None,
            role: None,
            tool_class: Some(ToolClass::Exec),
        });
    }
    events.push(BufferEvent {
        call_id: Some("err-last".into()),
        command: Some("cargo test".into()),
        content: Some("FIRST_ERR\nLAST_ERR".into()),
        exit_code: Some(101),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Error),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    });
    append_buffer_events(&paths, &events, Duration::from_millis(200)).unwrap();

    let printed = build_print_request(
        &paths,
        &PrintRequestOptions {
            phase: CapturePhase::End,
            bank_id: "bank-1".into(),
            bank_epoch_id: "epoch-1".into(),
            run_id: "run-1".into(),
            target_scope: "proj:3d6616fc5184f154f01ace6a707c2465".into(),
            batch: 1,
            workspace_diff: Some(json!({
                "step_key": "session",
                "turn": 0,
                "pre_tree_sha": "a".repeat(40),
                "post_tree_sha": "b".repeat(40),
                "worktree_side": "none",
                "worktree_state_sha256": null,
                "diff": "D".repeat(500 * 1024),
                "patch_sha256": "c".repeat(64),
                "exact_replayable": true,
                "gap_reasons": []
            })),
        },
        Duration::from_millis(200),
    )
    .expect("oversized print request must fit <= 2 MiB via G-1 compaction");

    assert!(
        printed.json.len() <= 2 * 1024 * 1024,
        "request exceeded 2 MiB: {} bytes",
        printed.json.len()
    );
    let req_json: Value = serde_json::from_str(&printed.json).unwrap();
    // Diff dropped first when over 2 MiB.
    assert!(req_json["workspace_diff_attachment"].is_null());
    // Final error event preserved intact with exit_code & outcome!
    let evs = req_json["trace_events"].as_array().unwrap();
    let last = evs.last().unwrap();
    assert_eq!(last["call_id"], "err-last");
    assert_eq!(last["exit_code"], 101);
    assert_eq!(last["outcome"], "error");
    assert_eq!(last["content"], "FIRST_ERR\nLAST_ERR");
}

#[test]
fn prepare_flush_batch_slices_at_2000_when_threshold_reached_and_truncates_buffer() {
    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("state");
    let sid = derive_session_id(Tool::ClaudeCode, "session-flush-2005").unwrap();
    let paths = StatePaths::new(&state_root, Tool::ClaudeCode, &sid);
    ensure_state_dir(&state_root).unwrap();
    ensure_state_dir(&paths.tool_dir).unwrap();

    let evs: Vec<BufferEvent> = (0..2005)
        .map(|i| BufferEvent {
            call_id: Some(format!("c-{i}")),
            command: Some("true".into()),
            content: Some("ok".into()),
            exit_code: Some(0),
            kind: EventKind::ToolResult,
            outcome: Some(Outcome::Ok),
            path: None,
            role: None,
            tool_class: Some(ToolClass::Exec),
        })
        .collect();
    append_buffer_events(&paths, &evs, Duration::from_millis(200)).unwrap();

    let decision = prepare_flush_batch(&paths, Duration::from_millis(200)).unwrap();
    match decision {
        FlushDecision::ReadyBatch {
            events,
            remaining_events,
        } => {
            assert_eq!(events.len(), 2000);
            assert_eq!(remaining_events, 5);
            assert_eq!(events[0].call_id.as_deref(), Some("c-0"));
            assert_eq!(events[1999].call_id.as_deref(), Some("c-1999"));
        }
        other => panic!("expected ReadyBatch, got {other:?}"),
    }

    let remaining =
        evo_bridge::capture::read_buffer_events(&paths, Duration::from_millis(200)).unwrap();
    assert_eq!(remaining.len(), 5);
    assert_eq!(remaining[0].call_id.as_deref(), Some("c-2000"));
    assert_eq!(remaining[4].call_id.as_deref(), Some("c-2004"));
}
