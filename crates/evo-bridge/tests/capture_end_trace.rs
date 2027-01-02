//! Contract and integration tests for `rsia capture` lifecycle: client-side
//! four-step echo stripping, trusted trace assembly & daily UTC quota, `run_id`
//! lookup, `promote_scope` `payload_sha256`, real `rsia-checkpoint` +
//! `RSIA_CHECKPOINT_STATE_DIR` and ref cleanup, `RunningMock` full
//! `start -> event -> flush -> end` pipeline, 503 retries, 400/413 quarantine,
//! 403 `promotion_disabled`, 409 `epoch_mismatch`, and legacy session sweep
//! (plan2:AM-24, plan2:AM-32, plan2:AM-57, plan2:D-64, plan2:D-83, plan2:D-97,
//! plan2:D-115, plan2:D-120, plan2:D-121, plan2:ER-27, plan2:RV-58,
//! plan2:RV-67, plan2:RV-73, plan2:RV-76, plan2:RV-77, plan2:RV-80).

#[allow(dead_code)]
mod support;

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use evo_bridge::capture::{
    CaptureCliOptions, CapturePhase, CaptureRuntimeConfig, EventKind, HOOK_CAPTURE_STATE_SCHEMA,
    HOOK_TRACE_QUOTA_SCHEMA, MAX_REJECTED_PENDING_FILES, Outcome, PromoteRecordSelection,
    RunIdSource, StatePaths, TRUSTED_TRACE_BODY_MAX_BYTES, TRUSTED_TRACE_REQUEST_MAX_BYTES,
    ToolClass, TraceEvent, TraceQuotaOutcome, TraceQuotaState, TrustedTraceBuildError,
    assemble_trusted_trace_from_lines, build_trusted_trace_submission, classify_trace_outcome,
    compute_promotion_payload_sha256, contains_forbidden_echo_tag, derive_ingest_id,
    derive_intent_id, derive_trace_id, format_source_header, parse_capture_cli_args,
    prune_unlinked_buffers, quarantine_rejected_pending, redact_and_truncate_event,
    resolve_session_run_id, run_capture, strip_and_redact_trace_event, strip_echo_field,
    strip_echo_field_with_ranges, try_consume_trace_quota,
};
use evo_bridge::mcp_config::Tool;
use evo_bridge::recall::HOOK_RECALL_STATE_SCHEMA;
use evo_bridge::scope::{derive_project_scope_from_cwd, derive_session_id};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use support::mock_serve::{MockConfig, RunningMock};
use support::schema_check::repo_root;
use tempfile::TempDir;
use tokio::net::TcpListener;

const HOST_TOKEN: &str = "tok_capture_host_secret_0123456789abcdef";

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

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

fn write_recall_state(path: &Path, run_id: &str) {
    let body = json!({
        "schema": HOOK_RECALL_STATE_SCHEMA,
        "n": 1,
        "attempts": 1,
        "consecutive_failures": 0,
        "status": "delivered",
        "run_id": run_id,
        "receipt_id": "rcpt_test_1",
        "delivered_parts": ["memory"],
        "output_finding_keys": []
    });
    write_mode_0600(path, body.to_string().as_bytes());
}

fn locate_checkpoint_bin() -> PathBuf {
    let candidate = repo_root().join("target/debug/rsia-checkpoint");
    assert!(
        candidate.is_file(),
        "rsia-checkpoint binary missing at {}; run `cargo build --locked -p rsia-checkpoint` first",
        candidate.display()
    );
    candidate
}

fn init_git_repo(dir: &Path) {
    let run_git = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn git");
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    fs::write(dir.join(".gitignore"), "*.ignored\n").unwrap();
    fs::write(dir.join("app.txt"), "initial line\n").unwrap();
    // Ignored file whose name gets recorded in capture-pre's checkpoint record (plan2:D-37).
    fs::write(dir.join("secret-name.ignored"), "ignored data\n").unwrap();
    run_git(&["add", ".gitignore", "app.txt"]);
    run_git(&["commit", "-q", "-m", "initial"]);
}

fn git_ref_exists(dir: &Path, ref_name: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "-q", "--verify", ref_name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn parse_trace_event_shorthand(val: &Value, idx: usize) -> TraceEvent {
    let kind = match val["kind"].as_str().unwrap() {
        "message" => EventKind::Message,
        "tool_call" => EventKind::ToolCall,
        "tool_result" => EventKind::ToolResult,
        "file_change" => EventKind::FileChange,
        other => panic!("unexpected kind {other}"),
    };
    let tool_class = val
        .get("tool_class")
        .and_then(Value::as_str)
        .map(|s| match s {
            "exec" => ToolClass::Exec,
            "read" => ToolClass::Read,
            "search" => ToolClass::Search,
            "edit" => ToolClass::Edit,
            "other" => ToolClass::Other,
            other => panic!("unexpected tool_class {other}"),
        });
    let outcome = val.get("outcome").and_then(Value::as_str).map(|s| match s {
        "ok" => Outcome::Ok,
        "error" => Outcome::Error,
        other => panic!("unexpected outcome {other}"),
    });
    TraceEvent {
        call_id: val
            .get("call_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        command: val
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_owned),
        content: val
            .get("content")
            .and_then(Value::as_str)
            .map(str::to_owned),
        event_index: val
            .get("event_index")
            .and_then(Value::as_u64)
            .map_or(idx as u32, |v| v as u32),
        exit_code: val.get("exit_code").and_then(Value::as_i64),
        kind,
        outcome,
        path: val.get("path").and_then(Value::as_str).map(str::to_owned),
        role: val.get("role").and_then(Value::as_str).map(str::to_owned),
        tool_class,
    }
}

#[test]
fn echo_stripping_matches_all_norm_vectors_in_echo_stripping_trusted_trace_and_host_tags() {
    // 1. All 13 cases + splice_cases + multi_field_cases from n5 echo-stripping.json.
    let echo_doc: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root().join("docs/phase2/norms/n5-memory-manage-ops/vectors/echo-stripping.json"),
        )
        .unwrap(),
    )
    .unwrap();
    for case in echo_doc["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let expected = case["output"].as_str().unwrap();
        assert_eq!(strip_echo_field(input), expected, "echo-stripping {name}");
    }
    for case in echo_doc["splice_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let expected = case["output"].as_str().unwrap();
        assert_eq!(strip_echo_field(input), expected, "splice {name}");
    }
    for case in echo_doc["multi_field_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let fields = case["fields"].as_object().unwrap();
        let expected = case["output"].as_object().unwrap();
        for (k, v) in fields {
            assert_eq!(
                strip_echo_field(v.as_str().unwrap()),
                expected[k].as_str().unwrap(),
                "multi_field {name}.{k}"
            );
        }
    }

    // 2. All 4 echo_cases + 9 excerpt_cases from n8 trusted-trace.json.
    let trace_doc: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root()
                .join("docs/phase2/norms/n8-client-local-formats/vectors/trusted-trace.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let empty_tripwire = evo_bridge::capture::TripwireSet::compiled();
    for case in trace_doc["echo_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut lines = String::new();
        for (idx, ev_val) in case["events"].as_array().unwrap().iter().enumerate() {
            let ev = parse_trace_event_shorthand(ev_val, idx);
            let cleaned = strip_and_redact_trace_event(&ev, &empty_tripwire);
            lines.push_str(&cleaned.to_event_line_utf8());
        }
        assert_eq!(
            lines,
            case["expected_event_lines_utf8"].as_str().unwrap(),
            "trusted-trace echo_case {name}"
        );
    }
    for case in trace_doc["excerpt_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if case["parent_family"].as_str().unwrap() != "rsia-capture-sessions" {
            continue;
        }
        let excerpt = case["excerpt"].as_str().unwrap();
        let should_reject = case["error_code"].as_str().is_some();
        assert_eq!(
            contains_forbidden_echo_tag(excerpt),
            should_reject,
            "trusted-trace excerpt_case {name}"
        );
    }

    // 3. All 21 cases from n4 host-trace-echo-tags.json.
    let host_tags_doc: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root().join("docs/phase2/norms/n4-http-routes/vectors/host-trace-echo-tags.json"),
        )
        .unwrap(),
    )
    .unwrap();
    for case in host_tags_doc["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if case["input"]["record"]["parent_family"].as_str().unwrap() != "rsia-capture-sessions" {
            continue;
        }
        let excerpt = case["input"]["trace"]["excerpt"].as_str().unwrap();
        let should_reject = case["error_code"].as_str().is_some();
        assert_eq!(
            contains_forbidden_echo_tag(excerpt),
            should_reject,
            "host-trace-echo-tags {name}"
        );
    }
}

#[test]
fn trusted_trace_outcome_header_assembly_truncation_and_quota_match_all_norm_vectors() {
    let trace_doc: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root()
                .join("docs/phase2/norms/n8-client-local-formats/vectors/trusted-trace.json"),
        )
        .unwrap(),
    )
    .unwrap();

    // 1. All 5 outcome_cases.
    for case in trace_doc["outcome_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let events: Vec<TraceEvent> = case["events"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, v)| parse_trace_event_shorthand(v, i))
            .collect();
        let outcome = classify_trace_outcome(&events);
        assert_eq!(
            outcome.as_str(),
            case["outcome"].as_str().unwrap(),
            "outcome {name}"
        );
        assert_eq!(
            outcome.is_submittable(),
            case["submitted"].as_bool().unwrap(),
            "submitted {name}"
        );
    }

    // 2. Normative 199-byte header_vector & SHA-256.
    let hv = &trace_doc["header_vector"];
    let hi = &hv["input"];
    let header_line = format_source_header(
        hi["session_id"].as_str().unwrap(),
        hi["batch"].as_u64().unwrap(),
        hi["project_scope"].as_str().unwrap(),
        hi["run_id"].as_str().unwrap(),
        hi["tool"].as_str().unwrap().parse::<Tool>().unwrap(),
    )
    .unwrap();
    assert_eq!(header_line, hv["line_utf8"].as_str().unwrap());
    assert_eq!(header_line.len(), hv["bytes"].as_u64().unwrap() as usize);
    assert_eq!(
        sha256_hex(header_line.as_bytes()),
        hv["sha256"].as_str().unwrap()
    );

    // 3. Full assembly vector.
    let asm = &trace_doc["assembly"];
    let asm_lines: Vec<String> = asm["event_lines_utf8"]
        .as_str()
        .unwrap()
        .split_inclusive('\n')
        .map(str::to_owned)
        .collect();
    let built = assemble_trusted_trace_from_lines(
        asm["session_id"].as_str().unwrap(),
        asm["batch"].as_u64().unwrap(),
        &header_line,
        &asm_lines,
        TRUSTED_TRACE_BODY_MAX_BYTES,
        TRUSTED_TRACE_REQUEST_MAX_BYTES,
    )
    .unwrap()
    .expect("assembly vector must submit");
    let exp = &asm["expected"];
    assert_eq!(built.payload_value["schema_version"], exp["schema_version"]);
    assert_eq!(built.record_id, exp["record"]["id"].as_str().unwrap());
    let exp_body: Vec<u8> = exp["record"]["body"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(built.body_bytes, exp_body);
    assert_eq!(
        built.source_digest,
        exp["trace"]["source_digest"].as_str().unwrap()
    );
    assert_eq!(
        built.payload_value["trace"]["excerpt"],
        exp["trace"]["excerpt"]
    );
    assert_eq!(
        built.excerpt_start,
        exp["excerpt_start"].as_u64().unwrap() as usize
    );
    assert_eq!(
        built.excerpt_end,
        exp["excerpt_end"].as_u64().unwrap() as usize
    );
    assert!(
        built.payload_value["trace"].get("diagnosis").is_none(),
        "trusted trace must never include diagnosis"
    );

    // 4. All 7 truncation_cases including `no_readd_of_short_head`.
    for case in trace_doc["truncation_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let lines: Vec<String> = case["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| {
                let ch = l["char"].as_str().unwrap();
                let bytes = l["bytes"].as_u64().unwrap() as usize;
                let mut s = ch.repeat(bytes - 1);
                s.push('\n');
                s
            })
            .collect();
        let res = assemble_trusted_trace_from_lines(
            hi["session_id"].as_str().unwrap(),
            hi["batch"].as_u64().unwrap(),
            &header_line,
            &lines,
            TRUSTED_TRACE_BODY_MAX_BYTES,
            TRUSTED_TRACE_REQUEST_MAX_BYTES,
        )
        .unwrap();
        let should_submit = case["submitted"].as_bool().unwrap();
        assert_eq!(res.is_some(), should_submit, "truncation {name} submitted");
        if let Some(b) = res {
            assert_eq!(
                b.dropped_event_lines,
                case["dropped_event_lines"].as_u64().unwrap() as usize,
                "truncation {name} dropped_event_lines"
            );
            assert_eq!(
                b.body_bytes.len(),
                case["body_bytes"].as_u64().unwrap() as usize,
                "truncation {name} body_bytes"
            );
            assert_eq!(
                sha256_hex(&b.body_bytes),
                case["body_sha256"].as_str().unwrap(),
                "truncation {name} body_sha256"
            );
            assert_eq!(
                b.excerpt_start,
                case["excerpt_start"].as_u64().unwrap() as usize,
                "truncation {name} excerpt_start"
            );
            assert_eq!(
                b.excerpt_end,
                case["excerpt_end"].as_u64().unwrap() as usize,
                "truncation {name} excerpt_end"
            );
        }
    }

    // 5. Request > 61,440 B drops earliest event lines while keeping header line.
    // Control char `\u{0001}` is 1 B in body (`1,` = 2 B) and 6 B in JSON excerpt (`\u0001`),
    // so two 4,501 B lines stay well under 12,000 B body (~9.2 KB) while expanding > 61,440 B JSON!
    let heavy_line = format!("x{}\n", "\u{0001}".repeat(4_500));
    let heavy_lines = vec![heavy_line.clone(), heavy_line];
    let shrunk = assemble_trusted_trace_from_lines(
        hi["session_id"].as_str().unwrap(),
        hi["batch"].as_u64().unwrap(),
        &header_line,
        &heavy_lines,
        TRUSTED_TRACE_BODY_MAX_BYTES,
        TRUSTED_TRACE_REQUEST_MAX_BYTES,
    )
    .unwrap()
    .expect("dropping 1 head line must bring request under 61,440 B");
    assert!(shrunk.payload_json.len() <= TRUSTED_TRACE_REQUEST_MAX_BYTES);
    assert_eq!(shrunk.dropped_event_lines, 1);
    assert!(shrunk.body_bytes.starts_with(header_line.as_bytes()));

    // 6. Header tripwire hit rejects submission with HeaderTripwireHit.
    let tripwire_hit_header = evo_bridge::capture::TripwireSet::compiled();
    let ok_ev = vec![TraceEvent {
        call_id: Some("c1".into()),
        command: Some("cargo test".into()),
        content: Some("ok".into()),
        event_index: 0,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    }];
    let secret_run_id = format!("run-AKIA{}", "A1B2C3D4E5F6G7H8");
    let hdr_err = build_trusted_trace_submission(
        hi["session_id"].as_str().unwrap(),
        1,
        hi["project_scope"].as_str().unwrap(),
        &secret_run_id,
        Tool::ClaudeCode,
        &ok_ev,
        &tripwire_hit_header,
    );
    assert_eq!(hdr_err, Err(TrustedTraceBuildError::HeaderTripwireHit));

    // 7. All 5 trace_quota cases from state-counters.json.
    let counters_doc: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root()
                .join("docs/phase2/norms/n8-client-local-formats/vectors/state-counters.json"),
        )
        .unwrap(),
    )
    .unwrap();
    for case in counters_doc["trace_quota"]["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let dir = TempDir::new().unwrap();
        let tool_dir = dir.path().join("claude-code");
        fs::create_dir_all(&tool_dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&tool_dir, fs::Permissions::from_mode(0o700)).unwrap();

        if !case["before"].is_null() {
            write_mode_0600(
                &tool_dir.join("trace-quota.json"),
                case["before"].to_string().as_bytes(),
            );
        }
        let lock_available = case["lock"].as_bool().unwrap();
        let _held_lock = if !lock_available {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(tool_dir.join("trace-quota.lock"))
                .unwrap();
            f.try_lock().unwrap();
            Some(f)
        } else {
            None
        };

        let today = case["today"].as_str().unwrap();
        let outcome = try_consume_trace_quota(&tool_dir, today, Duration::from_millis(40));
        let expected_send = case["send"].as_bool().unwrap();
        assert_eq!(
            matches!(outcome, TraceQuotaOutcome::Allowed { .. }),
            expected_send,
            "trace_quota {name} send"
        );
        if let Some(after_val) = case.get("after") {
            let persisted: TraceQuotaState = serde_json::from_str(
                &fs::read_to_string(tool_dir.join("trace-quota.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(persisted.schema, HOOK_TRACE_QUOTA_SCHEMA);
            assert_eq!(persisted.utc_date, after_val["utc_date"].as_str().unwrap());
            assert_eq!(persisted.count, after_val["count"].as_u64().unwrap());
        }
    }
}

#[test]
fn run_id_source_precedence_promotion_payload_vectors_and_cli_never_exit_2() {
    // 1. All 4 run_id_source cases from state-filenames.json + notices.json ignored.
    let sf_doc: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root()
                .join("docs/phase2/norms/n8-client-local-formats/vectors/state-filenames.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let sid = derive_session_id(Tool::ClaudeCode, "sess-run-id-lookup").unwrap();
    for case in sf_doc["run_id_source"]["cases"].as_array().unwrap() {
        let dir = TempDir::new().unwrap();
        let paths = StatePaths::new(dir.path(), Tool::ClaudeCode, &sid);
        // Write notices.json with a run_id to prove it is NEVER consulted!
        write_recall_state(&paths.recall_notices, "run_from_notices_forbidden");
        for p in case["present"].as_array().unwrap() {
            match p.as_str().unwrap() {
                "recall" => write_recall_state(&paths.recall_all, "run_from_recall"),
                "memory" => write_recall_state(&paths.recall_memory, "run_from_memory"),
                "skills" => write_recall_state(&paths.recall_skills, "run_from_skills"),
                other => panic!("unexpected source {other}"),
            }
        }
        let resolved = resolve_session_run_id(&paths);
        match case["selected"].as_str() {
            Some("recall") => assert_eq!(
                resolved,
                Some((RunIdSource::Recall, "run_from_recall".to_owned()))
            ),
            Some("memory") => assert_eq!(
                resolved,
                Some((RunIdSource::Memory, "run_from_memory".to_owned()))
            ),
            Some("skills") => assert_eq!(
                resolved,
                Some((RunIdSource::Skills, "run_from_skills".to_owned()))
            ),
            None => assert_eq!(resolved, None),
            other => panic!("unexpected selected {other:?}"),
        }
    }

    // 2. Both promotion_payload_sha256 vectors from n4 derivations.json.
    let deriv_doc: Value = serde_json::from_str(
        &fs::read_to_string(
            repo_root().join("docs/phase2/norms/n4-http-routes/vectors/derivations.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let prom_group = deriv_doc["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == "promotion_payload_sha256")
        .unwrap();
    for case in prom_group["cases"].as_array().unwrap() {
        let inp = &case["input"];
        let mut records: Vec<PromoteRecordSelection> = inp["selected_records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| PromoteRecordSelection {
                record_id: r["record_id"].as_str().unwrap().to_owned(),
                content_sha256: r["content_sha256"].as_str().unwrap().to_owned(),
            })
            .collect();
        // Reverse order to prove sorting by record_id ascending matches `request_record_order`.
        records.reverse();
        let actual = compute_promotion_payload_sha256(
            inp["bank_id"].as_str().unwrap(),
            inp["source_run_id"].as_str().unwrap(),
            inp["source_scope"].as_str().unwrap(),
            inp["target_scope"].as_str().unwrap(),
            &records,
            inp["acceptance_attestation_digest"].as_str().unwrap(),
        );
        assert_eq!(actual, case["sha256"].as_str().unwrap());
    }

    // 3. CLI parser rejects every invalid endpoint / flag with exit code 1 (NEVER 2).
    let bad_arg_sets: &[&[&str]] = &[
        &[
            "--tool",
            "claude-code",
            "--phase",
            "end",
            "--endpoint",
            "http://localhost:8080",
            "--host-token-file",
            "/tmp/tok",
            "--state-dir",
            "/tmp/state",
        ],
        &[
            "--tool",
            "claude-code",
            "--phase",
            "end",
            "--endpoint",
            "http://192.0.2.1:8080",
            "--host-token-file",
            "/tmp/tok",
            "--state-dir",
            "/tmp/state",
        ],
        &[
            "--tool",
            "claude-code",
            "--phase",
            "end",
            "--endpoint",
            "https://127.0.0.1:8080",
            "--host-token-file",
            "/tmp/tok",
            "--state-dir",
            "/tmp/state",
        ],
        &[
            "--tool",
            "unknown-tool",
            "--phase",
            "end",
            "--endpoint",
            "http://127.0.0.1:8080",
            "--host-token-file",
            "/tmp/tok",
            "--state-dir",
            "/tmp/state",
        ],
        &[
            "--tool",
            "claude-code",
            "--phase",
            "end",
            "--endpoint",
            "http://127.0.0.1:8080",
            "--host-token-file",
            "/tmp/tok",
            "--state-dir",
            "/tmp/state",
            "--scope",
            "proj:a",
            "--scope",
            "proj:b",
        ],
        &[
            "--tool",
            "claude-code",
            "--phase",
            "end",
            "--endpoint",
            "http://127.0.0.1:8080",
            "--host-token-file",
            "/tmp/tok",
            "--state-dir",
            "/tmp/state",
            "--scope",
            "sess:abc",
        ],
        &[
            "--tool",
            "claude-code",
            "--phase",
            "event",
            "--state-dir",
            "/tmp/state",
            "--print-request",
        ],
        &[
            "--tool",
            "claude-code",
            "--state-dir",
            "/tmp/state",
            "--bogus",
        ],
    ];
    for raw in bad_arg_sets {
        let owned: Vec<String> = raw.iter().map(|s| (*s).to_owned()).collect();
        let err = parse_capture_cli_args(&owned).expect_err(&format!("must fail: {raw:?}"));
        assert_eq!(err.cli_exit_code(), 1, "capture CLI must never exit 2");
    }

    // `--print-request --phase end` does NOT require `--host-token-file` or `--endpoint`.
    let print_args: Vec<String> = [
        "--tool",
        "claude-code",
        "--phase",
        "end",
        "--state-dir",
        "/tmp/state",
        "--print-request",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let parsed_print = parse_capture_cli_args(&print_args).unwrap();
    assert!(parsed_print.print_request);
    assert!(parsed_print.host_token_file.is_none());
}

#[tokio::test]
async fn capture_full_pipeline_against_running_mock_with_real_checkpoint_and_cleanup() {
    let ckpt_bin = locate_checkpoint_bin();
    let agent_token = "tok_capture_agent_secret_0123456789abcdef";
    let admin_token = "tok_capture_admin_secret_0123456789abcdef";
    let bank_id = "bank_11111111111111111111111111111111";
    let bank_epoch_id = "bep_22222222222222222222222222222222";
    let cfg = MockConfig::multi_identity_bridge("default", agent_token, HOST_TOKEN, admin_token);
    let mock = RunningMock::spawn(cfg).await;
    let endpoint = mock.base_url.clone();

    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    init_git_repo(&repo_dir);
    let state_root = dir.path().join("state");
    let tok_file = dir.path().join("host.token");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());

    let host_sid = "claude-e2e-session-1";
    let sid = derive_session_id(Tool::ClaudeCode, host_sid).unwrap();
    let paths = StatePaths::new(&state_root, Tool::ClaudeCode, &sid);
    let expected_scope = derive_project_scope_from_cwd(&repo_dir).unwrap();

    // Create a real v2 prepare run on RunningMock so ingest_trace & promote_scope accept `run_id`.
    let http = reqwest::Client::new();
    let prep_resp: Value = http
        .post(format!("{endpoint}/v1/tools/prepare"))
        .bearer_auth(agent_token)
        .json(&json!({
            "protocol_version": 2,
            "request_key": "rk_capture_e2e_1",
            "goal": "fix failing build",
            "capabilities": ["fs_read"],
            "session_id": sid.as_str(),
            "memory": {
                "bank_id": bank_id,
                "bank_epoch_id": bank_epoch_id,
                "scope_chain": [expected_scope.as_str()],
                "mode": "relevance"
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let run_id = prep_resp["run"]["id"]
        .as_str()
        .expect("prepare run.id")
        .to_owned();

    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let test_gh_secret = format!("ghp_{}", "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz123");
    let runtime = CaptureRuntimeConfig {
        checkpoint_bin: Some(ckpt_bin),
        today_utc_override: Some("2027-03-02".into()),
        retry_backoffs: [
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(40),
        ],
        ..CaptureRuntimeConfig::default()
    };

    // 1. `start` -> creates pre checkpoint in isolated RSIA_CHECKPOINT_STATE_DIR, 0 HTTP calls.
    let start_opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::Start),
        endpoint: Some(endpoint.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: None,
        no_diff: false,
        no_trace: false,
        print_request: false,
    };
    let start_in = json!({
        "session_id": host_sid,
        "hook_event_name": "SessionStart",
        "cwd": repo_dir.to_str().unwrap()
    });
    let res_start = run_capture(
        &start_opts,
        start_in.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_start.exit_code, 0);
    let pre_ref = format!("refs/rsia/checkpoints/{}/session/0/pre", sid.as_str());
    let post_ref = format!("refs/rsia/checkpoints/{}/session/0/post", sid.as_str());
    assert!(
        git_ref_exists(&repo_dir, &pre_ref),
        "start must create pre ref"
    );
    assert!(
        paths.checkpoint_state_dir().is_dir(),
        "start must isolate checkpoint records in per-session RSIA_CHECKPOINT_STATE_DIR"
    );

    // Persist recall state file containing the real run_id.
    write_recall_state(&paths.recall_all, &run_id);

    // 2. `event` (fail exec -> edit -> pass exec containing secret + valid echo block + invalid echo block).
    let event_opts = CaptureCliOptions {
        phase: Some(CapturePhase::Event),
        ..start_opts.clone()
    };
    let ev1 = json!({
        "session_id": host_sid,
        "hook_event_name": "PostToolUseFailure",
        "cwd": repo_dir.to_str().unwrap(),
        "tool_name": "Bash",
        "tool_use_id": "tu_1",
        "tool_input": {"command": "cargo test"},
        "error": "Exit code 1\nfailing assertion"
    });
    assert_eq!(
        run_capture(&event_opts, ev1.to_string().as_bytes(), &tripwire, &runtime)
            .await
            .exit_code,
        0
    );

    // Modify tracked file in git repo so diff-verify emits a real unified patch!
    fs::write(repo_dir.join("app.txt"), "initial line\nfixed line\n").unwrap();

    let ev2 = json!({
        "session_id": host_sid,
        "hook_event_name": "PostToolUse",
        "cwd": repo_dir.to_str().unwrap(),
        "tool_name": "Edit",
        "tool_use_id": "tu_2",
        "tool_input": {"file_path": repo_dir.join("app.txt").to_str().unwrap()},
        "tool_response": {"stdout": "edited"}
    });
    assert_eq!(
        run_capture(&event_opts, ev2.to_string().as_bytes(), &tripwire, &runtime)
            .await
            .exit_code,
        0
    );

    // Valid memory echo wrapper + secret in passing exec output.
    let valid_inner = "\n[1] command: cargo test -> exit 0\n";
    let valid_sha = sha256_hex(valid_inner.as_bytes());
    let content_with_echo_and_secret = format!(
        "ok <rsia_memory_context watermark=\"rsia-derived:{valid_sha}\">{valid_inner}</rsia_memory_context> {test_gh_secret} <rsia_notice>fake</rsia_notice> tail"
    );
    let ev3 = json!({
        "session_id": host_sid,
        "hook_event_name": "PostToolUse",
        "cwd": repo_dir.to_str().unwrap(),
        "tool_name": "Bash",
        "tool_use_id": "tu_3",
        "tool_input": {"command": "cargo test"},
        "tool_response": {"stdout": content_with_echo_and_secret}
    });
    assert_eq!(
        run_capture(&event_opts, ev3.to_string().as_bytes(), &tripwire, &runtime)
            .await
            .exit_code,
        0
    );

    // 3. `flush` updates turn-end `post` checkpoint while staying below 1,500-event threshold.
    let flush_opts = CaptureCliOptions {
        phase: Some(CapturePhase::Flush),
        ..start_opts.clone()
    };
    let flush_in = json!({
        "session_id": host_sid,
        "hook_event_name": "Stop",
        "cwd": repo_dir.to_str().unwrap()
    });
    assert_eq!(
        run_capture(
            &flush_opts,
            flush_in.to_string().as_bytes(),
            &tripwire,
            &runtime
        )
        .await
        .exit_code,
        0
    );
    assert!(
        git_ref_exists(&repo_dir, &post_ref),
        "flush must record post ref"
    );

    // Another edit before `end` verifies that `end` cleanly replaces the prior `post` ref (no exit 11!).
    fs::write(
        repo_dir.join("app.txt"),
        "initial line\nfixed line\nfinal line\n",
    )
    .unwrap();

    // 4. `end` -> ingest_trace (with real diff) -> promote_scope -> trusted trace -> FULL cleanup!
    let end_opts = CaptureCliOptions {
        phase: Some(CapturePhase::End),
        ..start_opts.clone()
    };
    let end_in = json!({
        "session_id": host_sid,
        "hook_event_name": "SessionEnd",
        "cwd": repo_dir.to_str().unwrap()
    });
    let res_end = run_capture(
        &end_opts,
        end_in.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(
        res_end.exit_code, 0,
        "end stderr: {:?}",
        res_end.stderr_lines
    );
    assert!(
        res_end.stderr_lines.is_empty(),
        "clean end should have empty stderr: {:?}",
        res_end.stderr_lines
    );

    // Inspect RunningMock store to verify ingest_trace, promote_scope, and /v1/host/trace all succeeded!
    let expected_ingest_id = derive_ingest_id(sid.as_str(), 1);
    assert!(
        mock.has_ingest(bank_id, bank_epoch_id, &expected_ingest_id),
        "ingest_trace must commit deterministic batch-1 ingest_id"
    );
    let expected_intent_id = derive_intent_id(sid.as_str(), 1);
    assert!(
        mock.has_promotion(bank_id, bank_epoch_id, &expected_intent_id),
        "promote_scope must commit deterministic batch-1 intent_id"
    );
    let expected_trace_id = derive_trace_id(sid.as_str(), 1);
    let trace_auth = mock
        .get_host_trace_json(&expected_trace_id)
        .expect("trusted trace must be stored in RunningMock");
    assert_eq!(
        trace_auth["record"]["parent_family"],
        "rsia-capture-sessions"
    );
    assert_eq!(
        trace_auth["trace"]["parent_family"],
        "rsia-capture-sessions"
    );
    assert!(
        trace_auth["trace"].get("diagnosis").is_none()
            || trace_auth["trace"]["diagnosis"].is_null()
    );
    let body_vec: Vec<u8> = trace_auth["record"]["body"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    let body_str = std::str::from_utf8(&body_vec).unwrap();
    assert!(
        !body_str.contains(&test_gh_secret),
        "tripwire must redact secret"
    );
    assert!(body_str.contains("[REDACTED:github_token]"));
    assert!(
        !body_str.contains("<rsia_memory_context"),
        "valid echo block must be stripped"
    );
    assert!(
        !body_str.contains("<rsia_notice"),
        "invalid echo tag must be stripped"
    );
    assert!(
        !body_str.contains("fake"),
        "residual tail after invalid echo tag must be dropped"
    );

    // Verify complete checkpoint cleanup: pending deleted, buffer deleted, BOTH git refs deleted,
    // AND the entire per-session RSIA_CHECKPOINT_STATE_DIR removed!
    assert!(
        !paths.pending(1).exists(),
        "pending file must be deleted after end"
    );
    assert!(
        !paths.events.exists(),
        "buffer file must be deleted after end"
    );
    assert!(
        !git_ref_exists(&repo_dir, &pre_ref),
        "pre ref must be deleted on end"
    );
    assert!(
        !git_ref_exists(&repo_dir, &post_ref),
        "post ref must be deleted on end"
    );
    assert!(
        !paths.checkpoint_state_dir().exists(),
        "per-session RSIA_CHECKPOINT_STATE_DIR must be completely removed on end"
    );

    let cap_state: Value =
        serde_json::from_str(&fs::read_to_string(paths.capture_state()).unwrap()).unwrap();
    assert_eq!(cap_state["schema"], HOOK_CAPTURE_STATE_SCHEMA);
    assert_eq!(cap_state["ended"], true);
    assert_eq!(cap_state["next_batch"], 2);

    // 5. Post-end event + second `end` uses batch 2 (no pre checkpoint) and increments daily quota to 2.
    assert_eq!(
        run_capture(&event_opts, ev3.to_string().as_bytes(), &tripwire, &runtime)
            .await
            .exit_code,
        0
    );
    let res_end2 = run_capture(
        &end_opts,
        end_in.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(
        res_end2.exit_code, 0,
        "end2 stderr: {:?}",
        res_end2.stderr_lines
    );
    assert!(mock.has_ingest(bank_id, bank_epoch_id, &derive_ingest_id(sid.as_str(), 2)));
    assert!(
        mock.get_host_trace_json(&derive_trace_id(sid.as_str(), 2))
            .is_some()
    );

    // 6. Third `end` on the same UTC day hits the daily quota (<=2) -> `trace_quota_skipped`!
    assert_eq!(
        run_capture(&event_opts, ev3.to_string().as_bytes(), &tripwire, &runtime)
            .await
            .exit_code,
        0
    );
    let res_end3 = run_capture(
        &end_opts,
        end_in.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_end3.exit_code, 0);
    assert!(
        res_end3
            .stderr_lines
            .iter()
            .any(|l| l == "trace_quota_skipped"),
        "3rd trace on same UTC day must be skipped: {:?}",
        res_end3.stderr_lines
    );
    assert!(
        mock.get_host_trace_json(&derive_trace_id(sid.as_str(), 3))
            .is_none()
    );
}

#[tokio::test]
async fn capture_end_resilience_503_400_413_403_409_no_run_id_and_legacy_sweep() {
    let ingest_attempts = Arc::new(AtomicUsize::new(0));
    let ingest_mode = Arc::new(AtomicUsize::new(0)); // 0=ok, 1=503_twice_then_ok, 2=503_always, 3=400, 4=413, 5=409_epoch_once
    let promote_mode = Arc::new(AtomicUsize::new(0)); // 0=ok, 1=403_promotion_disabled
    let trace_mode = Arc::new(AtomicUsize::new(0)); // 0=ok, 1=500
    let epoch_counter = Arc::new(AtomicUsize::new(1));
    let captured_ingest_bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let trace_calls = Arc::new(AtomicUsize::new(0));
    let health_calls = Arc::new(AtomicUsize::new(0));

    let hc = health_calls.clone();
    let ec_health = epoch_counter.clone();
    let ec_ingest = epoch_counter.clone();
    let ia = ingest_attempts.clone();
    let im = ingest_mode.clone();
    let cib = captured_ingest_bodies.clone();
    let pm = promote_mode.clone();
    let tm = trace_mode.clone();
    let tc = trace_calls.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let hc = hc.clone();
                let ec = ec_health.clone();
                async move {
                    hc.fetch_add(1, Ordering::SeqCst);
                    let ep = ec.load(Ordering::SeqCst);
                    Json(json!({
                        "status": "ok",
                        "caller": {"role": "host", "ingress": "http"},
                        "memory_banks": [{
                            "bank_id": "bank_1",
                            "bank_epoch_id": format!("epoch_{ep}"),
                            "state": "active"
                        }]
                    }))
                }
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let ia = ia.clone();
                let im = im.clone();
                let cib = cib.clone();
                let ec = ec_ingest.clone();
                async move {
                    let n = ia.fetch_add(1, Ordering::SeqCst) + 1;
                    cib.lock().unwrap().push(body.to_vec());
                    let mode = im.load(Ordering::SeqCst);
                    if mode == 1 && n <= 2 {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": {"code": "extraction_budget_exceeded"}})),
                        );
                    }
                    if mode == 2 {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": {"code": "extraction_budget_exceeded"}})),
                        );
                    }
                    if mode == 3 {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": {"code": "invalid_input"}})),
                        );
                    }
                    if mode == 4 {
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Json(json!({"error": {"code": "payload_too_large"}})),
                        );
                    }
                    if mode == 5 {
                        let parsed: Value = serde_json::from_slice(&body).unwrap();
                        if parsed["bank_epoch_id"] == "epoch_1" {
                            ec.store(2, Ordering::SeqCst);
                            return (
                                StatusCode::CONFLICT,
                                Json(json!({"error": {"code": "epoch_mismatch"}})),
                            );
                        }
                    }
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    let ingest_id = parsed["ingest_id"].as_str().unwrap_or("ing-1").to_owned();
                    let bank_epoch_id = parsed["bank_epoch_id"]
                        .as_str()
                        .unwrap_or("epoch_1")
                        .to_owned();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": "committed",
                            "ingest_id": ingest_id,
                            "bank_epoch_id": bank_epoch_id,
                            "commit_seq_range": [1, 1],
                            "records": [{
                                "record_id": "rec_1d49db5310dfe515ac4d5c4cb535fd34",
                                "lineage_id": "lin_1d49db5310dfe515ac4d5c4cb535fd34",
                                "scope_id": "sess:11111111111111111111111111111111",
                                "state": "active",
                                "supersedes": null,
                                "content_sha256": "666c610cf91ef943ecaf4d459baae1403109919f967483028aafe223ca9cd9d7"
                            }],
                            "thread_id": null,
                            "round_seq": null,
                            "redactions": {},
                            "echo_spans_truncated": false,
                            "gap_reasons": [],
                            "replayed": false
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/memory/promote_scope",
            post(move || {
                let pm = pm.clone();
                async move {
                    if pm.load(Ordering::SeqCst) == 1 {
                        return (
                            StatusCode::FORBIDDEN,
                            Json(json!({"error": {"code": "promotion_disabled"}})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": "committed",
                            "intent_id": "prm-1",
                            "bank_epoch_id": "epoch_1",
                            "promoted": [],
                            "skipped": [],
                            "acceptance_id": "macc-00000000000000000000000000000000",
                            "commit_seq_range": [2, 2],
                            "replayed": false
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/trace",
            post(move || {
                let tm = tm.clone();
                let tc = tc.clone();
                async move {
                    tc.fetch_add(1, Ordering::SeqCst);
                    if tm.load(Ordering::SeqCst) == 1 {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": {"code": "internal_error"}})),
                        );
                    }
                    (StatusCode::OK, Json(json!({"id": "strace-1", "stored": true})))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("state");
    let tok_file = dir.path().join("host.token");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig {
        retry_backoffs: [
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(15),
        ],
        legacy_idle_age: Duration::from_secs(0),
        today_utc_override: Some("2027-03-03".into()),
        ..CaptureRuntimeConfig::default()
    };

    let make_opts = |phase: CapturePhase, no_trace: bool| CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(phase),
        endpoint: Some(endpoint.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:testscope").unwrap()),
        no_diff: true,
        no_trace,
        print_request: false,
    };

    let append_ok_exec = |host_sid: &str| {
        json!({
            "session_id": host_sid,
            "hook_event_name": "PostToolUse",
            "cwd": dir.path().to_str().unwrap(),
            "tool_name": "Bash",
            "tool_use_id": "tu_ok",
            "tool_input": {"command": "cargo test"},
            "tool_response": {"stdout": "all green"}
        })
    };

    // 1. Missing run_id -> exit 0, `run_id_unavailable`, ZERO network calls, buffer kept!
    let res_ev = run_capture(
        &make_opts(CapturePhase::Event, false),
        append_ok_exec("sess-no-run").to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_ev.exit_code, 0);
    let end_no_run = json!({"session_id": "sess-no-run", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()});
    let res_no_run = run_capture(
        &make_opts(CapturePhase::End, false),
        end_no_run.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_no_run.exit_code, 0);
    assert!(
        res_no_run
            .stderr_lines
            .iter()
            .any(|l| l == "run_id_unavailable")
    );
    assert_eq!(
        health_calls.load(Ordering::SeqCst),
        0,
        "no run_id must make 0 HTTP calls"
    );
    let sid_no_run = derive_session_id(Tool::ClaudeCode, "sess-no-run").unwrap();
    assert!(
        StatePaths::new(&state_root, Tool::ClaudeCode, &sid_no_run)
            .events
            .exists(),
        "buffer must be preserved when run_id is unavailable"
    );

    // Prune unlinked buffer with max_age = 0 removes it.
    assert_eq!(
        prune_unlinked_buffers(
            &state_root.join("claude-code"),
            Tool::ClaudeCode,
            &state_root,
            Duration::ZERO,
        ),
        1
    );

    // 2. 503 twice then 200 -> 3 attempts with IDENTICAL bytes & ingest_id!
    let sid_503 = derive_session_id(Tool::ClaudeCode, "sess-503").unwrap();
    let paths_503 = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_503);
    write_recall_state(&paths_503.recall_all, "run_503");
    run_capture(
        &make_opts(CapturePhase::Event, true),
        append_ok_exec("sess-503").to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    ingest_attempts.store(0, Ordering::SeqCst);
    captured_ingest_bodies.lock().unwrap().clear();
    ingest_mode.store(1, Ordering::SeqCst);
    let end_503 = json!({"session_id": "sess-503", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()});
    let res_503 = run_capture(
        &make_opts(CapturePhase::End, true),
        end_503.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_503.exit_code, 0);
    assert_eq!(ingest_attempts.load(Ordering::SeqCst), 3);
    {
        let bodies = captured_ingest_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 3);
        assert_eq!(bodies[0], bodies[1]);
        assert_eq!(bodies[1], bodies[2]);
    }
    assert!(!paths_503.pending(1).exists());
    assert_eq!(
        trace_calls.load(Ordering::SeqCst),
        0,
        "--no-trace must skip /v1/host/trace"
    );

    // 3. 503 always -> exactly 4 attempts (1 initial + 3 retries), pending kept on disk,
    // then next `end` resends pending verbatim!
    let sid_pend = derive_session_id(Tool::ClaudeCode, "sess-pending-resend").unwrap();
    let paths_pend = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_pend);
    write_recall_state(&paths_pend.recall_all, "run_pend");
    run_capture(
        &make_opts(CapturePhase::Event, true),
        append_ok_exec("sess-pending-resend").to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    ingest_attempts.store(0, Ordering::SeqCst);
    captured_ingest_bodies.lock().unwrap().clear();
    ingest_mode.store(2, Ordering::SeqCst);
    let end_pend = json!({"session_id": "sess-pending-resend", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()});
    let res_p1 = run_capture(
        &make_opts(CapturePhase::End, true),
        end_pend.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_p1.exit_code, 0);
    assert_eq!(
        ingest_attempts.load(Ordering::SeqCst),
        4,
        "1 initial + 3 retries"
    );
    assert!(
        paths_pend.pending(1).exists(),
        "pending file must stay on transient 503 failure"
    );
    let first_bytes = captured_ingest_bodies.lock().unwrap()[0].clone();

    ingest_attempts.store(0, Ordering::SeqCst);
    captured_ingest_bodies.lock().unwrap().clear();
    ingest_mode.store(0, Ordering::SeqCst);
    let res_p2 = run_capture(
        &make_opts(CapturePhase::End, true),
        end_pend.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_p2.exit_code, 0);
    assert_eq!(ingest_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        captured_ingest_bodies.lock().unwrap()[0],
        first_bytes,
        "pending resend must send verbatim identical bytes"
    );
    assert!(!paths_pend.pending(1).exists());

    // 4. 400 and 413 quarantine pending to `rejected-<seq>.json`, never resend, keep at most 10.
    let tool_dir = state_root.join("claude-code");
    for (host_s, mode) in [("sess-400", 3usize), ("sess-413", 4usize)] {
        let sid_r = derive_session_id(Tool::ClaudeCode, host_s).unwrap();
        let paths_r = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_r);
        write_recall_state(&paths_r.recall_all, "run_rej");
        run_capture(
            &make_opts(CapturePhase::Event, true),
            append_ok_exec(host_s).to_string().as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        ingest_attempts.store(0, Ordering::SeqCst);
        ingest_mode.store(mode, Ordering::SeqCst);
        let end_r = json!({"session_id": host_s, "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()});
        let res_r = run_capture(
            &make_opts(CapturePhase::End, true),
            end_r.to_string().as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(res_r.exit_code, 0);
        assert!(
            !paths_r.pending(1).exists(),
            "400/413 pending must be moved to rejected-*"
        );

        // Subsequent end sends 0 requests for the quarantined payload!
        ingest_attempts.store(0, Ordering::SeqCst);
        let _ = run_capture(
            &make_opts(CapturePhase::End, true),
            end_r.to_string().as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(
            ingest_attempts.load(Ordering::SeqCst),
            0,
            "quarantined 400/413 payload must never be resent"
        );
    }

    // Verify rejected-* retention cap at MAX_REJECTED_PENDING_FILES (10).
    let rej_dir = TempDir::new().unwrap();
    for i in 1..=13 {
        let p = rej_dir.path().join(format!("fake.{i}.pending.json"));
        fs::write(&p, b"{}").unwrap();
        quarantine_rejected_pending(rej_dir.path(), &p).unwrap();
    }
    let remaining_rejected: Vec<String> = fs::read_dir(rej_dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(remaining_rejected.len(), MAX_REJECTED_PENDING_FILES);
    assert!(!remaining_rejected.contains(&"rejected-1.json".to_owned()));
    assert!(remaining_rejected.contains(&"rejected-13.json".to_owned()));
    let _ = tool_dir;

    // 5. 409 `epoch_mismatch` refreshes `/v2/health` once + retries; 403 `promotion_disabled` is
    // NOT a failure; trace 500 does NOT retry and writes `trace_submit_failed` with exit 0!
    let sid_ep = derive_session_id(Tool::ClaudeCode, "sess-409-403-500").unwrap();
    let paths_ep = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_ep);
    write_recall_state(&paths_ep.recall_all, "run_ep");
    run_capture(
        &make_opts(CapturePhase::Event, false),
        append_ok_exec("sess-409-403-500").to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    ingest_attempts.store(0, Ordering::SeqCst);
    trace_calls.store(0, Ordering::SeqCst);
    ingest_mode.store(5, Ordering::SeqCst);
    promote_mode.store(1, Ordering::SeqCst);
    trace_mode.store(1, Ordering::SeqCst);
    let end_ep = json!({"session_id": "sess-409-403-500", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()});
    let res_ep = run_capture(
        &make_opts(CapturePhase::End, false),
        end_ep.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_ep.exit_code, 0);
    assert_eq!(
        ingest_attempts.load(Ordering::SeqCst),
        2,
        "409 epoch_mismatch retries once"
    );
    assert_eq!(
        trace_calls.load(Ordering::SeqCst),
        1,
        "failed trace submission never retries"
    );
    assert!(
        res_ep
            .stderr_lines
            .iter()
            .any(|l| l == "trace_submit_failed")
    );
    assert!(
        !paths_ep.pending(1).exists(),
        "403 promotion_disabled + trace 500 still complete steps 1-4"
    );
    assert!(!paths_ep.events.exists());

    // 6. Legacy session sweep during `start` finalizes AT MOST 1 idle legacy session per `start`!
    ingest_mode.store(0, Ordering::SeqCst);
    promote_mode.store(0, Ordering::SeqCst);
    trace_mode.store(0, Ordering::SeqCst);
    let legacy_state = TempDir::new().unwrap();
    let leg_root = legacy_state.path().join("state");
    fs::create_dir_all(&leg_root).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&leg_root, fs::Permissions::from_mode(0o700)).unwrap();
    for (s, rid) in [("legacy-a", "run_leg_a"), ("legacy-b", "run_leg_b")] {
        let sid_l = derive_session_id(Tool::ClaudeCode, s).unwrap();
        let paths_l = StatePaths::new(&leg_root, Tool::ClaudeCode, &sid_l);
        write_recall_state(&paths_l.recall_all, rid);
        let mut opts_ev = make_opts(CapturePhase::Event, true);
        opts_ev.state_dir = leg_root.clone();
        run_capture(
            &opts_ev,
            append_ok_exec(s).to_string().as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        // Space mtimes slightly so legacy-a is strictly older than legacy-b.
        std::thread::sleep(Duration::from_millis(25));
    }
    ingest_attempts.store(0, Ordering::SeqCst);
    let mut start_opts = make_opts(CapturePhase::Start, true);
    start_opts.state_dir = leg_root.clone();
    let start_new = json!({"session_id": "new-session-1", "hook_event_name": "SessionStart", "cwd": dir.path().to_str().unwrap()});
    let res_leg = run_capture(
        &start_opts,
        start_new.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_leg.exit_code, 0);
    assert_eq!(
        ingest_attempts.load(Ordering::SeqCst),
        1,
        "start must sweep AT MOST 1 legacy session"
    );
    let sid_a = derive_session_id(Tool::ClaudeCode, "legacy-a").unwrap();
    let sid_b = derive_session_id(Tool::ClaudeCode, "legacy-b").unwrap();
    assert!(
        !StatePaths::new(&leg_root, Tool::ClaudeCode, &sid_a)
            .events
            .exists(),
        "oldest legacy session (legacy-a) must be swept first"
    );
    assert!(
        StatePaths::new(&leg_root, Tool::ClaudeCode, &sid_b)
            .events
            .exists(),
        "second legacy session (legacy-b) must wait for next start"
    );
    let _ = SystemTime::now();

    srv.abort();
}

#[tokio::test]
async fn capture_state_malformed_unknown_field_symlink_and_invalid_session_id_handled_safely() {
    use evo_bridge::scope::{ScopeId, SessionId};

    // 1. `session_id` must pass existing validation before entering `<session_id>.capture.json`.
    for bad_sid in [
        "",
        "../escape",
        "80e1389982d550e59904e270c13f226",   // 31 chars
        "80e1389982d550e59904e270c13f226ee", // 33 chars
        "80E1389982D550E59904E270C13F226E",  // uppercase
        "80e1389982d550e59904e270c13f226g",  // non-hex
    ] {
        assert!(
            SessionId::parse(bad_sid).is_err(),
            "invalid session_id {bad_sid:?} must be rejected before filename construction"
        );
    }

    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("state");
    fs::create_dir_all(&state_root).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700)).unwrap();

    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig::default();

    let base_opts = |phase: CapturePhase, print_request: bool| CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(phase),
        endpoint: None,
        host_token_file: None,
        state_dir: state_root.clone(),
        bank_id: Some("bank_cap".into()),
        scope: Some(ScopeId::parse_user_provided("proj:capture-state-guard").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request,
    };

    let cases: [(&str, &str); 4] = [
        ("sess-malformed-json", "{not valid json"),
        (
            "sess-unknown-field",
            r#"{"schema":"rsia.hook_capture_state.v1","next_batch":9,"ended":true,"worktree_root":null,"checkpoint_state_dir":null,"pre_tree_sha":null,"post_tree_sha":null,"post_worktree_state_sha256":null,"post_gap_reasons":[],"scope_id":null,"unexpected_extra":1}"#,
        ),
        (
            "sess-wrong-schema",
            r#"{"schema":"rsia.wrong_schema.v9","next_batch":7,"ended":true,"worktree_root":null,"checkpoint_state_dir":null,"pre_tree_sha":null,"post_tree_sha":null,"post_worktree_state_sha256":null,"post_gap_reasons":[],"scope_id":null}"#,
        ),
        (
            "sess-zero-batch",
            r#"{"schema":"rsia.hook_capture_state.v1","next_batch":0,"ended":false,"worktree_root":null,"checkpoint_state_dir":null,"pre_tree_sha":null,"post_tree_sha":null,"post_worktree_state_sha256":null,"post_gap_reasons":[],"scope_id":null}"#,
        ),
    ];

    for (host_sid, corrupt_state_json) in cases {
        let sid = derive_session_id(Tool::ClaudeCode, host_sid).unwrap();
        let paths = StatePaths::new(&state_root, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        write_recall_state(&paths.recall_all, "run_corrupt_state");

        // Record one event first while state is absent, then corrupt `<sid>.capture.json`.
        let ev = json!({
            "session_id": host_sid,
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_use_id": "call_1",
            "tool_input": {"command": "echo ok"},
            "tool_response": {"stdout": "ok", "stderr": "", "exit_code": 0}
        });
        let res_ev = run_capture(
            &base_opts(CapturePhase::Event, false),
            ev.to_string().as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(res_ev.exit_code, 0);
        assert!(
            res_ev.stderr_lines.is_empty(),
            "absent capture.json must not emit a diagnostic; got {:?}",
            res_ev.stderr_lines
        );

        fs::write(paths.capture_state(), corrupt_state_json).unwrap();

        // `End --print-request` reads `<sid>.capture.json`: must treat corrupt file as fresh
        // state (`next_batch = 1`), emit `"capture_state_invalid_ignored"`, and exit 0.
        let end_in = json!({
            "session_id": host_sid,
            "hook_event_name": "SessionEnd",
            "cwd": dir.path().to_str().unwrap()
        });
        let res_end = run_capture(
            &base_opts(CapturePhase::End, true),
            end_in.to_string().as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(
            res_end.exit_code, 0,
            "corrupt capture state ({host_sid}) must never cause non-zero hook exit"
        );
        assert!(
            res_end
                .stderr_lines
                .iter()
                .any(|l| l == "capture_state_invalid_ignored"),
            "corrupt capture state ({host_sid}) must emit capture_state_invalid_ignored; got {:?}",
            res_end.stderr_lines
        );
        let printed: Value = serde_json::from_str(&res_end.stdout).unwrap();
        assert_eq!(
            printed["ingest_id"],
            derive_ingest_id(sid.as_str(), 1),
            "corrupt capture state ({host_sid}) must fall back to next_batch=1"
        );
    }

    // 2. Symlink at `<sid>.capture.json` must NOT be followed; treated as no state + diagnostic + exit 0.
    #[cfg(unix)]
    {
        let host_sid = "sess-symlink-state";
        let sid = derive_session_id(Tool::ClaudeCode, host_sid).unwrap();
        let paths = StatePaths::new(&state_root, Tool::ClaudeCode, &sid);
        write_recall_state(&paths.recall_all, "run_symlink_state");
        let ev = json!({
            "session_id": host_sid,
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_use_id": "call_sym",
            "tool_input": {"command": "echo sym"},
            "tool_response": {"stdout": "sym", "stderr": "", "exit_code": 0}
        });
        let res_ev = run_capture(
            &base_opts(CapturePhase::Event, false),
            ev.to_string().as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(res_ev.exit_code, 0);

        let target = dir.path().join("outside-valid-state.json");
        fs::write(
            &target,
            r#"{"schema":"rsia.hook_capture_state.v1","next_batch":11,"ended":false,"worktree_root":null,"checkpoint_state_dir":null,"pre_tree_sha":null,"post_tree_sha":null,"post_worktree_state_sha256":null,"post_gap_reasons":[],"scope_id":null}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, paths.capture_state()).unwrap();

        let end_in = json!({
            "session_id": host_sid,
            "hook_event_name": "SessionEnd",
            "cwd": dir.path().to_str().unwrap()
        });
        let res_end = run_capture(
            &base_opts(CapturePhase::End, true),
            end_in.to_string().as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(res_end.exit_code, 0);
        assert!(
            res_end
                .stderr_lines
                .iter()
                .any(|l| l == "capture_state_invalid_ignored"),
            "symlink capture state must emit capture_state_invalid_ignored; got {:?}",
            res_end.stderr_lines
        );
        let printed: Value = serde_json::from_str(&res_end.stdout).unwrap();
        assert_eq!(
            printed["ingest_id"],
            derive_ingest_id(sid.as_str(), 1),
            "symlink capture state must NOT load next_batch=11 from target"
        );
    }

    // 3. Pending files with invalid session_id (uppercase hex / wrong length) must be ignored
    //    before constructing `<session_id>.capture.json` (0 network requests on End).
    {
        let tool_dir = state_root.join("claude-code");
        fs::write(
            tool_dir.join("80E1389982D550E59904E270C13F226E.1.pending.json"),
            br#"{"run_id":"run_bad_sid"}"#,
        )
        .unwrap();
        let tok_path = dir.path().join("host-invalid-sid.tok");
        write_mode_0600(&tok_path, b"tok_invalid_sid_test_0123456789abcdef");

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let app = Router::new().fallback(move || {
            let hits_c = Arc::clone(&hits_c);
            async move {
                hits_c.fetch_add(1, Ordering::SeqCst);
                StatusCode::INTERNAL_SERVER_ERROR
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let end_opts = CaptureCliOptions {
            tool: Tool::ClaudeCode,
            phase: Some(CapturePhase::End),
            endpoint: Some(format!("http://{addr}")),
            host_token_file: Some(tok_path),
            state_dir: state_root.clone(),
            bank_id: Some("bank_cap".into()),
            scope: Some(ScopeId::parse_user_provided("proj:capture-state-guard").unwrap()),
            no_diff: true,
            no_trace: true,
            print_request: false,
        };
        let end_in = json!({
            "session_id": "sess-empty-with-bad-pending",
            "hook_event_name": "SessionEnd",
            "cwd": dir.path().to_str().unwrap()
        });
        let res = run_capture(
            &end_opts,
            end_in.to_string().as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(res.exit_code, 0);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "invalid session_id pending file must be ignored with 0 network requests"
        );
        srv.abort();
    }
}

#[tokio::test]
async fn generic_capture_emits_single_line_json_with_canonical_five_statuses() {
    use axum::{
        Json, Router,
        extract::State,
        http::StatusCode,
        routing::{get, post},
    };

    #[derive(Clone)]
    struct MockGenState {
        ingest_status: Arc<Mutex<&'static str>>,
    }

    async fn health() -> (StatusCode, Json<Value>) {
        (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "caller": {
                    "actor": "host:generic",
                    "role": "host",
                    "host_class": "generic",
                    "ingress": "host_http"
                },
                "memory_banks": [{
                    "bank_id": "bank_gen",
                    "bank_epoch_id": "epoch_gen",
                    "state": "active"
                }]
            })),
        )
    }

    async fn ingest(State(st): State<MockGenState>) -> (StatusCode, Json<Value>) {
        let s = *st.ingest_status.lock().unwrap();
        if s == "committed" {
            (
                StatusCode::OK,
                Json(json!({
                    "ingest_id": "ing_gen",
                    "status": "committed",
                    "records": [{
                        "record_id": "rec_gen_1",
                        "state": "active",
                        "content_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    }]
                })),
            )
        } else {
            (
                StatusCode::OK,
                Json(json!({
                    "ingest_id": "ing_gen",
                    "status": "no_candidates",
                    "records": []
                })),
            )
        }
    }

    async fn promote() -> (StatusCode, Json<Value>) {
        (
            StatusCode::OK,
            Json(json!({
                "promotion_id": "prom_gen_1",
                "status": "promoted",
                "promoted_count": 1,
                "skipped": []
            })),
        )
    }

    let ingest_status = Arc::new(Mutex::new("committed"));
    let app = Router::new()
        .route("/v2/health", get(health))
        .route("/v1/host/memory/ingest_trace", post(ingest))
        .route("/v1/host/memory/promote_scope", post(promote))
        .with_state(MockGenState {
            ingest_status: Arc::clone(&ingest_status),
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("state");
    fs::create_dir_all(&state_root).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700)).unwrap();
    let tok_path = dir.path().join("host.tok");
    fs::write(&tok_path, "gen-host-token-secret-1234567890").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();

    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig::default();
    let cwd = dir.path().to_str().unwrap();

    let make_opts = |ep: String| CaptureCliOptions {
        tool: Tool::Generic,
        phase: None,
        endpoint: Some(ep),
        host_token_file: Some(tok_path.clone()),
        state_dir: state_root.clone(),
        bank_id: Some("bank_gen".into()),
        scope: Some(
            evo_bridge::scope::ScopeId::parse_user_provided("proj:generic-five-status").unwrap(),
        ),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };

    let parse_single_generic_stderr = |res: &evo_bridge::capture::CaptureRunResult| -> Value {
        assert_eq!(
            res.stderr_lines.len(),
            1,
            "generic capture must emit exactly one JSON line on stderr; got {:?}",
            res.stderr_lines
        );
        serde_json::from_str(&res.stderr_lines[0]).unwrap_or_else(|e| {
            panic!(
                "stderr line must be valid JSON ({:?}): {e}",
                res.stderr_lines[0]
            )
        })
    };

    let opts = make_opts(format!("http://{addr}"));

    // 1. session_start -> "buffered"
    let r_start = run_capture(
        &opts,
        json!({"schema":"rsia.hook_event.v1","session_id":"gen-s1","event":"session_start","cwd":cwd})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r_start.exit_code, 0);
    assert_eq!(parse_single_generic_stderr(&r_start)["status"], "buffered");

    // 2. tool_result -> "buffered"
    let r_ev = run_capture(
        &opts,
        json!({
            "schema":"rsia.hook_event.v1",
            "session_id":"gen-s1",
            "event":"tool_result",
            "cwd":cwd,
            "payload":{
                "tool_class":"exec",
                "call_id":"c1",
                "command":"cargo test",
                "path":null,
                "outcome":"ok",
                "exit_code":0,
                "content":"passed"
            }
        })
        .to_string()
        .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r_ev.exit_code, 0);
    assert_eq!(parse_single_generic_stderr(&r_ev)["status"], "buffered");

    // 3. assistant_turn below flush threshold -> "skipped"
    let r_flush = run_capture(
        &opts,
        json!({"schema":"rsia.hook_event.v1","session_id":"gen-s1","event":"assistant_turn","cwd":cwd})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r_flush.exit_code, 0);
    assert_eq!(parse_single_generic_stderr(&r_flush)["status"], "skipped");

    // 4. pre_compact -> "buffered"
    let r_compact = run_capture(
        &opts,
        json!({"schema":"rsia.hook_event.v1","session_id":"gen-s1","event":"pre_compact","cwd":cwd})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r_compact.exit_code, 0);
    assert_eq!(
        parse_single_generic_stderr(&r_compact)["status"],
        "buffered"
    );

    // 5. session_end with committed ingest -> "committed"
    let sid1 = derive_session_id(Tool::Generic, "gen-s1").unwrap();
    write_recall_state(
        &StatePaths::new(&state_root, Tool::Generic, &sid1).recall_all,
        "run_gen_1",
    );
    let r_end1 = run_capture(
        &opts,
        json!({"schema":"rsia.hook_event.v1","session_id":"gen-s1","event":"session_end","cwd":cwd})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r_end1.exit_code, 0);
    assert_eq!(parse_single_generic_stderr(&r_end1)["status"], "committed");

    // 6. session_end with empty buffer -> "skipped"
    let r_end_empty = run_capture(
        &opts,
        json!({"schema":"rsia.hook_event.v1","session_id":"gen-s1","event":"session_end","cwd":cwd})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r_end_empty.exit_code, 0);
    assert_eq!(
        parse_single_generic_stderr(&r_end_empty)["status"],
        "skipped"
    );

    // 7. session_end with no_candidates ingest -> "no_candidates"
    *ingest_status.lock().unwrap() = "no_candidates";
    let sid2 = derive_session_id(Tool::Generic, "gen-s2").unwrap();
    write_recall_state(
        &StatePaths::new(&state_root, Tool::Generic, &sid2).recall_all,
        "run_gen_2",
    );
    let _ = run_capture(
        &opts,
        json!({
            "schema":"rsia.hook_event.v1",
            "session_id":"gen-s2",
            "event":"tool_result",
            "cwd":cwd,
            "payload":{
                "tool_class":"exec",
                "call_id":"c2",
                "command":"echo hi",
                "path":null,
                "outcome":"ok",
                "exit_code":0,
                "content":"hi"
            }
        })
        .to_string()
        .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    let r_end2 = run_capture(
        &opts,
        json!({"schema":"rsia.hook_event.v1","session_id":"gen-s2","event":"session_end","cwd":cwd})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r_end2.exit_code, 0);
    assert_eq!(
        parse_single_generic_stderr(&r_end2)["status"],
        "no_candidates"
    );

    // 8. session_end with missing run_id (plus corrupt capture.json) -> single-line JSON "failed"
    let sid3 = derive_session_id(Tool::Generic, "gen-s3").unwrap();
    let paths3 = StatePaths::new(&state_root, Tool::Generic, &sid3);
    let _ = run_capture(
        &opts,
        json!({
            "schema":"rsia.hook_event.v1",
            "session_id":"gen-s3",
            "event":"tool_result",
            "cwd":cwd,
            "payload":{
                "tool_class":"exec",
                "call_id":"c3",
                "command":"echo hi",
                "path":null,
                "outcome":"ok",
                "exit_code":0,
                "content":"hi"
            }
        })
        .to_string()
        .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    fs::write(paths3.capture_state(), "{corrupt").unwrap();
    let r_end3 = run_capture(
        &opts,
        json!({"schema":"rsia.hook_event.v1","session_id":"gen-s3","event":"session_end","cwd":cwd})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r_end3.exit_code, 0);
    let st3 = parse_single_generic_stderr(&r_end3);
    assert_eq!(st3["status"], "failed");
    assert_eq!(st3["error_class"], "run_id_unavailable");

    srv.abort();
}

fn make_exec_buffer_event(
    call_id: &str,
    command: &str,
    content: &str,
) -> evo_bridge::capture::BufferEvent {
    evo_bridge::capture::BufferEvent {
        call_id: Some(call_id.to_owned()),
        command: Some(command.to_owned()),
        content: Some(content.to_owned()),
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    }
}

#[tokio::test]
async fn rework_item1_flush_and_pi_event_preserve_buffer_on_unreachable_and_dedup_crash_pending() {
    use evo_bridge::capture::{append_buffer_events, read_buffer_events};

    // Dead loopback port (closed immediately so every HTTP call fails serve_unreachable).
    let dead_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_ep = format!("http://127.0.0.1:{}", dead_l.local_addr().unwrap().port());
    drop(dead_l);

    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("state");
    let tok_file = dir.path().join("host.token");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig {
        phase_budget: Duration::from_secs(5),
        retry_backoffs: [
            Duration::from_millis(5),
            Duration::from_millis(10),
            Duration::from_millis(15),
        ],
        ..CaptureRuntimeConfig::default()
    };

    // (1a) Buffer 140 events >= 1 MiB, server down -> `--phase flush` MUST preserve all 140 lines
    //      in events.jsonl and create 0 pending files.
    let sid_flush = derive_session_id(Tool::ClaudeCode, "sess-flush-unreachable").unwrap();
    let paths_flush = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_flush);
    fs::create_dir_all(&paths_flush.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths_flush.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_recall_state(&paths_flush.recall_all, "run_flush_unreach");
    let big_payload = "x".repeat(8 * 1024);
    let mut events_140 = Vec::with_capacity(140);
    for i in 0..140 {
        events_140.push(make_exec_buffer_event(
            &format!("c-flush-{i}"),
            &format!("cmd-{i}"),
            &big_payload,
        ));
    }
    let (n_ev, n_bytes) =
        append_buffer_events(&paths_flush, &events_140, Duration::from_secs(1)).unwrap();
    assert_eq!(n_ev, 140);
    assert!(n_bytes >= 1024 * 1024, "must exceed 1 MiB flush threshold");

    let flush_opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::Flush),
        endpoint: Some(dead_ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:flushscope").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    let flush_in = json!({
        "session_id": "sess-flush-unreachable",
        "hook_event_name": "Stop",
        "cwd": dir.path().to_str().unwrap()
    });
    let res_flush = run_capture(
        &flush_opts,
        flush_in.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_flush.exit_code, 0);
    assert!(
        res_flush
            .stderr_lines
            .iter()
            .any(|l| l == "serve_unreachable")
    );
    assert!(
        paths_flush.events.exists(),
        "events.jsonl must NOT be lost on unreachable flush"
    );
    let after_flush = read_buffer_events(&paths_flush, Duration::from_secs(1)).unwrap();
    assert_eq!(
        after_flush.len(),
        140,
        "all 140 buffered events must remain intact when flush fails before writing pending"
    );
    assert!(
        !paths_flush.pending(1).exists(),
        "no pending file should be written when server is unreachable before staging"
    );

    // (1b) Same >= 1 MiB buffer with `--tool pi --phase event` while server is unreachable ->
    //      all 141 events remain intact in events.jsonl, 0 pending files.
    let sid_pi = derive_session_id(Tool::Pi, "sess-pi-unreachable").unwrap();
    let paths_pi = StatePaths::new(&state_root, Tool::Pi, &sid_pi);
    fs::create_dir_all(&paths_pi.tool_dir).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&paths_pi.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    write_recall_state(&paths_pi.recall_all, "run_pi_unreach");
    append_buffer_events(&paths_pi, &events_140, Duration::from_secs(1)).unwrap();

    let pi_opts = CaptureCliOptions {
        tool: Tool::Pi,
        phase: Some(CapturePhase::Event),
        endpoint: Some(dead_ep),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:piscope").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    let pi_ev = json!({
        "schema": "rsia.hook_event.v1",
        "session_id": "sess-pi-unreachable",
        "event": "tool_result",
        "cwd": dir.path().to_str().unwrap(),
        "payload": {
            "tool_class": "exec",
            "call_id": "c_pi_141",
            "command": "echo pi",
            "path": null,
            "outcome": "ok",
            "exit_code": 0,
            "content": "event-141"
        }
    });
    let res_pi = run_capture(&pi_opts, pi_ev.to_string().as_bytes(), &tripwire, &runtime).await;
    assert_eq!(res_pi.exit_code, 0);
    let after_pi = read_buffer_events(&paths_pi, Duration::from_secs(1)).unwrap();
    assert_eq!(
        after_pi.len(),
        142,
        "pi threshold flush failure must keep all 140 prior + 2 newly appended (tool_call+tool_result) events in events.jsonl"
    );
    assert!(!paths_pi.pending(1).exists());

    // (1c) Crash-recovery dedup: `<sid>.1.pending.json` covers events 0..3 WHILE `events.jsonl`
    //      still has events 0..5 -> next `end` sends 0..3 ONCE (via pending) and 3..5 ONCE (batch 2),
    //      ZERO duplicates!
    let received_commands: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let rc = received_commands.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [{"bank_id": "bank_dedup", "bank_epoch_id": "bep_dedup", "state": "active"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let rc = rc.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let mut guard = rc.lock().unwrap();
                    for ev in v["trace_events"].as_array().unwrap() {
                        if let Some(cmd) = ev["command"].as_str() {
                            guard.push(cmd.to_owned());
                        }
                    }
                    (
                        StatusCode::OK,
                        Json(json!({"status": "no_candidates", "records": []})),
                    )
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let sid_crash = derive_session_id(Tool::ClaudeCode, "sess-crash-dedup").unwrap();
    let paths_crash = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_crash);
    write_recall_state(&paths_crash.recall_all, "run_crash_dedup");
    let mut five_events = Vec::new();
    for i in 0..5 {
        five_events.push(make_exec_buffer_event(
            &format!("c-dedup-{i}"),
            &format!("unique-cmd-{i}"),
            &format!("out-{i}"),
        ));
    }
    append_buffer_events(&paths_crash, &five_events, Duration::from_secs(1)).unwrap();

    // Simulate power loss after writing `<sid>.1.pending.json` (covering events 0..3)
    // BEFORE trimming `events.jsonl` (which still holds all 5 events 0..5).
    let pending_trace_events: Vec<TraceEvent> = five_events[..3]
        .iter()
        .enumerate()
        .map(|(i, ev)| ev.clone().into_trace_event(i as u32))
        .collect();
    let pending_body = json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": "bank_dedup",
        "bank_epoch_id": "bep_dedup",
        "ingest_id": derive_ingest_id(sid_crash.as_str(), 1),
        "run_id": "run_crash_dedup",
        "scope_id": "@session",
        "role_tag": "main",
        "trace_events": pending_trace_events,
        "workspace_diff_attachment": null,
    });
    write_mode_0600(
        &paths_crash.pending(1),
        serde_json::to_vec(&pending_body).unwrap().as_slice(),
    );
    write_mode_0600(
        &paths_crash.capture_state(),
        json!({
            "schema": HOOK_CAPTURE_STATE_SCHEMA,
            "next_batch": 2,
            "ended": false,
            "worktree_root": null,
            "checkpoint_state_dir": null,
            "pre_tree_sha": null,
            "post_tree_sha": null,
            "post_worktree_state_sha256": null,
            "post_gap_reasons": [],
            "scope_id": "proj:crashscope"
        })
        .to_string()
        .as_bytes(),
    );

    let end_opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::End),
        endpoint: Some(ep),
        host_token_file: Some(tok_file),
        state_dir: state_root,
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:crashscope").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    let end_in = json!({
        "session_id": "sess-crash-dedup",
        "hook_event_name": "SessionEnd",
        "cwd": dir.path().to_str().unwrap()
    });
    let res_end = run_capture(
        &end_opts,
        end_in.to_string().as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_end.exit_code, 0);
    let sent = received_commands.lock().unwrap().clone();
    assert_eq!(
        sent,
        vec![
            "unique-cmd-0",
            "unique-cmd-1",
            "unique-cmd-2",
            "unique-cmd-3",
            "unique-cmd-4",
        ],
        "crash-recovery dedup must send each event exactly once with zero duplicates"
    );
    assert!(!paths_crash.events.exists());
    assert!(!paths_crash.pending(1).exists());
    srv.abort();
}

#[tokio::test]
async fn rework_item2_legacy_sweep_isolates_project_scope_worktree_and_invalid_saved_scope() {
    let promoted_targets: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let trace_headers: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let ingested_runs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let pt = promoted_targets.clone();
    let th = trace_headers.clone();
    let ir = ingested_runs.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [{"bank_id": "bank_iso", "bank_epoch_id": "bep_iso", "state": "active"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let ir = ir.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    ir.lock()
                        .unwrap()
                        .push(v["run_id"].as_str().unwrap().to_owned());
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": "committed",
                            "records": [{
                                "record_id": "rec_iso_1",
                                "state": "active",
                                "content_sha256": "a".repeat(64)
                            }]
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/memory/promote_scope",
            post(move |body: Bytes| {
                let pt = pt.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    pt.lock().unwrap().push((
                        v["source_run_id"].as_str().unwrap().to_owned(),
                        v["target_scope"].as_str().unwrap().to_owned(),
                    ));
                    (StatusCode::OK, Json(json!({"status": "promoted"})))
                }
            }),
        )
        .route(
            "/v1/host/trace",
            post(move |body: Bytes| {
                let th = th.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let raw_body: Vec<u8> = v["record"]["body"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|n| n.as_u64().unwrap() as u8)
                        .collect();
                    let text = String::from_utf8(raw_body).unwrap();
                    let first_line = text.lines().next().unwrap();
                    let hdr: Value = serde_json::from_str(first_line).unwrap();
                    th.lock().unwrap().push(hdr);
                    (StatusCode::OK, Json(json!({"id": "strace-iso", "stored": true})))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let repo_a = dir.path().join("project-a");
    let repo_b = dir.path().join("project-b");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();
    init_git_repo(&repo_a);
    init_git_repo(&repo_b);
    let scope_a = derive_project_scope_from_cwd(&repo_a).unwrap();
    let scope_b = derive_project_scope_from_cwd(&repo_b).unwrap();
    assert_ne!(scope_a, scope_b);

    let state_root = dir.path().join("state");
    let tok_file = dir.path().join("host.token");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig {
        legacy_idle_age: Duration::ZERO,
        today_utc_override: Some("2027-03-04".into()),
        ..CaptureRuntimeConfig::default()
    };

    // (2a) Project A runs start + event (no explicit --scope -> saves scope_a).
    let sid_a = derive_session_id(Tool::ClaudeCode, "proj-a-orphan").unwrap();
    let paths_a = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_a);
    let start_a_opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::Start),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: None,
        no_diff: true,
        no_trace: false,
        print_request: false,
    };
    run_capture(
        &start_a_opts,
        json!({"session_id": "proj-a-orphan", "hook_event_name": "SessionStart", "cwd": repo_a.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    write_recall_state(&paths_a.recall_all, "run_proj_a");
    let ev_a_opts = CaptureCliOptions {
        phase: Some(CapturePhase::Event),
        ..start_a_opts.clone()
    };
    run_capture(
        &ev_a_opts,
        json!({
            "session_id": "proj-a-orphan",
            "hook_event_name": "PostToolUse",
            "cwd": repo_a.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_use_id": "tu_a1",
            "tool_input": {"command": "cargo test"},
            "tool_response": {"stdout": "ok"}
        })
        .to_string()
        .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;

    // Now Project B runs `start` with Project B's cwd AND explicit `--scope proj:explicitb`!
    let start_b_opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::Start),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:explicitb").unwrap()),
        no_diff: true,
        no_trace: false,
        print_request: false,
    };
    let res_b = run_capture(
        &start_b_opts,
        json!({"session_id": "proj-b-live", "hook_event_name": "SessionStart", "cwd": repo_b.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_b.exit_code, 0);

    {
        let promos = promoted_targets.lock().unwrap();
        assert_eq!(
            promos.as_slice(),
            &[("run_proj_a".to_owned(), scope_a.as_str().to_owned())],
            "orphan A must promote strictly to project A's saved scope, NEVER project B's scope"
        );
        let hdrs = trace_headers.lock().unwrap();
        assert_eq!(hdrs.len(), 1);
        assert_eq!(
            hdrs[0]["project_scope"].as_str(),
            Some(scope_a.as_str()),
            "orphan A's trusted trace header must carry project A's saved scope"
        );
    }

    // (2b) Orphan with missing saved scope_id AND orphan with invalid saved scope_id (`sess:bad`)
    //      must commit to @session ONLY, NEVER promote to project B, and NEVER emit foreign trace header.
    for (host_sid, run_id, saved_scope_val) in [
        ("orphan-missing-scope", "run_orphan_missing", Value::Null),
        (
            "orphan-invalid-scope",
            "run_orphan_invalid",
            Value::String("sess:reserved_illegal".into()),
        ),
    ] {
        promoted_targets.lock().unwrap().clear();
        trace_headers.lock().unwrap().clear();
        ingested_runs.lock().unwrap().clear();

        let state_sub = dir.path().join(format!("st-{host_sid}"));
        let sid_o = derive_session_id(Tool::ClaudeCode, host_sid).unwrap();
        let paths_o = StatePaths::new(&state_sub, Tool::ClaudeCode, &sid_o);
        fs::create_dir_all(&paths_o.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&state_sub, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths_o.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_recall_state(&paths_o.recall_all, run_id);
        evo_bridge::capture::append_buffer_events(
            &paths_o,
            &[make_exec_buffer_event("c-orphan", "cargo test", "ok")],
            Duration::from_secs(1),
        )
        .unwrap();
        write_mode_0600(
            &paths_o.capture_state(),
            json!({
                "schema": HOOK_CAPTURE_STATE_SCHEMA,
                "next_batch": 1,
                "ended": false,
                "worktree_root": null,
                "checkpoint_state_dir": null,
                "pre_tree_sha": null,
                "post_tree_sha": null,
                "post_worktree_state_sha256": null,
                "post_gap_reasons": [],
                "scope_id": saved_scope_val
            })
            .to_string()
            .as_bytes(),
        );

        let mut opts_sweep = start_b_opts.clone();
        opts_sweep.state_dir = state_sub;
        let res = run_capture(
            &opts_sweep,
            json!({"session_id": "proj-b-sweeper", "hook_event_name": "SessionStart", "cwd": repo_b.to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(res.exit_code, 0);
        assert_eq!(
            ingested_runs.lock().unwrap().as_slice(),
            &[run_id.to_owned()],
            "{host_sid} must still commit to @session"
        );
        assert!(
            promoted_targets.lock().unwrap().is_empty(),
            "{host_sid} with missing/invalid saved scope must NOT promote to any project scope"
        );
        assert!(
            trace_headers.lock().unwrap().is_empty(),
            "{host_sid} with missing/invalid saved scope must NOT emit cross-project trace header"
        );
        assert!(!paths_o.events.exists());
    }

    srv.abort();
}

const GIT_ENV_CHILD_REPO: &str = "RSIA_TEST_GIT_ENV_TARGET_REPO";
const GIT_ENV_CHILD_STATE: &str = "RSIA_TEST_GIT_ENV_STATE_DIR";
const GIT_ENV_CHILD_ENDPOINT: &str = "RSIA_TEST_GIT_ENV_ENDPOINT";
const GIT_ENV_CHILD_TOK: &str = "RSIA_TEST_GIT_ENV_TOK";

#[tokio::test]
async fn rework_item3_checkpoint_refs_refuse_symlink_and_oid_mismatch_and_clear_git_env() {
    let ckpt_bin = locate_checkpoint_bin();

    // Child mode for poisoned `GIT_DIR` / `GIT_WORK_TREE` verification (zero unsafe!).
    if let (Ok(repo_s), Ok(state_s), Ok(ep), Ok(tok_s)) = (
        std::env::var(GIT_ENV_CHILD_REPO),
        std::env::var(GIT_ENV_CHILD_STATE),
        std::env::var(GIT_ENV_CHILD_ENDPOINT),
        std::env::var(GIT_ENV_CHILD_TOK),
    ) {
        let tripwire = evo_bridge::capture::TripwireSet::compiled();
        let runtime = CaptureRuntimeConfig {
            checkpoint_bin: Some(ckpt_bin),
            ..CaptureRuntimeConfig::default()
        };
        let opts_start = CaptureCliOptions {
            tool: Tool::ClaudeCode,
            phase: Some(CapturePhase::Start),
            endpoint: Some(ep.clone()),
            host_token_file: Some(PathBuf::from(&tok_s)),
            state_dir: PathBuf::from(&state_s),
            bank_id: None,
            scope: None,
            no_diff: false,
            no_trace: true,
            print_request: false,
        };
        let r1 = run_capture(
            &opts_start,
            json!({"session_id": "sess-git-env-poison", "hook_event_name": "SessionStart", "cwd": repo_s})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(r1.exit_code, 0);
        let opts_end = CaptureCliOptions {
            phase: Some(CapturePhase::End),
            ..opts_start
        };
        let r2 = run_capture(
            &opts_end,
            json!({"session_id": "sess-git-env-poison", "hook_event_name": "SessionEnd", "cwd": repo_s})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(r2.exit_code, 0);
        return;
    }

    let app = Router::new().route(
        "/v2/health",
        get(|| async {
            (
                StatusCode::OK,
                Json(json!({
                    "caller": {"role": "host"},
                    "memory_banks": [{"bank_id": "bank_ref", "bank_epoch_id": "bep_ref", "state": "active"}]
                })),
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    let git_out = |repo_dir: &Path, args: &[&str]| -> String {
        let o = Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args:?} failed");
        String::from_utf8(o.stdout).unwrap().trim().to_owned()
    };
    let head_commit = git_out(&repo, &["rev-parse", "HEAD"]);
    git_out(&repo, &["branch", "precious", &head_commit]);

    let state_root = dir.path().join("state");
    let tok_file = dir.path().join("host.token");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig {
        checkpoint_bin: Some(ckpt_bin),
        ..CaptureRuntimeConfig::default()
    };

    let make_opts = |phase: CapturePhase| CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(phase),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: None,
        no_diff: false,
        no_trace: true,
        print_request: false,
    };

    // (3a) Delete side: symbolic ref pointing to `refs/heads/precious` -> MUST NOT delete precious!
    let host_sid_sym = "sess-symref-precious";
    let sid_sym = derive_session_id(Tool::ClaudeCode, host_sid_sym).unwrap();
    let pre_ref_sym = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_sym.as_str());
    run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": host_sid_sym, "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert!(git_ref_exists(&repo, &pre_ref_sym));
    // Replace pre_ref with a symbolic ref pointing to user's `refs/heads/precious`!
    git_out(&repo, &["update-ref", "-d", &pre_ref_sym]);
    git_out(
        &repo,
        &["symbolic-ref", &pre_ref_sym, "refs/heads/precious"],
    );

    let res_sym_end = run_capture(
        &make_opts(CapturePhase::End),
        json!({"session_id": host_sid_sym, "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_sym_end.exit_code, 0);
    assert!(
        git_ref_exists(&repo, "refs/heads/precious"),
        "end MUST NEVER delete user branch refs/heads/precious via symbolic checkpoint ref"
    );
    assert_eq!(
        git_out(&repo, &["rev-parse", "refs/heads/precious"]),
        head_commit
    );
    assert!(
        !res_sym_end.stderr_lines.is_empty(),
        "skipping symbolic ref must emit a diagnostic line to stderr"
    );

    // (3b) Delete side: direct ref whose OID was changed from session's recorded OID -> MUST NOT delete!
    let host_sid_oid = "sess-oid-mismatch";
    let sid_oid = derive_session_id(Tool::ClaudeCode, host_sid_oid).unwrap();
    let pre_ref_oid = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_oid.as_str());
    run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": host_sid_oid, "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    // Point pre_ref_oid directly at head_commit (different OID than recorded tree sha).
    git_out(
        &repo,
        &["update-ref", "--no-deref", &pre_ref_oid, &head_commit],
    );
    let res_oid_end = run_capture(
        &make_opts(CapturePhase::End),
        json!({"session_id": host_sid_oid, "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_oid_end.exit_code, 0);
    assert!(
        git_ref_exists(&repo, &pre_ref_oid),
        "ref with mismatched OID must NOT be deleted"
    );
    assert!(
        !res_oid_end.stderr_lines.is_empty(),
        "skipping mismatched OID ref must log to stderr"
    );

    // (3c) Write side: pre-planted symbolic ref pointing to an unborn branch -> `start` MUST NOT
    //      create `refs/heads/unborn_precious`!
    let host_sid_write = "sess-write-symref";
    let sid_write = derive_session_id(Tool::ClaudeCode, host_sid_write).unwrap();
    let pre_ref_write = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_write.as_str());
    git_out(
        &repo,
        &["symbolic-ref", &pre_ref_write, "refs/heads/unborn_precious"],
    );
    let res_write = run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": host_sid_write, "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_write.exit_code, 0);
    assert!(
        !git_ref_exists(&repo, "refs/heads/unborn_precious"),
        "write side must refuse symbolic ref and NEVER create refs/heads/unborn_precious"
    );
    assert!(
        !res_write.stderr_lines.is_empty(),
        "write side refusing symbolic ref must log to stderr"
    );

    // (3c-post) Write side for `post` ref: planted symbolic ref pointing to `refs/heads/precious`
    //           -> `flush` MUST NOT delete or overwrite `refs/heads/precious`!
    let host_sid_post_sym = "sess-write-post-symref";
    let sid_post_sym = derive_session_id(Tool::ClaudeCode, host_sid_post_sym).unwrap();
    let post_ref_sym = format!(
        "refs/rsia/checkpoints/{}/session/0/post",
        sid_post_sym.as_str()
    );
    run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": host_sid_post_sym, "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    git_out(
        &repo,
        &["symbolic-ref", &post_ref_sym, "refs/heads/precious"],
    );
    let res_post_flush = run_capture(
        &make_opts(CapturePhase::Flush),
        json!({"session_id": host_sid_post_sym, "hook_event_name": "Stop", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_post_flush.exit_code, 0);
    assert!(
        git_ref_exists(&repo, "refs/heads/precious"),
        "post write side must NEVER delete user branch refs/heads/precious via symbolic ref"
    );
    assert_eq!(
        git_out(&repo, &["rev-parse", "refs/heads/precious"]),
        head_commit
    );
    assert!(
        res_post_flush
            .stderr_lines
            .iter()
            .any(|l| l == "checkpoint_ref_symbolic_refused"),
        "post write side refusing symbolic ref must log to stderr: {:?}",
        res_post_flush.stderr_lines
    );

    // (3d) Poisoned `GIT_DIR` / `GIT_WORK_TREE` pointing to a decoy repo -> child clears `GIT_*`
    //      and NEVER creates or deletes refs in decoy repo!
    let decoy = dir.path().join("decoy-repo");
    fs::create_dir_all(&decoy).unwrap();
    init_git_repo(&decoy);
    let decoy_head = git_out(&decoy, &["rev-parse", "HEAD"]);
    let sid_env = derive_session_id(Tool::ClaudeCode, "sess-git-env-poison").unwrap();
    let env_pre_ref = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_env.as_str());
    // Plant a direct ref with the same name in decoy so if GIT_DIR leaked, end would delete it or start would collide!
    git_out(
        &decoy,
        &["update-ref", "--no-deref", &env_pre_ref, &decoy_head],
    );

    let child_state = dir.path().join("state-git-env");
    let repo_s = repo.to_string_lossy().into_owned();
    let state_s = child_state.to_string_lossy().into_owned();
    let ep_c = ep.clone();
    let tok_s = tok_file.to_string_lossy().into_owned();
    let decoy_git = decoy.join(".git").to_string_lossy().into_owned();
    let decoy_wt = decoy.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rework_item3_checkpoint_refs_refuse_symlink_and_oid_mismatch_and_clear_git_env",
                "--nocapture",
            ])
            .env("GIT_DIR", &decoy_git)
            .env("GIT_WORK_TREE", &decoy_wt)
            .env("GIT_COMMON_DIR", &decoy_git)
            .env(GIT_ENV_CHILD_REPO, &repo_s)
            .env(GIT_ENV_CHILD_STATE, &state_s)
            .env(GIT_ENV_CHILD_ENDPOINT, &ep_c)
            .env(GIT_ENV_CHILD_TOK, &tok_s)
            .output()
            .expect("spawn git env poison child")
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "git env child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        git_ref_exists(&decoy, &env_pre_ref),
        "poisoned GIT_DIR decoy repo ref must remain untouched"
    );
    // And verify the target repo's recorded worktree was `repo`, NOT `decoy`!
    let cap_state_raw = fs::read_to_string(
        StatePaths::new(&child_state, Tool::ClaudeCode, &sid_env).capture_state(),
    )
    .unwrap();
    let cap_state: Value = serde_json::from_str(&cap_state_raw).unwrap();
    assert_eq!(
        cap_state["worktree_root"].as_str(),
        Some(fs::canonicalize(&repo).unwrap().to_str().unwrap()),
        "worktree_root must resolve to target repo, ignoring poisoned GIT_DIR/GIT_WORK_TREE"
    );

    srv.abort();
}

#[tokio::test]
async fn rework_item4_quarantine_cleanup_per_session_pending_isolation_and_7day_prune_checkpoints()
{
    let ckpt_bin = locate_checkpoint_bin();
    let fail_ingest_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let mode_400_or_413 = Arc::new(AtomicUsize::new(0)); // 0=ok, 400, 413

    let fi = fail_ingest_id.clone();
    let m = mode_400_or_413.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [{"bank_id": "bank_c4", "bank_epoch_id": "bep_c4", "state": "active"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let fi = fi.clone();
                let m = m.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let ing_id = v["ingest_id"].as_str().unwrap_or("");
                    if fi.lock().unwrap().as_deref() == Some(ing_id) {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": {"code": "extraction_budget_exceeded"}})),
                        );
                    }
                    match m.load(Ordering::SeqCst) {
                        400 => (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error": {"code": "invalid_input"}})),
                        ),
                        413 => (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Json(json!({"error": {"code": "payload_too_large"}})),
                        ),
                        _ => (
                            StatusCode::OK,
                            Json(json!({"status": "no_candidates", "records": []})),
                        ),
                    }
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let state_root = dir.path().join("state");
    let tok_file = dir.path().join("host.token");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig {
        checkpoint_bin: Some(ckpt_bin),
        retry_backoffs: [
            Duration::from_millis(5),
            Duration::from_millis(5),
            Duration::from_millis(5),
        ],
        legacy_idle_age: Duration::ZERO,
        ..CaptureRuntimeConfig::default()
    };

    let make_opts = |phase: CapturePhase| CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(phase),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: None,
        no_diff: false,
        no_trace: true,
        print_request: false,
    };

    // (4a) 400 and 413 quarantine -> pending moved to rejected-*, buffer & pending empty ->
    //      MUST clean up pre/post git refs, delete `.ckpt` dir, and mark `ended = true`!
    for (host_s, code) in [("sess-q400", 400usize), ("sess-q413", 413usize)] {
        let sid = derive_session_id(Tool::ClaudeCode, host_s).unwrap();
        let paths = StatePaths::new(&state_root, Tool::ClaudeCode, &sid);
        let pre_ref = format!("refs/rsia/checkpoints/{}/session/0/pre", sid.as_str());
        run_capture(
            &make_opts(CapturePhase::Start),
            json!({"session_id": host_s, "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert!(git_ref_exists(&repo, &pre_ref));
        assert!(paths.checkpoint_state_dir().is_dir());
        write_recall_state(&paths.recall_all, "run_q");
        run_capture(
            &make_opts(CapturePhase::Event),
            json!({
                "session_id": host_s,
                "hook_event_name": "PostToolUse",
                "cwd": repo.to_str().unwrap(),
                "tool_name": "Bash",
                "tool_use_id": "tu_q",
                "tool_input": {"command": "echo q"},
                "tool_response": {"stdout": "q"}
            })
            .to_string()
            .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;

        mode_400_or_413.store(code, Ordering::SeqCst);
        let res = run_capture(
            &make_opts(CapturePhase::End),
            json!({"session_id": host_s, "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(res.exit_code, 0);
        assert!(
            !git_ref_exists(&repo, &pre_ref),
            "HTTP {code} quarantine must clean up checkpoint pre ref once buffer & pending are empty"
        );
        assert!(
            !paths.checkpoint_state_dir().exists(),
            "HTTP {code} quarantine must remove .ckpt directory"
        );
        let st: Value =
            serde_json::from_str(&fs::read_to_string(paths.capture_state()).unwrap()).unwrap();
        assert_eq!(
            st["ended"],
            json!(true),
            "HTTP {code} quarantine must mark ended=true"
        );
    }

    // (4b) Another session X has an unsent failing pending file -> Session Y succeeding MUST STILL
    //      clean up Session Y's refs, `.ckpt`, and set Session Y `ended = true`!
    mode_400_or_413.store(0, Ordering::SeqCst);
    let sid_x = derive_session_id(Tool::ClaudeCode, "sess-other-stuck").unwrap();
    let paths_x = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_x);
    let stuck_ing_id = derive_ingest_id(sid_x.as_str(), 1);
    *fail_ingest_id.lock().unwrap() = Some(stuck_ing_id.clone());
    write_mode_0600(
        &paths_x.pending(1),
        json!({
            "schema_version": "rsia.memory_ingest.v1",
            "bank_id": "bank_c4",
            "bank_epoch_id": "bep_c4",
            "ingest_id": stuck_ing_id,
            "run_id": "run_x",
            "scope_id": "@session",
            "role_tag": "main",
            "trace_events": [],
            "workspace_diff_attachment": null
        })
        .to_string()
        .as_bytes(),
    );

    let sid_y = derive_session_id(Tool::ClaudeCode, "sess-y-clean").unwrap();
    let paths_y = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_y);
    let pre_ref_y = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_y.as_str());
    run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": "sess-y-clean", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &CaptureRuntimeConfig {
            legacy_idle_age: Duration::from_secs(3600),
            ..runtime.clone()
        },
    )
    .await;
    assert!(git_ref_exists(&repo, &pre_ref_y));
    assert!(paths_y.checkpoint_state_dir().is_dir());
    write_recall_state(&paths_y.recall_all, "run_y");
    run_capture(
        &make_opts(CapturePhase::Event),
        json!({
            "session_id": "sess-y-clean",
            "hook_event_name": "PostToolUse",
            "cwd": repo.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_use_id": "tu_y",
            "tool_input": {"command": "echo y"},
            "tool_response": {"stdout": "y"}
        })
        .to_string()
        .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    let res_y = run_capture(
        &make_opts(CapturePhase::End),
        json!({"session_id": "sess-y-clean", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_y.exit_code, 0);
    assert!(
        !git_ref_exists(&repo, &pre_ref_y),
        "other session's failing pending MUST NOT block session Y's ref cleanup"
    );
    assert!(
        !paths_y.checkpoint_state_dir().exists(),
        "other session's failing pending MUST NOT block session Y's .ckpt cleanup"
    );
    let st_y: Value =
        serde_json::from_str(&fs::read_to_string(paths_y.capture_state()).unwrap()).unwrap();
    assert_eq!(st_y["ended"], json!(true));
    assert!(
        paths_x.pending(1).exists(),
        "session X pending remains untouched"
    );

    // (4c) Unlinked buffer (no run_id) pruned after 7 days MUST also delete its refs and `.ckpt`!
    let sid_u = derive_session_id(Tool::ClaudeCode, "sess-unlinked-7d").unwrap();
    let paths_u = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_u);
    let pre_ref_u = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_u.as_str());
    run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": "sess-unlinked-7d", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &CaptureRuntimeConfig {
            legacy_idle_age: Duration::from_secs(3600),
            ..runtime.clone()
        },
    )
    .await;
    run_capture(
        &make_opts(CapturePhase::Event),
        json!({
            "session_id": "sess-unlinked-7d",
            "hook_event_name": "PostToolUse",
            "cwd": repo.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_use_id": "tu_u",
            "tool_input": {"command": "echo u"},
            "tool_response": {"stdout": "u"}
        })
        .to_string()
        .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert!(git_ref_exists(&repo, &pre_ref_u));
    assert!(paths_u.checkpoint_state_dir().is_dir());
    let removed = prune_unlinked_buffers(
        &paths_u.tool_dir,
        Tool::ClaudeCode,
        &state_root,
        Duration::ZERO,
    );
    assert_eq!(removed, 1);
    assert!(!paths_u.events.exists());
    assert!(
        !git_ref_exists(&repo, &pre_ref_u),
        "7-day unlinked buffer prune must also delete session checkpoint refs"
    );
    assert!(
        !paths_u.checkpoint_state_dir().exists(),
        "7-day unlinked buffer prune must also delete session .ckpt directory"
    );

    srv.abort();
}

const CAP_PROXY_CHILD_EP: &str = "RSIA_TEST_CAP_PROXY_EP";
const CAP_PROXY_CHILD_TOK: &str = "RSIA_TEST_CAP_PROXY_TOK";
const CAP_PROXY_CHILD_STATE: &str = "RSIA_TEST_CAP_PROXY_STATE";

#[tokio::test]
async fn rework_item5_capture_refuses_redirects_and_ignores_proxy_env_vars() {
    use axum::http::header;

    if let (Ok(ep), Ok(tok_s), Ok(state_s)) = (
        std::env::var(CAP_PROXY_CHILD_EP),
        std::env::var(CAP_PROXY_CHILD_TOK),
        std::env::var(CAP_PROXY_CHILD_STATE),
    ) {
        let tripwire = evo_bridge::capture::TripwireSet::compiled();
        let opts = CaptureCliOptions {
            tool: Tool::ClaudeCode,
            phase: Some(CapturePhase::End),
            endpoint: Some(ep),
            host_token_file: Some(PathBuf::from(tok_s)),
            state_dir: PathBuf::from(&state_s),
            bank_id: None,
            scope: Some(evo_bridge::scope::validate_user_scope_id("proj:capproxy").unwrap()),
            no_diff: true,
            no_trace: true,
            print_request: false,
        };
        let r = run_capture(
            &opts,
            json!({"session_id": "sess-cap-proxy", "hook_event_name": "SessionEnd", "cwd": state_s})
                .to_string()
                .as_bytes(),
            &tripwire,
            &CaptureRuntimeConfig::default(),
        )
        .await;
        assert_eq!(r.exit_code, 0);
        return;
    }

    let dir = TempDir::new().unwrap();
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();

    // 1. 307 and 302 redirects -> second address gets 0 requests and 0 token bytes.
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
                .is_some_and(|v| v.contains(HOST_TOKEN))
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
        let host_s = format!("sess-cap-redir-{}", code.as_u16());
        let sid = derive_session_id(Tool::ClaudeCode, &host_s).unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_recall_state(&paths.recall_all, "run_redir");
        evo_bridge::capture::append_buffer_events(
            &paths,
            &[make_exec_buffer_event("c-redir", "echo hi", "hi")],
            Duration::from_secs(1),
        )
        .unwrap();

        let opts = CaptureCliOptions {
            tool: Tool::ClaudeCode,
            phase: Some(CapturePhase::End),
            endpoint: Some(redir_ep),
            host_token_file: Some(tok_file.clone()),
            state_dir: st,
            bank_id: None,
            scope: Some(evo_bridge::scope::validate_user_scope_id("proj:redir").unwrap()),
            no_diff: true,
            no_trace: true,
            print_request: false,
        };
        let r = run_capture(
            &opts,
            json!({"session_id": host_s, "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &CaptureRuntimeConfig::default(),
        )
        .await;
        assert_eq!(r.exit_code, 0);
        assert_eq!(
            second_hits.load(Ordering::SeqCst),
            0,
            "capture must not follow {code} redirect"
        );
        assert_eq!(
            second_tok_hits.load(Ordering::SeqCst),
            0,
            "capture must not send token on {code} redirect"
        );
        redir_srv.abort();
    }

    // 2. Proxy env vars -> proxy receives 0 requests & 0 token bytes; direct serve succeeds.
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
                .is_some_and(|v| v.contains(HOST_TOKEN))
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

    let direct_ingests = Arc::new(AtomicUsize::new(0));
    let di = direct_ingests.clone();
    let direct_app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [{"bank_id": "bank_p", "bank_epoch_id": "bep_p", "state": "active"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move || {
                let di = di.clone();
                async move {
                    di.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::OK,
                        Json(json!({"status": "no_candidates", "records": []})),
                    )
                }
            }),
        );
    let direct_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_ep = format!("http://127.0.0.1:{}", direct_l.local_addr().unwrap().port());
    let direct_srv = tokio::spawn(async move {
        let _ = axum::serve(direct_l, direct_app).await;
    });

    let st_proxy = dir.path().join("st-cap-proxy");
    let sid_p = derive_session_id(Tool::ClaudeCode, "sess-cap-proxy").unwrap();
    let paths_p = StatePaths::new(&st_proxy, Tool::ClaudeCode, &sid_p);
    fs::create_dir_all(&paths_p.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&st_proxy, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths_p.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_recall_state(&paths_p.recall_all, "run_cap_proxy");
    evo_bridge::capture::append_buffer_events(
        &paths_p,
        &[make_exec_buffer_event("c-proxy", "echo p", "p")],
        Duration::from_secs(1),
    )
    .unwrap();

    let tok_s = tok_file.to_string_lossy().into_owned();
    let st_s = st_proxy.to_string_lossy().into_owned();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rework_item5_capture_refuses_redirects_and_ignores_proxy_env_vars",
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
            .env(CAP_PROXY_CHILD_EP, &direct_ep)
            .env(CAP_PROXY_CHILD_TOK, &tok_s)
            .env(CAP_PROXY_CHILD_STATE, &st_s)
            .output()
            .expect("spawn capture proxy child")
    })
    .await
    .unwrap();
    assert!(
        out.status.success(),
        "capture proxy child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(direct_ingests.load(Ordering::SeqCst), 1);
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 0);
    assert_eq!(proxy_tok_hits.load(Ordering::SeqCst), 0);

    direct_srv.abort();
    proxy_srv.abort();
    second_srv.abort();
}

#[tokio::test]
async fn rework_item6_item7_scope_precedence_active_only_409_once_promote_fail_and_ended_pending_sweep()
 {
    let ckpt_bin = locate_checkpoint_bin();
    let health_calls = Arc::new(AtomicUsize::new(0));
    let ingest_calls = Arc::new(AtomicUsize::new(0));
    let ingest_mode = Arc::new(AtomicUsize::new(0)); // 0=ok+mixed records, 1=always 409 epoch_mismatch, 2=always 503
    let promote_fail = Arc::new(AtomicUsize::new(0));
    let promoted_reqs: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    let hc = health_calls.clone();
    let ic = ingest_calls.clone();
    let im = ingest_mode.clone();
    let pf = promote_fail.clone();
    let pr = promoted_reqs.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let hc = hc.clone();
                async move {
                    let n = hc.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        StatusCode::OK,
                        Json(json!({
                            "caller": {"role": "host"},
                            "memory_banks": [{"bank_id": "bank_67", "bank_epoch_id": format!("bep_{n}"), "state": "active"}]
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move || {
                let ic = ic.clone();
                let im = im.clone();
                async move {
                    ic.fetch_add(1, Ordering::SeqCst);
                    match im.load(Ordering::SeqCst) {
                        1 => (
                            StatusCode::CONFLICT,
                            Json(json!({"error": {"code": "epoch_mismatch"}})),
                        ),
                        2 => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": {"code": "extraction_budget_exceeded"}})),
                        ),
                        _ => (
                            StatusCode::OK,
                            Json(json!({
                                "status": "committed",
                                "records": [
                                    {"record_id": "rec_act_1", "state": "active", "content_sha256": "1".repeat(64)},
                                    {"record_id": "rec_cand_2", "state": "candidate", "content_sha256": "2".repeat(64)},
                                    {"record_id": "rec_quar_3", "state": "quarantined", "content_sha256": "3".repeat(64)}
                                ]
                            })),
                        ),
                    }
                }
            }),
        )
        .route(
            "/v1/host/memory/promote_scope",
            post(move |body: Bytes| {
                let pf = pf.clone();
                let pr = pr.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    pr.lock().unwrap().push(v);
                    if pf.load(Ordering::SeqCst) == 1 {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({"error": {"code": "internal_error"}})),
                        );
                    }
                    (StatusCode::OK, Json(json!({"status": "promoted"})))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let cwd_scope = derive_project_scope_from_cwd(&repo).unwrap();
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig {
        checkpoint_bin: Some(ckpt_bin),
        retry_backoffs: [
            Duration::from_millis(5),
            Duration::from_millis(5),
            Duration::from_millis(5),
        ],
        legacy_idle_age: Duration::ZERO,
        ..CaptureRuntimeConfig::default()
    };

    let seed_session = |st_root: &Path, host_sid: &str, run_id: &str, saved_scope: Option<&str>| {
        let sid = derive_session_id(Tool::ClaudeCode, host_sid).unwrap();
        let paths = StatePaths::new(st_root, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(st_root, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_recall_state(&paths.recall_all, run_id);
        evo_bridge::capture::append_buffer_events(
            &paths,
            &[make_exec_buffer_event("c-67", "echo 67", "ok")],
            Duration::from_secs(1),
        )
        .unwrap();
        if let Some(sc) = saved_scope {
            write_mode_0600(
                &paths.capture_state(),
                json!({
                    "schema": HOOK_CAPTURE_STATE_SCHEMA,
                    "next_batch": 1,
                    "ended": false,
                    "worktree_root": null,
                    "checkpoint_state_dir": null,
                    "pre_tree_sha": null,
                    "post_tree_sha": null,
                    "post_worktree_state_sha256": null,
                    "post_gap_reasons": [],
                    "scope_id": sc
                })
                .to_string()
                .as_bytes(),
            );
        }
        (sid, paths)
    };

    // (6a + 6b) Explicit --scope wins over cwd and saved scope; ONLY `active` records promoted!
    let st6 = dir.path().join("st6");
    seed_session(&st6, "sess-6-explicit", "run_6e", Some("proj:savedscope"));
    let opts_6e = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::End),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: st6.clone(),
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:explicit6").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    run_capture(
        &opts_6e,
        json!({"session_id": "sess-6-explicit", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    {
        let reqs = promoted_reqs.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0]["target_scope"], "proj:explicit6");
        let sel = reqs[0]["selected_records"].as_array().unwrap();
        assert_eq!(sel.len(), 1, "only active records may be promoted: {sel:?}");
        assert_eq!(sel[0]["record_id"], "rec_act_1");
    }

    // Precedence 2: no `--scope`, hook provides `cwd` -> uses `cwd_scope` over saved scope.
    promoted_reqs.lock().unwrap().clear();
    seed_session(&st6, "sess-6-cwd", "run_6c", Some("proj:savedscope"));
    let opts_6_no_scope = CaptureCliOptions {
        scope: None,
        ..opts_6e.clone()
    };
    run_capture(
        &opts_6_no_scope,
        json!({"session_id": "sess-6-cwd", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(
        promoted_reqs.lock().unwrap()[0]["target_scope"].as_str(),
        Some(cwd_scope.as_str())
    );

    // Precedence 3: no `--scope` and no `cwd` in hook -> uses saved `state.scope_id`!
    promoted_reqs.lock().unwrap().clear();
    seed_session(&st6, "sess-6-saved", "run_6s", Some("proj:savedonly"));
    run_capture(
        &opts_6_no_scope,
        json!({"session_id": "sess-6-saved", "hook_event_name": "SessionEnd"})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(
        promoted_reqs.lock().unwrap()[0]["target_scope"],
        "proj:savedonly"
    );

    // (7a) Persistent 409 `epoch_mismatch` refreshes `/v2/health` AT MOST ONCE!
    let st7a = dir.path().join("st7a");
    seed_session(&st7a, "sess-7a-409", "run_7a", Some("proj:s7a"));
    health_calls.store(0, Ordering::SeqCst);
    ingest_calls.store(0, Ordering::SeqCst);
    ingest_mode.store(1, Ordering::SeqCst);
    let opts_7a = CaptureCliOptions {
        state_dir: st7a,
        ..opts_6_no_scope.clone()
    };
    run_capture(
        &opts_7a,
        json!({"session_id": "sess-7a-409", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(
        health_calls.load(Ordering::SeqCst),
        2,
        "persistent 409 epoch_mismatch must refresh /v2/health AT MOST ONCE (1 initial + 1 refresh)"
    );
    assert_eq!(
        ingest_calls.load(Ordering::SeqCst),
        2,
        "persistent 409 epoch_mismatch must attempt ingest AT MOST TWICE"
    );

    // (7b) Promotion failure preserves pending AND does NOT clean up checkpoints!
    let st7b = dir.path().join("st7b");
    ingest_mode.store(0, Ordering::SeqCst);
    promote_fail.store(1, Ordering::SeqCst);
    let sid_7b = derive_session_id(Tool::ClaudeCode, "sess-7b-pfail").unwrap();
    let paths_7b = StatePaths::new(&st7b, Tool::ClaudeCode, &sid_7b);
    let pre_ref_7b = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_7b.as_str());
    let opts_7b_start = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::Start),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: st7b.clone(),
        bank_id: None,
        scope: None,
        no_diff: false,
        no_trace: true,
        print_request: false,
    };
    run_capture(
        &opts_7b_start,
        json!({"session_id": "sess-7b-pfail", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    write_recall_state(&paths_7b.recall_all, "run_7b");
    evo_bridge::capture::append_buffer_events(
        &paths_7b,
        &[make_exec_buffer_event("c-7b", "echo 7b", "ok")],
        Duration::from_secs(1),
    )
    .unwrap();
    run_capture(
        &CaptureCliOptions {
            phase: Some(CapturePhase::End),
            ..opts_7b_start.clone()
        },
        json!({"session_id": "sess-7b-pfail", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert!(
        paths_7b.pending(1).exists(),
        "promotion failure must preserve pending file for retry"
    );
    assert!(
        git_ref_exists(&repo, &pre_ref_7b),
        "promotion failure must NOT delete checkpoint pre ref"
    );
    assert!(paths_7b.checkpoint_state_dir().is_dir());

    // (7c) Batch upload failure (503) MUST NOT delete checkpoints!
    let st7c = dir.path().join("st7c");
    promote_fail.store(0, Ordering::SeqCst);
    ingest_mode.store(2, Ordering::SeqCst);
    let sid_7c = derive_session_id(Tool::ClaudeCode, "sess-7c-bfail").unwrap();
    let paths_7c = StatePaths::new(&st7c, Tool::ClaudeCode, &sid_7c);
    let pre_ref_7c = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_7c.as_str());
    let opts_7c_start = CaptureCliOptions {
        state_dir: st7c.clone(),
        ..opts_7b_start.clone()
    };
    run_capture(
        &opts_7c_start,
        json!({"session_id": "sess-7c-bfail", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    write_recall_state(&paths_7c.recall_all, "run_7c");
    evo_bridge::capture::append_buffer_events(
        &paths_7c,
        &[make_exec_buffer_event("c-7c", "echo 7c", "ok")],
        Duration::from_secs(1),
    )
    .unwrap();
    run_capture(
        &CaptureCliOptions {
            phase: Some(CapturePhase::End),
            ..opts_7c_start
        },
        json!({"session_id": "sess-7c-bfail", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert!(paths_7c.pending(1).exists());
    assert!(
        git_ref_exists(&repo, &pre_ref_7c),
        "batch failure must NOT delete checkpoint pre ref"
    );
    assert!(paths_7c.checkpoint_state_dir().is_dir());

    // (7d) Session with `ended == true` that STILL has a `.pending.json` file MUST be discovered
    //      and retried by legacy sweep during next `start`!
    let st7d = dir.path().join("st7d");
    ingest_mode.store(0, Ordering::SeqCst);
    promote_fail.store(0, Ordering::SeqCst);
    ingest_calls.store(0, Ordering::SeqCst);
    let sid_7d = derive_session_id(Tool::ClaudeCode, "sess-7d-ended-pending").unwrap();
    let paths_7d = StatePaths::new(&st7d, Tool::ClaudeCode, &sid_7d);
    fs::create_dir_all(&paths_7d.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&st7d, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths_7d.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_mode_0600(
        &paths_7d.capture_state(),
        json!({
            "schema": HOOK_CAPTURE_STATE_SCHEMA,
            "next_batch": 2,
            "ended": true,
            "worktree_root": null,
            "checkpoint_state_dir": null,
            "pre_tree_sha": null,
            "post_tree_sha": null,
            "post_worktree_state_sha256": null,
            "post_gap_reasons": [],
            "scope_id": "proj:s7d"
        })
        .to_string()
        .as_bytes(),
    );
    write_mode_0600(
        &paths_7d.pending(1),
        json!({
            "schema_version": "rsia.memory_ingest.v1",
            "bank_id": "bank_67",
            "bank_epoch_id": "bep_1",
            "ingest_id": derive_ingest_id(sid_7d.as_str(), 1),
            "run_id": "run_7d",
            "scope_id": "@session",
            "role_tag": "main",
            "trace_events": [],
            "workspace_diff_attachment": null
        })
        .to_string()
        .as_bytes(),
    );
    run_capture(
        &CaptureCliOptions {
            state_dir: st7d,
            no_diff: true,
            ..opts_7b_start
        },
        json!({"session_id": "sess-7d-new", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(
        ingest_calls.load(Ordering::SeqCst),
        1,
        "legacy sweep must discover and retry ended session that still has pending"
    );
    assert!(!paths_7d.pending(1).exists());

    srv.abort();
}

#[tokio::test]
async fn rework_item8_item9_symlink_events_and_concurrent_append_during_upload() {
    use evo_bridge::capture::{append_buffer_events, read_buffer_events};

    // (8b) `events.jsonl` replaced by a symlink MUST be refused on read, append, and end!
    #[cfg(unix)]
    {
        let dir = TempDir::new().unwrap();
        let st = dir.path().join("state");
        let sid = derive_session_id(Tool::ClaudeCode, "sess-symlink-events").unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let outside = dir.path().join("outside-secret.jsonl");
        let valid_outside_line =
            make_exec_buffer_event("c-out", "secret-cmd", "DO NOT READ OR OVERWRITE")
                .to_buffer_line_utf8();
        fs::write(&outside, valid_outside_line.as_bytes()).unwrap();
        std::os::unix::fs::symlink(&outside, &paths.events).unwrap();

        let read_res = read_buffer_events(&paths, Duration::from_secs(1));
        assert_eq!(
            read_res.unwrap_err().code(),
            "state_dir_invalid",
            "read_buffer_events must refuse symlink events.jsonl even when target is valid JSONL"
        );
        let append_res = append_buffer_events(
            &paths,
            &[make_exec_buffer_event("c-sym", "echo sym", "sym")],
            Duration::from_secs(1),
        );
        assert_eq!(
            append_res.unwrap_err().code(),
            "state_dir_invalid",
            "append_buffer_events must refuse symlink events.jsonl"
        );
        assert_eq!(
            fs::read(&outside).unwrap(),
            valid_outside_line.as_bytes(),
            "symlink target must remain untouched"
        );

        // End phase against symlink events.jsonl must fail closed with state_dir_invalid and 0 network calls.
        let tok_sym = dir.path().join("host-sym.tok");
        write_mode_0600(&tok_sym, format!("{HOST_TOKEN}\n").as_bytes());
        write_recall_state(&paths.recall_all, "run_sym_end");
        let end_sym_opts = CaptureCliOptions {
            tool: Tool::ClaudeCode,
            phase: Some(CapturePhase::End),
            endpoint: Some("http://127.0.0.1:1".into()),
            host_token_file: Some(tok_sym),
            state_dir: st,
            bank_id: None,
            scope: Some(evo_bridge::scope::validate_user_scope_id("proj:symend").unwrap()),
            no_diff: true,
            no_trace: true,
            print_request: false,
        };
        let end_sym_res = run_capture(
            &end_sym_opts,
            json!({"session_id": "sess-symlink-events", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &evo_bridge::capture::TripwireSet::compiled(),
            &CaptureRuntimeConfig::default(),
        )
        .await;
        assert_eq!(end_sym_res.exit_code, 0);
        assert!(
            end_sym_res
                .stderr_lines
                .iter()
                .any(|l| l == "state_dir_invalid"),
            "end phase must reject symlink events.jsonl with state_dir_invalid: {:?}",
            end_sym_res.stderr_lines
        );
        assert_eq!(
            fs::read(&outside).unwrap(),
            valid_outside_line.as_bytes(),
            "end phase must never read/modify symlink target"
        );
    }

    // (9) Concurrent append to `events.jsonl` WHILE batch 1 HTTP upload is in flight MUST NOT be lost!
    let dir = TempDir::new().unwrap();
    let state_root = dir.path().join("state");
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let sid = derive_session_id(Tool::ClaudeCode, "sess-concurrent-append").unwrap();
    let paths = StatePaths::new(&state_root, Tool::ClaudeCode, &sid);
    fs::create_dir_all(&paths.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_recall_state(&paths.recall_all, "run_conc");
    append_buffer_events(
        &paths,
        &[make_exec_buffer_event("c-init", "initial-event", "init")],
        Duration::from_secs(1),
    )
    .unwrap();

    let (tx_in_flight, rx_in_flight) = tokio::sync::oneshot::channel::<()>();
    let (tx_resume, rx_resume) = tokio::sync::oneshot::channel::<()>();
    let tx_in_flight = Arc::new(Mutex::new(Some(tx_in_flight)));
    let rx_resume = Arc::new(tokio::sync::Mutex::new(Some(rx_resume)));
    let uploaded_cmds: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let uc = uploaded_cmds.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [{"bank_id": "bank_c9", "bank_epoch_id": "bep_c9", "state": "active"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let tx_in_flight = tx_in_flight.clone();
                let rx_resume = rx_resume.clone();
                let uc = uc.clone();
                async move {
                    if let Some(tx) = tx_in_flight.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = rx_resume.lock().await.take() {
                        let _ = rx.await;
                    }
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    for ev in v["trace_events"].as_array().unwrap() {
                        if let Some(c) = ev["command"].as_str() {
                            uc.lock().unwrap().push(c.to_owned());
                        }
                    }
                    (
                        StatusCode::OK,
                        Json(json!({"status": "no_candidates", "records": []})),
                    )
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::End),
        endpoint: Some(ep),
        host_token_file: Some(tok_file),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:conc").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    let end_in = json!({
        "session_id": "sess-concurrent-append",
        "hook_event_name": "SessionEnd",
        "cwd": dir.path().to_str().unwrap()
    })
    .to_string();

    let paths_concurrent = paths.clone();
    let appender = tokio::spawn(async move {
        rx_in_flight.await.unwrap();
        // Append a concurrent event WHILE batch 1 upload is paused in flight!
        append_buffer_events(
            &paths_concurrent,
            &[make_exec_buffer_event(
                "c-conc",
                "concurrent-during-upload",
                "must-not-be-lost",
            )],
            Duration::from_secs(1),
        )
        .unwrap();
        let _ = tx_resume.send(());
    });

    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let res = run_capture(
        &opts,
        end_in.as_bytes(),
        &tripwire,
        &CaptureRuntimeConfig::default(),
    )
    .await;
    appender.await.unwrap();
    assert_eq!(res.exit_code, 0);

    // Total events accounted for = uploaded + remaining in events.jsonl MUST include
    // BOTH "initial-event" AND "concurrent-during-upload" with ZERO loss!
    let mut all_accounted = uploaded_cmds.lock().unwrap().clone();
    for ev in read_buffer_events(&paths, Duration::from_secs(1)).unwrap() {
        if let Some(c) = ev.command {
            all_accounted.push(c);
        }
    }
    assert!(
        all_accounted.iter().any(|c| c == "initial-event"),
        "initial-event must be accounted for: {all_accounted:?}"
    );
    assert!(
        all_accounted
            .iter()
            .any(|c| c == "concurrent-during-upload"),
        "concurrently appended event during HTTP upload MUST NOT be lost: {all_accounted:?}"
    );

    srv.abort();
}

#[tokio::test]
async fn rework2_item1_cross_session_pending_dedup_lock_skip_and_scope_isolation() {
    use evo_bridge::capture::{append_buffer_events, read_buffer_events};
    use std::collections::HashMap;
    use std::fs::OpenOptions;

    type RunIngestLog = Arc<Mutex<Vec<(String, String, Vec<String>)>>>;
    let seen_by_ingest_id: Arc<Mutex<HashMap<String, Vec<String>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let received_by_run: RunIngestLog = Arc::new(Mutex::new(Vec::new()));
    let promoted_targets: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));

    let sbi = seen_by_ingest_id.clone();
    let rbr = received_by_run.clone();
    let pt = promoted_targets.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [{"bank_id": "bank_r2_1", "bank_epoch_id": "bep_r2_1", "state": "active"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let sbi = sbi.clone();
                let rbr = rbr.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let ing_id = v["ingest_id"].as_str().unwrap().to_owned();
                    let run_id = v["run_id"].as_str().unwrap().to_owned();
                    let cmds: Vec<String> = v["trace_events"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|e| e["command"].as_str().map(str::to_owned))
                        .collect();
                    let mut map = sbi.lock().unwrap();
                    if let Some(prev) = map.get(&ing_id) {
                        if prev != &cmds {
                            return (
                                StatusCode::CONFLICT,
                                Json(json!({"error": {"code": "ingest_payload_mismatch"}})),
                            );
                        }
                    } else {
                        map.insert(ing_id.clone(), cmds.clone());
                    }
                    drop(map);
                    rbr.lock().unwrap().push((run_id, ing_id, cmds));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": "committed",
                            "records": [{
                                "record_id": "rec_r2_1",
                                "state": "active",
                                "content_sha256": "a".repeat(64)
                            }]
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/memory/promote_scope",
            post(move |body: Bytes| {
                let pt = pt.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    pt.lock().unwrap().push((
                        v["source_run_id"].as_str().unwrap().to_owned(),
                        v["target_scope"].as_str().unwrap().to_owned(),
                    ));
                    (StatusCode::OK, Json(json!({"status": "promoted"})))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig {
        lock_timeout: Duration::from_millis(80),
        ..CaptureRuntimeConfig::default()
    };

    // (1a + 1c) Session A crashed after writing `<sid_a>.1.pending.json` (events 0..3)
    // BEFORE trimming A's `events.jsonl` (which now has 0..5 after A appended 2 more events).
    // A has `scope_id: null`. Session B runs `end` with `--scope proj:scopeb`:
    //   - B MUST deduplicate A's buffer under A's lock BEFORE resending & deleting A's pending;
    //   - B MUST NOT promote A to `proj:scopeb`;
    //   - Later A's `end` sends ONLY events 3..5 under batch 2 (ZERO duplicates, ZERO 409!).
    let st_a = dir.path().join("st-1a");
    let sid_a = derive_session_id(Tool::ClaudeCode, "sess-r2-a").unwrap();
    let paths_a = StatePaths::new(&st_a, Tool::ClaudeCode, &sid_a);
    let sid_b = derive_session_id(Tool::ClaudeCode, "sess-r2-b").unwrap();
    let paths_b = StatePaths::new(&st_a, Tool::ClaudeCode, &sid_b);
    fs::create_dir_all(&paths_a.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&st_a, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths_a.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_recall_state(&paths_a.recall_all, "run_r2_a");
    write_recall_state(&paths_b.recall_all, "run_r2_b");

    let a_events: Vec<_> = (0..5)
        .map(|i| {
            make_exec_buffer_event(&format!("ca-{i}"), &format!("a-cmd-{i}"), &format!("o-{i}"))
        })
        .collect();
    append_buffer_events(&paths_a, &a_events, Duration::from_secs(1)).unwrap();
    let a_pending_trace: Vec<TraceEvent> = a_events[..3]
        .iter()
        .enumerate()
        .map(|(i, ev)| ev.clone().into_trace_event(i as u32))
        .collect();
    write_mode_0600(
        &paths_a.pending(1),
        serde_json::to_vec(&json!({
            "schema_version": "rsia.memory_ingest.v1",
            "bank_id": "bank_r2_1",
            "bank_epoch_id": "bep_r2_1",
            "ingest_id": derive_ingest_id(sid_a.as_str(), 1),
            "run_id": "run_r2_a",
            "scope_id": "@session",
            "role_tag": "main",
            "trace_events": a_pending_trace,
            "workspace_diff_attachment": null
        }))
        .unwrap()
        .as_slice(),
    );
    write_mode_0600(
        &paths_a.capture_state(),
        json!({
            "schema": HOOK_CAPTURE_STATE_SCHEMA,
            "next_batch": 1,
            "ended": false,
            "worktree_root": null,
            "checkpoint_state_dir": null,
            "pre_tree_sha": null,
            "post_tree_sha": null,
            "post_worktree_state_sha256": null,
            "post_gap_reasons": [],
            "scope_id": null
        })
        .to_string()
        .as_bytes(),
    );

    append_buffer_events(
        &paths_b,
        &[make_exec_buffer_event("cb-0", "b-cmd-0", "bo-0")],
        Duration::from_secs(1),
    )
    .unwrap();

    let opts_b = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::End),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: st_a.clone(),
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:scopeb").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    let res_b = run_capture(
        &opts_b,
        json!({"session_id": "sess-r2-b", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_b.exit_code, 0);
    assert!(
        !paths_a.pending(1).exists(),
        "B resends and deletes A's pending(1)"
    );
    let rem_a = read_buffer_events(&paths_a, Duration::from_secs(1)).unwrap();
    let rem_a_cmds: Vec<_> = rem_a.iter().filter_map(|e| e.command.clone()).collect();
    assert_eq!(
        rem_a_cmds,
        vec!["a-cmd-3", "a-cmd-4"],
        "cross-session resend by B must dedup A's buffer under A's lock before deleting A's pending"
    );
    assert_eq!(
        promoted_targets.lock().unwrap().as_slice(),
        &[("run_r2_b".to_owned(), "proj:scopeb".to_owned())],
        "cross-session resend must never borrow B's --scope for A"
    );

    let opts_a = CaptureCliOptions {
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:scopea").unwrap()),
        ..opts_b.clone()
    };
    let res_a = run_capture(
        &opts_a,
        json!({"session_id": "sess-r2-a", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_a.exit_code, 0);
    assert!(!paths_a.events.exists());
    let all_a_cmds: Vec<String> = received_by_run
        .lock()
        .unwrap()
        .iter()
        .filter(|(r, _, _)| r == "run_r2_a")
        .flat_map(|(_, _, cmds)| cmds.iter().cloned())
        .collect();
    assert_eq!(
        all_a_cmds,
        vec!["a-cmd-0", "a-cmd-1", "a-cmd-2", "a-cmd-3", "a-cmd-4"],
        "each event of session A must be sent exactly once across B proxy resend + A end"
    );

    // (1b) Holding exclusive lock on A2's `<sid_a2>.lock` causes B2's `end` to SKIP A2's pending
    //      without sending or deleting it, while B2 still completes cleanly!
    received_by_run.lock().unwrap().clear();
    let st_lock = dir.path().join("st-1b");
    let sid_a2 = derive_session_id(Tool::ClaudeCode, "sess-r2-locked-a").unwrap();
    let paths_a2 = StatePaths::new(&st_lock, Tool::ClaudeCode, &sid_a2);
    let sid_b2 = derive_session_id(Tool::ClaudeCode, "sess-r2-unlocked-b").unwrap();
    let paths_b2 = StatePaths::new(&st_lock, Tool::ClaudeCode, &sid_b2);
    fs::create_dir_all(&paths_a2.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&st_lock, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths_a2.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    write_recall_state(&paths_b2.recall_all, "run_r2_b2");
    append_buffer_events(&paths_a2, &a_events[..2], Duration::from_secs(1)).unwrap();
    write_mode_0600(
        &paths_a2.pending(1),
        serde_json::to_vec(&json!({
            "schema_version": "rsia.memory_ingest.v1",
            "bank_id": "bank_r2_1",
            "bank_epoch_id": "bep_r2_1",
            "ingest_id": derive_ingest_id(sid_a2.as_str(), 1),
            "run_id": "run_r2_a2",
            "scope_id": "@session",
            "role_tag": "main",
            "trace_events": a_events[..2].iter().enumerate().map(|(i, e)| e.clone().into_trace_event(i as u32)).collect::<Vec<_>>(),
            "workspace_diff_attachment": null
        }))
        .unwrap()
        .as_slice(),
    );
    append_buffer_events(
        &paths_b2,
        &[make_exec_buffer_event("cb2-0", "b2-cmd-0", "bo2")],
        Duration::from_secs(1),
    )
    .unwrap();

    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&paths_a2.lock)
        .unwrap();
    lock_file.try_lock().unwrap();

    let opts_b2 = CaptureCliOptions {
        state_dir: st_lock,
        ..opts_b
    };
    let res_b2 = run_capture(
        &opts_b2,
        json!({"session_id": "sess-r2-unlocked-b", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    drop(lock_file);
    assert_eq!(res_b2.exit_code, 0);
    assert!(
        paths_a2.pending(1).exists(),
        "when A2's lock is held, B2 must skip A2's pending without sending or deleting it"
    );
    assert!(
        !received_by_run
            .lock()
            .unwrap()
            .iter()
            .any(|(r, _, _)| r == "run_r2_a2"),
        "locked foreign pending must not be sent while lock is contended"
    );
    assert!(
        received_by_run
            .lock()
            .unwrap()
            .iter()
            .any(|(r, _, _)| r == "run_r2_b2"),
        "B2 itself must still finish cleanly"
    );

    srv.abort();
}

#[tokio::test]
async fn rework2_item2_idle_checkpoint_only_session_survives_30m_and_prunes_at_7d() {
    let ckpt_bin = locate_checkpoint_bin();
    let captured_diffs: Arc<Mutex<Vec<Option<Value>>>> = Arc::new(Mutex::new(Vec::new()));
    let cd = captured_diffs.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [{"bank_id": "bank_r2_2", "bank_epoch_id": "bep_r2_2", "state": "active"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let cd = cd.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    cd.lock().unwrap().push(
                        v.get("workspace_diff_attachment")
                            .cloned()
                            .filter(|d| !d.is_null()),
                    );
                    (
                        StatusCode::OK,
                        Json(json!({"status": "no_candidates", "records": []})),
                    )
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let state_root = dir.path().join("state");
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig {
        checkpoint_bin: Some(ckpt_bin),
        legacy_idle_age: Duration::ZERO,
        unlinked_buffer_max_age: Duration::from_secs(7 * 24 * 3600),
        ..CaptureRuntimeConfig::default()
    };

    let make_opts = |phase: CapturePhase| CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(phase),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: None,
        no_diff: false,
        no_trace: true,
        print_request: false,
    };

    // 1. Live session A runs `start` ONLY (checkpoint created, ZERO events ever buffered, next_batch=1).
    let sid_a = derive_session_id(Tool::ClaudeCode, "sess-r2-live-idle").unwrap();
    let paths_a = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_a);
    let pre_ref_a = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_a.as_str());
    run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": "sess-r2-live-idle", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert!(git_ref_exists(&repo, &pre_ref_a));
    assert!(paths_a.checkpoint_state_dir().is_dir());

    // 2. Another session B starts after >=30 min idle -> MUST NOT touch A's checkpoint ref, `.ckpt`, or `ended`!
    run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": "sess-r2-other-start", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert!(
        git_ref_exists(&repo, &pre_ref_a),
        "live session with no events/batches must NOT lose its pre ref under 30m legacy sweep"
    );
    assert!(
        paths_a.checkpoint_state_dir().is_dir(),
        "live session with no events/batches must NOT lose its .ckpt under 30m legacy sweep"
    );
    let st_a: Value =
        serde_json::from_str(&fs::read_to_string(paths_a.capture_state()).unwrap()).unwrap();
    assert_eq!(st_a["ended"], json!(false));

    // 3. Session A edits a tracked file, records an event, and ends -> diff IS preserved!
    fs::write(repo.join("README.md"), "updated by live session A\n").unwrap();
    write_recall_state(&paths_a.recall_all, "run_r2_live_a");
    run_capture(
        &make_opts(CapturePhase::Event),
        json!({
            "session_id": "sess-r2-live-idle",
            "hook_event_name": "PostToolUse",
            "cwd": repo.to_str().unwrap(),
            "tool_name": "Bash",
            "tool_use_id": "tu_live_a",
            "tool_input": {"command": "echo edit"},
            "tool_response": {"stdout": "ok"}
        })
        .to_string()
        .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    run_capture(
        &make_opts(CapturePhase::End),
        json!({"session_id": "sess-r2-live-idle", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert!(
        captured_diffs.lock().unwrap().iter().any(|d| d.is_some()),
        "live session A resuming after 30m must still produce workspace_diff_attachment on end"
    );

    // 4. Checkpoint-only session C inactive for 7 days IS pruned by 7-day prune!
    let sid_c = derive_session_id(Tool::ClaudeCode, "sess-r2-7d-ckpt").unwrap();
    let paths_c = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_c);
    let pre_ref_c = format!("refs/rsia/checkpoints/{}/session/0/pre", sid_c.as_str());
    run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": "sess-r2-7d-ckpt", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert!(git_ref_exists(&repo, &pre_ref_c));
    assert!(paths_c.checkpoint_state_dir().is_dir());

    prune_unlinked_buffers(
        &paths_c.tool_dir,
        Tool::ClaudeCode,
        &state_root,
        Duration::ZERO,
    );
    assert!(
        !git_ref_exists(&repo, &pre_ref_c),
        "checkpoint-only session inactive >=7 days must have its pre ref pruned"
    );
    assert!(
        !paths_c.checkpoint_state_dir().exists(),
        "checkpoint-only session inactive >=7 days must have its .ckpt dir pruned"
    );

    srv.abort();
}

#[tokio::test]
async fn rework2_item3_end_persists_post_tree_sha_immediately_before_diff_and_cleans_on_retry() {
    let real_ckpt_bin = locate_checkpoint_bin();
    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [{"bank_id": "bank_r2_3", "bank_epoch_id": "bep_r2_3", "state": "active"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(|| async {
                (
                    StatusCode::OK,
                    Json(json!({"status": "no_candidates", "records": []})),
                )
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    let state_root = dir.path().join("state");
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();

    let sid = derive_session_id(Tool::ClaudeCode, "sess-r2-post-persist").unwrap();
    let paths = StatePaths::new(&state_root, Tool::ClaudeCode, &sid);
    let pre_ref = format!("refs/rsia/checkpoints/{}/session/0/pre", sid.as_str());
    let post_ref = format!("refs/rsia/checkpoints/{}/session/0/post", sid.as_str());
    let observed_state_file = dir.path().join("observed-capture-state.json");

    let wrapper = dir.path().join("ckpt-wrapper.sh");
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"diff-verify\" ]; then\n  cp '{}' '{}'\nfi\nexec '{}' \"$@\"\n",
        paths.capture_state().display(),
        observed_state_file.display(),
        real_ckpt_bin.display(),
    );
    fs::write(&wrapper, script).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();

    let runtime = CaptureRuntimeConfig {
        checkpoint_bin: Some(wrapper),
        ..CaptureRuntimeConfig::default()
    };
    let make_opts = |phase: CapturePhase| CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(phase),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: None,
        no_diff: false,
        no_trace: true,
        print_request: false,
    };

    run_capture(
        &make_opts(CapturePhase::Start),
        json!({"session_id": "sess-r2-post-persist", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    write_recall_state(&paths.recall_all, "run_r2_3");
    fs::write(repo.join("README.md"), "modified before end\n").unwrap();
    evo_bridge::capture::append_buffer_events(
        &paths,
        &[make_exec_buffer_event("c3", "echo post", "ok")],
        Duration::from_secs(1),
    )
    .unwrap();

    // Pre-create a directory at `<sid>.1.pending.json` so `end` #1 aborts right AFTER
    // `capture_post_checkpoint` + `diff-verify`, simulating crash before staging completes!
    fs::create_dir(paths.pending(1)).unwrap();

    let r1 = run_capture(
        &make_opts(CapturePhase::End),
        json!({"session_id": "sess-r2-post-persist", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r1.exit_code, 0);
    assert!(
        git_ref_exists(&repo, &post_ref),
        "post ref exists after aborted end #1"
    );

    let snap: Value =
        serde_json::from_str(&fs::read_to_string(&observed_state_file).unwrap()).unwrap();
    let actual_post_oid = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["show-ref", "--verify", "--hash", &post_ref])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    assert_eq!(
        snap["post_tree_sha"].as_str(),
        Some(actual_post_oid.as_str()),
        "end MUST persist newly captured post_tree_sha immediately before diff-verify/staging"
    );

    fs::remove_dir(paths.pending(1)).unwrap();
    let r2 = run_capture(
        &make_opts(CapturePhase::End),
        json!({"session_id": "sess-r2-post-persist", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(r2.exit_code, 0);
    assert!(!git_ref_exists(&repo, &pre_ref));
    assert!(
        !git_ref_exists(&repo, &post_ref),
        "post ref must be cleanly deleted on retry end without OID mismatch"
    );
    assert!(
        !r2.stderr_lines
            .iter()
            .any(|l| l == "checkpoint_ref_oid_mismatch"),
        "retry end must not hit checkpoint_ref_oid_mismatch: {:?}",
        r2.stderr_lines
    );

    srv.abort();
}

#[tokio::test]
async fn rework2_extra_staging_order_batch_collision_last_trimmed_head_drop_and_own_pending_cleanup()
 {
    use evo_bridge::capture::{append_buffer_events, read_buffer_events};

    type BatchCmdLog = Arc<Mutex<Vec<(String, Vec<String>)>>>;
    let fail_ingest_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let sent_batches: BatchCmdLog = Arc::new(Mutex::new(Vec::new()));
    let (tx_pause, rx_pause) = tokio::sync::oneshot::channel::<()>();
    let (tx_resume, rx_resume) = tokio::sync::oneshot::channel::<()>();
    let pause_on_run: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let tx_pause = Arc::new(Mutex::new(Some(tx_pause)));
    let rx_resume = Arc::new(tokio::sync::Mutex::new(Some(rx_resume)));

    let fi = fail_ingest_id.clone();
    let sb = sent_batches.clone();
    let por = pause_on_run.clone();
    let tp = tx_pause.clone();
    let rr = rx_resume.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [{"bank_id": "bank_ex", "bank_epoch_id": "bep_ex", "state": "active"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let fi = fi.clone();
                let sb = sb.clone();
                let por = por.clone();
                let tp = tp.clone();
                let rr = rr.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let run_id = v["run_id"].as_str().unwrap_or("").to_owned();
                    let ing_id = v["ingest_id"].as_str().unwrap_or("").to_owned();
                    if por.lock().unwrap().as_deref() == Some(run_id.as_str()) {
                        if let Some(tx) = tp.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = rr.lock().await.take() {
                            let _ = rx.await;
                        }
                    }
                    if fi.lock().unwrap().as_deref() == Some(ing_id.as_str()) {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error": {"code": "extraction_budget_exceeded"}})),
                        );
                    }
                    let cmds: Vec<String> = v["trace_events"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|e| e["command"].as_str().map(str::to_owned))
                        .collect();
                    sb.lock().unwrap().push((ing_id, cmds));
                    (
                        StatusCode::OK,
                        Json(json!({"status": "no_candidates", "records": []})),
                    )
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let ckpt_bin = locate_checkpoint_bin();
    let runtime = CaptureRuntimeConfig {
        checkpoint_bin: Some(ckpt_bin),
        retry_backoffs: [
            Duration::from_millis(5),
            Duration::from_millis(5),
            Duration::from_millis(5),
        ],
        ..CaptureRuntimeConfig::default()
    };

    let make_opts = |st: PathBuf, phase: CapturePhase, no_diff: bool| CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(phase),
        endpoint: Some(ep.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: st,
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:extra").unwrap()),
        no_diff,
        no_trace: true,
        print_request: false,
    };

    // (E1) Order check: pending write failure MUST leave `events.jsonl` 100% untrimmed!
    {
        let st = dir.path().join("st-e1");
        let sid = derive_session_id(Tool::ClaudeCode, "sess-e1-order").unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_recall_state(&paths.recall_all, "run_e1");
        append_buffer_events(
            &paths,
            &[
                make_exec_buffer_event("e1-0", "keep-0", "ok"),
                make_exec_buffer_event("e1-1", "keep-1", "ok"),
            ],
            Duration::from_secs(1),
        )
        .unwrap();
        fs::create_dir(paths.pending(1)).unwrap();
        let r = run_capture(
            &make_opts(st, CapturePhase::End, true),
            json!({"session_id": "sess-e1-order", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(r.exit_code, 0);
        let after = read_buffer_events(&paths, Duration::from_secs(1)).unwrap();
        assert_eq!(
            after.len(),
            2,
            "failed pending write MUST NEVER trim events.jsonl beforehand"
        );
    }

    // (E2) Batch num avoids existing pending collision even when `capture.json` still says `next_batch: 1`!
    {
        let st = dir.path().join("st-e2");
        let sid = derive_session_id(Tool::ClaudeCode, "sess-e2-collide").unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_recall_state(&paths.recall_all, "run_e2");
        let ing1 = derive_ingest_id(sid.as_str(), 1);
        *fail_ingest_id.lock().unwrap() = Some(ing1.clone());
        let p1_bytes = serde_json::to_vec(&json!({
            "schema_version": "rsia.memory_ingest.v1",
            "bank_id": "bank_ex",
            "bank_epoch_id": "bep_ex",
            "ingest_id": ing1,
            "run_id": "run_e2",
            "scope_id": "@session",
            "role_tag": "main",
            "trace_events": [make_exec_buffer_event("e2-old", "old-batch1", "ok").into_trace_event(0)],
            "workspace_diff_attachment": null
        }))
        .unwrap();
        write_mode_0600(&paths.pending(1), &p1_bytes);
        write_mode_0600(
            &paths.capture_state(),
            json!({
                "schema": HOOK_CAPTURE_STATE_SCHEMA,
                "next_batch": 1,
                "last_trimmed_batch": 1,
                "ended": false,
                "worktree_root": null,
                "checkpoint_state_dir": null,
                "pre_tree_sha": null,
                "post_tree_sha": null,
                "post_worktree_state_sha256": null,
                "post_gap_reasons": [],
                "scope_id": "proj:extra"
            })
            .to_string()
            .as_bytes(),
        );
        append_buffer_events(
            &paths,
            &[make_exec_buffer_event("e2-new", "new-batch2", "ok")],
            Duration::from_secs(1),
        )
        .unwrap();

        sent_batches.lock().unwrap().clear();
        run_capture(
            &make_opts(st, CapturePhase::End, true),
            json!({"session_id": "sess-e2-collide", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert_eq!(
            fs::read(paths.pending(1)).unwrap(),
            p1_bytes,
            "existing pending(1) must NEVER be overwritten when next_batch lags behind"
        );
        let batches = sent_batches.lock().unwrap().clone();
        assert_eq!(
            batches,
            vec![(
                derive_ingest_id(sid.as_str(), 2),
                vec!["new-batch2".to_owned()]
            )],
            "new event must be staged as batch 2 to avoid colliding with existing pending(1)"
        );
        *fail_ingest_id.lock().unwrap() = None;
    }

    // (E3) `last_trimmed_batch` filter: already-trimmed pending(1) containing [E_same] MUST NOT
    //      dedup a brand-new identical [E_same] appended afterward!
    {
        let st = dir.path().join("st-e3");
        let sid = derive_session_id(Tool::ClaudeCode, "sess-e3-last-trimmed").unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_recall_state(&paths.recall_all, "run_e3");
        let same_ev = make_exec_buffer_event("same-call", "echo same", "same");
        write_mode_0600(
            &paths.pending(1),
            serde_json::to_vec(&json!({
                "schema_version": "rsia.memory_ingest.v1",
                "bank_id": "bank_ex",
                "bank_epoch_id": "bep_ex",
                "ingest_id": derive_ingest_id(sid.as_str(), 1),
                "run_id": "run_e3",
                "scope_id": "@session",
                "role_tag": "main",
                "trace_events": [same_ev.clone().into_trace_event(0)],
                "workspace_diff_attachment": null
            }))
            .unwrap()
            .as_slice(),
        );
        write_mode_0600(
            &paths.capture_state(),
            json!({
                "schema": HOOK_CAPTURE_STATE_SCHEMA,
                "next_batch": 2,
                "last_trimmed_batch": 1,
                "ended": false,
                "worktree_root": null,
                "checkpoint_state_dir": null,
                "pre_tree_sha": null,
                "post_tree_sha": null,
                "post_worktree_state_sha256": null,
                "post_gap_reasons": [],
                "scope_id": "proj:extra"
            })
            .to_string()
            .as_bytes(),
        );
        append_buffer_events(&paths, &[same_ev], Duration::from_secs(1)).unwrap();

        sent_batches.lock().unwrap().clear();
        run_capture(
            &make_opts(st, CapturePhase::End, true),
            json!({"session_id": "sess-e3-last-trimmed", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        let batches = sent_batches.lock().unwrap().clone();
        assert_eq!(
            batches.len(),
            2,
            "last_trimmed_batch=1 must prevent dedup from stripping newly appended identical event: {batches:?}"
        );
    }

    // (E4) Head-dropped dedup: `events.jsonl` has [drop0, drop1, keep0, keep1, tail],
    //      while `pending(1)` has ONLY [keep0, keep1] (oldest 2 head-dropped before crash prior to trim).
    {
        let st = dir.path().join("st-e4");
        let sid = derive_session_id(Tool::ClaudeCode, "sess-e4-head-drop").unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_recall_state(&paths.recall_all, "run_e4");
        let evs = vec![
            make_exec_buffer_event("hd-0", "drop-0", "d0"),
            make_exec_buffer_event("hd-1", "drop-1", "d1"),
            make_exec_buffer_event("hd-2", "keep-0", "k0"),
            make_exec_buffer_event("hd-3", "keep-1", "k1"),
            make_exec_buffer_event("hd-4", "tail-0", "t0"),
        ];
        append_buffer_events(&paths, &evs, Duration::from_secs(1)).unwrap();
        write_mode_0600(
            &paths.pending(1),
            serde_json::to_vec(&json!({
                "schema_version": "rsia.memory_ingest.v1",
                "bank_id": "bank_ex",
                "bank_epoch_id": "bep_ex",
                "ingest_id": derive_ingest_id(sid.as_str(), 1),
                "run_id": "run_e4",
                "scope_id": "@session",
                "role_tag": "main",
                "trace_events": [
                    evs[2].clone().into_trace_event(0),
                    evs[3].clone().into_trace_event(1),
                ],
                "workspace_diff_attachment": null
            }))
            .unwrap()
            .as_slice(),
        );

        sent_batches.lock().unwrap().clear();
        run_capture(
            &make_opts(st, CapturePhase::End, true),
            json!({"session_id": "sess-e4-head-drop", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        let flat_cmds: Vec<String> = sent_batches
            .lock()
            .unwrap()
            .iter()
            .flat_map(|(_, cmds)| cmds.iter().cloned())
            .collect();
        assert_eq!(
            flat_cmds,
            vec!["keep-0", "keep-1", "tail-0"],
            "head-drop dedup must drop prefix [drop-0, drop-1, keep-0, keep-1] and send tail-0 once"
        );
    }

    // (E5) Cleanup checks own pending: if a concurrent `<sid>.99.pending.json` appears for THIS
    //      session while batch 1 succeeds (`own_transient_failed == false`, `events.jsonl` empty),
    //      cleanup MUST NOT delete THIS session's checkpoint refs/dir or mark `ended = true`!
    {
        let repo = dir.path().join("repo-e5");
        fs::create_dir_all(&repo).unwrap();
        init_git_repo(&repo);
        let st = dir.path().join("st-e5");
        let sid = derive_session_id(Tool::ClaudeCode, "sess-e5-own-pending").unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        let pre_ref = format!("refs/rsia/checkpoints/{}/session/0/pre", sid.as_str());

        run_capture(
            &make_opts(st.clone(), CapturePhase::Start, false),
            json!({"session_id": "sess-e5-own-pending", "hook_event_name": "SessionStart", "cwd": repo.to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        assert!(git_ref_exists(&repo, &pre_ref));
        assert!(paths.checkpoint_state_dir().is_dir());
        write_recall_state(&paths.recall_all, "run_e5");
        append_buffer_events(
            &paths,
            &[make_exec_buffer_event("e5-0", "echo e5", "ok")],
            Duration::from_secs(1),
        )
        .unwrap();

        *pause_on_run.lock().unwrap() = Some("run_e5".into());
        let p99 = paths.pending(99);
        let sid_s = sid.as_str().to_owned();
        let planter = tokio::spawn(async move {
            rx_pause.await.unwrap();
            write_mode_0600(
                &p99,
                serde_json::to_vec(&json!({
                    "schema_version": "rsia.memory_ingest.v1",
                    "bank_id": "bank_ex",
                    "bank_epoch_id": "bep_ex",
                    "ingest_id": derive_ingest_id(&sid_s, 99),
                    "run_id": "run_e5",
                    "scope_id": "@session",
                    "role_tag": "main",
                    "trace_events": [],
                    "workspace_diff_attachment": null
                }))
                .unwrap()
                .as_slice(),
            );
            let _ = tx_resume.send(());
        });

        let opts_e5 = make_opts(st, CapturePhase::End, false);
        run_capture(
            &opts_e5,
            json!({"session_id": "sess-e5-own-pending", "hook_event_name": "SessionEnd", "cwd": repo.to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &runtime,
        )
        .await;
        planter.await.unwrap();

        assert!(
            git_ref_exists(&repo, &pre_ref),
            "cleanup MUST NOT delete pre ref while THIS session still has own pending(99)"
        );
        assert!(
            paths.checkpoint_state_dir().is_dir(),
            "cleanup MUST NOT delete .ckpt while THIS session still has own pending(99)"
        );
        let st_val: Value =
            serde_json::from_str(&fs::read_to_string(paths.capture_state()).unwrap()).unwrap();
        assert_eq!(
            st_val["ended"],
            json!(false),
            "cleanup MUST NOT mark ended=true while THIS session still has own pending(99)"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn rework3_item1_foreign_pending_409_refreshes_own_bank_only_and_leaves_inactive_pending() {
    use evo_bridge::capture::append_buffer_events;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type IngestAttemptLog = Arc<Mutex<Vec<(String, String, String)>>>;
    let ingest_attempts: IngestAttemptLog = Arc::new(Mutex::new(Vec::new()));
    let health_calls = Arc::new(AtomicUsize::new(0));
    let foreign_x_409_done = Arc::new(AtomicUsize::new(0));

    let ia = ingest_attempts.clone();
    let hc = health_calls.clone();
    let fx = foreign_x_409_done.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let hc = hc.clone();
                async move {
                    let n = hc.fetch_add(1, Ordering::SeqCst);
                    let x_epoch = if n == 0 { "bep_x_1" } else { "bep_x_2" };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "caller": {"role": "host"},
                            "memory_banks": [
                                {"bank_id": "bank_x", "bank_epoch_id": x_epoch, "state": "active"},
                                {"bank_id": "bank_y", "bank_epoch_id": "bep_y_1", "state": "active"},
                                {"bank_id": "bank_z", "bank_epoch_id": "bep_z_2", "state": "archived"}
                            ]
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let ia = ia.clone();
                let fx = fx.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let run_id = v["run_id"].as_str().unwrap_or("").to_owned();
                    let bank_id = v["bank_id"].as_str().unwrap_or("").to_owned();
                    let bank_epoch_id = v["bank_epoch_id"].as_str().unwrap_or("").to_owned();
                    ia.lock()
                        .unwrap()
                        .push((run_id.clone(), bank_id, bank_epoch_id));
                    if run_id == "run_foreign_x" && fx.fetch_add(1, Ordering::SeqCst) == 0 {
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({"error": {"code": "epoch_mismatch"}})),
                        );
                    }
                    if run_id == "run_foreign_z" {
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({"error": {"code": "epoch_mismatch"}})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({"status": "no_candidates", "records": []})),
                    )
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let st = dir.path().join("state");
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig::default();

    let sid_fx = derive_session_id(Tool::ClaudeCode, "sess-r3-foreign-x").unwrap();
    let sid_fz = derive_session_id(Tool::ClaudeCode, "sess-r3-foreign-z").unwrap();
    let sid_ay = derive_session_id(Tool::ClaudeCode, "sess-r3-active-y").unwrap();
    let paths_fx = StatePaths::new(&st, Tool::ClaudeCode, &sid_fx);
    let paths_fz = StatePaths::new(&st, Tool::ClaudeCode, &sid_fz);
    let paths_ay = StatePaths::new(&st, Tool::ClaudeCode, &sid_ay);
    fs::create_dir_all(&paths_ay.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths_ay.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let fx_bytes = serde_json::to_vec(&json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": "bank_x",
        "bank_epoch_id": "bep_x_1",
        "ingest_id": derive_ingest_id(sid_fx.as_str(), 1),
        "run_id": "run_foreign_x",
        "scope_id": "@session",
        "role_tag": "main",
        "trace_events": [make_exec_buffer_event("fx1", "echo fx", "ok").into_trace_event(0)],
        "workspace_diff_attachment": null
    }))
    .unwrap();
    write_mode_0600(&paths_fx.pending(1), &fx_bytes);

    let fz_bytes = serde_json::to_vec(&json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": "bank_z",
        "bank_epoch_id": "bep_z_1",
        "ingest_id": derive_ingest_id(sid_fz.as_str(), 1),
        "run_id": "run_foreign_z",
        "scope_id": "@session",
        "role_tag": "main",
        "trace_events": [make_exec_buffer_event("fz1", "echo fz", "ok").into_trace_event(0)],
        "workspace_diff_attachment": null
    }))
    .unwrap();
    write_mode_0600(&paths_fz.pending(1), &fz_bytes);

    write_recall_state(&paths_ay.recall_all, "run_active_y");
    append_buffer_events(
        &paths_ay,
        &[make_exec_buffer_event("ay1", "echo ay", "ok")],
        Duration::from_secs(1),
    )
    .unwrap();

    let opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::End),
        endpoint: Some(ep),
        host_token_file: Some(tok_file),
        state_dir: st,
        bank_id: Some("bank_y".to_owned()),
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:active-y").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    let res = run_capture(
        &opts,
        json!({"session_id": "sess-r3-active-y", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res.exit_code, 0);

    let attempts = ingest_attempts.lock().unwrap().clone();
    let fx_attempts: Vec<_> = attempts
        .iter()
        .filter(|(r, _, _)| r == "run_foreign_x")
        .cloned()
        .collect();
    assert_eq!(
        fx_attempts,
        vec![
            (
                "run_foreign_x".to_owned(),
                "bank_x".to_owned(),
                "bep_x_1".to_owned()
            ),
            (
                "run_foreign_x".to_owned(),
                "bank_x".to_owned(),
                "bep_x_2".to_owned()
            ),
        ],
        "409 refresh on foreign pending MUST keep payload bank_id=bank_x and only update epoch"
    );
    assert!(
        !paths_fx.pending(1).exists(),
        "foreign_x pending should be deleted once retried ingest succeeds"
    );

    let fz_attempts: Vec<_> = attempts
        .iter()
        .filter(|(r, _, _)| r == "run_foreign_z")
        .cloned()
        .collect();
    assert_eq!(
        fz_attempts,
        vec![(
            "run_foreign_z".to_owned(),
            "bank_z".to_owned(),
            "bep_z_1".to_owned()
        )],
        "when payload bank_z is not active on refresh, MUST NOT send a second POST"
    );
    assert_eq!(
        fs::read(paths_fz.pending(1)).unwrap(),
        fz_bytes,
        "inactive-bank foreign pending MUST remain untouched on disk"
    );

    let ay_attempts: Vec<_> = attempts
        .iter()
        .filter(|(r, _, _)| r == "run_active_y")
        .cloned()
        .collect();
    assert_eq!(
        ay_attempts,
        vec![(
            "run_active_y".to_owned(),
            "bank_y".to_owned(),
            "bep_y_1".to_owned()
        )],
        "foreign pending 409 refresh MUST NOT overwrite the active session's selected bank_y"
    );

    srv.abort();
}

#[tokio::test]
async fn rework3_item1_foreign_pending_promote_uses_payload_bank_and_refreshes_own_bank_on_409() {
    use evo_bridge::capture::append_buffer_events;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type PromoAttemptLog = Arc<Mutex<Vec<(String, String, String, String)>>>;
    let promo_attempts: PromoAttemptLog = Arc::new(Mutex::new(Vec::new()));
    let health_calls = Arc::new(AtomicUsize::new(0));
    let fx_promo_409_done = Arc::new(AtomicUsize::new(0));

    let pa = promo_attempts.clone();
    let hc = health_calls.clone();
    let fp = fx_promo_409_done.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let hc = hc.clone();
                async move {
                    let n = hc.fetch_add(1, Ordering::SeqCst);
                    let x_epoch = if n == 0 { "bep_x_1" } else { "bep_x_2" };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "caller": {"role": "host"},
                            "memory_banks": [
                                {"bank_id": "bank_x", "bank_epoch_id": x_epoch, "state": "active"},
                                {"bank_id": "bank_y", "bank_epoch_id": "bep_y_1", "state": "active"}
                            ]
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(|body: Bytes| async move {
                let v: Value = serde_json::from_slice(&body).unwrap();
                let run_id = v["run_id"].as_str().unwrap_or("");
                (
                    StatusCode::OK,
                    Json(json!({
                        "status": "committed",
                        "records": [{
                            "record_id": format!("rec_{run_id}"),
                            "state": "active",
                            "content_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        }]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/promote_scope",
            post(move |body: Bytes| {
                let pa = pa.clone();
                let fp = fp.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let run_id = v["source_run_id"].as_str().unwrap_or("").to_owned();
                    let bank_id = v["bank_id"].as_str().unwrap_or("").to_owned();
                    let bank_epoch_id = v["bank_epoch_id"].as_str().unwrap_or("").to_owned();
                    let target_scope = v["target_scope"].as_str().unwrap_or("").to_owned();
                    pa.lock().unwrap().push((
                        run_id.clone(),
                        bank_id,
                        bank_epoch_id,
                        target_scope,
                    ));
                    if run_id == "run_promo_fx" && fp.fetch_add(1, Ordering::SeqCst) == 0 {
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({"error": {"code": "epoch_mismatch"}})),
                        );
                    }
                    (StatusCode::OK, Json(json!({"status": "promoted"})))
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = TempDir::new().unwrap();
    let st = dir.path().join("state");
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig::default();

    let sid_fx = derive_session_id(Tool::ClaudeCode, "sess-r3-promo-fx").unwrap();
    let sid_ay = derive_session_id(Tool::ClaudeCode, "sess-r3-promo-ay").unwrap();
    let paths_fx = StatePaths::new(&st, Tool::ClaudeCode, &sid_fx);
    let paths_ay = StatePaths::new(&st, Tool::ClaudeCode, &sid_ay);
    fs::create_dir_all(&paths_ay.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths_ay.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    write_mode_0600(
        &paths_fx.capture_state(),
        json!({
            "schema": HOOK_CAPTURE_STATE_SCHEMA,
            "next_batch": 2,
            "last_trimmed_batch": 1,
            "ended": false,
            "worktree_root": null,
            "checkpoint_state_dir": null,
            "pre_tree_sha": null,
            "post_tree_sha": null,
            "post_worktree_state_sha256": null,
            "post_gap_reasons": [],
            "scope_id": "proj:foreign-x"
        })
        .to_string()
        .as_bytes(),
    );
    let fx_bytes = serde_json::to_vec(&json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": "bank_x",
        "bank_epoch_id": "bep_x_1",
        "ingest_id": derive_ingest_id(sid_fx.as_str(), 1),
        "run_id": "run_promo_fx",
        "scope_id": "@session",
        "role_tag": "main",
        "trace_events": [make_exec_buffer_event("pfx1", "echo pfx", "ok").into_trace_event(0)],
        "workspace_diff_attachment": null
    }))
    .unwrap();
    write_mode_0600(&paths_fx.pending(1), &fx_bytes);

    write_recall_state(&paths_ay.recall_all, "run_promo_ay");
    append_buffer_events(
        &paths_ay,
        &[make_exec_buffer_event("pay1", "echo pay", "ok")],
        Duration::from_secs(1),
    )
    .unwrap();

    let opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::End),
        endpoint: Some(ep),
        host_token_file: Some(tok_file),
        state_dir: st,
        bank_id: Some("bank_y".to_owned()),
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:active-y").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    let res = run_capture(
        &opts,
        json!({"session_id": "sess-r3-promo-ay", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res.exit_code, 0);
    assert!(
        !paths_fx.pending(1).exists(),
        "foreign_x pending should be deleted after promote succeeds"
    );

    let promos = promo_attempts.lock().unwrap().clone();
    let fx_promos: Vec<_> = promos
        .iter()
        .filter(|(r, _, _, _)| r == "run_promo_fx")
        .cloned()
        .collect();
    assert_eq!(
        fx_promos,
        vec![
            (
                "run_promo_fx".to_owned(),
                "bank_x".to_owned(),
                "bep_x_1".to_owned(),
                "proj:foreign-x".to_owned()
            ),
            (
                "run_promo_fx".to_owned(),
                "bank_x".to_owned(),
                "bep_x_2".to_owned(),
                "proj:foreign-x".to_owned()
            ),
        ],
        "foreign pending promote and its 409 refresh MUST stay on payload bank_id=bank_x"
    );

    let ay_promos: Vec<_> = promos
        .iter()
        .filter(|(r, _, _, _)| r == "run_promo_ay")
        .cloned()
        .collect();
    assert_eq!(
        ay_promos,
        vec![(
            "run_promo_ay".to_owned(),
            "bank_y".to_owned(),
            "bep_y_1".to_owned(),
            "proj:active-y".to_owned()
        )],
        "active session promote MUST remain on bank_y unaffected by foreign pending refresh"
    );

    srv.abort();
}

#[tokio::test]
async fn rework3_item3_end_reloads_next_batch_after_resend_deletes_concurrent_own_pending() {
    use evo_bridge::capture::append_buffer_events;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = TempDir::new().unwrap();
    let st = dir.path().join("state");
    let tok_file = dir.path().join("host.tok");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let runtime = CaptureRuntimeConfig::default();

    let sid_self = derive_session_id(Tool::ClaudeCode, "sess-r3-reload-self").unwrap();
    let sid_trig = derive_session_id(Tool::ClaudeCode, "sess-r3-reload-trig").unwrap();
    let paths_self = StatePaths::new(&st, Tool::ClaudeCode, &sid_self);
    let paths_trig = StatePaths::new(&st, Tool::ClaudeCode, &sid_trig);
    fs::create_dir_all(&paths_self.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths_self.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Foreign pending ensures `has_any_pending == true` while `sid_self` has NO own pending
    // during Step 0's initial dedup, keeping `finalize_session_end`'s in-memory `next_batch == 1`.
    write_mode_0600(
        &paths_trig.pending(1),
        serde_json::to_vec(&json!({
            "schema_version": "rsia.memory_ingest.v1",
            "bank_id": "bank_rl",
            "bank_epoch_id": "bep_rl",
            "ingest_id": derive_ingest_id(sid_trig.as_str(), 1),
            "run_id": "run_trig",
            "scope_id": "@session",
            "role_tag": "main",
            "trace_events": [make_exec_buffer_event("tr1", "echo trig", "ok").into_trace_event(0)],
            "workspace_diff_attachment": null
        }))
        .unwrap()
        .as_slice(),
    );

    write_recall_state(&paths_self.recall_all, "run_reload_self");
    append_buffer_events(
        &paths_self,
        &[make_exec_buffer_event("rl-after", "cmd-after", "ok")],
        Duration::from_secs(1),
    )
    .unwrap();

    type ReloadIngestLog = Arc<Mutex<Vec<(String, String, Vec<String>)>>>;
    let received: ReloadIngestLog = Arc::new(Mutex::new(Vec::new()));
    let planted = Arc::new(AtomicBool::new(false));
    let self_pending_path = paths_self.pending(1);
    let self_ing1 = derive_ingest_id(sid_self.as_str(), 1);
    let self_pending_bytes = serde_json::to_vec(&json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": "bank_rl",
        "bank_epoch_id": "bep_rl",
        "ingest_id": self_ing1,
        "run_id": "run_reload_self",
        "scope_id": "@session",
        "role_tag": "main",
        "trace_events": [make_exec_buffer_event("rl-before", "cmd-before", "ok").into_trace_event(0)],
        "workspace_diff_attachment": null
    }))
    .unwrap();

    let rec = received.clone();
    let pl = planted.clone();
    let app = Router::new()
        .route(
            "/v2/health",
            get(move || {
                let pl = pl.clone();
                let path = self_pending_path.clone();
                let bytes = self_pending_bytes.clone();
                async move {
                    if !pl.swap(true, Ordering::SeqCst) {
                        // Simulate a concurrent flush staging `<sid_self>.1.pending.json`
                        // between Step 0 and Step 1 resend.
                        write_mode_0600(&path, &bytes);
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "caller": {"role": "host"},
                            "memory_banks": [{"bank_id": "bank_rl", "bank_epoch_id": "bep_rl", "state": "active"}]
                        })),
                    )
                }
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let rec = rec.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let run_id = v["run_id"].as_str().unwrap_or("").to_owned();
                    let ing_id = v["ingest_id"].as_str().unwrap_or("").to_owned();
                    let cmds: Vec<String> = v["trace_events"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|e| e["command"].as_str().map(str::to_owned))
                        .collect();
                    rec.lock().unwrap().push((run_id, ing_id, cmds));
                    (
                        StatusCode::OK,
                        Json(json!({"status": "no_candidates", "records": []})),
                    )
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::End),
        endpoint: Some(ep),
        host_token_file: Some(tok_file),
        state_dir: st,
        bank_id: None,
        scope: Some(evo_bridge::scope::validate_user_scope_id("proj:reload").unwrap()),
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    let res = run_capture(
        &opts,
        json!({"session_id": "sess-r3-reload-self", "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
            .to_string()
            .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res.exit_code, 0);

    let own_ingests: Vec<_> = received
        .lock()
        .unwrap()
        .iter()
        .filter(|(r, _, _)| r == "run_reload_self")
        .cloned()
        .collect();
    assert_eq!(
        own_ingests,
        vec![
            (
                "run_reload_self".to_owned(),
                derive_ingest_id(sid_self.as_str(), 1),
                vec!["cmd-before".to_owned()]
            ),
            (
                "run_reload_self".to_owned(),
                derive_ingest_id(sid_self.as_str(), 2),
                vec!["cmd-after".to_owned()]
            ),
        ],
        "after resend deletes sid_self.1.pending.json, finalize_session_end MUST reload next_batch=2 from capture.json"
    );

    srv.abort();
}

#[tokio::test]
async fn extract_error_code_reads_nested_error_code_and_ignores_legacy_top_level_key() {
    use evo_bridge::capture::append_buffer_events;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Case 1: 409 with real server shape `{"error":{"code":"epoch_mismatch"}}` refreshes once
    // and succeeds on retry; 409 with legacy top-level `{"error_code":"epoch_mismatch"}`
    // MUST NOT refresh or retry.
    for (label, use_nested_shape, expect_retry) in [
        ("nested_error_code", true, true),
        ("legacy_top_level_error_code", false, false),
    ] {
        let health_calls = Arc::new(AtomicUsize::new(0));
        let ingest_calls = Arc::new(AtomicUsize::new(0));
        let hc = health_calls.clone();
        let ic = ingest_calls.clone();
        let app = Router::new()
            .route(
                "/v2/health",
                get(move || {
                    let hc = hc.clone();
                    async move {
                        let n = hc.fetch_add(1, Ordering::SeqCst);
                        let epoch = if n == 0 { "ep_1" } else { "ep_2" };
                        (
                            StatusCode::OK,
                            Json(json!({
                                "caller": {"role": "host"},
                                "memory_banks": [
                                    {"bank_id": "bank_err", "bank_epoch_id": epoch, "state": "active"}
                                ]
                            })),
                        )
                    }
                }),
            )
            .route(
                "/v1/host/memory/ingest_trace",
                post(move |body: Bytes| {
                    let ic = ic.clone();
                    async move {
                        let attempt = ic.fetch_add(1, Ordering::SeqCst);
                        let v: Value = serde_json::from_slice(&body).unwrap();
                        if attempt == 0 && v["bank_epoch_id"] == "ep_1" {
                            let err_body = if use_nested_shape {
                                json!({"error": {"code": "epoch_mismatch"}})
                            } else {
                                json!({"error_code": "epoch_mismatch"})
                            };
                            return (StatusCode::CONFLICT, Json(err_body));
                        }
                        (
                            StatusCode::OK,
                            Json(json!({"status": "no_candidates", "records": []})),
                        )
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = TempDir::new().unwrap();
        let st = dir.path().join("state");
        let tok_file = dir.path().join("host.tok");
        write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
        let sid = derive_session_id(Tool::ClaudeCode, &format!("sess-err-409-{label}")).unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_recall_state(&paths.recall_all, "run_err_409");
        append_buffer_events(
            &paths,
            &[make_exec_buffer_event("c1", "cargo test", "ok")],
            Duration::from_secs(1),
        )
        .unwrap();

        let opts = CaptureCliOptions {
            tool: Tool::ClaudeCode,
            phase: Some(CapturePhase::End),
            endpoint: Some(ep),
            host_token_file: Some(tok_file),
            state_dir: st,
            bank_id: None,
            scope: Some(evo_bridge::scope::validate_user_scope_id("proj:err-409").unwrap()),
            no_diff: true,
            no_trace: true,
            print_request: false,
        };
        let tripwire = evo_bridge::capture::TripwireSet::compiled();
        let res = run_capture(
            &opts,
            json!({"session_id": format!("sess-err-409-{label}"), "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &CaptureRuntimeConfig::default(),
        )
        .await;
        assert_eq!(res.exit_code, 0);
        if expect_retry {
            assert_eq!(
                health_calls.load(Ordering::SeqCst),
                2,
                "{label}: nested epoch_mismatch must trigger exactly one /v2/health refresh"
            );
            assert_eq!(
                ingest_calls.load(Ordering::SeqCst),
                2,
                "{label}: nested epoch_mismatch must retry ingest once"
            );
            assert!(
                !paths.pending(1).exists(),
                "{label}: retried ingest should delete pending file"
            );
        } else {
            assert_eq!(
                health_calls.load(Ordering::SeqCst),
                1,
                "{label}: legacy top-level error_code must NOT trigger /v2/health refresh"
            );
            assert_eq!(
                ingest_calls.load(Ordering::SeqCst),
                1,
                "{label}: legacy top-level error_code must NOT trigger ingest retry"
            );
            assert!(
                paths.pending(1).exists(),
                "{label}: unrecognized 409 must keep pending file for later retry"
            );
        }
        srv.abort();
    }

    // Case 2: 403 `{"error":{"code":"promotion_disabled"}}` is non-fatal (deletes pending);
    // 403 with legacy top-level `{"error_code":"promotion_disabled"}` fails promote and keeps pending.
    for (label, use_nested_shape, expect_non_fatal) in [
        ("nested_promotion_disabled", true, true),
        ("legacy_top_level_promotion_disabled", false, false),
    ] {
        let app = Router::new()
            .route(
                "/v2/health",
                get(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "caller": {"role": "host"},
                            "memory_banks": [
                                {"bank_id": "bank_p", "bank_epoch_id": "ep_p_1", "state": "active"}
                            ]
                        })),
                    )
                }),
            )
            .route(
                "/v1/host/memory/ingest_trace",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "status": "committed",
                            "records": [{
                                "record_id": "rec_p_1",
                                "state": "active",
                                "content_sha256": "b".repeat(64)
                            }]
                        })),
                    )
                }),
            )
            .route(
                "/v1/host/memory/promote_scope",
                post(move || async move {
                    let err_body = if use_nested_shape {
                        json!({"error": {"code": "promotion_disabled"}})
                    } else {
                        json!({"error_code": "promotion_disabled"})
                    };
                    (StatusCode::FORBIDDEN, Json(err_body))
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = TempDir::new().unwrap();
        let st = dir.path().join("state");
        let tok_file = dir.path().join("host.tok");
        write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
        let sid = derive_session_id(Tool::ClaudeCode, &format!("sess-err-403-{label}")).unwrap();
        let paths = StatePaths::new(&st, Tool::ClaudeCode, &sid);
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&st, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_recall_state(&paths.recall_all, "run_err_403");
        append_buffer_events(
            &paths,
            &[make_exec_buffer_event("c1", "cargo test", "ok")],
            Duration::from_secs(1),
        )
        .unwrap();

        let opts = CaptureCliOptions {
            tool: Tool::ClaudeCode,
            phase: Some(CapturePhase::End),
            endpoint: Some(ep),
            host_token_file: Some(tok_file),
            state_dir: st,
            bank_id: None,
            scope: Some(evo_bridge::scope::validate_user_scope_id("proj:err-403").unwrap()),
            no_diff: true,
            no_trace: true,
            print_request: false,
        };
        let tripwire = evo_bridge::capture::TripwireSet::compiled();
        let res = run_capture(
            &opts,
            json!({"session_id": format!("sess-err-403-{label}"), "hook_event_name": "SessionEnd", "cwd": dir.path().to_str().unwrap()})
                .to_string()
                .as_bytes(),
            &tripwire,
            &CaptureRuntimeConfig::default(),
        )
        .await;
        assert_eq!(res.exit_code, 0);
        if expect_non_fatal {
            assert!(
                !paths.pending(1).exists(),
                "{label}: nested promotion_disabled must succeed non-fatally and clear pending"
            );
            assert!(
                !res.stderr_lines
                    .iter()
                    .any(|l| l.contains("promote_failed")),
                "{label}: nested promotion_disabled must not emit promote_failed: {:?}",
                res.stderr_lines
            );
        } else {
            assert!(
                paths.pending(1).exists(),
                "{label}: legacy top-level error_code must NOT be treated as promotion_disabled"
            );
            assert!(
                res.stderr_lines
                    .iter()
                    .any(|l| l.contains("promote_failed")),
                "{label}: legacy top-level error_code must emit promote_failed: {:?}",
                res.stderr_lines
            );
        }
        srv.abort();
    }
}

#[test]
fn echo_multibyte_utf8_watermark_unclosed_close_and_combining_mark_match_engine() {
    // Item 1: multi-byte UTF-8 straddling byte 64 of the watermark digest must
    // never panic and must drop from the malformed tag to end of field.
    let multibyte = format!(
        "keep <rsia_notice watermark=\"rsia-derived:{}中\">tail</rsia_notice>",
        "a".repeat(63)
    );
    let (kept_mb, removed_mb) = strip_echo_field_with_ranges(&multibyte);
    assert_eq!(kept_mb, "keep ");
    assert_eq!(removed_mb, vec![5..multibyte.len()]);
    assert_eq!(strip_echo_field(&multibyte), "keep ");

    // Item 5: unclosed closing tags without trailing `>` are stripped and
    // rejected as forbidden echo tags identically to engine `contains_wrapper_tag`.
    for input in [
        "ok </rsia_notice",
        "ok </rsia_notice >",
        "ok </RSIA_MEMORY_CONTEXT ",
    ] {
        assert!(
            contains_forbidden_echo_tag(input),
            "expected forbidden tag in {input:?}"
        );
        assert_eq!(strip_echo_field(input), "ok ", "input={input:?}");
    }

    // Item 11: uppercase tag variant followed by combining acute accent U+0301
    // composes `E + U+0301 -> é` under NFKC, so it is NOT a wrapper tag.
    for input in [
        "keep <RSIA_NOTICE\u{301}> tail",
        "keep <rsia_notice\u{301} tail",
    ] {
        assert!(
            !contains_forbidden_echo_tag(input),
            "combining accent must prevent tag match for {input:?}"
        );
        assert_eq!(strip_echo_field(input), input);
    }
}

#[test]
fn echo_step3_offset_remapping_preserves_pre_strip_redaction_for_cases_a_b_c() {
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let dashes = "-".repeat(5);
    let key_line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
    let make_valid_wrapper = |tag: &str, body: &str| {
        let digest = evo_core::hash(body.as_bytes());
        format!("<{tag} watermark=\"rsia-derived:{digest}\">{body}</{tag}>")
    };

    let valid_echo_1 = make_valid_wrapper("rsia_notice", "\nwrapper one\n");
    let valid_echo_2 = make_valid_wrapper("rsia_skill_context", "\nwrapper two\n");
    let pem_begin_body = format!("\n{dashes}BEGIN PRIVATE {}{dashes}\n", "KEY");
    let pem_begin_echo = make_valid_wrapper("rsia_memory_context", &pem_begin_body);
    let pem_tail = format!(
        "{key_line}\n＜RSIA_NOTICE＞\n{dashes}END PRIVATE {}{dashes}",
        "KEY"
    );

    // (a) Single preceding valid wrapper holding PEM BEGIN + surviving body cut
    //     at Step 3 folded tag with PEM END after the cut.
    let case_a = format!("{pem_begin_echo}{pem_tail}");
    let (kept_a, removed_a) = strip_echo_field_with_ranges(&case_a);
    assert_eq!(kept_a, format!("{key_line}\n"));
    let redacted_a = tripwire.redact_stripped(&case_a, &kept_a, &removed_a);
    assert_eq!(redacted_a, "[REDACTED:private_key]");
    assert!(!redacted_a.contains(key_line));

    // (b) Preceding valid wrapper + literal prefix + PEM BEGIN wrapper +
    //     surviving body cut at Step 3 folded tag.
    let case_b = format!("{valid_echo_1} mid {pem_begin_echo}{pem_tail}");
    let (kept_b, removed_b) = strip_echo_field_with_ranges(&case_b);
    assert_eq!(kept_b, format!(" mid {key_line}\n"));
    let redacted_b = tripwire.redact_stripped(&case_b, &kept_b, &removed_b);
    assert_eq!(redacted_b, " mid [REDACTED:private_key]");
    assert!(!redacted_b.contains(key_line));

    // (c) Two consecutive valid wrappers followed by PEM BEGIN wrapper and
    //     surviving body cut at Step 3 folded tag.
    let case_c = format!("ok {valid_echo_1}{valid_echo_2}{pem_begin_echo}{pem_tail}");
    let (kept_c, removed_c) = strip_echo_field_with_ranges(&case_c);
    assert_eq!(kept_c, format!("ok {key_line}\n"));
    let redacted_c = tripwire.redact_stripped(&case_c, &kept_c, &removed_c);
    assert_eq!(redacted_c, "ok [REDACTED:private_key]");
    assert!(!redacted_c.contains(key_line));
}

#[test]
fn large_inputs_take_linear_time() {
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let digest = "0".repeat(64);
    let open = format!("<rsia_notice watermark=\"rsia-derived:{digest}\">\n");
    let valid_body = "\nlinear check\n";
    let valid_digest = evo_core::hash(valid_body.as_bytes());
    let valid = format!(
        "<rsia_notice watermark=\"rsia-derived:{valid_digest}\">{valid_body}</rsia_notice>"
    );
    let inputs = [
        format!("{}<RSIA_NOTICE>tail", "a".repeat(1 << 20)),
        open.repeat(20_000),
        "<rsia_notic ".repeat(120_000),
        format!(
            "<<<<<<<<<<<<<<<<<<<<<<<<{}",
            "\u{301}\u{316}".repeat(300_000)
        ),
        valid.repeat(15_000),
    ];

    let start = std::time::Instant::now();
    for input in &inputs {
        assert!(input.len() >= (1 << 20), "input len {}", input.len());
        let (kept, removed) = strip_echo_field_with_ranges(input);
        assert!(!contains_forbidden_echo_tag(&kept));
        // Ensure removed ranges stay ordered, disjoint, and within bounds.
        let mut prev_end = 0;
        for range in &removed {
            assert!(
                range.start >= prev_end && range.start <= range.end && range.end <= input.len()
            );
            prev_end = range.end;
        }
    }
    // Also exercise full strip_and_redact_trace_event on a >1 MiB folded-variant input.
    let big_event = TraceEvent {
        call_id: Some("c-linear".into()),
        command: None,
        content: Some(format!("{}<RSIA_NOTICE>tail", "a".repeat(1 << 20))),
        event_index: 0,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    let cleaned = strip_and_redact_trace_event(&big_event, &tripwire);
    assert_eq!(cleaned.content.as_deref().unwrap().len(), 1 << 20);
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "linear echo stripping took too long: {:?}",
        start.elapsed()
    );
}

#[test]
fn trusted_trace_redacts_call_id_and_role_guards_whole_line_pass_and_drops_corrupt_lines() {
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let sid = "0123456789abcdef0123456789abcdef";
    let five_gold = "gold patch".repeat(5);

    // 1. Item 3 (per-field call_id & role redaction): 5-pass exhaustion inside
    //    `call_id` and `role` replaces ONLY those fields, keeping valid JSONL.
    let ev_call_role = TraceEvent {
        call_id: Some(five_gold.clone()),
        command: Some("cargo test".into()),
        content: Some("ok".into()),
        event_index: 0,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: Some(five_gold),
        tool_class: Some(ToolClass::Exec),
    };
    let ev_clean = TraceEvent {
        call_id: Some("c2".into()),
        command: Some("echo done".into()),
        content: Some("ok".into()),
        event_index: 1,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: Some("assistant".into()),
        tool_class: Some(ToolClass::Exec),
    };
    let built = build_trusted_trace_submission(
        sid,
        1,
        "proj:test-trace",
        "run-trace-1",
        Tool::ClaudeCode,
        &[ev_call_role, ev_clean.clone()],
        &tripwire,
    )
    .expect("build succeeds")
    .expect("non-empty trace");
    assert_eq!(built.dropped_event_lines, 0);
    let body_text = std::str::from_utf8(&built.body_bytes).unwrap();
    let lines: Vec<&str> = body_text.lines().collect();
    assert_eq!(lines.len(), 3, "header + 2 valid JSONL events: {body_text}");
    let ev0_json: Value = serde_json::from_str(lines[1]).expect("event 0 must be valid JSON");
    assert_eq!(ev0_json["call_id"], json!("[REDACTED:rubric_gold_marker]"));
    assert_eq!(ev0_json["role"], json!("[REDACTED:rubric_gold_marker]"));
    let ev1_json: Value = serde_json::from_str(lines[2]).expect("event 1 must be valid JSON");
    assert_eq!(ev1_json["call_id"], json!("c2"));

    // 2. Item 10 (guards whole-line safety pass `tripwire.redact(&line)`):
    //    Literal LF after `"` escapes field-level `assignment_double_quoted`,
    //    then `serde_json` turns LF into `\n` so the whole-line safety pass
    //    catches and redacts it while preserving valid single-line JSON.
    let secret_val = format!("aB3dE5fG7hJ9kL1m{}", "N2pQ4rS6");
    let ev_whole_line_valid = TraceEvent {
        call_id: Some("c-json-escape".into()),
        command: None,
        content: Some(format!("api_key = \"\n{secret_val}")),
        event_index: 0,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    let field_only = strip_and_redact_trace_event(&ev_whole_line_valid, &tripwire);
    assert!(
        field_only.content.as_deref().unwrap().contains(&secret_val),
        "precondition: raw LF after quote must bypass field-level rule so this test guards the whole-line safety pass"
    );
    let built_wl = build_trusted_trace_submission(
        sid,
        2,
        "proj:test-trace",
        "run-trace-2",
        Tool::ClaudeCode,
        &[ev_whole_line_valid],
        &tripwire,
    )
    .expect("build succeeds")
    .expect("event survives valid whole-line redaction");
    assert_eq!(built_wl.dropped_event_lines, 0);
    let wl_text = std::str::from_utf8(&built_wl.body_bytes).unwrap();
    assert!(
        !wl_text.contains(&secret_val),
        "whole-line safety pass must redact JSON-escaped secret: {wl_text}"
    );
    let wl_lines: Vec<&str> = wl_text.lines().collect();
    assert_eq!(wl_lines.len(), 2);
    let wl_ev: Value =
        serde_json::from_str(wl_lines[1]).expect("redacted line must stay valid JSON");
    assert!(
        wl_ev["content"]
            .as_str()
            .unwrap()
            .contains("[REDACTED:assignment_double_quoted]")
    );

    // 3. Item 3 fallback (post-JSON-escape field-value safety pass + single-line
    //    JSON guard + dropped_event_lines):
    //    - 4-pass exhaustion on `\npm_<36 alnum>` + 4x `gold patch` now replaces
    //      ONLY the `"content"` JSON field body with `[REDACTED:rubric_gold_marker]`,
    //      preserving valid single-line JSON (`dropped_event_lines == 0`, zero leak).
    //    - Single-pass `\npm_<36 alnum>` replaces `npm_<36>` inside the JSON escape,
    //      producing invalid JSON escape `\[REDACTED:npm_token]` which is dropped
    //      fail-closed (`dropped_event_lines == 1`, or `Ok(None)` when sole event).
    let alnum36 = format!("aB3dE5fG7hJ9kL1mN2pQ4rS6{}", "tU8vW0xYz123");
    let ev_4pass = TraceEvent {
        call_id: Some("c-4pass".into()),
        command: None,
        content: Some(format!("\npm_{alnum36}{}", "gold patch".repeat(4))),
        event_index: 0,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    let pre_4pass = strip_and_redact_trace_event(&ev_4pass, &tripwire);
    assert!(
        pre_4pass.content.as_deref().unwrap().contains(&alnum36),
        "4pass precondition failed"
    );
    let built_4pass = build_trusted_trace_submission(
        sid,
        3,
        "proj:test-trace",
        "run-trace-3-4pass",
        Tool::ClaudeCode,
        &[ev_4pass],
        &tripwire,
    )
    .expect("build succeeds")
    .expect("field-scoped 4-pass fallback preserves valid JSON line");
    assert_eq!(built_4pass.dropped_event_lines, 0);
    let text_4pass = std::str::from_utf8(&built_4pass.body_bytes).unwrap();
    assert!(!text_4pass.contains(&alnum36), "4pass leaked secret");
    let lines_4pass: Vec<&str> = text_4pass.lines().collect();
    assert_eq!(lines_4pass.len(), 2);
    let ev_4pass_json: Value = serde_json::from_str(lines_4pass[1]).unwrap();
    assert_eq!(
        ev_4pass_json["content"],
        json!("[REDACTED:rubric_gold_marker]")
    );

    let corrupt_ev = TraceEvent {
        call_id: Some("c-corrupt".into()),
        command: None,
        content: Some(format!("\npm_{alnum36}")),
        event_index: 0,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    let pre = strip_and_redact_trace_event(&corrupt_ev, &tripwire);
    assert!(
        pre.content.as_deref().unwrap().contains(&alnum36),
        "broken_json_escape_pass1 precondition failed"
    );
    let built_mixed = build_trusted_trace_submission(
        sid,
        3,
        "proj:test-trace",
        "run-trace-3",
        Tool::ClaudeCode,
        &[corrupt_ev.clone(), ev_clean.clone()],
        &tripwire,
    )
    .expect("build succeeds")
    .expect("clean neighbor event survives");
    assert_eq!(built_mixed.dropped_event_lines, 1);
    let mixed_text = std::str::from_utf8(&built_mixed.body_bytes).unwrap();
    assert!(!mixed_text.contains(&alnum36), "corrupt line leaked secret");
    let mixed_lines: Vec<&str> = mixed_text.lines().collect();
    assert_eq!(mixed_lines.len(), 2, "{mixed_text}");
    let kept_ev: Value =
        serde_json::from_str(mixed_lines[1]).expect("remaining line must be valid JSON");
    assert_eq!(kept_ev["call_id"], json!("c2"));

    let built_only = build_trusted_trace_submission(
        sid,
        4,
        "proj:test-trace",
        "run-trace-4",
        Tool::ClaudeCode,
        &[corrupt_ev],
        &tripwire,
    )
    .expect("build succeeds");
    assert!(
        built_only.is_none(),
        "dropping sole event line must return Ok(None)"
    );
}

#[test]
fn tripwire_parse_failure_emits_whole_field_fallback_placeholder() {
    // Item 12: when compiled rule parsing fails, fallback emits the exact
    // whole-field placeholder and leaks zero plaintext.
    let err = evo_core::tripwire::parse_rules("not_a_valid_rule_table = 1").unwrap_err();
    let placeholder = evo_bridge::capture::TripwireSet::redact_or_fallback(Err(err));
    assert_eq!(placeholder, "[REDACTED:tripwire_internal_error]");
    assert_eq!(
        evo_bridge::capture::TripwireSet::redact_or_fallback(Ok("clean text".into())),
        "clean text"
    );
}

#[tokio::test]
async fn trusted_trace_field_scoped_safety_pass_keeps_cross_field_quotes_and_logs_dropped_count() {
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let sid = "0123456789abcdef0123456789abcdef";

    // 1. Must-keep case 1: `rg "key='" src` with `&key='` in output must NOT be
    //    swallowed across JSON field boundaries or dropped.
    let ev_rg_1 = TraceEvent {
        call_id: Some("c-rg-1".into()),
        command: Some("rg \"key='\" src".into()),
        content: Some("src/lib.rs:14: if line.contains(\"&key='\") {\n".into()),
        event_index: 0,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    let ev_rg_2 = TraceEvent {
        call_id: Some("c-rg-2".into()),
        command: Some("rg \"key='\" src".into()),
        content: Some("src/a.rs:4: &key='".into()),
        event_index: 1,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    // 2. Must-keep case 2: `grep -n "token='" .env` must NOT match across the
    //    `"command"` -> `"content"` boundary to end-of-line or drop the line.
    let ev_grep_env = TraceEvent {
        call_id: Some("c-grep-env".into()),
        command: Some("grep -n \"token='\" .env".into()),
        content: Some("12:PUBLIC_PORT=8080\n".into()),
        event_index: 2,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    // 3. Real-secret controls: genuine secrets inside a single field (both raw
    //    and JSON-escaped) must still be redacted while keeping the line valid.
    let real_stripe = format!("sk_live_{}", "aB3dE5fG7hJ9kL1mN2pQ4rS6");
    let escaped_secret = format!("xY9zA8bC7dE6fG5h{}", "I4jK3lM2");
    let ev_real_secret = TraceEvent {
        call_id: Some("c-secret".into()),
        command: Some("grep -n \"token='\" .env".into()),
        content: Some(format!(
            "12:token='{real_stripe}'\napi_key = \"\n{escaped_secret}"
        )),
        event_index: 3,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };

    let built = build_trusted_trace_submission(
        sid,
        1,
        "proj:test-trace",
        "run-trace-field-scope",
        Tool::ClaudeCode,
        &[ev_rg_1, ev_rg_2, ev_grep_env, ev_real_secret],
        &tripwire,
    )
    .expect("build succeeds")
    .expect("must-keep events survive");
    assert_eq!(
        built.dropped_event_lines, 0,
        "normal cross-field quotes must not drop any event line"
    );
    let body_text = std::str::from_utf8(&built.body_bytes).unwrap();
    let lines: Vec<&str> = body_text.lines().collect();
    assert_eq!(lines.len(), 5, "header + all 4 event lines: {body_text}");

    let j0: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(j0["command"], json!("rg \"key='\" src"));
    assert_eq!(
        j0["content"],
        json!("src/lib.rs:14: if line.contains(\"&key='\") {\n")
    );
    let j1: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(j1["command"], json!("rg \"key='\" src"));
    assert_eq!(j1["content"], json!("src/a.rs:4: &key='"));
    let j2: Value = serde_json::from_str(lines[3]).unwrap();
    assert_eq!(j2["command"], json!("grep -n \"token='\" .env"));
    assert_eq!(j2["content"], json!("12:PUBLIC_PORT=8080\n"));
    let j3: Value = serde_json::from_str(lines[4]).unwrap();
    assert!(!body_text.contains(&real_stripe), "real secret leaked");
    assert!(
        !body_text.contains(&escaped_secret),
        "escaped secret leaked"
    );
    assert!(
        j3["content"].as_str().unwrap().contains("[REDACTED:"),
        "real secret must be redacted: {}",
        j3["content"]
    );

    // 4. `dropped_event_lines` diagnostic on `rsia capture` stderr (count only,
    //    no content), for BOTH partial drop and total drop (whole batch dropped).
    let agent_token = "tok_drop_diag_agent_0123456789abcdef";
    let admin_token = "tok_drop_diag_admin_0123456789abcdef";
    let bank_id = "bank_11111111111111111111111111111111";
    let bank_epoch_id = "bep_22222222222222222222222222222222";
    let cfg = MockConfig::multi_identity_bridge("default", agent_token, HOST_TOKEN, admin_token);
    let mock = RunningMock::spawn(cfg).await;
    let endpoint = mock.base_url.clone();
    let http = reqwest::Client::new();

    let dir = TempDir::new().unwrap();
    let work_dir = dir.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let state_root = dir.path().join("state");
    fs::create_dir_all(&state_root).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700)).unwrap();
    let tok_file = dir.path().join("host.token");
    write_mode_0600(&tok_file, format!("{HOST_TOKEN}\n").as_bytes());
    let expected_scope = derive_project_scope_from_cwd(&work_dir).unwrap();
    let runtime = CaptureRuntimeConfig {
        today_utc_override: Some("2027-03-04".into()),
        ..CaptureRuntimeConfig::default()
    };

    let alnum36 = format!("aB3dE5fG7hJ9kL1mN2pQ4rS6{}", "tU8vW0xYz123");
    let corrupt_buf = evo_bridge::capture::BufferEvent {
        call_id: Some("c-corrupt".into()),
        command: Some("echo bad".into()),
        content: Some(format!("\npm_{alnum36}")),
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    let clean_buf = evo_bridge::capture::BufferEvent {
        call_id: Some("c-clean".into()),
        command: Some("cargo test".into()),
        content: Some("ok".into()),
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };

    // Scenario 4a: Partial drop (1 corrupt + 1 clean) -> trace submitted AND stderr emits `dropped_event_lines=1`.
    let sid_partial_host = "sess-drop-partial";
    let sid_partial = derive_session_id(Tool::ClaudeCode, sid_partial_host).unwrap();
    let paths_partial = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_partial);
    fs::create_dir_all(&paths_partial.tool_dir).unwrap();
    let prep_partial: Value = http
        .post(format!("{endpoint}/v1/tools/prepare"))
        .bearer_auth(agent_token)
        .json(&json!({
            "protocol_version": 2,
            "request_key": "rk_drop_partial",
            "goal": "partial drop diagnostic",
            "capabilities": ["fs_read"],
            "session_id": sid_partial.as_str(),
            "memory": {
                "bank_id": bank_id,
                "bank_epoch_id": bank_epoch_id,
                "scope_chain": [expected_scope.as_str()],
                "mode": "relevance"
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    write_recall_state(
        &paths_partial.recall_all,
        prep_partial["run"]["id"].as_str().unwrap(),
    );
    write_mode_0600(
        &paths_partial.events,
        format!(
            "{}{}",
            corrupt_buf.to_buffer_line_utf8(),
            clean_buf.to_buffer_line_utf8()
        )
        .as_bytes(),
    );
    let end_opts = CaptureCliOptions {
        tool: Tool::ClaudeCode,
        phase: Some(CapturePhase::End),
        endpoint: Some(endpoint.clone()),
        host_token_file: Some(tok_file.clone()),
        state_dir: state_root.clone(),
        bank_id: None,
        scope: None,
        no_diff: true,
        no_trace: false,
        print_request: false,
    };
    let res_partial = run_capture(
        &end_opts,
        json!({
            "session_id": sid_partial_host,
            "hook_event_name": "SessionEnd",
            "cwd": work_dir.to_str().unwrap()
        })
        .to_string()
        .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_partial.exit_code, 0);
    assert!(
        mock.get_host_trace_json(&derive_trace_id(sid_partial.as_str(), 1))
            .is_some(),
        "partial drop must still submit surviving clean event lines"
    );
    assert!(
        res_partial
            .stderr_lines
            .iter()
            .any(|line| line == "dropped_event_lines=1"),
        "partial drop must emit count-only dropped_event_lines=1 on stderr, got {:?}",
        res_partial.stderr_lines
    );
    assert!(
        !res_partial.stderr_lines.join("\n").contains(&alnum36),
        "stderr diagnostic must never include event content"
    );

    // Scenario 4b: Total drop (whole batch dropped to 0 lines) -> no trace POST AND stderr still emits `dropped_event_lines=1`.
    let sid_total_host = "sess-drop-total";
    let sid_total = derive_session_id(Tool::ClaudeCode, sid_total_host).unwrap();
    let paths_total = StatePaths::new(&state_root, Tool::ClaudeCode, &sid_total);
    let prep_total: Value = http
        .post(format!("{endpoint}/v1/tools/prepare"))
        .bearer_auth(agent_token)
        .json(&json!({
            "protocol_version": 2,
            "request_key": "rk_drop_total",
            "goal": "total drop diagnostic",
            "capabilities": ["fs_read"],
            "session_id": sid_total.as_str(),
            "memory": {
                "bank_id": bank_id,
                "bank_epoch_id": bank_epoch_id,
                "scope_chain": [expected_scope.as_str()],
                "mode": "relevance"
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    write_recall_state(
        &paths_total.recall_all,
        prep_total["run"]["id"].as_str().unwrap(),
    );
    write_mode_0600(
        &paths_total.events,
        corrupt_buf.to_buffer_line_utf8().as_bytes(),
    );
    let res_total = run_capture(
        &end_opts,
        json!({
            "session_id": sid_total_host,
            "hook_event_name": "SessionEnd",
            "cwd": work_dir.to_str().unwrap()
        })
        .to_string()
        .as_bytes(),
        &tripwire,
        &runtime,
    )
    .await;
    assert_eq!(res_total.exit_code, 0);
    assert!(
        mock.get_host_trace_json(&derive_trace_id(sid_total.as_str(), 1))
            .is_none(),
        "total drop must skip trace submission"
    );
    assert!(
        res_total
            .stderr_lines
            .iter()
            .any(|line| line == "dropped_event_lines=1"),
        "total drop must not return silently; expected dropped_event_lines=1 on stderr, got {:?}",
        res_total.stderr_lines
    );
    assert!(
        !res_total.stderr_lines.join("\n").contains(&alnum36),
        "stderr diagnostic must never include event content"
    );
}

#[test]
fn capture_redacts_nested_containers_escaped_keys_and_cross_field_private_keys() {
    let tripwire = evo_bridge::capture::TripwireSet::compiled();
    let sid = "0123456789abcdef0123456789abcdef";

    let sec1 = format!("s3cr3tP@ssw0rd{}", "91827364");
    let sec2 = format!("xY9zW8vU7tS6rQ{}", "5p4o3n2m");
    let sec3 = format!("kL4mN8pQ2rS6tU{}", "9vW1xY3z");
    let bearer_tok = format!("tok_bearer_{}", "aB3dE5fG7hJ9kL1m");
    let dashes = "-".repeat(5);
    let pem_b64_1 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKB";
    let pem_b64_2 = "MzEf8+kL9xQ2wP4vR6nT8yB1cD3eF5gH7jK9mN0pQ2rS4tU6vW8xY0zA1bC2dE3==";

    let make_trace_ev = |idx: u32,
                         call_id: Option<&str>,
                         command: Option<&str>,
                         path: Option<&str>,
                         role: Option<&str>,
                         content: Option<&str>| TraceEvent {
        call_id: call_id.map(str::to_owned),
        command: command.map(str::to_owned),
        content: content.map(str::to_owned),
        event_index: idx,
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: path.map(str::to_owned),
        role: role.map(str::to_owned),
        tool_class: Some(ToolClass::Exec),
    };

    // 1. Nested JSON / container secrets + benign nested controls.
    let nested_exact = format!(r#"{{"a":{{"password":["{sec1}"]}}}}"#);
    let nested_deep = format!(
        r#"{{"outer":{{"credentials":{{"prod":[{{"primary":"{sec1}","backups":["{sec2}",{{"deep":"{sec3}"}}]}}]}}}}}}"#
    );
    let nested_auth = format!(r#"{{"headers":{{"Authorization":["Bearer {bearer_tok}"]}}}}"#);
    let nested_double_encoded =
        format!(r#"{{"payload":"{{\"a\":{{\"password\":[\"{sec1}\"]}}}}"}}"#);
    let nested_benign =
        r#"{"a":{"password":["plainwords","12345678","${ENV_SECRET}","<placeholder>",""]}}"#;

    let evs_nested = vec![
        make_trace_ev(
            0,
            Some("c-n1"),
            Some("echo ok"),
            None,
            None,
            Some(&nested_exact),
        ),
        make_trace_ev(
            1,
            Some("c-n2"),
            Some("echo ok"),
            None,
            None,
            Some(&nested_deep),
        ),
        make_trace_ev(
            2,
            Some("c-n3"),
            Some("echo ok"),
            None,
            None,
            Some(&nested_auth),
        ),
        make_trace_ev(
            3,
            Some("c-n4"),
            Some("echo ok"),
            None,
            None,
            Some(&nested_double_encoded),
        ),
        make_trace_ev(
            4,
            Some("c-n5"),
            Some("echo ok"),
            None,
            None,
            Some(nested_benign),
        ),
    ];
    let built_nested = build_trusted_trace_submission(
        sid,
        10,
        "proj:test-trace",
        "run-trace-nested",
        Tool::ClaudeCode,
        &evs_nested,
        &tripwire,
    )
    .expect("nested build succeeds")
    .expect("nested trace present");
    assert_eq!(built_nested.dropped_event_lines, 0);
    let nested_body = std::str::from_utf8(&built_nested.body_bytes).unwrap();
    for secret in [&sec1, &sec2, &sec3, &bearer_tok] {
        assert!(
            !nested_body.contains(secret.as_str()),
            "nested trace leaked secret {secret}: {nested_body}"
        );
    }
    let nested_lines: Vec<&str> = nested_body.lines().collect();
    assert_eq!(nested_lines.len(), 6, "header + 5 nested events");

    let n1_json: Value = serde_json::from_str(nested_lines[1]).unwrap();
    let n1_inner: Value = serde_json::from_str(n1_json["content"].as_str().unwrap())
        .expect("nested exact content must stay valid JSON");
    assert_eq!(
        n1_inner["a"]["password"][0],
        json!("[REDACTED:assignment_double_quoted]")
    );

    let n2_json: Value = serde_json::from_str(nested_lines[2]).unwrap();
    let n2_inner: Value = serde_json::from_str(n2_json["content"].as_str().unwrap())
        .expect("deep nested content must stay valid JSON");
    assert_eq!(
        n2_inner["outer"]["credentials"]["prod"][0]["primary"],
        json!("[REDACTED:assignment_double_quoted]")
    );
    assert_eq!(
        n2_inner["outer"]["credentials"]["prod"][0]["backups"][0],
        json!("[REDACTED:assignment_double_quoted]")
    );
    assert_eq!(
        n2_inner["outer"]["credentials"]["prod"][0]["backups"][1]["deep"],
        json!("[REDACTED:assignment_double_quoted]")
    );

    let n3_json: Value = serde_json::from_str(nested_lines[3]).unwrap();
    let n3_inner: Value = serde_json::from_str(n3_json["content"].as_str().unwrap()).unwrap();
    assert_eq!(
        n3_inner["headers"]["Authorization"][0],
        json!("[REDACTED:authorization_header]")
    );

    let n4_json: Value = serde_json::from_str(nested_lines[4]).unwrap();
    let n4_inner: Value = serde_json::from_str(n4_json["content"].as_str().unwrap())
        .expect("double-encoded outer JSON stays valid");
    let n4_payload: Value = serde_json::from_str(n4_inner["payload"].as_str().unwrap())
        .expect("double-encoded inner JSON stays valid");
    assert_eq!(
        n4_payload["a"]["password"][0],
        json!("[REDACTED:assignment_double_quoted]")
    );

    let n5_json: Value = serde_json::from_str(nested_lines[5]).unwrap();
    assert_eq!(
        n5_json["content"],
        json!(nested_benign),
        "benign placeholders and plain words under nested password must not be redacted"
    );

    // 2. Escaped key names and escaped values (`\u0022token\u0022`, `\u0074...`, `\x22...`).
    let esc_json_key_quotes = format!(r#"{{"\u0022token\u0022":"{sec1}"}}"#);
    let esc_raw_quotes_colon = format!(r#"\u0022token\u0022: "{sec1}""#);
    let esc_raw_both_quotes = format!(r#"\u0022token\u0022:\u0022{sec1}\u0022"#);
    let esc_unicode_letters = format!(r#"{{"\u0074\u006f\u006b\u0065\u006e":"{sec2}"}}"#);
    let esc_unicode_nested =
        format!(r#"{{"\u0070\u0061\u0073\u0073\u0077\u006f\u0072\u0064":["{sec3}"]}}"#);
    let esc_hex_key = format!(r#"\x22api_key\x22: \x22{sec1}\x22"#);
    let esc_val_tail = "cr3tP@ssw0rd9182";
    let esc_unicode_val = format!(r#"{{"token":"\u0073\u0033{esc_val_tail}"}}"#);
    let stripe_tail = "aB3dE5fG7hJ9kL1mN2pQ4rS6";
    let esc_standalone_stripe = format!(r#"found "\u0073\u006b_live_{stripe_tail}""#);

    let evs_escaped = vec![
        make_trace_ev(
            0,
            Some("c-e1"),
            None,
            None,
            None,
            Some(&esc_json_key_quotes),
        ),
        make_trace_ev(
            1,
            Some("c-e2"),
            None,
            None,
            None,
            Some(&esc_raw_quotes_colon),
        ),
        make_trace_ev(
            2,
            Some("c-e3"),
            None,
            None,
            None,
            Some(&esc_raw_both_quotes),
        ),
        make_trace_ev(
            3,
            Some("c-e4"),
            None,
            None,
            None,
            Some(&esc_unicode_letters),
        ),
        make_trace_ev(4, Some("c-e5"), None, None, None, Some(&esc_unicode_nested)),
        make_trace_ev(5, Some("c-e6"), None, None, None, Some(&esc_hex_key)),
        make_trace_ev(6, Some("c-e7"), None, None, None, Some(&esc_unicode_val)),
        make_trace_ev(
            7,
            Some("c-e8"),
            None,
            None,
            None,
            Some(&esc_standalone_stripe),
        ),
    ];
    let built_esc = build_trusted_trace_submission(
        sid,
        11,
        "proj:test-trace",
        "run-trace-escaped",
        Tool::ClaudeCode,
        &evs_escaped,
        &tripwire,
    )
    .expect("escaped build succeeds")
    .expect("escaped trace present");
    assert_eq!(built_esc.dropped_event_lines, 0);
    let esc_body = std::str::from_utf8(&built_esc.body_bytes).unwrap();
    for secret in [
        &sec1,
        &sec2,
        &sec3,
        &esc_val_tail.to_owned(),
        &stripe_tail.to_owned(),
    ] {
        assert!(
            !esc_body.contains(secret.as_str()),
            "escaped-key trace leaked {secret}: {esc_body}"
        );
    }

    // 3. Cross-field split private-key PEM blocks (BOTH `trusted_trace` AND `normalize` buffer path).
    let cmd_begin = format!(
        "cat <<'EOF' > key.pem\n{dashes}BEGIN RSA PRIVATE {}{dashes}",
        "KEY"
    );
    let content_body_end = format!(
        "{pem_b64_1}\n{pem_b64_2}\n{dashes}END RSA PRIVATE {}{dashes}\ndone",
        "KEY"
    );
    let ev_pem_split = make_trace_ev(
        0,
        Some("c-pem-1"),
        Some(&cmd_begin),
        None,
        None,
        Some(&content_body_end),
    );
    let cmd_quoted_begin = format!("echo \"{dashes}BEGIN PRIVATE {}{dashes}\"", "KEY");
    let content_unclosed_b64 = format!("{pem_b64_1}\n{pem_b64_2}");
    let ev_pem_unclosed = make_trace_ev(
        1,
        Some("c-pem-2"),
        Some(&cmd_quoted_begin),
        None,
        None,
        Some(&content_unclosed_b64),
    );
    let ev_pem_3way = make_trace_ev(
        2,
        Some("c-pem-3"),
        Some(&format!("{dashes}BEGIN EC PRIVATE {}{dashes}", "KEY")),
        Some(&format!("{dashes}END EC PRIVATE {}{dashes}", "KEY")),
        None,
        Some(pem_b64_1),
    );
    let ev_pem_reverse = make_trace_ev(
        3,
        Some("c-pem-4"),
        Some(&content_body_end),
        None,
        None,
        Some(&cmd_begin),
    );
    let echo_begin_inner = format!("\n{dashes}BEGIN PRIVATE {}{dashes}\n", "KEY");
    let echo_begin_digest = evo_core::hash(echo_begin_inner.as_bytes());
    let echo_begin_wrap = format!(
        "<rsia_memory_context watermark=\"rsia-derived:{echo_begin_digest}\">{echo_begin_inner}</rsia_memory_context>"
    );
    let ev_pem_echo = make_trace_ev(
        4,
        Some("c-pem-5"),
        Some(&echo_begin_wrap),
        None,
        None,
        Some(&content_body_end),
    );

    let built_pem = build_trusted_trace_submission(
        sid,
        12,
        "proj:test-trace",
        "run-trace-pem",
        Tool::ClaudeCode,
        &[
            ev_pem_split,
            ev_pem_unclosed,
            ev_pem_3way,
            ev_pem_reverse,
            ev_pem_echo,
        ],
        &tripwire,
    )
    .expect("pem build succeeds")
    .expect("pem trace present");
    assert_eq!(built_pem.dropped_event_lines, 0);
    let pem_body = std::str::from_utf8(&built_pem.body_bytes).unwrap();
    for forbidden in [
        pem_b64_1,
        pem_b64_2,
        "BEGIN RSA PRIVATE",
        "END RSA PRIVATE",
        "END EC PRIVATE",
    ] {
        assert!(
            !pem_body.contains(forbidden),
            "cross-field PEM trace leaked {forbidden}: {pem_body}"
        );
    }
    let pem_lines: Vec<&str> = pem_body.lines().collect();
    assert_eq!(pem_lines.len(), 6, "header + 5 pem events");
    let p1: Value = serde_json::from_str(pem_lines[1]).unwrap();
    assert_eq!(
        p1["command"],
        json!("cat <<'EOF' > key.pem\n[REDACTED:private_key]")
    );
    assert_eq!(p1["content"], json!("[REDACTED:private_key]\ndone"));

    // Verify `redact_and_truncate_event` (buffer / ingest_trace path) also scrubs cross-field PEM
    // and nested/escaped secrets BEFORE buffering or truncating.
    let buf_pem = evo_bridge::capture::BufferEvent {
        call_id: Some("c-buf-pem".into()),
        command: Some(cmd_begin.clone()),
        content: Some(content_body_end.clone()),
        exit_code: Some(0),
        kind: EventKind::ToolResult,
        outcome: Some(Outcome::Ok),
        path: None,
        role: None,
        tool_class: Some(ToolClass::Exec),
    };
    let norm_pem = redact_and_truncate_event(&buf_pem, None, &tripwire, 32 * 1024);
    assert!(
        !norm_pem.content.as_deref().unwrap().contains(pem_b64_1),
        "normalize path leaked cross-field PEM body: {:?}",
        norm_pem.content
    );
    assert!(
        !norm_pem
            .content
            .as_deref()
            .unwrap()
            .contains("END RSA PRIVATE"),
        "normalize path leaked cross-field PEM END: {:?}",
        norm_pem.content
    );
    assert_eq!(
        norm_pem.content.as_deref(),
        Some("[REDACTED:private_key]\ndone")
    );

    // 4. Documented field-boundary negative control: bare value without key name in another field
    //    is not matched by key-contextual rules, and `rg`/`grep` code lines stay intact.
    let bare_val = format!("aB3dE5fG7hJ9kL1m{}", "N2pQ4rS6");
    let ev_boundary = make_trace_ev(
        0,
        Some("c-boundary"),
        Some("echo password"),
        None,
        None,
        Some(&bare_val),
    );
    let cleaned_boundary = strip_and_redact_trace_event(&ev_boundary, &tripwire);
    assert_eq!(cleaned_boundary.content.as_deref(), Some(bare_val.as_str()));

    // 5. Deterministic seeded corpus (500 cases) combining nesting depths, escaped keys,
    //    cross-field PEM splits, and benign `rg`/`grep` controls.
    let mut rng: u64 = 0x5EED_2027_0102_0023;
    let next_u64 = |state: &mut u64| -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    };
    let secret_keys = [
        "password",
        "token",
        "api_key",
        "client_secret",
        "credentials",
    ];
    for case_idx in 0..500u32 {
        let r = next_u64(&mut rng);
        let tok_secret = format!("zX9vB7nM5qW3eR1t_{:08x}", r as u32);
        let key = secret_keys[(r as usize) % secret_keys.len()];
        let depth = ((r >> 8) % 5) as usize + 1;
        let mode = (r >> 16) % 4;
        let (cmd, content) = match mode {
            0 => {
                // Multi-layer nested objects and arrays under a secret key.
                let mut inner = format!(r#""{tok_secret}""#);
                for d in 0..depth {
                    if d % 2 == 0 {
                        inner = format!("[{inner}]");
                    } else {
                        inner = format!(r#"{{"k{d}":{inner}}}"#);
                    }
                }
                (
                    "rg \"key='\" src".to_owned(),
                    format!(r#"{{"wrap":{{"{key}":{inner}}}}}"#),
                )
            }
            1 => {
                // Unicode-escaped key quotes or letters.
                let esc_key = if (r >> 24) % 2 == 0 {
                    format!(r#"\u0022{key}\u0022"#)
                } else {
                    let first = key.as_bytes()[0];
                    format!(r#"\u00{first:02x}{}"#, &key[1..])
                };
                (
                    "grep -n \"token='\" .env".to_owned(),
                    format!(r#"{{"{esc_key}":["{tok_secret}"]}}"#),
                )
            }
            2 => {
                // Double-encoded JSON string containing nested secret.
                (
                    "cat response.json".to_owned(),
                    format!(r#"{{"raw":"{{\"{key}\":[\"{tok_secret}\"]}}"}}"#),
                )
            }
            _ => {
                // Cross-field split PEM private key.
                let b64_piece = format!("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC{:016x}AA==", r);
                let c = format!("{dashes}BEGIN PRIVATE {}{dashes}", "KEY");
                let body = format!("{b64_piece}\n{dashes}END PRIVATE {}{dashes}", "KEY");
                let ev = make_trace_ev(0, Some("c-fuzz"), Some(&c), None, None, Some(&body));
                let built = build_trusted_trace_submission(
                    sid,
                    u64::from(case_idx) + 100,
                    "proj:test-trace",
                    "run-fuzz",
                    Tool::ClaudeCode,
                    &[ev],
                    &tripwire,
                )
                .expect("fuzz pem build succeeds")
                .expect("fuzz pem trace present");
                assert_eq!(built.dropped_event_lines, 0, "case {case_idx}");
                let body_text = std::str::from_utf8(&built.body_bytes).unwrap();
                assert!(
                    !body_text.contains(&b64_piece),
                    "fuzz case {case_idx} leaked PEM body"
                );
                continue;
            }
        };
        let ev = make_trace_ev(0, Some("c-fuzz"), Some(&cmd), None, None, Some(&content));
        let built = build_trusted_trace_submission(
            sid,
            u64::from(case_idx) + 100,
            "proj:test-trace",
            "run-fuzz",
            Tool::ClaudeCode,
            &[ev],
            &tripwire,
        )
        .expect("fuzz build succeeds")
        .expect("fuzz trace present");
        assert_eq!(built.dropped_event_lines, 0, "case {case_idx} dropped line");
        let body_text = std::str::from_utf8(&built.body_bytes).unwrap();
        assert!(
            !body_text.contains(&tok_secret),
            "fuzz case {case_idx} (mode={mode}) leaked secret: {body_text}"
        );
    }
}
