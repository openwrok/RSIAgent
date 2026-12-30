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
    prune_unlinked_buffers, quarantine_rejected_pending, resolve_session_run_id, run_capture,
    strip_and_redact_trace_event, strip_echo_field, try_consume_trace_quota,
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
    let empty_tripwire = evo_bridge::capture::TripwireSet::from_rules(vec![]);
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
    let tripwire_hit_header =
        evo_bridge::capture::TripwireSet::from_rules(vec![evo_bridge::capture::TripwireRule {
            id: "hdr_rule".into(),
            literal: "run_vec_1".into(),
        }]);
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
    let hdr_err = build_trusted_trace_submission(
        hi["session_id"].as_str().unwrap(),
        1,
        hi["project_scope"].as_str().unwrap(),
        "run_vec_1",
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

    let tripwire =
        evo_bridge::capture::TripwireSet::from_rules(vec![evo_bridge::capture::TripwireRule {
            id: "secret_tok".into(),
            literal: "SUPER_SECRET_KEY_999".into(),
        }]);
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
        "ok <rsia_memory_context watermark=\"rsia-derived:{valid_sha}\">{valid_inner}</rsia_memory_context> SUPER_SECRET_KEY_999 <rsia_notice>fake</rsia_notice> tail"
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
        !body_str.contains("SUPER_SECRET_KEY_999"),
        "tripwire must redact secret"
    );
    assert!(body_str.contains("[REDACTED:secret_tok]"));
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
                            Json(json!({"error_code": "extraction_budget_exceeded"})),
                        );
                    }
                    if mode == 2 {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"error_code": "extraction_budget_exceeded"})),
                        );
                    }
                    if mode == 3 {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"error_code": "invalid_input"})),
                        );
                    }
                    if mode == 4 {
                        return (
                            StatusCode::PAYLOAD_TOO_LARGE,
                            Json(json!({"error_code": "payload_too_large"})),
                        );
                    }
                    if mode == 5 {
                        let parsed: Value = serde_json::from_slice(&body).unwrap();
                        if parsed["bank_epoch_id"] == "epoch_1" {
                            ec.store(2, Ordering::SeqCst);
                            return (
                                StatusCode::CONFLICT,
                                Json(json!({"error_code": "epoch_mismatch"})),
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
                            Json(json!({"error_code": "promotion_disabled"})),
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
                            Json(json!({"error_code": "internal_error"})),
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
    let tripwire = evo_bridge::capture::TripwireSet::from_rules(vec![]);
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

    let tripwire = evo_bridge::capture::TripwireSet::from_rules(vec![]);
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

    let tripwire = evo_bridge::capture::TripwireSet::from_rules(vec![]);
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
