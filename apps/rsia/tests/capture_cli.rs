//! Subprocess CLI checks verifying `rsia capture` dispatches before clap so
//! invalid arguments and non-loopback endpoints exit with code 1 (NEVER 2),
//! leave buffer files untouched, redact secrets using compiled-in tripwire
//! rules in empty or hostile working directories, and match engine redaction
//! byte for byte (plan2:AM-11, plan2:AM-24, plan2:D-64, plan2:D-121).

use axum::{
    Json, Router,
    body::Bytes,
    http::StatusCode,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

fn run_rsia_capture(args: &[&str], stdin_bytes: &[u8], cwd: &Path) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .current_dir(cwd)
        .arg("capture")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rsia capture");
    if let Some(mut stdin) = child.stdin.take()
        && let Err(err) = stdin.write_all(stdin_bytes)
    {
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::BrokenPipe,
            "unexpected stdin write error: {err}"
        );
    }
    let out = child.wait_with_output().expect("wait rsia capture");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn write_mode_0600(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn runtime_secret_bundle() -> (String, String, String) {
    let gh = format!("ghp_{}", "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz123");
    let stripe = format!("s{}_live_{}", "k", "aB3dE5fG7hJ9kL1mN2pQ4rS6");
    let aws = format!("AKIA{}", "A1B2C3D4E5F6G7H8");
    (gh, stripe, aws)
}

#[test]
fn capture_cli_dispatches_before_clap_and_never_exits_2() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let work = std::env::temp_dir().join(format!(
        "rsia-capture-cli-test-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&work).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&work, fs::Permissions::from_mode(0o700)).unwrap();

    let state_dir = work.join("state");
    let tool_dir = state_dir.join("claude-code");
    fs::create_dir_all(&tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let sentinel_buf = tool_dir.join("80e1389982d550e59904e270c13f226e.events.jsonl");
    fs::write(&sentinel_buf, b"sentinel\n").unwrap();

    // Non-loopback endpoints (`localhost`, non-loopback IP, `https://127.0.0.1`) -> exit 1,
    // empty stdout, buffer untouched!
    for bad_ep in [
        "http://localhost:19999",
        "http://192.0.2.1:19999",
        "https://127.0.0.1:19999",
    ] {
        let (code, stdout, stderr) = run_rsia_capture(
            &[
                "--tool",
                "claude-code",
                "--phase",
                "end",
                "--endpoint",
                bad_ep,
                "--host-token-file",
                work.join("tok").to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
            ],
            b"{}",
            &work,
        );
        assert_eq!(
            code, 1,
            "bad endpoint {bad_ep} must exit 1 (never 2); stderr={stderr}"
        );
        assert!(stdout.is_empty());
        assert_eq!(fs::read(&sentinel_buf).unwrap(), b"sentinel\n");
    }

    // Unknown flags / multiple scopes -> exit 1 (never 2).
    let (code, stdout, _) = run_rsia_capture(&["--totally-unknown-flag"], b"{}", &work);
    assert_eq!(code, 1);
    assert!(stdout.is_empty());

    // Invalid generic stdin must return exit 1 (never 2) with empty stdout and JSON status line
    // (plan2:D-121, plan2:RV-72).
    let (code, stdout, stderr) = run_rsia_capture(
        &[
            "--tool",
            "generic",
            "--state-dir",
            state_dir.to_str().unwrap(),
        ],
        br#"{"schema":"rsia.hook_event.v1","unexpected_key":true}"#,
        &work,
    );
    assert_eq!(
        code, 1,
        "invalid generic hook event must exit 1; stderr={stderr}"
    );
    assert!(stdout.is_empty());
    let parsed: Value = serde_json::from_str(stderr.trim())
        .unwrap_or_else(|e| panic!("expected JSON stderr, got {stderr:?}: {e}"));
    assert_eq!(parsed["status"], "failed");

    let _ = fs::remove_dir_all(&work);
}

#[tokio::test]
async fn capture_cli_binary_uses_compiled_tripwire_in_empty_and_malicious_cwds() {
    let ingest_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let trace_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ib = ingest_bodies.clone();
    let tb = trace_bodies.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [
                            {"bank_id": "bank_cap", "bank_epoch_id": "epoch_cap_1", "state": "active"}
                        ]
                    })),
                )
            }),
        )
        .route(
            "/v1/host/memory/ingest_trace",
            post(move |body: Bytes| {
                let ib = ib.clone();
                async move {
                    ib.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&body).into_owned());
                    (
                        StatusCode::OK,
                        Json(json!({"status": "no_candidates", "records": []})),
                    )
                }
            }),
        )
        .route(
            "/v1/host/trace",
            post(move |body: Bytes| {
                let tb = tb.clone();
                async move {
                    tb.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&body).into_owned());
                    (StatusCode::OK, Json(json!({"id": "strace-cli-1", "stored": true})))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "rsia-capture-tripwire-test-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let tok_file = root.join("host.tok");
    write_mode_0600(&tok_file, b"capture-cli-host-token-0123456789\n");
    let (gh, stripe, aws) = runtime_secret_bundle();

    let cases: Vec<(&str, Option<&str>)> = vec![
        ("empty_cwd", None),
        (
            "malicious_legacy_rules",
            Some("[[rules]]\nid = \"noop\"\nliteral = \"zzzz_never_matches\"\n"),
        ),
        (
            "malicious_engine_rule",
            Some("[[rule]]\nrule_id = 'noop'\nclass = 'secret'\npattern = 'zzzz_never_matches'\n"),
        ),
        ("malicious_corrupt_toml", Some("[[rules]]\nbroken = [")),
    ];

    for (idx, (label, malicious_toml)) in cases.iter().enumerate() {
        let cwd = root.join(format!("cwd-{label}"));
        fs::create_dir_all(&cwd).unwrap();
        if let Some(body) = malicious_toml {
            let gov = cwd.join("governance");
            fs::create_dir_all(&gov).unwrap();
            fs::write(gov.join("memory-tripwire.toml"), body.as_bytes()).unwrap();
        } else {
            assert_eq!(fs::read_dir(&cwd).unwrap().count(), 0);
        }

        let state_dir = root.join(format!("state-{label}"));
        let raw_sid = format!("capture-cli-sess-{idx}");
        let sid = evo_bridge::scope::derive_session_id(
            evo_bridge::mcp_config::Tool::ClaudeCode,
            &raw_sid,
        )
        .unwrap();
        let paths = evo_bridge::capture::StatePaths::new(
            &state_dir,
            evo_bridge::mcp_config::Tool::ClaudeCode,
            &sid,
        );
        fs::create_dir_all(&paths.tool_dir).unwrap();
        #[cfg(unix)]
        {
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        write_mode_0600(
            &paths.recall_all,
            serde_json::to_vec(&json!({
                "schema": "rsia.hook_recall_state.v1",
                "n": 1,
                "attempts": 1,
                "consecutive_failures": 0,
                "status": "delivered",
                "delivered_parts": ["skills"],
                "output_finding_keys": [],
                "run_id": format!("run-cap-cli-{idx}"),
                "receipt_id": null
            }))
            .unwrap()
            .as_slice(),
        );

        let ev_payload = json!({
            "session_id": raw_sid,
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_use_id": "tu-1",
            "tool_input": {"command": format!("export GH={gh} && cargo test")},
            "tool_response": {"stdout": format!("ok {stripe} {aws}"), "exit_code": 0},
            "cwd": cwd.to_string_lossy(),
        })
        .to_string();

        let state_s = state_dir.to_string_lossy().into_owned();
        let cwd_ev = cwd.clone();
        let (ev_code, ev_out, ev_err) = tokio::task::spawn_blocking(move || {
            run_rsia_capture(
                &[
                    "--tool",
                    "claude-code",
                    "--phase",
                    "event",
                    "--state-dir",
                    &state_s,
                ],
                ev_payload.as_bytes(),
                &cwd_ev,
            )
        })
        .await
        .unwrap();
        assert_eq!(ev_code, 0, "{label}: event failed: {ev_err}");
        assert!(ev_out.is_empty());
        assert!(
            !ev_err.contains("tripwire_rules_unavailable"),
            "{label}: event must not fail closed as unavailable: {ev_err}"
        );

        // On-disk events.jsonl MUST already be redacted before any upload.
        let buffered_text = fs::read_to_string(&paths.events).unwrap();
        assert!(
            !buffered_text.contains(&gh)
                && !buffered_text.contains(&stripe)
                && !buffered_text.contains(&aws),
            "{label}: raw secret persisted into events.jsonl: {buffered_text}"
        );
        assert!(buffered_text.contains("[REDACTED:github_token]"));
        assert!(buffered_text.contains("[REDACTED:stripe_key]"));
        assert!(buffered_text.contains("[REDACTED:aws_access_key]"));

        let end_payload = json!({
            "session_id": raw_sid,
            "hook_event_name": "SessionEnd",
            "cwd": cwd.to_string_lossy(),
        })
        .to_string();
        let ep = endpoint.clone();
        let tok_s = tok_file.to_string_lossy().into_owned();
        let state_s2 = state_dir.to_string_lossy().into_owned();
        let cwd_end = cwd.clone();
        let (end_code, end_out, end_err) = tokio::task::spawn_blocking(move || {
            run_rsia_capture(
                &[
                    "--tool",
                    "claude-code",
                    "--phase",
                    "end",
                    "--endpoint",
                    &ep,
                    "--host-token-file",
                    &tok_s,
                    "--scope",
                    "proj:test-capture",
                    "--no-diff",
                    "--state-dir",
                    &state_s2,
                ],
                end_payload.as_bytes(),
                &cwd_end,
            )
        })
        .await
        .unwrap();
        assert_eq!(end_code, 0, "{label}: end failed: {end_err}");
        assert!(end_out.is_empty());
        assert!(
            !end_err.contains("tripwire_rules_unavailable"),
            "{label}: end must not fail closed as unavailable: {end_err}"
        );

        let ingests = ingest_bodies.lock().unwrap().clone();
        assert_eq!(
            ingests.len(),
            idx + 1,
            "{label}: ingest_trace POST did not reach server (stderr={end_err})"
        );
        let ing = &ingests[idx];
        assert!(!ing.contains(&gh) && !ing.contains(&stripe) && !ing.contains(&aws));
        assert!(ing.contains("[REDACTED:github_token]"));
        assert!(ing.contains("[REDACTED:stripe_key]"));
        assert!(ing.contains("[REDACTED:aws_access_key]"));

        let traces = trace_bodies.lock().unwrap().clone();
        assert_eq!(
            traces.len(),
            idx + 1,
            "{label}: /v1/host/trace POST did not reach server (stderr={end_err})"
        );
        let tr = &traces[idx];
        assert!(!tr.contains(&gh) && !tr.contains(&stripe) && !tr.contains(&aws));
    }

    srv.abort();
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn engine_and_bridge_produce_byte_identical_redaction_across_corpus() {
    use evo_bridge::capture::{
        BufferEvent, EventKind as BridgeEventKind, Outcome as BridgeOutcome,
        ToolClass as BridgeToolClass, TraceEvent as BridgeTraceEvent, TripwireSet,
        redact_and_truncate_event, strip_and_redact_trace_event,
    };
    use evo_bridge::recall::derive_recall_request_key;
    use evo_engine::memory_extract::prepare::{
        EventKind as EngineEventKind, Outcome as EngineOutcome, ToolClass as EngineToolClass,
        TraceEvent as EngineTraceEvent, prepare as engine_prepare,
    };

    let random = "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz";
    let (gh, stripe, aws) = runtime_secret_bundle();
    let dashes = "-".repeat(5);
    let pem_full = format!(
        "{dashes}BEGIN RSA PRIVATE {}{dashes}\n{}\n{}==",
        "KEY",
        &format!("{random}{random}")[..64],
        &format!("{random}{random}")[..40]
    );
    let pem_with_end = format!("{pem_full}\n{dashes}END RSA PRIVATE {}{dashes}", "KEY");
    let gitlab = format!("glpat-{}", &random[..24]);
    let model_key = format!("sk-ant-{}", &format!("{random}{random}")[..36]);
    let google_key = format!("AIza{}", &format!("{random}{random}")[..35]);
    let npm_key = format!("npm_{}", &format!("{random}{random}")[..36]);
    let jwt = format!(
        "eyJ{}.eyJ{}.{}",
        &random[..10],
        &random[..16],
        &random[..24]
    );
    let slack = format!("xoxb-123456-789012-{}", &random[..18]);
    let val24 = &random[..24];

    // Valid watermarked echo block.
    let echo_inner = "\n[1] command: cargo test -> exit 0\n";
    let echo_sha = evo_core::hash(echo_inner.as_bytes());
    let valid_echo = format!(
        "<rsia_memory_context watermark=\"rsia-derived:{echo_sha}\">{echo_inner}</rsia_memory_context>"
    );

    // Secret split across a valid echo block (joining after strip reveals `ghp_...`).
    let split_gh_left = &gh[..10];
    let split_gh_right = &gh[10..];
    let secret_split_by_echo = format!("before {split_gh_left}{valid_echo}{split_gh_right} after");

    // Secret partially overlapping a valid echo block boundary (prefix outside, suffix inside).
    let secret_cut_by_residual_echo =
        format!("prefix {gh} <rsia_notice>unverified residual</rsia_notice> tail");

    // Multi-pass cascade: removing the inner AWS key joins the surrounding `ghp_` prefix + suffix.
    let cascade_secret = format!("start {split_gh_left}{aws}{split_gh_right} end");

    // Item 6: genuine 4-pass exhaustion (`"gold patch".repeat(5)` reveals one
    // new `\bgold patch` word boundary per pass -> whole-text fallback), plus
    // a 4-repeat control that finishes within PASSES=4.
    let five_pass = format!("{} keep", "gold patch".repeat(5));
    let four_pass = format!("{} keep", "gold patch".repeat(4));

    let plain_corpus: Vec<(&str, String)> = vec![
        ("plain_benign", "cargo test --locked passed in 0.4s".into()),
        ("github_token", format!("token={gh} done")),
        ("stripe_key", format!("pay with {stripe} now")),
        ("aws_access_key", format!("key {aws} end")),
        ("aws_example_unless", "AKIAIOSFODNN7EXAMPLE stays".into()),
        ("pem_closed", format!("header\n{pem_with_end}\nfooter")),
        ("pem_unclosed", format!("header\n{pem_full}")),
        ("gitlab_token", format!("git {gitlab}")),
        ("model_api_key", format!("api {model_key}")),
        ("google_api_key", format!("g {google_key}")),
        ("npm_token", format!("npm {npm_key}")),
        ("jwt", format!("jwt {jwt}")),
        ("slack_token", format!("slack {slack}")),
        ("auth_header", format!("Authorization: Bearer {val24}")),
        (
            "url_password",
            format!("https://user:{val24}@host.invalid/db"),
        ),
        ("assignment_env", format!("export API_KEY={val24} && run")),
        ("assignment_double_quoted", format!("api_key = \"{val24}\"")),
        ("assignment_single_quoted", format!("password = '{val24}'")),
        ("secret_option", format!("tool --token \"{val24}\"")),
        (
            "placeholder_pass",
            "tool --token \"$MY_TOKEN\" && password = \"plainwords\" && api_key = \"12345678\""
                .into(),
        ),
        (
            "secret_resource_unless",
            "--secret projects/demo/secrets/s1".into(),
        ),
        (
            "standalone_rubric",
            "FAIL_TO_PASS hidden_tests_sha256 eval/grader/run.py >>>>> Start Test Output".into(),
        ),
        (
            "corroborated_rubric_alone",
            "hidden_check(el) HiddenServiceTest grading/answer.tsx".into(),
        ),
        (
            "multibyte_utf8",
            format!("中文前缀 😀 {gh} 中间 {stripe} 结尾"),
        ),
        ("overlapping_and_cascade", cascade_secret),
        ("four_pass_control", four_pass),
        ("five_pass_whole_fallback", five_pass),
    ];

    // Surviving tail of a pre-strip PEM private key whose BEGIN header lived
    // inside a valid watermarked echo block: `detect(original)` catches the
    // full key, so the surviving base64 body + END line MUST still be redacted
    // via `redact_stripped` (plain `redact(&stripped)` would leak it).
    let pem_begin_in_echo_inner = format!("\n{dashes}BEGIN PRIVATE {}{dashes}\n", "KEY");
    let pem_begin_echo_digest = evo_core::hash(pem_begin_in_echo_inner.as_bytes());
    let pem_begin_echo = format!(
        "<rsia_memory_context watermark=\"rsia-derived:{pem_begin_echo_digest}\">{pem_begin_in_echo_inner}</rsia_memory_context>"
    );
    let pem_body_64 = &format!("{random}{random}")[..64];
    let pem_surviving_after_echo = format!(
        "{pem_begin_echo}{pem_body_64}\n{dashes}END PRIVATE {}{dashes}",
        "KEY"
    );
    let valid_echo_2_inner = "\nsecond valid wrapper\n";
    let valid_echo_2_digest = evo_core::hash(valid_echo_2_inner.as_bytes());
    let valid_echo_2 = format!(
        "<rsia_skill_context watermark=\"rsia-derived:{valid_echo_2_digest}\">{valid_echo_2_inner}</rsia_skill_context>"
    );
    let pem_step3_tail = format!(
        "{pem_body_64}\n＜RSIA_NOTICE＞\n{dashes}END PRIVATE {}{dashes}",
        "KEY"
    );

    let echo_corpus: Vec<(&str, String)> = vec![
        (
            "valid_echo_plus_secret",
            format!("ok {valid_echo} {gh} tail"),
        ),
        ("secret_split_by_echo", secret_split_by_echo),
        ("surviving_pem_after_echo", pem_surviving_after_echo),
        ("residual_echo_after_secret", secret_cut_by_residual_echo),
        (
            "nfkc_echo_variant",
            format!("ok {stripe} ＜RSIA_NOTICE＞tail"),
        ),
        // Item 4: Step 3 offset-remapping cases (a), (b), (c).
        ("step3_case_a", format!("{pem_begin_echo}{pem_step3_tail}")),
        (
            "step3_case_b",
            format!("{valid_echo} mid {pem_begin_echo}{pem_step3_tail}"),
        ),
        (
            "step3_case_c",
            format!("ok {valid_echo}{valid_echo_2}{pem_begin_echo}{pem_step3_tail}"),
        ),
        // Item 5: unclosed closing tags without `>`.
        ("unclosed_close_tag", "ok </rsia_notice".into()),
        (
            "unclosed_close_tag_space",
            "ok </RSIA_MEMORY_CONTEXT ".into(),
        ),
        // Item 11: uppercase tag variant followed by combining acute accent U+0301.
        (
            "uppercase_tag_combining_mark",
            "keep <RSIA_NOTICE\u{301}> tail".into(),
        ),
        // Item 1: multi-byte UTF-8 straddling byte 64 of watermark digest.
        (
            "multibyte_utf8_watermark_64",
            format!(
                "keep <rsia_notice watermark=\"rsia-derived:{}中\">tail</rsia_notice>",
                "a".repeat(63)
            ),
        ),
    ];

    let absolute_expectations: Vec<(&str, String)> = vec![
        ("plain_benign", "cargo test --locked passed in 0.4s".into()),
        ("github_token", "token=[REDACTED:github_token] done".into()),
        ("stripe_key", "pay with [REDACTED:stripe_key] now".into()),
        ("aws_access_key", "key [REDACTED:aws_access_key] end".into()),
        ("aws_example_unless", "AKIAIOSFODNN7EXAMPLE stays".into()),
        // Item 7: standalone weak corroborated rubric markers MUST NOT be redacted.
        (
            "corroborated_rubric_alone",
            "hidden_check(el) HiddenServiceTest grading/answer.tsx".into(),
        ),
        // Item 6: genuine 4-pass vs 5-pass whole-text fallback absolute outputs.
        (
            "four_pass_control",
            format!("{} keep", "[REDACTED:rubric_gold_marker]".repeat(4)),
        ),
        (
            "five_pass_whole_fallback",
            "[REDACTED:rubric_gold_marker]".into(),
        ),
        ("surviving_pem_after_echo", "[REDACTED:private_key]".into()),
        ("step3_case_a", "[REDACTED:private_key]".into()),
        ("step3_case_b", " mid [REDACTED:private_key]".into()),
        ("step3_case_c", "ok [REDACTED:private_key]".into()),
        ("unclosed_close_tag", "ok ".into()),
        ("unclosed_close_tag_space", "ok ".into()),
        (
            "uppercase_tag_combining_mark",
            "keep <RSIA_NOTICE\u{301}> tail".into(),
        ),
        ("multibyte_utf8_watermark_64", "keep ".into()),
    ];

    let tripwire = TripwireSet::compiled();

    for (name, text) in plain_corpus.iter().chain(echo_corpus.iter()) {
        let engine_ev = EngineTraceEvent {
            event_index: 0,
            kind: EngineEventKind::ToolResult,
            role: None,
            tool_class: Some(EngineToolClass::Exec),
            call_id: Some("c1".into()),
            command: Some(text.clone()),
            path: Some(text.clone()),
            outcome: Some(EngineOutcome::Ok),
            exit_code: Some(0),
            content: Some(text.clone()),
        };
        let engine_out = engine_prepare(&[engine_ev], None).expect("engine prepare");
        let e_ev = &engine_out.events[0];

        let bridge_ev = BridgeTraceEvent {
            event_index: 0,
            kind: BridgeEventKind::ToolResult,
            role: None,
            tool_class: Some(BridgeToolClass::Exec),
            call_id: Some("c1".into()),
            command: Some(text.clone()),
            path: Some(text.clone()),
            outcome: Some(BridgeOutcome::Ok),
            exit_code: Some(0),
            content: Some(text.clone()),
        };
        let b_ev = strip_and_redact_trace_event(&bridge_ev, &tripwire);

        assert_eq!(
            b_ev.content.as_deref().unwrap().as_bytes(),
            e_ev.content.as_deref().unwrap().as_bytes(),
            "case `{name}` content diverged between bridge and engine"
        );
        assert_eq!(
            b_ev.command.as_deref().unwrap().as_bytes(),
            e_ev.command.as_deref().unwrap().as_bytes(),
            "case `{name}` command diverged between bridge and engine"
        );
        assert_eq!(
            b_ev.path.as_deref().unwrap().as_bytes(),
            e_ev.path.as_deref().unwrap().as_bytes(),
            "case `{name}` path diverged between bridge and engine"
        );
        if let Some((_, expected)) = absolute_expectations.iter().find(|(k, _)| k == name) {
            assert_eq!(
                b_ev.content.as_deref().unwrap(),
                expected,
                "case `{name}` failed absolute expected output"
            );
        }
    }

    // For all plain-text cases (no echo tags), direct `TripwireSet::redact`,
    // `redact_and_truncate_event` (untruncated), and `derive_recall_request_key`
    // MUST also match `evo-engine` byte for byte.
    for (name, text) in &plain_corpus {
        let engine_ev = EngineTraceEvent {
            event_index: 0,
            kind: EngineEventKind::ToolResult,
            role: None,
            tool_class: Some(EngineToolClass::Exec),
            call_id: Some("c1".into()),
            command: None,
            path: None,
            outcome: Some(EngineOutcome::Ok),
            exit_code: Some(0),
            content: Some(text.clone()),
        };
        let engine_text = engine_prepare(&[engine_ev], None)
            .unwrap()
            .events
            .pop()
            .unwrap()
            .content
            .unwrap();

        let direct = tripwire.redact(text);
        assert_eq!(
            direct.as_bytes(),
            engine_text.as_bytes(),
            "case `{name}` TripwireSet::redact diverged from engine"
        );

        let buf_ev = BufferEvent {
            call_id: Some("c1".into()),
            command: None,
            content: Some(text.clone()),
            exit_code: Some(0),
            kind: BridgeEventKind::ToolResult,
            outcome: Some(BridgeOutcome::Ok),
            path: None,
            role: None,
            tool_class: Some(BridgeToolClass::Exec),
        };
        let norm_ev = redact_and_truncate_event(&buf_ev, None, &tripwire, usize::MAX);
        assert_eq!(
            norm_ev.content.as_deref().unwrap().as_bytes(),
            engine_text.as_bytes(),
            "case `{name}` redact_and_truncate_event diverged from engine"
        );

        if engine_text.len() <= 4096 {
            let derived =
                derive_recall_request_key("80e1389982d550e59904e270c13f226e", 0, text, &tripwire);
            assert_eq!(
                derived.sanitized_goal.as_bytes(),
                engine_text.as_bytes(),
                "case `{name}` derive_recall_request_key diverged from engine"
            );
        }
    }
}

#[tokio::test]
async fn real_rsia_capture_end_handles_multibyte_utf8_watermark_64_without_panicking() {
    // Item 1 CLI regression: real `rsia capture --phase event` + `--phase end`
    // against a mock serve endpoint must exercise `build_trusted_trace_submission`
    // and `opening_tag` without panicking (exit 0, never 101), submit a clean
    // stripped trace, and finish session-end cleanup.
    let trace_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let tb = trace_bodies.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "host"},
                        "memory_banks": [
                            {"bank_id": "bank_mb64", "bank_epoch_id": "epoch_mb64_1", "state": "active"}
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
                    Json(json!({"status": "no_candidates", "records": []})),
                )
            }),
        )
        .route(
            "/v1/host/trace",
            post(move |body: Bytes| {
                let tb = tb.clone();
                async move {
                    tb.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&body).into_owned());
                    (
                        StatusCode::OK,
                        Json(json!({"id": "strace-mb64-1", "stored": true})),
                    )
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("rsia-capture-mb64-{}-{nonce}", std::process::id()));
    let state_dir = root.join("state");
    let work_dir = root.join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let session_raw = "sess-mb-watermark-64";
    let sid =
        evo_bridge::scope::derive_session_id(evo_bridge::mcp_config::Tool::ClaudeCode, session_raw)
            .unwrap();
    let paths = evo_bridge::capture::StatePaths::new(
        &state_dir,
        evo_bridge::mcp_config::Tool::ClaudeCode,
        &sid,
    );
    fs::create_dir_all(&paths.tool_dir).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&paths.tool_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let tok_file = root.join("host.tok");
    write_mode_0600(&tok_file, b"capture-cli-mb64-token-0123456789\n");
    write_mode_0600(
        &paths.recall_all,
        serde_json::to_vec(&json!({
            "schema": "rsia.hook_recall_state.v1",
            "n": 1,
            "attempts": 1,
            "consecutive_failures": 0,
            "status": "delivered",
            "delivered_parts": ["skills"],
            "output_finding_keys": [],
            "run_id": "run-cap-mb64",
            "receipt_id": null
        }))
        .unwrap()
        .as_slice(),
    );

    let bad_output = format!(
        "prefix <rsia_notice watermark=\"rsia-derived:{}中\">tail</rsia_notice>",
        "a".repeat(63)
    );

    let event_payload = json!({
        "session_id": session_raw,
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_use_id": "call-mb-1",
        "tool_input": {"command": "echo hi"},
        "tool_response": {"stdout": bad_output, "exit_code": 0},
        "cwd": work_dir.to_str().unwrap(),
    })
    .to_string();

    let state_s = state_dir.to_string_lossy().into_owned();
    let work_ev = work_dir.clone();
    let (ev_code, _, ev_stderr) = tokio::task::spawn_blocking(move || {
        run_rsia_capture(
            &[
                "--tool",
                "claude-code",
                "--phase",
                "event",
                "--state-dir",
                &state_s,
            ],
            event_payload.as_bytes(),
            &work_ev,
        )
    })
    .await
    .unwrap();
    assert_eq!(ev_code, 0, "event phase failed: stderr={ev_stderr}");

    let end_payload = json!({
        "session_id": session_raw,
        "hook_event_name": "SessionEnd",
        "cwd": work_dir.to_str().unwrap(),
    })
    .to_string();

    let state_s2 = state_dir.to_string_lossy().into_owned();
    let tok_s = tok_file.to_string_lossy().into_owned();
    let ep = endpoint.clone();
    let work_end = work_dir.clone();
    let (end_code, _, end_stderr) = tokio::task::spawn_blocking(move || {
        run_rsia_capture(
            &[
                "--tool",
                "claude-code",
                "--phase",
                "end",
                "--endpoint",
                &ep,
                "--host-token-file",
                &tok_s,
                "--scope",
                "proj:test-mb64",
                "--no-diff",
                "--state-dir",
                &state_s2,
            ],
            end_payload.as_bytes(),
            &work_end,
        )
    })
    .await
    .unwrap();
    assert_eq!(
        end_code, 0,
        "end phase panicked or failed: stderr={end_stderr}"
    );

    let traces = trace_bodies.lock().unwrap().clone();
    assert_eq!(
        traces.len(),
        1,
        "expected /v1/host/trace submission (stderr={end_stderr})"
    );
    let trace_val: Value = serde_json::from_str(&traces[0]).unwrap();
    let excerpt = trace_val["trace"]["excerpt"].as_str().unwrap();
    assert!(
        excerpt.contains("\"content\":\"prefix \""),
        "expected malformed watermark tag stripped to prefix in excerpt: {excerpt}"
    );
    assert!(
        !excerpt.contains("<rsia_notice"),
        "malformed watermark tag must not survive in trace excerpt: {excerpt}"
    );

    let state_val: Value =
        serde_json::from_str(&fs::read_to_string(paths.capture_state()).unwrap()).unwrap();
    assert_eq!(state_val["ended"], json!(true));
    assert!(!paths.events.exists(), "events buffer must be cleaned up");
    srv.abort();
    let _ = fs::remove_dir_all(&root);
}
