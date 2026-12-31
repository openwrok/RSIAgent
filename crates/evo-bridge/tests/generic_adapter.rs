//! Conformance and contract tests for `--tool generic`,
//! `rsia.host_adapter_manifest.v1`, `rsia.hook_input.v1`, `rsia.hook_event.v1`,
//! generic stderr status lines, watermark verification, and all six vectors in
//! `conformance-vectors/host-adapter/` (plan2:AM-55, plan2:D-96, plan2:D-106,
//! plan2:D-115, plan2:D-121, plan2:RV-72, plan2:RV-77, plan2:A2-28).

#[allow(dead_code)]
mod support;

use evo_bridge::bridge::{
    BridgeConfig, BridgeServer, ExpectedHealthIdentity, serve_bridge_strict, startup_check,
};
use evo_bridge::capture::{
    CaptureCliOptions, CaptureRuntimeConfig, TripwireSet, derive_ingest_id, run_capture,
};
use evo_bridge::generic::{
    CONFORMANCE_VECTOR_IDS, CaptureStatus, GenericContractError, HOST_ADAPTER_MANIFEST_SCHEMA,
    RecallStatus, VectorApplicability, evaluate_manifest_applicability, materialize_vector_stdin,
    parse_capture_status_line, parse_generic_hook_event, parse_generic_hook_input,
    parse_host_adapter_manifest, parse_last_stderr_capture_status, parse_last_stderr_recall_status,
    parse_recall_status_line, verify_memory_recall_watermark,
};
use evo_bridge::mcp_config::{Part, Request, Tool, render as render_mcp_config};
use evo_bridge::recall::{RecallPart, RecallRequestOptions, run_recall};
use evo_bridge::scope::derive_session_id;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use support::mock_serve::{MockConfig, RunningMock};
use support::schema_check::repo_root;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const AGENT_TOKEN: &str = "tok_generic_agent_secret_0123456789abcde";
const HOST_TOKEN: &str = "tok_generic_host_secret_0123456789abcdef";
const ADMIN_TOKEN: &str = "tok_generic_admin_secret_0123456789abcde";

fn vectors_dir() -> PathBuf {
    repo_root().join("conformance-vectors/host-adapter")
}

fn read_json_file(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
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

fn empty_tripwire() -> TripwireSet {
    TripwireSet::from_rules(Vec::new())
}

fn locate_rsia_bin() -> PathBuf {
    if let Some(exe) = std::env::var_os("CARGO_BIN_EXE_rsia") {
        let p = PathBuf::from(exe);
        if p.is_file() {
            return p;
        }
    }
    let target_dir = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) if !dir.is_empty() => {
            let p = PathBuf::from(dir);
            if p.is_relative() {
                repo_root().join(p)
            } else {
                p
            }
        }
        _ => repo_root().join("target"),
    };
    let bin = target_dir.join("debug").join("rsia");
    assert!(
        bin.is_file(),
        "rsia binary missing at {}; run `cargo build --locked -p rsia --bin rsia` first",
        bin.display()
    );
    bin
}

#[test]
fn sample_manifests_match_expected_results_and_invalid_manifests_are_rejected() {
    let expected_doc = read_json_file(&vectors_dir().join("manifests/expected-results.json"));
    let results = expected_doc["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);

    for entry in results {
        let filename = entry["manifest"].as_str().unwrap();
        let raw = fs::read(vectors_dir().join("manifests").join(filename)).unwrap();
        let manifest = parse_host_adapter_manifest(&raw).expect(filename);
        assert_eq!(manifest.schema, HOST_ADAPTER_MANIFEST_SCHEMA);

        let evaluated = evaluate_manifest_applicability(&manifest);
        assert_eq!(evaluated.len(), CONFORMANCE_VECTOR_IDS.len());
        let expected_vectors = entry["vectors"].as_object().unwrap();
        for (vec_id, expected_outcome) in expected_vectors {
            let actual = evaluated.get(vec_id.as_str()).expect(vec_id);
            let expected_app = match expected_outcome.as_str().unwrap() {
                "pass" => VectorApplicability::Applicable,
                "not_applicable" => VectorApplicability::NotApplicable,
                other => panic!("unexpected expected-results value: {other}"),
            };
            assert_eq!(*actual, expected_app, "{filename}:{vec_id}");
        }
    }

    // Counterexamples: extra key, missing capture_command key, wrong schema, duplicate key,
    // empty recall_command, empty capture_command array, >64 B adapter_name, invalid UTF-8, >64 KiB.
    let bad_manifests: Vec<(&str, Vec<u8>)> = vec![
        (
            "extra_key",
            json!({
                "schema": HOST_ADAPTER_MANIFEST_SCHEMA,
                "adapter_name": "ok-adapter",
                "recall_command": ["a"],
                "capture_command": null,
                "mcp_client": false,
                "extra": 1
            })
            .to_string()
            .into_bytes(),
        ),
        (
            "missing_capture_command_key",
            json!({
                "schema": HOST_ADAPTER_MANIFEST_SCHEMA,
                "adapter_name": "ok-adapter",
                "recall_command": ["a"],
                "mcp_client": false
            })
            .to_string()
            .into_bytes(),
        ),
        (
            "wrong_schema",
            json!({
                "schema": "rsia.host_adapter_manifest.v99",
                "adapter_name": "ok-adapter",
                "recall_command": ["a"],
                "capture_command": null,
                "mcp_client": false
            })
            .to_string()
            .into_bytes(),
        ),
        (
            "duplicate_key",
            br#"{"schema":"rsia.host_adapter_manifest.v1","adapter_name":"a","adapter_name":"b","recall_command":["x"],"capture_command":null,"mcp_client":false}"#.to_vec(),
        ),
        (
            "empty_recall_command",
            json!({
                "schema": HOST_ADAPTER_MANIFEST_SCHEMA,
                "adapter_name": "ok-adapter",
                "recall_command": [],
                "capture_command": null,
                "mcp_client": false
            })
            .to_string()
            .into_bytes(),
        ),
        (
            "empty_capture_command",
            json!({
                "schema": HOST_ADAPTER_MANIFEST_SCHEMA,
                "adapter_name": "ok-adapter",
                "recall_command": ["a"],
                "capture_command": [],
                "mcp_client": false
            })
            .to_string()
            .into_bytes(),
        ),
        (
            "empty_adapter_name",
            json!({
                "schema": HOST_ADAPTER_MANIFEST_SCHEMA,
                "adapter_name": "",
                "recall_command": ["a"],
                "capture_command": null,
                "mcp_client": false
            })
            .to_string()
            .into_bytes(),
        ),
        (
            "adapter_name_65_bytes",
            json!({
                "schema": HOST_ADAPTER_MANIFEST_SCHEMA,
                "adapter_name": "a".repeat(65),
                "recall_command": ["a"],
                "capture_command": null,
                "mcp_client": false
            })
            .to_string()
            .into_bytes(),
        ),
        ("invalid_utf8", vec![0xff, 0xfe, b'{', b'}']),
        ("oversized_manifest", vec![b' '; 65 * 1024]),
    ];

    for (name, bytes) in bad_manifests {
        let err = parse_host_adapter_manifest(&bytes).expect_err(&format!(
            "manifest counterexample `{name}` must be rejected"
        ));
        if name == "duplicate_key" {
            assert_eq!(err, GenericContractError::DuplicateJsonKey("manifest"));
        }
    }

    // Status-line schema checks (strict keys, missing error_class rejected, extra key rejected,
    // and error_class constrained to 1..=64 ASCII [a-z0-9_] when present).
    let r = parse_recall_status_line(r#"{"status":"delivered","error_class":null}"#).unwrap();
    assert_eq!(r.status, RecallStatus::Delivered);
    assert_eq!(r.error_class, None);
    let r_err =
        parse_recall_status_line(r#"{"status":"failed","error_class":"serve_unreachable_503"}"#)
            .unwrap();
    assert_eq!(r_err.status, RecallStatus::Failed);
    assert_eq!(r_err.error_class.as_deref(), Some("serve_unreachable_503"));
    let max_ec = "a".repeat(64);
    assert!(
        parse_recall_status_line(&json!({"status": "failed", "error_class": max_ec}).to_string())
            .is_ok()
    );
    assert!(parse_recall_status_line(r#"{"status":"delivered"}"#).is_err());
    assert!(
        parse_recall_status_line(r#"{"status":"delivered","error_class":null,"x":1}"#).is_err()
    );
    assert!(parse_recall_status_line(r#"{"status":"unknown","error_class":null}"#).is_err());

    let c = parse_capture_status_line(r#"{"status":"committed","error_class":null}"#).unwrap();
    assert_eq!(c.status, CaptureStatus::Committed);
    assert_eq!(c.error_class, None);
    let c_err =
        parse_capture_status_line(r#"{"status":"failed","error_class":"invalid_input_v1"}"#)
            .unwrap();
    assert_eq!(c_err.status, CaptureStatus::Failed);
    assert_eq!(c_err.error_class.as_deref(), Some("invalid_input_v1"));
    assert!(
        parse_capture_status_line(&json!({"status": "failed", "error_class": max_ec}).to_string())
            .is_ok()
    );
    assert!(parse_capture_status_line(r#"{"status":"committed"}"#).is_err());
    assert!(
        parse_capture_status_line(r#"{"status":"committed","error_class":null,"x":1}"#).is_err()
    );
    assert!(parse_capture_status_line(r#"{"status":"bogus","error_class":null}"#).is_err());

    let bad_error_classes = [
        ("empty", String::new()),
        ("too_long_65", "a".repeat(65)),
        ("newline", "bad\nclass".to_string()),
        ("nul_byte", "bad\0class".to_string()),
        ("ansi_escape", "\x1b[31mred\x1b[0m".to_string()),
        ("uppercase", "InvalidInput".to_string()),
        ("hyphen", "bad-class".to_string()),
        ("space", "bad class".to_string()),
        ("non_ascii", "err_\u{00e9}".to_string()),
    ];
    for (label, bad_ec) in &bad_error_classes {
        let recall_line = json!({"status": "failed", "error_class": bad_ec}).to_string();
        assert_eq!(
            parse_recall_status_line(&recall_line),
            Err(GenericContractError::InvalidStatusLine),
            "recall status line must reject bad error_class `{label}`"
        );
        let capture_line = json!({"status": "failed", "error_class": bad_ec}).to_string();
        assert_eq!(
            parse_capture_status_line(&capture_line),
            Err(GenericContractError::InvalidStatusLine),
            "capture status line must reject bad error_class `{label}`"
        );
    }

    // Last-line extraction ignores earlier diagnostic stderr lines and parses only the final line.
    let multi = "diagnostic note\n{\"status\":\"counted\",\"error_class\":null}\n";
    assert_eq!(
        parse_last_stderr_recall_status(multi).unwrap().status,
        RecallStatus::Counted
    );
    assert!(
        parse_last_stderr_recall_status(
            "{\"status\":\"counted\",\"error_class\":null}\ntrailing-garbage\n"
        )
        .is_err()
    );

    // Watermark parser counterexamples: multibyte UTF-8 at byte offset 64 must return Err
    // (never panic on non-char-boundary slicing).
    let multibyte_all = format!(
        "<rsia_memory_context watermark=\"rsia-derived:{}\">body</rsia_memory_context>",
        "\u{4e2d}".repeat(25)
    );
    assert_eq!(
        verify_memory_recall_watermark(&multibyte_all),
        Err(GenericContractError::InvalidWatermarkDigestFormat)
    );
    let multibyte_boundary = format!(
        "<rsia_memory_context watermark=\"rsia-derived:{}\u{4e2d}\">body</rsia_memory_context>",
        "a".repeat(63)
    );
    assert_eq!(
        verify_memory_recall_watermark(&multibyte_boundary),
        Err(GenericContractError::InvalidWatermarkDigestFormat)
    );
}

#[tokio::test]
async fn all_six_host_adapter_conformance_vectors_pass_with_counterexamples() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let workspace = fs::canonicalize(&workspace).unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let agent_tok_file = dir.path().join("agent.tok");
    let host_tok_file = dir.path().join("host.tok");
    write_mode_0600(&agent_tok_file, AGENT_TOKEN.as_bytes());
    write_mode_0600(&host_tok_file, HOST_TOKEN.as_bytes());

    let mock_cfg =
        MockConfig::multi_identity_bridge("default", AGENT_TOKEN, HOST_TOKEN, ADMIN_TOKEN);
    let expected_identity = ExpectedHealthIdentity {
        version: mock_cfg.version.clone(),
        git_sha: mock_cfg.git_sha.clone(),
        schema_digests: mock_cfg.schema_digests.clone(),
    };
    let mock = RunningMock::spawn(mock_cfg).await;
    let endpoint = mock.base_url.clone();

    // --- Vector 01: Bridge handshake & mcp-config --tool generic --part mcp ---
    let v01 = read_json_file(&vectors_dir().join("01-bridge-handshake.json"));
    let cfg_out = render_mcp_config(&Request {
        tool: Tool::Generic,
        part: Part::Mcp,
        endpoint: endpoint.clone(),
        token_file: agent_tok_file.to_string_lossy().into_owned(),
        host_token_file: None,
        state_dir: None,
        opencode_generation: None,
        bank_id: None,
        scopes: Vec::new(),
    })
    .unwrap();
    assert!(cfg_out.ends_with('\n') && !cfg_out.ends_with("\n\n"));
    assert_eq!(cfg_out.lines().count(), 1);
    let argv: Vec<String> = serde_json::from_str(cfg_out.trim_end_matches('\n')).unwrap();
    assert_eq!(
        argv,
        vec![
            "rsia".to_string(),
            "mcp-bridge".to_string(),
            "--tool".to_string(),
            "generic".to_string(),
            "--endpoint".to_string(),
            endpoint.clone(),
            "--token-file".to_string(),
            agent_tok_file.to_string_lossy().into_owned(),
        ]
    );

    let bridge_cfg = BridgeConfig {
        tool: Some(argv[3].clone()),
        endpoint: argv[5].clone(),
        token_file: PathBuf::from(&argv[7]),
        bank_id: None,
        scopes: Vec::new(),
    };
    let verified = startup_check(&bridge_cfg, &expected_identity)
        .await
        .unwrap();
    let server = BridgeServer::new(verified).unwrap();
    let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
    let (server_read, server_write) = tokio::io::split(server_stream);
    let handle = tokio::spawn(async move {
        serve_bridge_strict(server, server_read, server_write)
            .await
            .map_err(|e| e.to_string())
    });
    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut reader = BufReader::new(client_read);
    for frame in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"conformance","version":"1.0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    ] {
        client_write.write_all(frame.as_bytes()).await.unwrap();
        client_write.write_all(b"\n").await.unwrap();
    }
    client_write.flush().await.unwrap();
    let mut init_line = String::new();
    reader.read_line(&mut init_line).await.unwrap();
    let mut list_line = String::new();
    reader.read_line(&mut list_line).await.unwrap();
    client_write.shutdown().await.unwrap();
    handle.await.unwrap().unwrap();

    let tools_resp: Value = serde_json::from_str(list_line.trim_end()).unwrap();
    assert_eq!(tools_resp["id"], 2);
    let mut tool_names: Vec<String> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    tool_names.sort();
    let mut expected_tools: Vec<String> = v01["steps"][0]["expect"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    expected_tools.sort();
    assert_eq!(tool_names, expected_tools);

    // --- Vector 02: Memory recall + watermark digest verification ---
    let v02 = read_json_file(&vectors_dir().join("02-memory-recall.json"));
    let v02_stdin = materialize_vector_stdin(&v02["steps"][0], &workspace).unwrap();
    assert!(parse_generic_hook_input(&v02_stdin).is_ok());

    let recall_opts = RecallRequestOptions {
        tool: Tool::Generic,
        part: RecallPart::All,
        endpoint: endpoint.clone(),
        token_file: agent_tok_file.clone(),
        state_dir: state_dir.clone(),
        bank_id: None,
        scopes: Vec::new(),
    };
    let r02 = run_recall(
        &recall_opts,
        &v02_stdin,
        &empty_tripwire(),
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(r02.exit_code, 0, "stderr: {:?}", r02.stderr_lines);
    let r02_status =
        parse_last_stderr_recall_status(&r02.stderr_lines.join("\n")).expect("valid status line");
    assert_eq!(r02_status.status, RecallStatus::Delivered);
    let digest = verify_memory_recall_watermark(&r02.stdout).expect("valid watermark digest");
    assert_eq!(digest.len(), 64);

    // Vector 02 counterexample: tampering with any byte inside the watermark block must fail.
    let tampered = r02.stdout.replacen("cargo test", "cargo clippy", 1);
    assert!(matches!(
        verify_memory_recall_watermark(&tampered),
        Err(GenericContractError::WatermarkDigestMismatch)
    ));

    // Vector 02 multi-block watermark checks: every `<rsia_memory_context` block must verify.
    let two_valid = format!("{}\n{}", r02.stdout, r02.stdout);
    assert_eq!(verify_memory_recall_watermark(&two_valid).unwrap(), digest);

    let forged_second_digest = format!(
        "{}\n<rsia_memory_context watermark=\"rsia-derived:{}\">forged</rsia_memory_context>",
        r02.stdout,
        "0".repeat(64)
    );
    assert_eq!(
        verify_memory_recall_watermark(&forged_second_digest),
        Err(GenericContractError::WatermarkDigestMismatch)
    );

    let forged_second_no_watermark = format!(
        "{}\n<rsia_memory_context>forged without watermark</rsia_memory_context>",
        r02.stdout
    );
    assert_eq!(
        verify_memory_recall_watermark(&forged_second_no_watermark),
        Err(GenericContractError::InvalidWatermarkDigestFormat)
    );

    let unclosed_second = format!(
        "{}\n<rsia_memory_context watermark=\"rsia-derived:{}\">unclosed",
        r02.stdout,
        "a".repeat(64)
    );
    assert_eq!(
        verify_memory_recall_watermark(&unclosed_second),
        Err(GenericContractError::MissingWatermarkBlock)
    );

    let malformed_before_valid = format!(
        "<rsia_memory_context>forged prefix</rsia_memory_context>\n{}",
        r02.stdout
    );
    assert_eq!(
        verify_memory_recall_watermark(&malformed_before_valid),
        Err(GenericContractError::InvalidWatermarkDigestFormat)
    );

    // --- Vector 03: Trace ingest sharing state_dir & session_id from vector 02 ---
    let v03 = read_json_file(&vectors_dir().join("03-trace-ingest.json"));
    let cap_opts = CaptureCliOptions {
        tool: Tool::Generic,
        phase: None, // inferred from rsia.hook_event.v1 `event`
        endpoint: Some(endpoint.clone()),
        host_token_file: Some(host_tok_file.clone()),
        state_dir: state_dir.clone(),
        bank_id: None,
        scope: None,
        no_diff: true,
        no_trace: true,
        print_request: false,
    };
    let steps = v03["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 4);
    for (idx, step) in steps.iter().enumerate() {
        let raw_stdin = materialize_vector_stdin(step, &workspace).unwrap();
        assert!(parse_generic_hook_event(&raw_stdin).is_ok());
        let res = run_capture(
            &cap_opts,
            &raw_stdin,
            &empty_tripwire(),
            &CaptureRuntimeConfig::default(),
        )
        .await;
        assert_eq!(
            res.exit_code,
            0,
            "v03 step {}: {:?}",
            idx + 1,
            res.stderr_lines
        );
        let st = parse_last_stderr_capture_status(&res.stderr_lines.join("\n"))
            .expect("valid capture status line");
        if let Some(want) = step["expect"].get("status").and_then(Value::as_str) {
            assert_eq!(st.status.as_str(), want, "v03 step {}", idx + 1);
        }
    }
    let derived_sid = derive_session_id(Tool::Generic, "conformance-session-a").unwrap();
    let expected_ingest_id = derive_ingest_id(derived_sid.as_str(), 1);
    assert!(
        mock.has_ingest(
            "bank_11111111111111111111111111111111",
            "bep_22222222222222222222222222222222",
            &expected_ingest_id,
        ),
        "vector 03 must ingest memory batch {expected_ingest_id}"
    );

    // Vector 03 counterexample: tool_result without payload must be rejected with exit 1.
    let bad_tool_result = json!({
        "schema": "rsia.hook_event.v1",
        "session_id": "conformance-session-a",
        "event": "tool_result",
        "cwd": workspace.to_string_lossy()
    })
    .to_string();
    let bad_cap = run_capture(
        &cap_opts,
        bad_tool_result.as_bytes(),
        &empty_tripwire(),
        &CaptureRuntimeConfig::default(),
    )
    .await;
    assert_eq!(bad_cap.exit_code, 1);
    assert!(bad_cap.stdout.is_empty());

    // --- Vector 04: Serve unreachable -> exit 0, empty stdout, status == failed ---
    drop(mock);
    let v04 = read_json_file(&vectors_dir().join("04-serve-unreachable.json"));
    let v04_stdin = materialize_vector_stdin(&v04["steps"][0], &workspace).unwrap();
    let closed_opts = RecallRequestOptions {
        endpoint: "http://127.0.0.1:1".into(),
        ..recall_opts.clone()
    };
    let r04 = run_recall(
        &closed_opts,
        &v04_stdin,
        &empty_tripwire(),
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(r04.exit_code, 0);
    assert!(r04.stdout.is_empty());
    let r04_status =
        parse_last_stderr_recall_status(&r04.stderr_lines.join("\n")).expect("valid status line");
    assert_eq!(r04_status.status, RecallStatus::Failed);

    // --- Vector 05: Invalid input (unknown_key, missing_key) -> exit 1, empty stdout ---
    let v05 = read_json_file(&vectors_dir().join("05-invalid-input.json"));
    for step in v05["steps"].as_array().unwrap() {
        let cmd_kind = step["command"].as_str().unwrap();
        let raw_stdin = materialize_vector_stdin(step, &workspace).unwrap();
        if cmd_kind == "recall_command" {
            let res = run_recall(
                &closed_opts,
                &raw_stdin,
                &empty_tripwire(),
                Duration::from_secs(2),
            )
            .await;
            assert_eq!(res.exit_code, 1, "v05 step {:?}", step["step"]);
            assert!(res.stdout.is_empty());
            let st = parse_last_stderr_recall_status(&res.stderr_lines.join("\n")).unwrap();
            assert_eq!(st.status, RecallStatus::Failed);
        } else {
            let res = run_capture(
                &cap_opts,
                &raw_stdin,
                &empty_tripwire(),
                &CaptureRuntimeConfig::default(),
            )
            .await;
            assert_eq!(res.exit_code, 1, "v05 step {:?}", step["step"]);
            assert!(res.stdout.is_empty());
            let st = parse_last_stderr_capture_status(&res.stderr_lines.join("\n")).unwrap();
            assert_eq!(st.status, CaptureStatus::Failed);
        }
    }

    // --- Vector 06: over 1 MiB, non-UTF-8, unknown event -> exit 1 (NEVER 2) ---
    let v06 = read_json_file(&vectors_dir().join("06-never-exit-2.json"));
    let rsia_bin = locate_rsia_bin();
    for step in v06["steps"].as_array().unwrap() {
        let cmd_kind = step["command"].as_str().unwrap();
        let raw_stdin = materialize_vector_stdin(step, &workspace).unwrap();
        if step["invalid_reason"] == "over_1_mib" {
            assert_eq!(raw_stdin.len(), 1_048_577);
        }
        // Check library layer directly.
        if cmd_kind == "recall_command" {
            let res = run_recall(
                &closed_opts,
                &raw_stdin,
                &empty_tripwire(),
                Duration::from_secs(2),
            )
            .await;
            assert_eq!(res.exit_code, 1, "v06 lib step {:?}", step["step"]);
            assert!(res.stdout.is_empty());
            let st = parse_last_stderr_recall_status(&res.stderr_lines.join("\n")).unwrap();
            assert_eq!(st.status, RecallStatus::Failed);
        } else {
            let res = run_capture(
                &cap_opts,
                &raw_stdin,
                &empty_tripwire(),
                &CaptureRuntimeConfig::default(),
            )
            .await;
            assert_eq!(res.exit_code, 1, "v06 lib step {:?}", step["step"]);
            assert!(res.stdout.is_empty());
            let st = parse_last_stderr_capture_status(&res.stderr_lines.join("\n")).unwrap();
            assert_eq!(st.status, CaptureStatus::Failed);
        }

        // Also check REAL `rsia` CLI binary (must return 1, NEVER 2, and print JSON status on last stderr line).
        let mut child = if cmd_kind == "recall_command" {
            Command::new(&rsia_bin)
                .args([
                    "recall",
                    "--tool",
                    "generic",
                    "--part",
                    "all",
                    "--endpoint",
                    "http://127.0.0.1:1",
                    "--token-file",
                    agent_tok_file.to_str().unwrap(),
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        } else {
            Command::new(&rsia_bin)
                .args([
                    "capture",
                    "--tool",
                    "generic",
                    "--endpoint",
                    "http://127.0.0.1:1",
                    "--host-token-file",
                    host_tok_file.to_str().unwrap(),
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        };
        {
            let mut stdin = child.stdin.take().unwrap();
            let _ = stdin.write_all(&raw_stdin);
        }
        let out = child.wait_with_output().unwrap();
        let code = out.status.code().unwrap();
        assert_eq!(
            code,
            1,
            "real rsia binary v06 step {:?} exited {code}, stderr={}",
            step["step"],
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        let stderr_text = String::from_utf8_lossy(&out.stderr);
        if cmd_kind == "recall_command" {
            let st = parse_last_stderr_recall_status(&stderr_text).unwrap();
            assert_eq!(st.status, RecallStatus::Failed);
        } else {
            let st = parse_last_stderr_capture_status(&stderr_text).unwrap();
            assert_eq!(st.status, CaptureStatus::Failed);
        }
    }
}
