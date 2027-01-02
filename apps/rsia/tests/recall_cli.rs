//! Real-process CLI tests for `rsia recall` verifying pre-`Cli::try_parse()`
//! `argv[1]` dispatch never returns exit code 2 (plan2:D-106, plan2:RV-88) and
//! compiled-in tripwire rules redact secrets regardless of working-directory
//! files (plan2:AM-11, plan2:AM-24, plan2:D-64).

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
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

fn rsia_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rsia"))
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
fn recall_cli_dispatches_before_clap_and_never_exits_with_code_2() {
    let secret = "recall-argv-secret-must-not-echo-0123456789";

    for args in [
        vec!["recall"],
        vec!["recall", "--unknown-flag"],
        vec![
            "recall",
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
            "recall",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--tool",
            "unknown-tool",
            "--part",
            "all",
            "--state-dir",
            "/tmp/s",
        ],
        vec![
            "recall",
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
            secret,
        ],
    ] {
        let out = Command::new(rsia_bin())
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .expect("spawn rsia recall");
        assert_eq!(
            out.status.code(),
            Some(1),
            "rsia recall must return exit 1 (never 2) for {args:?}, got {:?}",
            out.status.code()
        );
        assert!(
            out.stdout.is_empty(),
            "failed recall must keep stdout empty"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(secret),
            "recall echoed rejected token value"
        );
    }

    // Invalid generic stdin must return exit 1 (never 2) with empty stdout
    // (plan2:D-121, plan2:RV-72).
    {
        let mut child_bad = Command::new(rsia_bin())
            .current_dir(std::env::temp_dir())
            .args([
                "recall",
                "--endpoint",
                "http://127.0.0.1:1",
                "--token-file",
                "/tmp/nonexistent-recall-tok",
                "--tool",
                "generic",
                "--part",
                "all",
                "--state-dir",
                "/tmp/nonexistent-recall-state",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rsia recall invalid generic");
        child_bad
            .stdin
            .take()
            .unwrap()
            .write_all(br#"{"schema":"rsia.hook_input.v1","unexpected_key":1}"#)
            .unwrap();
        let out_bad = child_bad.wait_with_output().unwrap();
        assert_eq!(out_bad.status.code(), Some(1));
        assert!(out_bad.stdout.is_empty());
        let stderr_bad = String::from_utf8_lossy(&out_bad.stderr);
        let parsed: serde_json::Value = serde_json::from_str(stderr_bad.trim())
            .unwrap_or_else(|e| panic!("expected JSON stderr, got {stderr_bad:?}: {e}"));
        assert_eq!(parsed["status"], "failed");
    }
}

#[tokio::test]
async fn recall_cli_binary_uses_compiled_tripwire_in_empty_and_malicious_cwds() {
    let seen_prepare: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sp = seen_prepare.clone();

    let app = Router::new()
        .route(
            "/v2/health",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "caller": {"role": "agent", "ingress": "mcp_bridge"},
                        "memory_banks": [
                            {"bank_id": "bank_1", "bank_epoch_id": "epoch_1", "state": "active"}
                        ]
                    })),
                )
            }),
        )
        .route(
            "/v1/tools/prepare",
            post(move |body: Bytes| {
                let sp = sp.clone();
                async move {
                    sp.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&body).into_owned());
                    (
                        StatusCode::OK,
                        Json(json!({
                            "run": {"id": "run-recall-cli-1"},
                            "skills": [{"id": "s1", "content": "delivered skill"}],
                            "notices": [],
                            "memory_context": null
                        })),
                    )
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
        "rsia-recall-tripwire-test-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    let tok_file = root.join("agent.tok");
    write_mode_0600(&tok_file, b"recall-cli-test-token-0123456789\n");
    let (gh, stripe, aws) = runtime_secret_bundle();
    let prompt = format!("debug auth with {gh} and {stripe} and {aws}");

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
        let hook_input = json!({
            "session_id": format!("recall-cli-sess-{idx}"),
            "hook_event_name": "UserPromptSubmit",
            "prompt": prompt,
            "cwd": cwd.to_string_lossy(),
        })
        .to_string();

        let bin = rsia_bin();
        let ep = endpoint.clone();
        let tok_s = tok_file.to_string_lossy().into_owned();
        let state_s = state_dir.to_string_lossy().into_owned();
        let cwd_run = cwd.clone();
        let out = tokio::task::spawn_blocking(move || {
            let mut child = Command::new(&bin)
                .current_dir(&cwd_run)
                .args([
                    "recall",
                    "--endpoint",
                    &ep,
                    "--token-file",
                    &tok_s,
                    "--tool",
                    "claude-code",
                    "--part",
                    "all",
                    "--scope",
                    "proj:test-recall",
                    "--state-dir",
                    &state_s,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn rsia recall");
            child
                .stdin
                .take()
                .unwrap()
                .write_all(hook_input.as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        })
        .await
        .unwrap();

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label}: expected exit 0, stderr={stderr}"
        );
        assert!(
            !stderr.contains("tripwire_rules_unavailable"),
            "{label}: compiled tripwire must never fail closed as unavailable: stderr={stderr}"
        );
        assert!(
            stdout.contains("delivered skill"),
            "{label}: recall must succeed and deliver skills in {label}: stdout={stdout:?} stderr={stderr:?}"
        );

        let sent_list = seen_prepare.lock().unwrap().clone();
        assert_eq!(
            sent_list.len(),
            idx + 1,
            "{label}: expected prepare POST to reach server (stderr={stderr})"
        );
        let sent = &sent_list[idx];
        assert!(!sent.contains(&gh), "{label}: github token leaked: {sent}");
        assert!(
            !sent.contains(&stripe),
            "{label}: stripe key leaked: {sent}"
        );
        assert!(!sent.contains(&aws), "{label}: aws key leaked: {sent}");
        let parsed: Value = serde_json::from_str(sent).unwrap();
        let goal = parsed["goal"].as_str().unwrap();
        assert!(
            goal.contains("[REDACTED:github_token]"),
            "{label}: missing github_token redaction in goal: {goal}"
        );
        assert!(
            goal.contains("[REDACTED:stripe_key]"),
            "{label}: missing stripe_key redaction in goal: {goal}"
        );
        assert!(
            goal.contains("[REDACTED:aws_access_key]"),
            "{label}: missing aws_access_key redaction in goal: {goal}"
        );
    }

    srv.abort();
    let _ = fs::remove_dir_all(&root);
}
