//! Real-process CLI tests for `rsia recall` verifying pre-`Cli::try_parse()`
//! `argv[1]` dispatch never returns exit code 2 (plan2:D-106, plan2:RV-88).

use std::path::PathBuf;
use std::process::{Command, Stdio};

fn rsia_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rsia"))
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

    // Invalid generic stdin must return exit 1 (never 2) with empty stdout even when
    // `governance/memory-tripwire.toml` is absent (plan2:D-121, plan2:RV-72).
    {
        use std::io::Write;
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

    // Valid generic input with absent default governance/memory-tripwire.toml fails closed with exit 0
    // and empty stdout (never transmit unredacted goal).
    let valid_hook_input = format!(
        r#"{{"schema":"rsia.hook_input.v1","session_id":"cli-test-s1","prompt":"check tripwire","event":"user_prompt","cwd":{:?},"host_model":null,"host_version":null}}"#,
        std::env::temp_dir().to_string_lossy()
    );
    let mut child_closed = Command::new(rsia_bin())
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
        .expect("spawn rsia recall fail-closed");
    {
        use std::io::Write;
        child_closed
            .stdin
            .take()
            .unwrap()
            .write_all(valid_hook_input.as_bytes())
            .unwrap();
    }
    let out_closed = child_closed.wait_with_output().unwrap();
    assert_eq!(out_closed.status.code(), Some(0));
    assert!(out_closed.stdout.is_empty());
    let stderr_closed = String::from_utf8_lossy(&out_closed.stderr);
    assert!(
        stderr_closed.contains("tripwire_rules_unavailable"),
        "expected fail-closed tripwire diagnostic, got: {stderr_closed}"
    );
}
