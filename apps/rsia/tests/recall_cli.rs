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

    // Valid CLI flags with absent default governance/memory-tripwire.toml fail closed with exit 0
    // and empty stdout (never transmit unredacted goal).
    let out_closed = Command::new(rsia_bin())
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
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsia recall fail-closed");
    assert_eq!(out_closed.status.code(), Some(0));
    assert!(out_closed.stdout.is_empty());
    let stderr_closed = String::from_utf8_lossy(&out_closed.stderr);
    assert!(
        stderr_closed.contains("tripwire_rules_unavailable"),
        "expected fail-closed tripwire diagnostic, got: {stderr_closed}"
    );
}
