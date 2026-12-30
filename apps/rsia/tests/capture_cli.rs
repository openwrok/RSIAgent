//! Subprocess CLI checks verifying `rsia capture` dispatches before clap so
//! invalid arguments and non-loopback endpoints exit with code 1 (NEVER 2),
//! leave buffer files untouched, and fail closed with exit 0 when
//! `governance/memory-tripwire.toml` is absent (plan2:AM-24, plan2:D-121).

use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

fn run_rsia_capture(
    args: &[&str],
    stdin_bytes: &[u8],
    cwd: &std::path::Path,
) -> (i32, String, String) {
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

#[test]
fn capture_cli_dispatches_before_clap_never_exits_2_and_fails_closed_without_tripwire() {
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
    // even when `governance/memory-tripwire.toml` is absent (plan2:D-121, plan2:RV-72).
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
    let parsed: serde_json::Value = serde_json::from_str(stderr.trim())
        .unwrap_or_else(|e| panic!("expected JSON stderr, got {stderr:?}: {e}"));
    assert_eq!(parsed["status"], "failed");

    // Valid args with missing `governance/memory-tripwire.toml` -> fail closed with exit 0!
    let (code, stdout, stderr) = run_rsia_capture(
        &[
            "--tool",
            "claude-code",
            "--phase",
            "event",
            "--state-dir",
            state_dir.to_str().unwrap(),
        ],
        b"{}",
        &work,
    );
    assert_eq!(
        code, 0,
        "missing tripwire rules must fail closed with exit 0; stderr={stderr}"
    );
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("tripwire_rules_unavailable"),
        "stderr={stderr}"
    );

    let _ = fs::remove_dir_all(&work);
}
