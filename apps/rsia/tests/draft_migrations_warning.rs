//! `rsia serve` prints `{"warning":"draft_migrations_not_frozen"}` to stderr
//! while `evo_storage::PLAN2_MIGRATIONS_FROZEN` is `false` (plan2:D-103).
#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;
use tokio::time::{Duration, timeout};

const ADMIN_TOKEN: &str = "draft-warning-admin-fixture-0123456789";
const EXPECTED_WARNING_LINE: &str = r#"{"warning":"draft_migrations_not_frozen"}"#;

#[tokio::test]
async fn serve_stderr_matches_plan2_migrations_frozen_flag() {
    let root = std::env::temp_dir().join(format!(
        "rsia-draft-warning-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let database = root.join("serve.sqlite3");

    let mut serve = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .current_dir(&root)
        .env_clear()
        .env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN)
        .args([
            "serve",
            "--namespace",
            "draft-warn",
            "--actor",
            "agent",
            "--bind",
            "127.0.0.1:0",
            "--data",
        ])
        .arg(&database)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut stdout = serve.stdout.take().unwrap();
    let mut stderr_lines = BufReader::new(serve.stderr.take().unwrap()).lines();
    let mut collected = Vec::new();
    timeout(Duration::from_secs(30), async {
        loop {
            let line = stderr_lines
                .next_line()
                .await
                .unwrap()
                .expect("rsia serve exited before reaching its listening point");
            let ready = line.starts_with("rsia http listening on ");
            collected.push(line);
            if ready {
                break;
            }
        }
    })
    .await
    .unwrap();

    serve.kill().await.unwrap();
    serve.wait().await.unwrap();
    let mut stdout_bytes = Vec::new();
    stdout.read_to_end(&mut stdout_bytes).await.unwrap();
    fs::remove_dir_all(&root).unwrap();

    assert!(
        stdout_bytes.is_empty(),
        "draft migration warning must go to stderr, not stdout: {:?}",
        String::from_utf8_lossy(&stdout_bytes)
    );

    let warning_lines: Vec<&str> = collected
        .iter()
        .map(String::as_str)
        .filter(|line| line.contains("draft_migrations_not_frozen"))
        .collect();

    if evo_storage::PLAN2_MIGRATIONS_FROZEN {
        assert!(
            warning_lines.is_empty(),
            "frozen migrations must not emit draft warning on stderr: {collected:?}"
        );
    } else {
        assert_eq!(
            warning_lines,
            vec![EXPECTED_WARNING_LINE],
            "unfrozen draft migrations must emit the exact JSON warning line once on stderr: {collected:?}"
        );
        let parsed: serde_json::Value = serde_json::from_str(warning_lines[0]).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({"warning": "draft_migrations_not_frozen"})
        );
    }
}
