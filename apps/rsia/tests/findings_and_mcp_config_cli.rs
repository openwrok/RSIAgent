//! Real-binary CLI checks for `rsia findings`, `rsia mcp-config`, and the
//! `docs/operations.md` scheduling examples (plan2:H3-05, plan2:AM-56,
//! plan2:MT-16, plan2:MT-18, plan2:D-106, plan2:D-115, plan2:D-121).

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SECRET_SENTINEL: &str = "rsia-cli-secret-must-never-echo-0123456789abcdef";
const OBSERVER_TOKEN: &str = "observer-token-fixture-0123456789abcdef0123456789";

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

struct Scratch {
    root: PathBuf,
    work_dir: PathBuf,
}

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rsia-findings-mcp-cli-{label}-{}-{nonce}-{seq}",
            std::process::id()
        ));
        let work_dir = root.join("workdir");
        fs::create_dir_all(&work_dir).unwrap();
        // Plant both a corrupt sentinel DB and a restore receipt: neither
        // `rsia findings` nor `rsia mcp-config` may call `mount_gate`,
        // `bootstrap`, or `Store::open`, nor create `.rsia.lock`.
        fs::write(
            work_dir.join("rsia.sqlite3"),
            b"sentinel not sqlite; must remain untouched",
        )
        .unwrap();
        fs::write(work_dir.join("restore-receipt.json"), b"{}").unwrap();
        Self { root, work_dir }
    }

    fn snapshot_work_dir(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut out = BTreeMap::new();
        for entry in fs::read_dir(&self.work_dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            assert!(!path.is_dir(), "unexpected subdirectory created: {path:?}");
            out.insert(
                path.strip_prefix(&self.work_dir).unwrap().to_path_buf(),
                fs::read(&path).unwrap(),
            );
        }
        out
    }

    fn write_observer_token(&self) -> PathBuf {
        let path = self.root.join("observer.token");
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&path).unwrap();
        file.write_all(OBSERVER_TOKEN.as_bytes()).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn rsia_cmd(scratch: &Scratch) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.current_dir(&scratch.work_dir).stdin(Stdio::null());
    for key in [
        "RSIA_HTTP_TOKEN",
        "RSIA_HOST_TOKEN",
        "RSIA_ADMIN_TOKEN",
        "RSIA_EVALUATOR_TOKEN",
        "RSIA_MANAGEMENT_TOKEN",
        "RSIA_AGENT_IDENTITIES_FILE",
    ] {
        cmd.env_remove(key);
    }
    cmd
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn assert_no_secret_echo(output: &Output) {
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    for secret in [SECRET_SENTINEL, OBSERVER_TOKEN] {
        assert!(!out.contains(secret), "secret leaked to stdout: {out}");
        assert!(!err.contains(secret), "secret leaked to stderr: {err}");
    }
}

/// Spawns a single-request loopback HTTP server returning `body_json` on
/// `POST /v1/manage/view.findings.list`, recording every request line.
fn spawn_mock_findings_server(
    responses: Vec<String>,
) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_paths = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_paths);
    let handle = thread::spawn(move || {
        listener.set_nonblocking(false).unwrap();
        for body in responses {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header_text = String::from_utf8_lossy(&buf[..pos]);
                    let content_len = header_text
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + content_len {
                        break;
                    }
                }
            }
            let req_text = String::from_utf8_lossy(&buf);
            let first_line = req_text.lines().next().unwrap_or("").to_owned();
            seen_clone.lock().unwrap().push(first_line);

            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
            let _ = stream.flush();
        }
    });
    (
        format!("http://127.0.0.1:{}", addr.port()),
        seen_paths,
        handle,
    )
}

fn envelope_json(items_json: &str) -> String {
    format!(
        r#"{{"items":{items_json},"next_cursor":null,"as_of_ms":1700000000000,"truncated_kinds":[]}}"#
    )
}

#[test]
fn findings_cli_exit_codes_stdout_state_file_and_on_new_without_opening_data_dir() {
    let scratch = Scratch::new("findings-e2e");
    let before = scratch.snapshot_work_dir();
    let token_file = scratch.write_observer_token();

    let warn_item = r#"[{"finding_key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kind":"budget_low","severity":"warn","acked":false,"summary":"budget warn"}]"#;
    let critical_item = r#"[{"finding_key":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","kind":"budget_low","severity":"critical","acked":false,"summary":"budget crit"}]"#;

    let (endpoint, seen_paths, server) = spawn_mock_findings_server(vec![
        envelope_json("[]"),
        envelope_json(warn_item),
        envelope_json(warn_item),
        envelope_json(critical_item),
        envelope_json(warn_item),
        envelope_json(warn_item),
    ]);

    // 1. Empty items -> exit 0, stdout is `[]`.
    let out0 = rsia_cmd(&scratch)
        .args([
            "findings",
            "--endpoint",
            &endpoint,
            "--observer-token-file",
            token_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out0.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out0.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&out0.stdout).unwrap(),
        serde_json::json!([])
    );
    assert_no_secret_echo(&out0);

    // 2. Unacked warn -> exit 1, stdout contains the item.
    let out1 = rsia_cmd(&scratch)
        .args([
            "findings",
            "--endpoint",
            &endpoint,
            "--observer-token-file",
            token_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out1.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 1);
    assert_eq!(parsed[0]["finding_key"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_no_secret_echo(&out1);

    // 3. `--severity critical` with only warn -> exit 0.
    let out_crit_skip = rsia_cmd(&scratch)
        .args([
            "findings",
            "--endpoint",
            &endpoint,
            "--observer-token-file",
            token_file.to_str().unwrap(),
            "--severity",
            "critical",
        ])
        .output()
        .unwrap();
    assert_eq!(out_crit_skip.status.code(), Some(0));

    // 4. `--severity critical` with unacked critical -> exit 1.
    let out_crit_hit = rsia_cmd(&scratch)
        .args([
            "findings",
            "--endpoint",
            &endpoint,
            "--observer-token-file",
            token_file.to_str().unwrap(),
            "--severity",
            "critical",
        ])
        .output()
        .unwrap();
    assert_eq!(out_crit_hit.status.code(), Some(1));

    // 5 & 6. `--state-file` + `--on-new`: runs once on first sight, skips on second.
    let state_file = scratch.root.join("findings-state.json");
    let marker_file = scratch.root.join("on-new-count.log");
    let on_new_cmd = format!("cat >> '{}'", marker_file.display());
    for expected_lines in [1usize, 1usize] {
        let out = rsia_cmd(&scratch)
            .args([
                "findings",
                "--endpoint",
                &endpoint,
                "--observer-token-file",
                token_file.to_str().unwrap(),
                "--state-file",
                state_file.to_str().unwrap(),
                "--on-new",
                &on_new_cmd,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let marker = fs::read_to_string(&marker_file).unwrap();
        assert_eq!(marker.lines().count(), expected_lines);
    }
    #[cfg(unix)]
    {
        let mode = fs::metadata(&state_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state file must be 0600");
    }

    server.join().unwrap();
    let paths = seen_paths.lock().unwrap();
    assert_eq!(paths.len(), 6);
    for line in paths.iter() {
        assert!(
            line.starts_with("POST /v1/manage/view.findings.list HTTP/1.1"),
            "unexpected HTTP request line: {line}"
        );
    }
    assert_eq!(
        scratch.snapshot_work_dir(),
        before,
        "rsia findings must never open data dir or create .rsia.lock"
    );
}

#[test]
fn findings_cli_unreachable_and_reject_cases() {
    let scratch = Scratch::new("findings-reject");
    let before = scratch.snapshot_work_dir();
    let token_file = scratch.write_observer_token();

    // Unreachable loopback port -> exit 3.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_port = probe.local_addr().unwrap().port();
    drop(probe);
    let unreachable = rsia_cmd(&scratch)
        .args([
            "findings",
            "--endpoint",
            &format!("http://127.0.0.1:{unused_port}"),
            "--observer-token-file",
            token_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(unreachable.status.code(), Some(3));
    assert!(unreachable.stdout.is_empty());

    // Invalid invocations -> exit 2, empty stdout, no secret echo.
    let bad_invocations: Vec<Vec<String>> = vec![
        // Missing --endpoint (strictly required per plan2:H3-05 / cli.json).
        vec![
            "findings".into(),
            "--observer-token-file".into(),
            token_file.to_str().unwrap().into(),
        ],
        // Missing --observer-token-file.
        vec![
            "findings".into(),
            "--endpoint".into(),
            "http://127.0.0.1:7788".into(),
        ],
        // Non-loopback endpoint.
        vec![
            "findings".into(),
            "--endpoint".into(),
            "https://127.0.0.1:7788".into(),
            "--observer-token-file".into(),
            token_file.to_str().unwrap().into(),
        ],
        // Invalid --severity value.
        vec![
            "findings".into(),
            "--endpoint".into(),
            "http://127.0.0.1:7788".into(),
            "--observer-token-file".into(),
            token_file.to_str().unwrap().into(),
            "--severity".into(),
            "info".into(),
        ],
        // Empty --endpoint.
        vec![
            "findings".into(),
            "--endpoint".into(),
            "".into(),
            "--observer-token-file".into(),
            token_file.to_str().unwrap().into(),
        ],
        // Empty --observer-token-file.
        vec![
            "findings".into(),
            "--endpoint".into(),
            "http://127.0.0.1:7788".into(),
            "--observer-token-file".into(),
            "".into(),
        ],
        // Empty --state-file.
        vec![
            "findings".into(),
            "--endpoint".into(),
            "http://127.0.0.1:7788".into(),
            "--observer-token-file".into(),
            token_file.to_str().unwrap().into(),
            "--state-file".into(),
            "".into(),
        ],
        // Whitespace-only --on-new.
        vec![
            "findings".into(),
            "--endpoint".into(),
            "http://127.0.0.1:7788".into(),
            "--observer-token-file".into(),
            token_file.to_str().unwrap().into(),
            "--on-new".into(),
            "   ".into(),
        ],
        // Forbidden credential flag must never echo secret.
        vec![
            "findings".into(),
            "--endpoint".into(),
            "http://127.0.0.1:7788".into(),
            "--observer-token-file".into(),
            token_file.to_str().unwrap().into(),
            "--auth-token".into(),
            SECRET_SENTINEL.into(),
        ],
    ];
    for args in bad_invocations {
        let out = rsia_cmd(&scratch).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
        assert!(out.stdout.is_empty(), "expected empty stdout for {args:?}");
        assert!(
            !out.stderr.is_empty(),
            "expected stderr diagnostic for {args:?}"
        );
        assert_no_secret_echo(&out);
    }

    assert_eq!(scratch.snapshot_work_dir(), before);
}

#[test]
fn mcp_config_cli_matches_claude_code_and_generic_conformance_vectors_byte_for_byte() {
    let scratch = Scratch::new("mcp-config-vectors");
    let before = scratch.snapshot_work_dir();
    let root = repo_root();

    // 1. Claude Code `--part mcp` vector: byte-for-byte identical (including exact single LF).
    let args_json: Value = serde_json::from_str(
        &fs::read_to_string(root.join("conformance-vectors/mcp-config/args.json")).unwrap(),
    )
    .unwrap();
    let expected_claude =
        fs::read(root.join("conformance-vectors/mcp-config/claude-code.mcp.json")).unwrap();
    let out = rsia_cmd(&scratch)
        .args([
            "mcp-config",
            "--tool",
            "claude-code",
            "--part",
            "mcp",
            "--endpoint",
            args_json["values"]["endpoint"].as_str().unwrap(),
            "--token-file",
            args_json["values"]["token-file"].as_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    assert_eq!(
        out.stdout, expected_claude,
        "claude-code.mcp.json stdout must match conformance vector byte-for-byte"
    );

    // 2. Generic `--part mcp` vectors (all 4 packaged cases).
    let generic_vectors: Value = serde_json::from_str(
        &fs::read_to_string(
            root.join("docs/phase2/norms/n8-client-local-formats/vectors/mcp-config-generic.json"),
        )
        .unwrap(),
    )
    .unwrap();
    for case in generic_vectors["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let inputs = &case["inputs"];
        let mut args = vec![
            "mcp-config".to_owned(),
            "--tool".to_owned(),
            "generic".to_owned(),
            "--part".to_owned(),
            "mcp".to_owned(),
            "--endpoint".to_owned(),
            inputs["endpoint"].as_str().unwrap().to_owned(),
            "--token-file".to_owned(),
            inputs["token_file"].as_str().unwrap().to_owned(),
        ];
        if let Some(bank_id) = inputs.get("bank_id").and_then(Value::as_str) {
            args.push("--bank-id".to_owned());
            args.push(bank_id.to_owned());
        }
        for scope in inputs["scope"].as_array().unwrap() {
            args.push("--scope".to_owned());
            args.push(scope.as_str().unwrap().to_owned());
        }
        let out = rsia_cmd(&scratch).args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "case {name}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty(), "case {name}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            case["stdout"].as_str().unwrap(),
            "case {name} exact stdout"
        );
    }

    // 3. IPv6 loopback + multiple `--scope` passthrough.
    let ipv6_out = rsia_cmd(&scratch)
        .args([
            "mcp-config",
            "--tool",
            "generic",
            "--part",
            "mcp",
            "--endpoint",
            "http://[::1]:7788",
            "--token-file",
            "/nonexistent/path/never/opened.token",
            "--scope",
            "proj:00000000000000000000000000000000",
            "--scope",
            "team:alpha",
        ])
        .output()
        .unwrap();
    assert_eq!(ipv6_out.status.code(), Some(0));
    let parsed: Vec<String> = serde_json::from_slice(&ipv6_out.stdout).unwrap();
    assert_eq!(
        parsed,
        vec![
            "rsia",
            "mcp-bridge",
            "--tool",
            "generic",
            "--endpoint",
            "http://[::1]:7788",
            "--token-file",
            "/nonexistent/path/never/opened.token",
            "--scope",
            "proj:00000000000000000000000000000000",
            "--scope",
            "team:alpha",
        ]
    );

    assert_eq!(
        scratch.snapshot_work_dir(),
        before,
        "rsia mcp-config must never touch filesystem or open data dir"
    );
}

#[test]
fn mcp_config_cli_unavailable_and_reject_exit_codes_with_empty_stdout() {
    let scratch = Scratch::new("mcp-config-reject");
    let before = scratch.snapshot_work_dir();

    // Exit 1 (valid args, unavailable in v1): `--part hooks` with `--state-dir`.
    let hooks_out = rsia_cmd(&scratch)
        .args([
            "mcp-config",
            "--tool",
            "claude-code",
            "--part",
            "hooks",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/fake-agent.token",
            "--state-dir",
            "/tmp/fake-state",
        ])
        .output()
        .unwrap();
    assert_eq!(hooks_out.status.code(), Some(1));
    assert!(hooks_out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&hooks_out.stderr).contains("hooks_not_available_before_v2"),
        "stderr: {}",
        String::from_utf8_lossy(&hooks_out.stderr)
    );

    // Exit 1: listed tools whose MCP format is not yet available (including valid `--opencode-generation`).
    for (tool, extra) in [
        ("codex", vec![]),
        ("gemini-cli", vec![]),
        ("opencode", vec!["--opencode-generation", "v2"]),
        ("antigravity", vec![]),
        ("cursor", vec![]),
        ("pi", vec![]),
    ] {
        let mut args = vec![
            "mcp-config",
            "--tool",
            tool,
            "--part",
            "mcp",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/fake-agent.token",
        ];
        args.extend(extra);
        let out = rsia_cmd(&scratch).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "tool {tool} must exit 1");
        assert!(out.stdout.is_empty(), "tool {tool} stdout must be empty");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("mcp_format_not_available"),
            "tool {tool} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Exit 2 (invalid flags / endpoints / combinations), stdout always empty.
    let exit2_cases: Vec<Vec<&str>> = vec![
        // Unknown tool.
        vec![
            "mcp-config",
            "--tool",
            "unknown-editor",
            "--part",
            "mcp",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
        ],
        // Invalid part.
        vec![
            "mcp-config",
            "--tool",
            "generic",
            "--part",
            "other",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
        ],
        // `--part hooks` missing `--state-dir` must exit 2 (BEFORE hooks_not_available_before_v2).
        vec![
            "mcp-config",
            "--tool",
            "claude-code",
            "--part",
            "hooks",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
        ],
        // Non-loopback endpoints (`localhost`, `https`, non-loopback IP).
        vec![
            "mcp-config",
            "--tool",
            "generic",
            "--part",
            "mcp",
            "--endpoint",
            "http://localhost:7788",
            "--token-file",
            "/tmp/t",
        ],
        vec![
            "mcp-config",
            "--tool",
            "generic",
            "--part",
            "mcp",
            "--endpoint",
            "https://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
        ],
        vec![
            "mcp-config",
            "--tool",
            "claude-code",
            "--part",
            "hooks",
            "--endpoint",
            "http://192.0.2.10:7788",
            "--token-file",
            "/tmp/t",
            "--state-dir",
            "/tmp/s",
        ],
        // `--opencode-generation` on non-opencode tool.
        vec![
            "mcp-config",
            "--tool",
            "claude-code",
            "--part",
            "mcp",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--opencode-generation",
            "v1",
        ],
        // Invalid `--opencode-generation`.
        vec![
            "mcp-config",
            "--tool",
            "opencode",
            "--part",
            "mcp",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--opencode-generation",
            "v3",
        ],
        // Multiple scopes with write hooks (`--host-token-file` + `--part hooks`) must exit 2 before exit 1.
        vec![
            "mcp-config",
            "--tool",
            "claude-code",
            "--part",
            "hooks",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--host-token-file",
            "/tmp/h",
            "--state-dir",
            "/tmp/s",
            "--scope",
            "team:a",
            "--scope",
            "team:b",
        ],
        // Reserved `sess:` scope prefix.
        vec![
            "mcp-config",
            "--tool",
            "generic",
            "--part",
            "mcp",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--scope",
            "sess:abc",
        ],
        // More than 8 scopes.
        vec![
            "mcp-config",
            "--tool",
            "generic",
            "--part",
            "mcp",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--scope",
            "team:s1",
            "--scope",
            "team:s2",
            "--scope",
            "team:s3",
            "--scope",
            "team:s4",
            "--scope",
            "team:s5",
            "--scope",
            "team:s6",
            "--scope",
            "team:s7",
            "--scope",
            "team:s8",
            "--scope",
            "team:s9",
        ],
        // Credential flag rejected without echo.
        vec![
            "mcp-config",
            "--tool",
            "generic",
            "--part",
            "mcp",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/t",
            "--auth-token",
            SECRET_SENTINEL,
        ],
    ];
    for args in exit2_cases {
        let out = rsia_cmd(&scratch).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
        assert!(out.stdout.is_empty(), "expected empty stdout for {args:?}");
        assert!(!out.stderr.is_empty(), "expected stderr for {args:?}");
        assert_no_secret_echo(&out);
    }

    assert_eq!(scratch.snapshot_work_dir(), before);
}

#[test]
fn operations_doc_includes_cron_launchd_and_systemd_findings_examples_without_private_paths() {
    let doc = fs::read_to_string(repo_root().join("docs/operations.md")).unwrap();
    assert!(
        doc.contains("rsia findings"),
        "missing rsia findings section"
    );
    assert!(doc.contains("### cron"), "missing cron example");
    assert!(doc.contains("### launchd"), "missing launchd example");
    assert!(doc.contains("### systemd"), "missing systemd example");
    assert!(
        doc.contains("http://127.0.0.1:7788"),
        "examples must use default port 7788"
    );
    assert!(
        !doc.contains("http://127.0.0.1:8787"),
        "examples must not use port 8787"
    );
    assert!(
        doc.contains("does not install scheduled tasks"),
        "must explicitly state RSIA does not install scheduled tasks"
    );
    assert!(
        !doc.contains("/Users/") && !doc.contains("/home/"),
        "docs/operations.md must not include private home paths"
    );
}

#[test]
fn findings_and_mcp_config_help_exit_zero_and_never_echo_env_secrets() {
    let scratch = Scratch::new("help-check");
    let before = scratch.snapshot_work_dir();
    for sub in ["findings", "mcp-config"] {
        let out = rsia_cmd(&scratch)
            .env("RSIA_ADMIN_TOKEN", SECRET_SENTINEL)
            .env("RSIA_MANAGEMENT_TOKEN", SECRET_SENTINEL)
            .args([sub, "--help"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{sub} --help failed");
        assert!(!out.stdout.is_empty(), "{sub} --help produced empty stdout");
        assert_no_secret_echo(&out);
    }
    assert_eq!(scratch.snapshot_work_dir(), before);
}
