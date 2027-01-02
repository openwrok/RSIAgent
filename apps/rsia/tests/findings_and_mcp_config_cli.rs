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

    // 4. All six additional listed tools render their documented `--part mcp` formats.
    let codex_out = rsia_cmd(&scratch)
        .args([
            "mcp-config",
            "--tool",
            "codex",
            "--part",
            "mcp",
            "--endpoint",
            "http://[::1]:7788",
            "--token-file",
            "/tmp/fake dir/fake \"agent\"\\token.txt",
            "--bank-id",
            "bank_vec",
            "--scope",
            "proj:00000000000000000000000000000000",
        ])
        .output()
        .unwrap();
    assert_eq!(
        codex_out.status.code(),
        Some(0),
        "codex stderr: {}",
        String::from_utf8_lossy(&codex_out.stderr)
    );
    assert!(codex_out.stderr.is_empty());
    let codex_stdout = String::from_utf8(codex_out.stdout).unwrap();
    assert_eq!(
        codex_stdout,
        concat!(
            "[mcp_servers.rsiagent]\n",
            "command = \"rsia\"\n",
            "args = [\n",
            "  \"mcp-bridge\",\n",
            "  \"--tool\",\n",
            "  \"codex\",\n",
            "  \"--endpoint\",\n",
            "  \"http://[::1]:7788\",\n",
            "  \"--token-file\",\n",
            "  \"/tmp/fake dir/fake \\\"agent\\\"\\\\token.txt\",\n",
            "  \"--bank-id\",\n",
            "  \"bank_vec\",\n",
            "  \"--scope\",\n",
            "  \"proj:00000000000000000000000000000000\"\n",
            "]\n",
        )
    );

    for tool in ["gemini-cli", "antigravity", "cursor", "pi"] {
        let out = rsia_cmd(&scratch)
            .args([
                "mcp-config",
                "--tool",
                tool,
                "--part",
                "mcp",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake dir/fake agent token.txt",
                "--bank-id",
                "bank_vec",
                "--scope",
                "proj:00000000000000000000000000000000",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "tool {tool} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty(), "tool {tool}");
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed.as_object().unwrap().len(), 1, "tool {tool}");
        let entry = parsed["mcpServers"]["rsiagent"].as_object().unwrap();
        assert_eq!(entry.len(), 2, "tool {tool} must omit alwaysLoad");
        assert_eq!(entry["command"], "rsia");
        assert_eq!(
            entry["args"],
            serde_json::json!([
                "mcp-bridge",
                "--tool",
                tool,
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake dir/fake agent token.txt",
                "--bank-id",
                "bank_vec",
                "--scope",
                "proj:00000000000000000000000000000000",
            ])
        );
    }

    let opencode_default = rsia_cmd(&scratch)
        .args([
            "mcp-config",
            "--tool",
            "opencode",
            "--part",
            "mcp",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/fake dir/fake agent token.txt",
        ])
        .output()
        .unwrap();
    assert_eq!(opencode_default.status.code(), Some(0));
    assert!(opencode_default.stderr.is_empty());

    let opencode_v1 = rsia_cmd(&scratch)
        .args([
            "mcp-config",
            "--tool",
            "opencode",
            "--part",
            "mcp",
            "--opencode-generation",
            "v1",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/fake dir/fake agent token.txt",
        ])
        .output()
        .unwrap();
    assert_eq!(opencode_v1.status.code(), Some(0));
    assert!(opencode_v1.stderr.is_empty());
    assert_eq!(opencode_default.stdout, opencode_v1.stdout);
    let parsed_oc_v1: Value = serde_json::from_slice(&opencode_v1.stdout).unwrap();
    assert_eq!(parsed_oc_v1["mcp"]["rsiagent"]["type"], "local");
    assert_eq!(
        parsed_oc_v1["mcp"]["rsiagent"]["command"],
        serde_json::json!([
            "rsia",
            "mcp-bridge",
            "--tool",
            "opencode",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/fake dir/fake agent token.txt",
        ])
    );

    let opencode_v2 = rsia_cmd(&scratch)
        .args([
            "mcp-config",
            "--tool",
            "opencode",
            "--part",
            "mcp",
            "--opencode-generation",
            "v2",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/fake dir/fake agent token.txt",
        ])
        .output()
        .unwrap();
    assert_eq!(opencode_v2.status.code(), Some(0));
    assert!(opencode_v2.stderr.is_empty());
    let parsed_oc_v2: Value = serde_json::from_slice(&opencode_v2.stdout).unwrap();
    assert!(parsed_oc_v2["mcp"].get("rsiagent").is_none());
    assert_eq!(parsed_oc_v2["mcp"]["servers"]["rsiagent"]["type"], "local");
    assert_eq!(
        parsed_oc_v2["mcp"]["servers"]["rsiagent"]["command"],
        parsed_oc_v1["mcp"]["rsiagent"]["command"]
    );

    assert_eq!(
        scratch.snapshot_work_dir(),
        before,
        "rsia mcp-config must never touch filesystem or open data dir"
    );
}

fn tree_sha256(root: &Path) -> String {
    fn visit(base: &Path, dir: &Path, entries: &mut Vec<String>) {
        let mut children: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        children.sort();
        for path in children {
            let rel = path.strip_prefix(base).unwrap().to_string_lossy();
            let meta = fs::symlink_metadata(&path).unwrap();
            #[cfg(unix)]
            let mode = meta.permissions().mode() & 0o777;
            #[cfg(not(unix))]
            let mode = 0u32;
            if meta.is_dir() {
                entries.push(format!("D:{rel}:{mode:o}"));
                visit(base, &path, entries);
            } else {
                let bytes = fs::read(&path).unwrap();
                entries.push(format!("F:{rel}:{mode:o}:{}", evo_core::hash(&bytes)));
            }
        }
    }
    let mut entries = Vec::new();
    visit(root, root, &mut entries);
    evo_core::hash(entries.join("\n").as_bytes())
}

#[test]
fn mt18_item1_mcp_config_leaves_controlled_home_and_cwd_tree_hash_invariant() {
    let scratch = Scratch::new("mcp-config-home-tree");
    let controlled_home = scratch.root.join("controlled-home");
    let xdg_config = controlled_home.join(".config");
    fs::create_dir_all(&xdg_config).unwrap();
    fs::write(controlled_home.join("sentinel.txt"), b"home-sentinel-v1").unwrap();
    fs::write(xdg_config.join("existing.json"), b"{\"untouched\":true}\n").unwrap();

    // Load host config path entries dynamically from `governance/host-config-paths.txt`
    // so the test exercises real host-config directory/file locations inside both
    // controlled `$HOME` and `cwd` without embedding denylisted literals in source (plan2:MT-17).
    let denylist = fs::read_to_string(repo_root().join("governance/host-config-paths.txt"))
        .expect("read host-config-paths.txt");
    let mut seeded = 0usize;
    for raw_line in denylist.lines() {
        let entry = raw_line.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        seeded += 1;
        for base in [&controlled_home, &scratch.work_dir] {
            if let Some(dir_name) = entry.strip_suffix('/') {
                let dir_path = base.join(dir_name);
                fs::create_dir_all(&dir_path).unwrap();
                fs::write(dir_path.join("settings.json"), b"{\"preserved\":true}\n").unwrap();
            } else {
                fs::write(base.join(entry), b"{\"preserved\":true}\n").unwrap();
            }
        }
    }
    assert!(
        seeded >= 8,
        "expected >= 8 entries in host-config-paths.txt"
    );

    let home_hash_before = tree_sha256(&controlled_home);
    let cwd_hash_before = tree_sha256(&scratch.work_dir);

    let cases: Vec<(Vec<&str>, i32)> = vec![
        (
            vec![
                "mcp-config",
                "--tool",
                "claude-code",
                "--part",
                "mcp",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            0,
        ),
        (
            vec![
                "mcp-config",
                "--tool",
                "codex",
                "--part",
                "mcp",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            0,
        ),
        (
            vec![
                "mcp-config",
                "--tool",
                "gemini-cli",
                "--part",
                "mcp",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            0,
        ),
        (
            vec![
                "mcp-config",
                "--tool",
                "antigravity",
                "--part",
                "mcp",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            0,
        ),
        (
            vec![
                "mcp-config",
                "--tool",
                "cursor",
                "--part",
                "mcp",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            0,
        ),
        (
            vec![
                "mcp-config",
                "--tool",
                "opencode",
                "--part",
                "mcp",
                "--opencode-generation",
                "v1",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            0,
        ),
        (
            vec![
                "mcp-config",
                "--tool",
                "opencode",
                "--part",
                "mcp",
                "--opencode-generation",
                "v2",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            0,
        ),
        (
            vec![
                "mcp-config",
                "--tool",
                "pi",
                "--part",
                "mcp",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            0,
        ),
        (
            vec![
                "mcp-config",
                "--tool",
                "generic",
                "--part",
                "mcp",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            0,
        ),
        (
            vec![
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
            ],
            1,
        ),
        (
            vec![
                "mcp-config",
                "--tool",
                "unknown-tool",
                "--part",
                "mcp",
                "--endpoint",
                "http://127.0.0.1:7788",
                "--token-file",
                "/tmp/fake-agent.token",
            ],
            2,
        ),
    ];

    for (args, expected_exit) in cases {
        let out = rsia_cmd(&scratch)
            .env("HOME", &controlled_home)
            .env("XDG_CONFIG_HOME", &xdg_config)
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert_eq!(
        tree_sha256(&controlled_home),
        home_hash_before,
        "MT-18(1): controlled $HOME tree hash must remain invariant after rsia mcp-config"
    );
    assert_eq!(
        tree_sha256(&scratch.work_dir),
        cwd_hash_before,
        "MT-18(1): cwd tree hash must remain invariant after rsia mcp-config"
    );
}

#[test]
fn mcp_config_cli_unavailable_and_reject_exit_codes_with_empty_stdout() {
    let scratch = Scratch::new("mcp-config-reject");
    let before = scratch.snapshot_work_dir();

    // Exit 1 (valid args, unavailable in v1): `--part hooks` with `--state-dir` across all listed tools.
    for (tool, extra) in [
        ("claude-code", vec![]),
        ("codex", vec![]),
        ("gemini-cli", vec![]),
        ("opencode", vec!["--opencode-generation", "v2"]),
        ("antigravity", vec![]),
        ("cursor", vec![]),
        ("pi", vec![]),
        ("generic", vec![]),
    ] {
        let mut args = vec![
            "mcp-config",
            "--tool",
            tool,
            "--part",
            "hooks",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/tmp/fake-agent.token",
            "--state-dir",
            "/tmp/fake-state",
        ];
        args.extend(extra);
        let hooks_out = rsia_cmd(&scratch).args(&args).output().unwrap();
        assert_eq!(
            hooks_out.status.code(),
            Some(1),
            "tool {tool} hooks must exit 1"
        );
        assert!(
            hooks_out.stdout.is_empty(),
            "tool {tool} hooks stdout must be empty"
        );
        assert!(
            String::from_utf8_lossy(&hooks_out.stderr).contains("hooks_not_available_before_v2"),
            "tool {tool} stderr: {}",
            String::from_utf8_lossy(&hooks_out.stderr)
        );
    }

    // Multiple scopes with write hooks (`--host-token-file` + `--part hooks`) are valid flags
    // (capture omits `--scope` and emits a stderr notice once hooks activate); while
    // `HOOKS_AVAILABLE == false`, public CLI exits 1 with `hooks_not_available_before_v2`.
    let multi_scope_hooks = rsia_cmd(&scratch)
        .args([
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
        ])
        .output()
        .unwrap();
    assert_eq!(multi_scope_hooks.status.code(), Some(1));
    assert!(multi_scope_hooks.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&multi_scope_hooks.stderr)
            .contains("hooks_not_available_before_v2")
    );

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

fn extract_fenced_blocks<'a>(section: &'a str, lang: &str) -> Vec<&'a str> {
    let opener = format!("```{lang}\n");
    let mut blocks = Vec::new();
    let mut rest = section;
    while let Some(start) = rest.find(&opener) {
        let after_open = &rest[start + opener.len()..];
        let end = after_open
            .find("\n```")
            .unwrap_or_else(|| panic!("unterminated ```{lang} fenced block"));
        blocks.push(&after_open[..end]);
        rest = &after_open[end + 4..];
    }
    blocks
}

#[derive(Debug, PartialEq, Eq)]
enum PlistValue {
    String(String),
    Integer(i64),
    Bool(bool),
    Array(Vec<PlistValue>),
    Dict(BTreeMap<String, PlistValue>),
}

struct XmlCursor<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> XmlCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn consume(&mut self, prefix: &str) -> bool {
        if self.rest().starts_with(prefix) {
            self.pos += prefix.len();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, prefix: &str) {
        assert!(
            self.consume(prefix),
            "expected {prefix:?} at {:?}",
            &self.rest()[..self.rest().len().min(40)]
        );
    }

    fn read_until(&mut self, delim: &str) -> &'a str {
        let idx = self
            .rest()
            .find(delim)
            .unwrap_or_else(|| panic!("missing {delim:?} in plist XML"));
        let out = &self.rest()[..idx];
        self.pos += idx + delim.len();
        out
    }

    fn parse_text_element(&mut self, tag: &str) -> String {
        self.skip_ws();
        self.expect(&format!("<{tag}>"));
        let text = self.read_until(&format!("</{tag}>"));
        assert!(
            !text.contains('<') && !text.contains('>'),
            "unexpected nested tag in <{tag}>: {text:?}"
        );
        text.to_owned()
    }

    fn parse_value(&mut self) -> PlistValue {
        self.skip_ws();
        if self.rest().starts_with("<string>") {
            PlistValue::String(self.parse_text_element("string"))
        } else if self.rest().starts_with("<integer>") {
            let raw = self.parse_text_element("integer");
            let n = raw
                .parse::<i64>()
                .unwrap_or_else(|e| panic!("invalid <integer> {raw:?}: {e}"));
            PlistValue::Integer(n)
        } else if self.consume("<true/>") {
            PlistValue::Bool(true)
        } else if self.consume("<false/>") {
            PlistValue::Bool(false)
        } else if self.consume("<array>") {
            let mut items = Vec::new();
            loop {
                self.skip_ws();
                if self.consume("</array>") {
                    break;
                }
                items.push(self.parse_value());
            }
            PlistValue::Array(items)
        } else if self.consume("<dict>") {
            let mut map = BTreeMap::new();
            loop {
                self.skip_ws();
                if self.consume("</dict>") {
                    break;
                }
                let key = self.parse_text_element("key");
                let val = self.parse_value();
                assert!(
                    map.insert(key.clone(), val).is_none(),
                    "duplicate plist key {key:?}"
                );
            }
            PlistValue::Dict(map)
        } else {
            panic!(
                "unexpected plist XML token at {:?}",
                &self.rest()[..self.rest().len().min(40)]
            );
        }
    }
}

fn parse_plist_xml(xml: &str) -> BTreeMap<String, PlistValue> {
    let mut cur = XmlCursor::new(xml);
    cur.skip_ws();
    cur.expect("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    cur.skip_ws();
    cur.expect("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">");
    cur.skip_ws();
    cur.expect("<plist version=\"1.0\">");
    let root = cur.parse_value();
    cur.skip_ws();
    cur.expect("</plist>");
    cur.skip_ws();
    assert!(
        cur.rest().is_empty(),
        "trailing content after </plist>: {:?}",
        cur.rest()
    );
    match root {
        PlistValue::Dict(map) => map,
        other => panic!("plist root must be <dict>, got {other:?}"),
    }
}

#[test]
fn operations_doc_scheduling_examples_parse_and_match_contract() {
    let doc = fs::read_to_string(repo_root().join("docs/operations.md")).unwrap();
    let section_start = doc
        .find("## Polling findings outside a session (`rsia findings`)")
        .expect("missing rsia findings section");
    let section = &doc[section_start..];

    // Operational guarantees (temporary unwired note removed once view.findings.list is wired).
    assert!(
        !section.contains("management_operation_not_wired"),
        "temporary unwired availability note must be removed once view.findings.list is wired"
    );
    for required in [
        "does not install scheduled tasks",
        "state_lock_failed",
        "state_lock_timeout",
        "60 seconds",
        "owned by the exact OS user",
        "`0`:",
        "`1`:",
        "`2`:",
        "`3`:",
        "User=",
    ] {
        assert!(
            section.contains(required),
            "docs/operations.md findings section missing {required:?}"
        );
    }
    assert!(
        !doc.contains("/Users/") && !doc.contains("/home/"),
        "docs/operations.md must not include private home paths"
    );
    assert!(
        !doc.contains("http://127.0.0.1:8787"),
        "docs/operations.md must not use port 8787"
    );

    // 1. cron block: exact line, port 7788, no `--token`.
    let cron_blocks = extract_fenced_blocks(section, "cron");
    assert_eq!(cron_blocks.len(), 1, "expected exactly 1 cron block");
    let cron_lines: Vec<&str> = cron_blocks[0].lines().collect();
    assert_eq!(
        cron_lines,
        vec![
            "*/15 * * * * /usr/local/bin/rsia findings --endpoint http://127.0.0.1:7788 --observer-token-file /etc/rsia/observer.token --state-file /var/lib/rsia/findings-state.json --on-new /usr/local/bin/notify-findings >/dev/null"
        ]
    );

    // 2. launchd block: parse full XML plist and compare ProgramArguments item by item.
    let xml_blocks = extract_fenced_blocks(section, "xml");
    assert_eq!(xml_blocks.len(), 1, "expected exactly 1 launchd xml block");
    let plist = parse_plist_xml(xml_blocks[0]);
    assert_eq!(
        plist.get("Label"),
        Some(&PlistValue::String("local.rsia.findings-poll".into()))
    );
    assert_eq!(plist.get("StartInterval"), Some(&PlistValue::Integer(900)));
    assert_eq!(plist.get("RunAtLoad"), Some(&PlistValue::Bool(true)));
    let expected_args: Vec<PlistValue> = [
        "/usr/local/bin/rsia",
        "findings",
        "--endpoint",
        "http://127.0.0.1:7788",
        "--observer-token-file",
        "/path/to/observer.token",
        "--state-file",
        "/path/to/findings-state.json",
        "--on-new",
        "/path/to/notify-findings.sh",
    ]
    .into_iter()
    .map(|s| PlistValue::String(s.into()))
    .collect();
    assert_eq!(
        plist.get("ProgramArguments"),
        Some(&PlistValue::Array(expected_args))
    );

    // 3. systemd service + timer blocks: compare exact lines, require User=, forbid Persistent=.
    let ini_blocks = extract_fenced_blocks(section, "ini");
    assert_eq!(
        ini_blocks.len(),
        2,
        "expected exactly 2 systemd ini blocks (service + timer)"
    );
    let service_lines: Vec<&str> = ini_blocks[0].lines().collect();
    assert_eq!(
        service_lines,
        vec![
            "[Unit]",
            "Description=Poll RSIA out-of-session findings",
            "After=network.target",
            "",
            "[Service]",
            "Type=oneshot",
            "User=rsia-observer",
            "ExecStart=/usr/local/bin/rsia findings --endpoint http://127.0.0.1:7788 --observer-token-file /etc/rsia/observer.token --state-file /var/lib/rsia/findings-state.json --on-new /usr/local/bin/notify-findings",
            "SuccessExitStatus=0 1",
        ]
    );
    let timer_lines: Vec<&str> = ini_blocks[1].lines().collect();
    assert_eq!(
        timer_lines,
        vec![
            "[Unit]",
            "Description=Run RSIA findings poll every 15 minutes",
            "",
            "[Timer]",
            "OnBootSec=2m",
            "OnUnitActiveSec=15m",
            "",
            "[Install]",
            "WantedBy=timers.target",
        ]
    );
    assert!(
        !ini_blocks[1].contains("Persistent="),
        "Persistent= has no effect without OnCalendar= and must be omitted"
    );

    // All three scheduler examples must use port 7788 and must never pass `--token`.
    for (name, block) in [
        ("cron", cron_blocks[0]),
        ("launchd", xml_blocks[0]),
        ("systemd-service", ini_blocks[0]),
    ] {
        assert!(
            block.contains("http://127.0.0.1:7788"),
            "{name} example must target port 7788"
        );
        assert!(
            !block.contains("--token"),
            "{name} example must not use --token (must use --observer-token-file)"
        );
    }
}

#[cfg(unix)]
#[test]
fn mcp_config_exits_nonzero_when_stdout_write_fails() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let scratch = Scratch::new("mcp-config-broken-stdout");
    let before = scratch.snapshot_work_dir();
    let (reader, writer) = UnixStream::pair().unwrap();
    drop(reader);
    let broken_stdout: Stdio = OwnedFd::from(writer).into();

    let child = rsia_cmd(&scratch)
        .env("RSIA_ADMIN_TOKEN", SECRET_SENTINEL)
        .args([
            "mcp-config",
            "--tool",
            "claude-code",
            "--part",
            "mcp",
            "--endpoint",
            "http://127.0.0.1:7788",
            "--token-file",
            "/path/to/agent.token",
        ])
        .stdin(Stdio::null())
        .stdout(broken_stdout)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.wait_with_output().unwrap();

    assert!(
        !out.status.success(),
        "mcp-config must exit non-zero when stdout write fails: {out:?}"
    );
    assert_eq!(out.status.code(), Some(2), "expected exit 2: {out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("stdout_write_failed"),
        "expected stdout_write_failed on stderr, got: {stderr:?}"
    );
    assert_no_secret_echo(&out);
    assert_eq!(scratch.snapshot_work_dir(), before);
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

#[test]
fn mt18_item2_cli_codex_toml_and_six_tool_mcp_vectors_match_byte_for_byte_and_toml_ast() {
    let scratch = Scratch::new("mcp-config-vectors-toml");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let vec_dir = repo_root.join("conformance-vectors/mcp-config");
    let args_doc: Value =
        serde_json::from_slice(&fs::read(vec_dir.join("args.json")).unwrap()).unwrap();
    let endpoint = args_doc["values"]["endpoint"].as_str().unwrap();
    let token_file = args_doc["values"]["token-file"].as_str().unwrap();

    let vector_cases: &[(&str, &[&str])] = &[
        ("claude-code.mcp.json", &["--tool", "claude-code"]),
        ("codex.mcp.toml", &["--tool", "codex"]),
        ("gemini-cli.mcp.json", &["--tool", "gemini-cli"]),
        ("antigravity.mcp.json", &["--tool", "antigravity"]),
        ("cursor.mcp.json", &["--tool", "cursor"]),
        ("opencode.mcp.json", &["--tool", "opencode"]),
        (
            "opencode.v2.mcp.json",
            &["--tool", "opencode", "--opencode-generation", "v2"],
        ),
        ("pi.mcp.json", &["--tool", "pi"]),
    ];

    for (file_name, tool_flags) in vector_cases {
        let mut cli_args = vec!["mcp-config"];
        cli_args.extend_from_slice(tool_flags);
        cli_args.extend_from_slice(&[
            "--part",
            "mcp",
            "--endpoint",
            endpoint,
            "--token-file",
            token_file,
        ]);
        let out = rsia_cmd(&scratch).args(&cli_args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{file_name} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty(), "{file_name} unexpected stderr");
        let expected_bytes = fs::read(vec_dir.join(file_name)).unwrap();
        assert_eq!(
            out.stdout, expected_bytes,
            "rsia mcp-config CLI stdout must match conformance-vectors/mcp-config/{file_name} byte-for-byte"
        );
    }

    // Parse codex CLI output with the real `toml` crate and compare full TOML table structure.
    let codex_out = rsia_cmd(&scratch)
        .args([
            "mcp-config",
            "--tool",
            "codex",
            "--part",
            "mcp",
            "--endpoint",
            endpoint,
            "--token-file",
            token_file,
        ])
        .output()
        .unwrap();
    assert_eq!(codex_out.status.code(), Some(0));
    let parsed: toml::Value = toml::from_str(std::str::from_utf8(&codex_out.stdout).unwrap())
        .expect("MT-18(2): codex CLI stdout must parse via real TOML parser");

    let mut expected_server = toml::map::Map::new();
    expected_server.insert("command".into(), toml::Value::String("rsia".into()));
    expected_server.insert(
        "args".into(),
        toml::Value::Array(
            [
                "mcp-bridge",
                "--tool",
                "codex",
                "--endpoint",
                endpoint,
                "--token-file",
                token_file,
            ]
            .into_iter()
            .map(|s| toml::Value::String(s.into()))
            .collect(),
        ),
    );
    let mut expected_servers = toml::map::Map::new();
    expected_servers.insert("rsiagent".into(), toml::Value::Table(expected_server));
    let mut expected_root = toml::map::Map::new();
    expected_root.insert("mcp_servers".into(), toml::Value::Table(expected_servers));
    assert_eq!(parsed, toml::Value::Table(expected_root));
}

#[test]
fn p2_8_item2_host_adapter_conformance_runner_verifies_real_rsia_samples_and_six_counterexamples() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let runner_script = repo_root.join("scripts/run_host_adapter_conformance.py");
    let manifests_dir = repo_root.join("conformance-vectors/host-adapter/manifests");
    let ce_dir = repo_root.join("crates/evo-bridge/tests/fixtures/host-adapters/counterexamples");
    let rsia_bin = Path::new(env!("CARGO_BIN_EXE_rsia"));
    let python = std::env::var("PYTHON").unwrap_or_else(|_| "python3".to_owned());

    // 1. Both executable sample manifests must pass and match expected-results.json.
    let expected_doc: Value =
        serde_json::from_slice(&fs::read(manifests_dir.join("expected-results.json")).unwrap())
            .unwrap();
    for entry in expected_doc["results"].as_array().unwrap() {
        let manifest_name = entry["manifest"].as_str().unwrap();
        let out = Command::new(&python)
            .arg(&runner_script)
            .arg("--manifest")
            .arg(manifests_dir.join(manifest_name))
            .arg("--rsia-bin")
            .arg(rsia_bin)
            .current_dir(repo_root)
            .output()
            .expect("invoke scripts/run_host_adapter_conformance.py");
        assert_eq!(
            out.status.code(),
            Some(0),
            "sample {manifest_name} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["passed"], Value::Bool(true), "{report}");
        assert_eq!(
            report["server_mode"],
            Value::String("stand_in_mock".to_owned()),
            "{report}"
        );
        assert_eq!(
            report["eligible_for_adapter_registration"],
            Value::Bool(false),
            "{report}"
        );
        assert_eq!(report["vectors"], entry["vectors"], "{manifest_name}");
    }

    // 2. All 6 counterexample manifests must exit 1 and fail exclusively on their target vector.
    let ce_cases: &[(&str, &str, bool)] = &[
        (
            "manifest-ce-01-bridge-handshake.json",
            "host-adapter-01-bridge-handshake",
            true,
        ),
        (
            "manifest-ce-02-tampered-watermark.json",
            "host-adapter-02-memory-recall",
            false,
        ),
        (
            "manifest-ce-03-drop-capture.json",
            "host-adapter-03-trace-ingest",
            false,
        ),
        (
            "manifest-ce-03b-fake-committed.json",
            "host-adapter-03-trace-ingest",
            false,
        ),
        (
            "manifest-ce-04-unreachable-exit1.json",
            "host-adapter-04-serve-unreachable",
            false,
        ),
        (
            "manifest-ce-04b-unreachable-stdout.json",
            "host-adapter-04-serve-unreachable",
            false,
        ),
        (
            "manifest-ce-05-accepts-unknown-key.json",
            "host-adapter-05-invalid-input",
            false,
        ),
        (
            "manifest-ce-06-exits-2.json",
            "host-adapter-06-never-exit-2",
            false,
        ),
    ];
    for (manifest_name, target_vector, use_bad_rsia) in ce_cases {
        let mut cmd = Command::new(&python);
        cmd.arg(&runner_script)
            .arg("--manifest")
            .arg(ce_dir.join(manifest_name))
            .current_dir(repo_root);
        if *use_bad_rsia {
            cmd.arg("--rsia-bin")
                .arg(ce_dir.join("ce-01-bad-rsia-bin"))
                .env("RSIA_REAL_BINARY", rsia_bin);
        } else {
            cmd.arg("--rsia-bin").arg(rsia_bin);
        }
        let out = cmd
            .output()
            .expect("invoke conformance runner on counterexample");
        assert_eq!(
            out.status.code(),
            Some(1),
            "counterexample {manifest_name} must exit 1: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["passed"], Value::Bool(false), "{report}");
        assert_eq!(
            report["server_mode"],
            Value::String("stand_in_mock".to_owned()),
            "{report}"
        );
        assert_eq!(
            report["eligible_for_adapter_registration"],
            Value::Bool(false),
            "{report}"
        );
        let vectors = report["vectors"].as_object().unwrap();
        assert_eq!(
            vectors.get(*target_vector).and_then(Value::as_str),
            Some("fail"),
            "counterexample {manifest_name} must fail {target_vector}: {report}"
        );
        for (vid, outcome) in vectors {
            if vid != target_vector {
                assert_eq!(
                    outcome.as_str(),
                    Some("pass"),
                    "counterexample {manifest_name} unexpectedly failed {vid}: {report}"
                );
            }
        }
    }
}
