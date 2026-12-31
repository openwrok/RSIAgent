//! Real-binary CLI tests for `rsia manage --expect-digest`, `--request-file -`,
//! and `--namespace` (plan2:AM-05, plan2:D-75, plan2:H2-08, plan2:RV-116, plan2:RV-128).
//!
//! All HTTP traffic stays on loopback; the client never opens a local database.

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

const TOKEN: &str = "manage-expect-digest-fixture-secret-0123456789";
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "rsia-manage-digest-{label}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(
            root.join("rsia.sqlite3"),
            b"client sentinel, never opened as a database",
        )
        .unwrap();
        Self(root)
    }

    fn contents(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        std::fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.file_name().unwrap().into(),
                    std::fs::read(path).unwrap(),
                )
            })
            .collect()
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rsia"));
        command
            .current_dir(&self.0)
            .env("RSIA_MANAGEMENT_TOKEN", TOKEN)
            .env_remove("RSIA_HTTP_TOKEN")
            .env_remove("RSIA_HOST_TOKEN")
            .env_remove("RSIA_ADMIN_TOKEN")
            .env_remove("RSIA_EVALUATOR_TOKEN");
        command
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn assert_token_hidden(output: &Output) {
    assert!(!String::from_utf8_lossy(&output.stdout).contains(TOKEN));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(TOKEN));
}

fn run_with_stdin(mut command: Command, stdin_bytes: &[u8]) -> Output {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    child.wait_with_output().unwrap()
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("apps/rsia sits two levels below workspace root")
        .to_path_buf()
}

#[derive(Debug)]
struct CapturedRequest {
    method: Method,
    path: String,
    body: Vec<u8>,
    authorized: bool,
}

async fn capture(
    State(requests): State<Arc<Mutex<Vec<CapturedRequest>>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    requests.lock().unwrap().push(CapturedRequest {
        method,
        path: uri.path().to_owned(),
        body: body.to_vec(),
        authorized: headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            == Some(format!("Bearer {TOKEN}").as_str()),
    });
    (StatusCode::OK, Json(json!({"status":"accepted"})))
}

#[tokio::test]
async fn manage_stdin_accepts_every_normative_dispatch_render_vector() {
    let scratch = Scratch::new("vectors");
    let before = scratch.contents();
    let requests = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
    let router = axum::Router::new()
        .fallback(capture)
        .with_state(requests.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let vectors_path =
        repo_root().join("docs/phase2/norms/n7-views-findings/vectors/render-digest.json");
    let vectors: Value = serde_json::from_slice(&std::fs::read(&vectors_path).unwrap()).unwrap();
    let dispatch = vectors["dispatch"].as_array().unwrap();
    assert!(!dispatch.is_empty());

    for case in dispatch {
        let id = case["id"].as_str().unwrap();
        let operation = case["operation"].as_str().unwrap();
        let digest = case["request_sha256"].as_str().unwrap();
        let stdin_bytes = decode_hex(case["stdin_hex"].as_str().unwrap());

        let mut command = scratch.command();
        command.args([
            "manage",
            operation,
            "--url",
            &url,
            "--namespace",
            "ns_a",
            "--request-file",
            "-",
            "--expect-digest",
            digest,
        ]);
        let payload_copy = stdin_bytes.clone();
        let output = tokio::task::spawn_blocking(move || run_with_stdin(command, &payload_copy))
            .await
            .unwrap();
        assert_token_hidden(&output);
        assert!(
            output.status.success(),
            "vector {id} failed: status={:?} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            json!({"status":"accepted"})
        );
        let records = requests.lock().unwrap();
        let captured = records.last().unwrap();
        assert_eq!(captured.method, Method::POST);
        assert_eq!(captured.path, format!("/v1/manage/{operation}"));
        assert_eq!(captured.body, stdin_bytes);
        assert!(captured.authorized);
    }

    assert_eq!(requests.lock().unwrap().len(), dispatch.len());
    assert_eq!(scratch.contents(), before);
    server.abort();
}

#[tokio::test]
async fn manage_expect_digest_matches_reordered_pretty_json_from_file_and_stdin() {
    let scratch = Scratch::new("reordered");
    let requests = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
    let router = axum::Router::new()
        .fallback(capture)
        .with_state(requests.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // Same semantic object as vector `ack`, with reordered keys and whitespace.
    let pretty = "{\n  \"request_key\": \"ack-1\",\n  \"note\": \"seen\",\n  \"finding_key\": \"00000000000000000000000000000000\"\n}\n";
    let expected_digest = "508372fbc288444309ad560b775beb0e255207d477633163d73c72cc6d26bfed";
    std::fs::write(scratch.0.join("ack.json"), pretty).unwrap();

    // 1. From file
    let mut cmd_file = scratch.command();
    cmd_file.args([
        "manage",
        "findings.ack",
        "--url",
        &url,
        "--request-file",
        "ack.json",
        "--expect-digest",
        expected_digest,
    ]);
    let out_file = tokio::task::spawn_blocking(move || cmd_file.output().unwrap())
        .await
        .unwrap();
    assert!(
        out_file.status.success(),
        "{}",
        String::from_utf8_lossy(&out_file.stderr)
    );

    // 2. From stdin
    let mut cmd_stdin = scratch.command();
    cmd_stdin.args([
        "manage",
        "findings.ack",
        "--url",
        &url,
        "--request-file",
        "-",
        "--expect-digest",
        expected_digest,
    ]);
    let out_stdin =
        tokio::task::spawn_blocking(move || run_with_stdin(cmd_stdin, pretty.as_bytes()))
            .await
            .unwrap();
    assert!(
        out_stdin.status.success(),
        "{}",
        String::from_utf8_lossy(&out_stdin.stderr)
    );

    assert_eq!(requests.lock().unwrap().len(), 2);
    server.abort();
}

#[test]
fn manage_expect_digest_mismatch_exits_5_before_env_credentials_and_network() {
    let scratch = Scratch::new("mismatch");
    let body = br#"{"finding_key":"00000000000000000000000000000000","note":"seen","request_key":"ack-1"}"#;
    std::fs::write(scratch.0.join("ack.json"), body).unwrap();
    let before = scratch.contents();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let wrong_digest = "0".repeat(64);

    // Test both file and stdin, across missing token, invalid token ("short"), and valid token.
    // Even with an invalid RSIA_MANAGEMENT_TOKEN ("short"), exit must be 5 (`request_digest_mismatch`),
    // never `invalid authentication environment` — proving the env var was not read before digest comparison.
    for (source, use_stdin) in [("ack.json", false), ("-", true)] {
        for token_state in [None, Some("short"), Some(TOKEN)] {
            let mut command = scratch.command();
            match token_state {
                None => {
                    command.env_remove("RSIA_MANAGEMENT_TOKEN");
                }
                Some(v) => {
                    command.env("RSIA_MANAGEMENT_TOKEN", v);
                }
            }
            command.args([
                "manage",
                "findings.ack",
                "--url",
                &url,
                "--namespace",
                "ns_a",
                "--request-file",
                source,
                "--expect-digest",
                &wrong_digest,
            ]);
            let output = if use_stdin {
                run_with_stdin(command, body)
            } else {
                command.output().unwrap()
            };
            assert_token_hidden(&output);
            assert_eq!(
                output.status.code(),
                Some(5),
                "source={source} token_state={token_state:?} stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.stdout.is_empty());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("request_digest_mismatch"),
                "missing request_digest_mismatch: {stderr}"
            );
            assert!(
                !stderr.contains("RSIA_MANAGEMENT_TOKEN"),
                "must not read env before digest check: {stderr}"
            );
            assert!(
                !stderr.contains("invalid authentication environment"),
                "must not validate env before digest check: {stderr}"
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "must not connect on digest mismatch"
            );
        }
    }
    assert_eq!(scratch.contents(), before);
}

#[test]
fn manage_rejects_invalid_json_and_duplicate_keys_before_credentials_and_network() {
    let scratch = Scratch::new("strict-json");
    let before = scratch.contents();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let digest = "a".repeat(64);

    let bad_inputs: &[(&str, &[u8])] = &[
        ("syntax_error", b"{bad"),
        ("duplicate_key", br#"{"a":1,"a":2}"#),
        ("nested_duplicate", br#"{"outer":{"k":1,"k":2}}"#),
        ("trailing_garbage", br#"{"a":1} {"b":2}"#),
        ("utf8_bom", b"\xEF\xBB\xBF{\"a\":1}"),
        ("invalid_utf8", b"{\"a\":\"\xFF\"}"),
        ("empty", b"   \n"),
    ];

    for (label, raw) in bad_inputs {
        let mut command = scratch.command();
        command.env("RSIA_MANAGEMENT_TOKEN", "short").args([
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--request-file",
            "-",
            "--expect-digest",
            &digest,
        ]);
        let output = run_with_stdin(command, raw);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{label}: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("invalid authentication environment"),
            "{label}: read env before parsing JSON: {stderr}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    assert_eq!(scratch.contents(), before);
}

#[test]
fn manage_rejects_invalid_arguments_with_exit_2_before_io_credentials_or_network() {
    let scratch = Scratch::new("bad-args");
    let before = scratch.contents();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let valid_digest = "a".repeat(64);
    let upper_digest = "A".repeat(64);

    let cases: Vec<Vec<&str>> = vec![
        // Invalid --expect-digest syntax
        vec![
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--request-file",
            "-",
            "--expect-digest",
            "short",
        ],
        vec![
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--request-file",
            "-",
            "--expect-digest",
            &upper_digest,
        ],
        vec![
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--request-file",
            "-",
            "--expect-digest",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ],
        // --expect-digest without --request-file
        vec![
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--expect-digest",
            &valid_digest,
        ],
        // --expect-digest with job.status / job.cancel
        vec![
            "manage",
            "job.status",
            "--url",
            &url,
            "--job-id",
            "j1",
            "--request-file",
            "-",
            "--expect-digest",
            &valid_digest,
        ],
        vec![
            "manage",
            "job.cancel",
            "--url",
            &url,
            "--job-id",
            "j1",
            "--request-file",
            "-",
            "--expect-digest",
            &valid_digest,
        ],
        // Invalid --namespace
        vec![
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--namespace",
            "",
            "--request-file",
            "-",
        ],
        vec![
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--namespace",
            "bad/ns",
            "--request-file",
            "-",
        ],
        vec![
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--namespace",
            "bad ns",
            "--request-file",
            "-",
        ],
        // Empty --request-file
        vec![
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--request-file",
            "",
        ],
        // Invalid --url
        vec![
            "manage",
            "findings.ack",
            "--url",
            "not-a-url",
            "--request-file",
            "-",
        ],
        vec![
            "manage",
            "findings.ack",
            "--url",
            "file:///etc/passwd",
            "--request-file",
            "-",
        ],
    ];

    for args in cases {
        let mut command = scratch.command();
        command.env("RSIA_MANAGEMENT_TOKEN", "short").args(&args);
        let output = run_with_stdin(command, b"{}");
        assert_eq!(
            output.status.code(),
            Some(2),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    assert_eq!(scratch.contents(), before);
}
