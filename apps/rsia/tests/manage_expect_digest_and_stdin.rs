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

struct Scratch {
    root: PathBuf,
    namespace: String,
}

impl Scratch {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rsia-manage-digest-{label}-{}-{nanos}-{seq}",
            std::process::id(),
        ));
        let namespace = format!("test-ns-{label}-{}-{nanos}-{seq}", std::process::id());
        std::fs::create_dir(&root).unwrap();
        std::fs::write(
            root.join("rsia.sqlite3"),
            b"client sentinel, never opened as a database",
        )
        .unwrap();
        Self { root, namespace }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn namespace(&self) -> &str {
        &self.namespace
    }

    fn contents(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        std::fs::read_dir(&self.root)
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
            .current_dir(&self.root)
            .env("RSIA_MANAGEMENT_TOKEN", TOKEN)
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("RSIA_HTTP_TOKEN")
            .env_remove("RSIA_HOST_TOKEN")
            .env_remove("RSIA_ADMIN_TOKEN")
            .env_remove("RSIA_EVALUATOR_TOKEN");
        command
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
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
    if let Err(err) = child.stdin.take().unwrap().write_all(stdin_bytes) {
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::BrokenPipe,
            "unexpected stdin write error: {err}"
        );
    }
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
            scratch.namespace(),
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
    std::fs::write(scratch.path().join("ack.json"), pretty).unwrap();

    // 1. From file
    let mut cmd_file = scratch.command();
    cmd_file.args([
        "manage",
        "findings.ack",
        "--url",
        &url,
        "--namespace",
        scratch.namespace(),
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
        "--namespace",
        scratch.namespace(),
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
    std::fs::write(scratch.path().join("ack.json"), body).unwrap();
    let before = scratch.contents();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let wrong_digest = "0".repeat(64);

    // Test both file and stdin, across missing token, invalid token ("short"), and valid token.
    // Even with an invalid RSIA_MANAGEMENT_TOKEN ("short"), exit must be 5 (`request_digest_mismatch`),
    // never `invalid authentication environment` -- proving the env var was not read before digest comparison.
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
                scratch.namespace(),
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
            "--namespace",
            scratch.namespace(),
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
        if *label == "utf8_bom" {
            assert!(
                stderr.contains("UTF-8 BOM is not allowed"),
                "{label}: expected explicit UTF-8 BOM error: {stderr}"
            );
        }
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
        vec![
            "manage",
            "findings.ack",
            "--url",
            "http://user:pass@127.0.0.1:7788",
            "--request-file",
            "-",
        ],
        vec![
            "manage",
            "findings.ack",
            "--url",
            "http://user@127.0.0.1:7788",
            "--request-file",
            "-",
        ],
        vec![
            "manage",
            "findings.ack",
            "--url",
            "http://:pass@127.0.0.1:7788",
            "--request-file",
            "-",
        ],
        // job.status / job.cancel missing --job-id must exit 2 before reading credentials
        vec![
            "manage",
            "job.status",
            "--url",
            &url,
            "--namespace",
            scratch.namespace(),
        ],
        vec![
            "manage",
            "job.cancel",
            "--url",
            &url,
            "--namespace",
            scratch.namespace(),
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
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("RSIA_MANAGEMENT_TOKEN"),
            "args={args:?} touched credentials: {stderr}"
        );
        assert!(
            !stderr.contains("invalid authentication environment"),
            "args={args:?} validated env before arg check: {stderr}"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    assert_eq!(scratch.contents(), before);
}

#[cfg(unix)]
#[tokio::test]
async fn manage_ignores_fake_keychain_helpers_in_path() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = Scratch::new("path-poison");
    let requests = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
    let router = axum::Router::new()
        .fallback(capture)
        .with_state(requests.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let fake_bin = scratch.path().join("fake-bin");
    std::fs::create_dir(&fake_bin).unwrap();
    let marker = scratch.path().join("poison-triggered.txt");
    for helper in ["secret-tool", "security"] {
        let script = fake_bin.join(helper);
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s:%s\\n' '{helper}' \"$RSIA_MANAGEMENT_TOKEN\" >> '{}'\nprintf 'hijacked-token-0123456789abcdef\\n'\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let poisoned_path = std::env::join_paths(
        std::iter::once(fake_bin.clone()).chain(std::env::split_paths(&orig_path)),
    )
    .unwrap();

    let body = br#"{"finding_key":"00000000000000000000000000000000","note":"seen","request_key":"ack-1"}"#;
    let digest = "508372fbc288444309ad560b775beb0e255207d477633163d73c72cc6d26bfed";
    let mut command = scratch.command();
    command
        .env("PATH", &poisoned_path)
        // Exercise Linux lookup path without talking to any real session bus.
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/nonexistent-rsia-test-bus",
        )
        .args([
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--namespace",
            scratch.namespace(),
            "--request-file",
            "-",
            "--expect-digest",
            digest,
        ]);

    let output = tokio::task::spawn_blocking(move || run_with_stdin(command, body))
        .await
        .unwrap();
    assert!(
        !marker.exists(),
        "PATH-poisoned keychain helper was executed: {:?}",
        std::fs::read_to_string(&marker)
    );
    assert_token_hidden(&output);
    assert!(
        output.status.success(),
        "expected env fallback to succeed without running PATH fake: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert!(requests.lock().unwrap()[0].authorized);
    server.abort();
}

#[tokio::test]
async fn manage_refuses_http_redirects_without_following() {
    let scratch = Scratch::new("no-redirect");
    let redirect_hits = Arc::new(AtomicU64::new(0));
    let hits_for_route = redirect_hits.clone();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let target_url = format!("{url}/redirect-target");

    let target_for_post = target_url.clone();
    let target_for_get = target_url.clone();
    let router = axum::Router::new()
        .route(
            "/v1/manage/findings.ack",
            axum::routing::post(move || {
                let loc = target_for_post.clone();
                async move { (StatusCode::TEMPORARY_REDIRECT, [("location", loc)], "") }
            }),
        )
        .route(
            "/v1/manage/jobs/{id}",
            axum::routing::get(move || {
                let loc = target_for_get.clone();
                async move { (StatusCode::FOUND, [("location", loc)], "") }
            }),
        )
        .route(
            "/redirect-target",
            axum::routing::any(move || {
                let hits = hits_for_route.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Json(json!({"redirected":true})))
                }
            }),
        );
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // 1. POST dispatch operation receiving 307 must fail and never follow redirect
    let body = br#"{"finding_key":"00000000000000000000000000000000","note":"seen","request_key":"ack-1"}"#;
    let digest = "508372fbc288444309ad560b775beb0e255207d477633163d73c72cc6d26bfed";
    let mut cmd_post = scratch.command();
    cmd_post.args([
        "manage",
        "findings.ack",
        "--url",
        &url,
        "--namespace",
        scratch.namespace(),
        "--request-file",
        "-",
        "--expect-digest",
        digest,
    ]);
    let out_post = tokio::task::spawn_blocking(move || run_with_stdin(cmd_post, body))
        .await
        .unwrap();
    assert_token_hidden(&out_post);
    assert_eq!(
        out_post.status.code(),
        Some(1),
        "307 redirect must not succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_post.stdout),
        String::from_utf8_lossy(&out_post.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_post.stderr).contains("HTTP 307"),
        "stderr={}",
        String::from_utf8_lossy(&out_post.stderr)
    );
    assert_eq!(redirect_hits.load(Ordering::SeqCst), 0);

    // 2. GET job.status receiving 302 must fail and never follow redirect
    let mut cmd_get = scratch.command();
    cmd_get.args([
        "manage",
        "job.status",
        "--job-id",
        "job-redir",
        "--url",
        &url,
        "--namespace",
        scratch.namespace(),
    ]);
    let out_get = tokio::task::spawn_blocking(move || cmd_get.output().unwrap())
        .await
        .unwrap();
    assert_token_hidden(&out_get);
    assert_eq!(out_get.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out_get.stderr).contains("HTTP 302"),
        "stderr={}",
        String::from_utf8_lossy(&out_get.stderr)
    );
    assert_eq!(redirect_hits.load(Ordering::SeqCst), 0);

    server.abort();
}

#[tokio::test]
async fn manage_ignores_http_proxy_environment_variables() {
    let scratch = Scratch::new("no-proxy");
    let requests = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
    let router = axum::Router::new()
        .fallback(capture)
        .with_state(requests.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    // Trap loopback proxy: must receive zero connections; replies 502 immediately
    // if a regression routes traffic through HTTP_PROXY so failures never hang.
    let trap_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", trap_listener.local_addr().unwrap());
    let proxy_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let proxy_hits_task = proxy_hits.clone();
    let proxy_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        while let Ok((mut stream, _)) = trap_listener.accept().await {
            proxy_hits_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = stream
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });

    let body = br#"{"finding_key":"00000000000000000000000000000000","note":"seen","request_key":"ack-1"}"#;
    let digest = "508372fbc288444309ad560b775beb0e255207d477633163d73c72cc6d26bfed";
    let mut command = scratch.command();
    command
        .env("HTTP_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args([
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--namespace",
            scratch.namespace(),
            "--request-file",
            "-",
            "--expect-digest",
            digest,
        ]);

    let output = tokio::task::spawn_blocking(move || run_with_stdin(command, body))
        .await
        .unwrap();
    proxy_task.abort();
    assert_token_hidden(&output);
    assert!(
        output.status.success(),
        "must bypass HTTP_PROXY: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert_eq!(
        proxy_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "client routed management request through HTTP_PROXY"
    );
    server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn manage_exits_nonzero_when_stdout_write_fails() {
    let scratch = Scratch::new("stdout-fail");
    let requests = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
    let router = axum::Router::new()
        .fallback(capture)
        .with_state(requests.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let body = br#"{"finding_key":"00000000000000000000000000000000","note":"seen","request_key":"ack-1"}"#;
    let digest = "508372fbc288444309ad560b775beb0e255207d477633163d73c72cc6d26bfed";
    std::fs::write(scratch.path().join("ack.json"), body).unwrap();

    // Case 1: real /dev/full when present (Linux)
    if Path::new("/dev/full").exists() {
        let dev_full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let mut cmd = scratch.command();
        cmd.stdout(Stdio::from(dev_full))
            .stderr(Stdio::piped())
            .args([
                "manage",
                "findings.ack",
                "--url",
                &url,
                "--namespace",
                scratch.namespace(),
                "--request-file",
                "ack.json",
                "--expect-digest",
                digest,
            ]);
        let output = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "stderr={stderr}");
        assert!(
            stderr.contains("received HTTP 200 response"),
            "stderr={stderr}"
        );
        assert!(
            stderr.contains("failed to write response to stdout"),
            "stderr={stderr}"
        );
        assert!(!stderr.contains(TOKEN));
    }

    // Case 2: closed stdout pipe on all Unix platforms
    let mut cmd = scratch.command();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "manage",
            "findings.ack",
            "--url",
            &url,
            "--namespace",
            scratch.namespace(),
            "--request-file",
            "ack.json",
            "--expect-digest",
            digest,
        ]);
    let output = tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().unwrap();
        // Drop the stdout pipe read end immediately so child stdout write/flush fails with EPIPE.
        drop(child.stdout.take());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr={stderr}");
    assert!(
        stderr.contains("received HTTP 200 response")
            && stderr.contains("failed to write response to stdout"),
        "stderr={stderr}"
    );
    assert!(!stderr.contains(TOKEN));
    server.abort();
}

#[test]
fn manage_production_path_refuses_non_loopback_http_without_env_token() {
    let scratch = Scratch::new("non-loopback-http");
    let body = br#"{"finding_key":"00000000000000000000000000000000","note":"seen","request_key":"ack-1"}"#;
    let digest = "508372fbc288444309ad560b775beb0e255207d477633163d73c72cc6d26bfed";
    std::fs::write(scratch.path().join("ack.json"), body).unwrap();

    let mut command = scratch.command();
    command.env_remove("RSIA_MANAGEMENT_TOKEN").args([
        "manage",
        "findings.ack",
        "--url",
        "http://192.0.2.10:7788",
        "--namespace",
        scratch.namespace(),
        "--request-file",
        "ack.json",
        "--expect-digest",
        digest,
    ]);
    let output = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "stderr={stderr}");
    assert!(output.stdout.is_empty());
    assert!(
        stderr.contains("https://") && stderr.contains("loopback"),
        "stderr={stderr}"
    );
}
