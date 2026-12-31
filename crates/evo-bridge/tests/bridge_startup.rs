//! Contract tests for `evo_bridge::bridge` startup checks and exit codes
//! (plan2:MT-05, plan2:MT-06, plan2:MT-08, plan2:MT-15, plan2:MT-16, plan2:RV-88).

#[allow(dead_code)]
mod support;

use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use evo_bridge::bridge::{
    BridgeConfig, BridgeError, EXIT_AUTH_OR_CALLER_REJECTED, EXIT_BANK_UNAVAILABLE,
    EXIT_INVALID_ARGUMENT_OR_TOKEN, EXIT_NON_LOOPBACK_ENDPOINT, EXIT_OK, EXIT_SERVE_UNREACHABLE,
    EXIT_VERSION_OR_DIGEST_MISMATCH, ExpectedHealthIdentity, HEALTH_CHECK_TIMEOUT,
    classify_endpoint, read_token_file, read_token_file_with_hooks, startup_check,
    startup_check_with_env, startup_check_with_timeout,
};
use evo_bridge::scope::{RANDOM_SESSION_ID_DIAGNOSTIC, SessionIdSource, derive_session_id};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use support::mock_serve::{MockBank, MockConfig, MockFaults, MockIdentity, RunningMock};
use support::schema_check::migration_schema_digests;
use tempfile::TempDir;
use tokio::net::TcpListener;

const AGENT_BRIDGE_TOKEN: &str = "tok_bridge_agent_secret_value_0123456789";
const AGENT_HTTP_TOKEN: &str = "tok_http_agent_secret_value_0123456789";
const AGENT_SINGLE_TOKEN: &str = "tok_single_agent_secret_value_0123456789";
const HOST_TOKEN: &str = "tok_host_secret_value_0123456789abcdef";
const ADMIN_TOKEN: &str = "tok_admin_secret_value_0123456789abcde";
const EVALUATOR_TOKEN: &str = "tok_eval_secret_value_0123456789abcdef";
const OBSERVER_TOKEN: &str = "tok_obs_secret_value_0123456789abcdef0";
const WRONG_TOKEN: &str = "tok_wrong_secret_value_0123456789abcdef";

fn write_token_file(dir: &Path, name: &str, content: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, content).expect("write token fixture");
    #[cfg(unix)]
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod token fixture");
    let _ = mode;
    path
}

fn default_expected() -> ExpectedHealthIdentity {
    ExpectedHealthIdentity {
        version: env!("CARGO_PKG_VERSION").to_string(),
        git_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
        schema_digests: migration_schema_digests(),
    }
}

fn mock_config_with_banks(
    banks: Option<Vec<MockBank>>,
    expected: &ExpectedHealthIdentity,
) -> MockConfig {
    let mut cfg = MockConfig {
        namespace: "default".into(),
        identities: vec![
            MockIdentity {
                token: AGENT_BRIDGE_TOKEN.into(),
                namespace: "default".into(),
                actor: "claude-code".into(),
                role: "agent".into(),
                host_class: Some("claude-code".into()),
                ingress: Some("mcp_bridge".into()),
            },
            MockIdentity {
                token: AGENT_HTTP_TOKEN.into(),
                namespace: "default".into(),
                actor: "http-agent".into(),
                role: "agent".into(),
                host_class: Some("claude-code".into()),
                ingress: Some("http".into()),
            },
            MockIdentity {
                token: AGENT_SINGLE_TOKEN.into(),
                namespace: "default".into(),
                actor: "single-agent".into(),
                role: "agent".into(),
                host_class: None,
                ingress: None,
            },
            MockIdentity {
                token: HOST_TOKEN.into(),
                namespace: "default".into(),
                actor: "claude-code-host".into(),
                role: "host".into(),
                host_class: Some("claude-code".into()),
                ingress: None,
            },
            MockIdentity {
                token: ADMIN_TOKEN.into(),
                namespace: "default".into(),
                actor: "service-admin".into(),
                role: "admin".into(),
                host_class: None,
                ingress: None,
            },
            MockIdentity {
                token: EVALUATOR_TOKEN.into(),
                namespace: "default".into(),
                actor: "evaluator".into(),
                role: "evaluator".into(),
                host_class: None,
                ingress: None,
            },
            MockIdentity {
                token: OBSERVER_TOKEN.into(),
                namespace: "default".into(),
                actor: "hub".into(),
                role: "observer".into(),
                host_class: None,
                ingress: None,
            },
        ],
        version: expected.version.clone(),
        git_sha: expected.git_sha.clone(),
        schema_digests: expected.schema_digests.clone(),
        allowed_capabilities: ["fs_read".to_string()].into_iter().collect(),
        banks,
        faults: MockFaults::default(),
    };
    cfg.faults.shutting_down = false;
    cfg
}

fn base_config(endpoint: String, token_file: PathBuf) -> BridgeConfig {
    BridgeConfig {
        tool: Some("claude-code".into()),
        endpoint,
        token_file,
        bank_id: None,
        scopes: Vec::new(),
    }
}

#[test]
fn exit_code_constants_and_health_timeout_match_contract() {
    assert_eq!(EXIT_OK, 0);
    assert_eq!(EXIT_INVALID_ARGUMENT_OR_TOKEN, 2);
    assert_eq!(EXIT_SERVE_UNREACHABLE, 3);
    assert_eq!(EXIT_VERSION_OR_DIGEST_MISMATCH, 4);
    assert_eq!(EXIT_NON_LOOPBACK_ENDPOINT, 5);
    assert_eq!(EXIT_AUTH_OR_CALLER_REJECTED, 6);
    assert_eq!(EXIT_BANK_UNAVAILABLE, 7);
    assert_eq!(HEALTH_CHECK_TIMEOUT, Duration::from_secs(2));
}

#[test]
fn endpoint_classification_distinguishes_non_loopback_5_from_malformed_2() {
    assert!(classify_endpoint("http://127.0.0.1:7788").is_ok());
    assert!(classify_endpoint("http://[::1]:7788").is_ok());

    for non_loopback in [
        "http://localhost:7788",
        "http://LOCALHOST:7788",
        "http://localhost",
        "http://127.0.0.2:7788",
        "http://0.0.0.0:7788",
        "http://0177.0.0.1:7788",
        "http://2130706433:7788",
        "http://192.168.1.10:7788",
        "http://10.0.0.1:7788",
        "http://example.com:7788",
        "http://[::2]:7788",
        "http://[::ffff:127.0.0.1]:7788",
        "https://localhost:7788",
        "https://example.com:7788",
    ] {
        let err = classify_endpoint(non_loopback)
            .expect_err(&format!("must reject non-loopback {non_loopback}"));
        assert_eq!(
            err.exit_code(),
            EXIT_NON_LOOPBACK_ENDPOINT,
            "expected exit 5 for {non_loopback}, got {err:?}"
        );
    }

    for malformed in [
        "",
        "not-a-url",
        "ftp://127.0.0.1:7788",
        "https://127.0.0.1:7788",
        "https://[::1]:7788",
        "http://127.0.0.1",
        "http://[::1]",
        "http://127.0.0.1:0",
        "http://127.0.0.1:07788",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:7788/",
        "http://127.0.0.1:7788/v2/health",
        "http://127.0.0.1:7788?a=1",
        "http://user@127.0.0.1:7788",
        "http://127.0.0.1:7788 ",
    ] {
        let err =
            classify_endpoint(malformed).expect_err(&format!("must reject malformed {malformed}"));
        assert_eq!(
            err.exit_code(),
            EXIT_INVALID_ARGUMENT_OR_TOKEN,
            "expected exit 2 for {malformed}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn startup_allows_valid_bridge_agent_ipv4_ipv6_banks_scopes_and_session_id() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let banks = vec![
        MockBank {
            bank_id: "bank-active".into(),
            repo_id: "repo-demo".into(),
            bank_label: "main".into(),
            bank_epoch_id: "epoch-001".into(),
            state: "active".into(),
            allow_host_scope_promotion: true,
        },
        MockBank {
            bank_id: "bank-archived".into(),
            repo_id: "repo-demo".into(),
            bank_label: "old".into(),
            bank_epoch_id: "epoch-000".into(),
            state: "archived".into(),
            allow_host_scope_promotion: false,
        },
    ];
    let server = RunningMock::spawn(mock_config_with_banks(Some(banks), &expected)).await;

    // 1. Bare token (no newline), no --bank-id, deterministic CLAUDE_CODE_SESSION_ID.
    let tok_bare = write_token_file(dir.path(), "bare.tok", AGENT_BRIDGE_TOKEN.as_bytes(), 0o600);
    let mut cfg = base_config(server.base_url.clone(), tok_bare);
    cfg.scopes = vec!["proj:abc123".into(), "team:core".into()];

    let started = startup_check_with_env(&cfg, &expected, |k| {
        (k == "CLAUDE_CODE_SESSION_ID").then(|| "host-sid-123".to_string())
    })
    .await
    .expect("valid startup must succeed");

    assert_eq!(started.caller.actor, "claude-code");
    assert_eq!(started.caller.role, "agent");
    assert_eq!(started.caller.host_class.as_deref(), Some("claude-code"));
    assert_eq!(started.caller.ingress.as_deref(), Some("mcp_bridge"));
    assert_eq!(started.scopes.len(), 2);
    assert_eq!(started.selected_bank, None);
    let expected_sid =
        derive_session_id(evo_bridge::mcp_config::Tool::ClaudeCode, "host-sid-123").unwrap();
    assert_eq!(started.session.session_id(), &expected_sid);
    assert_eq!(started.session.source(), SessionIdSource::HostEnv);
    assert_eq!(started.session.stderr_diagnostic(), None);

    // Debug output must never leak token or session_id bytes (plan2:MT-08, plan2:MT-15).
    let dbg = format!("{started:?}");
    assert!(
        !dbg.contains(AGENT_BRIDGE_TOKEN),
        "Debug leaked bearer token"
    );
    assert!(
        !dbg.contains(expected_sid.as_str()),
        "Debug leaked session_id"
    );

    // 2. Single trailing LF, explicit active --bank-id, random fallback session_id.
    let tok_lf = write_token_file(
        dir.path(),
        "lf.tok",
        format!("{AGENT_BRIDGE_TOKEN}\n").as_bytes(),
        0o600,
    );
    let mut cfg_bank = base_config(server.base_url.clone(), tok_lf);
    cfg_bank.bank_id = Some("bank-active".into());
    let started_bank = startup_check_with_env(&cfg_bank, &expected, |_| None)
        .await
        .expect("active bank startup must succeed");
    let bank = started_bank
        .selected_bank
        .as_ref()
        .expect("selected bank must be recorded");
    assert_eq!(bank.bank_id, "bank-active");
    assert_eq!(bank.bank_epoch_id, "epoch-001");
    assert_eq!(started_bank.session.source(), SessionIdSource::Random);
    assert_eq!(
        started_bank.session.stderr_diagnostic(),
        Some(RANDOM_SESSION_ID_DIAGNOSTIC)
    );

    // 3. IPv6 loopback literal http://[::1]:<port> succeeds.
    if let Ok(listener) = TcpListener::bind("[::1]:0").await {
        let port = listener.local_addr().unwrap().port();
        let exp_clone = expected.clone();
        let app = Router::new().route(
            "/v2/health",
            get(move || {
                let exp = exp_clone.clone();
                async move {
                    Json(json!({
                        "version": exp.version,
                        "git_sha": exp.git_sha,
                        "schema_digests": exp.schema_digests,
                        "guarantee_tier": "default_local_single_tenant",
                        "capability_level": "tool_only",
                        "host_claims": "none (reference_host_structural_only)",
                        "bank_epoch_id": null,
                        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                        "caller": {
                            "actor": "claude-code",
                            "role": "agent",
                            "host_class": "claude-code",
                            "ingress": "mcp_bridge"
                        },
                        "credential_isolation": "attribution_only",
                        "self_approval_prevented": false,
                        "credential_reachability": {"status": "unmeasured"},
                        "eval_arm_sha256": null,
                        "memory_banks": null,
                        "delivery_mismatch": null
                    }))
                }
            }),
        );
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let tok_v6 = write_token_file(dir.path(), "v6.tok", AGENT_BRIDGE_TOKEN.as_bytes(), 0o600);
        let cfg_v6 = base_config(format!("http://[::1]:{port}"), tok_v6);
        let res_v6 = startup_check(&cfg_v6, &expected).await;
        handle.abort();
        assert!(
            res_v6.is_ok(),
            "IPv6 loopback [::1] must succeed: {res_v6:?}"
        );
    }
}

#[tokio::test]
async fn exit_5_non_loopback_checked_before_token_file_and_network() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let missing_token = dir.path().join("does-not-exist.tok");

    // Non-loopback host MUST return exit 5 even when token file does not exist!
    for bad_endpoint in [
        "http://localhost:7788",
        "http://192.0.2.10:7788",
        "http://127.0.0.2:7788",
        "http://example.invalid:7788",
        "http://[::2]:7788",
    ] {
        let cfg = base_config(bad_endpoint.into(), missing_token.clone());
        let err = startup_check(&cfg, &expected)
            .await
            .expect_err("non-loopback must fail");
        assert_eq!(
            err.exit_code(),
            EXIT_NON_LOOPBACK_ENDPOINT,
            "endpoint {bad_endpoint} must exit 5 before token check, got {err:?}"
        );
    }
}

#[tokio::test]
async fn exit_2_invalid_arguments_and_token_files_make_zero_network_requests() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_route = hits.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = Router::new().route(
        "/v2/health",
        get(move || {
            let h = hits_route.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let valid_tok = write_token_file(
        dir.path(),
        "valid.tok",
        AGENT_BRIDGE_TOKEN.as_bytes(),
        0o600,
    );

    // 1. Missing --tool / unknown --tool.
    let mut cfg = base_config(endpoint.clone(), valid_tok.clone());
    cfg.tool = None;
    assert_eq!(
        startup_check(&cfg, &expected)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_INVALID_ARGUMENT_OR_TOKEN
    );
    cfg.tool = Some("unknown-host".into());
    assert_eq!(
        startup_check(&cfg, &expected)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_INVALID_ARGUMENT_OR_TOKEN
    );

    // 2. Invalid --bank-id syntax.
    let mut cfg = base_config(endpoint.clone(), valid_tok.clone());
    cfg.bank_id = Some("bad bank id!".into());
    assert_eq!(
        startup_check(&cfg, &expected)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_INVALID_ARGUMENT_OR_TOKEN
    );

    // 3. Invalid --scope (reserved sess:, @session, >8 scopes).
    for bad_scopes in [
        vec!["sess:deadbeef".to_string()],
        vec!["@session".to_string()],
        vec!["".to_string()],
        (0..9).map(|i| format!("scope-{i}")).collect(),
    ] {
        let mut cfg = base_config(endpoint.clone(), valid_tok.clone());
        cfg.scopes = bad_scopes;
        assert_eq!(
            startup_check(&cfg, &expected)
                .await
                .unwrap_err()
                .exit_code(),
            EXIT_INVALID_ARGUMENT_OR_TOKEN
        );
    }

    // 4. Token file edge cases (all exit 2, never leak secret bytes).
    let secret_short = "short_secret_15";
    let secret_crlf = "tok_crlf_secret_value_0123456789\r\n";
    let secret_double_lf = "tok_double_lf_secret_01234567890\n\n";
    let secret_ctrl = "tok_ctrl_\x07_secret_0123456789abcdef";
    let secret_mode644 = "tok_mode644_secret_value_012345678";
    let secret_too_long = "a".repeat(4097);

    let sub_dir = dir.path().join("adir");
    fs::create_dir(&sub_dir).unwrap();
    #[cfg(unix)]
    let sym_tok = {
        let s = dir.path().join("sym.tok");
        symlink(&valid_tok, &s).unwrap();
        s
    };

    let mut bad_files: Vec<(PathBuf, Option<&str>)> = vec![
        (dir.path().join("missing.tok"), None),
        (sub_dir, None),
        (write_token_file(dir.path(), "empty.tok", b"", 0o600), None),
        (
            write_token_file(dir.path(), "short.tok", secret_short.as_bytes(), 0o600),
            Some(secret_short),
        ),
        (
            write_token_file(dir.path(), "crlf.tok", secret_crlf.as_bytes(), 0o600),
            Some("tok_crlf_secret"),
        ),
        (
            write_token_file(dir.path(), "dbl_lf.tok", secret_double_lf.as_bytes(), 0o600),
            Some("tok_double_lf_secret"),
        ),
        (
            write_token_file(dir.path(), "ctrl.tok", secret_ctrl.as_bytes(), 0o600),
            Some("tok_ctrl_"),
        ),
        (
            write_token_file(dir.path(), "nonutf8.tok", &[0xffu8; 32], 0o600),
            None,
        ),
        (
            write_token_file(dir.path(), "long.tok", secret_too_long.as_bytes(), 0o600),
            Some(&secret_too_long[..32]),
        ),
        (
            write_token_file(dir.path(), "huge.tok", &vec![b'x'; 5000], 0o600),
            None,
        ),
    ];
    #[cfg(unix)]
    {
        bad_files.push((sym_tok, Some(AGENT_BRIDGE_TOKEN)));
        bad_files.push((
            write_token_file(dir.path(), "mode644.tok", secret_mode644.as_bytes(), 0o644),
            Some(secret_mode644),
        ));
        bad_files.push((
            write_token_file(dir.path(), "mode640.tok", secret_mode644.as_bytes(), 0o640),
            Some(secret_mode644),
        ));
    }

    for (path, forbidden_leak) in bad_files {
        let cfg = base_config(endpoint.clone(), path.clone());
        let err = startup_check(&cfg, &expected)
            .await
            .expect_err(&format!("bad token file {} must fail", path.display()));
        assert_eq!(
            err.exit_code(),
            EXIT_INVALID_ARGUMENT_OR_TOKEN,
            "path {} must exit 2, got {err:?}",
            path.display()
        );
        let msg = format!("{err} | {err:?}");
        if let Some(needle) = forbidden_leak {
            assert!(
                !msg.contains(needle),
                "error leaked token bytes for {}",
                path.display()
            );
        }
    }

    // 5. Owner mismatch & TOCTOU inode swap hooks (Unix).
    #[cfg(unix)]
    {
        let err_owner = read_token_file_with_hooks(&valid_tok, u32::MAX - 1, || {})
            .expect_err("mismatched uid must be rejected");
        assert_eq!(err_owner.exit_code(), EXIT_INVALID_ARGUMENT_OR_TOKEN);

        let swap_target = write_token_file(
            dir.path(),
            "swap_a.tok",
            AGENT_BRIDGE_TOKEN.as_bytes(),
            0o600,
        );
        let replacement =
            write_token_file(dir.path(), "swap_b.tok", AGENT_HTTP_TOKEN.as_bytes(), 0o600);
        let my_uid = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&swap_target).unwrap());
        let swap_path = swap_target.clone();
        let err_toctou = read_token_file_with_hooks(&swap_target, my_uid, || {
            fs::rename(&replacement, &swap_path).unwrap();
        })
        .expect_err("TOCTOU inode swap between lstat and open must fail");
        assert_eq!(err_toctou.exit_code(), EXIT_INVALID_ARGUMENT_OR_TOKEN);
    }

    // Exact 4096-byte token (with 1 trailing LF = 4097 bytes on disk) is accepted.
    let exact_4096 = "k".repeat(4096);
    let exact_path = write_token_file(
        dir.path(),
        "exact4096.tok",
        format!("{exact_4096}\n").as_bytes(),
        0o600,
    );
    let parsed = read_token_file(&exact_path).expect("4096-byte token + LF must be accepted");
    assert_eq!(parsed.as_str(), exact_4096);
    assert!(!format!("{parsed:?}").contains(&exact_4096[..16]));

    server.abort();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "exit 2 failures must never send network requests"
    );
}

#[tokio::test]
async fn exit_3_serve_unreachable_refused_timeout_and_503() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let tok = write_token_file(
        dir.path(),
        "agent.tok",
        AGENT_BRIDGE_TOKEN.as_bytes(),
        0o600,
    );

    // 1. Closed loopback port -> exit 3.
    let closed_port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let cfg_closed = base_config(format!("http://127.0.0.1:{closed_port}"), tok.clone());
    let err = startup_check(&cfg_closed, &expected).await.unwrap_err();
    assert_eq!(err.exit_code(), EXIT_SERVE_UNREACHABLE);
    assert_eq!(err.code(), "serve_unreachable");

    // 2. Stalled /v2/health -> times out at configured timeout (2s default) with exit 3.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app = Router::new().route(
        "/v2/health",
        get(|| async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            StatusCode::OK
        }),
    );
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let cfg_stall = base_config(stall_endpoint.clone(), tok.clone());
    let started = Instant::now();
    let err_stall = startup_check(&cfg_stall, &expected).await.unwrap_err();
    let elapsed = started.elapsed();
    handle.abort();
    assert_eq!(err_stall.exit_code(), EXIT_SERVE_UNREACHABLE);
    assert!(
        elapsed >= Duration::from_millis(1_800) && elapsed < Duration::from_secs(4),
        "default /v2/health timeout must be 2s, observed {elapsed:?}"
    );

    // Also confirm custom short timeout works for fast tests.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep2 = format!(
        "http://127.0.0.1:{}",
        listener2.local_addr().unwrap().port()
    );
    let app2 = Router::new().route(
        "/v2/health",
        get(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            StatusCode::OK
        }),
    );
    let h2 = tokio::spawn(async move {
        let _ = axum::serve(listener2, app2).await;
    });
    let err_short = startup_check_with_timeout(
        &base_config(ep2, tok.clone()),
        &expected,
        Duration::from_millis(150),
    )
    .await
    .unwrap_err();
    h2.abort();
    assert_eq!(err_short.exit_code(), EXIT_SERVE_UNREACHABLE);

    // 3. 503 shutting_down -> exit 3.
    let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep3 = format!(
        "http://127.0.0.1:{}",
        listener3.local_addr().unwrap().port()
    );
    let app3 = Router::new().route(
        "/v2/health",
        get(|| async {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error":{"code":"shutting_down"}})),
            )
        }),
    );
    let h3 = tokio::spawn(async move {
        let _ = axum::serve(listener3, app3).await;
    });
    let err_503 = startup_check(&base_config(ep3, tok), &expected)
        .await
        .unwrap_err();
    h3.abort();
    assert_eq!(err_503.exit_code(), EXIT_SERVE_UNREACHABLE);
}

#[tokio::test]
async fn exit_4_version_git_sha_schema_digests_and_incompatible_health_body() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let server = RunningMock::spawn(mock_config_with_banks(None, &expected)).await;
    let tok = write_token_file(
        dir.path(),
        "agent.tok",
        AGENT_BRIDGE_TOKEN.as_bytes(),
        0o600,
    );
    let cfg = base_config(server.base_url.clone(), tok.clone());

    // 1. Version mismatch -> exit 4.
    let mut bad_version = expected.clone();
    bad_version.version = "9.9.9".into();
    assert_eq!(
        startup_check(&cfg, &bad_version)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_VERSION_OR_DIGEST_MISMATCH
    );

    // 2. git_sha mismatch -> exit 4.
    let mut bad_sha = expected.clone();
    bad_sha.git_sha = "ffffffffffffffffffffffffffffffffffffffff".into();
    assert_eq!(
        startup_check(&cfg, &bad_sha).await.unwrap_err().exit_code(),
        EXIT_VERSION_OR_DIGEST_MISMATCH
    );

    // 3. schema_digests value mismatch -> exit 4.
    let mut bad_digest = expected.clone();
    bad_digest
        .schema_digests
        .insert("0001_runtime.sql".into(), "0".repeat(64));
    assert_eq!(
        startup_check(&cfg, &bad_digest)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_VERSION_OR_DIGEST_MISMATCH
    );

    // 4. schema_digests missing/extra migration key -> exit 4.
    let mut extra_digest = expected.clone();
    extra_digest
        .schema_digests
        .insert("0099_future.sql".into(), "1".repeat(64));
    assert_eq!(
        startup_check(&cfg, &extra_digest)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_VERSION_OR_DIGEST_MISMATCH
    );

    let mut empty_digests = expected.clone();
    empty_digests.schema_digests = BTreeMap::new();
    assert_eq!(
        startup_check(&cfg, &empty_digests)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_VERSION_OR_DIGEST_MISMATCH
    );

    // 5. 404 on /v2/health (older serve without v2 health) -> exit 4.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep_404 = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let app_404 = Router::new().route("/v2/health", get(|| async { StatusCode::NOT_FOUND }));
    let h_404 = tokio::spawn(async move {
        let _ = axum::serve(listener, app_404).await;
    });
    let err_404 = startup_check(&base_config(ep_404, tok.clone()), &expected)
        .await
        .unwrap_err();
    h_404.abort();
    assert_eq!(err_404.exit_code(), EXIT_VERSION_OR_DIGEST_MISMATCH);

    // 6. Complete 15-key /v2/health JSON with a last-wins duplicate key inside
    //    `schema_digests` (where `BTreeMap` deserialization alone would silently
    //    overwrite the first value) -> must still exit 4.
    let listener_dup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep_dup = format!(
        "http://127.0.0.1:{}",
        listener_dup.local_addr().unwrap().port()
    );
    let schema_digests_json = serde_json::to_string(&expected.schema_digests).unwrap();
    let dup_digests = format!(
        r#"{{"0001_runtime.sql":"{}","{}"#,
        "0".repeat(64),
        schema_digests_json
            .strip_prefix("{\"")
            .expect("schema_digests JSON object")
    );
    let dup_body = format!(
        concat!(
            r#"{{"version":"{ver}","git_sha":"{sha}","#,
            r#""schema_digests":{digests},"guarantee_tier":"default_local_single_tenant","#,
            r#""capability_level":"tool_only","host_claims":"none (reference_host_structural_only)","#,
            r#""bank_epoch_id":null,"enabled_capabilities":["host_surface_v3","management_dispatch","v1_tools"],"#,
            r#""caller":{{"actor":"claude-code","role":"agent","host_class":"claude-code","ingress":"mcp_bridge"}},"#,
            r#""credential_isolation":"attribution_only","self_approval_prevented":false,"#,
            r#""credential_reachability":{{"status":"unmeasured"}},"eval_arm_sha256":null,"#,
            r#""memory_banks":null,"delivery_mismatch":null}}"#
        ),
        ver = expected.version,
        sha = expected.git_sha,
        digests = dup_digests,
    );
    let app_dup = Router::new().route(
        "/v2/health",
        get(move || {
            let body = dup_body.clone();
            async move { (StatusCode::OK, body) }
        }),
    );
    let h_dup = tokio::spawn(async move {
        let _ = axum::serve(listener_dup, app_dup).await;
    });
    let err_dup = startup_check(&base_config(ep_dup, tok), &expected)
        .await
        .unwrap_err();
    h_dup.abort();
    assert_eq!(err_dup.exit_code(), EXIT_VERSION_OR_DIGEST_MISMATCH);
}

#[tokio::test]
async fn exit_6_rejected_token_or_non_mcp_bridge_agent_caller() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let server = RunningMock::spawn(mock_config_with_banks(None, &expected)).await;

    for (label, token) in [
        ("wrong_token", WRONG_TOKEN),
        ("http_ingress_agent", AGENT_HTTP_TOKEN),
        ("single_identity_agent_null_ingress", AGENT_SINGLE_TOKEN),
        ("host_role", HOST_TOKEN),
        ("admin_role", ADMIN_TOKEN),
        ("evaluator_role", EVALUATOR_TOKEN),
        ("observer_role", OBSERVER_TOKEN),
    ] {
        let tok_path =
            write_token_file(dir.path(), &format!("{label}.tok"), token.as_bytes(), 0o600);
        let cfg = base_config(server.base_url.clone(), tok_path);
        let err = startup_check(&cfg, &expected)
            .await
            .expect_err(&format!("{label} must be rejected with exit 6"));
        assert_eq!(
            err.exit_code(),
            EXIT_AUTH_OR_CALLER_REJECTED,
            "expected exit 6 for {label}, got {err:?}"
        );
        assert!(
            !format!("{err} | {err:?}").contains(token),
            "error leaked token bytes for {label}"
        );
    }

    // 200 OK with caller: null -> exit 6.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep_null = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let exp_clone = expected.clone();
    let app_null = Router::new().route(
        "/v2/health",
        get(move || {
            let exp = exp_clone.clone();
            async move {
                Json(json!({
                    "version": exp.version,
                    "git_sha": exp.git_sha,
                    "schema_digests": exp.schema_digests,
                    "guarantee_tier": "default_local_single_tenant",
                    "capability_level": "tool_only",
                    "host_claims": "none (reference_host_structural_only)",
                    "bank_epoch_id": null,
                    "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                    "caller": null,
                    "credential_isolation": "attribution_only",
                    "self_approval_prevented": false,
                    "credential_reachability": {"status": "unmeasured"},
                    "eval_arm_sha256": null,
                    "memory_banks": null,
                    "delivery_mismatch": null
                }))
            }
        }),
    );
    let h_null = tokio::spawn(async move {
        let _ = axum::serve(listener, app_null).await;
    });
    let tok_ok = write_token_file(dir.path(), "ok.tok", AGENT_BRIDGE_TOKEN.as_bytes(), 0o600);
    let err_null = startup_check(&base_config(ep_null, tok_ok.clone()), &expected)
        .await
        .unwrap_err();
    h_null.abort();
    assert_eq!(err_null.exit_code(), EXIT_AUTH_OR_CALLER_REJECTED);

    // 200 OK with caller.ingress == "mcp_bridge" but caller.role != "agent" -> exit 6.
    let listener_role = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ep_role = format!(
        "http://127.0.0.1:{}",
        listener_role.local_addr().unwrap().port()
    );
    let exp_role = expected.clone();
    let app_role = Router::new().route(
        "/v2/health",
        get(move || {
            let exp = exp_role.clone();
            async move {
                Json(json!({
                    "version": exp.version,
                    "git_sha": exp.git_sha,
                    "schema_digests": exp.schema_digests,
                    "guarantee_tier": "default_local_single_tenant",
                    "capability_level": "tool_only",
                    "host_claims": "none (reference_host_structural_only)",
                    "bank_epoch_id": null,
                    "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                    "caller": {
                        "actor": "claude-code-host",
                        "role": "host",
                        "host_class": "claude-code",
                        "ingress": "mcp_bridge"
                    },
                    "credential_isolation": "attribution_only",
                    "self_approval_prevented": false,
                    "credential_reachability": {"status": "unmeasured"},
                    "eval_arm_sha256": null,
                    "memory_banks": null,
                    "delivery_mismatch": null
                }))
            }
        }),
    );
    let h_role = tokio::spawn(async move {
        let _ = axum::serve(listener_role, app_role).await;
    });
    let err_role = startup_check(&base_config(ep_role, tok_ok), &expected)
        .await
        .unwrap_err();
    h_role.abort();
    assert_eq!(err_role.exit_code(), EXIT_AUTH_OR_CALLER_REJECTED);
}

#[tokio::test]
async fn exit_7_bank_id_absent_null_or_not_active() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let tok = write_token_file(
        dir.path(),
        "agent.tok",
        AGENT_BRIDGE_TOKEN.as_bytes(),
        0o600,
    );

    // 1. Pre-A-1: memory_banks is null -> any --bank-id MUST return exit 7.
    let server_null = RunningMock::spawn(mock_config_with_banks(None, &expected)).await;
    let mut cfg = base_config(server_null.base_url.clone(), tok.clone());
    cfg.bank_id = Some("bank-any".into());
    let err = startup_check(&cfg, &expected).await.unwrap_err();
    assert_eq!(err.exit_code(), EXIT_BANK_UNAVAILABLE);
    assert!(matches!(err, BridgeError::BankUnavailable));

    // 2. Empty memory_banks -> exit 7.
    let server_empty = RunningMock::spawn(mock_config_with_banks(Some(vec![]), &expected)).await;
    let mut cfg_empty = base_config(server_empty.base_url.clone(), tok.clone());
    cfg_empty.bank_id = Some("bank-any".into());
    assert_eq!(
        startup_check(&cfg_empty, &expected)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_BANK_UNAVAILABLE
    );

    // 3. Missing bank_id or state != "active" ("archived") -> exit 7.
    let banks = vec![
        MockBank {
            bank_id: "bank-active".into(),
            repo_id: "repo-demo".into(),
            bank_label: "main".into(),
            bank_epoch_id: "epoch-001".into(),
            state: "active".into(),
            allow_host_scope_promotion: true,
        },
        MockBank {
            bank_id: "bank-archived".into(),
            repo_id: "repo-demo".into(),
            bank_label: "old".into(),
            bank_epoch_id: "epoch-000".into(),
            state: "archived".into(),
            allow_host_scope_promotion: false,
        },
    ];
    let server_banks = RunningMock::spawn(mock_config_with_banks(Some(banks), &expected)).await;

    let mut cfg_missing = base_config(server_banks.base_url.clone(), tok.clone());
    cfg_missing.bank_id = Some("bank-does-not-exist".into());
    assert_eq!(
        startup_check(&cfg_missing, &expected)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_BANK_UNAVAILABLE
    );

    let mut cfg_archived = base_config(server_banks.base_url.clone(), tok);
    cfg_archived.bank_id = Some("bank-archived".into());
    assert_eq!(
        startup_check(&cfg_archived, &expected)
            .await
            .unwrap_err()
            .exit_code(),
        EXIT_BANK_UNAVAILABLE
    );
}

#[tokio::test]
async fn startup_ignores_http_https_all_proxy_env_vars() {
    const CHILD_ENDPOINT_ENV: &str = "RSIA_BRIDGE_STARTUP_PROXY_TEST_ENDPOINT";
    const CHILD_TOKEN_FILE_ENV: &str = "RSIA_BRIDGE_STARTUP_PROXY_TEST_TOKEN_FILE";

    if let (Ok(endpoint), Ok(token_file)) = (
        std::env::var(CHILD_ENDPOINT_ENV),
        std::env::var(CHILD_TOKEN_FILE_ENV),
    ) {
        let expected = default_expected();
        let cfg = base_config(endpoint, PathBuf::from(token_file));
        let verified = startup_check_with_env(&cfg, &expected, |_| None)
            .await
            .expect("startup must bypass proxy env vars");
        assert_eq!(verified.caller.role, "agent");
        return;
    }

    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let server = RunningMock::spawn(mock_config_with_banks(None, &expected)).await;
    let tok = write_token_file(
        dir.path(),
        "agent.tok",
        AGENT_BRIDGE_TOKEN.as_bytes(),
        0o600,
    );

    // Counting fake proxy listener that records every attempted connection.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!(
        "http://127.0.0.1:{}",
        proxy_listener.local_addr().unwrap().port()
    );
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_task = proxy_hits.clone();
    let proxy_task = tokio::spawn(async move {
        loop {
            if let Ok((mut stream, _)) = proxy_listener.accept().await {
                proxy_hits_task.fetch_add(1, Ordering::SeqCst);
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut stream,
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            }
        }
    });

    let endpoint = server.base_url.clone();
    let tok_str = tok.to_string_lossy().into_owned();
    let proxy_url_child = proxy_url.clone();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "startup_ignores_http_https_all_proxy_env_vars",
                "--nocapture",
            ])
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("HTTP_PROXY", &proxy_url_child)
            .env("HTTPS_PROXY", &proxy_url_child)
            .env("ALL_PROXY", &proxy_url_child)
            .env("http_proxy", &proxy_url_child)
            .env("https_proxy", &proxy_url_child)
            .env("all_proxy", &proxy_url_child)
            .env(CHILD_ENDPOINT_ENV, &endpoint)
            .env(CHILD_TOKEN_FILE_ENV, &tok_str)
            .output()
            .expect("spawn child proxy test")
    })
    .await
    .unwrap();
    proxy_task.abort();

    assert!(
        output.status.success(),
        "startup child failed under proxy env vars:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "startup health check must never contact HTTP_PROXY/HTTPS_PROXY/ALL_PROXY"
    );
}

#[tokio::test]
async fn startup_refuses_307_and_302_redirects_without_forwarding_token() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let tok = write_token_file(
        dir.path(),
        "agent.tok",
        AGENT_BRIDGE_TOKEN.as_bytes(),
        0o600,
    );

    // Second listener that must receive zero requests and zero bearer tokens.
    let second_hits = Arc::new(AtomicUsize::new(0));
    let second_saw_token = Arc::new(AtomicUsize::new(0));
    let sh = second_hits.clone();
    let st = second_saw_token.clone();
    let exp_second = expected.clone();
    let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_base = format!(
        "http://127.0.0.1:{}",
        second_listener.local_addr().unwrap().port()
    );
    let second_app = Router::new().route(
        "/v2/health",
        get(move |headers: HeaderMap| {
            let sh = sh.clone();
            let st = st.clone();
            let exp = exp_second.clone();
            async move {
                sh.fetch_add(1, Ordering::SeqCst);
                if headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.contains(AGENT_BRIDGE_TOKEN))
                {
                    st.fetch_add(1, Ordering::SeqCst);
                }
                Json(json!({
                    "version": exp.version,
                    "git_sha": exp.git_sha,
                    "schema_digests": exp.schema_digests,
                    "guarantee_tier": "default_local_single_tenant",
                    "capability_level": "tool_only",
                    "host_claims": "none (reference_host_structural_only)",
                    "bank_epoch_id": null,
                    "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
                    "caller": {
                        "actor": "claude-code",
                        "role": "agent",
                        "host_class": "claude-code",
                        "ingress": "mcp_bridge"
                    },
                    "credential_isolation": "attribution_only",
                    "self_approval_prevented": false,
                    "credential_reachability": {"status": "unmeasured"},
                    "eval_arm_sha256": null,
                    "memory_banks": null,
                    "delivery_mismatch": null
                }))
            }
        }),
    );
    let second_srv = tokio::spawn(async move {
        let _ = axum::serve(second_listener, second_app).await;
    });

    for status in [StatusCode::TEMPORARY_REDIRECT, StatusCode::FOUND] {
        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_ep = format!(
            "http://127.0.0.1:{}",
            redirect_listener.local_addr().unwrap().port()
        );
        let location = format!("{second_base}/v2/health");
        let redirect_app = Router::new().route(
            "/v2/health",
            get(move || {
                let loc = location.clone();
                async move { (status, [("location", loc)], "") }
            }),
        );
        let redirect_srv = tokio::spawn(async move {
            let _ = axum::serve(redirect_listener, redirect_app).await;
        });

        let err =
            startup_check_with_env(&base_config(redirect_ep, tok.clone()), &expected, |_| None)
                .await
                .expect_err("startup must refuse HTTP redirect");
        redirect_srv.abort();
        assert_eq!(
            err,
            BridgeError::VersionOrDigestMismatch,
            "redirect status {status} must fail startup with VersionOrDigestMismatch"
        );
    }

    second_srv.abort();
    assert_eq!(
        second_hits.load(Ordering::SeqCst),
        0,
        "redirect target must receive 0 requests on 307/302"
    );
    assert_eq!(
        second_saw_token.load(Ordering::SeqCst),
        0,
        "bearer token must never be forwarded to redirect target"
    );
}

#[tokio::test]
async fn startup_enforces_256_kib_health_response_body_cap() {
    const MAX_HEALTH_BODY_BYTES: usize = 256 * 1024;
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let tok = write_token_file(
        dir.path(),
        "agent.tok",
        AGENT_BRIDGE_TOKEN.as_bytes(),
        0o600,
    );

    let base_json = serde_json::to_vec(&json!({
        "version": expected.version,
        "git_sha": expected.git_sha,
        "schema_digests": expected.schema_digests,
        "guarantee_tier": "default_local_single_tenant",
        "capability_level": "tool_only",
        "host_claims": "none (reference_host_structural_only)",
        "bank_epoch_id": null,
        "enabled_capabilities": ["host_surface_v3", "management_dispatch", "v1_tools"],
        "caller": {
            "actor": "claude-code",
            "role": "agent",
            "host_class": "claude-code",
            "ingress": "mcp_bridge"
        },
        "credential_isolation": "attribution_only",
        "self_approval_prevented": false,
        "credential_reachability": {"status": "unmeasured"},
        "eval_arm_sha256": null,
        "memory_banks": null,
        "delivery_mismatch": null
    }))
    .unwrap();
    assert!(base_json.len() < MAX_HEALTH_BODY_BYTES);

    // Exact 256 KiB valid JSON (trailing ASCII spaces) must be accepted.
    let mut exact_body = base_json.clone();
    exact_body.resize(MAX_HEALTH_BODY_BYTES, b' ');
    assert_eq!(exact_body.len(), MAX_HEALTH_BODY_BYTES);
    let exact_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exact_ep = format!(
        "http://127.0.0.1:{}",
        exact_listener.local_addr().unwrap().port()
    );
    let exact_srv = tokio::spawn(async move {
        let app = Router::new().route(
            "/v2/health",
            get(move || {
                let body = exact_body.clone();
                async move { (StatusCode::OK, [("content-type", "application/json")], body) }
            }),
        );
        let _ = axum::serve(exact_listener, app).await;
    });
    let ok = startup_check_with_env(&base_config(exact_ep, tok.clone()), &expected, |_| None).await;
    exact_srv.abort();
    assert!(
        ok.is_ok(),
        "health response at exact 256 KiB cap must succeed: {ok:?}"
    );

    // 256 KiB + 1 byte must be rejected with VersionOrDigestMismatch (exit 4).
    let mut over_body = base_json;
    over_body.resize(MAX_HEALTH_BODY_BYTES + 1, b' ');
    assert_eq!(over_body.len(), MAX_HEALTH_BODY_BYTES + 1);
    let over_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let over_ep = format!(
        "http://127.0.0.1:{}",
        over_listener.local_addr().unwrap().port()
    );
    let over_srv = tokio::spawn(async move {
        let app = Router::new().route(
            "/v2/health",
            get(move || {
                let body = over_body.clone();
                async move { (StatusCode::OK, [("content-type", "application/json")], body) }
            }),
        );
        let _ = axum::serve(over_listener, app).await;
    });
    let err = startup_check_with_env(&base_config(over_ep, tok), &expected, |_| None)
        .await
        .expect_err("health response over 256 KiB cap must fail");
    over_srv.abort();
    assert_eq!(err, BridgeError::VersionOrDigestMismatch);
    assert_eq!(err.exit_code(), EXIT_VERSION_OR_DIGEST_MISMATCH);
}

#[tokio::test]
async fn startup_omitted_bank_id_refuses_to_pick_first_when_multiple_active_banks_exist() {
    let dir = TempDir::new().unwrap();
    let expected = default_expected();
    let tok = write_token_file(
        dir.path(),
        "agent.tok",
        AGENT_BRIDGE_TOKEN.as_bytes(),
        0o600,
    );

    // 1. Two active banks without --bank-id -> discovered_bank must be None (never pick the first).
    let two_active = vec![
        MockBank {
            bank_id: "bank-active-1".into(),
            repo_id: "repo-demo".into(),
            bank_label: "first".into(),
            bank_epoch_id: "epoch-001".into(),
            state: "active".into(),
            allow_host_scope_promotion: true,
        },
        MockBank {
            bank_id: "bank-active-2".into(),
            repo_id: "repo-demo".into(),
            bank_label: "second".into(),
            bank_epoch_id: "epoch-002".into(),
            state: "active".into(),
            allow_host_scope_promotion: true,
        },
    ];
    let srv_two = RunningMock::spawn(mock_config_with_banks(Some(two_active), &expected)).await;
    let started_two = startup_check_with_env(
        &base_config(srv_two.base_url.clone(), tok.clone()),
        &expected,
        |_| None,
    )
    .await
    .expect("startup without --bank-id must succeed even with multiple active banks");
    assert_eq!(started_two.selected_bank, None);
    assert_eq!(
        started_two.discovered_bank, None,
        "omitted --bank-id must NOT auto-select the first bank when >= 2 active banks exist"
    );

    // 2. Contrast: 1 active + 1 archived without --bank-id -> discovers the single active bank.
    let one_active = vec![
        MockBank {
            bank_id: "bank-archived-1".into(),
            repo_id: "repo-demo".into(),
            bank_label: "old".into(),
            bank_epoch_id: "epoch-000".into(),
            state: "archived".into(),
            allow_host_scope_promotion: false,
        },
        MockBank {
            bank_id: "bank-solo-active".into(),
            repo_id: "repo-demo".into(),
            bank_label: "current".into(),
            bank_epoch_id: "epoch-010".into(),
            state: "active".into(),
            allow_host_scope_promotion: true,
        },
    ];
    let srv_one = RunningMock::spawn(mock_config_with_banks(Some(one_active), &expected)).await;
    let started_one = startup_check_with_env(
        &base_config(srv_one.base_url.clone(), tok),
        &expected,
        |_| None,
    )
    .await
    .expect("startup with one active and one archived bank must succeed");
    assert_eq!(started_one.selected_bank, None);
    let discovered = started_one
        .discovered_bank
        .as_ref()
        .expect("single active bank must be auto-discovered");
    assert_eq!(discovered.bank_id, "bank-solo-active");
    assert_eq!(discovered.bank_epoch_id, "epoch-010");
}
