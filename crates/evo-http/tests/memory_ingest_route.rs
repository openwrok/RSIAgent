//! End-to-end HTTP tests for `POST /v1/host/memory/ingest_trace`, the 2 MiB
//! sub-router, unified 413 JSON responses, domain 409/410 code preservation,
//! and `plan2:D-38` write-lock timeout handling (plan2:A1-05, plan2:A1-11, plan2:A1-15,
//! plan2:AM-42, plan2:D-38, plan2:D-64, plan2:RV-61, plan2:RV-69).

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use evo_core::contract::{CapabilityLevel, HostCapabilities, SystemSnapshot};
use evo_core::{Context, Role, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{
    AuthIdentity, AuthRegistry, GATEWAY_HOST_ACTOR, HttpState, IDENTITIES_SCHEMA_V1,
    MAX_HTTP_BODY_BYTES, MAX_INGEST_BODY_BYTES, ServeAuthEnv, current_effective_uid,
    load_serve_auth_registry_with_euid, router, typed_route_tool_source,
};
use evo_storage::Store;
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::ids::session_scope_id;
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use tower::ServiceExt;

const NS: &str = "ns_vec";
const EVALUATOR_ACTOR: &str = "evaluator";
const AGENT_TOKEN: &str = "INGEST-AGENT-TOKEN-0123456789";
const HOST_CLAUDE_TOKEN: &str = "INGEST-HOST-CLAUDE-0123456789";
const HOST_CODEX_TOKEN: &str = "INGEST-HOST-CODEX-01234567890";
const OBSERVER_TOKEN: &str = "INGEST-OBSERVER-TOK-012345678";
const ADMIN_TOKEN: &str = "INGEST-ADMIN-TOKEN-0123456789";
const EVALUATOR_TOKEN: &str = "INGEST-EVAL-TOKEN-01234567890";
const SINGLE_HOST_TOKEN: &str = "INGEST-SINGLE-HOST-0123456789";

struct Fixture {
    _dir: tempfile::TempDir,
    db_path: PathBuf,
    store: Store,
    app: axum::Router,
    bank_id: String,
    bank_epoch_id: String,
}

fn private_tempdir() -> tempfile::TempDir {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().unwrap()
}

fn write_mode_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn test_prepare_config() -> CompleteHostPrepareConfig {
    let legacy = HostPrepareConfig {
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            mandatory_context_digest: hash(b"mandatory"),
            tools: vec![],
        },
        host_surface_id: "unused-surface".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        evolution_enabled: false,
        capability_level: CapabilityLevel::ToolOnly,
    };
    CompleteHostPrepareConfig::from_producer(&legacy, typed_route_tool_source().unwrap()).unwrap()
}

async fn build_multi_identity_fixture() -> Fixture {
    let dir = private_tempdir();
    let euid = current_effective_uid().unwrap();

    let agent_file = dir.path().join("agent.tok");
    let agent2_file = dir.path().join("agent2.tok");
    let host_claude_file = dir.path().join("host-claude.tok");
    let host_codex_file = dir.path().join("host-codex.tok");
    let obs_file = dir.path().join("obs.tok");
    write_mode_file(&agent_file, AGENT_TOKEN.as_bytes());
    write_mode_file(&agent2_file, b"INGEST-AGENT2-TOKEN-012345678");
    write_mode_file(&host_claude_file, HOST_CLAUDE_TOKEN.as_bytes());
    write_mode_file(&host_codex_file, HOST_CODEX_TOKEN.as_bytes());
    write_mode_file(&obs_file, OBSERVER_TOKEN.as_bytes());

    let id_path = dir.path().join("identities.json");
    let doc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS,
        "identities": [
            {
                "role": "agent",
                "actor": "agent-a",
                "token_file": agent_file.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            },
            {
                "role": "agent",
                "actor": "agent-codex",
                "token_file": agent2_file.to_str().unwrap(),
                "host_class": "codex",
                "ingress": "http"
            },
            {
                "role": "host",
                "actor": "claude-code-host",
                "token_file": host_claude_file.to_str().unwrap(),
                "host_class": "claude-code"
            },
            {
                "role": "host",
                "actor": "codex-host",
                "token_file": host_codex_file.to_str().unwrap(),
                "host_class": "codex"
            },
            {
                "role": "observer",
                "actor": "hub",
                "token_file": obs_file.to_str().unwrap()
            }
        ]
    })
    .to_string();
    write_mode_file(&id_path, doc.as_bytes());

    let env = ServeAuthEnv {
        identities_file: Some(id_path.as_os_str().to_owned()),
        admin_token: Some(OsString::from(ADMIN_TOKEN)),
        evaluator_token: Some(OsString::from(EVALUATOR_TOKEN)),
        ..ServeAuthEnv::default()
    };
    let auth = load_serve_auth_registry_with_euid(&env, NS, "agent-a", EVALUATOR_ACTOR, euid)
        .expect("load multi-identity auth registry");

    let db_path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let host_ctx = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let admin_ctx = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let eval_ctx = Context::new(NS, EVALUATOR_ACTOR, Role::Evaluator).unwrap();

    let prepare_config = test_prepare_config();

    let mut session = store.session().await.unwrap();
    let created = session
        .create_memory_bank(
            &admin_ctx,
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "bank-create".into(),
                repo_id: "repo-demo".into(),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session
        .configure_memory_bank(
            &admin_ctx,
            &ConfigureBankRequest {
                request_key: "bank-enable".into(),
                bank_id: created.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    session
        .put(
            &admin_ctx,
            "artifact",
            "run-claude-session",
            "agent-a",
            &json!({
                "id": "run-claude-session",
                "owner": "agent-a",
                "goal": "g",
                "snapshot_id": "snapshot",
                "improver_version": "unavailable",
                "capabilities": [],
                "status": "prepared",
                "source": "trusted_host_snapshot",
                "created_at": 1,
                "host_class": "claude-code",
                "ingress": "mcp_bridge",
                "session_id": "00000000000000000000000000000000"
            }),
        )
        .await
        .unwrap();
    session
        .put_edge(
            &admin_ctx,
            "artifact",
            "run-claude-session",
            "artifact",
            "snapshot",
        )
        .await
        .unwrap();
    session
        .put(
            &admin_ctx,
            "artifact",
            "run-claude-nosess",
            "agent-a",
            &json!({
                "id": "run-claude-nosess",
                "owner": "agent-a",
                "goal": "g",
                "snapshot_id": "snapshot",
                "improver_version": "unavailable",
                "capabilities": [],
                "status": "prepared",
                "source": "trusted_host_snapshot",
                "created_at": 1,
                "host_class": "claude-code",
                "ingress": "http"
            }),
        )
        .await
        .unwrap();
    session
        .put_edge(
            &admin_ctx,
            "artifact",
            "run-claude-nosess",
            "artifact",
            "snapshot",
        )
        .await
        .unwrap();
    session
        .put(
            &admin_ctx,
            "artifact",
            "run-single-legacy",
            "agent-a",
            &json!({
                "id": "run-single-legacy",
                "owner": "agent-a",
                "goal": "g",
                "snapshot_id": "snapshot",
                "improver_version": "unavailable",
                "capabilities": [],
                "status": "prepared",
                "source": "trusted_host_snapshot",
                "created_at": 1
            }),
        )
        .await
        .unwrap();
    session
        .put_edge(
            &admin_ctx,
            "artifact",
            "run-single-legacy",
            "artifact",
            "snapshot",
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    let service = HostService::new(store.clone(), host_ctx).unwrap();
    let management = ManagementDispatcher::new(store.clone(), vec![admin_ctx, eval_ctx]).unwrap();
    let app = router(HttpState {
        service,
        prepare_config,
        auth,
        management,
    });

    Fixture {
        _dir: dir,
        db_path,
        store,
        app,
        bank_id: created.bank_id,
        bank_epoch_id: created.bank_epoch_id,
    }
}

async fn send_raw(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: String,
) -> (StatusCode, Option<String>, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body for {method} {uri} (status={status}), got {:?}: {e}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, content_type, value)
}

fn sample_ingest_payload(f: &Fixture, ingest_id: &str, run_id: &str, scope_id: &str) -> Value {
    json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": f.bank_id,
        "bank_epoch_id": f.bank_epoch_id,
        "ingest_id": ingest_id,
        "run_id": run_id,
        "scope_id": scope_id,
        "role_tag": "main",
        "trace_events": [
            {
                "event_index": 0,
                "kind": "tool_call",
                "role": "assistant",
                "tool_class": "exec",
                "call_id": "call-1",
                "command": "cargo test -p demo",
                "path": null,
                "outcome": null,
                "exit_code": null,
                "content": null
            },
            {
                "event_index": 1,
                "kind": "tool_result",
                "role": null,
                "tool_class": "exec",
                "call_id": "call-1",
                "command": null,
                "path": null,
                "outcome": "ok",
                "exit_code": 0,
                "content": "test result: ok. 3 passed; 0 failed"
            }
        ],
        "workspace_diff_attachment": null
    })
}

fn padded_json(value: &Value, target_bytes: usize) -> String {
    let base = value.to_string();
    assert!(
        base.len() <= target_bytes,
        "base len {} exceeds target {target_bytes}",
        base.len()
    );
    let pad = target_bytes - base.len();
    format!("{base}{}", " ".repeat(pad))
}

async fn count_rows(db_path: &Path, table: &str) -> i64 {
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
        .fetch_one(&mut conn)
        .await
        .unwrap()
}

#[tokio::test]
async fn ingest_trace_2mib_subrouter_and_64kib_root_routes_return_json_413() {
    let f = build_multi_identity_fixture().await;

    // 1. 65,537 B (>64 KiB, <2 MiB) on ingest_trace bypasses the 64 KiB root limit and reaches the handler
    //    (refused with 409 extraction_disabled by the master kill-switch, never 413 payload_too_large).
    let over_64k = padded_json(
        &sample_ingest_payload(&f, "ing-over-64k", "run-claude-session", "proj:a115"),
        MAX_HTTP_BODY_BYTES + 1,
    );
    let (status, _, body) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        over_64k,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");
    assert_eq!(body, json!({"error": {"code": "extraction_disabled"}}));

    // 2. Exact 2 MiB (2,097,152 B) on ingest_trace also passes the 2 MiB body cap and hits the handler.
    let exact_2m = padded_json(
        &sample_ingest_payload(&f, "ing-exact-2m", "run-claude-session", "proj:a115b"),
        MAX_INGEST_BODY_BYTES,
    );
    assert_eq!(exact_2m.len(), MAX_INGEST_BODY_BYTES);
    let (status, _, body) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        exact_2m,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "body={body}");
    assert_eq!(body, json!({"error": {"code": "extraction_disabled"}}));
    assert_eq!(count_rows(&f.db_path, "memory_ingests").await, 0);

    let ingests_before = count_rows(&f.db_path, "memory_ingests").await;

    // 3. 2 MiB + 1 B (2,097,153 B) on ingest_trace -> 413 JSON payload_too_large.
    let over_2m = padded_json(
        &sample_ingest_payload(&f, "ing-over-2m", "run-claude-session", "proj:a115c"),
        MAX_INGEST_BODY_BYTES + 1,
    );
    assert_eq!(over_2m.len(), MAX_INGEST_BODY_BYTES + 1);
    let (status, ct, body) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        over_2m,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(ct.as_deref().unwrap_or("").contains("application/json"));
    assert_eq!(body, json!({"error": {"code": "payload_too_large"}}));

    // 4. Root routes with 64 KiB + 1 B still hit the 64 KiB cap and return JSON 413.
    let root_over_64k = padded_json(&json!({"k": "v"}), MAX_HTTP_BODY_BYTES + 1);
    for (path, token) in [
        ("/v1/host/trace", HOST_CLAUDE_TOKEN),
        ("/v1/host/snapshot", HOST_CLAUDE_TOKEN),
        ("/v1/host/application", HOST_CLAUDE_TOKEN),
        ("/v1/manage/memory.bank.create", ADMIN_TOKEN),
        ("/v1/manage/view.runs.list", OBSERVER_TOKEN),
        ("/v1/tools/prepare", AGENT_TOKEN),
    ] {
        let (status, ct, body) = send_raw(
            &f.app,
            "POST",
            path,
            Some(token),
            &[],
            root_over_64k.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "path={path}");
        assert!(
            ct.as_deref().unwrap_or("").contains("application/json"),
            "path={path} ct={ct:?}"
        );
        assert_eq!(
            body,
            json!({"error": {"code": "payload_too_large"}}),
            "path={path}"
        );
    }

    assert_eq!(
        count_rows(&f.db_path, "memory_ingests").await,
        ingests_before
    );
    assert_eq!(count_rows(&f.db_path, "root_budget_calls").await, 0);
}

#[tokio::test]
async fn ingest_trace_auth_roles_host_scoping_and_closed_wire_validation() {
    let f = build_multi_identity_fixture().await;
    let valid = sample_ingest_payload(&f, "ing-auth", "run-claude-session", "proj:auth");

    // 1. Missing token -> 401; invalid token -> 401; identity header -> 403.
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        None,
        &[],
        valid.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(b, json!({"error": {"code": "bearer_token_required"}}));

    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some("WRONG-TOKEN-0123456789012345"),
        &[],
        valid.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(b, json!({"error": {"code": "invalid_bearer_token"}}));

    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[("x-role", "host")],
        valid.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(b, json!({"error": {"code": "identity_headers_forbidden"}}));

    // 2. Non-Host tokens get 403 forbidden even on malformed JSON.
    for token in [AGENT_TOKEN, OBSERVER_TOKEN, ADMIN_TOKEN, EVALUATOR_TOKEN] {
        for payload in [valid.to_string(), "{malformed".into()] {
            let (s, _, b) = send_raw(
                &f.app,
                "POST",
                "/v1/host/memory/ingest_trace",
                Some(token),
                &[],
                payload,
            )
            .await;
            assert_eq!(s, StatusCode::FORBIDDEN);
            assert_eq!(b, json!({"error": {"code": "forbidden"}}));
        }
    }

    // 3. Body identity -> 403; duplicate key, unknown key, missing nullable key -> 400 payload;
    //    reserved sess: prefix -> 400 reserved_scope_prefix; RV-69 file_change tool_class -> 400 invalid_input.
    let mut with_actor = valid.clone();
    with_actor["actor"] = json!("spoofed");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        with_actor.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(b, json!({"error": {"code": "body_identity_forbidden"}}));

    let mut unknown = valid.clone();
    unknown["extra"] = json!(1);
    let mut missing_nullable = valid.clone();
    missing_nullable["trace_events"][0]
        .as_object_mut()
        .unwrap()
        .remove("path");
    let dup =
        r#"{"schema_version":"rsia.memory_ingest.v1","schema_version":"rsia.memory_ingest.v1"}"#
            .to_string();
    for bad in [unknown.to_string(), missing_nullable.to_string(), dup] {
        let (s, _, b) = send_raw(
            &f.app,
            "POST",
            "/v1/host/memory/ingest_trace",
            Some(HOST_CLAUDE_TOKEN),
            &[],
            bad,
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(
            b,
            json!({"error": {"code": "invalid_memory_ingest_trace_payload"}})
        );
    }

    let mut reserved = valid.clone();
    reserved["scope_id"] = json!("sess:00000000000000000000000000000000");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        reserved.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(b, json!({"error": {"code": "reserved_scope_prefix"}}));

    let mut bad_fc = valid.clone();
    bad_fc["trace_events"][0]["kind"] = json!("file_change");
    bad_fc["trace_events"][0]["tool_class"] = json!("exec");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        bad_fc.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(b, json!({"error": {"code": "invalid_input"}}));

    // 4. Unknown run, cross-host run, and host_class-less run all produce byte-identical 404 not_found.
    let missing_run = sample_ingest_payload(&f, "ing-404-a", "run-does-not-exist", "proj:auth");
    let legacy_run = sample_ingest_payload(&f, "ing-404-b", "run-single-legacy", "proj:auth");
    let (s1, _, b1) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        missing_run.to_string(),
    )
    .await;
    let (s2, _, b2) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CODEX_TOKEN),
        &[],
        valid.to_string(),
    )
    .await;
    let (s3, _, b3) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        legacy_run.to_string(),
    )
    .await;
    assert_eq!(
        (s1, s2, s3),
        (
            StatusCode::NOT_FOUND,
            StatusCode::NOT_FOUND,
            StatusCode::NOT_FOUND
        )
    );
    assert_eq!(b1, json!({"error": {"code": "not_found"}}));
    assert_eq!(b1, b2);
    assert_eq!(b1, b3);

    // 5. Single-identity Host (no host_class) -> 404 not_found, zero writes.
    let single_auth = AuthRegistry::from_plaintext(vec![(
        SINGLE_HOST_TOKEN.into(),
        AuthIdentity::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap(),
    )])
    .unwrap();
    let host_ctx = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let admin_ctx = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let single_app = router(HttpState {
        service: HostService::new(f.store.clone(), host_ctx).unwrap(),
        prepare_config: test_prepare_config(),
        auth: single_auth,
        management: ManagementDispatcher::new(f.store.clone(), vec![admin_ctx]).unwrap(),
    });
    let (s4, _, b4) = send_raw(
        &single_app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(SINGLE_HOST_TOKEN),
        &[],
        valid.to_string(),
    )
    .await;
    assert_eq!(s4, StatusCode::NOT_FOUND);
    assert_eq!(b4, json!({"error": {"code": "not_found"}}));

    assert_eq!(count_rows(&f.db_path, "memory_ingests").await, 0);
    assert_eq!(count_rows(&f.db_path, "memory_records").await, 0);
}

#[tokio::test]
async fn ingest_trace_domain_codes_replay_session_archive_revocation_and_capacity() {
    let f = build_multi_identity_fixture().await;
    let admin_ctx = Context::new(NS, "service-admin", Role::Admin).unwrap();

    // 1. Stale bank_epoch_id -> 409 epoch_mismatch.
    let mut stale = sample_ingest_payload(&f, "ing-ep", "run-claude-session", "@session");
    stale["bank_epoch_id"] = json!("bep_stale");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        stale.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(b, json!({"error": {"code": "epoch_mismatch"}}));

    // 2. @session on run without session_id -> 409 session_scope_unavailable, zero writes.
    let no_sess = sample_ingest_payload(&f, "ing-nosess", "run-claude-nosess", "@session");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        no_sess.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(b, json!({"error": {"code": "session_scope_unavailable"}}));
    assert_eq!(count_rows(&f.db_path, "memory_ingests").await, 0);

    // 3. Bank has extraction_enabled = true while master kill-switch EXTRACTION_RULES_FINAL = false:
    //    real HTTP POST /v1/host/memory/ingest_trace MUST return 409 extraction_disabled with zero writes.
    const { assert!(!evo_engine::memory_extract::candidates::EXTRACTION_RULES_FINAL) };
    let mut watcher = SqliteConnection::connect(&format!("sqlite://{}", f.db_path.display()))
        .await
        .unwrap();
    let bank_flag: i64 =
        sqlx::query_scalar("SELECT extraction_enabled FROM memory_banks WHERE bank_id=?")
            .bind(&f.bank_id)
            .fetch_one(&mut watcher)
            .await
            .unwrap();
    assert_eq!(bank_flag, 1, "bank extraction_enabled must be true");
    let data_ver_before: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut watcher)
        .await
        .unwrap();

    let first = sample_ingest_payload(&f, "ing-sess-1", "run-claude-session", "@session");
    let (s, _, b1) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        first.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "body={b1}");
    assert_eq!(b1, json!({"error": {"code": "extraction_disabled"}}));
    assert_eq!(count_rows(&f.db_path, "memory_ingests").await, 0);
    assert_eq!(count_rows(&f.db_path, "memory_records").await, 0);
    assert_eq!(count_rows(&f.db_path, "code_rounds").await, 0);
    assert_eq!(count_rows(&f.db_path, "memory_diff_events").await, 0);
    assert_eq!(count_rows(&f.db_path, "root_budget_calls").await, 0);
    let data_ver_after: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut watcher)
        .await
        .unwrap();
    assert_eq!(
        data_ver_after, data_ver_before,
        "zero writes on kill-switch refusal"
    );

    // 4. Seed one committed ingest row directly in storage to verify HTTP preflight idempotent replay (200)
    //    and payload-mismatch (409 ingest_payload_mismatch) still hold without running extraction.
    let parsed_first = evo_engine::memory_ingest::parse_ingest_request(&first).unwrap();
    let want_scope = session_scope_id(NS, "agent-a", "00000000000000000000000000000000").unwrap();
    let seeded_response = serde_json::to_string(&evo_storage::memory::ingest::IngestResponse {
        status: evo_storage::memory::ingest::IngestStatus::NoCandidates,
        ingest_id: "ing-sess-1".into(),
        bank_epoch_id: f.bank_epoch_id.clone(),
        commit_seq_range: None,
        records: Vec::new(),
        thread_id: None,
        round_seq: None,
        redactions: Default::default(),
        echo_spans_truncated: false,
        gap_reasons: Vec::new(),
        replayed: false,
    })
    .unwrap();
    {
        let mut conn = SqliteConnection::connect(&format!("sqlite://{}", f.db_path.display()))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO memory_ingests(\
             bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,source_ingress,\
             run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,echo_spans_json,\
             echo_spans_truncated,status,first_response_json,recorded_at_ms\
             ) VALUES(?,?,?,?,?,'mcp_bridge',?,?,?,?,'[]','[]',0,'no_candidates',?,1)",
        )
        .bind(&f.bank_id)
        .bind(&f.bank_epoch_id)
        .bind("ing-sess-1")
        .bind("claude-code-host")
        .bind("claude-code")
        .bind("run-claude-session")
        .bind(&want_scope)
        .bind("main")
        .bind(&parsed_first.payload_sha256)
        .bind(&seeded_response)
        .execute(&mut conn)
        .await
        .unwrap();
    }

    let (s, _, b_rep) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        first.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "body={b_rep}");
    assert_eq!(b_rep["replayed"], true);
    assert_eq!(b_rep["status"], "no_candidates");

    let mut mismatch = first.clone();
    mismatch["role_tag"] = json!("subagent");
    let (s, _, b_mm) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        mismatch.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(b_mm, json!({"error": {"code": "ingest_payload_mismatch"}}));

    // 5. Bank extraction_enabled = false -> 409 extraction_disabled; bank_archived -> 409 bank_archived.
    let cap_req = sample_ingest_payload(&f, "ing-cap-full", "run-claude-nosess", "proj:cap");
    {
        let mut session = f.store.session().await.unwrap();
        session
            .configure_memory_bank(
                &admin_ctx,
                &ConfigureBankRequest {
                    request_key: "bank-disable".into(),
                    bank_id: f.bank_id.clone(),
                    allow_host_scope_promotion: None,
                    extraction_enabled: Some(false),
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        cap_req.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(b, json!({"error": {"code": "extraction_disabled"}}));

    {
        let mut session = f.store.session().await.unwrap();
        session
            .archive_memory_bank(
                &admin_ctx,
                &ArchiveBankRequest {
                    request_key: "bank-archive".into(),
                    bank_id: f.bank_id.clone(),
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        cap_req.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(b, json!({"error": {"code": "bank_archived"}}));
    assert_eq!(count_rows(&f.db_path, "root_budget_calls").await, 0);
}

#[tokio::test]
async fn ingest_trace_http_with_echo_and_diff_secret_refuses_zero_writes_under_killswitch() {
    let f = build_multi_identity_fixture().await;

    let inner = "\nrecalled memory fact\n";
    let digest = hash(inner.as_bytes());
    let wrapper = format!(
        "<rsia_memory_context watermark=\"rsia-derived:{digest}\">{inner}</rsia_memory_context>"
    );
    let mut big_content = String::new();
    for _ in 0..160 {
        big_content.push_str(&wrapper);
    }
    big_content.push_str("test result: ok. 5 passed; 0 failed");

    let secret_token = "ghp_1234567890abcdef1234567890abcdef1234";
    let raw_diff = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n fn ok() {{}}\n+// token={secret_token}\n+fn added() {{}}\n"
    );
    let orig_patch_sha = hash(raw_diff.as_bytes());

    let req = json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": f.bank_id,
        "bank_epoch_id": f.bank_epoch_id,
        "ingest_id": "ing-echo-diff-killswitch",
        "run_id": "run-claude-session",
        "scope_id": "proj:echo",
        "role_tag": "main",
        "trace_events": [
            {
                "event_index": 0,
                "kind": "tool_call",
                "role": "assistant",
                "tool_class": "exec",
                "call_id": "c1",
                "command": "cargo test -p demo",
                "path": null,
                "outcome": null,
                "exit_code": null,
                "content": null
            },
            {
                "event_index": 1,
                "kind": "tool_result",
                "role": null,
                "tool_class": "exec",
                "call_id": "c1",
                "command": null,
                "path": null,
                "outcome": "ok",
                "exit_code": 0,
                "content": big_content
            }
        ],
        "workspace_diff_attachment": {
            "step_key": "step-1",
            "turn": 0,
            "pre_tree_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "post_tree_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "worktree_side": "none",
            "worktree_state_sha256": null,
            "diff": raw_diff,
            "patch_sha256": orig_patch_sha,
            "exact_replayable": true,
            "gap_reasons": []
        }
    });

    let (s, _, body) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        req.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "body={body}");
    assert_eq!(body, json!({"error": {"code": "extraction_disabled"}}));
    assert_eq!(count_rows(&f.db_path, "memory_ingests").await, 0);
    assert_eq!(count_rows(&f.db_path, "memory_records").await, 0);
    assert_eq!(count_rows(&f.db_path, "code_rounds").await, 0);
    assert_eq!(count_rows(&f.db_path, "root_budget_calls").await, 0);
}

async fn raw_http_exchange(
    addr: std::net::SocketAddr,
    header_block: &str,
    chunks: &[&[u8]],
) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(header_block.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    for chunk in chunks {
        if stream.write_all(chunk).await.is_err() {
            break;
        }
    }
    let _ = stream.flush().await;

    let raw = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut buf = Vec::new();
        let mut header_end = None;
        let mut content_len: Option<usize> = None;
        let mut tmp = [0u8; 4096];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let end = pos + 4;
                header_end = Some(end);
                let head = std::str::from_utf8(&buf[..pos]).unwrap();
                for line in head.lines().skip(1) {
                    if let Some((name, val)) = line.split_once(':')
                        && name.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = val.trim().parse::<usize>().ok();
                    }
                }
            }
            if let (Some(end), Some(len)) = (header_end, content_len)
                && buf.len() >= end + len
            {
                break;
            }
        }
        buf
    })
    .await
    .expect("server must respond immediately without waiting for unread request body");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body_bytes = &raw[split + 4..];
    let body: Value = serde_json::from_slice(body_bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body (status={status}), got {:?}: {e}",
            String::from_utf8_lossy(body_bytes)
        )
    });
    (status, body)
}

#[tokio::test]
async fn ingest_trace_authenticates_before_reading_request_body_and_enforces_chunked_2mib_cap() {
    let f = build_multi_identity_fixture().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn({
        let app = f.app.clone();
        async move {
            let _ = axum::serve(listener, app).await;
        }
    });

    // 1. Missing bearer token with Content-Length: 2 MiB and ZERO body bytes sent
    //    must fail immediately with 401 without waiting for or buffering the body.
    let (s, b) = raw_http_exchange(
        addr,
        &format!(
            "POST /v1/host/memory/ingest_trace HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {MAX_INGEST_BODY_BYTES}\r\n\r\n"
        ),
        &[],
    )
    .await;
    assert_eq!(s, 401, "body={b}");
    assert_eq!(b, json!({"error": {"code": "bearer_token_required"}}));

    // 2. Invalid bearer token with chunked transfer encoding and ZERO chunks sent -> immediate 401.
    let (s, b) = raw_http_exchange(
        addr,
        "POST /v1/host/memory/ingest_trace HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer WRONG-TOKEN-0123456789012345\r\nTransfer-Encoding: chunked\r\n\r\n",
        &[],
    )
    .await;
    assert_eq!(s, 401, "body={b}");
    assert_eq!(b, json!({"error": {"code": "invalid_bearer_token"}}));

    // 3. Non-Host token (Agent) with Content-Length: 2 MiB and ZERO body bytes sent -> immediate 403.
    let (s, b) = raw_http_exchange(
        addr,
        &format!(
            "POST /v1/host/memory/ingest_trace HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {AGENT_TOKEN}\r\nContent-Length: {MAX_INGEST_BODY_BYTES}\r\n\r\n"
        ),
        &[],
    )
    .await;
    assert_eq!(s, 403, "body={b}");
    assert_eq!(b, json!({"error": {"code": "forbidden"}}));

    // 4. Unauthenticated request with Content-Length > 2 MiB and ZERO body bytes -> immediate 401
    //    (auth precedes size check); authenticated Host with Content-Length > 2 MiB and ZERO body
    //    bytes -> immediate 413 payload_too_large without reading body bytes.
    let over_2m = MAX_INGEST_BODY_BYTES + 1;
    let (s, b) = raw_http_exchange(
        addr,
        &format!(
            "POST /v1/host/memory/ingest_trace HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {over_2m}\r\n\r\n"
        ),
        &[],
    )
    .await;
    assert_eq!(s, 401, "body={b}");
    assert_eq!(b, json!({"error": {"code": "bearer_token_required"}}));

    let (s, b) = raw_http_exchange(
        addr,
        &format!(
            "POST /v1/host/memory/ingest_trace HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {HOST_CLAUDE_TOKEN}\r\nContent-Length: {over_2m}\r\n\r\n"
        ),
        &[],
    )
    .await;
    assert_eq!(s, 413, "body={b}");
    assert_eq!(b, json!({"error": {"code": "payload_too_large"}}));

    // 5. Authenticated Host sending a chunked >2 MiB body (no Content-Length) -> 413 payload_too_large.
    let chunk_payload = " ".repeat(65_536);
    let one_chunk = format!("10000\r\n{chunk_payload}\r\n");
    let mut chunk_slices: Vec<&[u8]> = vec![one_chunk.as_bytes(); 33];
    chunk_slices.push(b"0\r\n\r\n");
    let (s, b) = raw_http_exchange(
        addr,
        &format!(
            "POST /v1/host/memory/ingest_trace HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {HOST_CLAUDE_TOKEN}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
        ),
        &chunk_slices,
    )
    .await;
    assert_eq!(s, 413, "body={b}");
    assert_eq!(b, json!({"error": {"code": "payload_too_large"}}));

    server.abort();
    assert_eq!(count_rows(&f.db_path, "memory_ingests").await, 0);
    assert_eq!(count_rows(&f.db_path, "root_budget_calls").await, 0);
}

async fn raw_http_exchange_delayed(
    addr: std::net::SocketAddr,
    header_block: &str,
    first_chunk: &[u8],
    delay: std::time::Duration,
    second_chunk: &[u8],
) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(header_block.as_bytes()).await.unwrap();
    stream.write_all(first_chunk).await.unwrap();
    stream.flush().await.unwrap();
    tokio::time::sleep(delay).await;
    stream.write_all(second_chunk).await.unwrap();
    stream.flush().await.unwrap();

    let raw = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut buf = Vec::new();
        let mut header_end = None;
        let mut content_len: Option<usize> = None;
        let mut tmp = [0u8; 4096];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let end = pos + 4;
                header_end = Some(end);
                let head = std::str::from_utf8(&buf[..pos]).unwrap();
                for line in head.lines().skip(1) {
                    if let Some((name, val)) = line.split_once(':')
                        && name.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = val.trim().parse::<usize>().ok();
                    }
                }
            }
            if let (Some(end), Some(len)) = (header_end, content_len)
                && buf.len() >= end + len
            {
                break;
            }
        }
        buf
    })
    .await
    .expect("server must respond promptly once the full body is received");

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body_bytes = &raw[split + 4..];
    let body: Value = serde_json::from_slice(body_bytes).unwrap_or_else(|e| {
        panic!(
            "expected JSON body (status={status}), got {:?}: {e}",
            String::from_utf8_lossy(body_bytes)
        )
    });
    (status, body)
}

#[tokio::test]
async fn slow_body_delivery_does_not_consume_d38_deadline_for_fresh_or_replayed_ingest() {
    let f = build_multi_identity_fixture().await;
    let admin_ctx = Context::new(NS, "service-admin", Role::Admin).unwrap();

    // Seed one committed ingest so same-key replay can be tested over a slow TCP body stream,
    // and also seed one unlinked service run (missing run -> snapshot edge) to verify HTTP preflight 404.
    let replay_req = sample_ingest_payload(&f, "ing-slow-replay", "run-claude-session", "@session");
    let parsed_replay = evo_engine::memory_ingest::parse_ingest_request(&replay_req).unwrap();
    let want_scope = session_scope_id(NS, "agent-a", "00000000000000000000000000000000").unwrap();
    let seeded_response = serde_json::to_string(&evo_storage::memory::ingest::IngestResponse {
        ingest_id: "ing-slow-replay".into(),
        status: evo_storage::memory::ingest::IngestStatus::NoCandidates,
        bank_epoch_id: f.bank_epoch_id.clone(),
        commit_seq_range: None,
        records: Vec::new(),
        thread_id: None,
        round_seq: None,
        redactions: Default::default(),
        echo_spans_truncated: false,
        gap_reasons: Vec::new(),
        replayed: false,
    })
    .unwrap();
    {
        let mut conn = SqliteConnection::connect(&format!("sqlite://{}", f.db_path.display()))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO memory_ingests(\
             bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,source_ingress,\
             run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,echo_spans_json,\
             echo_spans_truncated,status,first_response_json,recorded_at_ms\
             ) VALUES(?,?,?,?,?,'mcp_bridge',?,?,?,?,'[]','[]',0,'no_candidates',?,1)",
        )
        .bind(&f.bank_id)
        .bind(&f.bank_epoch_id)
        .bind("ing-slow-replay")
        .bind("claude-code-host")
        .bind("claude-code")
        .bind("run-claude-session")
        .bind(&want_scope)
        .bind("main")
        .bind(&parsed_replay.payload_sha256)
        .bind(&seeded_response)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &admin_ctx,
                "artifact",
                "run-claude-unlinked",
                "agent-a",
                &json!({
                    "id": "run-claude-unlinked",
                    "owner": "agent-a",
                    "goal": "g",
                    "snapshot_id": "snapshot",
                    "improver_version": "unavailable",
                    "capabilities": [],
                    "status": "prepared",
                    "source": "trusted_host_snapshot",
                    "created_at": 1,
                    "host_class": "claude-code",
                    "ingress": "http"
                }),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn({
        let app = f.app.clone();
        async move {
            let _ = axum::serve(listener, app).await;
        }
    });

    // Exceeds the 1,400 ms hard processing deadline (plan2:D-38) while streaming the request body.
    let slow_delay = std::time::Duration::from_millis(1_550);

    // 1. Slow-sent same-key replay succeeds with 200 OK (not 503 extraction_budget_exceeded).
    let replay_bytes = replay_req.to_string().into_bytes();
    let mid_replay = replay_bytes.len() / 2;
    let replay_head = format!(
        "POST /v1/host/memory/ingest_trace HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {HOST_CLAUDE_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        replay_bytes.len()
    );
    let (s, b) = raw_http_exchange_delayed(
        addr,
        &replay_head,
        &replay_bytes[..mid_replay],
        slow_delay,
        &replay_bytes[mid_replay..],
    )
    .await;
    assert_eq!(s, 200, "slow same-key replay must not hit 503; body={b}");
    assert_eq!(b["replayed"], true);
    assert_eq!(b["status"], "no_candidates");

    // 2. Slow-sent fresh valid request completes preflight cleanly and reaches the kill-switch
    //    (409 extraction_disabled, not 503 extraction_budget_exceeded).
    let fresh_req = sample_ingest_payload(&f, "ing-slow-fresh", "run-claude-session", "proj:slow");
    let fresh_bytes = fresh_req.to_string().into_bytes();
    let mid_fresh = fresh_bytes.len() / 2;
    let fresh_head = format!(
        "POST /v1/host/memory/ingest_trace HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {HOST_CLAUDE_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        fresh_bytes.len()
    );
    let (s, b) = raw_http_exchange_delayed(
        addr,
        &fresh_head,
        &fresh_bytes[..mid_fresh],
        slow_delay,
        &fresh_bytes[mid_fresh..],
    )
    .await;
    assert_eq!(
        s, 409,
        "slow fresh request must reach kill-switch instead of 503; body={b}"
    );
    assert_eq!(b, json!({"error": {"code": "extraction_disabled"}}));

    // 3. Unlinked service run (missing run -> snapshot edge) fails preflight with 404 not_found
    //    rather than falling through to 409 extraction_disabled.
    let unlinked_req =
        sample_ingest_payload(&f, "ing-unlinked-edge", "run-claude-unlinked", "proj:edge");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        unlinked_req.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "body={b}");
    assert_eq!(b, json!({"error": {"code": "not_found"}}));

    server.abort();
    assert_eq!(count_rows(&f.db_path, "memory_ingests").await, 1);
    assert_eq!(count_rows(&f.db_path, "root_budget_calls").await, 0);
}

/// Real HTTP end-to-end verification on an archived service run across
/// `POST /v1/host/memory/ingest_trace`, session `POST /v1/host/trace`, and
/// scoped `POST /v1/tools/inspect` (`plan2:A1-17`, `plan2:AM-50`, `plan2:RV-61`).
#[tokio::test]
async fn ingest_trace_and_host_routes_on_archived_service_run_enforce_410_replay_and_host_scoping()
{
    let f = build_multi_identity_fixture().await;
    let first = sample_ingest_payload(&f, "ing-pre-arch", "run-claude-session", "@session");
    let parsed_first = evo_engine::memory_ingest::parse_ingest_request(&first).unwrap();
    let want_scope = session_scope_id(NS, "agent-a", "00000000000000000000000000000000").unwrap();
    let seeded_response = serde_json::to_string(&evo_storage::memory::ingest::IngestResponse {
        status: evo_storage::memory::ingest::IngestStatus::Committed,
        ingest_id: "ing-pre-arch".into(),
        bank_epoch_id: f.bank_epoch_id.clone(),
        commit_seq_range: Some([1, 1]),
        records: Vec::new(),
        thread_id: None,
        round_seq: None,
        redactions: Default::default(),
        echo_spans_truncated: false,
        gap_reasons: Vec::new(),
        replayed: false,
    })
    .unwrap();
    {
        let mut conn = SqliteConnection::connect(&format!("sqlite://{}", f.db_path.display()))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO memory_ingests(\
             bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,source_ingress,\
             run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,echo_spans_json,\
             echo_spans_truncated,status,first_response_json,recorded_at_ms\
             ) VALUES(?,?,?,?,?,'mcp_bridge',?,?,?,?,'[]','[]',0,'committed',?,1)",
        )
        .bind(&f.bank_id)
        .bind(&f.bank_epoch_id)
        .bind("ing-pre-arch")
        .bind("claude-code-host")
        .bind("claude-code")
        .bind("run-claude-session")
        .bind(&want_scope)
        .bind("main")
        .bind(&parsed_first.payload_sha256)
        .bind(&seeded_response)
        .execute(&mut conn)
        .await
        .unwrap();
    }

    // Archive `run-claude-session` (seeded with created_at=1) via HTTP `memory.cleanup.run`.
    let (s, _, accepted) = send_raw(
        &f.app,
        "POST",
        "/v1/manage/memory.cleanup.run",
        Some(ADMIN_TOKEN),
        &[],
        json!({
            "request_key": "http-arch-ingest-run",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        })
        .to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "accepted={accepted}");
    let job_id = accepted["id"].as_str().unwrap().to_owned();
    let status_uri = format!("/v1/manage/jobs/{job_id}");
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    let done = loop {
        let (st, _, view) = send_raw(
            &f.app,
            "GET",
            &status_uri,
            Some(ADMIN_TOKEN),
            &[],
            String::new(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "view={view}");
        if view["state"] == "succeeded" {
            break view;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "cleanup timed out: {view}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    assert!(
        done["result"]["runs_archived"].as_u64().unwrap() >= 1,
        "done={done}"
    );

    let mut watcher = SqliteConnection::connect(&format!("sqlite://{}", f.db_path.display()))
        .await
        .unwrap();
    let ver_before: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut watcher)
        .await
        .unwrap();

    // 1. Pre-archive same-key same-payload replay -> HTTP 200 with replayed=true.
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        first.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "body={b}");
    assert_eq!(b["replayed"], true);
    assert_eq!(b["status"], "committed");

    // 2. Pre-archive same-key mismatched payload -> HTTP 409 ingest_payload_mismatch.
    let mut mismatch = first.clone();
    mismatch["role_tag"] = json!("subagent");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        mismatch.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "body={b}");
    assert_eq!(b, json!({"error": {"code": "ingest_payload_mismatch"}}));

    // 3. New ingest_id on archived run -> HTTP 410 run_archived with zero writes.
    let fresh = sample_ingest_payload(&f, "ing-post-arch", "run-claude-session", "@session");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        fresh.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::GONE, "body={b}");
    assert_eq!(b, json!({"error": {"code": "run_archived"}}));

    // 4. Stale bank_epoch_id -> HTTP 409 epoch_mismatch.
    let mut stale_ep = fresh.clone();
    stale_ep["bank_epoch_id"] = json!("bep_stale_arch");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        stale_ep.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "body={b}");
    assert_eq!(b, json!({"error": {"code": "epoch_mismatch"}}));

    // 5. Cross-host caller -> HTTP 404 not_found (never 410).
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/memory/ingest_trace",
        Some(HOST_CODEX_TOKEN),
        &[],
        fresh.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "body={b}");
    assert_eq!(b, json!({"error": {"code": "not_found"}}));

    // 6. Session POST /v1/host/trace targeting the archived run:
    //    matching host_class -> 410 run_archived, cross-host -> 404 not_found.
    let header = "{\"batch\":1,\"project_scope\":\"proj:3d6616fc5184f154f01ace6a707c2465\",\"run_id\":\"run-claude-session\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"00000000000000000000000000000000\",\"tool\":\"claude-code\"}\n";
    let excerpt = "session excerpt after archive";
    let mut body_bytes = Vec::new();
    body_bytes.extend_from_slice(header.as_bytes());
    let excerpt_start = body_bytes.len();
    body_bytes.extend_from_slice(excerpt.as_bytes());
    let excerpt_end = body_bytes.len();
    let session_trace = json!({
        "schema_version": "rsia.optimization.source.v1",
        "record": {
            "id": "trace-http-arch-1",
            "body": body_bytes,
            "parent_family": "rsia-capture-sessions",
            "task_origin": "trusted_run",
            "execution_attestation": "trusted_host",
            "purpose": "development"
        },
        "trace": {
            "run_id": "trace-http-arch-1",
            "parent_family": "rsia-capture-sessions",
            "source_digest": hash(&body_bytes),
            "purpose": "development",
            "outcome": "success",
            "diagnosis": null,
            "excerpt": excerpt,
            "seed": 1
        },
        "excerpt_start": excerpt_start,
        "excerpt_end": excerpt_end
    });
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/trace",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        session_trace.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::GONE, "body={b}");
    assert_eq!(b, json!({"error": {"code": "run_archived"}}));
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/host/trace",
        Some(HOST_CODEX_TOKEN),
        &[],
        session_trace.to_string(),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "body={b}");
    assert_eq!(b, json!({"error": {"code": "not_found"}}));

    // 7. Scoped POST /v1/tools/inspect on archived Run: matching host_class -> 200 without `goal`;
    //    cross-host -> 404 not_found.
    let inspect_req = json!({"kind": "run", "id": "run-claude-session"}).to_string();
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/tools/inspect",
        Some(HOST_CLAUDE_TOKEN),
        &[],
        inspect_req.clone(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "body={b}");
    assert_eq!(b["kind"], "run");
    assert_eq!(b["id"], "run-claude-session");
    assert_eq!(b["status"], "archived");
    assert!(b.get("goal").is_none(), "inspect must omit goal: {b}");
    let (s, _, b) = send_raw(
        &f.app,
        "POST",
        "/v1/tools/inspect",
        Some(HOST_CODEX_TOKEN),
        &[],
        inspect_req,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND, "body={b}");
    assert_eq!(b, json!({"error": {"code": "not_found"}}));

    let ver_after: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut watcher)
        .await
        .unwrap();
    assert_eq!(ver_after, ver_before, "zero writes across all checks");
}
