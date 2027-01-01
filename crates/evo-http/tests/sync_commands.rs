//! The role, order and write rules of synchronous management commands
//! (plan2:A0A-08, plan2:A0A-10).

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use evo_core::contract::{CapabilityLevel, HostCapabilities, SystemSnapshot};
use evo_core::management_registry::{ExecutionKind, MANAGEMENT_CATALOG};
use evo_core::{Context, Role, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router, typed_route_tool_source};
use evo_storage::Store;
use evo_storage::sqlx::{self, Connection};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tower::ServiceExt;

const NS: &str = "command-tenant";
const AGENT_TOKEN: &str = "command-agent-token-0123456789";
const HOST_TOKEN: &str = "command-host-token-0123456789";
const ADMIN_TOKEN: &str = "command-admin-token-0123456789";
const EVALUATOR_TOKEN: &str = "command-eval-token-0123456789";
const WORKER_TOKEN: &str = "command-worker-token-0123456789";

async fn app_with_store() -> (tempfile::TempDir, std::path::PathBuf, Store, axum::Router) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("commands.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let auth = AuthRegistry::from_plaintext(
        [
            (AGENT_TOKEN, "agent-1", Role::Agent),
            (HOST_TOKEN, "gateway-host", Role::Host),
            (ADMIN_TOKEN, "admin", Role::Admin),
            (EVALUATOR_TOKEN, "evaluator", Role::Evaluator),
            (WORKER_TOKEN, "worker-1", Role::Worker),
        ]
        .map(|(token, actor, role)| (token.into(), AuthIdentity::new(NS, actor, role).unwrap()))
        .into(),
    )
    .unwrap();
    let prepare = HostPrepareConfig {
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
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let state = HttpState {
        service: HostService::new(store.clone(), host).unwrap(),
        prepare_config: CompleteHostPrepareConfig::from_producer(
            &prepare,
            typed_route_tool_source().unwrap(),
        )
        .unwrap(),
        management: ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap())
            .unwrap(),
        auth,
    };
    (dir, path, store, router(state))
}

async fn app() -> (tempfile::TempDir, std::path::PathBuf, axum::Router) {
    let (dir, path, _store, router) = app_with_store().await;
    (dir, path, router)
}

async fn send(
    app: &axum::Router,
    uri: &str,
    token: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method("POST").uri(uri);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let mut request = request.body(Body::from(body.to_string())).unwrap();
    request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1,
    )));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn command_names() -> Vec<&'static str> {
    let names: Vec<_> = MANAGEMENT_CATALOG
        .iter()
        .filter(|op| op.execution == ExecutionKind::SyncCommand)
        .map(|op| op.name)
        .collect();
    assert_eq!(names.len(), 14);
    names
}

/// `data_version` moves on every commit by another connection, so an unchanged
/// value means no object, job, audit or budget row was written.
async fn watch(path: &std::path::Path) -> (sqlx::SqliteConnection, i64) {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut connection = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let version = version(&mut connection).await;
    (connection, version)
}

async fn version(connection: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(connection)
        .await
        .unwrap()
}

#[tokio::test]
async fn command_role_is_checked_before_the_body_and_before_wiring() {
    let (_dir, path, app) = app().await;
    let (mut watcher, before) = watch(&path).await;
    let refused = json!({"error": {"code": "forbidden"}});
    for name in command_names() {
        let uri = format!("/v1/manage/{name}");
        for token in [AGENT_TOKEN, HOST_TOKEN, EVALUATOR_TOKEN, WORKER_TOKEN] {
            for body in ["{}", "{not json", r#"{"role":"admin"}"#, ""] {
                let (status, answer) = send(&app, &uri, Some(token), body).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{name} {body}");
                assert_eq!(answer, refused, "{name} {body}");
            }
        }
        let (status, answer) = send(&app, &uri, Some(ADMIN_TOKEN), "{}").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
        // A wired command refuses the empty body at its own parser.
        let code = match name {
            "budget.root.amend"
            | "findings.ack"
            | "service.routing.bind"
            | "development.edit_template.register"
            | "development.improver_patch.register"
            | "optimization.source_selection.grant"
            | "memory.bank.create"
            | "memory.bank.configure"
            | "memory.bank.archive" => "invalid_input",
            _ => "management_operation_not_wired",
        };
        assert_eq!(answer, json!({"error": {"code": code}}), "{name}");
        let (status, answer) = send(&app, &uri, Some(ADMIN_TOKEN), "{not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(
            answer,
            json!({"error": {"code": "invalid_management_payload"}}),
            "{name}"
        );
        let (status, answer) = send(&app, &uri, Some(ADMIN_TOKEN), r#"{"role":"admin"}"#).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}");
        assert_eq!(
            answer,
            json!({"error": {"code": "body_identity_forbidden"}}),
            "{name}"
        );
        let (status, _) = send(&app, &uri, None, "{}").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}");
    }
    assert_eq!(version(&mut watcher).await, before, "no refusal writes");
}

#[tokio::test]
async fn other_names_keep_their_order() {
    let (_dir, path, app) = app().await;
    let (mut watcher, before) = watch(&path).await;
    for (name, body, code) in [
        (
            "repair_template.register",
            "{not json",
            "invalid_management_payload",
        ),
        (
            "memory.taint.trace",
            "{not json",
            "invalid_management_payload",
        ),
        (
            "unknown.management",
            "{not json",
            "invalid_management_payload",
        ),
        ("unknown.management", "{}", "unknown_management_operation"),
        ("restore", "{}", "management_operation_plane_mismatch"),
        ("memory.taint.trace", "{}", "management_operation_not_wired"),
        ("memory.records.archive", "{}", "invalid_input"),
        ("memory.cleanup.run", "{}", "invalid_input"),
    ] {
        let uri = format!("/v1/manage/{name}");
        let (status, answer) = send(&app, &uri, Some(ADMIN_TOKEN), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name} {body}");
        assert_eq!(answer, json!({"error": {"code": code}}), "{name} {body}");
    }
    assert_eq!(version(&mut watcher).await, before, "no refusal writes");
}

#[tokio::test]
async fn memory_bank_commands_roundtrip_over_http() {
    let (_dir, path, store, app) = app_with_store().await;
    let (mut watcher, before) = watch(&path).await;

    // Write-phase deadline -> 503 write_deadline_exceeded over HTTP, zero writes.
    let held = store.session().await.unwrap();
    let (status, body) = tokio::time::timeout(
        std::time::Duration::from_millis(2_000),
        send(
            &app,
            "/v1/manage/memory.bank.create",
            Some(ADMIN_TOKEN),
            r#"{"request_key":"k-deadline","repo_id":"repo","bank_label":"main","data_use":"development"}"#,
        ),
    )
    .await
    .expect("HTTP write_deadline_exceeded must return within 2 seconds");
    drop(held);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"error": {"code": "write_deadline_exceeded"}}));
    assert_eq!(version(&mut watcher).await, before);

    // Refusal before any write: data_use_instance_mismatch -> 409, zero writes.
    let (status, body) = send(
        &app,
        "/v1/manage/memory.bank.create",
        Some(ADMIN_TOKEN),
        r#"{"request_key":"k-mismatch","repo_id":"repo","bank_label":"eval","data_use":"ephemeral_eval"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({"error": {"code": "data_use_instance_mismatch"}})
    );
    assert_eq!(version(&mut watcher).await, before);

    // Duplicate JSON key -> 400 invalid_management_payload, zero writes.
    let (status, body) = send(
        &app,
        "/v1/manage/memory.bank.create",
        Some(ADMIN_TOKEN),
        r#"{"request_key":"k","request_key":"k","repo_id":"repo","bank_label":"main","data_use":"development"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"error": {"code": "invalid_management_payload"}})
    );
    assert_eq!(version(&mut watcher).await, before);

    // Create -> 200, then replay -> 200 replayed=true, then duplicate label -> 409 bank_exists.
    let create_body = r#"{"request_key":"k-create","repo_id":"repo","bank_label":"main","data_use":"development"}"#;
    let (status, created) = send(
        &app,
        "/v1/manage/memory.bank.create",
        Some(ADMIN_TOKEN),
        create_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["replayed"], json!(false));
    let bank_id = created["bank_id"].as_str().unwrap().to_owned();
    let after_create = version(&mut watcher).await;
    assert_ne!(after_create, before);

    let (status, replayed) = send(
        &app,
        "/v1/manage/memory.bank.create",
        Some(ADMIN_TOKEN),
        create_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["replayed"], json!(true));
    assert_eq!(replayed["bank_id"], created["bank_id"]);
    assert_eq!(version(&mut watcher).await, after_create);

    let (status, body) = send(
        &app,
        "/v1/manage/memory.bank.create",
        Some(ADMIN_TOKEN),
        r#"{"request_key":"k-dup","repo_id":"repo","bank_label":"main","data_use":"replay"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error": {"code": "bank_exists"}}));
    assert_eq!(version(&mut watcher).await, after_create);

    // Configure: 200 on valid, 400 on null switch, 404 on unknown bank.
    let (status, configured) = send(
        &app,
        "/v1/manage/memory.bank.configure",
        Some(ADMIN_TOKEN),
        &json!({
            "request_key": "k-cfg",
            "bank_id": bank_id,
            "allow_host_scope_promotion": true,
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        configured,
        json!({
            "bank_id": bank_id,
            "allow_host_scope_promotion": true,
            "extraction_enabled": false,
            "replayed": false,
        })
    );
    let after_cfg = version(&mut watcher).await;

    let (status, body) = send(
        &app,
        "/v1/manage/memory.bank.configure",
        Some(ADMIN_TOKEN),
        &json!({"request_key": "k-null", "bank_id": bank_id, "extraction_enabled": null})
            .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": {"code": "invalid_input"}}));

    let (status, body) = send(
        &app,
        "/v1/manage/memory.bank.configure",
        Some(ADMIN_TOKEN),
        r#"{"request_key":"k-missing","bank_id":"bank_missing"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({"error": {"code": "not_found"}}));
    assert_eq!(version(&mut watcher).await, after_cfg);

    // Archive -> 200, then configure -> 409 bank_archived, missing bank -> 404 not_found.
    let (status, archived) = send(
        &app,
        "/v1/manage/memory.bank.archive",
        Some(ADMIN_TOKEN),
        &json!({"request_key": "k-arch", "bank_id": bank_id}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        archived,
        json!({"bank_id": bank_id, "state": "archived", "replayed": false})
    );
    let after_arch = version(&mut watcher).await;

    let (status, body) = send(
        &app,
        "/v1/manage/memory.bank.configure",
        Some(ADMIN_TOKEN),
        &json!({"request_key": "k-cfg-after", "bank_id": bank_id, "extraction_enabled": true})
            .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error": {"code": "bank_archived"}}));

    let (status, body) = send(
        &app,
        "/v1/manage/memory.bank.archive",
        Some(ADMIN_TOKEN),
        r#"{"request_key":"k-arch-missing","bank_id":"bank_missing"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({"error": {"code": "not_found"}}));
    assert_eq!(version(&mut watcher).await, after_arch);

    // Capacity exceeded -> 409 memory_capacity_exceeded with exact registered details.
    let mut conn = sqlx::SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    sqlx::query(
        "WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM i WHERE x<99)
         INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,
           state,created_at_ms,updated_at_ms)
         SELECT 'hb'||x,'ns'||(x%2),'r','l'||x,'development','he'||x,'active',0,0 FROM i",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    let after_fill = version(&mut watcher).await;
    let (status, body) = send(
        &app,
        "/v1/manage/memory.bank.create",
        Some(ADMIN_TOKEN),
        r#"{"request_key":"k-over","repo_id":"repo","bank_label":"over","data_use":"development"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({
            "error": {
                "code": "memory_capacity_exceeded",
                "details": {
                    "limit_name": "bank_count",
                    "used": 100,
                    "limit": 100,
                    "delta": 1,
                }
            }
        })
    );
    assert_eq!(version(&mut watcher).await, after_fill);
}

async fn poll_http_job_terminal(app: &axum::Router, job_id: &str) -> Value {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let uri = format!("/v1/manage/jobs/{job_id}");
    loop {
        let req = Request::builder()
            .method("GET")
            .uri(&uri)
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        if matches!(
            body["state"].as_str(),
            Some("succeeded" | "failed" | "cancelled" | "blocked")
        ) {
            return body;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "HTTP job {job_id} timed out: {body}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn memory_archive_and_cleanup_async_jobs_roundtrip_over_http() {
    let (_dir, path, _store, app) = app_with_store().await;
    let (mut watcher, before) = watch(&path).await;

    // Non-Admin tokens get 403 forbidden even on malformed JSON, zero writes.
    for op in ["memory.records.archive", "memory.cleanup.run"] {
        let uri = format!("/v1/manage/{op}");
        for token in [AGENT_TOKEN, HOST_TOKEN, EVALUATOR_TOKEN, WORKER_TOKEN] {
            for body in ["{}", "{not json"] {
                let (status, answer) = send(&app, &uri, Some(token), body).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{op} {body}");
                assert_eq!(answer, json!({"error": {"code": "forbidden"}}));
            }
        }
    }
    assert_eq!(version(&mut watcher).await, before);

    // Create a bank over HTTP.
    let (status, created) = send(
        &app,
        "/v1/manage/memory.bank.create",
        Some(ADMIN_TOKEN),
        r#"{"request_key":"http-async-bank","repo_id":"repo","bank_label":"main","data_use":"development"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bank_id = created["bank_id"].as_str().unwrap().to_owned();

    // Service-run archiving stays explicitly unwired until its dedicated engine wiring lands.
    let before_unwired = version(&mut watcher).await;
    let (status, body) = send(
        &app,
        "/v1/manage/memory.cleanup.run",
        Some(ADMIN_TOKEN),
        &json!({
            "request_key": "http-run-arch-blocked",
            "bank_id": bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"error": {"code": "management_operation_not_wired"}})
    );
    assert_eq!(version(&mut watcher).await, before_unwired);

    // Submit memory.records.archive over HTTP and poll to completion.
    let (status, accepted) = send(
        &app,
        "/v1/manage/memory.records.archive",
        Some(ADMIN_TOKEN),
        &json!({
            "request_key": "http-mra-1",
            "bank_id": bank_id,
            "record_ids": ["rec-missing-http"],
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let mra_done = poll_http_job_terminal(&app, accepted["id"].as_str().unwrap()).await;
    assert_eq!(mra_done["state"], "succeeded");
    assert_eq!(
        mra_done["result"],
        json!({
            "result": "memory_records_archived",
            "archived": 0,
            "not_active": ["rec-missing-http"],
        })
    );

    // Submit memory.cleanup.run over HTTP and poll to completion.
    let (status, accepted) = send(
        &app,
        "/v1/manage/memory.cleanup.run",
        Some(ADMIN_TOKEN),
        &json!({
            "request_key": "http-clean-1",
            "bank_id": bank_id,
            "receipt_retention_days": 30,
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let clean_done = poll_http_job_terminal(&app, accepted["id"].as_str().unwrap()).await;
    assert_eq!(clean_done["state"], "succeeded");
    assert_eq!(
        clean_done["result"],
        json!({
            "result": "memory_cleanup_completed",
            "snapshots_deleted": 0,
            "receipts_deleted": 0,
            "postings_deleted": 0,
            "runs_archived": 0,
            "records_archived": 0,
            "export_file": null,
        })
    );

    // Archiving the bank makes memory.records.archive refuse with 409 bank_archived,
    // while memory.cleanup.run still succeeds on an archived bank.
    let (status, _) = send(
        &app,
        "/v1/manage/memory.bank.archive",
        Some(ADMIN_TOKEN),
        &json!({"request_key": "http-bank-arch", "bank_id": bank_id}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let after_bank_arch = version(&mut watcher).await;
    let (status, body) = send(
        &app,
        "/v1/manage/memory.records.archive",
        Some(ADMIN_TOKEN),
        &json!({
            "request_key": "http-mra-archived",
            "bank_id": bank_id,
            "record_ids": ["rec-1"],
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error": {"code": "bank_archived"}}));
    assert_eq!(version(&mut watcher).await, after_bank_arch);

    let (status, accepted) = send(
        &app,
        "/v1/manage/memory.cleanup.run",
        Some(ADMIN_TOKEN),
        &json!({
            "request_key": "http-clean-archived",
            "bank_id": bank_id,
            "receipt_retention_days": 30,
        })
        .to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let clean_arch = poll_http_job_terminal(&app, accepted["id"].as_str().unwrap()).await;
    assert_eq!(clean_arch["state"], "succeeded");
}
