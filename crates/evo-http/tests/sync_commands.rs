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
use evo_storage::{Store, sqlx};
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

async fn app() -> (tempfile::TempDir, std::path::PathBuf, axum::Router) {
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
        management: ManagementDispatcher::new(store, auth.management_contexts().unwrap()).unwrap(),
        auth,
    };
    (dir, path, router(state))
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
            | "service.routing.bind"
            | "development.edit_template.register"
            | "development.improver_patch.register"
            | "optimization.source_selection.grant" => "invalid_input",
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
            "memory.records.archive",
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
        (
            "memory.records.archive",
            "{}",
            "management_operation_not_wired",
        ),
    ] {
        let uri = format!("/v1/manage/{name}");
        let (status, answer) = send(&app, &uri, Some(ADMIN_TOKEN), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name} {body}");
        assert_eq!(answer, json!({"error": {"code": code}}), "{name} {body}");
    }
    assert_eq!(version(&mut watcher).await, before, "no refusal writes");
}
