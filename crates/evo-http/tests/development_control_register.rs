//! HTTP wiring tests for `POST /v1/manage/development.control.register`
//! (plan2:D-58, plan2:D-97, plan2:D-123, plan2:H2-11).

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode},
};
use evo_core::contract::{CapabilityLevel, HostCapabilities, SystemSnapshot};
use evo_core::{Context, Role, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router, typed_route_tool_source};
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tower::ServiceExt;

const NS: &str = "http-dev-ctl";
const ADMIN_TOKEN: &str = "http-dev-ctl-admin-token-0123456";
const AGENT_TOKEN: &str = "http-dev-ctl-agent-token-0123456";

async fn app() -> (tempfile::TempDir, std::path::PathBuf, Store, axum::Router) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("http-dev-ctl.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let auth = AuthRegistry::from_plaintext(
        [
            (AGENT_TOKEN, "agent-1", Role::Agent),
            (ADMIN_TOKEN, "service-admin", Role::Admin),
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

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let payload = body
        .map(|v| serde_json::to_string(&v).unwrap())
        .unwrap_or_default();
    let mut request = builder.body(Body::from(payload)).unwrap();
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

async fn watch(path: &std::path::Path) -> (sqlx::SqliteConnection, i64) {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let v: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    (conn, v)
}

async fn data_version(conn: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(conn)
        .await
        .unwrap()
}

fn valid_payload(request_key: &str, control_id: &str) -> Value {
    json!({
        "schema_version": "rsia.management.development_control_register.v1",
        "request_key": request_key,
        "control": {
            "evaluator": "config_precedence.v1",
            "id": control_id,
            "billing_scope": "http-scope",
            "root_budget_id": "http-root",
            "executor_actor": "rsia-dev-executor",
            "grader_actor": "rsia-dev-grader",
            "proposer_actor": "rsia-engine-worker",
            "manifest_id": "manifest-http",
            "task_selectors": [{
                "template": "F",
                "layer_count": 2,
                "key_type": "B",
                "placement": "E",
                "seed": 0
            }],
            "environment_digest": "1".repeat(64),
            "rules_digest": "2".repeat(64),
            "tools_digest": "3".repeat(64)
        }
    })
}

#[tokio::test]
async fn http_development_control_register_enforces_role_field_details_and_completes() {
    let (_dir, path, store, app) = app().await;
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "http-root".into(),
                billing_scope: "http-scope".into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "p-v1".into(),
                payment_subject: "local-dev-fixture".into(),
                authorization_receipt_digest: hash(b"http-root-receipt"),
                per_call_cap_micros: 1_000,
                total_limit_micros: 10_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();

    let (mut watcher, before) = watch(&path).await;

    // Non-Admin gets 403 forbidden with zero writes.
    let (status, body) = send(
        &app,
        Method::POST,
        "/v1/manage/development.control.register",
        Some(AGENT_TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({"error":{"code":"forbidden"}}));

    // Anchor selector gets 400 invalid_input with details.field = "task_selectors".
    let mut bad_sel = valid_payload("rk-bad-sel", "ctrl-bad");
    bad_sel["control"]["task_selectors"] = json!([{"anchor":"false"}]);
    let (status, body) = send(
        &app,
        Method::POST,
        "/v1/manage/development.control.register",
        Some(ADMIN_TOKEN),
        Some(bad_sel),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"error":{"code":"invalid_input","details":{"field":"task_selectors"}}})
    );

    // Wrong actor on dev instance gets 400 invalid_input with details.field = "proposer_actor".
    let mut bad_actor = valid_payload("rk-bad-actor", "ctrl-bad");
    bad_actor["control"]["proposer_actor"] = json!("wrong-worker");
    let (status, body) = send(
        &app,
        Method::POST,
        "/v1/manage/development.control.register",
        Some(ADMIN_TOKEN),
        Some(bad_actor),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"error":{"code":"invalid_input","details":{"field":"proposer_actor"}}})
    );
    assert_eq!(data_version(&mut watcher).await, before);

    // Valid request succeeds over HTTP.
    let valid = valid_payload("rk-http-1", "ctrl-http-1");
    let (status, accepted) = send(
        &app,
        Method::POST,
        "/v1/manage/development.control.register",
        Some(ADMIN_TOKEN),
        Some(valid.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let job_id = accepted["id"].as_str().unwrap().to_owned();

    let mut terminal = None;
    for _ in 0..200 {
        let (st, view) = send(
            &app,
            Method::GET,
            &format!("/v1/manage/jobs/{job_id}"),
            Some(ADMIN_TOKEN),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        if view["state"] == "succeeded" {
            terminal = Some(view);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let terminal = terminal.expect("job did not succeed over HTTP");
    assert_eq!(
        terminal["result"]["result"],
        json!("development_control_registered")
    );
    assert_eq!(terminal["result"]["control_id"], json!("ctrl-http-1"));
    assert_eq!(
        terminal["committed_side_effects"],
        json!([{
            "kind": "control",
            "control_id": "ctrl-http-1",
            "control_digest": terminal["result"]["control_digest"]
        }])
    );

    // Same request_key + different payload -> 409 conflict.
    let mut conflict = valid;
    conflict["control"]["manifest_id"] = json!("manifest-diff");
    let (status, body) = send(
        &app,
        Method::POST,
        "/v1/manage/development.control.register",
        Some(ADMIN_TOKEN),
        Some(conflict),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error":{"code":"conflict"}}));

    // task_pool on model_projection.v1 is refused with 400 invalid_input (details.field = "task_pool") and zero writes.
    let before_pool = data_version(&mut watcher).await;
    let mut pool_req = valid_payload("rk-http-pool", "ctrl-http-pool");
    pool_req["control"]["evaluator"] = json!("model_projection.v1");
    pool_req["control"]
        .as_object_mut()
        .unwrap()
        .remove("task_selectors");
    pool_req["control"]["task_pool"] = json!({
        "pool_id": "dev-pool-1",
        "pool_sha256": "4".repeat(64),
        "tasks": [{"cluster_id": "c1", "subtask_id": "s1"}]
    });
    let (status, body) = send(
        &app,
        Method::POST,
        "/v1/manage/development.control.register",
        Some(ADMIN_TOKEN),
        Some(pool_req),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"error":{"code":"invalid_input","details":{"field":"task_pool"}}})
    );
    assert_eq!(data_version(&mut watcher).await, before_pool);

    // Valid model_projection.v1 control with task_selectors succeeds over HTTP.
    let mut model_req = valid_payload("rk-http-model-1", "ctrl-http-model-1");
    model_req["control"]["evaluator"] = json!("model_projection.v1");
    let (status, accepted) = send(
        &app,
        Method::POST,
        "/v1/manage/development.control.register",
        Some(ADMIN_TOKEN),
        Some(model_req),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let model_job_id = accepted["id"].as_str().unwrap().to_owned();

    let mut model_terminal = None;
    for _ in 0..200 {
        let (st, view) = send(
            &app,
            Method::GET,
            &format!("/v1/manage/jobs/{model_job_id}"),
            Some(ADMIN_TOKEN),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        if view["state"] == "succeeded" {
            model_terminal = Some(view);
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let model_terminal = model_terminal.expect("model_projection control job did not succeed");
    assert_eq!(
        model_terminal["result"]["result"],
        json!("development_control_registered")
    );
    assert_eq!(
        model_terminal["result"]["control_id"],
        json!("ctrl-http-model-1")
    );
}
