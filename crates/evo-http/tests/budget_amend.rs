//! `budget.root.amend` over `POST /v1/manage` (plan2:AM-28; acceptance
//! plan2:H2-07).

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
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
use tower::ServiceExt;

const NS: &str = "budget-tenant";
const ADMIN_TOKEN: &str = "budget-admin-token-0123456789";
const AGENT_TOKEN: &str = "budget-agent-token-0123456789";
const EVALUATOR_TOKEN: &str = "budget-eval-token-0123456789";
const URI: &str = "/v1/manage/budget.root.amend";

/// A root of 1000 with a cap of 100, and the router over it.
async fn app() -> (tempfile::TempDir, sqlx::SqliteConnection, axum::Router) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("budget.sqlite3");
    let store = Store::open(&path).await.unwrap();
    store
        .authorize_root_budget(
            &Context::new(NS, "admin", Role::Admin).unwrap(),
            &RootBudgetAuthorization {
                root_budget_id: "root-1".into(),
                billing_scope: "scope-1".into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                payment_subject: "payer-1".into(),
                authorization_receipt_digest: hash(b"receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let auth = AuthRegistry::from_plaintext(
        [
            (ADMIN_TOKEN, "admin", Role::Admin),
            (AGENT_TOKEN, "agent-1", Role::Agent),
            (EVALUATOR_TOKEN, "evaluator", Role::Evaluator),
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
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&path)
        .read_only(true);
    let reader = sqlx::ConnectOptions::connect(&options).await.unwrap();
    (dir, reader, router(state))
}

async fn send(app: &axum::Router, token: &str, body: &str) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(URI)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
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

fn tighten(key: &str, total: i64) -> String {
    json!({"request_key": key, "billing_scope": "scope-1",
           "new_total_limit_micros": total, "reason": "shrink"})
    .to_string()
}

/// Changes when another connection commits a write.
async fn data_version(reader: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(reader)
        .await
        .unwrap()
}

fn answer(replayed: bool) -> Value {
    json!({"billing_scope": "scope-1", "total_limit_micros": 900, "per_call_cap_micros": 100,
           "stopped": false, "limit_amend_count": 1, "replayed": replayed})
}

#[tokio::test]
async fn an_admin_tightens_a_root_and_a_replay_writes_nothing() {
    let (_dir, mut reader, app) = app().await;
    let start = data_version(&mut reader).await;
    let first = send(&app, ADMIN_TOKEN, &tighten("k1", 900)).await;
    assert_eq!(first, (StatusCode::OK, answer(false)));
    let written = data_version(&mut reader).await;
    assert_ne!(written, start);
    let replay = send(&app, ADMIN_TOKEN, &tighten("k1", 900)).await;
    assert_eq!(replay, (StatusCode::OK, answer(true)));
    assert_eq!(data_version(&mut reader).await, written);
}

#[tokio::test]
async fn refusals_answer_their_status_and_write_nothing() {
    let (_dir, mut reader, app) = app().await;
    let (status, _) = send(&app, ADMIN_TOKEN, &tighten("k1", 900)).await;
    assert_eq!(status, StatusCode::OK);
    let before = data_version(&mut reader).await;

    let forbidden = json!({"error": {"code": "forbidden"}});
    for token in [AGENT_TOKEN, EVALUATOR_TOKEN] {
        let answer = send(&app, token, &tighten("k2", 800)).await;
        assert_eq!(answer, (StatusCode::FORBIDDEN, forbidden.clone()));
    }

    let good = tighten("k2", 800);
    let twice = good.replacen('{', r#"{"request_key":"k2","#, 1);
    let mixed = good.replacen('{', r#"{"stop":true,"#, 1);
    for (body, status, code) in [
        (tighten("k2", 901), StatusCode::BAD_REQUEST, "invalid_input"),
        (
            mixed,
            StatusCode::BAD_REQUEST,
            "invalid_budget_amend_payload",
        ),
        (
            good.replace("scope-1", "absent"),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            tighten("k1", 800),
            StatusCode::CONFLICT,
            "request_key_payload_mismatch",
        ),
        (twice, StatusCode::BAD_REQUEST, "invalid_management_payload"),
    ] {
        let answer = send(&app, ADMIN_TOKEN, &body).await;
        assert_eq!(answer, (status, json!({"error": {"code": code}})), "{body}");
    }
    assert_eq!(data_version(&mut reader).await, before);
}
