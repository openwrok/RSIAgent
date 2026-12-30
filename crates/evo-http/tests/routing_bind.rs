//! `service.routing.bind` over `POST /v1/manage` (plan2:AM-29; acceptance
//! plan2:H2-02, plan2:H2-04). The body names the policy's namespace inside
//! `policy`, which the refusal of top-level identity fields leaves alone.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use evo_core::contract::{CapabilityLevel, HostCapabilities, SystemSnapshot};
use evo_core::routing::RoutingStage;
use evo_core::{Context, Role, canonical_fingerprint, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_engine::service_registration::{apply_loopback_request, parse_service_register_request};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router, typed_route_tool_source};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use tower::ServiceExt;

const NS: &str = "routing-tenant";
const ADMIN_TOKEN: &str = "routing-admin-token-0123456789";
const AGENT_TOKEN: &str = "routing-agent-token-0123456789";
const EVALUATOR_TOKEN: &str = "routing-eval-token-0123456789";
const URI: &str = "/v1/manage/service.routing.bind";

async fn register(store: &Store, admin: &Context) {
    let request = parse_service_register_request(&json!({
        "request_key": "register",
        "service_id": "svc-a",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "http://127.0.0.1:8080/v1/chat/completions",
        "model": "example-model",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "example-account",
        "max_output_tokens": 4096,
        "timeout_ms": 60000,
        "price": {"currency": "USD", "input_micros_per_mtok": 3, "output_micros_per_mtok": 5},
        "sampling_support": ["vendor_default_v1"],
        "declared_default_effort": null,
    }))
    .unwrap();
    let mut session = store.session().await.unwrap();
    apply_loopback_request(&mut session, admin, &request, 1)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn app() -> (tempfile::TempDir, PathBuf, axum::Router) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("routing.sqlite3");
    let store = Store::open(&path).await.unwrap();
    register(&store, &Context::new(NS, "admin", Role::Admin).unwrap()).await;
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
    (dir, path, router(state))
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

fn policy() -> Value {
    let mut stages = serde_json::Map::new();
    for stage in RoutingStage::ALL {
        stages.insert(stage.as_str().into(), json!({"mode": "none"}));
    }
    stages.insert(
        "reflection".into(),
        json!({"mode": "service", "service_id": "svc-a"}),
    );
    json!({
        "schema": "rsia.model_routing_policy.v1",
        "namespace": NS,
        "sampling_profile": "vendor_default_v1",
        "stages": stages,
    })
}

fn payload(key: &str, expected: i64, policy: &Value) -> String {
    json!({"request_key": key, "expected_current_binding_seq": expected, "policy": policy})
        .to_string()
}

/// Bindings, policies and audit entries.
async fn rows(path: &Path) -> [i64; 3] {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut connection = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let mut counts = [0; 3];
    for (count, table) in
        counts
            .iter_mut()
            .zip(["model_routing_bindings", "model_routing_policies", "audit"])
    {
        *count = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
            .fetch_one(&mut connection)
            .await
            .unwrap();
    }
    counts
}

#[tokio::test]
async fn an_admin_binds_a_policy() {
    let (_dir, path, app) = app().await;
    let [_, _, audit] = rows(&path).await;
    let (status, answer) = send(&app, ADMIN_TOKEN, &payload("k1", 0, &policy())).await;
    let pricing_version = canonical_fingerprint(&json!({
        "schema": "rsia.routing_price_set.v1",
        "services": [
            {"service_id": "svc-a", "input_micros_per_mtok": 3, "output_micros_per_mtok": 5},
        ],
    }))
    .unwrap();
    assert_eq!(
        (status, answer),
        (
            StatusCode::OK,
            json!({"binding_seq": 1,
                   "policy_digest": canonical_fingerprint(&policy()).unwrap(),
                   "pricing_version": pricing_version, "replayed": false})
        )
    );
    assert_eq!(rows(&path).await, [1, 1, audit + 1]);
}

#[tokio::test]
async fn refusals_answer_their_status_and_write_nothing() {
    let (_dir, path, app) = app().await;
    let before = rows(&path).await;
    let good = payload("k1", 0, &policy());

    let forbidden = json!({"error": {"code": "forbidden"}});
    for token in [AGENT_TOKEN, EVALUATOR_TOKEN] {
        let answer = send(&app, token, &good).await;
        assert_eq!(answer, (StatusCode::FORBIDDEN, forbidden.clone()));
    }

    let mut with_fallbacks = policy();
    with_fallbacks["fallbacks"] = json!([]);
    let twice = good.replacen('{', r#"{"request_key":"k1","#, 1);
    let nested = good.replacen(r#""mode":"none""#, r#""mode":"none","mode":"none""#, 1);
    assert_ne!(nested, good);
    for (body, status, code) in [
        (
            payload("k1", 0, &with_fallbacks),
            StatusCode::BAD_REQUEST,
            "invalid_routing_policy",
        ),
        (
            payload("k1", 7, &policy()),
            StatusCode::CONFLICT,
            "routing_binding_conflict",
        ),
        (twice, StatusCode::BAD_REQUEST, "invalid_management_payload"),
        (
            nested,
            StatusCode::BAD_REQUEST,
            "invalid_management_payload",
        ),
    ] {
        let answer = send(&app, ADMIN_TOKEN, &body).await;
        assert_eq!(answer, (status, json!({"error": {"code": code}})), "{body}");
    }
    assert_eq!(rows(&path).await, before);
}
