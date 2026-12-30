//! End-to-end HTTP tests for `POST /v1/manage/service.register` and
//! `GET /v1/manage/jobs/{id}` (plan2:AM-38, plan2:H2-02, plan2:H2-09).

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use evo_core::contract::{CapabilityLevel, HostCapabilities, SystemSnapshot};
use evo_core::{Context, Result, Role, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_engine::service_registration::{SmokeOutcome, SmokeRequestSpec, SmokeTransport};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router, typed_route_tool_source};
use evo_storage::Store;
use evo_storage::budget::{RootBudgetAuthorization, UsageCharge};
use evo_storage::sqlx;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tower::ServiceExt;

const NS: &str = "svc-reg-http";
const ADMIN_TOKEN: &str = "svc-reg-admin-token-0123456789";
const AGENT_TOKEN: &str = "svc-reg-agent-token-0123456789";
const HOST_TOKEN: &str = "svc-reg-host-token-0123456789";
const EVALUATOR_TOKEN: &str = "svc-reg-eval-token-0123456789";
const WORKER_TOKEN: &str = "svc-reg-worker-token-0123456789";
const URI: &str = "/v1/manage/service.register";

struct CountingPassingTransport {
    sends: AtomicUsize,
}

impl CountingPassingTransport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sends: AtomicUsize::new(0),
        })
    }

    fn sends(&self) -> usize {
        self.sends.load(Ordering::SeqCst)
    }
}

impl SmokeTransport for CountingPassingTransport {
    fn prepare(&self, _spec: &SmokeRequestSpec) -> Result<()> {
        Ok(())
    }

    fn send<'life0, 'life1, 'async_trait>(
        &'life0 self,
        spec: &'life1 SmokeRequestSpec,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SmokeOutcome> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let n = self.sends.fetch_add(1, Ordering::SeqCst) + 1;
        let pricing_version = spec.pricing_version.clone();
        Box::pin(async move {
            SmokeOutcome::Passed(UsageCharge {
                amount_micros: 1,
                currency: "USD".into(),
                pricing_version,
                provider_request_id: format!("http-smoke-req-{n}"),
                usage_record_id: format!("http-smoke-usage-{n}"),
                output_digest: Some(hash(b"ok")),
            })
        })
    }
}

async fn app() -> (
    tempfile::TempDir,
    PathBuf,
    Store,
    Arc<CountingPassingTransport>,
    axum::Router,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("service-register-http.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let auth = AuthRegistry::from_plaintext(
        [
            (ADMIN_TOKEN, "admin", Role::Admin),
            (AGENT_TOKEN, "agent-1", Role::Agent),
            (HOST_TOKEN, "gateway-host", Role::Host),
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
    let transport = CountingPassingTransport::new();
    let management = ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap())
        .unwrap()
        .with_smoke_transport(transport.clone());
    let state = HttpState {
        service: HostService::new(store.clone(), host).unwrap(),
        prepare_config: CompleteHostPrepareConfig::from_producer(
            &prepare,
            typed_route_tool_source().unwrap(),
        )
        .unwrap(),
        management,
        auth,
    };
    (dir, path, store, transport, router(state))
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: &str,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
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

async fn watch_version(path: &Path) -> (sqlx::SqliteConnection, i64) {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&opts).await.unwrap();
    let v: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    (conn, v)
}

async fn current_version(conn: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(conn)
        .await
        .unwrap()
}

async fn poll_job(app: &axum::Router, job_id: &str) -> Value {
    let uri = format!("/v1/manage/jobs/{job_id}");
    let start = Instant::now();
    loop {
        let (status, body) = send(app, "GET", &uri, ADMIN_TOKEN, "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if matches!(
            body["state"].as_str(),
            Some("succeeded" | "failed" | "blocked" | "cancelled")
        ) {
            return body;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "stuck: {body}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn loopback_body(key: &str, service_id: &str) -> Value {
    json!({
        "request_key": key,
        "service_id": service_id,
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "http://127.0.0.1:8080/v1/chat/completions",
        "model": "fixture/http-loopback",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "fixture-http-account",
        "max_output_tokens": 4096,
        "timeout_ms": 60_000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 100,
            "output_micros_per_mtok": 200
        },
        "sampling_support": ["vendor_default_v1"],
        "declared_default_effort": null
    })
}

#[tokio::test]
async fn http_service_register_refuses_bad_roles_and_fields_with_zero_writes() {
    let (_dir, path, _store, transport, app) = app().await;
    let (mut watcher, before) = watch_version(&path).await;
    let good = loopback_body("http-k1", "http-svc-1").to_string();

    for token in [AGENT_TOKEN, HOST_TOKEN, EVALUATOR_TOKEN, WORKER_TOKEN] {
        let (status, body) = send(&app, "POST", URI, token, &good).await;
        assert_eq!(
            (status, body),
            (
                StatusCode::FORBIDDEN,
                json!({"error": {"code": "forbidden"}})
            )
        );
    }

    let mut bad_kind = loopback_body("http-k2", "http-svc-2");
    bad_kind["credential_kind"] = json!("oauth");
    let (status, body) = send(&app, "POST", URI, ADMIN_TOKEN, &bad_kind.to_string()).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::BAD_REQUEST,
            json!({"error": {"code": "credential_kind_forbidden"}})
        )
    );

    let mut bad_closing = loopback_body("http-k3", "http-svc-3");
    bad_closing["parent_billing_scope"] = json!("parent-1");
    let mut bad_payloads = vec![
        bad_closing.to_string(),
        json!({}).to_string(),
        json!({"request_key": "http-k4", "service_id": "http-svc-4", "retire": false}).to_string(),
    ];
    for reserved in [
        "RSIA_HOST_TOKEN",
        "RSIA_ADMIN_TOKEN",
        "RSIA_EVALUATOR_TOKEN",
    ] {
        bad_payloads.push(
            json!({
                "request_key": format!("http-rsia-{reserved}"),
                "service_id": "http-rsia-svc",
                "protocol": "chat_completions_nonstream_v1",
                "endpoint": "https://api.example.test/v1/chat/completions",
                "model": "org/http-rsia",
                "credential_kind": "console_api_key",
                "credential_environment_key": reserved,
                "credential_principal": "fixture-http-account",
                "max_output_tokens": 4096,
                "timeout_ms": 60_000,
                "price": {
                    "currency": "USD",
                    "input_micros_per_mtok": 0,
                    "output_micros_per_mtok": 0
                },
                "sampling_support": ["vendor_default_v1"],
                "declared_default_effort": null,
                "parent_billing_scope": "http-parent"
            })
            .to_string(),
        );
    }
    for bad in bad_payloads {
        let (status, body) = send(&app, "POST", URI, ADMIN_TOKEN, &bad).await;
        assert_eq!(
            (status, body),
            (
                StatusCode::BAD_REQUEST,
                json!({"error": {"code": "invalid_input"}})
            ),
            "{bad}"
        );
    }

    assert_eq!(transport.sends(), 0);
    assert_eq!(current_version(&mut watcher).await, before, "zero writes");
}

#[tokio::test]
async fn http_service_register_loopback_remote_replay_conflict_and_retire() {
    let (_dir, _path, store, transport, app) = app().await;
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-http-parent".into(),
                billing_scope: "http-parent".into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: hash(b"http-parent-price"),
                payment_subject: "fixture-payer".into(),
                authorization_receipt_digest: hash(b"http-receipt"),
                per_call_cap_micros: 5_000,
                total_limit_micros: 10_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();

    // 1. Loopback registration succeeds with 0 smoke sends.
    let loop_req = loopback_body("http-loop-1", "http-local");
    let (status, accepted) = send(&app, "POST", URI, ADMIN_TOKEN, &loop_req.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    let loop_id = accepted["id"].as_str().unwrap().to_owned();
    let loop_done = poll_job(&app, &loop_id).await;
    assert_eq!(loop_done["state"], "succeeded");
    assert_eq!(loop_done["result"]["result"], "service_registered");
    assert_eq!(loop_done["result"]["service_id"], "http-local");
    assert_eq!(loop_done["result"]["revision"], 1);
    assert_eq!(transport.sends(), 0);

    // 2. Remote registration succeeds, deducts parent once, replays same key, conflicts on diff payload.
    let remote_req = json!({
        "request_key": "http-rem-1",
        "service_id": "http-remote",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "https://api.example.test/v1/chat/completions",
        "model": "org/http-remote",
        "credential_kind": "console_api_key",
        "credential_environment_key": "EXAMPLE_API_KEY",
        "credential_principal": "fixture-http-account",
        "max_output_tokens": 4096,
        "timeout_ms": 60_000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 0,
            "output_micros_per_mtok": 0
        },
        "sampling_support": ["vendor_default_v1"],
        "declared_default_effort": null,
        "parent_billing_scope": "http-parent"
    });
    let (status, accepted) = send(&app, "POST", URI, ADMIN_TOKEN, &remote_req.to_string()).await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    let rem_id = accepted["id"].as_str().unwrap().to_owned();
    let rem_done = poll_job(&app, &rem_id).await;
    assert_eq!(rem_done["state"], "succeeded", "{rem_done}");
    assert_eq!(rem_done["result"]["result"], "service_registered");
    assert_eq!(transport.sends(), 1);

    let (status, replay) = send(&app, "POST", URI, ADMIN_TOKEN, &remote_req.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["id"], rem_id);
    assert_eq!(transport.sends(), 1);
    assert_eq!(
        store
            .root_budget(&admin, "http-parent")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        9_999
    );

    let mut diff_req = remote_req.clone();
    diff_req["timeout_ms"] = json!(10_000);
    let (status, conflict) = send(&app, "POST", URI, ADMIN_TOKEN, &diff_req.to_string()).await;
    assert_eq!(
        (status, conflict),
        (StatusCode::CONFLICT, json!({"error": {"code": "conflict"}}))
    );
    assert_eq!(transport.sends(), 1);

    // 3. Retire via HTTP succeeds with revision=2.
    let retire_req = json!({
        "request_key": "http-ret-1",
        "service_id": "http-local",
        "retire": true
    });
    let (status, accepted) = send(&app, "POST", URI, ADMIN_TOKEN, &retire_req.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    let ret_done = poll_job(&app, accepted["id"].as_str().unwrap()).await;
    assert_eq!(ret_done["state"], "succeeded");
    assert_eq!(ret_done["result"]["result"], "service_retired");
    assert_eq!(ret_done["result"]["revision"], 2);
}
