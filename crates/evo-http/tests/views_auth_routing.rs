//! End-to-end HTTP authentication, role-ordering, routing, request-bound,
//! namespace-isolation, and zero-write verification for synchronous read-only
//! views (`plan2:AM-27`, `plan2:H1-02`, `plan2:H1-04`, `plan2:H1-09`).

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot,
};
use evo_core::management_registry::{MANAGEMENT_CATALOG, Plane, RoleRequirement};
use evo_core::{Context, Role, hash};
use evo_engine::dispatch::{ManagementDispatcher, ManagementJobState, ManagementJobV2};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router, typed_route_tool_source};
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use tower::ServiceExt;

const NS_A: &str = "views-ns-a";
const NS_B: &str = "views-ns-b";

const AGENT_TOKEN: &str = "views-agent-token-0123456789";
const HOST_TOKEN: &str = "views-host-token-0123456789";
const ADMIN_TOKEN: &str = "views-admin-token-0123456789";
const EVALUATOR_TOKEN: &str = "views-eval-token-0123456789";
const WORKER_TOKEN: &str = "views-worker-token-0123456789";
const OBSERVER_A_TOKEN: &str = "views-observer-a-token-0123456789";
const OBSERVER_B_TOKEN: &str = "views-observer-b-token-0123456789";

fn auth_registry() -> AuthRegistry {
    AuthRegistry::from_plaintext(vec![
        (
            AGENT_TOKEN.into(),
            AuthIdentity::new(NS_A, "agent-1", Role::Agent).unwrap(),
        ),
        (
            HOST_TOKEN.into(),
            AuthIdentity::new(NS_A, "gateway-host", Role::Host).unwrap(),
        ),
        (
            ADMIN_TOKEN.into(),
            AuthIdentity::new(NS_A, "admin-a", Role::Admin).unwrap(),
        ),
        (
            EVALUATOR_TOKEN.into(),
            AuthIdentity::new(NS_A, "eval-a", Role::Evaluator).unwrap(),
        ),
        (
            WORKER_TOKEN.into(),
            AuthIdentity::new(NS_A, "worker-a", Role::Worker).unwrap(),
        ),
        (
            OBSERVER_A_TOKEN.into(),
            AuthIdentity::observer(NS_A, "observer-a").unwrap(),
        ),
        (
            OBSERVER_B_TOKEN.into(),
            AuthIdentity::observer(NS_B, "observer-b").unwrap(),
        ),
    ])
    .unwrap()
}

async fn build_fixture() -> (tempfile::TempDir, std::path::PathBuf, Store, HttpState) {
    let dir = tempfile::Builder::new()
        .permissions(<std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db_path = dir.path().join("views.sqlite3");
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db_path)
            .unwrap();
    }
    let db_path = db_path.canonicalize().unwrap();
    let store = Store::open(&db_path).await.unwrap();
    let host = Context::new(NS_A, "gateway-host", Role::Host).unwrap();
    let admin = Context::new(NS_A, "admin-a", Role::Admin).unwrap();
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: r#"{"schema_version":"rsia.host_reviewed_declarations.v1","host":"reference-host","host_version":"1.0.0","declarations":[{"name":"model","value_type":"string","enum_values":[],"default":{"kind":"value","value":"disabled"}}]}"#.into(),
    };
    let raw = serde_json::to_string(&source).unwrap();
    evo_engine::hosts::register_reviewed_host_surface_json(
        &admin,
        &store,
        "reference-surface",
        &raw,
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            retired: vec![],
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "ToolOnly protocol fixture has no native model slot".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
        },
        None,
    )
    .await
    .unwrap();

    seed_namespace_data(&store, NS_A, "admin-a", "a", 3).await;
    seed_namespace_data(&store, NS_B, "admin-b", "b", 2).await;

    let legacy_config = HostPrepareConfig {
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
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let prepare_config = CompleteHostPrepareConfig::from_producer(
        &legacy_config,
        typed_route_tool_source().unwrap(),
    )
    .unwrap();
    let auth = auth_registry();
    let service = HostService::new(store.clone(), host).unwrap();
    let management =
        ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap()).unwrap();
    let state = HttpState {
        service,
        prepare_config,
        auth,
        management,
    };
    (dir, db_path, store, state)
}

async fn seed_namespace_data(store: &Store, ns: &str, actor: &str, tag: &str, job_count: usize) {
    let admin = Context::new(ns, actor, Role::Admin).unwrap();
    let mut session = store.session().await.unwrap();
    for i in 0..job_count {
        let id = format!("job-{tag}-{i:02}");
        let job = ManagementJobV2 {
            id: id.clone(),
            schema_version: "rsia.management_job.v2".into(),
            operation: if i % 2 == 0 {
                "optimization.step".into()
            } else {
                "source.revoke".into()
            },
            request_key: format!("rk-{tag}-{i:02}"),
            payload_digest: hash(format!("payload-{tag}-{i}").as_bytes()),
            owner_actor: actor.into(),
            owner_role: Role::Admin,
            state: if i == 0 {
                ManagementJobState::Succeeded
            } else {
                ManagementJobState::Queued
            },
            step: "queued".into(),
            private_input_ref: format!("input-{tag}-{i:02}"),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: None,
            lease_until: 0,
            generation: 0,
            diagnostics: Vec::new(),
            created_at: 1_700_000_000 + (i as i64) * 10,
            finished_at: (i == 0).then_some(1_700_000_005),
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        };
        session.put(&admin, "job", &id, actor, &job).await.unwrap();
    }
    session.commit().await.unwrap();

    let billing_scope = format!("scope-{tag}");
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                billing_scope: billing_scope.clone(),
                root_budget_id: format!("root-budget-{tag}"),
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: format!("payer-{tag}"),
                authorization_receipt_digest: hash(billing_scope.as_bytes()),
                per_call_cap_micros: 1_000_000,
                total_limit_micros: 5_000_000,
                allowed_namespaces: vec![ns.into()],
                created_at: 1_700_000_000,
            },
        )
        .await
        .unwrap();
}

/// Deterministic table-state snapshot (row counts + content hashes) to assert
/// byte-for-byte zero writes across every view and refusal call (plan2:H1-04).
async fn persistent_snapshot(db_path: &Path) -> Vec<(String, i64, String)> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap();
    let mut out = Vec::new();
    for (table, sql) in [
        (
            "objects",
            "SELECT namespace || '|' || kind || '|' || id || '|' || owner || '|' || body FROM objects ORDER BY namespace, kind, id",
        ),
        (
            "audit",
            "SELECT CAST(seq AS TEXT) || '|' || namespace || '|' || payload || '|' || digest FROM audit ORDER BY seq",
        ),
        (
            "idempotency",
            "SELECT namespace || '|' || actor || '|' || operation || '|' || request_key || '|' || response FROM idempotency ORDER BY namespace, actor, operation, request_key",
        ),
        (
            "root_budgets",
            "SELECT billing_scope || '|' || root_budget_id || '|' || CAST(total_limit_micros AS TEXT) || '|' || CAST(stopped AS TEXT) FROM root_budgets ORDER BY billing_scope",
        ),
        (
            "root_budget_namespaces",
            "SELECT billing_scope || '|' || namespace FROM root_budget_namespaces ORDER BY billing_scope, namespace",
        ),
        (
            "root_budget_events",
            "SELECT CAST(seq AS TEXT) || '|' || billing_scope || '|' || event_kind || '|' || details FROM root_budget_events ORDER BY seq",
        ),
        (
            "root_budget_calls",
            "SELECT billing_scope || '|' || call_id || '|' || state FROM root_budget_calls ORDER BY billing_scope, call_id",
        ),
        (
            "memory_banks",
            "SELECT namespace || '|' || bank_id FROM memory_banks ORDER BY namespace, bank_id",
        ),
        (
            "memory_records",
            "SELECT bank_id || '|' || record_id FROM memory_records ORDER BY bank_id, record_id",
        ),
    ] {
        let rows: Vec<String> = sqlx::query_scalar(sql).fetch_all(&pool).await.unwrap();
        let count = rows.len() as i64;
        let digest = hash(rows.join("\n").as_bytes());
        out.push((table.into(), count, digest));
    }
    pool.close().await;
    out
}

async fn watch(db_path: &Path) -> sqlx::SqliteConnection {
    use sqlx::Connection;
    sqlx::SqliteConnection::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap()
}

async fn data_version(conn: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(conn)
        .await
        .unwrap()
}

async fn send_raw(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: impl Into<Body>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let response = app
        .clone()
        .oneshot(builder.body(body.into()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes).into_owned()}));
    (status, json)
}

#[tokio::test]
async fn wired_views_allow_admin_evaluator_observer_with_namespace_isolation_and_zero_writes() {
    let (_dir, db_path, _store, state) = build_fixture().await;
    let app = router(state);
    let before = persistent_snapshot(&db_path).await;
    let mut watcher = watch(&db_path).await;
    let version = data_version(&mut watcher).await;

    // Admin, Evaluator, and Observer in NS_A read wired views successfully and
    // see ONLY NS_A records (never NS_B).
    for (label, token) in [
        ("admin", ADMIN_TOKEN),
        ("evaluator", EVALUATOR_TOKEN),
        ("observer_a", OBSERVER_A_TOKEN),
    ] {
        let (status, jobs) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.jobs.list",
            Some(token),
            &[],
            "{}",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{label} view.jobs.list: {jobs}");
        let items = jobs["items"].as_array().unwrap();
        assert_eq!(items.len(), 3, "{label}");
        assert_eq!(items[0]["job_id"], "job-a-02");
        assert_eq!(items[1]["job_id"], "job-a-01");
        assert_eq!(items[2]["job_id"], "job-a-00");
        assert_eq!(items[2]["finished_at"], 1_700_000_005);
        assert!(items[0]["finished_at"].is_null());
        assert!(jobs["next_cursor"].is_null());
        assert!(jobs["as_of_ms"].as_i64().unwrap() > 0);

        let (status, budgets) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.budget.summary",
            Some(token),
            &[],
            "{}",
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{label} view.budget.summary: {budgets}"
        );
        let b_items = budgets["items"].as_array().unwrap();
        assert_eq!(b_items.len(), 1, "{label}");
        assert_eq!(b_items[0]["billing_scope"], "scope-a");
        assert_eq!(b_items[0]["root_budget_id"], "root-budget-a");
        assert!(budgets["routing_binding"].is_null());
        assert!(budgets["next_cursor"].is_null());
        assert!(budgets["as_of_ms"].as_i64().unwrap() > 0);
    }

    // Observer in NS_B sees ONLY NS_B records (strict namespace isolation),
    // and NS_A callers never see NS_B records.
    let (status, jobs_b) = send_raw(
        &app,
        "POST",
        "/v1/manage/view.jobs.list",
        Some(OBSERVER_B_TOKEN),
        &[],
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{jobs_b}");
    let ids_b: Vec<&str> = jobs_b["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["job_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids_b, vec!["job-b-01", "job-b-00"]);
    assert!(ids_b.iter().all(|id| !id.contains("-a-")));

    let (status, budgets_b) = send_raw(
        &app,
        "POST",
        "/v1/manage/view.budget.summary",
        Some(OBSERVER_B_TOKEN),
        &[],
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{budgets_b}");
    assert_eq!(budgets_b["items"].as_array().unwrap().len(), 1);
    assert_eq!(budgets_b["items"][0]["billing_scope"], "scope-b");
    assert_ne!(budgets_b["items"][0]["billing_scope"], "scope-a");

    // Multi-page pagination over HTTP using Observer token.
    let (status, page1) = send_raw(
        &app,
        "POST",
        "/v1/manage/view.jobs.list",
        Some(OBSERVER_A_TOKEN),
        &[],
        r#"{"page_size":2}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    assert_eq!(page1["items"][0]["job_id"], "job-a-02");
    assert_eq!(page1["items"][1]["job_id"], "job-a-01");
    let cursor = page1["next_cursor"].as_str().unwrap();

    let (status, page2) = send_raw(
        &app,
        "POST",
        "/v1/manage/view.jobs.list",
        Some(OBSERVER_A_TOKEN),
        &[],
        json!({"page_size": 2, "cursor": cursor}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert_eq!(page2["items"][0]["job_id"], "job-a-00");
    assert!(page2["next_cursor"].is_null());

    // Observer also reads /v1/health and /v2/health.
    for path in ["/v1/health", "/v2/health"] {
        let (status, health) = send_raw(&app, "GET", path, Some(OBSERVER_A_TOKEN), &[], "").await;
        assert_eq!(status, StatusCode::OK, "{path}: {health}");
        if path == "/v2/health" {
            assert_eq!(health["caller"]["role"], "observer");
        }
    }

    assert_eq!(data_version(&mut watcher).await, version, "zero writes");
    assert_eq!(persistent_snapshot(&db_path).await, before, "zero writes");
}

#[tokio::test]
async fn agent_host_worker_get_403_before_body_parse_and_wiring_on_all_13_views() {
    let (_dir, db_path, _store, state) = build_fixture().await;
    let app = router(state);
    let before = persistent_snapshot(&db_path).await;
    let mut watcher = watch(&db_path).await;
    let version = data_version(&mut watcher).await;

    let views: Vec<&str> = MANAGEMENT_CATALOG
        .iter()
        .filter(|entry| entry.role == RoleRequirement::ViewReader)
        .map(|entry| entry.name)
        .collect();
    assert_eq!(views.len(), 13);

    let oversize_body = format!(r#"{{"state":"{}"}}"#, "x".repeat(16 * 1024));
    assert!(oversize_body.len() > 16 * 1024);

    let payloads: Vec<(&str, &str)> = vec![
        ("valid_empty_obj", "{}"),
        ("malformed_json", "{not-valid-json"),
        ("empty_body", ""),
        ("duplicate_keys", r#"{"state":"queued","state":"failed"}"#),
        ("oversize_16kib", &oversize_body),
        ("body_identity", r#"{"namespace":"views-ns-b"}"#),
    ];

    // Agent, Host, and Worker MUST receive 403 forbidden BEFORE wiring check,
    // size check, or JSON parsing on EVERY view (wired and unwired, including view.memory.*).
    for (role_label, token) in [
        ("agent", AGENT_TOKEN),
        ("host", HOST_TOKEN),
        ("worker", WORKER_TOKEN),
    ] {
        for view in &views {
            let uri = format!("/v1/manage/{view}");
            for (payload_label, body) in &payloads {
                let (status, answer) =
                    send_raw(&app, "POST", &uri, Some(token), &[], (*body).to_owned()).await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{role_label} on {view} ({payload_label}): {answer}"
                );
                assert_eq!(
                    answer,
                    json!({"error": {"code": "forbidden"}}),
                    "{role_label} on {view} ({payload_label})"
                );
            }
        }
    }

    assert_eq!(data_version(&mut watcher).await, version, "zero writes");
    assert_eq!(persistent_snapshot(&db_path).await, before, "zero writes");
}

#[tokio::test]
async fn observer_is_refused_403_on_every_non_view_route_and_operation_even_with_bad_json() {
    let (_dir, db_path, _store, state) = build_fixture().await;
    let app = router(state);
    let before = persistent_snapshot(&db_path).await;
    let mut watcher = watch(&db_path).await;
    let version = data_version(&mut watcher).await;

    // 1. Every non-view HTTP route returns 403 forbidden even with malformed JSON.
    let static_routes = [
        ("POST", "/v1/tools/prepare"),
        ("POST", "/v1/tools/feedback"),
        ("POST", "/v1/tools/propose"),
        ("POST", "/v1/tools/inspect"),
        ("POST", "/v1/host/trace"),
        ("POST", "/v1/host/snapshot"),
        ("POST", "/v1/host/application"),
        ("POST", "/v1/host/memory/ingest_trace"),
        ("POST", "/v1/manage/control.review"),
        ("GET", "/v1/manage/jobs/job-a-00"),
        ("POST", "/v1/manage/jobs/job-a-00/cancel"),
        ("POST", "/v1/manage/view.runs.list"),
    ];
    for (method, uri) in static_routes {
        for body in ["{}", "{malformed"] {
            let payload = if method == "GET" { "" } else { body };
            let (status, answer) =
                send_raw(&app, method, uri, Some(OBSERVER_A_TOKEN), &[], payload).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "observer on {method} {uri} ({body}): {answer}"
            );
            assert_eq!(
                answer,
                json!({"error": {"code": "forbidden"}}),
                "observer on {method} {uri} ({body})"
            );
        }
    }

    // 2. Every non-ViewReader catalog operation (Dispatch, Formal, Offline, Health)
    // returns 403 forbidden for Observer (never 400 plane_mismatch / not_wired / invalid).
    let non_view_ops: Vec<&str> = MANAGEMENT_CATALOG
        .iter()
        .filter(|entry| entry.role != RoleRequirement::ViewReader)
        .map(|entry| entry.name)
        .collect();
    assert_eq!(non_view_ops.len(), MANAGEMENT_CATALOG.len() - 13);

    for op in non_view_ops {
        let uri = format!("/v1/manage/{op}");
        for body in ["{}", "{malformed"] {
            let (status, answer) =
                send_raw(&app, "POST", &uri, Some(OBSERVER_A_TOKEN), &[], body).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "observer on /v1/manage/{op} ({body}): {answer}"
            );
            assert_eq!(
                answer,
                json!({"error": {"code": "forbidden"}}),
                "observer on /v1/manage/{op} ({body})"
            );
        }
    }

    // 3. Unwired ViewReader operations return 400 management_operation_not_wired
    // (with no data) for Observer, Admin, and Evaluator, including on malformed
    // JSON or body-identity payloads because wiring runs before body parsing.
    let unwired_views: Vec<&str> = MANAGEMENT_CATALOG
        .iter()
        .filter(|entry| {
            entry.plane == Plane::Dispatch
                && entry.role == RoleRequirement::ViewReader
                && !evo_engine::dispatch::is_view_wired(entry.name)
        })
        .map(|entry| entry.name)
        .collect();
    assert_eq!(unwired_views.len(), 3);
    for op in unwired_views {
        let uri = format!("/v1/manage/{op}");
        for token in [OBSERVER_A_TOKEN, ADMIN_TOKEN, EVALUATOR_TOKEN] {
            for body in ["{}", "{malformed", r#"{"actor":"admin-a"}"#] {
                let (status, answer) = send_raw(&app, "POST", &uri, Some(token), &[], body).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{op} ({body}): {answer}");
                assert_eq!(
                    answer,
                    json!({"error": {"code": "management_operation_not_wired"}}),
                    "{op} ({body})"
                );
            }
        }
    }

    // 4. Wired candidate, findings, reports, and releases views succeed (or 404
    // on missing diff id) for Observer, Admin, and Evaluator over HTTP.
    for token in [OBSERVER_A_TOKEN, ADMIN_TOKEN, EVALUATOR_TOKEN] {
        for op in [
            "view.findings.list",
            "view.candidates.list",
            "view.candidates.pending",
            "view.reports.list",
        ] {
            let (status, answer) = send_raw(
                &app,
                "POST",
                &format!("/v1/manage/{op}"),
                Some(token),
                &[],
                "{}",
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{op}: {answer}");
            assert!(answer["items"].is_array());
            assert!(answer["as_of_ms"].is_i64());
        }
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.candidate.diff",
            Some(token),
            &[],
            r#"{"candidate_id":"missing-candidate"}"#,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "view.candidate.diff: {answer}"
        );
        assert_eq!(answer, json!({"error": {"code": "not_found"}}));
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.releases.chain",
            Some(token),
            &[],
            r#"{"profile_id":"default"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "view.releases.chain: {answer}");
        assert_eq!(answer["items"], json!([]));
        assert_eq!(
            answer["pointer"],
            json!({"active_release_id": null, "epoch": 0})
        );
        assert!(answer["uncertified"].is_null());
        assert!(answer["as_of_ms"].is_i64());
    }

    // 5. Wired synchronous Admin command `findings.ack` refuses non-Admin
    // principals with 403 forbidden before payload validation and routes Admin
    // requests to its strict DTO / 404 boundary with zero writes (plan2:H3-04).
    for token in [
        OBSERVER_A_TOKEN,
        AGENT_TOKEN,
        HOST_TOKEN,
        EVALUATOR_TOKEN,
        WORKER_TOKEN,
    ] {
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/findings.ack",
            Some(token),
            &[],
            "{malformed",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "findings.ack: {answer}");
        assert_eq!(answer, json!({"error": {"code": "forbidden"}}));
    }
    let (status, answer) = send_raw(
        &app,
        "POST",
        "/v1/manage/findings.ack",
        Some(ADMIN_TOKEN),
        &[],
        r#"{"request_key":"rk-http","finding_key":"0123456789abcdef0123456789abcdef"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "findings.ack: {answer}");
    assert_eq!(answer, json!({"error": {"code": "not_found"}}));

    assert_eq!(data_version(&mut watcher).await, version, "zero writes");
    assert_eq!(persistent_snapshot(&db_path).await, before, "zero writes");
}

#[tokio::test]
async fn wired_views_enforce_request_bounds_cursor_and_identity_guards_over_http() {
    let (_dir, db_path, _store, state) = build_fixture().await;
    let app = router(state);
    let before = persistent_snapshot(&db_path).await;
    let mut watcher = watch(&db_path).await;
    let version = data_version(&mut watcher).await;

    // 1. Missing or wrong bearer token -> 401.
    let (status, answer) =
        send_raw(&app, "POST", "/v1/manage/view.jobs.list", None, &[], "{}").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer, json!({"error": {"code": "bearer_token_required"}}));

    let (status, answer) = send_raw(
        &app,
        "POST",
        "/v1/manage/view.jobs.list",
        Some("wrong-token-0123456789"),
        &[],
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer, json!({"error": {"code": "invalid_bearer_token"}}));

    // 2. Identity headers -> 403 identity_headers_forbidden.
    for header in ["x-role", "x-namespace", "x-actor"] {
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.jobs.list",
            Some(OBSERVER_A_TOKEN),
            &[(header, "forged")],
            "{}",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{header}");
        assert_eq!(
            answer,
            json!({"error": {"code": "identity_headers_forbidden"}})
        );
    }

    // 3. Body identity fields -> 403 body_identity_forbidden.
    for body in [
        r#"{"namespace":"views-ns-b"}"#,
        r#"{"actor":"admin-a"}"#,
        r#"{"role":"admin"}"#,
    ] {
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.jobs.list",
            Some(OBSERVER_A_TOKEN),
            &[],
            body,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(
            answer,
            json!({"error": {"code": "body_identity_forbidden"}})
        );
    }

    // 4. Exact 16 KiB body (16,384 bytes) is accepted; 16,385 bytes is
    // rejected with 400 view_bound_exceeded (plan2:H1-04).
    let exact_pad = " ".repeat(16 * 1024 - 2);
    let exact_limit = format!("{{{exact_pad}}}");
    assert_eq!(exact_limit.len(), 16 * 1024);
    let (status, answer) = send_raw(
        &app,
        "POST",
        "/v1/manage/view.jobs.list",
        Some(OBSERVER_A_TOKEN),
        &[],
        exact_limit,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "exact 16,384 B body: {answer}");
    assert_eq!(answer["items"].as_array().unwrap().len(), 3);

    let pad = " ".repeat(16 * 1024 - 1);
    let too_big = format!("{{{pad}}}");
    assert_eq!(too_big.len(), 16 * 1024 + 1);
    let (status, answer) = send_raw(
        &app,
        "POST",
        "/v1/manage/view.jobs.list",
        Some(OBSERVER_A_TOKEN),
        &[],
        too_big,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer, json!({"error": {"code": "view_bound_exceeded"}}));

    // Outer 64 KiB HTTP RequestBodyLimitLayer runs before role check (same as
    // every other route on this server): Agent sending > 64 KiB gets 413.
    let over_http_limit = " ".repeat(65 * 1024);
    let (status, _) = send_raw(
        &app,
        "POST",
        "/v1/manage/view.jobs.list",
        Some(AGENT_TOKEN),
        &[],
        over_http_limit,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 5. page_size bounds & cursor > 512 B -> 400 view_bound_exceeded.
    for body in [
        r#"{"page_size":0}"#,
        r#"{"page_size":101}"#,
        &json!({"cursor": "a".repeat(513)}).to_string(),
    ] {
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.jobs.list",
            Some(OBSERVER_A_TOKEN),
            &[],
            body.to_owned(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert_eq!(answer, json!({"error": {"code": "view_bound_exceeded"}}));
    }

    // 6. Invalid cursor & cross-view / filter-mismatch cursor -> 400 invalid_cursor.
    let (status, page1) = send_raw(
        &app,
        "POST",
        "/v1/manage/view.jobs.list",
        Some(OBSERVER_A_TOKEN),
        &[],
        r#"{"page_size":1}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let jobs_cursor = page1["next_cursor"].as_str().unwrap();

    for (uri, body) in [
        (
            "/v1/manage/view.jobs.list",
            r#"{"cursor":"not-a-cursor!"}"#.to_owned(),
        ),
        (
            "/v1/manage/view.jobs.list",
            json!({"state": "queued", "cursor": jobs_cursor}).to_string(),
        ),
        (
            "/v1/manage/view.budget.summary",
            json!({"cursor": jobs_cursor}).to_string(),
        ),
    ] {
        let (status, answer) =
            send_raw(&app, "POST", uri, Some(OBSERVER_A_TOKEN), &[], body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri} {body}: {answer}");
        assert_eq!(answer, json!({"error": {"code": "invalid_cursor"}}));
    }

    // 7. Malformed JSON, empty body, duplicate keys, unknown keys, cursor: null -> 400 invalid_input.
    for body in [
        "",
        "{malformed",
        r#"{"state":"queued","state":"failed"}"#,
        r#"{"cursor":null}"#,
        r#"{"unknown_key":1}"#,
        r#"{"state":"not_a_real_state"}"#,
    ] {
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/view.jobs.list",
            Some(OBSERVER_A_TOKEN),
            &[],
            body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        assert_eq!(answer, json!({"error": {"code": "invalid_input"}}));
    }

    assert_eq!(data_version(&mut watcher).await, version, "zero writes");
    assert_eq!(persistent_snapshot(&db_path).await, before, "zero writes");
}

#[tokio::test]
async fn mt04_control_review_rejects_identity_headers_and_body_identity_with_zero_writes() {
    let (_dir, db_path, store, state) = build_fixture().await;
    let mut watcher = watch(&db_path).await;
    let app = router(state);

    let before = persistent_snapshot(&db_path).await;
    let version = data_version(&mut watcher).await;

    // 1. Identity headers on POST /v1/manage/control.review -> 403 identity_headers_forbidden.
    for header in ["x-role", "x-namespace", "x-actor", "X-Actor"] {
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/control.review",
            Some(ADMIN_TOKEN),
            &[(header, "forged")],
            r#"{"kind":"candidate","id":"missing-cand"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{header}: {answer}");
        assert_eq!(
            answer,
            json!({"error": {"code": "identity_headers_forbidden"}})
        );
    }
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before,
        "header rejections on control.review must make zero writes"
    );

    // 2. Body identity fields on POST /v1/manage/control.review -> 403 body_identity_forbidden
    // (never 400 invalid_review_payload; plan2:MT-04).
    for key in ["actor", "role", "namespace"] {
        let payload = json!({
            "kind": "candidate",
            "id": "missing-cand",
            key: "spoofed-identity"
        })
        .to_string();
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/control.review",
            Some(ADMIN_TOKEN),
            &[],
            payload,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "MT-04 control.review body key {key} must return 403, got {status}: {answer}"
        );
        assert_eq!(
            answer,
            json!({"error": {"code": "body_identity_forbidden"}})
        );
    }

    // 3. Unauthorized callers are refused before payload parsing (Agent/Host/Evaluator -> 404
    // review_unavailable; Observer -> 403 forbidden on all non-view routes).
    for (token, expected_status, expected_code) in [
        (AGENT_TOKEN, StatusCode::NOT_FOUND, "review_unavailable"),
        (HOST_TOKEN, StatusCode::NOT_FOUND, "review_unavailable"),
        (EVALUATOR_TOKEN, StatusCode::NOT_FOUND, "review_unavailable"),
        (OBSERVER_A_TOKEN, StatusCode::FORBIDDEN, "forbidden"),
    ] {
        let (status, answer) = send_raw(
            &app,
            "POST",
            "/v1/manage/control.review",
            Some(token),
            &[],
            r#"{"actor":"spoofed"}"#,
        )
        .await;
        assert_eq!(status, expected_status, "{answer}");
        assert_eq!(answer, json!({"error": {"code": expected_code}}));
    }

    assert_eq!(data_version(&mut watcher).await, version, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before,
        "body identity rejections on control.review must make zero writes"
    );
    store.close().await;
}
