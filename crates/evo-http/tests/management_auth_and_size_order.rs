//! Integration tests verifying management role-before-body-parse precedence
//! and route-level JSON `413 payload_too_large` with 404-before-413 routing
//! order (`plan2:AM-27`, `plan2:H1-02`, `plan2:A0A-08`).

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
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{
    AuthIdentity, AuthRegistry, HttpState, MAX_HTTP_BODY_BYTES, router, typed_route_tool_source,
};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;
use tower::ServiceExt;

const NS: &str = "auth-size-order-ns";

const AGENT_TOKEN: &str = "order-agent-token-0123456789";
const HOST_TOKEN: &str = "order-host-token-0123456789";
const ADMIN_TOKEN: &str = "order-admin-token-0123456789";
const EVALUATOR_TOKEN: &str = "order-eval-token-0123456789";
const WORKER_TOKEN: &str = "order-worker-token-0123456789";
const OBSERVER_TOKEN: &str = "order-observer-token-0123456789";

fn auth_registry() -> AuthRegistry {
    AuthRegistry::from_plaintext(vec![
        (
            AGENT_TOKEN.into(),
            AuthIdentity::new(NS, "agent-1", Role::Agent).unwrap(),
        ),
        (
            HOST_TOKEN.into(),
            AuthIdentity::new(NS, "gateway-host", Role::Host).unwrap(),
        ),
        (
            ADMIN_TOKEN.into(),
            AuthIdentity::new(NS, "admin-1", Role::Admin).unwrap(),
        ),
        (
            EVALUATOR_TOKEN.into(),
            AuthIdentity::new(NS, "eval-1", Role::Evaluator).unwrap(),
        ),
        (
            WORKER_TOKEN.into(),
            AuthIdentity::new(NS, "worker-1", Role::Worker).unwrap(),
        ),
        (
            OBSERVER_TOKEN.into(),
            AuthIdentity::observer(NS, "observer-1").unwrap(),
        ),
    ])
    .unwrap()
}

async fn build_fixture() -> (tempfile::TempDir, std::path::PathBuf, Store, HttpState) {
    let dir = tempfile::Builder::new()
        .permissions(<std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db_path = dir.path().join("order.sqlite3");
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
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let admin = Context::new(NS, "admin-1", Role::Admin).unwrap();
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
        "order-surface-v1",
        &raw,
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            retired: vec![],
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "fixture".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
        },
        None,
    )
    .await
    .unwrap();
    let legacy_config = HostPrepareConfig {
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            mandatory_context_digest: hash(b"order-mandatory-context"),
            tools: vec![],
        },
        host_surface_id: "order-surface-v1".into(),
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

async fn data_version(path: &Path) -> i64 {
    let url = format!("sqlite://{}?mode=ro", path.display());
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    let ver: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    ver
}

async fn send_oneshot(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = builder.body(Body::from(body.to_owned())).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn spawn_server(state: HttpState) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, task)
}

fn send_content_length_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = token {
        head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header terminator");
    let header_text = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");
    let content_type = header_text
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-type")
                .then(|| v.trim().to_ascii_lowercase())
        })
        .unwrap_or_default();
    let resp_body = raw[split + 4..].to_vec();
    (status, content_type, resp_body)
}

fn send_chunked_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
    );
    if let Some(tok) = token {
        head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let chunk_size = format!("{:x}\r\n", body.len());
    let _ = stream.write_all(chunk_size.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.write_all(b"\r\n0\r\n\r\n");
    let _ = stream.flush();

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header terminator");
    let header_text = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");
    let content_type = header_text
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-type")
                .then(|| v.trim().to_ascii_lowercase())
        })
        .unwrap_or_default();
    let resp_body = raw[split + 4..].to_vec();
    (status, content_type, resp_body)
}

fn padded_prepare_exact(size: usize) -> String {
    let core = r#"{"request_key":"exact-64k","goal":"check exact 64k"}"#;
    assert!(size > core.len());
    let pad = " ".repeat(size - core.len());
    format!("{core}{pad}")
}

#[tokio::test]
async fn every_mounted_route_rejects_oversize_body_with_json_payload_too_large_and_404_runs_first()
{
    let (_dir, _db_path, store, state) = build_fixture().await;
    let (addr, server) = spawn_server(state).await;
    let base = format!("http://{addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let over_64k = "x".repeat(MAX_HTTP_BODY_BYTES + 1);
    let over_3m = "y".repeat(3 * 1024 * 1024);

    // 1. Exact 64 KiB boundary on POST /v1/tools/prepare is accepted (200 OK).
    let exact_body = padded_prepare_exact(MAX_HTTP_BODY_BYTES);
    assert_eq!(exact_body.len(), MAX_HTTP_BODY_BYTES);
    let exact_resp = client
        .post(format!("{base}/v1/tools/prepare"))
        .bearer_auth(AGENT_TOKEN)
        .body(exact_body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        exact_resp.status(),
        StatusCode::OK,
        "exact 64 KiB body must pass body limit"
    );

    // 2. Every single mounted route returns normative JSON 413 payload_too_large
    //    for BOTH Content-Length > 64 KiB and chunked > 64 KiB bodies.
    let routes: &[(&str, &str, Option<&str>)] = &[
        ("GET", "/healthz", None),
        ("GET", "/v1/health", Some(AGENT_TOKEN)),
        ("GET", "/v2/health", Some(AGENT_TOKEN)),
        ("POST", "/v1/tools/prepare", Some(AGENT_TOKEN)),
        ("POST", "/v1/tools/feedback", Some(AGENT_TOKEN)),
        ("POST", "/v1/tools/propose", Some(AGENT_TOKEN)),
        ("POST", "/v1/tools/inspect", Some(AGENT_TOKEN)),
        ("POST", "/v1/host/trace", Some(HOST_TOKEN)),
        ("POST", "/v1/host/snapshot", Some(HOST_TOKEN)),
        ("POST", "/v1/host/application", Some(HOST_TOKEN)),
        ("POST", "/v1/manage/control.review", Some(ADMIN_TOKEN)),
        ("POST", "/v1/manage/view.jobs.list", Some(ADMIN_TOKEN)),
        ("POST", "/v1/manage/findings.ack", Some(ADMIN_TOKEN)),
        ("POST", "/v1/manage/meta.start", Some(ADMIN_TOKEN)),
        ("GET", "/v1/manage/jobs/job-missing", Some(ADMIN_TOKEN)),
        (
            "POST",
            "/v1/manage/jobs/job-missing/cancel",
            Some(ADMIN_TOKEN),
        ),
    ];

    for &(method, path, token) in routes {
        // 2a. Explicit Content-Length (65,537 bytes).
        let req_method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut req = client
            .request(req_method, format!("{base}{path}"))
            .body(over_64k.clone());
        if let Some(tok) = token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let body: Value = resp.json().await.unwrap_or_else(|e| {
            panic!("{method} {path} (Content-Length) did not return JSON: {e}")
        });
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{method} {path} (Content-Length)"
        );
        assert!(
            ct.contains("application/json"),
            "{method} {path} content-type={ct}"
        );
        assert_eq!(
            body,
            json!({"error": {"code": "payload_too_large"}}),
            "{method} {path} (Content-Length)"
        );

        // 2b. Transfer-Encoding: chunked (65,537 bytes, no Content-Length).
        let body_bytes = over_64k.as_bytes().to_vec();
        let path_owned = path.to_string();
        let method_owned = method.to_string();
        let tok_owned = token.map(str::to_string);
        let (chunk_status, chunk_ct, chunk_raw) = tokio::task::spawn_blocking(move || {
            send_chunked_raw(
                addr,
                &method_owned,
                &path_owned,
                tok_owned.as_deref(),
                &body_bytes,
            )
        })
        .await
        .unwrap();
        let chunk_json: Value = serde_json::from_slice(&chunk_raw).unwrap_or_else(|e| {
            panic!(
                "{method} {path} (chunked) did not return JSON ({e}): {:?}",
                String::from_utf8_lossy(&chunk_raw)
            )
        });
        assert_eq!(chunk_status, 413, "{method} {path} (chunked)");
        assert!(
            chunk_ct.contains("application/json"),
            "{method} {path} (chunked) content-type={chunk_ct}"
        );
        assert_eq!(
            chunk_json,
            json!({"error": {"code": "payload_too_large"}}),
            "{method} {path} (chunked)"
        );
    }

    // 3. Unmatched routes return 404 BEFORE 413, even with 65,537 B and 3 MiB bodies.
    for (method, path) in [
        ("POST", "/v1/does-not-exist"),
        ("GET", "/v1/does-not-exist"),
        ("POST", "/v1/memory/ingest_trace"),
    ] {
        let req_method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let resp = client
            .request(req_method, format!("{base}{path}"))
            .bearer_auth(AGENT_TOKEN)
            .body(over_64k.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{method} {path} (65537B) must return 404 before 413"
        );

        let body_3m = over_3m.as_bytes().to_vec();
        let path_3m = path.to_string();
        let method_3m = method.to_string();
        let (status_3m, _, _) = tokio::task::spawn_blocking(move || {
            send_content_length_raw(addr, &method_3m, &path_3m, Some(AGENT_TOKEN), &body_3m)
        })
        .await
        .unwrap();
        assert_eq!(
            status_3m, 404,
            "{method} {path} (3MiB Content-Length) must return 404 before 413"
        );

        let body_bytes = over_64k.as_bytes().to_vec();
        let path_owned = path.to_string();
        let method_owned = method.to_string();
        let (chunk_status, _, _) = tokio::task::spawn_blocking(move || {
            send_chunked_raw(
                addr,
                &method_owned,
                &path_owned,
                Some(AGENT_TOKEN),
                &body_bytes,
            )
        })
        .await
        .unwrap();
        assert_eq!(
            chunk_status, 404,
            "{method} {path} (chunked) must return 404 before 413"
        );
    }

    server.abort();
    store.close().await;
}

#[tokio::test]
async fn management_role_check_precedes_body_parsing_across_dispatch_operations() {
    let (_dir, db_path, store, state) = build_fixture().await;
    let app = router(state);
    let before = data_version(&db_path).await;
    let forbidden = json!({"error": {"code": "forbidden"}});
    let bad_bodies = ["{not json", r#"{"a":1,"a":2}"#, r#"{"role":"admin"}"#, ""];

    // 1. All 13 view.* operations: Agent, Host, Worker + bad JSON -> 403 forbidden.
    let view_ops: Vec<&str> = MANAGEMENT_CATALOG
        .iter()
        .filter(|e| e.plane == Plane::Dispatch && e.role == RoleRequirement::ViewReader)
        .map(|e| e.name)
        .collect();
    assert_eq!(view_ops.len(), 13);
    for op in view_ops {
        let uri = format!("/v1/manage/{op}");
        for (label, tok) in [
            ("agent", AGENT_TOKEN),
            ("host", HOST_TOKEN),
            ("worker", WORKER_TOKEN),
        ] {
            for body in bad_bodies {
                let (status, answer) = send_oneshot(&app, "POST", &uri, Some(tok), body).await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{label} on {op} with {body:?}"
                );
                assert_eq!(answer, forbidden, "{label} on {op} with {body:?}");
            }
        }
    }

    // 2. Admin Dispatch operations (AsyncJob + SyncCommand): non-Admin + bad JSON -> 403;
    //    Admin + bad JSON -> 400 invalid_management_payload.
    let admin_ops = [
        "meta.start",
        "source.revoke",
        "optimization.step",
        "backup.create",
        "exploration.start",
        "development.control.register",
        "memory.records.archive",
        "findings.ack",
        "memory.bank.create",
    ];
    for op in admin_ops {
        let uri = format!("/v1/manage/{op}");
        for (label, tok) in [
            ("agent", AGENT_TOKEN),
            ("host", HOST_TOKEN),
            ("worker", WORKER_TOKEN),
            ("evaluator", EVALUATOR_TOKEN),
            ("observer", OBSERVER_TOKEN),
        ] {
            for body in bad_bodies {
                let (status, answer) = send_oneshot(&app, "POST", &uri, Some(tok), body).await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{label} on {op} with {body:?}"
                );
                assert_eq!(answer, forbidden, "{label} on {op} with {body:?}");
            }
        }
        let (status, answer) =
            send_oneshot(&app, "POST", &uri, Some(ADMIN_TOKEN), "{not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "admin on {op}");
        assert_eq!(
            answer,
            json!({"error": {"code": "invalid_management_payload"}}),
            "admin on {op}"
        );
    }

    // 3. Evaluator Dispatch operations: non-Evaluator + bad JSON -> 403;
    //    Evaluator + bad JSON -> 400 invalid_management_payload.
    let eval_ops = [
        "experiment.register",
        "evaluation.start",
        "evaluation.status",
        "ticket.void",
    ];
    for op in eval_ops {
        let uri = format!("/v1/manage/{op}");
        for (label, tok) in [
            ("agent", AGENT_TOKEN),
            ("host", HOST_TOKEN),
            ("worker", WORKER_TOKEN),
            ("admin", ADMIN_TOKEN),
            ("observer", OBSERVER_TOKEN),
        ] {
            for body in bad_bodies {
                let (status, answer) = send_oneshot(&app, "POST", &uri, Some(tok), body).await;
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{label} on {op} with {body:?}"
                );
                assert_eq!(answer, forbidden, "{label} on {op} with {body:?}");
            }
        }
        let (status, answer) =
            send_oneshot(&app, "POST", &uri, Some(EVALUATOR_TOKEN), "{not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "evaluator on {op}");
        assert_eq!(
            answer,
            json!({"error": {"code": "invalid_management_payload"}}),
            "evaluator on {op}"
        );
    }

    // 4. HostOrAdmin Dispatch operation (`monitoring.environment.record`):
    //    Agent/Worker/Evaluator/Observer + bad JSON -> 403;
    //    Host and Admin + bad JSON -> 400 invalid_management_payload.
    let host_or_admin_uri = "/v1/manage/monitoring.environment.record";
    for (label, tok) in [
        ("agent", AGENT_TOKEN),
        ("worker", WORKER_TOKEN),
        ("evaluator", EVALUATOR_TOKEN),
        ("observer", OBSERVER_TOKEN),
    ] {
        let (status, answer) =
            send_oneshot(&app, "POST", host_or_admin_uri, Some(tok), "{not json").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label} on monitoring.env");
        assert_eq!(answer, forbidden);
    }
    for (label, tok) in [("host", HOST_TOKEN), ("admin", ADMIN_TOKEN)] {
        let (status, answer) =
            send_oneshot(&app, "POST", host_or_admin_uri, Some(tok), "{not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label} on monitoring.env");
        assert_eq!(
            answer,
            json!({"error": {"code": "invalid_management_payload"}})
        );
    }

    // 5. Non-Dispatch planes and unknown names keep Admin's existing order.
    for (op, valid_code) in [
        ("restore", "management_operation_plane_mismatch"),
        ("restore.scrub", "management_operation_plane_mismatch"),
        ("release.rollback", "management_operation_plane_mismatch"),
        ("health.read", "management_operation_plane_mismatch"),
        ("unknown.management", "unknown_management_operation"),
    ] {
        let uri = format!("/v1/manage/{op}");
        let (status, answer) =
            send_oneshot(&app, "POST", &uri, Some(ADMIN_TOKEN), "{not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "admin bad json on {op}");
        assert_eq!(
            answer,
            json!({"error": {"code": "invalid_management_payload"}})
        );
        let (status, answer) = send_oneshot(&app, "POST", &uri, Some(ADMIN_TOKEN), "{}").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "admin empty json on {op}");
        assert_eq!(answer, json!({"error": {"code": valid_code}}));
    }

    assert_eq!(
        data_version(&db_path).await,
        before,
        "no refusal may write to SQLite"
    );
    store.close().await;
}

#[tokio::test]
async fn non_admin_job_owner_can_read_status_and_cancel_own_job() {
    let (_dir, _db_path, store, state) = build_fixture().await;
    let app = router(state);

    // Submit a real async management job as a non-Admin owner (Role::Evaluator).
    let submit_payload = json!({
        "schema_version": "rsia.management.evaluation_status.v1",
        "request_key": "rk-eval-owner-01",
        "ticket_id": "ticket-eval-owner-01"
    })
    .to_string();
    let (submit_status, submit_body) = send_oneshot(
        &app,
        "POST",
        "/v1/manage/evaluation.status",
        Some(EVALUATOR_TOKEN),
        &submit_payload,
    )
    .await;
    assert_eq!(
        submit_status,
        StatusCode::OK,
        "evaluator submit evaluation.status: {submit_body}"
    );
    let job_id = submit_body["id"]
        .as_str()
        .expect("submitted job must have an id")
        .to_owned();

    let status_uri = format!("/v1/manage/jobs/{job_id}");
    let cancel_uri = format!("/v1/manage/jobs/{job_id}/cancel");

    // Non-Admin job owner (Evaluator) can read job.status -> 200 OK.
    let (status, body) = send_oneshot(&app, "GET", &status_uri, Some(EVALUATOR_TOKEN), "").await;
    assert_eq!(status, StatusCode::OK, "evaluator owner job.status: {body}");
    assert_eq!(body["id"], json!(job_id));

    // Other roles (Admin non-owner -> 404; Agent/Host/Observer -> 403) cannot read Evaluator's job.
    let (admin_status, _) = send_oneshot(&app, "GET", &status_uri, Some(ADMIN_TOKEN), "").await;
    assert_eq!(admin_status, StatusCode::NOT_FOUND);
    for (label, tok) in [
        ("agent", AGENT_TOKEN),
        ("host", HOST_TOKEN),
        ("observer", OBSERVER_TOKEN),
    ] {
        let (s, _) = send_oneshot(&app, "GET", &status_uri, Some(tok), "").await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "{label} must not read evaluator job"
        );
    }

    // Non-Admin job owner (Evaluator) can call job.cancel -> 200 OK.
    let (cancel_status, cancel_body) =
        send_oneshot(&app, "POST", &cancel_uri, Some(EVALUATOR_TOKEN), "{}").await;
    assert_eq!(
        cancel_status,
        StatusCode::OK,
        "evaluator owner job.cancel: {cancel_body}"
    );
    assert_eq!(cancel_body["id"], json!(job_id));

    // Subsequent job.status by the same non-Admin owner remains readable -> 200 OK.
    let (after_status, after_body) =
        send_oneshot(&app, "GET", &status_uri, Some(EVALUATOR_TOKEN), "").await;
    assert_eq!(after_status, StatusCode::OK, "after cancel: {after_body}");
    assert_eq!(after_body["id"], json!(job_id));

    store.close().await;
}
