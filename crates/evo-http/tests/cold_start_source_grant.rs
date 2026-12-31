//! End-to-end HTTP tests for `optimization.source_selection.grant`
//! (plan2:AM-57, plan2:D-107, plan2:D-119, plan2:D-121, plan2:H2-09, plan2:RV-37).

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use evo_core::contract::{CapabilityLevel, HostCapabilities, SystemSnapshot};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::optimization::{
    OptimizationTrace, SkillFailureDiagnosis, SkillFailureKind, TraceOutcome,
};
use evo_core::{Context, Role, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router, typed_route_tool_source};
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use tower::ServiceExt;

const NS: &str = "ns_vec";
const ADMIN_TOKEN: &str = "cold-grant-admin-token-0123456789";
const AGENT_TOKEN: &str = "cold-grant-agent-token-0123456789";
const DIAG_SENTINEL: &str = "SECRET_HTTP_DIAG_TEXT_9981";
const VECTORS_JSON: &str =
    include_str!("../../../docs/phase2/norms/n5-memory-manage-ops/vectors/cold-start-refs.json");

async fn setup() -> (tempfile::TempDir, std::path::PathBuf, Store, axum::Router) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cold-grant-http.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let auth = AuthRegistry::from_plaintext(
        [
            (ADMIN_TOKEN, "admin", Role::Admin),
            (AGENT_TOKEN, "agent-1", Role::Agent),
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

async fn post_grant(app: &axum::Router, token: &str, body: Value) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri("/v1/manage/optimization.source_selection.grant")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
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

async fn watch(path: &Path) -> (sqlx::SqliteConnection, i64) {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let v = data_version(&mut conn).await;
    (conn, v)
}

async fn data_version(conn: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(conn)
        .await
        .unwrap()
}

async fn store_run(store: &Store, host: &Context, run_id: &str, diag: Option<&str>) {
    let body = format!("http trace body {run_id}").into_bytes();
    let excerpt = String::from_utf8(body.clone()).unwrap();
    let excerpt_end = body.len();
    store_trace_authority(
        store,
        host,
        &StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: run_id.into(),
                body: body.clone(),
                parent_family: "fam-http".into(),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace: OptimizationTrace {
                run_id: run_id.into(),
                parent_family: "fam-http".into(),
                source_digest: hash(&body),
                purpose: Purpose::Development,
                outcome: if diag.is_some() {
                    TraceOutcome::TaskFailure
                } else {
                    TraceOutcome::Success
                },
                diagnosis: diag.map(|reason| SkillFailureDiagnosis {
                    kind: SkillFailureKind::SkillDefect,
                    skill_id: "skill-http".into(),
                    bundle_digest: hash(b"bundle"),
                    request_digest: hash(b"request"),
                    rule_id: None,
                    support: vec![],
                    counterexamples: vec![],
                    reason: reason.into(),
                }),
                excerpt,
                seed: 1,
            },
            excerpt_start: 0,
            excerpt_end,
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn source_selection_grant_enforces_http_status_codes_watermark_and_zero_writes() {
    let (_dir, path, store, app) = setup().await;
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    store_run(&store, &host, "run_vec_1", None).await;
    store_run(&store, &host, "run_vec_2", None).await;
    store_run(&store, &host, "run_diag", Some(DIAG_SENTINEL)).await;
    store_run(&store, &host, "run_rev", None).await;

    let root: Value = serde_json::from_str(VECTORS_JSON).unwrap();
    let group = root["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == "source_selection")
        .unwrap();
    let runs_only = &group["cases"][0];
    let extra_raw: Value =
        serde_json::from_str(group["rejected_at_entry"][0]["raw_utf8"].as_str().unwrap()).unwrap();

    // Storage seeds a level-0 watermark row on first write (plan2:D-119);
    // remove it explicitly so step 2 verifies missing watermark rows fail closed with 409.
    {
        let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&path);
        let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
        sqlx::query("DELETE FROM revoke_watermark WHERE namespace = ?")
            .bind(NS)
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::Connection::close(conn).await.unwrap();
    }

    let (mut watcher, before_v) = watch(&path).await;

    // 1. Non-Admin -> 403 forbidden.
    let (status, body) = post_grant(&app, AGENT_TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({"error": {"code": "forbidden"}}));

    // 2. Missing watermark row -> 409 conflict.
    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({"request_key": "http-no-wm", "selection": runs_only["input"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error": {"code": "conflict"}}));
    assert_eq!(data_version(&mut watcher).await, before_v);

    // Insert explicit level-0 watermark row.
    {
        let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&path);
        let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
        sqlx::query("INSERT INTO revoke_watermark(namespace, seq, digest) VALUES(?, 0, ?)")
            .bind(NS)
            .bind("0".repeat(64))
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::Connection::close(conn).await.unwrap();
    }
    let after_wm_v = data_version(&mut watcher).await;

    // 3. Entry refusals (extra key, outbound grant, missing run, diagnosis) -> zero writes.
    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({"request_key": "http-extra", "selection": extra_raw}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": {"code": "invalid_input"}}));

    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({
            "request_key": "http-no-excerpt",
            "selection": {"roots": [], "run_ids": ["run_vec_1"], "purpose": "development", "allow_model_excerpts": false}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": {"code": "invalid_input"}}));

    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({
            "request_key": "http-missing",
            "selection": {"roots": [], "run_ids": ["run_absent"], "purpose": "development", "allow_model_excerpts": true}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({"error": {"code": "not_found"}}));

    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({
            "request_key": "http-diag",
            "selection": {"roots": [], "run_ids": ["run_diag"], "purpose": "development", "allow_model_excerpts": true}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"error": {"code": "invalid_input", "details": {"field": "run_diag"}}})
    );
    assert!(!body.to_string().contains(DIAG_SENTINEL));
    assert_eq!(data_version(&mut watcher).await, after_wm_v);

    // 4. Positive grant + cross-key zero-write replay at watermark 0.
    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({"request_key": "http-ok-1", "selection": runs_only["input"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "source_selection_ref": runs_only["ref"],
            "revoke_watermark": 0,
            "replayed": false,
        })
    );
    let after_ok_v = data_version(&mut watcher).await;
    assert_ne!(after_ok_v, after_wm_v);

    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({"request_key": "http-ok-2", "selection": runs_only["input"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "source_selection_ref": runs_only["ref"],
            "revoke_watermark": 0,
            "replayed": true,
        })
    );
    assert_eq!(data_version(&mut watcher).await, after_ok_v);

    // 5. Revoked run -> 409 source_revoked, zero writes.
    LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run_rev".into(),
        },
        "revoked in http test",
        10,
    )
    .await
    .unwrap();
    let after_rev_v = data_version(&mut watcher).await;
    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({
            "request_key": "http-rev",
            "selection": {"roots": [], "run_ids": ["run_rev"], "purpose": "development", "allow_model_excerpts": true}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error": {"code": "source_revoked"}}));
    assert_eq!(data_version(&mut watcher).await, after_rev_v);

    // 6. Conflicting existing object -> 409 already_exists, zero writes.
    let single_sel = SourceSelection {
        roots: vec![],
        run_ids: vec!["run_vec_2".into()],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    let conflict_ref = format!("optgrant-{}", evo_core::fingerprint(&single_sel).unwrap());
    {
        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                &conflict_ref,
                admin.actor(),
                &json!({"corrupted": true}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let after_corrupt_v = data_version(&mut watcher).await;
    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({"request_key": "http-already", "selection": single_sel}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error": {"code": "already_exists"}}));
    assert_eq!(data_version(&mut watcher).await, after_corrupt_v);
}

#[tokio::test]
async fn http_untrusted_run_returns_400_not_403_and_deleted_watermark_replay_returns_409() {
    let (_dir, path, store, app) = setup().await;
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    store_run(&store, &host, "run_vec_1", None).await;

    // Seed a structurally valid StoredTraceAuthority whose origin/attestation
    // are untrusted so `load_stored_source` returns `Error::Forbidden`. Over
    // HTTP, `optimization.source_selection.grant` must map that to 400
    // `invalid_input` (never 403 `forbidden`) with zero writes.
    let untrusted_body = b"structurally valid untrusted run body".to_vec();
    let untrusted_excerpt = String::from_utf8(untrusted_body.clone()).unwrap();
    let untrusted_end = untrusted_body.len();
    let untrusted = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: "run_untrusted".into(),
            body: untrusted_body.clone(),
            parent_family: "fam-http".into(),
            task_origin: TaskOrigin::ImportedHistory,
            execution_attestation: ExecutionAttestation::UnverifiedImport,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: "run_untrusted".into(),
            parent_family: "fam-http".into(),
            source_digest: hash(&untrusted_body),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: untrusted_excerpt,
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: untrusted_end,
    };
    {
        let mut session = store.session().await.unwrap();
        session
            .put(&host, "run", "run_untrusted", host.actor(), &untrusted)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let (mut watcher, before_untrusted_v) = watch(&path).await;
    let (status, body) = post_grant(
        &app,
        ADMIN_TOKEN,
        json!({
            "request_key": "http-untrusted-run",
            "selection": {
                "roots": [],
                "run_ids": ["run_untrusted"],
                "purpose": "development",
                "allow_model_excerpts": true
            }
        }),
    )
    .await;
    assert_ne!(status, StatusCode::FORBIDDEN);
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": {"code": "invalid_input"}}));
    assert_eq!(data_version(&mut watcher).await, before_untrusted_v);

    // First grant succeeds at watermark 0.
    let replay_payload = json!({
        "request_key": "http-wm-delete-replay",
        "selection": {
            "roots": [],
            "run_ids": ["run_vec_1"],
            "purpose": "development",
            "allow_model_excerpts": true
        }
    });
    let (status, body) = post_grant(&app, ADMIN_TOKEN, replay_payload.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["replayed"], false);
    assert_eq!(body["revoke_watermark"], 0);

    // Delete the watermark row, then replay with the exact same request_key:
    // must return 409 conflict with zero writes (plan2:D-119).
    {
        let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&path);
        let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
        sqlx::query("DELETE FROM revoke_watermark WHERE namespace = ?")
            .bind(NS)
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::Connection::close(conn).await.unwrap();
    }
    let before_replay_v = data_version(&mut watcher).await;
    let (status, body) = post_grant(&app, ADMIN_TOKEN, replay_payload).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error": {"code": "conflict"}}));
    assert_eq!(data_version(&mut watcher).await, before_replay_v);
}
