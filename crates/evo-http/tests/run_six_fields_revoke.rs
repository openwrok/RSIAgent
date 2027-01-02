//! Tests for `evo_core::Run` six optional fields, single-identity v1 9-key
//! byte-exact preservation, multi-identity population, `Release.canary_actors`
//! deprecation, four-shape service-run revocation cleanup without
//! `blocked_unknown_scope`, and static cleanup key-count check
//! (plan2:ER-06, plan2:ER-12, plan2:D-63, plan2:D-81, plan2:D-104,
//! plan2:MT-20, plan2:MT-21).

#![cfg(unix)]

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot,
};
use evo_core::{Context, HostRegistration, Prepare, Release, Role, Run, ServiceRunIngress, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::hosts::{
    HTTP_GATEWAY_HOST_ID, HTTP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID, MCP_GATEWAY_SURFACE_ID,
    REFERENCE_MANDATORY_CONTEXT_INPUT,
};
use evo_engine::service::{
    CompleteHostPrepareConfig, HostPrepareConfig, HostService, ServiceRunMeta,
};
use evo_http::{
    AuthIdentity, AuthRegistry, GATEWAY_HOST_ACTOR, HealthControl, HttpState, IDENTITIES_SCHEMA_V1,
    PrepareConfigTable, ServeAuthEnv, current_effective_uid, load_serve_auth_registry_with_euid,
    router, router_with_health_and_prepare_configs, typed_route_tool_source,
};
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tower::ServiceExt;

const NS: &str = "run6-ns";
const TOK_SINGLE: &str = "tok_run6_single_agent_0123456789abcdef";
const TOK_HCA_HTTP: &str = "tok_run6_hca_http_secret_0123456789abc";
const TOK_HCA_MCP: &str = "tok_run6_hca_mcp_secret_0123456789abcd";
const TOK_HCB_HTTP: &str = "tok_run6_hcb_http_secret_0123456789abc";
const TOK_ADMIN: &str = "tok_run6_admin_secret_0123456789abcdef";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .expect("create tempdir")
}

fn write_0600(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("open 0600");
    file.write_all(bytes).expect("write");
    fs::set_permissions(path, Permissions::from_mode(0o600)).expect("chmod");
}

async fn register_surface(admin: &Context, store: &Store, id: &str, host: &str, version: &str) {
    let original = json!({
        "schema_version": "rsia.host_reviewed_declarations.v1",
        "host": host,
        "host_version": version,
        "declarations": [{
            "name": "model",
            "value_type": "string",
            "enum_values": [],
            "default": {"kind": "value", "value": "disabled"}
        }]
    });
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: serde_json::to_string(&original).unwrap(),
    };
    let raw_source = serde_json::to_string(&source).unwrap();
    evo_engine::hosts::register_reviewed_host_surface_json(
        admin,
        store,
        id,
        &raw_source,
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "ToolOnly fixture".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
            retired: vec![],
        },
        None,
    )
    .await
    .unwrap();
}

async fn post_prepare(
    app: &axum::Router,
    token: &str,
    key: &str,
    goal: &str,
) -> (StatusCode, Value) {
    let body = json!({
        "request_key": key,
        "goal": goal,
        "capabilities": ["fs_read"]
    });
    let req = Request::builder()
        .method("POST")
        .uri("/v1/tools/prepare")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn count_substring_in_tables(db_path: &Path, needle: &str) -> (i64, i64) {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&opts).await.unwrap();
    let in_objects: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE instr(body, ?) > 0")
            .bind(needle)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    let in_idempotency: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM idempotency WHERE instr(response, ?) > 0")
            .bind(needle)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
    (in_objects, in_idempotency)
}

async fn count_blocked_unknown_scope(db_path: &Path) -> i64 {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&opts).await.unwrap();
    let in_jobs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM revoke_cleanup_jobs WHERE instr(COALESCE(last_error, ''), 'blocked_unknown_scope') > 0",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let in_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM revoke_cleanup_events WHERE instr(event_kind, 'blocked_unknown_scope') > 0 OR instr(details, 'blocked_unknown_scope') > 0",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
    in_jobs + in_events
}

async fn revoke_and_drain(admin: &Context, store: &Store, run_id: &str) {
    let now = store.now().unwrap();
    let status = LifecycleStore::begin_revoke(
        admin,
        store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: run_id.into(),
        },
        "mt21 four-shape revoke test",
        now,
    )
    .await
    .unwrap();
    let job_id = status.job_id.clone();
    for _ in 0..32 {
        let step = LifecycleStore::cleanup_step(admin, store, &job_id, 64, store.now().unwrap())
            .await
            .unwrap();
        if step.state == CleanupState::Complete {
            assert!(
                step.last_error.is_none(),
                "cleanup completed with error: {:?}",
                step.last_error
            );
            return;
        }
        assert_ne!(
            step.state,
            CleanupState::Failed,
            "cleanup failed for {run_id}: {:?}",
            step.last_error
        );
    }
    panic!("cleanup did not complete within 32 steps for {run_id}");
}

#[test]
fn run_v1_single_identity_bytes_lenient_deser_and_release_canary_actors_deprecation() {
    // 1. Single-identity v1 Run (6 optional fields None) serializes to exact 9 baseline keys.
    let v1_run = Run {
        id: "run-0001".into(),
        owner: "agent-1".into(),
        goal: "baseline goal".into(),
        snapshot_id: "snap-1".into(),
        improver_version: "unavailable".into(),
        capabilities: vec!["fs_read".into()],
        status: "prepared".into(),
        source: "trusted_host_snapshot".into(),
        created_at: 1_700_000_000,
        host_class: None,
        ingress: None,
        host_registration: None,
        session_id: None,
        host_model: None,
        eval_arm_sha256: None,
    };
    let expected_baseline_bytes = br#"{"id":"run-0001","owner":"agent-1","goal":"baseline goal","snapshot_id":"snap-1","improver_version":"unavailable","capabilities":["fs_read"],"status":"prepared","source":"trusted_host_snapshot","created_at":1700000000}"#;
    assert_eq!(
        serde_json::to_vec(&v1_run).unwrap(),
        expected_baseline_bytes
    );

    // 2. Old 9-key JSON deserializes cleanly with all 6 optional fields = None, AND
    //    evo_core::Run stays lenient (does NOT reject unknown fields, plan2:D-104).
    let parsed_old: Run = serde_json::from_slice(expected_baseline_bytes).unwrap();
    assert!(parsed_old.host_class.is_none());
    assert!(parsed_old.ingress.is_none());
    assert!(parsed_old.host_registration.is_none());
    assert!(parsed_old.session_id.is_none());
    assert!(parsed_old.host_model.is_none());
    assert!(parsed_old.eval_arm_sha256.is_none());

    let with_unknown = json!({
        "id": "run-0001",
        "owner": "agent-1",
        "goal": "baseline goal",
        "snapshot_id": "snap-1",
        "improver_version": "unavailable",
        "capabilities": ["fs_read"],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": 1_700_000_000,
        "future_lenient_field": "ignored"
    });
    let parsed_lenient: Run = serde_json::from_value(with_unknown).unwrap();
    assert_eq!(parsed_lenient.id, "run-0001");

    // 3. Full 15-key Run serializes exact snake_case enum values.
    let full_run = Run {
        host_class: Some("hc-a".into()),
        ingress: Some(ServiceRunIngress::McpBridge),
        host_registration: Some(HostRegistration::Registered),
        session_id: Some("sess-abc".into()),
        host_model: Some("unknown".into()),
        eval_arm_sha256: Some("a".repeat(64)),
        ..v1_run
    };
    let full_val = serde_json::to_value(&full_run).unwrap();
    assert_eq!(full_val.as_object().unwrap().len(), 15);
    assert_eq!(full_val["host_class"], json!("hc-a"));
    assert_eq!(full_val["ingress"], json!("mcp_bridge"));
    assert_eq!(full_val["host_registration"], json!("registered"));
    assert_eq!(full_val["session_id"], json!("sess-abc"));
    assert_eq!(full_val["host_model"], json!("unknown"));
    assert_eq!(full_val["eval_arm_sha256"], json!("a".repeat(64)));

    // 4. Release.canary_actors deprecation (plan2:ER-06): deserializes with or without field.
    let rel_with = json!({
        "id": "rel-1",
        "owner": "admin",
        "kind": "skill",
        "parent": "empty",
        "candidate_id": "cand-1",
        "members": ["skill-1"],
        "state": "active",
        "canary_actors": ["legacy-actor"],
        "created_at": 1
    });
    let parsed_rel_with: Release = serde_json::from_value(rel_with).unwrap();
    assert_eq!(parsed_rel_with.canary_actors, vec!["legacy-actor"]);

    let rel_without = json!({
        "id": "rel-2",
        "owner": "admin",
        "kind": "skill",
        "parent": "empty",
        "candidate_id": "cand-2",
        "members": ["skill-1"],
        "state": "active",
        "created_at": 2
    });
    let parsed_rel_without: Release = serde_json::from_value(rel_without).unwrap();
    assert!(parsed_rel_without.canary_actors.is_empty());
}

#[test]
fn mt21_item2_lifecycle_cleanup_has_zero_service_run_key_count_checks() {
    for rel in [
        "crates/evo-storage/src/lifecycle.rs",
        "crates/evo-storage/src/revocation.rs",
    ] {
        let source = fs::read_to_string(repo_root().join(rel)).expect(rel);
        let prod = source.split("\n#[cfg(test)]").next().unwrap_or(&source);
        if rel.ends_with("lifecycle.rs") {
            assert!(
                prod.contains("crate::revocation::service_run_body(value).is_some()")
                    || prod.contains("crate::revocation::service_run_body(&value).is_some()"),
                "lifecycle cleanup must recognize service runs via service_run_body"
            );
            assert!(
                !prod.contains("m.len() == 9"),
                "lifecycle cleanup must contain zero 9-key count checks for service runs"
            );
        }
        // MT-21(2): ZERO statements in cleanup code may classify any object
        // kind by JSON map key count (including service runs, preserved
        // evaluations, SourceSelection artifacts, feedback, or candidates).
        for (idx, line) in prod.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            assert!(
                !trimmed.contains("m.len() ==")
                    && !trimmed.contains(".as_object().is_some_and(|m|"),
                "{rel}:{} must not classify objects by key count: {line}",
                idx + 1
            );
            if trimmed.contains(".len() ==") {
                assert!(
                    !trimmed.contains("trusted_host_snapshot")
                        && !trimmed.contains("improver_version")
                        && !trimmed.contains("snapshot_id")
                        && !trimmed.contains("allow_model_excerpts")
                        && !trimmed.contains("\"score\""),
                    "{rel}:{} must not classify objects by key count: {line}",
                    idx + 1
                );
            }
        }
    }
}

#[tokio::test]
async fn mt21_item1_all_four_service_run_shapes_revoke_cleanly_with_zero_goal_residual() {
    let dir = private_tempdir();
    let db_path = dir.path().canonicalize().unwrap().join("mt21.sqlite3");
    write_0600(&db_path, b"");
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let host = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();

    // Register HTTP gateway, MCP gateway, and a registered surface for hc-a (leaving hc-b unregistered).
    register_surface(
        &admin,
        &store,
        HTTP_GATEWAY_SURFACE_ID,
        HTTP_GATEWAY_HOST_ID,
        "1.0.0",
    )
    .await;
    register_surface(
        &admin,
        &store,
        MCP_GATEWAY_SURFACE_ID,
        MCP_GATEWAY_HOST_ID,
        "1.0.0",
    )
    .await;
    register_surface(&admin, &store, "hc-a-surf-v1", "hc-a", "1.0.0").await;

    let fs_read = BTreeSet::from(["fs_read".to_string()]);
    let legacy = HostPrepareConfig {
        profile_id: "default".into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: "default".into(),
            host_id: HTTP_GATEWAY_HOST_ID.into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            tools: vec![],
            mandatory_context_digest: hash(REFERENCE_MANDATORY_CONTEXT_INPUT),
        },
        host_surface_id: HTTP_GATEWAY_SURFACE_ID.into(),
        host_capabilities: HostCapabilities {
            available: fs_read.clone(),
            granted: fs_read,
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let single_cfg =
        CompleteHostPrepareConfig::from_producer(&legacy, typed_route_tool_source().unwrap())
            .unwrap();
    let service = HostService::new(store.clone(), host).unwrap();

    // --- Shape 1: Single-identity v1 prepare (9 keys) ---
    let single_auth = AuthRegistry::from_plaintext(vec![
        (
            TOK_SINGLE.into(),
            AuthIdentity::new(NS, "single-agent", Role::Agent).unwrap(),
        ),
        (
            TOK_ADMIN.into(),
            AuthIdentity::new(NS, "service-admin", Role::Admin).unwrap(),
        ),
    ])
    .unwrap();
    let single_state = HttpState {
        service: service.clone(),
        prepare_config: single_cfg.clone(),
        auth: single_auth.clone(),
        management: ManagementDispatcher::new(
            store.clone(),
            single_auth.management_contexts().unwrap(),
        )
        .unwrap(),
    };
    let single_app = router(single_state);
    let sentinel1 = "GOAL_SENTINEL_SHAPE_1_SINGLE_IDENTITY";
    let (status1, resp1) = post_prepare(&single_app, TOK_SINGLE, "key-shape-1", sentinel1).await;
    assert_eq!(status1, StatusCode::OK);
    let run1_obj = resp1["run"].as_object().unwrap();
    assert_eq!(run1_obj.len(), 9, "single-identity v1 Run must stay 9 keys");
    let run1_id = resp1["run"]["id"].as_str().unwrap().to_string();

    // --- Shape 2: Multi-identity prepare (12 keys: registered hc-a & unregistered hc-b) ---
    let f_hca_http = dir.path().join("hca-http.tok");
    let f_hca_mcp = dir.path().join("hca-mcp.tok");
    let f_hcb_http = dir.path().join("hcb-http.tok");
    write_0600(&f_hca_http, TOK_HCA_HTTP.as_bytes());
    write_0600(&f_hca_mcp, TOK_HCA_MCP.as_bytes());
    write_0600(&f_hcb_http, TOK_HCB_HTTP.as_bytes());
    let id_file = dir.path().join("identities.json");
    write_0600(
        &id_file,
        serde_json::to_string(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [
                {"role": "agent", "actor": "hca-http", "host_class": "hc-a", "ingress": "http", "token_file": f_hca_http.to_str().unwrap()},
                {"role": "agent", "actor": "hca-mcp", "host_class": "hc-a", "ingress": "mcp_bridge", "token_file": f_hca_mcp.to_str().unwrap()},
                {"role": "agent", "actor": "hcb-http", "host_class": "hc-b", "ingress": "http", "token_file": f_hcb_http.to_str().unwrap()},
            ]
        }))
        .unwrap()
        .as_bytes(),
    );
    let multi_auth = load_serve_auth_registry_with_euid(
        &ServeAuthEnv {
            identities_file: Some(id_file.into_os_string()),
            admin_token: Some(TOK_ADMIN.into()),
            ..ServeAuthEnv::default()
        },
        NS,
        "http-agent",
        "evaluator",
        current_effective_uid().unwrap(),
    )
    .unwrap();
    let pairs = multi_auth.agent_host_ingress_pairs();
    let table = PrepareConfigTable::build_from_store(&admin, &store, "default", &pairs)
        .await
        .unwrap();
    let multi_state = HttpState {
        service: service.clone(),
        prepare_config: single_cfg.clone(),
        auth: multi_auth.clone(),
        management: ManagementDispatcher::new(
            store.clone(),
            multi_auth.management_contexts().unwrap(),
        )
        .unwrap(),
    };
    let multi_app = router_with_health_and_prepare_configs(
        multi_state,
        HealthControl::new(),
        Some(table.clone()),
    );

    let sentinel2_reg = "GOAL_SENTINEL_SHAPE_2_MULTI_REGISTERED";
    let (status2r, resp2r) =
        post_prepare(&multi_app, TOK_HCA_MCP, "key-shape-2-reg", sentinel2_reg).await;
    assert_eq!(status2r, StatusCode::OK);
    let run2r = resp2r["run"].as_object().unwrap();
    assert_eq!(run2r.len(), 12);
    assert_eq!(run2r["host_class"], json!("hc-a"));
    assert_eq!(run2r["ingress"], json!("mcp_bridge"));
    assert_eq!(run2r["host_registration"], json!("registered"));
    let run2r_id = run2r["id"].as_str().unwrap().to_string();

    let sentinel2_unreg = "GOAL_SENTINEL_SHAPE_2_MULTI_UNREGISTERED";
    let (status2u, resp2u) = post_prepare(
        &multi_app,
        TOK_HCB_HTTP,
        "key-shape-2-unreg",
        sentinel2_unreg,
    )
    .await;
    assert_eq!(status2u, StatusCode::OK);
    let run2u = resp2u["run"].as_object().unwrap();
    assert_eq!(run2u.len(), 12);
    assert_eq!(run2u["host_class"], json!("hc-b"));
    assert_eq!(run2u["ingress"], json!("http"));
    assert_eq!(run2u["host_registration"], json!("unregistered"));
    let run2u_id = run2u["id"].as_str().unwrap().to_string();

    // --- Shape 3: Multi-identity + session_id + host_model (14 keys) ---
    let hca_http_cfg = table.get("hc-a", "http").unwrap();
    let hca_actor = Context::new(NS, "hca-http", Role::Agent).unwrap();
    let sentinel3 = "GOAL_SENTINEL_SHAPE_3_SESSION_MODEL";
    let prep3 = service
        .prepare_complete_with_meta(
            &hca_actor,
            Prepare {
                request_key: "key-shape-3".into(),
                goal: sentinel3.into(),
                capabilities: vec!["fs_read".into()],
            },
            &hca_http_cfg,
            ServiceRunMeta {
                host_class: Some("hc-a".into()),
                ingress: Some(ServiceRunIngress::Http),
                host_registration: Some(HostRegistration::Registered),
                session_id: Some("a1b2c3d4e5f60718293a4b5c6d7e8f90".into()),
                host_model: Some("unknown".into()),
                eval_arm_sha256: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&prep3.run)
            .unwrap()
            .as_object()
            .unwrap()
            .len(),
        14
    );
    let run3_id = prep3.run.id.clone();

    // --- Shape 4: Eval-arm mounted run (all 15 keys) ---
    let sentinel4 = "GOAL_SENTINEL_SHAPE_4_EVAL_ARM";
    let prep4 = service
        .prepare_complete_with_meta(
            &hca_actor,
            Prepare {
                request_key: "key-shape-4".into(),
                goal: sentinel4.into(),
                capabilities: vec!["fs_read".into()],
            },
            &hca_http_cfg,
            ServiceRunMeta {
                host_class: Some("hc-a".into()),
                ingress: Some(ServiceRunIngress::Http),
                host_registration: Some(HostRegistration::Registered),
                session_id: Some("00112233445566778899aabbccddeeff".into()),
                host_model: Some("test-host-model".into()),
                eval_arm_sha256: Some("b".repeat(64)),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&prep4.run)
            .unwrap()
            .as_object()
            .unwrap()
            .len(),
        15
    );
    let run4_id = prep4.run.id.clone();

    // Negative control: unknown field on a bare artifact is rejected by begin_revoke (strict ServiceRunStrict).
    {
        let mut s = store.session().await.unwrap();
        let bad_run = json!({
            "id": "run-bad-extra-field",
            "owner": "hca-http",
            "goal": "should not be recognized as valid service run",
            "snapshot_id": prep4.run.snapshot_id,
            "improver_version": "unavailable",
            "capabilities": ["fs_read"],
            "status": "prepared",
            "source": "trusted_host_snapshot",
            "created_at": store.now().unwrap(),
            "unexpected_unknown_field": true
        });
        s.put(
            &hca_actor,
            "artifact",
            "run-bad-extra-field",
            "hca-http",
            &bad_run,
        )
        .await
        .unwrap();
        s.put_edge(
            &hca_actor,
            "artifact",
            "run-bad-extra-field",
            "artifact",
            &prep4.run.snapshot_id,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let bad_revoke = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: "run-bad-extra-field".into(),
        },
        "must reject unknown field",
        store.now().unwrap(),
    )
    .await;
    assert!(
        bad_revoke.is_err(),
        "unknown field on bare artifact must not be accepted as a strict service run"
    );

    // Non-vacuous check: every goal sentinel exists in BOTH objects and idempotency before revoke.
    let cases = [
        (&run1_id, sentinel1),
        (&run2r_id, sentinel2_reg),
        (&run2u_id, sentinel2_unreg),
        (&run3_id, sentinel3),
        (&run4_id, sentinel4),
    ];
    for (run_id, sentinel) in cases {
        let (obj_hits, idem_hits) = count_substring_in_tables(&db_path, sentinel).await;
        assert!(
            obj_hits >= 1 && idem_hits >= 1,
            "pre-revoke sentinel {sentinel} for {run_id} must exist in objects ({obj_hits}) and idempotency ({idem_hits})"
        );
    }

    // Revoke and drain cleanup for ALL four shapes (5 runs total).
    for (run_id, sentinel) in cases {
        revoke_and_drain(&admin, &store, run_id).await;
        let (obj_hits, idem_hits) = count_substring_in_tables(&db_path, sentinel).await;
        assert_eq!(
            obj_hits, 0,
            "post-revoke objects must have 0 occurrences of {sentinel}"
        );
        assert_eq!(
            idem_hits, 0,
            "post-revoke idempotency must have 0 occurrences of {sentinel}"
        );
    }
    assert_eq!(
        count_blocked_unknown_scope(&db_path).await,
        0,
        "zero blocked_unknown_scope across all four service run shapes"
    );
    store.close().await;
}
