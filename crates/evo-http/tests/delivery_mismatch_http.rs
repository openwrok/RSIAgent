//! HTTP-layer tests for delivery-environment mismatch handling on
//! `POST /v1/tools/prepare` (v1 vs v2 error mapping), `GET /v2/health`
//! `delivery_mismatch` role visibility, 200-item ascending sort cap, and live
//! refresh after `host_surface.register` (plan2:MT-10, plan2:AM-34).
use axum::body::Body;
use axum::http::{Request, StatusCode};
use evo_core::contract::{
    HostSurfaceClassificationV2, HostSurfaceRegistrationV2, ReviewedHostSourceEnvelopeV1,
    SurfaceCoverage,
};
use evo_core::{Context, Error, Role, hash};
use evo_engine::delivery_surface::{
    DELIVERY_ENVIRONMENT_MISMATCH_CODE, DeliveryMismatchEntry, compute_delivery_mismatches,
    sync_delivery_surfaces_for_configs,
};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::hosts::{
    HTTP_GATEWAY_HOST_ID, HTTP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID, MCP_GATEWAY_SURFACE_ID,
    register_reviewed_host_surface_json,
};
use evo_engine::release_store::{
    PERSISTENT_RELEASE_SCHEMA, PersistentProfilePointer, PersistentRelease, PersistentReleaseState,
};
use evo_engine::service::HostService;
use evo_http::{
    AuthIdentity, AuthRegistry, HealthControl, HealthResponseV2, HttpState, PrepareConfigTable,
    PrepareProtocolVersion, prepare_error_status_and_code, router_with_health_and_prepare_configs,
};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use tempfile::TempDir;
use tower::ServiceExt;

const NS: &str = "n";
const BASE_PROFILE: &str = "reference-default-profile";
const ADMIN_TOKEN: &str = "admin-token-0123456789abcdef";
const EVALUATOR_TOKEN: &str = "eval-token-0123456789abcdef0";
const OBSERVER_TOKEN: &str = "obs-token-0123456789abcdef01";
const AGENT_A_TOKEN: &str = "agent-a-tok-0123456789abcdef";
const HOST_A_TOKEN: &str = "host-a-tok-0123456789abcdef0";

async fn register_surface(
    admin: &Context,
    store: &Store,
    id: &str,
    host: &str,
    version: &str,
    default_value: &str,
) {
    let original = json!({
        "schema_version": "rsia.host_reviewed_declarations.v1",
        "host": host,
        "host_version": version,
        "declarations": [{
            "name": "model",
            "value_type": "string",
            "enum_values": [],
            "default": {"kind": "value", "value": default_value}
        }]
    });
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: serde_json::to_string(&original).unwrap(),
    };
    register_reviewed_host_surface_json(
        admin,
        store,
        id,
        &serde_json::to_string(&source).unwrap(),
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "runtime owned".into(),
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

async fn send_v2_health(app: &axum::Router, token: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v2/health")
                .header("authorization", format!("Bearer {token}"))
                .header("content-length", "0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn write_active_release_fixture(
    admin: &Context,
    store: &Store,
    profile_id: &str,
    release_id: &str,
    delivery_digest: Option<String>,
) {
    let release = PersistentRelease {
        id: release_id.into(),
        schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
        candidate_id: format!("cand-{release_id}"),
        bundle_digest: hash(format!("bundle-{release_id}").as_bytes()),
        environment_digest: hash(format!("env-{release_id}").as_bytes()),
        profile_id: profile_id.into(),
        parent_digest: hash(format!("parent-{release_id}").as_bytes()),
        baseline_bundle_digest: hash(b"baseline"),
        report_id: format!("report-{release_id}"),
        report_digest: hash(format!("report-{release_id}").as_bytes()),
        proposer_actor: "proposer".into(),
        evaluator_actor: "evaluator".into(),
        approved_by: admin.actor().into(),
        expected_parent_release_id: None,
        expected_pointer_epoch: 0,
        state: PersistentReleaseState::Active,
        delivery_environment_digest: delivery_digest,
    };
    let pointer = PersistentProfilePointer {
        id: format!("profile-pointer-{profile_id}"),
        schema_version: "rsia.profile_pointer.v1".into(),
        profile_id: profile_id.into(),
        active_release_id: Some(release.id.clone()),
        active_bundle_digest: Some(release.bundle_digest.clone()),
        epoch: 1,
    };
    let mut session = store.session().await.unwrap();
    session
        .put(admin, "release", &release.id, admin.actor(), &release)
        .await
        .unwrap();
    session
        .put(admin, "pointer", &pointer.id, admin.actor(), &pointer)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

#[test]
fn prepare_error_mapping_keeps_v1_conflict_and_surfaces_v2_delivery_environment_mismatch() {
    assert_eq!(
        prepare_error_status_and_code(
            Error::Conflict(DELIVERY_ENVIRONMENT_MISMATCH_CODE.into()),
            PrepareProtocolVersion::V1
        ),
        (StatusCode::CONFLICT, "conflict")
    );
    assert_eq!(
        prepare_error_status_and_code(
            Error::Conflict(DELIVERY_ENVIRONMENT_MISMATCH_CODE.into()),
            PrepareProtocolVersion::V2
        ),
        (StatusCode::CONFLICT, "delivery_environment_mismatch")
    );
    // Other conflicts continue to map to generic `conflict` on both v1 and v2.
    assert_eq!(
        prepare_error_status_and_code(
            Error::Conflict("active release is incompatible".into()),
            PrepareProtocolVersion::V2
        ),
        (StatusCode::CONFLICT, "conflict")
    );
}

#[tokio::test]
async fn v2_health_delivery_mismatch_role_visibility_live_refresh_and_200_cap() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(&dir.path().join("http.sqlite3")).await.unwrap();
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();

    register_surface(
        &admin,
        &store,
        HTTP_GATEWAY_SURFACE_ID,
        HTTP_GATEWAY_HOST_ID,
        "1.0.0",
        "disabled",
    )
    .await;
    register_surface(
        &admin,
        &store,
        MCP_GATEWAY_SURFACE_ID,
        MCP_GATEWAY_HOST_ID,
        "1.0.0",
        "disabled",
    )
    .await;
    register_surface(&admin, &store, "hc-a-surf-v1", "hc-a", "1.0.0", "disabled").await;

    let pairs = BTreeSet::from([("hc-a".to_string(), "http".to_string())]);
    let table = PrepareConfigTable::build_from_store(&admin, &store, BASE_PROFILE, &pairs)
        .await
        .unwrap();
    let initial_configs: Vec<_> = table.entries_snapshot().into_values().collect();
    let sync = sync_delivery_surfaces_for_configs(&admin, &store, &initial_configs)
        .await
        .unwrap();
    let profile_a = format!("{BASE_PROFILE}:hc-a:http");
    let digest_v1 = sync.current_digests[&profile_a].clone();

    write_active_release_fixture(
        &admin,
        &store,
        &profile_a,
        "release-hca-1",
        Some(digest_v1.clone()),
    )
    .await;

    let mismatches = compute_delivery_mismatches(&admin, &store, &sync.current_digests)
        .await
        .unwrap();
    assert!(mismatches.is_empty());

    let health = HealthControl::new();
    health.set_delivery_mismatches(mismatches);
    let auth = AuthRegistry::from_plaintext(vec![
        (
            ADMIN_TOKEN.into(),
            AuthIdentity::new(NS, "admin", Role::Admin).unwrap(),
        ),
        (
            EVALUATOR_TOKEN.into(),
            AuthIdentity::new(NS, "evaluator", Role::Evaluator).unwrap(),
        ),
        (
            OBSERVER_TOKEN.into(),
            AuthIdentity::observer(NS, "observer").unwrap(),
        ),
        (
            AGENT_A_TOKEN.into(),
            AuthIdentity::new(NS, "agent-a", Role::Agent).unwrap(),
        ),
        (
            HOST_A_TOKEN.into(),
            AuthIdentity::new(NS, "host-a", Role::Host).unwrap(),
        ),
    ])
    .unwrap();
    let host_ctx = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let service = HostService::new(store.clone(), host_ctx).unwrap();
    let management = ManagementDispatcher::with_optimization_runtime(
        store.clone(),
        auth.management_contexts().unwrap(),
        None,
    )
    .unwrap();
    let base_cfg = table.get("hc-a", "http").unwrap();
    let app = router_with_health_and_prepare_configs(
        HttpState {
            service,
            prepare_config: base_cfg,
            auth,
            management,
        },
        health.clone(),
        Some(table.clone()),
    );

    // Matching delivery digest: Admin, Evaluator, Observer observe `[]`; Agent & Host observe `null`.
    for token in [ADMIN_TOKEN, EVALUATOR_TOKEN, OBSERVER_TOKEN] {
        let (status, body) = send_v2_health(&app, token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["delivery_mismatch"], json!([]));
        let parsed: HealthResponseV2 = serde_json::from_value(body).unwrap();
        assert_eq!(parsed.delivery_mismatch, Some(vec![]));
    }
    for token in [AGENT_A_TOKEN, HOST_A_TOKEN] {
        let (status, body) = send_v2_health(&app, token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["delivery_mismatch"], Value::Null);
        let parsed: HealthResponseV2 = serde_json::from_value(body).unwrap();
        assert_eq!(parsed.delivery_mismatch, None);
    }

    // Re-register hc-a surface with changed content and refresh in-process cache.
    register_surface(
        &admin,
        &store,
        "hc-a-surf-v2",
        "hc-a",
        "1.0.0",
        "changed-default",
    )
    .await;
    let sync2 = table
        .refresh_and_sync_delivery_surfaces(&admin, &store, BASE_PROFILE, &pairs, &health)
        .await
        .unwrap();
    let digest_v2 = sync2.current_digests[&profile_a].clone();
    assert_ne!(digest_v1, digest_v2);

    let expected_entry = DeliveryMismatchEntry {
        profile_id: profile_a.clone(),
        release_id: "release-hca-1".into(),
        release_delivery_environment_digest: digest_v1.clone(),
        current_delivery_environment_digest: digest_v2.clone(),
    };
    for token in [ADMIN_TOKEN, EVALUATOR_TOKEN, OBSERVER_TOKEN] {
        let (status, body) = send_v2_health(&app, token).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: HealthResponseV2 = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(parsed.delivery_mismatch, Some(vec![expected_entry.clone()]));
        // Unknown key inside a delivery_mismatch item must be rejected by strict schema.
        let mut bad = body;
        bad["delivery_mismatch"][0]["extra"] = json!(true);
        assert!(serde_json::from_value::<HealthResponseV2>(bad).is_err());
    }
    for token in [AGENT_A_TOKEN, HOST_A_TOKEN] {
        let (status, body) = send_v2_health(&app, token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["delivery_mismatch"], Value::Null);
    }

    // 205 mismatched pointers -> sorted ascending by profile_id, capped at 200 items.
    let mut many_digests = BTreeMap::new();
    for idx in (0..205).rev() {
        let pid = format!("p-{idx:03}");
        let rel_id = format!("rel-{idx:03}");
        let old_d = hash(format!("old-{idx}").as_bytes());
        let new_d = hash(format!("new-{idx}").as_bytes());
        write_active_release_fixture(&admin, &store, &pid, &rel_id, Some(old_d)).await;
        many_digests.insert(pid, new_d);
    }
    let capped = compute_delivery_mismatches(&admin, &store, &many_digests)
        .await
        .unwrap();
    assert_eq!(capped.len(), 200);
    assert_eq!(capped[0].profile_id, "p-000");
    assert_eq!(capped[199].profile_id, "p-199");
    for window in capped.windows(2) {
        assert!(window[0].profile_id < window[1].profile_id);
    }
    store.close().await;
}

/// Real `POST /v1/manage/host_surface.register` async job completion must
/// automatically refresh `PrepareConfigTable`, persist the new delivery surface
/// and selection, update `/v2/health` `delivery_mismatch`, refuse mismatched
/// `hc-a` prepare with `409 conflict` (zero new runs), and leave `hc-b`
/// unaffected, without any manual refresh helper call (plan2:MT-10, plan2:D-59).
#[tokio::test]
async fn host_surface_register_async_job_live_refreshes_health_and_prepare() {
    use evo_http::{IDENTITIES_SCHEMA_V1, ServeAuthEnv, load_serve_auth_registry};
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let dir = TempDir::new().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = Store::open(&root.join("async-hsr.sqlite3")).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();

    register_surface(
        &admin,
        &store,
        HTTP_GATEWAY_SURFACE_ID,
        HTTP_GATEWAY_HOST_ID,
        "1.0.0",
        "disabled",
    )
    .await;
    register_surface(
        &admin,
        &store,
        MCP_GATEWAY_SURFACE_ID,
        MCP_GATEWAY_HOST_ID,
        "1.0.0",
        "disabled",
    )
    .await;
    register_surface(&admin, &store, "hc-a-live-v1", "hc-a", "1.0.0", "disabled").await;
    register_surface(&admin, &store, "hc-b-live-v1", "hc-b", "1.0.0", "disabled").await;

    let write_tok = |name: &str, tok: &str| {
        let p = root.join(name);
        std::fs::write(&p, format!("{tok}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    };
    let agent_a_tok = "live-agent-a-tok-0123456789abc";
    let agent_b_tok = "live-agent-b-tok-0123456789abd";
    let agent_a_f = write_tok("tok-a", agent_a_tok);
    let agent_b_f = write_tok("tok-b", agent_b_tok);
    let ids_path = root.join("identities.json");
    std::fs::write(
        &ids_path,
        serde_json::to_string(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [
                {"actor": "agent-a", "role": "agent", "host_class": "hc-a", "ingress": "http", "token_file": agent_a_f.to_str().unwrap()},
                {"actor": "agent-b", "role": "agent", "host_class": "hc-b", "ingress": "http", "token_file": agent_b_f.to_str().unwrap()}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&ids_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let auth = load_serve_auth_registry(
        &ServeAuthEnv {
            identities_file: Some(ids_path.into_os_string()),
            admin_token: Some(ADMIN_TOKEN.into()),
            ..ServeAuthEnv::default()
        },
        NS,
        "agent",
        "evaluator",
    )
    .unwrap();

    let pairs = auth.agent_host_ingress_pairs();
    let table = PrepareConfigTable::build_from_store(&admin, &store, BASE_PROFILE, &pairs)
        .await
        .unwrap();
    let initial_configs: Vec<_> = table.entries_snapshot().into_values().collect();
    let sync = sync_delivery_surfaces_for_configs(&admin, &store, &initial_configs)
        .await
        .unwrap();
    let profile_a = format!("{BASE_PROFILE}:hc-a:http");
    let digest_v1 = sync.current_digests[&profile_a].clone();

    write_active_release_fixture(
        &admin,
        &store,
        &profile_a,
        "release-live-hca-1",
        Some(digest_v1.clone()),
    )
    .await;
    let initial_mismatches = compute_delivery_mismatches(&admin, &store, &sync.current_digests)
        .await
        .unwrap();
    assert!(initial_mismatches.is_empty());

    let health = HealthControl::new();
    health.set_delivery_mismatches(initial_mismatches);
    let host_ctx = Context::new(NS, "reference-host-gateway", Role::Host).unwrap();
    let service = HostService::new(store.clone(), host_ctx).unwrap();
    let management = ManagementDispatcher::with_optimization_runtime(
        store.clone(),
        auth.management_contexts().unwrap(),
        None,
    )
    .unwrap();
    management.set_live_delivery_digests(sync.current_digests);
    let mut base_cfg = table.get("hc-a", "http").unwrap();
    base_cfg.profile_id = BASE_PROFILE.into();
    let app = router_with_health_and_prepare_configs(
        HttpState {
            service,
            prepare_config: base_cfg,
            auth,
            management,
        },
        health,
        Some(table),
    );

    // Before re-registration, /v2/health reports zero delivery mismatches.
    let (h0_status, h0_body) = send_v2_health(&app, ADMIN_TOKEN).await;
    assert_eq!(h0_status, StatusCode::OK);
    assert_eq!(h0_body["delivery_mismatch"], json!([]));

    // Submit real async POST /v1/manage/host_surface.register changing hc-a's surface content.
    let changed_original = json!({
        "schema_version": "rsia.host_reviewed_declarations.v1",
        "host": "hc-a",
        "host_version": "1.0.0",
        "declarations": [{
            "name": "model",
            "value_type": "string",
            "enum_values": [],
            "default": {"kind": "value", "value": "changed-via-http-job"}
        }]
    });
    let register_payload = json!({
        "schema": "rsia.host_surface_register.v1",
        "request_key": "live-hsr-hca-v2",
        "surface_id": "hc-a-live-v2",
        "source": ReviewedHostSourceEnvelopeV1 {
            schema_version: "rsia.host_source_envelope.v1".into(),
            source_kind: "reviewed_fixture".into(),
            source_schema: "rsia.host_reviewed_declarations.v1".into(),
            extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
            original_utf8: serde_json::to_string(&changed_original).unwrap(),
        },
        "registration": HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "runtime owned".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
            retired: vec![],
        },
    });
    let post_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/manage/host_surface.register")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&register_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    let post_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(post_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let job_id = post_body["id"].as_str().unwrap().to_string();

    // Poll GET /v1/manage/jobs/{job_id} until succeeded; no manual refresh call is made.
    let terminal = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let poll_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(format!("/v1/manage/jobs/{job_id}"))
                        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(poll_resp.status(), StatusCode::OK);
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(poll_resp.into_body(), 1024 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            if body["state"].as_str() == Some("succeeded") {
                break body;
            }
            assert_ne!(body["state"].as_str(), Some("failed"), "job failed: {body}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("host_surface.register job must succeed");
    assert_eq!(terminal["state"], "succeeded");

    // Immediately after polling succeeded, /v2/health reports the exact hc-a mismatch.
    let (h1_status, h1_body) = send_v2_health(&app, ADMIN_TOKEN).await;
    assert_eq!(h1_status, StatusCode::OK);
    let entries = h1_body["delivery_mismatch"].as_array().unwrap();
    assert_eq!(
        entries.len(),
        1,
        "expected 1 delivery_mismatch; got {h1_body}"
    );
    assert_eq!(entries[0]["profile_id"], profile_a);
    assert_eq!(entries[0]["release_id"], "release-live-hca-1");
    assert_eq!(entries[0]["release_delivery_environment_digest"], digest_v1);
    let digest_v2 = entries[0]["current_delivery_environment_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(digest_v2, digest_v1);

    // hc-a v1 prepare is now immediately refused with 409 conflict and writes 0 new runs.
    let runs_before = {
        let mut s = store.session().await.unwrap();
        let rows: Vec<Value> = s.list(&admin, "artifact").await.unwrap();
        s.commit().await.unwrap();
        rows.len()
    };
    let prep_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tools/prepare")
                .header("authorization", format!("Bearer {agent_a_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "request_key": "live-hca-prep-after-hsr",
                        "goal": "must refuse on delivery mismatch",
                        "capabilities": ["fs_read"]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prep_a.status(), StatusCode::CONFLICT);
    let prep_a_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(prep_a.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(prep_a_body["error"]["code"], "conflict");
    let runs_after = {
        let mut s = store.session().await.unwrap();
        let rows: Vec<Value> = s.list(&admin, "artifact").await.unwrap();
        s.commit().await.unwrap();
        rows.len()
    };
    assert_eq!(
        runs_after, runs_before,
        "refused prepare must write 0 new artifacts/runs"
    );

    // hc-b prepare remains completely unaffected (200 OK).
    let prep_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/tools/prepare")
                .header("authorization", format!("Bearer {agent_b_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "request_key": "live-hcb-prep-after-hsr",
                        "goal": "hc-b unaffected by hc-a surface change",
                        "capabilities": ["fs_read"]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prep_b.status(), StatusCode::OK);

    // Re-polling job status is strictly idempotent (zero additional delivery surface records).
    let count_before_repoll = {
        let mut s = store.session().await.unwrap();
        let n = s
            .count_delivery_surface_records_instance(&admin)
            .await
            .unwrap();
        s.commit().await.unwrap();
        n
    };
    let repoll = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/manage/jobs/{job_id}"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(repoll.status(), StatusCode::OK);
    let count_after_repoll = {
        let mut s = store.session().await.unwrap();
        let n = s
            .count_delivery_surface_records_instance(&admin)
            .await
            .unwrap();
        s.commit().await.unwrap();
        n
    };
    assert_eq!(count_after_repoll, count_before_repoll);

    // Simulate a server restart with a fresh HealthControl & dispatcher: polling the
    // historical pre-restart `host_surface.register` job via read-only `GET /v1/manage/jobs/{id}`
    // must NOT mutate `/v2/health` or re-trigger delivery-surface writes.
    let restarted_health = HealthControl::new();
    restarted_health.set_delivery_mismatches(vec![]);
    let restarted_auth = load_serve_auth_registry(
        &ServeAuthEnv {
            identities_file: Some(root.join("identities.json").into_os_string()),
            admin_token: Some(ADMIN_TOKEN.into()),
            ..ServeAuthEnv::default()
        },
        NS,
        "agent",
        "evaluator",
    )
    .unwrap();
    let restarted_table =
        PrepareConfigTable::build_from_store(&admin, &store, BASE_PROFILE, &pairs)
            .await
            .unwrap();
    let mut restarted_base = restarted_table.get("hc-a", "http").unwrap();
    restarted_base.profile_id = BASE_PROFILE.into();
    let restarted_mgmt = ManagementDispatcher::with_optimization_runtime(
        store.clone(),
        restarted_auth.management_contexts().unwrap(),
        None,
    )
    .unwrap();
    let restarted_app = router_with_health_and_prepare_configs(
        HttpState {
            service: HostService::new(
                store.clone(),
                Context::new(NS, "reference-host-gateway", Role::Host).unwrap(),
            )
            .unwrap(),
            prepare_config: restarted_base,
            auth: restarted_auth,
            management: restarted_mgmt,
        },
        restarted_health,
        Some(restarted_table),
    );
    let hist_poll = restarted_app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/manage/jobs/{job_id}"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hist_poll.status(), StatusCode::OK);
    let (rh_status, rh_body) = send_v2_health(&restarted_app, ADMIN_TOKEN).await;
    assert_eq!(rh_status, StatusCode::OK);
    assert_eq!(
        rh_body["delivery_mismatch"],
        json!([]),
        "read-only GET on historical host_surface.register job must not mutate /v2/health cache"
    );
    store.close().await;
}
