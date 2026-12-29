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
