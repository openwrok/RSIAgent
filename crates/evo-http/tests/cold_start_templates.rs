//! End-to-end HTTP tests for `development.edit_template.register` and
//! `development.improver_patch.register` (plan2:D-107, plan2:D-121, plan2:H2-09).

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
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tower::ServiceExt;

const NS: &str = "ns_vec";
const ADMIN_TOKEN: &str = "cold-tpl-admin-token-0123456789";
const AGENT_TOKEN: &str = "cold-tpl-agent-token-0123456789";
const EVALUATOR_TOKEN: &str = "cold-tpl-eval-token-0123456789";
const VECTORS_JSON: &str =
    include_str!("../../../docs/phase2/norms/n5-memory-manage-ops/vectors/cold-start-refs.json");

async fn setup() -> (tempfile::TempDir, std::path::PathBuf, Store, axum::Router) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cold-start-http.sqlite3");
    let store = Store::open(&path).await.unwrap();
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
        management: ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap())
            .unwrap(),
        auth,
    };
    (dir, path, store, router(state))
}

async fn post_json(app: &axum::Router, op: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/v1/manage/{op}"))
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

async fn watch(path: &std::path::Path) -> (sqlx::SqliteConnection, i64) {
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

fn vector_group(id: &str) -> Value {
    let root: Value = serde_json::from_str(VECTORS_JSON).unwrap();
    root["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["id"] == id)
        .cloned()
        .unwrap()
}

#[tokio::test]
async fn edit_template_and_improver_patch_work_over_http_with_strict_extra_key_and_conflict_codes()
{
    let (_dir, path, store, app) = setup().await;
    let (mut watcher, before_v) = watch(&path).await;

    let edit_group = vector_group("edit_template");
    let patch_group = vector_group("improver_patch");
    let edit_zero = &edit_group["cases"][0];
    let patch_inherit = &patch_group["cases"][0];
    let patch_set = &patch_group["cases"][1];

    // Non-Admin roles receive 403 forbidden with zero writes.
    for token in [AGENT_TOKEN, EVALUATOR_TOKEN] {
        for op in [
            "development.edit_template.register",
            "development.improver_patch.register",
        ] {
            let (status, body) = post_json(&app, op, token, json!({})).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(body, json!({"error": {"code": "forbidden"}}));
        }
    }

    // Rejected-at-entry extra keys return 400 invalid_input with zero writes.
    let bad_delete: Value = serde_json::from_str(
        edit_group["rejected_at_entry"][1]["raw_utf8"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let (status, body) = post_json(
        &app,
        "development.edit_template.register",
        ADMIN_TOKEN,
        json!({"request_key": "http-bad-del", "template": bad_delete}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": {"code": "invalid_input"}}));

    let bad_inherit: Value = serde_json::from_str(
        patch_group["rejected_at_entry"][1]["raw_utf8"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let (status, body) = post_json(
        &app,
        "development.improver_patch.register",
        ADMIN_TOKEN,
        json!({"request_key": "http-bad-inh", "patch": bad_inherit}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": {"code": "invalid_input"}}));
    assert_eq!(data_version(&mut watcher).await, before_v);

    // Positive edit_template registration and cross-key zero-write replay.
    let (status, body) = post_json(
        &app,
        "development.edit_template.register",
        ADMIN_TOKEN,
        json!({"request_key": "http-edit-1", "template": edit_zero["input"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"edit_template_ref": edit_zero["ref"], "replayed": false})
    );
    let after_edit_v = data_version(&mut watcher).await;
    assert_ne!(after_edit_v, before_v);

    let (status, body) = post_json(
        &app,
        "development.edit_template.register",
        ADMIN_TOKEN,
        json!({"request_key": "http-edit-2", "template": edit_zero["input"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"edit_template_ref": edit_zero["ref"], "replayed": true})
    );
    assert_eq!(data_version(&mut watcher).await, after_edit_v);

    // Positive improver_patch registration, empty-object replay, and same-key distinct patch.
    let (status, body) = post_json(
        &app,
        "development.improver_patch.register",
        ADMIN_TOKEN,
        json!({"request_key": "http-patch-shared", "patch": patch_inherit["input"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"improver_patch_ref": patch_inherit["ref"], "replayed": false})
    );
    let after_patch_v = data_version(&mut watcher).await;

    let (status, body) = post_json(
        &app,
        "development.improver_patch.register",
        ADMIN_TOKEN,
        json!({"request_key": "http-patch-empty", "patch": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"improver_patch_ref": patch_inherit["ref"], "replayed": true})
    );
    assert_eq!(data_version(&mut watcher).await, after_patch_v);

    let (status, body) = post_json(
        &app,
        "development.improver_patch.register",
        ADMIN_TOKEN,
        json!({"request_key": "http-patch-shared", "patch": patch_set["input"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"improver_patch_ref": patch_set["ref"], "replayed": false})
    );

    // 409 already_exists over HTTP when a conflicting object already holds the ref.
    let edit_two = &edit_group["cases"][1];
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    {
        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                edit_two["ref"].as_str().unwrap(),
                admin.actor(),
                &json!({"tampered": true}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let before_conflict_v = data_version(&mut watcher).await;
    let (status, body) = post_json(
        &app,
        "development.edit_template.register",
        ADMIN_TOKEN,
        json!({"request_key": "http-conflict", "template": edit_two["input"]}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error": {"code": "already_exists"}}));
    assert_eq!(data_version(&mut watcher).await, before_conflict_v);

    // Dev-instance (0 formal hosts) `bind` and `optimization.step` v2 refusals
    // preserve exact HTTP status codes, error codes, and typed details with 0 writes.
    let (status, body) = post_json(
        &app,
        "development.edit_template.register",
        ADMIN_TOKEN,
        json!({
            "request_key": "http-bind-dev-missing",
            "bind": {
                "profile_id": "default",
                "skill_id": "skill-a",
                "skill_version": "v1"
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({"error": {"code": "zero_skill_bundle_missing"}})
    );
    assert_eq!(data_version(&mut watcher).await, before_conflict_v);

    let (status, body) = post_json(
        &app,
        "optimization.step",
        ADMIN_TOKEN,
        json!({
            "schema_version": "rsia.management.optimization_step.v2",
            "request_key": "http-v2-dev-release-kind",
            "profile_id": "default",
            "parent": {"kind": "approved_release", "release_id": "rel-1"},
            "source_selection_ref": format!("optgrant-{}", "a".repeat(64)),
            "edit_template_ref": format!("edtpl-{}", "b".repeat(64)),
            "improver_patch_ref": format!("imppatch-{}", "c".repeat(64)),
            "development_control_id": "base-ctl"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({
            "error": {
                "code": "step_inputs_mismatch",
                "details": {"field": "parent", "reason": "kind_not_allowed"}
            }
        })
    );
    assert_eq!(data_version(&mut watcher).await, before_conflict_v);

    let (status, body) = post_json(
        &app,
        "optimization.step",
        ADMIN_TOKEN,
        json!({
            "schema_version": "rsia.management.optimization_step.v2",
            "request_key": "http-v2-extra-compiler",
            "profile_id": "default",
            "compiler": {},
            "source_selection_ref": format!("optgrant-{}", "a".repeat(64)),
            "edit_template_ref": format!("edtpl-{}", "b".repeat(64)),
            "improver_patch_ref": format!("imppatch-{}", "c".repeat(64)),
            "development_control_id": "base-ctl"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({"error": {"code": "invalid_input"}}));
    assert_eq!(data_version(&mut watcher).await, before_conflict_v);
}
