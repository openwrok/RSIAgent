//! In-process HTTP integration tests for multi-identity dual-surface
//! `PrepareConfigTable`, strict plan2:D-59/MT-20 invariants, MT-10(1)-(2) pointer
//! non-fallback isolation, and MT-21(5) zero audit-scan prepare hot path
//! (plan2:D-59, plan2:MT-10, plan2:MT-20, plan2:MT-21).

#![cfg(unix)]

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot,
};
use evo_core::{Context, Role, hash};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::hosts::{
    HTTP_GATEWAY_HOST_ID, HTTP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID, MCP_GATEWAY_SURFACE_ID,
    REFERENCE_MANDATORY_CONTEXT_INPUT, SelectedHostSurface, build_host_prepare_config_for_ingress,
};
use evo_engine::release_store::{
    HOST_SURFACE_RECORD_SCHEMA_V2, PROFILE_POINTER_SCHEMA, PersistentProfilePointer,
};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{
    AuthRegistry, GATEWAY_HOST_ACTOR, HealthControl, HttpState, IDENTITIES_SCHEMA_V1,
    PrepareConfigTable, ServeAuthEnv, current_effective_uid, load_serve_auth_registry_with_euid,
    router_with_health_and_prepare_configs, typed_route_tool_source,
};
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tower::ServiceExt;

const NS: &str = "dual-surf-ns";
const TOK_HCA_HTTP: &str = "tok_dual_hca_http_secret_0123456789abcd";
const TOK_HCA_MCP: &str = "tok_dual_hca_mcp_secret_0123456789abcde";
const TOK_HCB_HTTP: &str = "tok_dual_hcb_http_secret_0123456789abcd";
const TOK_HCB_MCP: &str = "tok_dual_hcb_mcp_secret_0123456789abcde";
const TOK_ADMIN: &str = "tok_dual_admin_secret_0123456789abcdef0";

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .expect("create private tempdir")
}

fn write_0600(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .expect("create 0600 file");
    file.write_all(bytes).expect("write 0600 file");
    fs::set_permissions(path, Permissions::from_mode(0o600)).expect("chmod 0600");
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
                reason: "ToolOnly gateway/surface fixture".into(),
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

fn build_four_agent_auth(dir: &Path, ns: &str) -> AuthRegistry {
    let f_hca_http = dir.join("hca-http.tok");
    let f_hca_mcp = dir.join("hca-mcp.tok");
    let f_hcb_http = dir.join("hcb-http.tok");
    let f_hcb_mcp = dir.join("hcb-mcp.tok");
    write_0600(&f_hca_http, TOK_HCA_HTTP.as_bytes());
    write_0600(&f_hca_mcp, TOK_HCA_MCP.as_bytes());
    write_0600(&f_hcb_http, TOK_HCB_HTTP.as_bytes());
    write_0600(&f_hcb_mcp, TOK_HCB_MCP.as_bytes());
    let id_file = dir.join("identities.json");
    let doc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": ns,
        "identities": [
            {"role": "agent", "actor": "hca-http", "host_class": "hc-a", "ingress": "http", "token_file": f_hca_http.to_str().unwrap()},
            {"role": "agent", "actor": "hca-mcp", "host_class": "hc-a", "ingress": "mcp_bridge", "token_file": f_hca_mcp.to_str().unwrap()},
            {"role": "agent", "actor": "hcb-http", "host_class": "hc-b", "ingress": "http", "token_file": f_hcb_http.to_str().unwrap()},
            {"role": "agent", "actor": "hcb-mcp", "host_class": "hc-b", "ingress": "mcp_bridge", "token_file": f_hcb_mcp.to_str().unwrap()},
        ]
    });
    write_0600(&id_file, serde_json::to_string(&doc).unwrap().as_bytes());
    let env = ServeAuthEnv {
        identities_file: Some(id_file.into_os_string()),
        admin_token: Some(TOK_ADMIN.into()),
        ..ServeAuthEnv::default()
    };
    load_serve_auth_registry_with_euid(
        &env,
        ns,
        "http-agent",
        "evaluator",
        current_effective_uid().unwrap(),
    )
    .unwrap()
}

async fn open_dual_gateway_fixture() -> (tempfile::TempDir, Store, Context, HttpState) {
    open_dual_gateway_fixture_for(NS).await
}

async fn open_dual_gateway_fixture_for(ns: &str) -> (tempfile::TempDir, Store, Context, HttpState) {
    let dir = private_tempdir();
    let db_path: PathBuf = dir.path().canonicalize().unwrap().join("dual.sqlite3");
    write_0600(&db_path, b"");
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new(ns, "service-admin", Role::Admin).unwrap();
    let host = Context::new(ns, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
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
    let prepare_config =
        CompleteHostPrepareConfig::from_producer(&legacy, typed_route_tool_source().unwrap())
            .unwrap();
    let auth = build_four_agent_auth(dir.path(), ns);
    let service = HostService::new(store.clone(), host).unwrap();
    let management =
        ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap()).unwrap();
    let state = HttpState {
        service,
        prepare_config,
        auth,
        management,
    };
    (dir, store, admin, state)
}

async fn post_prepare(app: &axum::Router, token: &str, key: &str) -> (StatusCode, Value) {
    let body = json!({
        "request_key": key,
        "goal": "check dual surface prepare config",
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

async fn load_snapshot_json(store: &Store, admin: &Context, snapshot_id: &str) -> Value {
    let mut session = store.session().await.unwrap();
    let value: Value = session.need(admin, "artifact", snapshot_id).await.unwrap();
    session.commit().await.unwrap();
    value
}

struct AuditQueryCounter {
    by_namespace: Arc<std::sync::Mutex<BTreeMap<String, usize>>>,
}

struct NamespaceVisitor(Option<String>);

impl tracing::field::Visit for NamespaceVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "namespace" {
            self.0 = Some(value.to_string());
        }
    }
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "namespace" {
            let s = format!("{value:?}");
            self.0 = Some(s.trim_matches('"').to_string());
        }
    }
}

impl tracing::Subscriber for AuditQueryCounter {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "rsia::audit_query"
    }
    fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
        Some(tracing::metadata::LevelFilter::TRACE)
    }
    fn register_callsite(
        &self,
        metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        if self.enabled(metadata) {
            tracing::subscriber::Interest::always()
        } else {
            tracing::subscriber::Interest::never()
        }
    }
    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().target() == "rsia::audit_query" {
            let mut visitor = NamespaceVisitor(None);
            event.record(&mut visitor);
            let ns = visitor.0.unwrap_or_default();
            let mut guard = self.by_namespace.lock().unwrap();
            *guard.entry(ns).or_insert(0) += 1;
        }
    }
    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

fn global_audit_query_counts() -> Arc<std::sync::Mutex<BTreeMap<String, usize>>> {
    static COUNTER: std::sync::OnceLock<Arc<std::sync::Mutex<BTreeMap<String, usize>>>> =
        std::sync::OnceLock::new();
    Arc::clone(COUNTER.get_or_init(|| {
        let by_namespace = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        let _ = tracing::subscriber::set_global_default(AuditQueryCounter {
            by_namespace: Arc::clone(&by_namespace),
        });
        by_namespace
    }))
}

fn audit_query_events_for(
    counts: &Arc<std::sync::Mutex<BTreeMap<String, usize>>>,
    namespace: &str,
) -> usize {
    *counts.lock().unwrap().get(namespace).unwrap_or(&0)
}

#[tokio::test(flavor = "current_thread")]
async fn mt20_and_mt21_prepare_hot_path_never_scans_audit_and_refresh_updates_selection() {
    let audit_counts = global_audit_query_counts();
    let ns = "dual-surf-hotpath-ns";
    let (_dir, store, admin, state) = open_dual_gateway_fixture_for(ns).await;
    let pairs = state.auth.agent_host_ingress_pairs();
    assert_eq!(pairs.len(), 4);

    // Startup scan runs exactly once for all 4 (host_class, ingress) entries.
    assert_eq!(store.host_surface_audit_scan_count(), 0);
    assert_eq!(audit_query_events_for(&audit_counts, ns), 0);
    let table = PrepareConfigTable::build_from_store(&admin, &store, "default", &pairs)
        .await
        .unwrap();
    assert_eq!(table.len(), 4);
    assert_eq!(store.host_surface_audit_scan_count(), 1);
    assert_eq!(audit_query_events_for(&audit_counts, ns), 1);

    let app = router_with_health_and_prepare_configs(
        state.clone(),
        HealthControl::new(),
        Some(table.clone()),
    );

    let expected_http_source = serde_json::to_value(typed_route_tool_source().unwrap()).unwrap();
    let expected_mcp_source = serde_json::to_value(evo_mcp::mcp_tool_source().unwrap()).unwrap();
    let expected_mandatory = hash(REFERENCE_MANDATORY_CONTEXT_INPUT);

    let cases = [
        (
            TOK_HCA_HTTP,
            "default:hc-a:http",
            HTTP_GATEWAY_HOST_ID,
            HTTP_GATEWAY_SURFACE_ID,
            &expected_http_source,
        ),
        (
            TOK_HCA_MCP,
            "default:hc-a:mcp_bridge",
            MCP_GATEWAY_HOST_ID,
            MCP_GATEWAY_SURFACE_ID,
            &expected_mcp_source,
        ),
        (
            TOK_HCB_HTTP,
            "default:hc-b:http",
            HTTP_GATEWAY_HOST_ID,
            HTTP_GATEWAY_SURFACE_ID,
            &expected_http_source,
        ),
        (
            TOK_HCB_MCP,
            "default:hc-b:mcp_bridge",
            MCP_GATEWAY_HOST_ID,
            MCP_GATEWAY_SURFACE_ID,
            &expected_mcp_source,
        ),
    ];

    // Fire 20 prepare requests (fresh + idempotent replays) across all 4 identities.
    let scans_before = store.host_surface_audit_scan_count();
    let events_before = audit_query_events_for(&audit_counts, ns);
    for round in 0..5 {
        for (tok, profile, host_id, surface_id, tool_source) in cases {
            let key = format!("hotpath-r{}", round % 3);
            let (status, resp) = post_prepare(&app, tok, &key).await;
            assert_eq!(status, StatusCode::OK, "prepare failed: {resp}");
            let snapshot_id = resp["run"]["snapshot_id"].as_str().unwrap();
            let snap = load_snapshot_json(&store, &admin, snapshot_id).await;
            assert_eq!(snap["profile_id"], profile);
            assert_eq!(snap["host_surface_id"], surface_id);
            assert_eq!(snap["system_snapshot"]["profile_id"], profile);
            assert_eq!(snap["system_snapshot"]["host_id"], host_id);
            assert_eq!(snap["system_snapshot"]["host_version"], "1.0.0");
            assert_eq!(snap["system_snapshot"]["model_id"], "disabled");
            assert_eq!(
                snap["system_snapshot"]["mandatory_context_digest"],
                expected_mandatory
            );
            assert_eq!(snap["system_snapshot"]["tool_source"], *tool_source);
            assert_eq!(snap["capability_level"], "tool_only");
            assert_eq!(snap["evolution_enabled"], true);
            assert_eq!(snap["host_capabilities"]["available"], json!(["fs_read"]));
            assert_eq!(snap["host_capabilities"]["granted"], json!(["fs_read"]));
            assert!(
                !snap.to_string().contains("uncertified-"),
                "snapshot must never contain uncertified- prefix"
            );
        }
    }
    // MT-21(5): prepare hot path performs ZERO audit table scans.
    assert_eq!(store.host_surface_audit_scan_count(), scans_before);
    assert_eq!(audit_query_events_for(&audit_counts, ns), events_before);

    // Register two valid surfaces for hc-a; refresh selects the higher host_surface.register audit seq.
    register_surface(&admin, &store, "hc-a-surf-v1", "hc-a", "1.0.0").await;
    register_surface(&admin, &store, "hc-a-surf-v2", "hc-a", "2.0.0").await;
    table
        .refresh_from_store(&admin, &store, "default", &pairs)
        .await
        .unwrap();
    assert_eq!(store.host_surface_audit_scan_count(), scans_before + 1);
    assert_eq!(audit_query_events_for(&audit_counts, ns), events_before + 1);

    let scans_after_refresh = store.host_surface_audit_scan_count();
    let events_after_refresh = audit_query_events_for(&audit_counts, ns);
    for (tok, profile, expected_source) in [
        (TOK_HCA_HTTP, "default:hc-a:http", &expected_http_source),
        (TOK_HCA_MCP, "default:hc-a:mcp_bridge", &expected_mcp_source),
    ] {
        let (status, resp) = post_prepare(&app, tok, "after-register-refresh").await;
        assert_eq!(status, StatusCode::OK, "prepare failed: {resp}");
        let snap =
            load_snapshot_json(&store, &admin, resp["run"]["snapshot_id"].as_str().unwrap()).await;
        assert_eq!(snap["profile_id"], profile);
        assert_eq!(snap["host_surface_id"], "hc-a-surf-v2");
        assert_eq!(snap["system_snapshot"]["host_id"], "hc-a");
        assert_eq!(snap["system_snapshot"]["host_version"], "2.0.0");
        assert_eq!(snap["system_snapshot"]["tool_source"], *expected_source);
    }
    // hc-b remains unregistered -> still uses gateway surfaces.
    let (status, resp) = post_prepare(&app, TOK_HCB_HTTP, "after-register-hcb").await;
    assert_eq!(status, StatusCode::OK);
    let snap =
        load_snapshot_json(&store, &admin, resp["run"]["snapshot_id"].as_str().unwrap()).await;
    assert_eq!(snap["host_surface_id"], HTTP_GATEWAY_SURFACE_ID);
    assert_eq!(snap["system_snapshot"]["host_id"], HTTP_GATEWAY_HOST_ID);
    assert_eq!(store.host_surface_audit_scan_count(), scans_after_refresh);
    assert_eq!(
        audit_query_events_for(&audit_counts, ns),
        events_after_refresh
    );

    // Sanity check surface schema constant stays intact.
    assert_eq!(HOST_SURFACE_RECORD_SCHEMA_V2, "rsia.host_surface_record.v2");
    store.close().await;
}

#[tokio::test]
async fn mt10_missing_host_ingress_pointer_never_falls_back_to_base_or_other_pointer() {
    let (_dir, store, admin, state) = open_dual_gateway_fixture().await;
    let pairs = state.auth.agent_host_ingress_pairs();
    let table = PrepareConfigTable::build_from_store(&admin, &store, "default", &pairs)
        .await
        .unwrap();

    // Seed pointers on `default`, `default:hc-a:http`, and `default:hc-b:mcp_bridge`
    // referencing distinct release IDs. Leave `default:hc-b:http` and
    // `default:hc-a:mcp_bridge` absent.
    {
        let mut session = store.session().await.unwrap();
        for (profile_id, epoch, release_id) in [
            ("default", 7u64, "rel-base-default-only"),
            ("default:hc-a:http", 3u64, "rel-hca-http-only"),
            ("default:hc-b:mcp_bridge", 5u64, "rel-hcb-mcp-only"),
        ] {
            let pointer_id = format!("profile-pointer-{profile_id}");
            let pointer = PersistentProfilePointer {
                id: pointer_id.clone(),
                schema_version: PROFILE_POINTER_SCHEMA.into(),
                profile_id: profile_id.into(),
                epoch,
                active_release_id: Some(release_id.into()),
                active_bundle_digest: Some(hash(release_id.as_bytes())),
            };
            session
                .put(&admin, "pointer", &pointer_id, admin.actor(), &pointer)
                .await
                .unwrap();
        }
        session.commit().await.unwrap();
    }

    let app =
        router_with_health_and_prepare_configs(state.clone(), HealthControl::new(), Some(table));

    // Non-vacuous check: pointers that DO exist are read (attempting to load their
    // active release id returns 404/409 rather than zero-skill baseline).
    let (status_hca_http, _) = post_prepare(&app, TOK_HCA_HTTP, "nonvacuous-hca-http").await;
    assert_ne!(
        status_hca_http,
        StatusCode::OK,
        "populated default:hc-a:http pointer must be read"
    );
    let (status_hcb_mcp, _) = post_prepare(&app, TOK_HCB_MCP, "nonvacuous-hcb-mcp").await;
    assert_ne!(
        status_hcb_mcp,
        StatusCode::OK,
        "populated default:hc-b:mcp_bridge pointer must be read"
    );

    // MT-10(1): default:hc-b:http is absent -> returns zero-skill baseline;
    // never falls back to `default` or `default:hc-b:mcp_bridge`.
    let (status_hcb_http, resp_hcb_http) = post_prepare(&app, TOK_HCB_HTTP, "mt10-item-1").await;
    assert_eq!(
        status_hcb_http,
        StatusCode::OK,
        "hc-b:http failed: {resp_hcb_http}"
    );
    assert_eq!(resp_hcb_http["skills"], json!([]));
    assert!(
        resp_hcb_http["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "no_active_release_zero_skill_baseline")
    );
    assert!(
        resp_hcb_http["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "MT-07: unregistered host_class must carry uncertified_host marker: {resp_hcb_http}"
    );
    let snap_hcb_http = load_snapshot_json(
        &store,
        &admin,
        resp_hcb_http["run"]["snapshot_id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(snap_hcb_http["profile_id"], "default:hc-b:http");
    assert_eq!(snap_hcb_http["pointer_epoch"], 0);
    assert!(snap_hcb_http["release_id"].is_null());

    // MT-10(2): default:hc-a:mcp_bridge is absent -> returns zero-skill baseline;
    // never falls back to `default` or `default:hc-a:http` and never triggers env mismatch.
    let (status_hca_mcp, resp_hca_mcp) = post_prepare(&app, TOK_HCA_MCP, "mt10-item-2").await;
    assert_eq!(
        status_hca_mcp,
        StatusCode::OK,
        "hc-a:mcp_bridge failed: {resp_hca_mcp}"
    );
    assert_eq!(resp_hca_mcp["skills"], json!([]));
    assert!(
        resp_hca_mcp["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "no_active_release_zero_skill_baseline")
    );
    assert!(
        resp_hca_mcp["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "uncertified_host"),
        "MT-07: unregistered host_class over mcp_bridge must carry uncertified_host marker: {resp_hca_mcp}"
    );
    let snap_hca_mcp = load_snapshot_json(
        &store,
        &admin,
        resp_hca_mcp["run"]["snapshot_id"].as_str().unwrap(),
    )
    .await;
    assert_eq!(snap_hca_mcp["profile_id"], "default:hc-a:mcp_bridge");
    assert_eq!(snap_hca_mcp["pointer_epoch"], 0);
    assert!(snap_hca_mcp["release_id"].is_null());

    store.close().await;
}

#[tokio::test]
async fn mt20_refuses_bad_capability_level_caps_uncertified_prefix_missing_entry_and_wrong_source()
{
    let (_dir, store, _admin, state) = open_dual_gateway_fixture().await;

    let valid_http = build_host_prepare_config_for_ingress(
        "default",
        "hc-a",
        "http",
        &SelectedHostSurface::UnregisteredGateway,
        typed_route_tool_source().unwrap(),
    )
    .unwrap();

    // 1. Reject capability_level != ToolOnly.
    let mut bad_level = valid_http.clone();
    bad_level.capability_level = CapabilityLevel::Attached;
    let err = PrepareConfigTable::from_map(BTreeMap::from([(
        ("hc-a".into(), "http".into()),
        bad_level,
    )]));
    assert!(err.is_err(), "Attached capability level must be refused");

    // 2. Reject host_capabilities != {fs_read}.
    let mut bad_caps = valid_http.clone();
    bad_caps.host_capabilities.available.insert("net".into());
    let err =
        PrepareConfigTable::from_map(BTreeMap::from([(("hc-a".into(), "http".into()), bad_caps)]));
    assert!(err.is_err(), "extra available capability must be refused");

    // 3. Reject host_id with uncertified- prefix.
    let mut bad_host = valid_http.clone();
    bad_host.system_snapshot.host_id = "uncertified-hc-a".into();
    let err =
        PrepareConfigTable::from_map(BTreeMap::from([(("hc-a".into(), "http".into()), bad_host)]));
    assert!(err.is_err(), "uncertified- host_id prefix must be refused");

    // 4. Reject mismatched ingress ToolSourceV1 (HTTP ToolSource plugged into mcp_bridge slot).
    let wrong_mcp = build_host_prepare_config_for_ingress(
        "default",
        "hc-a",
        "mcp_bridge",
        &SelectedHostSurface::UnregisteredGateway,
        typed_route_tool_source().unwrap(),
    )
    .unwrap();
    let mismatched_table = PrepareConfigTable::from_map(BTreeMap::from([
        (("hc-a".into(), "http".into()), valid_http),
        (("hc-a".into(), "mcp_bridge".into()), wrong_mcp),
    ]))
    .unwrap();
    let app =
        router_with_health_and_prepare_configs(state, HealthControl::new(), Some(mismatched_table));
    // hc-a:mcp_bridge has wrong ToolSource -> 409 conflict.
    let (status, resp) = post_prepare(&app, TOK_HCA_MCP, "wrong-source-mcp").await;
    assert_eq!(status, StatusCode::CONFLICT, "expected 409: {resp}");
    assert_eq!(resp["error"]["code"], "conflict");

    // 5. Missing entry (hc-b:http absent from table) -> 409 conflict, never falls back to default!
    let (status, resp) = post_prepare(&app, TOK_HCB_HTTP, "missing-entry-hcb").await;
    assert_eq!(status, StatusCode::CONFLICT, "expected 409: {resp}");
    assert_eq!(resp["error"]["code"], "conflict");

    store.close().await;
}

#[tokio::test]
async fn startup_prepare_config_build_fails_on_storage_error_without_gateway_fallback() {
    let ns = "dual-surf-storage-err-ns";
    let dir = private_tempdir();
    let db_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("storage-err.sqlite3");
    write_0600(&db_path, b"");
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new(ns, "service-admin", Role::Admin).unwrap();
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
    register_surface(&admin, &store, "hc-a-base", "hc-a", "1.0.0").await;
    let child_original = json!({
        "schema_version": "rsia.host_reviewed_declarations.v1",
        "host": "hc-a",
        "host_version": "2.0.0",
        "declarations": [{
            "name": "model",
            "value_type": "string",
            "enum_values": [],
            "default": {"kind": "value", "value": "disabled"}
        }]
    });
    let child_source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: serde_json::to_string(&child_original).unwrap(),
    };
    evo_engine::hosts::register_reviewed_host_surface_json(
        &admin,
        &store,
        "hc-a-child",
        &serde_json::to_string(&child_source).unwrap(),
        HostSurfaceRegistrationV2 {
            adapter_version: "1.0.0".into(),
            classifications: vec![HostSurfaceClassificationV2 {
                name: "model".into(),
                coverage: SurfaceCoverage::RuntimeOwned,
                mapped_field: None,
                consumer: None,
                reason: "ToolOnly chained startup fixture".into(),
                renamed_from: None,
                test_ref: None,
                capability: None,
            }],
            retired: vec![],
        },
        Some("hc-a-base".to_string()),
    )
    .await
    .unwrap();
    store.close().await;

    // Inject a storage decode error (non-UTF-8 BLOB in audit.previous_hash) so
    // host_surface_register_first_seqs and object_rows_page succeed, then
    // validate_host_surface_v2_live_in_session hits Error::Internal inside walk_audit_in_tx.
    let status = std::process::Command::new("python3")
        .args([
            "-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute(\"UPDATE audit SET previous_hash = X'ff' WHERE namespace = ?\", (sys.argv[2],)); c.commit(); c.close()",
        ])
        .arg(&db_path)
        .arg(ns)
        .status()
        .unwrap();
    assert!(status.success());

    let reopened = Store::open(&db_path).await.unwrap();
    let auth = build_four_agent_auth(dir.path(), ns);
    let pairs = auth.agent_host_ingress_pairs();
    let err = match PrepareConfigTable::build_from_store(&admin, &reopened, "default", &pairs).await
    {
        Ok(_) => panic!("startup build must fail on storage error instead of falling back"),
        Err(err) => err,
    };
    assert!(
        matches!(err, evo_core::Error::Internal),
        "startup build must propagate storage Error::Internal instead of falling back to gateway, got: {err:?}"
    );
    reopened.close().await;
}

#[tokio::test]
async fn cached_replay_rechecks_run_ownership_on_prepare_and_propose() {
    let ns = "dual-surf-replay-owner-ns";
    let dir = private_tempdir();
    let db_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("replay-owner.sqlite3");
    write_0600(&db_path, b"");
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new(ns, "service-admin", Role::Admin).unwrap();
    let host = Context::new(ns, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    register_surface(
        &admin,
        &store,
        HTTP_GATEWAY_SURFACE_ID,
        HTTP_GATEWAY_HOST_ID,
        "1.0.0",
    )
    .await;
    let config = build_host_prepare_config_for_ingress(
        "default",
        "hc-a",
        "http",
        &SelectedHostSurface::UnregisteredGateway,
        typed_route_tool_source().unwrap(),
    )
    .unwrap();
    let service = HostService::new(store.clone(), host.clone()).unwrap();
    let agent_a = Context::new(ns, "agent-a", Role::Agent).unwrap();

    // 1. Seed a prepare + propose cached replay for agent-a.
    let prep_req = evo_core::Prepare {
        request_key: "replay-owner-prep-1".into(),
        goal: "verify cached replay ownership check".into(),
        capabilities: vec!["fs_read".to_string()],
    };
    let prepared = service
        .prepare_complete(&agent_a, prep_req.clone(), &config)
        .await
        .unwrap();
    let prop_req = evo_core::Proposal {
        request_key: "replay-owner-prop-1".into(),
        run_id: prepared.run.id.clone(),
        kind: evo_core::ArtifactKind::Skill,
        parent_snapshot: prepared.run.snapshot_id.clone(),
        hypothesis: "recheck cached run owner".into(),
        applicability: "replay defense in depth".into(),
        counterexample: "cross-actor run mismatch".into(),
        content: "cached replay ownership check content".into(),
        required_capabilities: vec!["fs_read".to_string()],
        dependencies: vec![],
        evidence_refs: vec![],
    };
    let _candidate = service.propose(&agent_a, prop_req.clone()).await.unwrap();
    store.close().await;

    // 2. Reassign the persisted Run owner (and cached Prepared response's run.owner so
    // fingerprint(&run) == fingerprint(&existing.run) still holds) to "agent-b".
    // Only the defense-in-depth caller.owns(&run.owner)? checks on the cached prepare
    // and cached propose paths can reject these replays with Error::NotFound.
    let status = std::process::Command::new("python3")
        .args([
            "-c",
            r#"import json, sqlite3, sys
db, run_id = sys.argv[1], sys.argv[2]
c = sqlite3.connect(db)
(body,) = c.execute("SELECT body FROM objects WHERE id = ?", (run_id,)).fetchone()
obj = json.loads(body)
obj["owner"] = "agent-b"
c.execute("UPDATE objects SET body = ?, owner = 'agent-b' WHERE id = ?", (json.dumps(obj), run_id))
for rowid, resp in c.execute("SELECT rowid, response FROM idempotency WHERE operation = 'service.prepare'").fetchall():
    val = json.loads(resp)
    if val.get("run", {}).get("id") == run_id:
        val["run"]["owner"] = "agent-b"
        c.execute("UPDATE idempotency SET response = ? WHERE rowid = ?", (json.dumps(val), rowid))
c.commit()
c.close()
"#,
        ])
        .arg(&db_path)
        .arg(&prepared.run.id)
        .status()
        .unwrap();
    assert!(status.success());

    let reopened = Store::open(&db_path).await.unwrap();
    let reopened_service = HostService::new(reopened.clone(), host).unwrap();

    let prep_err = reopened_service
        .prepare_complete(&agent_a, prep_req, &config)
        .await
        .unwrap_err();
    assert!(
        matches!(prep_err, evo_core::Error::NotFound),
        "cached prepare replay must reject foreign run owner with NotFound, got: {prep_err:?}"
    );

    let prop_err = reopened_service
        .propose(&agent_a, prop_req)
        .await
        .unwrap_err();
    assert!(
        matches!(prop_err, evo_core::Error::NotFound),
        "cached propose replay must reject foreign run owner with NotFound, got: {prop_err:?}"
    );

    reopened.close().await;
}
