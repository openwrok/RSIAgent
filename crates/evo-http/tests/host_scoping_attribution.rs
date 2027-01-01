//! Multi-identity Host scoping, `HostAttribution` audit recording, native and
//! session `/v1/host/trace` rules, and `AuthRegistry` Debug redaction
//! (plan2:AM-24, plan2:AM-32, plan2:AM-42, plan2:AM-57, plan2:D-97,
//! plan2:D-120, plan2:D-121, plan2:MT-14, plan2:RV-87).

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{
    OptimizationTrace, SkillFailureDiagnosis, SkillFailureKind, TraceOutcome,
};
use evo_core::{
    Application, ApplicationStage, Context, HostRegistration, Prepare, Receipt, Role,
    ServiceRunIngress, hash,
};
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority};
use evo_engine::hosts::{
    HTTP_GATEWAY_HOST_ID, HTTP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID, MCP_GATEWAY_SURFACE_ID,
    REFERENCE_MANDATORY_CONTEXT_INPUT,
};
use evo_engine::release_store::HostApplicationRecord;
use evo_engine::service::{
    CompleteHostPrepareConfig, HostPrepareConfig, HostService, ServiceRunMeta,
};
use evo_http::{
    AuthIdentity, AuthRegistry, GATEWAY_HOST_ACTOR, HealthControl, HttpState, IDENTITIES_SCHEMA_V1,
    PrepareConfigTable, ServeAuthEnv, current_effective_uid, load_serve_auth_registry_with_euid,
    router_with_health_and_prepare_configs, typed_route_tool_source,
};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;

const NS: &str = "ns-host-scoping";
const ADMIN_TOKEN: &str = "admin-host-scoping-token-0000001";
const SINGLE_HOST_TOKEN: &str = "single-host-token-00000000000001";
const SINGLE_AGENT_TOKEN: &str = "single-agent-token-0000000000001";

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-host-scoping-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_0600(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

type IdentityRow<'a> = (&'a str, &'a str, &'a str, Option<&'a str>, Option<&'a str>);

fn write_identities_file(dir: &Path, filename: &str, entries: &[IdentityRow<'_>]) -> PathBuf {
    let mut json_entries = Vec::new();
    for (idx, (actor, role, token, host_class, ingress)) in entries.iter().enumerate() {
        let tok_path = dir.join(format!("{filename}-tok-{idx}.secret"));
        write_0600(&tok_path, token);
        let mut obj = serde_json::Map::new();
        obj.insert("actor".into(), json!(actor));
        obj.insert("role".into(), json!(role));
        obj.insert("token_file".into(), json!(tok_path.to_string_lossy()));
        if let Some(hc) = host_class {
            obj.insert("host_class".into(), json!(hc));
        }
        if let Some(ing) = ingress {
            obj.insert("ingress".into(), json!(ing));
        }
        json_entries.push(Value::Object(obj));
    }
    let id_path = dir.join(filename);
    write_0600(
        &id_path,
        &serde_json::to_string_pretty(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": json_entries
        }))
        .unwrap(),
    );
    id_path
}

async fn register_gateway_surface(
    admin: &Context,
    store: &Store,
    id: &str,
    host: &str,
    version: &str,
) {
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
                reason: "ToolOnly gateway surface".into(),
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

fn single_prepare_config(_ns: &str) -> CompleteHostPrepareConfig {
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
        evolution_enabled: false,
        capability_level: CapabilityLevel::ToolOnly,
    };
    CompleteHostPrepareConfig::from_producer(&legacy, typed_route_tool_source().unwrap()).unwrap()
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    path: &str,
    token: &str,
    payload: &Value,
) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(payload).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn db_counts(db_path: &Path) -> (i64, i64, i64, i64) {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&opts).await.unwrap();
    let objects: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM objects")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let deps: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dependencies")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let idem: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM idempotency")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
    (objects, audit, deps, idem)
}

async fn audit_rows(db_path: &Path, ns: &str) -> Vec<Value> {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&opts).await.unwrap();
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT payload FROM audit WHERE namespace=? ORDER BY seq")
            .bind(ns)
            .fetch_all(&mut conn)
            .await
            .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
    rows.into_iter()
        .map(|s| serde_json::from_str::<Value>(&s).unwrap())
        .collect()
}

fn native_trace(id: &str, family: &str, body_text: &str) -> StoredTraceAuthority {
    let body = body_text.as_bytes().to_vec();
    StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: id.into(),
            body: body.clone(),
            parent_family: family.into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: id.into(),
            parent_family: family.into(),
            source_digest: hash(&body),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: body_text.into(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: body.len(),
    }
}

fn session_trace_with_header(
    trace_id: &str,
    header_line: &str,
    excerpt: &str,
) -> StoredTraceAuthority {
    let mut body = Vec::new();
    body.extend_from_slice(header_line.as_bytes());
    let excerpt_start = body.len();
    body.extend_from_slice(excerpt.as_bytes());
    let excerpt_end = body.len();
    StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: trace_id.into(),
            body: body.clone(),
            parent_family: "rsia-capture-sessions".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: trace_id.into(),
            parent_family: "rsia-capture-sessions".into(),
            source_digest: hash(&body),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: excerpt.into(),
            seed: 1,
        },
        excerpt_start,
        excerpt_end,
    }
}

fn valid_header_line(run_id: &str, session_id: &str, tool: &str) -> String {
    format!(
        "{{\"batch\":1,\"project_scope\":\"proj:3d6616fc5184f154f01ace6a707c2465\",\"run_id\":\"{run_id}\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"{session_id}\",\"tool\":\"{tool}\"}}\n"
    )
}

fn application_body(run_id: &str, snapshot: &Value) -> Value {
    json!({
        "run_id": run_id,
        "actual_request_material": snapshot["request_material"],
        "environment_digest": snapshot["environment_digest"],
        "host_surface_digest": snapshot["host_surface_digest"],
        "host_capabilities_digest": snapshot["host_capabilities_digest"],
        "offered": [],
        "attached": [],
        "used": [],
        "execution_receipt_id": null,
        "truncated": false
    })
}

async fn setup_multi_identity_router(
    store: &Store,
    identities_path: &Path,
) -> (axum::Router, HostService, AuthRegistry) {
    let trusted_host = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let service = HostService::new(store.clone(), trusted_host).unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    register_gateway_surface(
        &admin,
        store,
        HTTP_GATEWAY_SURFACE_ID,
        HTTP_GATEWAY_HOST_ID,
        "1.0.0",
    )
    .await;
    register_gateway_surface(
        &admin,
        store,
        MCP_GATEWAY_SURFACE_ID,
        MCP_GATEWAY_HOST_ID,
        "1.0.0",
    )
    .await;

    let env = ServeAuthEnv {
        identities_file: Some(OsString::from(identities_path.as_os_str())),
        http_token: None,
        host_token: None,
        admin_token: Some(ADMIN_TOKEN.into()),
        admin_token_sha256: None,
        evaluator_token: None,
    };
    let auth = load_serve_auth_registry_with_euid(
        &env,
        NS,
        "http-agent",
        "evaluator",
        current_effective_uid().unwrap(),
    )
    .unwrap();
    let pairs = auth.agent_host_ingress_pairs();
    let table = PrepareConfigTable::build_from_store(&admin, store, "default", &pairs)
        .await
        .unwrap();
    let management =
        ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap()).unwrap();
    let state = HttpState {
        service: service.clone(),
        prepare_config: single_prepare_config(NS),
        auth: auth.clone(),
        management,
    };
    let app = router_with_health_and_prepare_configs(state, HealthControl::default(), Some(table));
    (app, service, auth)
}

#[tokio::test]
async fn mt14_snapshot_and_application_host_class_scoping_attribution_restart_and_zero_writes() {
    let scratch = ScratchDir::new("mt14-scope");
    let db = scratch.0.join("rsia.sqlite3");
    write_0600(&db, "");
    let store = Store::open(&db).await.unwrap();
    let trusted_host = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let service = HostService::new(store.clone(), trusted_host.clone()).unwrap();
    register_gateway_surface(
        &admin,
        &store,
        HTTP_GATEWAY_SURFACE_ID,
        HTTP_GATEWAY_HOST_ID,
        "1.0.0",
    )
    .await;

    // Prepare one single-identity baseline run (host_class = None) before
    // switching to multi-identity mode.
    let single_agent = Context::new(NS, "single-agent", Role::Agent).unwrap();
    let single_cfg = single_prepare_config(NS);
    let single_run = service
        .prepare_complete(
            &single_agent,
            Prepare {
                request_key: "prep-single".into(),
                goal: "single identity baseline goal".into(),
                capabilities: vec!["fs_read".into()],
            },
            &single_cfg,
        )
        .await
        .unwrap()
        .run;
    assert_eq!(single_run.host_class, None);

    // Four fixture Host identities and four matching Agent identities across
    // both `http` and `mcp_bridge` ingress surfaces.
    let fixtures: [(&str, &str, &str, &str, &str, &str); 4] = [
        (
            "agent-claude",
            "tok-agent-claude-000000000000001",
            "host-claude",
            "tok-host-claude-0000000000000001",
            "claude-code",
            "mcp_bridge",
        ),
        (
            "agent-codex",
            "tok-agent-codex-0000000000000002",
            "host-codex",
            "tok-host-codex-00000000000000002",
            "codex",
            "http",
        ),
        (
            "agent-cursor",
            "tok-agent-cursor-000000000000003",
            "host-cursor",
            "tok-host-cursor-0000000000000003",
            "cursor",
            "mcp_bridge",
        ),
        (
            "agent-opencode",
            "tok-agent-opencode-0000000000004",
            "host-opencode",
            "tok-host-opencode-00000000000004",
            "opencode",
            "http",
        ),
    ];

    let mut id_entries: Vec<IdentityRow<'_>> = Vec::new();
    for (a_act, a_tok, h_act, h_tok, hc, ing) in &fixtures {
        id_entries.push((a_act, "agent", a_tok, Some(hc), Some(ing)));
        id_entries.push((h_act, "host", h_tok, Some(hc), None));
    }
    let id_file = write_identities_file(&scratch.0, "identities-v1.json", &id_entries);
    let (app, service, auth) = setup_multi_identity_router(&store, &id_file).await;

    // AuthRegistry Debug must never print plaintext tokens or token SHA-256 digests (plan2:MT-08).
    let debug_str = format!("{auth:?}");
    for (_, a_tok, _, h_tok, _, _) in &fixtures {
        assert!(!debug_str.contains(a_tok));
        assert!(!debug_str.contains(&hash(a_tok.as_bytes())));
        assert!(!debug_str.contains(h_tok));
        assert!(!debug_str.contains(&hash(h_tok.as_bytes())));
    }
    assert!(!debug_str.contains(ADMIN_TOKEN));
    assert!(!debug_str.contains(&hash(ADMIN_TOKEN.as_bytes())));

    // Prepare one run per fixture Agent identity and collect run_ids + snapshots.
    let mut run_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut snapshots: BTreeMap<&str, Value> = BTreeMap::new();
    for (idx, (_, a_tok, _, h_tok, hc, _)) in fixtures.iter().enumerate() {
        let (st, bytes) = send_json(
            &app,
            Method::POST,
            "/v1/tools/prepare",
            a_tok,
            &json!({
                "request_key": format!("prep-{idx}"),
                "goal": format!("goal for {hc}"),
                "capabilities": ["fs_read"]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "prepare failed for {hc}");
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let rid = body["run"]["id"].as_str().unwrap().to_string();

        // HostService::run_host_scope reads stored Run.host_class & ingress.
        let scope = service.run_host_scope(&trusted_host, &rid).await.unwrap();
        assert_eq!(scope.host_class.as_deref(), Some(*hc));

        // Same host_class Host reads /v1/host/snapshot -> 200.
        let (snap_st, snap_bytes) = send_json(
            &app,
            Method::POST,
            "/v1/host/snapshot",
            h_tok,
            &json!({"run_id": rid}),
        )
        .await;
        assert_eq!(snap_st, StatusCode::OK);
        let snap: Value = serde_json::from_slice(&snap_bytes).unwrap();
        run_ids.insert(hc, rid);
        snapshots.insert(hc, snap);
    }

    // Cross-host_class, missing-host_class (single-identity run), and nonexistent run_id
    // must return byte-for-byte identical 404 responses with zero DB writes on BOTH routes.
    let host_claude_tok = fixtures[0].3;
    let codex_rid = run_ids["codex"].clone();
    let codex_snap = snapshots["codex"].clone();
    let before = db_counts(&db).await;

    let (st_cross, body_cross) = send_json(
        &app,
        Method::POST,
        "/v1/host/snapshot",
        host_claude_tok,
        &json!({"run_id": codex_rid}),
    )
    .await;
    let (st_single, body_single) = send_json(
        &app,
        Method::POST,
        "/v1/host/snapshot",
        host_claude_tok,
        &json!({"run_id": single_run.id}),
    )
    .await;
    let (st_missing, body_missing) = send_json(
        &app,
        Method::POST,
        "/v1/host/snapshot",
        host_claude_tok,
        &json!({"run_id": "run-does-not-exist-0001"}),
    )
    .await;
    assert_eq!(st_cross, StatusCode::NOT_FOUND);
    assert_eq!(st_single, StatusCode::NOT_FOUND);
    assert_eq!(st_missing, StatusCode::NOT_FOUND);
    assert_eq!(body_cross, body_missing);
    assert_eq!(body_single, body_missing);
    assert_eq!(
        serde_json::from_slice::<Value>(&body_missing).unwrap(),
        json!({"error": {"code": "not_found"}})
    );

    let (app_cross_st, app_cross_body) = send_json(
        &app,
        Method::POST,
        "/v1/host/application",
        host_claude_tok,
        &application_body(&codex_rid, &codex_snap),
    )
    .await;
    let (app_single_st, app_single_body) = send_json(
        &app,
        Method::POST,
        "/v1/host/application",
        host_claude_tok,
        &application_body(&single_run.id, &codex_snap),
    )
    .await;
    let (app_missing_st, app_missing_body) = send_json(
        &app,
        Method::POST,
        "/v1/host/application",
        host_claude_tok,
        &application_body("run-does-not-exist-0001", &codex_snap),
    )
    .await;
    assert_eq!(app_cross_st, StatusCode::NOT_FOUND);
    assert_eq!(app_single_st, StatusCode::NOT_FOUND);
    assert_eq!(app_missing_st, StatusCode::NOT_FOUND);
    assert_eq!(app_cross_body, app_missing_body);
    assert_eq!(app_single_body, app_missing_body);
    assert_eq!(app_cross_body, body_missing);
    assert_eq!(db_counts(&db).await, before, "zero writes on all 404s");

    // Agent calling Host routes gets 403 forbidden before 400/404 and zero writes.
    let (ag_st, ag_body) = send_json(
        &app,
        Method::POST,
        "/v1/host/snapshot",
        fixtures[0].1,
        &json!({"run_id": "invalid id with spaces"}),
    )
    .await;
    assert_eq!(ag_st, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<Value>(&ag_body).unwrap(),
        json!({"error": {"code": "forbidden"}})
    );
    assert_eq!(db_counts(&db).await, before);

    // Positive: all 4 fixture Hosts record /v1/host/application and write real HostAttribution
    // into audit while kernel Context stays (namespace, "reference-host-gateway", Host).
    for (_, _, h_act, h_tok, hc, expected_ing) in &fixtures {
        let rid = &run_ids[hc];
        let snap = &snapshots[hc];
        let (st, _) = send_json(
            &app,
            Method::POST,
            "/v1/host/application",
            h_tok,
            &application_body(rid, snap),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "application failed for {hc}");
        let rows = audit_rows(&db, NS).await;
        let expected_entity = format!("host-application-{rid}");
        let app_row = rows
            .iter()
            .rev()
            .find(|r| r["operation"] == "release.applied_request" && r["entity"] == expected_entity)
            .expect("missing release.applied_request audit row");
        assert_eq!(app_row["actor"], "reference-host-gateway");
        assert_eq!(app_row["role"], "host");
        assert_eq!(app_row["actor_host"], *h_act);
        assert_eq!(app_row["actor_host_class"], *hc);
        assert_eq!(app_row["source_ingress"], *expected_ing);
    }

    // MT-14(3) & RV-87: Restart with identities file removing `agent-claude` (replacing it with
    // a new actor name `agent-claude-v2`); old claude-code run is STILL scoped solely by stored
    // `Run.host_class` (host-claude allowed, host-codex 404).
    let restarted_entries: Vec<IdentityRow<'_>> = vec![
        (
            "agent-claude-v2",
            "agent",
            "tok-agent-claude-v2-000000000001",
            Some("claude-code"),
            Some("mcp_bridge"),
        ),
        (
            "agent-codex",
            "agent",
            fixtures[1].1,
            Some("codex"),
            Some("http"),
        ),
        (
            "host-claude",
            "host",
            fixtures[0].3,
            Some("claude-code"),
            None,
        ),
        ("host-codex", "host", fixtures[1].3, Some("codex"), None),
    ];
    let id_file_2 = write_identities_file(&scratch.0, "identities-v2.json", &restarted_entries);
    let (restarted_app, _, _) = setup_multi_identity_router(&store, &id_file_2).await;

    let claude_rid = &run_ids["claude-code"];
    let (ok_after_restart, _) = send_json(
        &restarted_app,
        Method::POST,
        "/v1/host/snapshot",
        fixtures[0].3,
        &json!({"run_id": claude_rid}),
    )
    .await;
    assert_eq!(ok_after_restart, StatusCode::OK);

    let (denied_after_restart, denied_bytes) = send_json(
        &restarted_app,
        Method::POST,
        "/v1/host/snapshot",
        fixtures[1].3,
        &json!({"run_id": claude_rid}),
    )
    .await;
    assert_eq!(denied_after_restart, StatusCode::NOT_FOUND);
    assert_eq!(denied_bytes, body_missing);

    // Single-identity mode degrades to baseline: single Host can read and record application
    // on single_run with 5-key baseline audit payload (no actor_host fields).
    let single_auth = AuthRegistry::from_plaintext(vec![
        (
            SINGLE_AGENT_TOKEN.into(),
            AuthIdentity::new(NS, "single-agent", Role::Agent).unwrap(),
        ),
        (
            SINGLE_HOST_TOKEN.into(),
            AuthIdentity::new(NS, "reference-host-gateway", Role::Host).unwrap(),
        ),
        (
            ADMIN_TOKEN.into(),
            AuthIdentity::new(NS, "admin", Role::Admin).unwrap(),
        ),
    ])
    .unwrap();
    let single_state = HttpState {
        service: service.clone(),
        prepare_config: single_prepare_config(NS),
        management: ManagementDispatcher::new(
            store.clone(),
            single_auth.management_contexts().unwrap(),
        )
        .unwrap(),
        auth: single_auth,
    };
    let single_app =
        router_with_health_and_prepare_configs(single_state, HealthControl::default(), None);
    let (s_snap_st, s_snap_bytes) = send_json(
        &single_app,
        Method::POST,
        "/v1/host/snapshot",
        SINGLE_HOST_TOKEN,
        &json!({"run_id": single_run.id}),
    )
    .await;
    assert_eq!(s_snap_st, StatusCode::OK);
    let s_snap: Value = serde_json::from_slice(&s_snap_bytes).unwrap();
    let (s_app_st, _) = send_json(
        &single_app,
        Method::POST,
        "/v1/host/application",
        SINGLE_HOST_TOKEN,
        &application_body(&single_run.id, &s_snap),
    )
    .await;
    assert_eq!(s_app_st, StatusCode::OK);
    let rows = audit_rows(&db, NS).await;
    let single_app_row = rows
        .iter()
        .rev()
        .find(|r| {
            r["operation"] == "release.applied_request"
                && r["entity"] == format!("host-application-{}", single_run.id)
        })
        .unwrap();
    assert_eq!(single_app_row.as_object().unwrap().len(), 5);
    assert!(single_app_row.get("actor_host").is_none());

    // Strict audit chain verification (full walk_audit across both 5-key and attributed rows).
    store.verify_audit(&admin).await.unwrap();
    let mut session = store.session().await.unwrap();
    let facts = session
        .service_success_facts(&trusted_host, &run_ids["claude-code"])
        .await
        .unwrap();
    assert!(!facts.is_empty());
    session.commit().await.unwrap();
}

#[tokio::test]
async fn mt14_native_and_session_trace_rules_all_echo_vectors_and_attribution() {
    let scratch = ScratchDir::new("mt14-trace");
    let db = scratch.0.join("rsia.sqlite3");
    write_0600(&db, "");
    let store = Store::open(&db).await.unwrap();
    let trusted_host = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();

    let fixtures: [(&str, &str, &str, &str, &str, &str); 4] = [
        (
            "agent-claude",
            "tok-tr-agent-claude-000000000001",
            "host-claude",
            "tok-tr-host-claude-0000000000001",
            "claude-code",
            "mcp_bridge",
        ),
        (
            "agent-codex",
            "tok-tr-agent-codex-0000000000002",
            "host-codex",
            "tok-tr-host-codex-00000000000002",
            "codex",
            "http",
        ),
        (
            "agent-cursor",
            "tok-tr-agent-cursor-000000000003",
            "host-cursor",
            "tok-tr-host-cursor-0000000000003",
            "cursor",
            "mcp_bridge",
        ),
        (
            "agent-opencode",
            "tok-tr-agent-opencode-0000000004",
            "host-opencode",
            "tok-tr-host-opencode-00000000004",
            "opencode",
            "http",
        ),
    ];
    let mut id_entries: Vec<IdentityRow<'_>> = Vec::new();
    for (a_act, a_tok, h_act, h_tok, hc, ing) in &fixtures {
        id_entries.push((a_act, "agent", a_tok, Some(hc), Some(ing)));
        id_entries.push((h_act, "host", h_tok, Some(hc), None));
    }
    let id_file = write_identities_file(&scratch.0, "identities-trace.json", &id_entries);
    let (app, service, _) = setup_multi_identity_router(&store, &id_file).await;

    // 1. Native POST /v1/host/trace succeeds for all 4 fixture Hosts with no prepare-run
    //    scoping block and writes HostAttribution into audit.
    for (idx, (_, _, h_act, h_tok, hc, _)) in fixtures.iter().enumerate() {
        let tid = format!("native-trace-{idx}");
        let auth_trace = native_trace(&tid, "native-family", "clean native execution excerpt");
        let (st, bytes) = send_json(
            &app,
            Method::POST,
            "/v1/host/trace",
            h_tok,
            &serde_json::to_value(&auth_trace).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "native trace failed for {hc}");
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"id": tid, "stored": true})
        );
        let rows = audit_rows(&db, NS).await;
        let row = rows
            .iter()
            .rev()
            .find(|r| r["operation"] == "optimization.source.host" && r["entity"] == tid)
            .expect("missing optimization.source.host audit row");
        assert_eq!(row["actor"], "reference-host-gateway");
        assert_eq!(row["role"], "host");
        assert_eq!(row["actor_host"], *h_act);
        assert_eq!(row["actor_host_class"], *hc);
        assert_eq!(row["source_ingress"], "http");
    }

    // 2. Prepare runs with session_id (one claude-code mcp_bridge, one codex http,
    //    one claude-code without session_id, one single-identity with session_id).
    let sid_claude = "80e1389982d550e59904e270c13f226e";
    let sid_codex = "11111111222222223333333344444444";
    let sid_single = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let cfg = single_prepare_config(NS);

    let agent_claude = Context::new(NS, "agent-claude", Role::Agent).unwrap();
    let run_claude = service
        .prepare_complete_with_meta(
            &agent_claude,
            Prepare {
                request_key: "sess-prep-claude".into(),
                goal: "claude session goal".into(),
                capabilities: vec!["fs_read".into()],
            },
            &cfg,
            ServiceRunMeta {
                host_class: Some("claude-code".into()),
                ingress: Some(ServiceRunIngress::McpBridge),
                host_registration: Some(HostRegistration::Unregistered),
                session_id: Some(sid_claude.into()),
                host_model: None,
                eval_arm_sha256: None,
            },
        )
        .await
        .unwrap()
        .run;

    let run_claude_no_sid = service
        .prepare_complete_with_meta(
            &agent_claude,
            Prepare {
                request_key: "sess-prep-claude-nosid".into(),
                goal: "claude v1 goal".into(),
                capabilities: vec!["fs_read".into()],
            },
            &cfg,
            ServiceRunMeta {
                host_class: Some("claude-code".into()),
                ingress: Some(ServiceRunIngress::McpBridge),
                host_registration: Some(HostRegistration::Unregistered),
                session_id: None,
                host_model: None,
                eval_arm_sha256: None,
            },
        )
        .await
        .unwrap()
        .run;

    let agent_codex = Context::new(NS, "agent-codex", Role::Agent).unwrap();
    let run_codex = service
        .prepare_complete_with_meta(
            &agent_codex,
            Prepare {
                request_key: "sess-prep-codex".into(),
                goal: "codex session goal".into(),
                capabilities: vec!["fs_read".into()],
            },
            &cfg,
            ServiceRunMeta {
                host_class: Some("codex".into()),
                ingress: Some(ServiceRunIngress::Http),
                host_registration: Some(HostRegistration::Unregistered),
                session_id: Some(sid_codex.into()),
                host_model: None,
                eval_arm_sha256: None,
            },
        )
        .await
        .unwrap()
        .run;

    let single_agent = Context::new(NS, "single-agent", Role::Agent).unwrap();
    let run_single_with_sid = service
        .prepare_complete_with_meta(
            &single_agent,
            Prepare {
                request_key: "sess-prep-single".into(),
                goal: "single with sid goal".into(),
                capabilities: vec!["fs_read".into()],
            },
            &cfg,
            ServiceRunMeta {
                host_class: None,
                ingress: None,
                host_registration: None,
                session_id: Some(sid_single.into()),
                host_model: None,
                eval_arm_sha256: None,
            },
        )
        .await
        .unwrap()
        .run;

    // 3. Load and verify ALL 21 + 2 normative vectors in host-trace-echo-tags.json.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vec_path = manifest_dir
        .join("../../docs/phase2/norms/n4-http-routes/vectors/host-trace-echo-tags.json");
    let vec_doc: Value = serde_json::from_str(&fs::read_to_string(&vec_path).unwrap()).unwrap();
    let cases = vec_doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 21);

    let host_claude_tok = fixtures[0].3;
    let agent_claude_tok = fixtures[0].1;
    let claude_header = valid_header_line(&run_claude.id, sid_claude, "claude-code");

    for (idx, case) in cases.iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let family = case["input"]["record"]["parent_family"].as_str().unwrap();
        let excerpt = case["input"]["trace"]["excerpt"].as_str().unwrap();
        let tid = format!("vec-echo-{idx}-{name}");
        let trace = if family == "rsia-capture-sessions" {
            session_trace_with_header(&tid, &claude_header, excerpt)
        } else {
            native_trace(&tid, family, excerpt)
        };
        let before = db_counts(&db).await;
        let (st, bytes) = send_json(
            &app,
            Method::POST,
            "/v1/host/trace",
            host_claude_tok,
            &serde_json::to_value(&trace).unwrap(),
        )
        .await;
        if let Some(expected_code) = case["error_code"].as_str() {
            let expected_status = case["http_status"].as_u64().unwrap() as u16;
            assert_eq!(st.as_u16(), expected_status, "case {name}");
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["error"]["code"], expected_code, "case {name}");
            assert_eq!(db_counts(&db).await, before, "zero write on case {name}");
        } else {
            assert_eq!(st, StatusCode::OK, "allowed case {name} failed");
        }
    }

    // Order vectors (`role_before_tags`, `tags_before_existing_validate`).
    let order_cases = vec_doc["order"].as_array().unwrap();
    assert_eq!(order_cases.len(), 2);
    for (idx, case) in order_cases.iter().enumerate() {
        let name = case["name"].as_str().unwrap();
        let caller_role = case["caller_role"].as_str().unwrap();
        let excerpt = case["input"]["trace"]["excerpt"].as_str().unwrap();
        let tok = if caller_role == "agent" {
            agent_claude_tok
        } else {
            host_claude_tok
        };
        let mut trace =
            session_trace_with_header(&format!("vec-order-{idx}"), &claude_header, excerpt);
        if case.get("excerpt_matches_body").and_then(Value::as_bool) == Some(false) {
            trace.excerpt_end = trace.excerpt_start; // mismatch body slice
        }
        let before = db_counts(&db).await;
        let (st, bytes) = send_json(
            &app,
            Method::POST,
            "/v1/host/trace",
            tok,
            &serde_json::to_value(&trace).unwrap(),
        )
        .await;
        assert_eq!(
            st.as_u16(),
            case["http_status"].as_u64().unwrap() as u16,
            "order {name}"
        );
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], case["error_code"], "order {name}");
        assert_eq!(db_counts(&db).await, before, "zero write on order {name}");
    }

    // 4. Diagnosis, excerpt bounds/whitespace/NUL, and capture_source_header 400 checks.
    let before = db_counts(&db).await;
    let mut diag_trace = native_trace("diag-rejected", "native-family", "valid excerpt");
    diag_trace.trace.diagnosis = Some(SkillFailureDiagnosis {
        kind: SkillFailureKind::SkillDefect,
        skill_id: "skill-1".into(),
        bundle_digest: "a".repeat(64),
        request_digest: "b".repeat(64),
        rule_id: None,
        support: vec![],
        counterexamples: vec![],
        reason: "host should not attach diagnosis".into(),
    });
    let (st, bytes) = send_json(
        &app,
        Method::POST,
        "/v1/host/trace",
        host_claude_tok,
        &serde_json::to_value(&diag_trace).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"error": {"code": "invalid_input"}})
    );

    // Excerpt constraints: whitespace-only, \u{0085}, NUL, > 16 KiB rejected; \u{feff} accepted.
    for (idx, bad_excerpt) in [
        "   \t\n".to_string(),
        "\u{0085}".to_string(),
        "abc\0def".to_string(),
        "a".repeat(16 * 1024 + 1),
    ]
    .iter()
    .enumerate()
    {
        // Keep record.body compact so the >16 KiB excerpt case stays under the
        // 64 KiB HTTP body cap and tests the 400 request_constraints step before validate().
        let mut t = native_trace(&format!("bad-excerpt-{idx}"), "native-family", "x");
        t.trace.excerpt = bad_excerpt.clone();
        let (st, bytes) = send_json(
            &app,
            Method::POST,
            "/v1/host/trace",
            host_claude_tok,
            &serde_json::to_value(&t).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "bad_excerpt {idx}");
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["error"]["code"],
            "invalid_input"
        );
    }
    assert_eq!(db_counts(&db).await, before);

    // \u{feff} is NOT Unicode White_Space and must be accepted per schema x-cases.
    let bom_trace = native_trace("bom-accepted", "native-family", "\u{feff}");
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/host/trace",
        host_claude_tok,
        &serde_json::to_value(&bom_trace).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Capture source header 400 checks (details.field == "record.body") before validate (403).
    let before = db_counts(&db).await;
    let bad_headers = [
        "",
        "not json\n",
        claude_header.trim_end_matches('\n'),
        &format!("{claude_header}{claude_header}"),
        &format!(
            "{{\"batch\":0,\"project_scope\":\"proj:1\",\"run_id\":\"{}\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"{sid_claude}\",\"tool\":\"claude-code\"}}\n",
            run_claude.id
        ),
        &format!(
            "{{\"batch\":1,\"project_scope\":\"sess:bad\",\"run_id\":\"{}\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"{sid_claude}\",\"tool\":\"claude-code\"}}\n",
            run_claude.id
        ),
        &format!(
            "{{\"batch\":1,\"project_scope\":\"@session\",\"run_id\":\"{}\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"{sid_claude}\",\"tool\":\"claude-code\"}}\n",
            run_claude.id
        ),
        &format!(
            "{{\"batch\":1,\"project_scope\":\"proj:1\",\"run_id\":\"{}\",\"schema\":\"rsia.wrong.v1\",\"session_id\":\"{sid_claude}\",\"tool\":\"claude-code\"}}\n",
            run_claude.id
        ),
        &format!(
            "{{\"batch\":1,\"project_scope\":\"proj:1\",\"run_id\":\"{}\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"not-32-hex\",\"tool\":\"claude-code\"}}\n",
            run_claude.id
        ),
        &format!(
            "{{\"batch\":1,\"project_scope\":\"proj:1\",\"run_id\":\"{}\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"{sid_claude}\",\"tool\":\"unknown-tool\"}}\n",
            run_claude.id
        ),
        &format!(
            "{{\"batch\":1,\"extra\":1,\"project_scope\":\"proj:1\",\"run_id\":\"{}\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"{sid_claude}\",\"tool\":\"claude-code\"}}\n",
            run_claude.id
        ),
        &format!(
            "{{\"batch\":1,\"batch\":1,\"project_scope\":\"proj:1\",\"run_id\":\"{}\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"{sid_claude}\",\"tool\":\"claude-code\"}}\n",
            run_claude.id
        ),
    ];
    for (idx, hdr) in bad_headers.iter().enumerate() {
        let mut t = session_trace_with_header(&format!("bad-hdr-{idx}"), hdr, "{\"ok\":1}\n");
        // Even with invalid validate() slice, bad header must fail with 400 record.body first.
        t.excerpt_end = t.excerpt_start;
        let (st, bytes) = send_json(
            &app,
            Method::POST,
            "/v1/host/trace",
            host_claude_tok,
            &serde_json::to_value(&t).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "bad_header {idx}");
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"error": {"code": "invalid_input", "details": {"field": "record.body"}}}),
            "bad_header {idx}"
        );
    }
    assert_eq!(db_counts(&db).await, before);

    // Valid header + broken validate() slice -> 403 forbidden.
    let mut bad_slice =
        session_trace_with_header("valid-hdr-bad-slice", &claude_header, "{\"ok\":1}\n");
    bad_slice.excerpt_end = bad_slice.excerpt_start;
    let (st, bytes) = send_json(
        &app,
        Method::POST,
        "/v1/host/trace",
        host_claude_tok,
        &serde_json::to_value(&bad_slice).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"error": {"code": "forbidden"}})
    );
    assert_eq!(db_counts(&db).await, before);

    // 5. Session trace scoping (404 byte-for-byte parity & zero writes):
    //    (a) cross-host_class, (b) single-identity run (no host_class),
    //    (c) nonexistent run_id, (d) run missing session_id, (e) mismatched session_id.
    let forbidden_cases = [
        (
            "cross-class",
            valid_header_line(&run_codex.id, sid_codex, "codex"),
        ),
        (
            "single-no-host-class",
            valid_header_line(&run_single_with_sid.id, sid_single, "claude-code"),
        ),
        (
            "nonexistent-run",
            valid_header_line("run-missing-9999", sid_claude, "claude-code"),
        ),
        (
            "run-missing-sid",
            valid_header_line(&run_claude_no_sid.id, sid_claude, "claude-code"),
        ),
        (
            "wrong-sid",
            valid_header_line(&run_claude.id, sid_codex, "claude-code"),
        ),
    ];
    let mut expected_404_bytes: Option<Vec<u8>> = None;
    for (label, hdr) in &forbidden_cases {
        let t = session_trace_with_header(&format!("deny-sess-{label}"), hdr, "{\"ok\":1}\n");
        let (st, bytes) = send_json(
            &app,
            Method::POST,
            "/v1/host/trace",
            host_claude_tok,
            &serde_json::to_value(&t).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "session deny {label}");
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"error": {"code": "not_found"}})
        );
        if let Some(prev) = &expected_404_bytes {
            assert_eq!(&bytes, prev, "byte-for-byte 404 parity failed on {label}");
        } else {
            expected_404_bytes = Some(bytes);
        }
    }
    assert_eq!(db_counts(&db).await, before);

    // 6. Session trace positive: same host_class & matching session_id succeeds and records
    //    source_ingress from the source run (`mcp_bridge` for claude-code).
    let ok_session = session_trace_with_header(
        "strace-ok-claude",
        &claude_header,
        "{\"content\":\"clean\"}\n",
    );
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/host/trace",
        host_claude_tok,
        &serde_json::to_value(&ok_session).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rows = audit_rows(&db, NS).await;
    let sess_row = rows
        .iter()
        .rev()
        .find(|r| r["operation"] == "optimization.source.host" && r["entity"] == "strace-ok-claude")
        .unwrap();
    assert_eq!(sess_row["actor"], "reference-host-gateway");
    assert_eq!(sess_row["role"], "host");
    assert_eq!(sess_row["actor_host"], "host-claude");
    assert_eq!(sess_row["actor_host_class"], "claude-code");
    assert_eq!(sess_row["source_ingress"], "mcp_bridge");

    // Idempotent replay with same record.id & payload succeeds even from a different Host
    // (because replay check runs before header_run).
    let (replay_st, _) = send_json(
        &app,
        Method::POST,
        "/v1/host/trace",
        fixtures[1].3,
        &serde_json::to_value(&ok_session).unwrap(),
    )
    .await;
    assert_eq!(replay_st, StatusCode::OK);

    // 7. Single-identity mode skips host_class check on session trace (still requires session_id).
    let single_auth = AuthRegistry::from_plaintext(vec![
        (
            SINGLE_HOST_TOKEN.into(),
            AuthIdentity::new(NS, "reference-host-gateway", Role::Host).unwrap(),
        ),
        (
            ADMIN_TOKEN.into(),
            AuthIdentity::new(NS, "admin", Role::Admin).unwrap(),
        ),
    ])
    .unwrap();
    let single_state = HttpState {
        service: service.clone(),
        prepare_config: single_prepare_config(NS),
        management: ManagementDispatcher::new(
            store.clone(),
            single_auth.management_contexts().unwrap(),
        )
        .unwrap(),
        auth: single_auth,
    };
    let single_app =
        router_with_health_and_prepare_configs(single_state, HealthControl::default(), None);
    let single_hdr = valid_header_line(&run_single_with_sid.id, sid_single, "claude-code");
    let single_sess_trace =
        session_trace_with_header("strace-ok-single", &single_hdr, "{\"content\":\"ok\"}\n");
    let (st, _) = send_json(
        &single_app,
        Method::POST,
        "/v1/host/trace",
        SINGLE_HOST_TOKEN,
        &serde_json::to_value(&single_sess_trace).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rows = audit_rows(&db, NS).await;
    let single_row = rows
        .iter()
        .rev()
        .find(|r| r["operation"] == "optimization.source.host" && r["entity"] == "strace-ok-single")
        .unwrap();
    assert_eq!(single_row.as_object().unwrap().len(), 5);

    // Full audit chain verifies cleanly via both verify_audit and full walk_audit.
    store.verify_audit(&admin).await.unwrap();
    let mut session = store.session().await.unwrap();
    let facts = session
        .service_success_facts(&trusted_host, &run_claude.id)
        .await
        .unwrap();
    assert!(!facts.is_empty());
    session.commit().await.unwrap();
}

#[tokio::test]
async fn mt14_inspect_host_scoping_roles_restart_and_native_trace_collision() {
    let scratch = ScratchDir::new("mt14-inspect");
    let db = scratch.0.join("rsia.sqlite3");
    write_0600(&db, "");
    let store = Store::open(&db).await.unwrap();
    let trusted_host = Context::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let service = HostService::new(store.clone(), trusted_host.clone()).unwrap();
    register_gateway_surface(
        &admin,
        &store,
        HTTP_GATEWAY_SURFACE_ID,
        HTTP_GATEWAY_HOST_ID,
        "1.0.0",
    )
    .await;
    register_gateway_surface(
        &admin,
        &store,
        MCP_GATEWAY_SURFACE_ID,
        MCP_GATEWAY_HOST_ID,
        "1.0.0",
    )
    .await;

    // 1. Single-identity baseline run (host_class = None) + its application receipt.
    let single_agent = Context::new(NS, "single-agent", Role::Agent).unwrap();
    let single_cfg = single_prepare_config(NS);
    let single_run = service
        .prepare_complete(
            &single_agent,
            Prepare {
                request_key: "prep-inspect-single".into(),
                goal: "single baseline run".into(),
                capabilities: vec!["fs_read".into()],
            },
            &single_cfg,
        )
        .await
        .unwrap()
        .run;
    assert_eq!(single_run.host_class, None);

    let single_auth = AuthRegistry::from_plaintext(vec![
        (
            SINGLE_HOST_TOKEN.into(),
            AuthIdentity::new(NS, GATEWAY_HOST_ACTOR, Role::Host).unwrap(),
        ),
        (
            SINGLE_AGENT_TOKEN.into(),
            AuthIdentity::new(NS, "single-agent", Role::Agent).unwrap(),
        ),
        (
            ADMIN_TOKEN.into(),
            AuthIdentity::new(NS, "service-admin", Role::Admin).unwrap(),
        ),
    ])
    .unwrap();
    let single_state = HttpState {
        service: service.clone(),
        prepare_config: single_prepare_config(NS),
        management: ManagementDispatcher::new(
            store.clone(),
            single_auth.management_contexts().unwrap(),
        )
        .unwrap(),
        auth: single_auth,
    };
    let single_app =
        router_with_health_and_prepare_configs(single_state, HealthControl::default(), None);

    let (st, snap_single_bytes) = send_json(
        &single_app,
        Method::POST,
        "/v1/host/snapshot",
        SINGLE_HOST_TOKEN,
        &json!({"run_id": single_run.id}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let snap_single: Value = serde_json::from_slice(&snap_single_bytes).unwrap();
    let (st, app_single_bytes) = send_json(
        &single_app,
        Method::POST,
        "/v1/host/application",
        SINGLE_HOST_TOKEN,
        &application_body(&single_run.id, &snap_single),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let receipt_single_id = serde_json::from_slice::<Value>(&app_single_bytes).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Multi-identity setup with two distinct host_classes + Evaluator + Admin.
    let tok_agent_a = "tok-insp-agent-a-000000000000001";
    let tok_host_a = "tok-insp-host-a-0000000000000001";
    let tok_agent_b = "tok-insp-agent-b-000000000000002";
    let tok_host_b = "tok-insp-host-b-0000000000000002";
    let tok_eval = "tok-insp-evaluator-0000000000001";

    let id_file = write_identities_file(
        &scratch.0,
        "identities-inspect.json",
        &[
            (
                "agent-a",
                "agent",
                tok_agent_a,
                Some("claude-code"),
                Some("mcp_bridge"),
            ),
            ("host-a", "host", tok_host_a, Some("claude-code"), None),
            ("agent-b", "agent", tok_agent_b, Some("codex"), Some("http")),
            ("host-b", "host", tok_host_b, Some("codex"), None),
        ],
    );
    let env = ServeAuthEnv {
        identities_file: Some(OsString::from(id_file.as_os_str())),
        http_token: None,
        host_token: None,
        admin_token: Some(ADMIN_TOKEN.into()),
        admin_token_sha256: None,
        evaluator_token: Some(tok_eval.into()),
    };
    let auth = load_serve_auth_registry_with_euid(
        &env,
        NS,
        "http-agent",
        "evaluator",
        current_effective_uid().unwrap(),
    )
    .unwrap();
    let table = PrepareConfigTable::build_from_store(
        &admin,
        &store,
        "default",
        &auth.agent_host_ingress_pairs(),
    )
    .await
    .unwrap();
    let management =
        ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap()).unwrap();
    let multi_state = HttpState {
        service: service.clone(),
        prepare_config: single_prepare_config(NS),
        auth,
        management,
    };
    let app =
        router_with_health_and_prepare_configs(multi_state, HealthControl::default(), Some(table));

    // Prepare run_a (claude-code) and run_b (codex) + record their application receipts.
    let (st, bytes_a) = send_json(
        &app,
        Method::POST,
        "/v1/tools/prepare",
        tok_agent_a,
        &json!({"request_key": "prep-insp-a", "goal": "goal a", "capabilities": ["fs_read"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let run_a_id = serde_json::from_slice::<Value>(&bytes_a).unwrap()["run"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, bytes_b) = send_json(
        &app,
        Method::POST,
        "/v1/tools/prepare",
        tok_agent_b,
        &json!({"request_key": "prep-insp-b", "goal": "goal b", "capabilities": ["fs_read"]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let run_b_id = serde_json::from_slice::<Value>(&bytes_b).unwrap()["run"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, snap_a_bytes) = send_json(
        &app,
        Method::POST,
        "/v1/host/snapshot",
        tok_host_a,
        &json!({"run_id": run_a_id}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let snap_a: Value = serde_json::from_slice(&snap_a_bytes).unwrap();
    let (st, app_a_bytes) = send_json(
        &app,
        Method::POST,
        "/v1/host/application",
        tok_host_a,
        &application_body(&run_a_id, &snap_a),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let receipt_a_id = serde_json::from_slice::<Value>(&app_a_bytes).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, snap_b_bytes) = send_json(
        &app,
        Method::POST,
        "/v1/host/snapshot",
        tok_host_b,
        &json!({"run_id": run_b_id}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let snap_b: Value = serde_json::from_slice(&snap_b_bytes).unwrap();
    let (st, app_b_bytes) = send_json(
        &app,
        Method::POST,
        "/v1/host/application",
        tok_host_b,
        &application_body(&run_b_id, &snap_b),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let receipt_b_id = serde_json::from_slice::<Value>(&app_b_bytes).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Store: (i) an orphan HostApplicationRecord whose run_id does not exist,
    // (ii) a legacy Receipt without schema_version, (iii) a native trace from host-b,
    // (iv) a feedback record from agent-b, and (v) a shadow "run" object under run_b_id
    // to prove rejected service run inspect NEVER falls through to trace authority lookup.
    let receipt_orphan_id = "rcpt-orphan-missing-run";
    let receipt_legacy_id = "rcpt-legacy-no-schema";
    let native_trace_b_id = "native-trace-from-host-b";
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/v1/host/trace",
        tok_host_b,
        &serde_json::to_value(native_trace(native_trace_b_id, "fam-b", "native body b")).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, fb_b_bytes) = send_json(
        &app,
        Method::POST,
        "/v1/tools/feedback",
        tok_agent_b,
        &json!({
            "request_key": "fb-insp-b",
            "run_id": run_b_id,
            "outcome": "success",
            "details": "feedback from class b"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let feedback_b_id = serde_json::from_slice::<Value>(&fb_b_bytes).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Empirical check of cross-host_class native trace id collision (known-limits item (b)):
    // in a clean live namespace, submitting a native /v1/host/trace under another class's
    // service run_id returns 409 Conflict, whereas an unused id returns 200 OK.
    let (st_collide, body_collide) = send_json(
        &app,
        Method::POST,
        "/v1/host/trace",
        tok_host_a,
        &serde_json::to_value(native_trace(&run_b_id, "fam-a", "collision probe")).unwrap(),
    )
    .await;
    assert_eq!(
        st_collide,
        StatusCode::CONFLICT,
        "collide body={}",
        String::from_utf8_lossy(&body_collide)
    );

    let (st_unused, body_unused) = send_json(
        &app,
        Method::POST,
        "/v1/host/trace",
        tok_host_a,
        &serde_json::to_value(native_trace("native-unused-id-001", "fam-a", "unused ok")).unwrap(),
    )
    .await;
    assert_eq!(
        st_unused,
        StatusCode::OK,
        "unused body={}",
        String::from_utf8_lossy(&body_unused)
    );

    {
        let mut session = store.session().await.unwrap();
        let orphan = HostApplicationRecord {
            id: receipt_orphan_id.into(),
            schema_version: "rsia.host_application.v1".into(),
            run_id: "run-does-not-exist-001".into(),
            release_id: None,
            actual_request_digest: hash(b"orphan"),
            execution_receipt_id: None,
            receipt: None,
        };
        session
            .put(
                &trusted_host,
                "receipt",
                receipt_orphan_id,
                "host-b",
                &orphan,
            )
            .await
            .unwrap();
        let legacy = Receipt {
            id: receipt_legacy_id.into(),
            owner: "agent-b".into(),
            request: Application {
                request_key: "app-legacy-1".into(),
                run_id: run_b_id.clone(),
                candidate_id: "cand-legacy-1".into(),
                stage: ApplicationStage::Returned,
                evidence_ref: "ev-legacy-1".into(),
            },
            attested_by: "host-b".into(),
            created_at: 1_700_000_000,
        };
        session
            .put(
                &trusted_host,
                "receipt",
                receipt_legacy_id,
                "agent-b",
                &legacy,
            )
            .await
            .unwrap();
        // Plant a raw "run" entry sharing run_b_id directly in storage to ensure
        // inspect(kind="run") returns NotFound on class mismatch instead of falling
        // through to inspect_trace_authority.
        let shadow = native_trace(&run_b_id, "fam-shadow", "shadow trace");
        session
            .put(&trusted_host, "run", &run_b_id, "host-b", &shadow)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    // 3. Host-A inspecting `run`: cross-class, classless, and nonexistent all return
    //    byte-identical 404 (and cross-class does NOT fall through to the shadow "run").
    let (st_run_b, body_run_b) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "run", "id": run_b_id}),
    )
    .await;
    let (st_run_single, body_run_single) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "run", "id": single_run.id}),
    )
    .await;
    let (st_run_missing, body_run_missing) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "run", "id": "run-nonexistent-9999"}),
    )
    .await;
    assert_eq!(st_run_b, StatusCode::NOT_FOUND);
    assert_eq!(st_run_single, StatusCode::NOT_FOUND);
    assert_eq!(st_run_missing, StatusCode::NOT_FOUND);
    assert_eq!(body_run_b, body_run_missing);
    assert_eq!(body_run_single, body_run_missing);

    // Same-class run returns 200 and matches single-identity baseline byte-for-byte.
    let (st_run_a, body_run_a) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "run", "id": run_a_id}),
    )
    .await;
    assert_eq!(st_run_a, StatusCode::OK);
    let run_a_json: Value = serde_json::from_slice(&body_run_a).unwrap();
    assert_eq!(run_a_json["kind"], "run");
    assert_eq!(run_a_json["id"], run_a_id);
    assert_eq!(run_a_json["owner"], "agent-a");

    // 4. Host-A inspecting `receipt`: cross-class, classless, orphan-run, and nonexistent
    //    all return byte-identical 404.
    let (st_rcpt_b, body_rcpt_b) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "receipt", "id": receipt_b_id}),
    )
    .await;
    let (st_rcpt_single, body_rcpt_single) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "receipt", "id": receipt_single_id}),
    )
    .await;
    let (st_rcpt_orphan, body_rcpt_orphan) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "receipt", "id": receipt_orphan_id}),
    )
    .await;
    let (st_rcpt_missing, body_rcpt_missing) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "receipt", "id": "rcpt-nonexistent-9999"}),
    )
    .await;
    assert_eq!(st_rcpt_b, StatusCode::NOT_FOUND);
    assert_eq!(st_rcpt_single, StatusCode::NOT_FOUND);
    assert_eq!(st_rcpt_orphan, StatusCode::NOT_FOUND);
    assert_eq!(st_rcpt_missing, StatusCode::NOT_FOUND);
    assert_eq!(body_rcpt_b, body_rcpt_missing);
    assert_eq!(body_rcpt_single, body_rcpt_missing);
    assert_eq!(body_rcpt_orphan, body_rcpt_missing);

    // Same-class application receipt and legacy Receipt both return 200 unchanged.
    let (st_rcpt_a, body_rcpt_a) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "receipt", "id": receipt_a_id}),
    )
    .await;
    assert_eq!(st_rcpt_a, StatusCode::OK);
    let rcpt_a_json: Value = serde_json::from_slice(&body_rcpt_a).unwrap();
    assert_eq!(rcpt_a_json["id"], receipt_a_id);
    assert_eq!(rcpt_a_json["run_id"], run_a_id);

    let (st_legacy, body_legacy) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "receipt", "id": receipt_legacy_id}),
    )
    .await;
    assert_eq!(st_legacy, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body_legacy).unwrap()["id"],
        receipt_legacy_id
    );

    // 5. Native trace and non-scoped kinds remain readable by Host-A (200 OK).
    let (st_native, body_native) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "run", "id": native_trace_b_id}),
    )
    .await;
    assert_eq!(st_native, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body_native).unwrap()["authority"],
        "trusted_host"
    );

    let (st_fb, _) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "feedback", "id": feedback_b_id}),
    )
    .await;
    assert_eq!(st_fb, StatusCode::OK);

    // 6. Agent, Admin, Evaluator, and single-identity mode are byte-for-byte unchanged.
    let (st_agent_own, body_agent_own) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_agent_a,
        &json!({"kind": "run", "id": run_a_id}),
    )
    .await;
    assert_eq!(st_agent_own, StatusCode::OK);
    assert_eq!(body_agent_own, body_run_a);

    let (st_agent_other, _) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_agent_a,
        &json!({"kind": "run", "id": run_b_id}),
    )
    .await;
    assert_eq!(st_agent_other, StatusCode::NOT_FOUND);

    for (kind, id) in [
        ("run", run_a_id.as_str()),
        ("run", run_b_id.as_str()),
        ("run", single_run.id.as_str()),
        ("receipt", receipt_a_id.as_str()),
        ("receipt", receipt_b_id.as_str()),
        ("receipt", receipt_single_id.as_str()),
        ("receipt", receipt_orphan_id),
    ] {
        let (st_admin, _) = send_json(
            &app,
            Method::POST,
            "/v1/tools/inspect",
            ADMIN_TOKEN,
            &json!({"kind": kind, "id": id}),
        )
        .await;
        assert_eq!(st_admin, StatusCode::OK, "admin inspect {kind}/{id}");
    }

    let (st_eval, _) = send_json(
        &app,
        Method::POST,
        "/v1/tools/inspect",
        tok_eval,
        &json!({"kind": "run", "id": run_a_id}),
    )
    .await;
    assert_eq!(st_eval, StatusCode::FORBIDDEN);

    // Single-identity Host sees every run and receipt and matches multi-identity bytes.
    let (st_single_run_a, body_single_run_a) = send_json(
        &single_app,
        Method::POST,
        "/v1/tools/inspect",
        SINGLE_HOST_TOKEN,
        &json!({"kind": "run", "id": run_a_id}),
    )
    .await;
    assert_eq!(st_single_run_a, StatusCode::OK);
    assert_eq!(body_single_run_a, body_run_a);

    let (st_single_rcpt_a, body_single_rcpt_a) = send_json(
        &single_app,
        Method::POST,
        "/v1/tools/inspect",
        SINGLE_HOST_TOKEN,
        &json!({"kind": "receipt", "id": receipt_a_id}),
    )
    .await;
    assert_eq!(st_single_rcpt_a, StatusCode::OK);
    assert_eq!(body_single_rcpt_a, body_rcpt_a);

    for (kind, id) in [
        ("run", run_b_id.as_str()),
        ("run", single_run.id.as_str()),
        ("receipt", receipt_b_id.as_str()),
        ("receipt", receipt_single_id.as_str()),
        ("receipt", receipt_orphan_id),
    ] {
        let (st_s, _) = send_json(
            &single_app,
            Method::POST,
            "/v1/tools/inspect",
            SINGLE_HOST_TOKEN,
            &json!({"kind": kind, "id": id}),
        )
        .await;
        assert_eq!(st_s, StatusCode::OK, "single-identity inspect {kind}/{id}");
    }

    // 7. After editing identities (removing original Agent-B and reassigning Agent-A
    //    to another host_class) and restarting, inspect still judges old runs and
    //    receipts by persisted Run.host_class.
    let tok_agent_replacement = "tok-insp-agent-rep-0000000000003";
    let id_file_restarted = write_identities_file(
        &scratch.0,
        "identities-inspect-restarted.json",
        &[
            (
                "agent-replacement",
                "agent",
                tok_agent_replacement,
                Some("claude-code"),
                Some("mcp_bridge"),
            ),
            ("agent-a", "agent", tok_agent_a, Some("codex"), Some("http")),
            ("host-a", "host", tok_host_a, Some("claude-code"), None),
            ("host-b", "host", tok_host_b, Some("codex"), None),
        ],
    );
    let (restarted_app, _, _) = setup_multi_identity_router(&store, &id_file_restarted).await;

    let (st_r_a, body_r_a) = send_json(
        &restarted_app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "run", "id": run_a_id}),
    )
    .await;
    assert_eq!(st_r_a, StatusCode::OK);
    assert_eq!(body_r_a, body_run_a);

    let (st_r_rcpt_a, body_r_rcpt_a) = send_json(
        &restarted_app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "receipt", "id": receipt_a_id}),
    )
    .await;
    assert_eq!(st_r_rcpt_a, StatusCode::OK);
    assert_eq!(body_r_rcpt_a, body_rcpt_a);

    let (st_r_b, body_r_b) = send_json(
        &restarted_app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "run", "id": run_b_id}),
    )
    .await;
    assert_eq!(st_r_b, StatusCode::NOT_FOUND);
    assert_eq!(body_r_b, body_run_missing);

    let (st_r_rcpt_b, body_r_rcpt_b) = send_json(
        &restarted_app,
        Method::POST,
        "/v1/tools/inspect",
        tok_host_a,
        &json!({"kind": "receipt", "id": receipt_b_id}),
    )
    .await;
    assert_eq!(st_r_rcpt_b, StatusCode::NOT_FOUND);
    assert_eq!(body_r_rcpt_b, body_rcpt_missing);
}
