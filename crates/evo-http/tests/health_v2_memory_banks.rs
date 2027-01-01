//! End-to-end verification of `GET /v2/health`'s `memory_banks` field across
//! caller roles, namespace isolation, ascending `bank_id` ordering, 100-item
//! bound, strict schema compliance, and zero writes (plan2:AM-34, plan2:D-36).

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
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_http::{
    AuthIdentity, AuthRegistry, HealthResponseV2, HttpState, IDENTITIES_SCHEMA_V1, ServeAuthEnv,
    current_effective_uid, load_serve_auth_registry_with_euid, router, typed_route_tool_source,
};
use evo_storage::memory::banks::{
    ArchiveBankRequest, CreateBankRequest, DataUse, InstanceKind, MemoryBankState,
    MemoryBankSummary,
};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use sqlx::Connection;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::Path;
use tower::ServiceExt;

const NS_A: &str = "health-banks-a";
const NS_B: &str = "health-banks-b";
const AGENT_A_TOKEN: &str = "health-banks-agent-a-0123456789";
const HOST_A_TOKEN: &str = "health-banks-host-a-0123456789";
const ADMIN_A_TOKEN: &str = "health-banks-admin-a-0123456789";
const EVAL_A_TOKEN: &str = "health-banks-eval-a-0123456789";
const OBSERVER_A_TOKEN: &str = "health-banks-observer-a-0123456789";
const WORKER_A_TOKEN: &str = "health-banks-worker-a-0123456789";
const AGENT_B_TOKEN: &str = "health-banks-agent-b-0123456789";

async fn build_fixture(
    auth: AuthRegistry,
) -> (tempfile::TempDir, std::path::PathBuf, Store, axum::Router) {
    let dir = tempfile::Builder::new()
        .permissions(<std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db_path = dir
        .path()
        .canonicalize()
        .unwrap()
        .join("health-banks.sqlite3");
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db_path)
            .unwrap();
    }
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new(NS_A, "admin", Role::Admin).unwrap();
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
    let prepare_config = CompleteHostPrepareConfig::from_producer(
        &HostPrepareConfig {
            profile_id: "default".into(),
            system_snapshot: SystemSnapshot {
                schema_version: "rsia.system_snapshot.v2".into(),
                profile_id: "default".into(),
                host_id: "reference-host".into(),
                host_version: "1.0.0".into(),
                model_id: "disabled".into(),
                tools: vec![],
                mandatory_context_digest: hash(b"health-banks-context"),
            },
            host_surface_id: "reference-surface".into(),
            host_capabilities: HostCapabilities {
                available: BTreeSet::from(["fs_read".to_string()]),
                granted: BTreeSet::from(["fs_read".to_string()]),
            },
            evolution_enabled: false,
            capability_level: CapabilityLevel::ToolOnly,
        },
        typed_route_tool_source().unwrap(),
    )
    .unwrap();
    let host = Context::new(NS_A, "gateway-host", Role::Host).unwrap();
    let service = HostService::new(store.clone(), host).unwrap();
    let management =
        ManagementDispatcher::new(store.clone(), auth.management_contexts().unwrap()).unwrap();
    let app = router(HttpState {
        service,
        prepare_config,
        auth,
        management,
    });
    (dir, db_path, store, app)
}

async fn get_health(app: &axum::Router, uri: &str, token: &str) -> (StatusCode, Value, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    (status, json, bytes)
}

async fn db_invariants(
    db_path: &Path,
) -> (i64, i64, Vec<(String, String, String, String, String)>) {
    let mut conn = sqlx::SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let object_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM objects")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let bank_rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT namespace, bank_id, repo_id, bank_epoch_id, state
         FROM memory_banks
         ORDER BY namespace, bank_id",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    (audit_count, object_count, bank_rows)
}

async fn data_version(watcher: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(watcher)
        .await
        .unwrap()
}

async fn insert_raw_bank(
    db_path: &Path,
    bank_id: &str,
    namespace: &str,
    repo_id: &str,
    bank_label: &str,
    bank_epoch_id: &str,
    state: &str,
) {
    let mut conn = sqlx::SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,state,created_at_ms,updated_at_ms)
         VALUES(?,?,?,?,'development',?,?,1000,1000)",
    )
    .bind(bank_id)
    .bind(namespace)
    .bind(repo_id)
    .bind(bank_label)
    .bind(bank_epoch_id)
    .bind(state)
    .execute(&mut conn)
    .await
    .unwrap();
}

#[tokio::test]
async fn v2_health_memory_banks_enforces_roles_namespace_sort_cap_strict_schema_and_zero_writes() {
    let auth = AuthRegistry::from_plaintext(vec![
        (
            AGENT_A_TOKEN.into(),
            AuthIdentity::new(NS_A, "agent-a", Role::Agent).unwrap(),
        ),
        (
            HOST_A_TOKEN.into(),
            AuthIdentity::new(NS_A, "host-a", Role::Host).unwrap(),
        ),
        (
            ADMIN_A_TOKEN.into(),
            AuthIdentity::new(NS_A, "admin-a", Role::Admin).unwrap(),
        ),
        (
            EVAL_A_TOKEN.into(),
            AuthIdentity::new(NS_A, "eval-a", Role::Evaluator).unwrap(),
        ),
        (
            OBSERVER_A_TOKEN.into(),
            AuthIdentity::observer(NS_A, "observer-a").unwrap(),
        ),
        (
            WORKER_A_TOKEN.into(),
            AuthIdentity::new(NS_A, "worker-a", Role::Worker).unwrap(),
        ),
        (
            AGENT_B_TOKEN.into(),
            AuthIdentity::new(NS_B, "agent-b", Role::Agent).unwrap(),
        ),
    ])
    .unwrap();
    let (_dir, db_path, store, app) = build_fixture(auth).await;

    // 1. Empty namespace: Agent and Host receive `[]`, Admin/Evaluator/Observer receive `null`,
    //    Worker receives 403, and `/v1/health` preserves its exact 8 keys.
    for token in [AGENT_A_TOKEN, HOST_A_TOKEN] {
        let (status, val, bytes) = get_health(&app, "/v2/health", token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(val["memory_banks"], json!([]));
        let parsed: HealthResponseV2 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.memory_banks, Some(vec![]));

        let (v1_status, v1_val, _) = get_health(&app, "/v1/health", token).await;
        assert_eq!(v1_status, StatusCode::OK);
        assert_eq!(v1_val.as_object().unwrap().len(), 8);
        assert!(!v1_val.as_object().unwrap().contains_key("memory_banks"));
    }
    for token in [ADMIN_A_TOKEN, EVAL_A_TOKEN, OBSERVER_A_TOKEN] {
        let (status, val, bytes) = get_health(&app, "/v2/health", token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(val["memory_banks"], Value::Null);
        let parsed: HealthResponseV2 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.memory_banks, None);
    }
    let (worker_status, worker_val, _) = get_health(&app, "/v2/health", WORKER_A_TOKEN).await;
    assert_eq!(worker_status, StatusCode::FORBIDDEN);
    assert_eq!(worker_val["error"]["code"], json!("forbidden"));

    // 2. Populate NS_A with active & archived banks (including out-of-order bank_ids)
    //    and NS_B with a foreign bank carrying distinctive sentinel markers.
    let admin_a = Context::new(NS_A, "admin-a", Role::Admin).unwrap();
    let admin_b = Context::new(NS_B, "admin-b", Role::Admin).unwrap();
    let (created_active, created_archived) = {
        let mut s = store.session().await.unwrap();
        let b1 = s
            .create_memory_bank(
                &admin_a,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "mk-a-active".into(),
                    repo_id: "repo-active".into(),
                    bank_label: "main".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        let b2 = s
            .create_memory_bank(
                &admin_a,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "mk-a-archived".into(),
                    repo_id: "repo-archived".into(),
                    bank_label: "old".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        s.archive_memory_bank(
            &admin_a,
            &ArchiveBankRequest {
                request_key: "arc-a-2".into(),
                bank_id: b2.bank_id.clone(),
            },
        )
        .await
        .unwrap();
        s.create_memory_bank(
            &admin_b,
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "mk-b-foreign".into(),
                repo_id: "foreign-ns-b-repo-sentinel".into(),
                bank_label: "foreign-ns-b-label-sentinel".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        (b1, b2)
    };
    insert_raw_bank(
        &db_path,
        "bank_000_early",
        NS_A,
        "repo-early",
        "early",
        "epoch_early",
        "active",
    )
    .await;
    insert_raw_bank(
        &db_path,
        "bank_zzz_late",
        NS_A,
        "repo-late",
        "late",
        "epoch_late",
        "archived",
    )
    .await;

    let mut expected_a = vec![
        MemoryBankSummary {
            bank_id: "bank_000_early".into(),
            repo_id: "repo-early".into(),
            bank_label: "early".into(),
            bank_epoch_id: "epoch_early".into(),
            state: MemoryBankState::Active,
        },
        MemoryBankSummary {
            bank_id: created_active.bank_id.clone(),
            repo_id: "repo-active".into(),
            bank_label: "main".into(),
            bank_epoch_id: created_active.bank_epoch_id.clone(),
            state: MemoryBankState::Active,
        },
        MemoryBankSummary {
            bank_id: created_archived.bank_id.clone(),
            repo_id: "repo-archived".into(),
            bank_label: "old".into(),
            bank_epoch_id: created_archived.bank_epoch_id.clone(),
            state: MemoryBankState::Archived,
        },
        MemoryBankSummary {
            bank_id: "bank_zzz_late".into(),
            repo_id: "repo-late".into(),
            bank_label: "late".into(),
            bank_epoch_id: "epoch_late".into(),
            state: MemoryBankState::Archived,
        },
    ];
    expected_a.sort_by(|a, b| a.bank_id.cmp(&b.bank_id));

    let mut watcher = sqlx::SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let ver_before = data_version(&mut watcher).await;
    let inv_before = db_invariants(&db_path).await;

    for token in [AGENT_A_TOKEN, HOST_A_TOKEN] {
        let (status, val, bytes) = get_health(&app, "/v2/health", token).await;
        assert_eq!(status, StatusCode::OK);
        let raw_text = String::from_utf8(bytes.clone()).unwrap();
        assert!(
            !raw_text.contains("foreign-ns-b-repo-sentinel")
                && !raw_text.contains("foreign-ns-b-label-sentinel"),
            "foreign namespace bank leaked into /v2/health response"
        );
        let arr = val["memory_banks"].as_array().unwrap();
        assert_eq!(arr.len(), 4);
        for item in arr {
            let obj = item.as_object().unwrap();
            assert_eq!(
                obj.len(),
                5,
                "each memory_banks entry must have exactly 5 fields"
            );
        }
        // Literal wire names and state values: the typed comparison below would
        // follow a renamed field or state on both sides.
        assert_eq!(
            arr[0],
            json!({
                "bank_id": "bank_000_early",
                "repo_id": "repo-early",
                "bank_label": "early",
                "bank_epoch_id": "epoch_early",
                "state": "active"
            })
        );
        assert_eq!(
            arr[3],
            json!({
                "bank_id": "bank_zzz_late",
                "repo_id": "repo-late",
                "bank_label": "late",
                "bank_epoch_id": "epoch_late",
                "state": "archived"
            })
        );
        let parsed: HealthResponseV2 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.memory_banks.as_ref(), Some(&expected_a));

        // Strict deserialization rejects unknown keys inside memory_banks items and invalid state.
        let mut bad_extra = val.clone();
        bad_extra["memory_banks"][0]["extra"] = json!(true);
        assert!(serde_json::from_value::<HealthResponseV2>(bad_extra).is_err());
        let mut bad_state = val;
        bad_state["memory_banks"][0]["state"] = json!("deleted");
        assert!(serde_json::from_value::<HealthResponseV2>(bad_state).is_err());
    }
    for token in [ADMIN_A_TOKEN, EVAL_A_TOKEN, OBSERVER_A_TOKEN] {
        let (status, val, bytes) = get_health(&app, "/v2/health", token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(val["memory_banks"], Value::Null);
        let parsed: HealthResponseV2 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.memory_banks, None);
    }

    // NS_B Agent sees only its own 1 bank, zero NS_A banks.
    let (status_b, _, bytes_b) = get_health(&app, "/v2/health", AGENT_B_TOKEN).await;
    assert_eq!(status_b, StatusCode::OK);
    let parsed_b: HealthResponseV2 = serde_json::from_slice(&bytes_b).unwrap();
    let banks_b = parsed_b.memory_banks.unwrap();
    assert_eq!(banks_b.len(), 1);
    assert_eq!(banks_b[0].repo_id, "foreign-ns-b-repo-sentinel");
    assert_eq!(banks_b[0].bank_label, "foreign-ns-b-label-sentinel");

    assert_eq!(data_version(&mut watcher).await, ver_before, "zero writes");
    assert_eq!(db_invariants(&db_path).await, inv_before, "zero writes");

    // 3. Cap at <= 100 items sorted ascending by bank_id when > 100 rows exist in NS_A.
    for i in (0..105).rev() {
        insert_raw_bank(
            &db_path,
            &format!("bank_cap_{i:03}"),
            NS_A,
            &format!("repo-cap-{i:03}"),
            "cap",
            &format!("epoch_cap_{i:03}"),
            if i % 2 == 0 { "active" } else { "archived" },
        )
        .await;
    }
    for token in [AGENT_A_TOKEN, HOST_A_TOKEN] {
        let (status, _, bytes) = get_health(&app, "/v2/health", token).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: HealthResponseV2 = serde_json::from_slice(&bytes).unwrap();
        let banks = parsed.memory_banks.unwrap();
        assert_eq!(banks.len(), 100);
        for pair in banks.windows(2) {
            assert!(
                pair[0].bank_id < pair[1].bank_id,
                "memory_banks must be strictly ascending: {} vs {}",
                pair[0].bank_id,
                pair[1].bank_id
            );
        }
        assert_eq!(banks[0].bank_id, "bank_000_early");
    }

    // 4. A held write lock does not delay the listing: it is a plain read.
    let mut writer = sqlx::SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut writer)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let (status, val, _) = get_health(&app, "/v2/health", AGENT_A_TOKEN).await;
    let waited = started.elapsed();
    sqlx::query("ROLLBACK").execute(&mut writer).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(val["memory_banks"].as_array().unwrap().len(), 100);
    assert!(waited < std::time::Duration::from_secs(2), "{waited:?}");
    drop(writer);

    // 5. An unreadable row is an error, never an empty or shorter listing. The
    // table refuses such a state, so the check is off on this connection only.
    let mut damage = sqlx::SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query("PRAGMA ignore_check_constraints=ON")
        .execute(&mut damage)
        .await
        .unwrap();
    sqlx::query("UPDATE memory_banks SET state='unheard_of' WHERE bank_id='bank_000_early'")
        .execute(&mut damage)
        .await
        .unwrap();
    drop(damage);
    for token in [AGENT_A_TOKEN, HOST_A_TOKEN] {
        let (status, val, _) = get_health(&app, "/v2/health", token).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(val.get("memory_banks").is_none());
    }

    drop(watcher);
    store.close().await;
}

#[tokio::test]
async fn v2_health_memory_banks_works_in_multi_identity_mode_for_agent_host_and_observer() {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let cred_dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let write_0600 = |name: &str, contents: &str| {
        let p = cred_dir.path().canonicalize().unwrap().join(name);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .unwrap();
        std::io::Write::write_all(&mut f, contents.as_bytes()).unwrap();
        p
    };

    let agent_tok = "multi-id-agent-token-0123456789abcdef";
    let host_tok = "multi-id-host-token-0123456789abcdef0";
    let observer_tok = "multi-id-observer-token-0123456789abc";
    let admin_tok = "multi-id-admin-token-0123456789abcdef";
    let eval_tok = "multi-id-eval-token-0123456789abcdef0";

    let agent_file = write_0600("agent.tok", agent_tok);
    let host_file = write_0600("host.tok", host_tok);
    let obs_file = write_0600("obs.tok", observer_tok);
    let id_doc = json!({
        "schema": IDENTITIES_SCHEMA_V1,
        "namespace": NS_A,
        "identities": [
            {
                "role": "agent",
                "actor": "claude-code",
                "token_file": agent_file.to_str().unwrap(),
                "host_class": "claude-code",
                "ingress": "mcp_bridge"
            },
            {
                "role": "host",
                "actor": "claude-code-host",
                "token_file": host_file.to_str().unwrap(),
                "host_class": "claude-code"
            },
            {
                "role": "observer",
                "actor": "hub",
                "token_file": obs_file.to_str().unwrap()
            }
        ]
    })
    .to_string();
    let id_path = write_0600("identities.json", &id_doc);
    let env = ServeAuthEnv {
        identities_file: Some(id_path.as_os_str().to_owned()),
        admin_token_sha256: Some(OsString::from(hash(admin_tok.as_bytes()))),
        evaluator_token: Some(OsString::from(eval_tok)),
        ..ServeAuthEnv::default()
    };
    let auth = load_serve_auth_registry_with_euid(
        &env,
        NS_A,
        "http-agent",
        "service-evaluator",
        current_effective_uid().unwrap(),
    )
    .expect("load multi-identity auth registry");
    let (_dir, db_path, store, app) = build_fixture(auth).await;

    insert_raw_bank(
        &db_path,
        "bank_multi_1",
        NS_A,
        "repo-multi",
        "default",
        "epoch_multi_1",
        "active",
    )
    .await;

    for token in [agent_tok, host_tok] {
        let (status, _, bytes) = get_health(&app, "/v2/health", token).await;
        assert_eq!(status, StatusCode::OK);
        let parsed: HealthResponseV2 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            parsed.memory_banks,
            Some(vec![MemoryBankSummary {
                bank_id: "bank_multi_1".into(),
                repo_id: "repo-multi".into(),
                bank_label: "default".into(),
                bank_epoch_id: "epoch_multi_1".into(),
                state: MemoryBankState::Active,
            }])
        );
    }
    for token in [observer_tok, admin_tok, eval_tok] {
        let (status, val, bytes) = get_health(&app, "/v2/health", token).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(val["memory_banks"], Value::Null);
        let parsed: HealthResponseV2 = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.memory_banks, None);
    }

    store.close().await;
}
