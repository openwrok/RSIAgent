//! Capacity and runtime integration tests for delivery surface records and
//! per-pointer selections (plan2:AM-07, plan2:MT-10).

use evo_core::capacity::{
    MAX_DELIVERY_SURFACE_RECORDS, MAX_DELIVERY_SURFACE_SELECTIONS_PER_POINTER,
};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot, TOOL_SOURCE_SCHEMA,
    ToolSourceV1,
};
use evo_core::prepare_contract::{CompleteHostPrepareConfig, HostPrepareConfig};
use evo_core::{Context, Role, hash};
use evo_engine::delivery_surface::{
    DELIVERY_SURFACE_CAPACITY_EXCEEDED_CLASS, DELIVERY_SURFACE_SCHEMA,
    DELIVERY_SURFACE_SELECTION_SCHEMA, delivery_surface_record_id, delivery_surface_selection_id,
    load_selected_delivery_surface_digest_in_session, sync_delivery_surfaces_for_configs,
};
use evo_engine::hosts::register_reviewed_host_surface_json;
use evo_engine::release_store::HostSurfaceRecordV2;
use evo_storage::Store;
use serde_json::{Value, json};
use std::collections::BTreeSet;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const NS: &str = "delivery-cap-ns";
const ADMIN_ACTOR: &str = "admin-cap";
const BASE_PROFILE: &str = "default";

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ctx(role: Role, actor: &str) -> Context {
    Context::new(NS, actor, role).unwrap()
}

fn rsia_bin() -> PathBuf {
    if let Some(exe) = std::env::var_os("CARGO_BIN_EXE_rsia") {
        let p = PathBuf::from(exe);
        if p.is_file() {
            return p;
        }
    }
    if let Ok(current) = std::env::current_exe()
        && let Some(profile_dir) = current.parent().and_then(|p| p.parent())
    {
        let sibling = profile_dir.join(format!("rsia{}", std::env::consts::EXE_SUFFIX));
        if sibling.is_file() {
            return sibling;
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target_dir = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) if !dir.is_empty() => {
            let p = PathBuf::from(dir);
            if p.is_relative() {
                manifest_dir.join("../..").join(p)
            } else {
                p
            }
        }
        _ => manifest_dir.join("../../target"),
    };
    let bin = target_dir
        .join("debug")
        .join(format!("rsia{}", std::env::consts::EXE_SUFFIX));
    assert!(
        bin.is_file(),
        "rsia binary missing at {}; set CARGO_BIN_EXE_rsia or run `cargo build --locked -p rsia --bin rsia` first",
        bin.display()
    );
    bin
}

fn free_bind_addr() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn spawn_serve(
    db_path: &Path,
    bind: &str,
    identities_file: &Path,
    admin_tok: &str,
    eval_tok: &str,
    stderr_path: &Path,
) -> ChildGuard {
    let mut cmd = Command::new(rsia_bin());
    cmd.args([
        "serve",
        "--bind",
        bind,
        "--data",
        db_path.to_str().unwrap(),
        "--namespace",
        NS,
        "--evaluator-actor",
        "grader-cap",
    ])
    .env_clear()
    .env("PATH", std::env::var("PATH").unwrap_or_default())
    .env("RSIA_AGENT_IDENTITIES_FILE", identities_file)
    .env("RSIA_ADMIN_TOKEN", admin_tok)
    .env("RSIA_EVALUATOR_TOKEN", eval_tok)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::from(std::fs::File::create(stderr_path).unwrap()));
    ChildGuard(cmd.spawn().expect("spawn rsia serve"))
}

async fn wait_healthz(client: &reqwest::Client, bind: &str, stderr_path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(resp) = client.get(format!("http://{bind}/healthz")).send().await
            && resp.status().is_success()
        {
            return;
        }
        if Instant::now() >= deadline {
            let stderr = std::fs::read_to_string(stderr_path).unwrap_or_default();
            panic!("rsia serve at {bind} failed to start; stderr:\n{stderr}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn register_surface(
    admin: &Context,
    store: &Store,
    id: &str,
    host: &str,
    host_version: &str,
    default_value: &str,
) -> HostSurfaceRecordV2 {
    let original = json!({
        "schema_version": "rsia.host_reviewed_declarations.v1",
        "host": host,
        "host_version": host_version,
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
    .unwrap()
}

fn make_prepare_config(
    profile_id: &str,
    surface: &HostSurfaceRecordV2,
) -> CompleteHostPrepareConfig {
    let fs_read = BTreeSet::from(["fs_read".to_string()]);
    let legacy = HostPrepareConfig {
        profile_id: profile_id.into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: profile_id.into(),
            host_id: surface.manifest.host.clone(),
            host_version: surface.manifest.host_version.clone(),
            model_id: "disabled".into(),
            tools: vec![],
            mandatory_context_digest: hash(b"cap-mandatory"),
        },
        host_surface_id: surface.id.clone(),
        host_capabilities: HostCapabilities {
            available: fs_read.clone(),
            granted: fs_read,
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let paths = [
        "/v1/tools/prepare",
        "/v1/tools/feedback",
        "/v1/tools/propose",
        "/v1/tools/inspect",
    ];
    let tool_source = ToolSourceV1 {
        schema_version: TOOL_SOURCE_SCHEMA.into(),
        domain: "http_protocol".into(),
        producer_id: "evo-http.typed_routes".into(),
        producer_version: "rsia.http_typed_routes.v1".into(),
        definitions: evo_core::contract::MODEL_TOOLS
            .into_iter()
            .zip(paths)
            .map(|(name, path)| {
                json!({
                    "name": name,
                    "path": path,
                    "method": "POST",
                    "input_schema": {"type": "object"}
                })
            })
            .collect(),
    };
    CompleteHostPrepareConfig::from_producer(&legacy, tool_source).unwrap()
}

/// Inserts `count` placeholder `rsia.delivery_surface.v1` rows into SQLite in a
/// single transaction so real `MAX_DELIVERY_SURFACE_RECORDS` (10,000) boundary
/// tests complete in well under one second.
fn bulk_seed_delivery_surface_placeholders(db_path: &Path, count: u64) {
    let script = r#"
import json, sqlite3, sys
db_path = sys.argv[1]
ns = sys.argv[2]
count = int(sys.argv[3])
schema = sys.argv[4]
con = sqlite3.connect(db_path)
rows = []
for i in range(count):
    rec_id = f"delivery-surface-seed-{i:08d}"
    body = json.dumps({"schema_version": schema, "id": rec_id, "namespace": ns})
    rows.append((ns, "artifact", rec_id, "admin-cap", body))
con.executemany(
    "INSERT INTO objects(namespace, kind, id, owner, body) VALUES (?, ?, ?, ?, ?)",
    rows,
)
con.commit()
con.close()
"#;
    let out = Command::new("python3")
        .args([
            "-c",
            script,
            db_path.to_str().unwrap(),
            NS,
            &count.to_string(),
            DELIVERY_SURFACE_SCHEMA,
        ])
        .output()
        .expect("run python3 sqlite3 bulk seeder");
    assert!(
        out.status.success(),
        "bulk seed failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn count_selection_rows_for_profile(db_path: &Path, profile_id: &str) -> u64 {
    let script = r#"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
n = con.execute(
    "SELECT COUNT(*) FROM objects WHERE kind='artifact' AND json_valid(body) "
    "AND json_extract(body, '$.schema_version') = ? "
    "AND json_extract(body, '$.profile_id') = ?",
    (sys.argv[2], sys.argv[3]),
).fetchone()[0]
con.close()
print(n)
"#;
    let out = Command::new("python3")
        .args([
            "-c",
            script,
            db_path.to_str().unwrap(),
            DELIVERY_SURFACE_SELECTION_SCHEMA,
            profile_id,
        ])
        .output()
        .expect("run python3 sqlite3 selection counter");
    assert!(
        out.status.success(),
        "selection count failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .unwrap()
}

#[tokio::test]
async fn delivery_surface_records_is_accepted_just_below_the_limit() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("cap-below.sqlite3");
    let store = Store::open(&db).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN_ACTOR);
    let surface = register_surface(
        &admin,
        &store,
        "hc-below-1",
        "hc-below",
        "1.0.0",
        "disabled",
    )
    .await;
    let cfg = make_prepare_config("default:hc-below:http", &surface);
    store.close().await;

    // Fill to MAX_DELIVERY_SURFACE_RECORDS - 1 (9,999).
    bulk_seed_delivery_surface_placeholders(&db, MAX_DELIVERY_SURFACE_RECORDS - 1);

    let store = Store::open(&db).await.unwrap();
    let outcome = sync_delivery_surfaces_for_configs(&admin, &store, std::slice::from_ref(&cfg))
        .await
        .unwrap();
    assert_eq!(outcome.records_written, 1);
    assert_eq!(outcome.selections_written, 1);
    assert!(outcome.capacity_exceeded_profiles.is_empty());

    let mut s = store.session().await.unwrap();
    let total = s
        .count_delivery_surface_records_instance(&admin)
        .await
        .unwrap();
    assert_eq!(total, MAX_DELIVERY_SURFACE_RECORDS);
    let selected =
        load_selected_delivery_surface_digest_in_session(&mut s, &admin, "default:hc-below:http")
            .await
            .unwrap();
    assert_eq!(
        selected.as_deref(),
        Some(outcome.current_digests["default:hc-below:http"].as_str())
    );
    s.commit().await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn delivery_surface_records_is_refused_at_the_limit() {
    let dir = TempDir::new().unwrap();
    let root_dir = std::fs::canonicalize(dir.path()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let data_dir = root_dir.join("data");
    std::fs::create_dir(&data_dir).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let admin_tok = "cap-admin-http-token-01234567890";
    let eval_tok = "cap-eval-http-token-012345678901";
    let agent_a_tok = "cap-agent-a-token-01234567890123";
    let agent_b_tok = "cap-agent-b-token-01234567890124";
    let write_secret = |name: &str, body: &str| -> PathBuf {
        let p = root_dir.join(name);
        std::fs::write(&p, body).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    };
    let agent_a_f = write_secret("tok-agent-a", &format!("{agent_a_tok}\n"));
    let agent_b_f = write_secret("tok-agent-b", &format!("{agent_b_tok}\n"));
    let identities_path = write_secret(
        "identities.json",
        &serde_json::to_string(&json!({
            "schema": "rsia.identities.v1",
            "namespace": NS,
            "identities": [
                {"actor": "agent-a", "role": "agent", "host_class": "hc-a", "ingress": "http", "token_file": agent_a_f.to_str().unwrap()},
                {"actor": "agent-b", "role": "agent", "host_class": "hc-b", "ingress": "http", "token_file": agent_b_f.to_str().unwrap()}
            ]
        }))
        .unwrap(),
    );

    let admin = ctx(Role::Admin, ADMIN_ACTOR);
    let profile_a = format!("{BASE_PROFILE}:hc-a:http");
    let profile_b = format!("{BASE_PROFILE}:hc-b:http");

    // Pre-register initial hc-a & hc-b surfaces and let real `rsia serve` write their initial
    // delivery surface records (2 rows total).
    {
        let store = Store::open(&db_path).await.unwrap();
        register_surface(&admin, &store, "hc-a-cap-v1", "hc-a", "1.0.0", "disabled").await;
        register_surface(&admin, &store, "hc-b-cap-v1", "hc-b", "1.0.0", "disabled").await;
        store.close().await;
    }

    let client = reqwest::Client::new();
    let bind1 = free_bind_addr();
    let stderr1 = root_dir.join("serve1.stderr");
    {
        let _serve = spawn_serve(
            &db_path,
            &bind1,
            &identities_path,
            admin_tok,
            eval_tok,
            &stderr1,
        );
        wait_healthz(&client, &bind1, &stderr1).await;
    }

    let (digest_a_v1, digest_b_v1, existing_count) = {
        let store = Store::open(&db_path).await.unwrap();
        let mut s = store.session().await.unwrap();
        let da = load_selected_delivery_surface_digest_in_session(&mut s, &admin, &profile_a)
            .await
            .unwrap()
            .expect("initial hc-a delivery selection");
        let db_sel = load_selected_delivery_surface_digest_in_session(&mut s, &admin, &profile_b)
            .await
            .unwrap()
            .expect("initial hc-b delivery selection");
        let n = s
            .count_delivery_surface_records_instance(&admin)
            .await
            .unwrap();
        s.commit().await.unwrap();
        store.close().await;
        (da, db_sel, n)
    };
    assert_eq!(existing_count, 2);

    // Fill the remaining slots up to MAX_DELIVERY_SURFACE_RECORDS (10,000), then change hc-a's
    // host surface so hc-a requires a new record while hc-b still matches its existing record.
    bulk_seed_delivery_surface_placeholders(
        &db_path,
        MAX_DELIVERY_SURFACE_RECORDS - existing_count,
    );
    let surface_a_v2 = {
        let store = Store::open(&db_path).await.unwrap();
        let s2 = register_surface(&admin, &store, "hc-a-cap-v2", "hc-a", "1.0.0", "changed").await;
        store.close().await;
        s2
    };

    // Restart real `rsia serve` at the 10,000 ceiling: startup MUST succeed, emit
    // `delivery_surface_capacity_exceeded`, leave count at 10,000, leave hc-a's selection at v1,
    // and keep hc-b (existing record) unaffected.
    let bind2 = free_bind_addr();
    let stderr2 = root_dir.join("serve2.stderr");
    {
        let _serve = spawn_serve(
            &db_path,
            &bind2,
            &identities_path,
            admin_tok,
            eval_tok,
            &stderr2,
        );
        wait_healthz(&client, &bind2, &stderr2).await;

        let prep_b = client
            .post(format!("http://{bind2}/v1/tools/prepare"))
            .bearer_auth(agent_b_tok)
            .json(&json!({
                "request_key": "cap-hcb-prep-1",
                "goal": "hc-b works at delivery surface cap",
                "capabilities": ["fs_read"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            prep_b.status().as_u16(),
            200,
            "hc-b whose content already has a record must be unaffected at cap"
        );

        // Real HTTP POST /v1/manage/host_surface.register at the 10,000 cap must still
        // succeed (job reaches `succeeded`), write 0 new delivery_surface records, keep
        // delivery-current-<base>:hc-a:http at v1, and emit `delivery_surface_capacity_exceeded`.
        let hsr_original = json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": "hc-a",
            "host_version": "1.0.0",
            "declarations": [{
                "name": "model",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "value", "value": "changed-via-http-at-cap"}
            }]
        });
        let hsr_resp = client
            .post(format!("http://{bind2}/v1/manage/host_surface.register"))
            .bearer_auth(admin_tok)
            .json(&json!({
                "schema": "rsia.host_surface_register.v1",
                "request_key": "cap-http-hsr-hca-v3",
                "surface_id": "hc-a-cap-v3",
                "source": ReviewedHostSourceEnvelopeV1 {
                    schema_version: "rsia.host_source_envelope.v1".into(),
                    source_kind: "reviewed_fixture".into(),
                    source_schema: "rsia.host_reviewed_declarations.v1".into(),
                    extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
                    original_utf8: serde_json::to_string(&hsr_original).unwrap(),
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
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            hsr_resp.status().as_u16(),
            200,
            "POST /v1/manage/host_surface.register must succeed at 10,000 delivery surface cap"
        );
        let hsr_body: Value = hsr_resp.json().await.unwrap();
        let hsr_job_id = hsr_body["id"].as_str().unwrap().to_string();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = client
                .get(format!("http://{bind2}/v1/manage/jobs/{hsr_job_id}"))
                .bearer_auth(admin_tok)
                .send()
                .await
                .unwrap();
            assert_eq!(st.status().as_u16(), 200);
            let st_body: Value = st.json().await.unwrap();
            if st_body["state"].as_str() == Some("succeeded") {
                break;
            }
            assert_ne!(
                st_body["state"].as_str(),
                Some("failed"),
                "host_surface.register job failed at cap: {st_body}"
            );
            assert!(
                Instant::now() < deadline,
                "timed out waiting for host_surface.register job: {st_body}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    let stderr2_text = std::fs::read_to_string(&stderr2).unwrap();
    assert!(
        stderr2_text.contains(DELIVERY_SURFACE_CAPACITY_EXCEEDED_CLASS),
        "serve stderr must contain {DELIVERY_SURFACE_CAPACITY_EXCEEDED_CLASS}; got:\n{stderr2_text}"
    );

    // Verify record count stayed at 10,000, hc-a selection stayed at v1, hc-b selection stayed at v1,
    // and subsequent sync (as triggered by host_surface.register) also succeeds with 0 new records.
    let store = Store::open(&db_path).await.unwrap();
    let cfg_a_v2 = make_prepare_config(&profile_a, &surface_a_v2);
    let sync_again =
        sync_delivery_surfaces_for_configs(&admin, &store, std::slice::from_ref(&cfg_a_v2))
            .await
            .unwrap();
    assert_eq!(sync_again.records_written, 0);
    assert_eq!(sync_again.selections_written, 0);
    assert_eq!(
        sync_again.capacity_exceeded_profiles,
        vec![profile_a.clone()]
    );

    let mut s = store.session().await.unwrap();
    assert_eq!(
        s.count_delivery_surface_records_instance(&admin)
            .await
            .unwrap(),
        MAX_DELIVERY_SURFACE_RECORDS
    );
    assert_eq!(
        load_selected_delivery_surface_digest_in_session(&mut s, &admin, &profile_a)
            .await
            .unwrap()
            .as_deref(),
        Some(digest_a_v1.as_str()),
        "delivery-current for hc-a must remain unchanged when cap prevents new record write"
    );
    assert_eq!(
        load_selected_delivery_surface_digest_in_session(&mut s, &admin, &profile_b)
            .await
            .unwrap()
            .as_deref(),
        Some(digest_b_v1.as_str()),
        "delivery-current for hc-b must remain intact"
    );
    s.commit().await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn delivery_surface_selections_is_accepted_just_below_the_limit() {
    assert_eq!(MAX_DELIVERY_SURFACE_SELECTIONS_PER_POINTER, 1);
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("sel-below.sqlite3");
    let store = Store::open(&db).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN_ACTOR);
    let profile_id = "default:hc-sel:http";
    let surface = register_surface(&admin, &store, "hc-sel-1", "hc-sel", "1.0.0", "disabled").await;
    let cfg = make_prepare_config(profile_id, &surface);

    assert_eq!(count_selection_rows_for_profile(&db, profile_id), 0);
    let outcome = sync_delivery_surfaces_for_configs(&admin, &store, std::slice::from_ref(&cfg))
        .await
        .unwrap();
    assert_eq!(outcome.records_written, 1);
    assert_eq!(outcome.selections_written, 1);
    assert_eq!(
        count_selection_rows_for_profile(&db, profile_id),
        MAX_DELIVERY_SURFACE_SELECTIONS_PER_POINTER
    );

    let mut s = store.session().await.unwrap();
    let sel_val: Value = s
        .need(
            &admin,
            "artifact",
            &delivery_surface_selection_id(profile_id),
        )
        .await
        .unwrap();
    assert_eq!(
        sel_val["record_id"],
        delivery_surface_record_id(&outcome.current_digests[profile_id])
    );
    s.commit().await.unwrap();
    store.close().await;
}

#[tokio::test]
async fn delivery_surface_selections_is_refused_at_the_limit() {
    assert_eq!(MAX_DELIVERY_SURFACE_SELECTIONS_PER_POINTER, 1);
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("sel-replace.sqlite3");
    let store = Store::open(&db).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN_ACTOR);
    let profile_id = "default:hc-sel-rep:http";
    let s1 = register_surface(
        &admin,
        &store,
        "hc-sel-rep-1",
        "hc-sel-rep",
        "1.0.0",
        "disabled",
    )
    .await;
    let s2 = register_surface(
        &admin,
        &store,
        "hc-sel-rep-2",
        "hc-sel-rep",
        "1.0.0",
        "changed",
    )
    .await;
    let cfg1 = make_prepare_config(profile_id, &s1);
    let cfg2 = make_prepare_config(profile_id, &s2);

    let first = sync_delivery_surfaces_for_configs(&admin, &store, std::slice::from_ref(&cfg1))
        .await
        .unwrap();
    assert_eq!(count_selection_rows_for_profile(&db, profile_id), 1);

    // A changed surface replaces the existing selection in place instead of adding a second one.
    let second = sync_delivery_surfaces_for_configs(&admin, &store, std::slice::from_ref(&cfg2))
        .await
        .unwrap();
    assert_ne!(
        first.current_digests[profile_id],
        second.current_digests[profile_id]
    );
    assert_eq!(second.records_written, 1);
    assert_eq!(second.selections_written, 1);
    assert_eq!(
        count_selection_rows_for_profile(&db, profile_id),
        MAX_DELIVERY_SURFACE_SELECTIONS_PER_POINTER,
        "changed surface must replace the single selection rather than adding a second"
    );

    let mut s = store.session().await.unwrap();
    let selected = load_selected_delivery_surface_digest_in_session(&mut s, &admin, profile_id)
        .await
        .unwrap();
    assert_eq!(
        selected.as_deref(),
        Some(second.current_digests[profile_id].as_str())
    );
    s.commit().await.unwrap();
    store.close().await;
}
