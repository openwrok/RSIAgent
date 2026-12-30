//! Phase-one forward-compatibility tests for releases, management jobs, v1
//! service runs, content authority witnesses, and authority-window / activation
//! / rollback refusals across build upgrades (plan2:MT-22, plan2:D-81,
//! plan2:D-124).
//!
//! Covers the v1 subset of plan2:MT-22 without requiring root:
//! - (1) Byte-exact re-serialization of phase-1 `PersistentRelease`,
//!   `ManagementJobV2`, and single-identity v1 `Run` records stored in SQLite;
//! - (2) Content authority witness verification on every persisted release and
//!   legacy-pointer prepare delivery without requiring `environment_signature.v1`;
//! - (3)(a) Opening the current `formal_local_host` `Authority` window with the
//!   original build's host registration fails specifically on executable digest
//!   mismatch before binding any socket with exit code 2, `reason = "forbidden"`,
//!   zero SQLite writes, and unchanged prepare delivery;
//! - (3)(b) Pre-append-mechanism refusal of `Activate` and `Rollback` against
//!   releases pinned to the prior host registration under a new-build host
//!   registration, with zero SQLite writes and unchanged prepare delivery.
//!
//! When `RSIA_KERNEL_V101_FIXTURE_DIR` points to an output directory generated
//! by `fixtures/kernel-v1.0.1/generate.py`, `mt22_external_v101_fixture_check_or_generator_pin_verified`
//! runs the same (1) and (2) verifications on a private copy of that live
//! tagged-kernel directory.

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SkillSnapshot, SurfaceCoverage, SystemSnapshot, ToolSourceV1,
};
use evo_core::prepare_contract::{CompleteHostPrepareConfig, HostPrepareConfig};
use evo_core::{Context, Prepare, Role, Run, Strategy, fingerprint, hash};
use evo_engine::formal_authority::{
    FormalOperatorCommand, PRINCIPALS_SCHEMA, RegisteredFormalHost, RegisteredPrincipal,
    RegisteredPrincipalSet, content_digest,
};
use evo_engine::release_store::{
    PERSISTENT_RELEASE_SCHEMA, PersistentProfilePointer, PersistentRelease, PersistentReleaseState,
    ReleaseStore,
};
use evo_engine::service::HostService;
use evo_storage::{ManagementJobState, ManagementJobV2, Store};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NS: &str = "n";
const ADMIN: &str = "fixture-admin";
const GRADER: &str = "grader";
const HOST: &str = "host";
const WORKER: &str = "proposer";
const AGENT: &str = "agent-v1";
const PROFILE_ID: &str = "default";
const PROFILE_POINTER_SCHEMA: &str = "rsia.profile_pointer.v1";
const GRADER_KEY: &str = "RSIA_MT22_GRADER_CREDENTIAL";
const GRADER_SECRET: &str = "mt22-grader-private-credential-0123456789abcdef";

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn ctx(role: Role, actor: &str) -> Context {
    Context::new(NS, actor, role).unwrap()
}

fn principal(uid: u32, actor: &str, secret: &str) -> RegisteredPrincipal {
    RegisteredPrincipal {
        uid,
        actor: actor.into(),
        principal: hash(secret.as_bytes()),
        credential_digest: hash(secret.as_bytes()),
    }
}

/// Captures a deterministic snapshot of every persistent SQLite table (row
/// count + SHA-256 of canonical ordered rows) without touching `total_changes()`.
/// Copies the database and any WAL/SHM sidecars into a private temporary
/// directory before opening so all WAL-committed frames are observed with zero
/// writes to the real data directory.
fn sqlite_persistent_snapshot(db_path: &Path) -> BTreeMap<String, (usize, String)> {
    let script = r#"
import hashlib, json, os, shutil, sqlite3, sys, tempfile
src = sys.argv[1]
with tempfile.TemporaryDirectory() as td:
    dst = os.path.join(td, "snap.sqlite3")
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        if os.path.exists(src + suf):
            shutil.copy2(src + suf, dst + suf)
    con = sqlite3.connect(dst)
    cur = con.cursor()
    tables = [
        r[0] for r in cur.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    ]
    out = {}
    for t in tables:
        rows = cur.execute(f'SELECT * FROM "{t}"').fetchall()
        enc = []
        for row in rows:
            enc.append([
                {"b": v.hex()} if isinstance(v, (bytes, bytearray)) else v
                for v in row
            ])
        enc.sort(key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":")))
        payload = json.dumps(enc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        out[t] = [len(rows), hashlib.sha256(payload).hexdigest()]
    con.close()
print(json.dumps(out, sort_keys=True))
"#;
    let output = Command::new("python3")
        .args(["-c", script, db_path.to_str().unwrap()])
        .output()
        .expect("run python3 sqlite snapshot");
    assert!(
        output.status.success(),
        "sqlite snapshot failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let val: Value = serde_json::from_slice(&output.stdout).unwrap();
    val.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| {
            let arr = v.as_array().unwrap();
            (
                k.clone(),
                (
                    arr[0].as_u64().unwrap() as usize,
                    arr[1].as_str().unwrap().to_owned(),
                ),
            )
        })
        .collect()
}

/// Reads exact raw UTF-8/byte `objects.body` entries for a given `kind`
/// directly from a temporary copy of SQLite (+ WAL/SHM) so re-serialization
/// can be compared byte-for-byte with persisted storage bytes.
fn sqlite_raw_object_bodies(db_path: &Path, kind: &str) -> Vec<(String, Vec<u8>)> {
    let script = r#"
import json, os, shutil, sqlite3, sys, tempfile
src = sys.argv[1]
with tempfile.TemporaryDirectory() as td:
    dst = os.path.join(td, "snap.sqlite3")
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        if os.path.exists(src + suf):
            shutil.copy2(src + suf, dst + suf)
    con = sqlite3.connect(dst)
    rows = con.execute(
        "SELECT id, body FROM objects WHERE kind = ? ORDER BY id",
        (sys.argv[2],),
    ).fetchall()
    con.close()
out = []
for obj_id, body in rows:
    raw = body if isinstance(body, (bytes, bytearray)) else str(body).encode("utf-8")
    out.append([obj_id, raw.hex()])
print(json.dumps(out))
"#;
    let output = Command::new("python3")
        .args(["-c", script, db_path.to_str().unwrap(), kind])
        .output()
        .expect("run python3 sqlite object query");
    assert!(
        output.status.success(),
        "sqlite object query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let arr: Vec<(String, String)> = serde_json::from_slice(&output.stdout).unwrap();
    arr.into_iter()
        .map(|(id, hex)| (id, decode_hex(&hex)))
        .collect()
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
    assert!(rem.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// Builds a phase-1 wire-format `PersistentRelease` JSON object matching
/// `rsia-v1.0.1-kernel` (exact 16 fields, exact field order).
#[allow(clippy::too_many_arguments)]
fn v101_release_json_bytes(
    id: &str,
    candidate_id: &str,
    bundle_digest: &str,
    environment_digest: &str,
    parent_digest: &str,
    baseline_bundle_digest: &str,
    report_id: &str,
    report_digest: &str,
    expected_parent_release_id: Option<&str>,
    expected_pointer_epoch: u64,
    state: &str,
) -> Vec<u8> {
    let parent_rel = match expected_parent_release_id {
        Some(p) => format!("\"{p}\""),
        None => "null".to_owned(),
    };
    format!(
        r#"{{"id":"{id}","schema_version":"{PERSISTENT_RELEASE_SCHEMA}","candidate_id":"{candidate_id}","bundle_digest":"{bundle_digest}","environment_digest":"{environment_digest}","profile_id":"{PROFILE_ID}","parent_digest":"{parent_digest}","baseline_bundle_digest":"{baseline_bundle_digest}","report_id":"{report_id}","report_digest":"{report_digest}","proposer_actor":"{WORKER}","evaluator_actor":"{GRADER}","approved_by":"{ADMIN}","expected_parent_release_id":{parent_rel},"expected_pointer_epoch":{expected_pointer_epoch},"state":"{state}"}}"#
    )
    .into_bytes()
}

/// Builds a phase-1 wire-format `ManagementJobV2` JSON object matching
/// `rsia-v1.0.1-kernel` (exact 18 baseline fields, omitting optional v2 keys).
fn v101_job_json_bytes(id: &str, operation: &str, state: &str, created_at: i64) -> Vec<u8> {
    let payload_digest = d(&format!("payload-{id}"));
    let private_input_ref = format!("private-input-{id}");
    format!(
        r#"{{"id":"{id}","schema_version":"rsia.management_job.v2","operation":"{operation}","request_key":"rk-{id}","payload_digest":"{payload_digest}","owner_actor":"{ADMIN}","owner_role":"admin","state":"{state}","step":"done","private_input_ref":"{private_input_ref}","result":null,"error_code":null,"cancel_requested":false,"lease_token":null,"lease_until":0,"generation":1,"diagnostics":[],"created_at":{created_at}}}"#
    )
    .into_bytes()
}

/// Builds a phase-1 wire-format `evo_core::Run` JSON object matching
/// `rsia-v1.0.1-kernel` (exact 9 keys, omitting all 6 phase-2 optional keys).
fn v101_run_json_bytes(id: &str, goal: &str, created_at: i64) -> Vec<u8> {
    format!(
        r#"{{"id":"{id}","owner":"{AGENT}","goal":"{goal}","snapshot_id":"snap-{id}","improver_version":"builtin-improver-v1","capabilities":["fs_read"],"status":"prepared","source":"baseline_zero_skill","created_at":{created_at}}}"#
    )
    .into_bytes()
}

fn serving_gateway_prepare_config(
    profile_id: &str,
) -> (
    ReviewedHostSourceEnvelopeV1,
    HostSurfaceRegistrationV2,
    CompleteHostPrepareConfig,
) {
    let mut available = BTreeSet::new();
    available.insert("fs_read".to_owned());
    let caps = HostCapabilities {
        available: available.clone(),
        granted: available,
    };
    let tool_source = ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.9.0".into(),
        definitions: serde_json::from_str(include_str!(
            "fixtures/ag168-actual-mcp-descriptors.json"
        ))
        .unwrap(),
    };
    let surface_id = "rsia-http-structural-surface-v3".to_owned();
    let host_id = "rsia-http-structural-gateway".to_owned();
    let host_version = "1.0.0".to_owned();
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: format!(
            concat!(
                "{{\"schema_version\":\"rsia.host_reviewed_declarations.v1\",",
                "\"host\":\"{}\",\"host_version\":\"{}\",\"declarations\":[",
                "{{\"name\":\"model\",\"value_type\":\"string\",\"enum_values\":[],",
                "\"default\":{{\"kind\":\"none\"}}}}]}}"
            ),
            host_id, host_version
        ),
    };
    let registration = HostSurfaceRegistrationV2 {
        adapter_version: "1.0.0".into(),
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "model identity remains host-owned in this ToolOnly fixture".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    let legacy = HostPrepareConfig {
        profile_id: profile_id.into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: profile_id.into(),
            host_id,
            host_version,
            model_id: "gateway-model-v1".into(),
            tools: vec![],
            mandatory_context_digest: d("gateway-mandatory-context"),
        },
        host_surface_id: surface_id,
        host_capabilities: caps,
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let cfg = CompleteHostPrepareConfig::from_producer(&legacy, tool_source).unwrap();
    (source, registration, cfg)
}

async fn write_admin_content_witness<T: serde::Serialize>(
    store: &Store,
    kind: &str,
    id: &str,
    body: &T,
) {
    let admin = ctx(Role::Admin, ADMIN);
    let op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(NS, kind, id)).unwrap()
    );
    let entity = fingerprint(&(NS, kind, id, content_digest(body).unwrap())).unwrap();
    let mut s = store.session().await.unwrap();
    s.audit(&admin, &op, &entity).await.unwrap();
    s.commit().await.unwrap();
}

struct PhaseOneCompatStore {
    _dir: TempDir,
    db_path: PathBuf,
    grader_workspace: PathBuf,
    old_host: RegisteredFormalHost,
    old_principals: RegisteredPrincipalSet,
    prepare_config: CompleteHostPrepareConfig,
    r1_superseded: PersistentRelease,
    r2_rolled_back: PersistentRelease,
    r3_active: PersistentRelease,
    r4_canary: PersistentRelease,
}

async fn create_phase_one_compat_store() -> PhaseOneCompatStore {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let grader_ws_raw = dir.path().join("grader-ws");
    #[cfg(unix)]
    {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&grader_ws_raw)
            .unwrap();
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&grader_ws_raw).unwrap();
    }
    let grader_workspace = std::fs::canonicalize(&grader_ws_raw).unwrap();

    let db_path = data_dir.join("rsia.sqlite3");
    let store = Store::open(&db_path).await.unwrap();

    let (source, registration, prepare_config) = serving_gateway_prepare_config(PROFILE_ID);
    let admin = ctx(Role::Admin, ADMIN);
    ReleaseStore::register_host_surface_from_source(
        &admin,
        &store,
        &prepare_config.host_surface_id,
        source,
        registration,
        None,
    )
    .await
    .unwrap();

    let env_digest = prepare_config
        .system_snapshot
        .environment_digest(&prepare_config.host_capabilities)
        .unwrap();
    let f = trusted_compiler_inputs::inputs(
        NS,
        PROFILE_ID,
        SkillSnapshot::empty(),
        Strategy::default(),
        prepare_config.host_capabilities.clone(),
        &env_digest,
    );
    trusted_compiler_inputs::install(&store, &f).await.unwrap();

    #[cfg(unix)]
    let grader_uid = std::fs::metadata(&grader_workspace).unwrap().uid();
    #[cfg(not(unix))]
    let grader_uid = 61001u32;
    let mut other_uids = (61_001_u32..).filter(|uid| *uid != grader_uid);

    // Phase-1 host registration matching current UID, 0700 workspace, and grader
    // credential, differing ONLY in `grader_code_digest` (the old build's binary
    // digest) so plan2:MT-22(3)(a) specifically tests executable self-verification.
    let mut old_host = f.host.clone();
    old_host.grader_code_digest = hash(b"rsia-v1.0.1-kernel-tagged-binary-image");
    old_host.code_digest = hash(b"rsia-v1.0.1-kernel-tagged-host-binary-image");
    old_host.grader_workspace = grader_workspace.to_str().unwrap().into();
    old_host.grader_credential_environment_key = GRADER_KEY.into();
    let old_principals = RegisteredPrincipalSet {
        id: format!("formal-principals-{}", old_host.id),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: old_host.id.clone(),
        version: 1,
        host: principal(
            other_uids.next().unwrap(),
            HOST,
            "v101-host-secret-credential-32-bytes",
        ),
        grader: principal(grader_uid, GRADER, GRADER_SECRET),
        administrator: principal(
            other_uids.next().unwrap(),
            ADMIN,
            "v101-admin-secret-credential-32-bytes",
        ),
        worker: principal(
            other_uids.next().unwrap(),
            WORKER,
            "v101-worker-secret-credential-32-bytes",
        ),
    };
    old_host.host_uid = old_principals.host.uid;
    old_host.grader_uid = grader_uid;
    old_host.administrator_uid = old_principals.administrator.uid;
    old_host.host_principal = old_principals.host.principal.clone();
    old_host.grader_principal = old_principals.grader.principal.clone();
    old_host.administrator_principal = old_principals.administrator.principal.clone();
    old_host.worker_principal = old_principals.worker.principal.clone();
    old_host.credential_binding_digest = old_principals.binding_digest().unwrap();
    old_principals.validate(&old_host).unwrap();

    // Persist exact phase-1 wire-format releases (all lifecycle states), jobs, and v1 runs.
    let baseline_digest = d("empty-root-baseline");
    let r1_bytes = v101_release_json_bytes(
        "release-v101-01",
        "cand-v101-01",
        &d("bundle-v101-01"),
        &env_digest,
        &baseline_digest,
        &baseline_digest,
        "report-v101-01",
        &d("report-digest-01"),
        None,
        0,
        "superseded",
    );
    let r2_bytes = v101_release_json_bytes(
        "release-v101-02",
        "cand-v101-02",
        &d("bundle-v101-02"),
        &env_digest,
        &baseline_digest,
        &baseline_digest,
        "report-v101-02",
        &d("report-digest-02"),
        Some("release-v101-01"),
        1,
        "rolled_back",
    );
    let r3_bytes = v101_release_json_bytes(
        "release-v101-03",
        "cand-v101-03",
        &d("bundle-v101-03"),
        &env_digest,
        &baseline_digest,
        &baseline_digest,
        "report-v101-03",
        &d("report-digest-03"),
        Some("release-v101-01"),
        3,
        "active",
    );
    let r4_bytes = v101_release_json_bytes(
        "release-v101-04",
        "cand-v101-04",
        &d("bundle-v101-04"),
        &env_digest,
        &baseline_digest,
        &baseline_digest,
        "report-v101-04",
        &d("report-digest-04"),
        Some("release-v101-03"),
        4,
        "canary",
    );

    let r1: PersistentRelease = serde_json::from_slice(&r1_bytes).unwrap();
    let r2: PersistentRelease = serde_json::from_slice(&r2_bytes).unwrap();
    let r3: PersistentRelease = serde_json::from_slice(&r3_bytes).unwrap();
    let r4: PersistentRelease = serde_json::from_slice(&r4_bytes).unwrap();

    let pointer = PersistentProfilePointer {
        id: format!("profile-pointer-{PROFILE_ID}"),
        schema_version: PROFILE_POINTER_SCHEMA.into(),
        profile_id: PROFILE_ID.into(),
        active_release_id: Some(r3.id.clone()),
        active_bundle_digest: Some(r3.bundle_digest.clone()),
        epoch: 4,
    };

    let job_bytes_1 =
        v101_job_json_bytes("job-v101-01", "source.revoke", "succeeded", 1_700_000_001);
    let job_bytes_2 =
        v101_job_json_bytes("job-v101-02", "evaluation.start", "failed", 1_700_000_002);
    let run_bytes_1 = v101_run_json_bytes(
        "run-v101-01",
        "check v1 forward compatibility",
        1_700_000_003,
    );

    {
        let mut s = store.session().await.unwrap();
        for (id, rel) in [(&r1.id, &r1), (&r2.id, &r2), (&r3.id, &r3), (&r4.id, &r4)] {
            s.put(&admin, "release", id, ADMIN, rel).await.unwrap();
        }
        s.put(&admin, "pointer", &pointer.id, ADMIN, &pointer)
            .await
            .unwrap();
        let j1: ManagementJobV2 = serde_json::from_slice(&job_bytes_1).unwrap();
        let j2: ManagementJobV2 = serde_json::from_slice(&job_bytes_2).unwrap();
        s.put(&admin, "job", &j1.id, ADMIN, &j1).await.unwrap();
        s.put(&admin, "job", &j2.id, ADMIN, &j2).await.unwrap();
        let run1: Run = serde_json::from_slice(&run_bytes_1).unwrap();
        let agent = ctx(Role::Agent, AGENT);
        s.put(&agent, "run", &run1.id, AGENT, &run1).await.unwrap();
        s.commit().await.unwrap();
    }

    for rel in [&r1, &r2, &r3, &r4] {
        write_admin_content_witness(&store, "release", &rel.id, rel).await;
    }
    write_admin_content_witness(&store, "pointer", &pointer.id, &pointer).await;

    store.close().await;
    PhaseOneCompatStore {
        _dir: dir,
        db_path,
        grader_workspace,
        old_host,
        old_principals,
        prepare_config,
        r1_superseded: r1,
        r2_rolled_back: r2,
        r3_active: r3,
        r4_canary: r4,
    }
}

#[tokio::test]
async fn mt22_v1_wire_reserialization_releases_jobs_and_v1_runs_byte_exact() {
    let fx = create_phase_one_compat_store().await;

    // 1. Direct wire-format roundtrip against hand-built rsia-v1.0.1-kernel JSON
    //    across all 5 release states, ManagementJobV2, and 9-key v1 Run.
    let env_digest = d("env-roundtrip");
    for state in ["approved", "canary", "active", "superseded", "rolled_back"] {
        let raw = v101_release_json_bytes(
            &format!("rel-{state}"),
            "cand-1",
            &d("bundle"),
            &env_digest,
            &d("parent"),
            &d("baseline"),
            "rep-1",
            &d("rep"),
            Some("rel-prev"),
            2,
            state,
        );
        let parsed: PersistentRelease = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            serde_json::to_vec(&parsed).unwrap(),
            raw,
            "PersistentRelease({state}) must re-serialize byte-for-byte identically"
        );
    }

    let raw_job = v101_job_json_bytes("job-wire-1", "cleanup.continue", "succeeded", 1_700_000_123);
    let parsed_job: ManagementJobV2 = serde_json::from_slice(&raw_job).unwrap();
    assert_eq!(parsed_job.state, ManagementJobState::Succeeded);
    assert_eq!(
        serde_json::to_vec(&parsed_job).unwrap(),
        raw_job,
        "ManagementJobV2 must re-serialize byte-for-byte identically"
    );

    let raw_run = v101_run_json_bytes("run-wire-1", "verify exact 9-key v1 run", 1_700_000_456);
    let parsed_run: Run = serde_json::from_slice(&raw_run).unwrap();
    assert_eq!(
        serde_json::to_vec(&parsed_run).unwrap(),
        raw_run,
        "v1 Run must re-serialize byte-for-byte identically (plan2:MT-22)"
    );

    // 2. Every stored release, job, and v1 run in SQLite `objects` re-serializes
    //    byte-for-byte identically to its persisted `objects.body`.
    let raw_releases = sqlite_raw_object_bodies(&fx.db_path, "release");
    assert_eq!(raw_releases.len(), 4);
    for (id, stored_bytes) in &raw_releases {
        let rel: PersistentRelease = serde_json::from_slice(stored_bytes).unwrap();
        assert_eq!(
            serde_json::to_vec(&rel).unwrap(),
            *stored_bytes,
            "stored release {id} drifted on re-serialization"
        );
    }

    let raw_jobs = sqlite_raw_object_bodies(&fx.db_path, "job");
    assert_eq!(raw_jobs.len(), 2);
    for (id, stored_bytes) in &raw_jobs {
        let job: ManagementJobV2 = serde_json::from_slice(stored_bytes).unwrap();
        assert_eq!(
            serde_json::to_vec(&job).unwrap(),
            *stored_bytes,
            "stored job {id} drifted on re-serialization"
        );
    }

    // 3. Produce a live single-identity v1 service run via HostService::prepare_complete
    //    and confirm its persisted SQLite body has the exact 9 v1 keys and
    //    byte-exact re-serialization (plan2:MT-22).
    let store = Store::open(&fx.db_path).await.unwrap();
    let svc = HostService::new(store.clone(), ctx(Role::Host, HOST)).unwrap();
    let mut baseline_cfg = fx.prepare_config.clone();
    baseline_cfg.evolution_enabled = false;
    let agent = ctx(Role::Agent, AGENT);
    let prepared = svc
        .prepare_complete(
            &agent,
            Prepare {
                request_key: "rk-v1-compat-prepare".into(),
                goal: "v1 single-identity prepare check".into(),
                capabilities: vec!["fs_read".into()],
            },
            &baseline_cfg,
        )
        .await
        .unwrap();
    store.close().await;

    let raw_runs = sqlite_raw_object_bodies(&fx.db_path, "run");
    assert!(!raw_runs.is_empty());
    let mut all_v1_runs = raw_runs;
    // Service runs created by `prepare_complete` are persisted under kind="artifact".
    let prepared_run_bytes = sqlite_raw_object_bodies(&fx.db_path, "artifact")
        .into_iter()
        .find(|(id, _)| id == &prepared.run.id)
        .expect("prepared service run must be persisted in objects(kind='artifact')");
    all_v1_runs.push(prepared_run_bytes);
    for (id, stored_bytes) in &all_v1_runs {
        let run: Run = serde_json::from_slice(stored_bytes).unwrap();
        assert_eq!(
            serde_json::to_vec(&run).unwrap(),
            *stored_bytes,
            "stored v1 run {id} drifted on re-serialization"
        );
        let obj: Value = serde_json::from_slice(stored_bytes).unwrap();
        assert_eq!(
            obj.as_object().unwrap().len(),
            9,
            "v1 run {id} must keep exact 9 baseline keys: {obj}"
        );
    }
}

#[tokio::test]
async fn mt22_v1_releases_pass_content_authority_witness_without_environment_signature() {
    let fx = create_phase_one_compat_store().await;
    let store = Store::open(&fx.db_path).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN);

    // Zero environment_signature.v1 artifacts exist in the phase-1 store.
    let mut s = store.session().await.unwrap();
    let env_sigs = s
        .artifacts_by_schema(&admin, "rsia.environment_signature.v1")
        .await
        .unwrap();
    assert!(env_sigs.is_empty());
    s.commit().await.unwrap();

    // Every phase-1 release passes Admin content authority witness verification.
    for rel in [
        &fx.r1_superseded,
        &fx.r2_rolled_back,
        &fx.r3_active,
        &fx.r4_canary,
    ] {
        ReleaseStore::verify_release_content_witness(&admin, &store, rel)
            .await
            .unwrap_or_else(|e| panic!("witness failed for {}: {e:?}", rel.id));
    }

    // Counterexample: mutating any field of a persisted release without a
    // matching witness MUST fail verification.
    let mut tampered = fx.r3_active.clone();
    tampered.bundle_digest = d("tampered-bundle");
    assert!(
        ReleaseStore::verify_release_content_witness(&admin, &store, &tampered)
            .await
            .is_err(),
        "tampered release body must fail content witness verification"
    );

    // Audit chain verifies cleanly.
    let audited = store.verify_audit(&admin).await.unwrap();
    assert!(audited >= 5);
    store.close().await;
}

#[tokio::test]
async fn mt22_3a_old_host_registration_authority_window_fails_exit_2_zero_writes() {
    let fx = create_phase_one_compat_store().await;

    let mut baseline_cfg = fx.prepare_config.clone();
    baseline_cfg.evolution_enabled = false;
    let prepare_req = Prepare {
        request_key: "rk-mt22-3a-prepare".into(),
        goal: "mt22 3a baseline check".into(),
        capabilities: vec!["fs_read".into()],
    };
    let before_prepared = {
        let store = Store::open(&fx.db_path).await.unwrap();
        let svc = HostService::new(store.clone(), ctx(Role::Host, HOST)).unwrap();
        let p = svc
            .prepare_complete(&ctx(Role::Agent, AGENT), prepare_req.clone(), &baseline_cfg)
            .await
            .unwrap();
        store.close().await;
        p
    };

    let snapshot_before = sqlite_persistent_snapshot(&fx.db_path);
    let socket_dir = tempfile::Builder::new()
        .prefix("mt22-3a-sock-")
        .tempdir_in("/tmp")
        .unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(socket_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket_path = socket_dir.path().join("authority.sock");

    // Attempt to open the current `formal_local_host` Authority window using the
    // phase-1 host registration whose `grader_code_digest` belongs to the old
    // build while UID, 0700 workspace, and grader credential all match.
    let cmd_payload = json!({
        "operation": "authority",
        "database": fx.db_path.to_str().unwrap(),
        "host": fx.old_host,
        "principals": fx.old_principals,
        "socket": socket_path.to_str().unwrap(),
        "connections": 1,
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
        .current_dir(&fx.grader_workspace)
        .env_clear()
        .env(GRADER_KEY, GRADER_SECRET)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn formal_local_host");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&cmd_payload).unwrap())
        .unwrap();
    // Bounded wait: if executable self-verification were bypassed, the binary
    // would bind the socket and block waiting for connections; kill and fail fast.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "formal_local_host did not refuse mismatched executable digest within 10s (socket_exists={})",
                socket_path.exists()
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let output = child.wait_with_output().unwrap();

    // MT-22(3)(a): exit code 2, reason="forbidden", socket never bound, zero writes.
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit code 2, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "expected empty stdout on refusal, got {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr_json: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(
        stderr_json,
        json!({"status": "refused", "reason": "forbidden"})
    );
    assert!(
        !socket_path.exists(),
        "authority socket must not be bound when executable digest mismatches"
    );

    // Zero SQLite writes across ALL persistent tables.
    let snapshot_after = sqlite_persistent_snapshot(&fx.db_path);
    assert_eq!(
        snapshot_after, snapshot_before,
        "refused Authority window must write zero bytes to SQLite"
    );

    // Identical prepare request response remains byte-for-byte unchanged.
    let store = Store::open(&fx.db_path).await.unwrap();
    let svc = HostService::new(store.clone(), ctx(Role::Host, HOST)).unwrap();
    let after_prepared = svc
        .prepare_complete(&ctx(Role::Agent, AGENT), prepare_req, &baseline_cfg)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&after_prepared).unwrap(),
        serde_json::to_vec(&before_prepared).unwrap(),
        "prepare response must be byte-for-byte identical after refused window"
    );
    store.close().await;
}

#[cfg(unix)]
#[tokio::test]
async fn mt22_3b_new_host_registration_refuses_activate_and_rollback_zero_writes() {
    let fx = create_phase_one_compat_store().await;

    let mut baseline_cfg = fx.prepare_config.clone();
    baseline_cfg.evolution_enabled = false;
    let prepare_req = Prepare {
        request_key: "rk-mt22-3b-prepare".into(),
        goal: "mt22 3b baseline check".into(),
        capabilities: vec!["fs_read".into()],
    };
    let before_prepared = {
        let store = Store::open(&fx.db_path).await.unwrap();
        let svc = HostService::new(store.clone(), ctx(Role::Host, HOST)).unwrap();
        let p = svc
            .prepare_complete(&ctx(Role::Agent, AGENT), prepare_req.clone(), &baseline_cfg)
            .await
            .unwrap();
        store.close().await;
        p
    };

    // Build a NEW host registration matching the CURRENT `formal_local_host`
    // binary's executable digest, UID, and private 0700 workspace.
    let grader_uid = std::fs::metadata(&fx.grader_workspace).unwrap().uid();
    let mut other_uids = (62_001_u32..).filter(|uid| *uid != grader_uid);
    let current_flh_digest = hash(&std::fs::read(env!("CARGO_BIN_EXE_formal_local_host")).unwrap());
    let mut new_host = fx.old_host.clone();
    new_host.id = format!("new-build-host-{}", &d("new-build-v2")[..32]);
    new_host.host_version = "2.0.0-new-build".into();
    new_host.snapshot.host_version = "2.0.0-new-build".into();
    new_host.grader_uid = grader_uid;
    new_host.grader_workspace = fx.grader_workspace.to_str().unwrap().into();
    new_host.grader_code_digest = current_flh_digest;
    new_host.grader_credential_environment_key = GRADER_KEY.into();
    let new_principals = RegisteredPrincipalSet {
        id: format!("formal-principals-{}", new_host.id),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: new_host.id.clone(),
        version: 1,
        host: principal(
            other_uids.next().unwrap(),
            HOST,
            "v2-new-host-secret-credential-32-bytes",
        ),
        grader: principal(grader_uid, GRADER, GRADER_SECRET),
        administrator: principal(
            other_uids.next().unwrap(),
            ADMIN,
            "v2-new-admin-secret-credential-32-bytes",
        ),
        worker: principal(
            other_uids.next().unwrap(),
            WORKER,
            "v2-new-worker-secret-credential-32-bytes",
        ),
    };
    new_host.host_uid = new_principals.host.uid;
    new_host.administrator_uid = new_principals.administrator.uid;
    new_host.host_principal = new_principals.host.principal.clone();
    new_host.grader_principal = new_principals.grader.principal.clone();
    new_host.administrator_principal = new_principals.administrator.principal.clone();
    new_host.worker_principal = new_principals.worker.principal.clone();
    new_host.credential_binding_digest = new_principals.binding_digest().unwrap();
    new_principals.validate(&new_host).unwrap();

    // (i) Open a REAL `formal_local_host` Authority window with the new-build
    //     host registration (binds socket cleanly, unlike 3(a)), then submit
    //     Activate + Rollback for releases pinned to the old registration.
    let snapshot_before_socket = sqlite_persistent_snapshot(&fx.db_path);
    let socket_dir = tempfile::Builder::new()
        .prefix("mt22-3b-sock-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let socket = std::fs::canonicalize(socket_dir.path()).unwrap().join("s");
    let authority_cmd = json!({
        "operation": "authority",
        "database": fx.db_path.to_str().unwrap(),
        "host": new_host,
        "principals": new_principals,
        "socket": socket.to_str().unwrap(),
        "connections": 2,
    });
    let mut authority_child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
        .current_dir(&fx.grader_workspace)
        .env_clear()
        .env(GRADER_KEY, GRADER_SECRET)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn new-build formal_local_host authority");
    {
        let mut stdin = authority_child.stdin.take().unwrap();
        stdin
            .write_all(&serde_json::to_vec(&authority_cmd).unwrap())
            .unwrap();
    }

    // Wait for the real authority binary to pass self-verification and bind the socket.
    let mut bound = false;
    for _ in 0..500 {
        if socket.exists() {
            bound = true;
            break;
        }
        if let Some(status) = authority_child.try_wait().unwrap() {
            let out = authority_child.wait_with_output().unwrap();
            panic!(
                "new-build formal_local_host exited early ({status:?}): stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(bound, "new-build formal_local_host did not bind its socket");

    let env_digest = fx.r1_superseded.environment_digest.clone();
    for cmd in [
        FormalOperatorCommand::Activate {
            release_id: fx.r4_canary.id.clone(),
            expected_pointer_epoch: 4,
        },
        FormalOperatorCommand::Rollback {
            profile_id: PROFILE_ID.into(),
            target_release_id: fx.r1_superseded.id.clone(),
            expected_pointer_epoch: 4,
            environment_digest: env_digest.clone(),
        },
    ] {
        let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let envelope = serde_json::to_vec(&json!({
            "credential": "v2-new-admin-secret-credential-32-bytes",
            "command": cmd,
        }))
        .unwrap();
        stream.write_u32(envelope.len() as u32).await.unwrap();
        stream.write_all(&envelope).await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            stream.read_to_end(&mut reply),
        )
        .await
        .unwrap()
        .unwrap();
        if !reply.is_empty() {
            assert!(reply.len() > 4);
            let body: Value = serde_json::from_slice(&reply[4..]).unwrap();
            assert_eq!(body["status"], "refused");
        }
    }
    let auth_out = authority_child.wait_with_output().unwrap();
    assert!(
        auth_out.status.success(),
        "authority drain failed: {}",
        String::from_utf8_lossy(&auth_out.stderr)
    );
    let auth_summary: Value = serde_json::from_slice(&auth_out.stdout).unwrap();
    assert_eq!(
        auth_summary["completed"], 0,
        "new-build authority must complete 0 commands on prior-registration releases"
    );
    assert_eq!(
        auth_summary["refused"], 2,
        "new-build authority must refuse both Activate and Rollback connections"
    );

    assert_eq!(
        sqlite_persistent_snapshot(&fx.db_path),
        snapshot_before_socket,
        "socket Activate/Rollback under new host registration must write zero bytes"
    );

    // (ii) Direct authenticated Admin ReleaseStore::activate and ReleaseStore::rollback
    //      against the prior-registration releases are ALSO refused with zero writes.
    let snapshot_before_direct = sqlite_persistent_snapshot(&fx.db_path);
    let store = Store::open(&fx.db_path).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN);
    assert!(
        ReleaseStore::activate(&admin, &store, &fx.r4_canary.id, 4)
            .await
            .is_err(),
        "pre-append Activate on old-registration canary release must be refused"
    );
    assert!(
        ReleaseStore::rollback(
            &admin,
            &store,
            PROFILE_ID,
            &fx.r1_superseded.id,
            4,
            &env_digest,
        )
        .await
        .is_err(),
        "pre-append Rollback to old-registration superseded release must be refused"
    );
    store.close().await;

    assert_eq!(
        sqlite_persistent_snapshot(&fx.db_path),
        snapshot_before_direct,
        "direct Activate/Rollback refusal must write zero bytes to SQLite"
    );

    // Pointer, releases, and identical prepare request response remain unchanged.
    let store = Store::open(&fx.db_path).await.unwrap();
    let mut s = store.session().await.unwrap();
    let ptr: PersistentProfilePointer = s
        .need(&admin, "pointer", &format!("profile-pointer-{PROFILE_ID}"))
        .await
        .unwrap();
    assert_eq!(ptr.epoch, 4);
    assert_eq!(
        ptr.active_release_id.as_deref(),
        Some(fx.r3_active.id.as_str())
    );
    let r1: PersistentRelease = s
        .need(&admin, "release", &fx.r1_superseded.id)
        .await
        .unwrap();
    let r3: PersistentRelease = s.need(&admin, "release", &fx.r3_active.id).await.unwrap();
    let r4: PersistentRelease = s.need(&admin, "release", &fx.r4_canary.id).await.unwrap();
    assert_eq!(r1.state, PersistentReleaseState::Superseded);
    assert_eq!(r3.state, PersistentReleaseState::Active);
    assert_eq!(r4.state, PersistentReleaseState::Canary);
    s.commit().await.unwrap();

    let svc = HostService::new(store.clone(), ctx(Role::Host, HOST)).unwrap();
    let after_prepared = svc
        .prepare_complete(&ctx(Role::Agent, AGENT), prepare_req, &baseline_cfg)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_vec(&after_prepared).unwrap(),
        serde_json::to_vec(&before_prepared).unwrap(),
        "prepare response must be byte-for-byte identical after refused Activate/Rollback"
    );
    store.close().await;
}

#[tokio::test]
async fn mt22_external_v101_fixture_check_or_generator_pin_verified() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let gen_py = repo_root.join("fixtures/kernel-v1.0.1/generate.py");
    let gen_rs = repo_root.join("fixtures/kernel-v1.0.1/release_fixture_gen.rs");
    assert!(gen_py.is_file(), "missing {}", gen_py.display());
    assert!(gen_rs.is_file(), "missing {}", gen_rs.display());
    let py_src = std::fs::read_to_string(&gen_py).unwrap();
    assert!(py_src.contains(r#"TAG = "rsia-v1.0.1-kernel""#));

    let Ok(fixture_dir) = std::env::var("RSIA_KERNEL_V101_FIXTURE_DIR") else {
        return;
    };
    let src_dir = PathBuf::from(&fixture_dir);
    let src_db = src_dir.join("rsia.sqlite3");
    assert!(src_db.is_file(), "missing {}", src_db.display());

    // Copy to a private 0700 work directory so the caller's fixture stays untouched.
    let tmp = TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    #[cfg(unix)]
    {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&work_dir)
            .unwrap();
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(&work_dir).unwrap();
    let work_db = work_dir.join("rsia.sqlite3");
    std::fs::copy(&src_db, &work_db).unwrap();
    for suffix in ["-wal", "-shm"] {
        let sidecar = src_dir.join(format!("rsia.sqlite3{suffix}"));
        if sidecar.is_file() {
            std::fs::copy(&sidecar, work_dir.join(format!("rsia.sqlite3{suffix}"))).unwrap();
        }
    }

    // (1) Every release, job, and v1 run in the real tagged-kernel fixture
    //     re-serializes byte-for-byte identically.
    let raw_releases = sqlite_raw_object_bodies(&work_db, "release");
    assert!(
        raw_releases.len() >= 3,
        "expected >=3 releases in v1.0.1 fixture"
    );
    let mut releases = Vec::new();
    for (id, stored) in &raw_releases {
        let rel: PersistentRelease = serde_json::from_slice(stored).unwrap();
        assert_eq!(
            serde_json::to_vec(&rel).unwrap(),
            *stored,
            "v1.0.1 fixture release {id} drifted on re-serialization"
        );
        releases.push(rel);
    }
    for (id, stored) in sqlite_raw_object_bodies(&work_db, "job") {
        let job: ManagementJobV2 = serde_json::from_slice(&stored).unwrap();
        assert_eq!(
            serde_json::to_vec(&job).unwrap(),
            stored,
            "v1.0.1 fixture job {id} drifted on re-serialization"
        );
    }
    for kind in ["run", "artifact"] {
        for (id, stored) in sqlite_raw_object_bodies(&work_db, kind) {
            let Ok(val) = serde_json::from_slice::<Value>(&stored) else {
                continue;
            };
            if kind == "artifact" && val.get("schema_version").is_some() {
                continue;
            }
            if let Ok(run) = serde_json::from_slice::<Run>(&stored) {
                assert_eq!(
                    serde_json::to_vec(&run).unwrap(),
                    stored,
                    "v1.0.1 fixture {kind} run {id} drifted on re-serialization"
                );
            }
        }
    }

    // (2) Every release passes Admin content witness verification.
    let store = Store::open(&work_db).await.unwrap();
    let admin = ctx(Role::Admin, ADMIN);
    for rel in &releases {
        ReleaseStore::verify_release_content_witness(&admin, &store, rel)
            .await
            .unwrap_or_else(|e| panic!("fixture release {} witness failed: {e:?}", rel.id));
    }
    store.close().await;
}
