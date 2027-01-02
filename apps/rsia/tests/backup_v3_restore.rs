//! End-to-end real-binary integration tests for `rsia.backup.v3` / `v2` prefix
//! upgrade, post-backfill projection verification, routing table protection,
//! release-tag script compatibility, `backup.create` exemption, and v2 level-0
//! watermark handling (`plan2:A1-03`, `plan2:AM-47`, `plan2:AM-59`, `plan2:D-119`).

#![cfg(unix)]

use evo_core::routing::RoutingStage;
use evo_core::{Context, Role, Strategy, fingerprint, hash};
use evo_engine::dispatch::{ManagementDispatcher, ManagementOutcome};
use evo_engine::service_registration::{apply_loopback_request, parse_service_register_request};
use evo_engine::startup_gate::{RecoveryPosture, StartupGate, StartupGateError};
use evo_storage::Store;
use evo_storage::lifecycle::{
    BACKUP_SCHEMA, BACKUP_SCHEMA_V2, BackupManifest, BackupName, CleanupState, LifecycleStore,
    ROUTING_TABLES, TypedObjectRef,
};
use evo_storage::projection::backfill_projections;
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const NS: &str = "default";
const SECRET_CAND_1: &str = "zzqxbackupv3secretcandone";
const SECRET_CAND_2: &str = "zzqxbackupv3secretcandtwo";
static SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("apps")
        .parent()
        .expect("repo")
        .to_path_buf()
}

fn restore_script() -> PathBuf {
    repo_root().join("scripts/restore_backup.py")
}

fn rsia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rsia")
}

fn digest(text: &str) -> String {
    hash(text.as_bytes())
}

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().canonicalize().unwrap();
        let path = base.join(format!(
            "rsia-backup-v3-{label}-{}-{seq}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mk_private_dir(path: &Path) {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn write_private_file(path: &Path, bytes: &[u8]) {
    use std::io::Write as _;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
}

fn run_python(code: &str, args: &[&str]) -> String {
    let out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg("-c")
        .arg(code)
        .args(args)
        .output()
        .expect("run python3");
    assert!(
        out.status.success(),
        "python3 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

async fn exec_sql(db_path: &Path, sql_text: &str) {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql_text.to_owned()))
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

async fn count_rows(db_path: &Path, table: &str) -> i64 {
    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(db_path)
            .read_only(true),
    )
    .await
    .unwrap();
    let count: i64 =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
            .fetch_one(&mut conn)
            .await
            .unwrap();
    conn.close().await.unwrap();
    count
}

async fn query_scalar_string(db_path: &Path, sql_text: &str) -> String {
    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(db_path)
            .read_only(true),
    )
    .await
    .unwrap();
    let value: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql_text.to_owned()))
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    value
}

fn candidate_v1(id: &str, source_run: &str, secret: &str) -> Value {
    let bundle = json!({
        "schema_version": "bundle",
        "profile_id": "profile",
        "parent_digest": digest("parent"),
        "baseline_digest": digest("baseline"),
        "skill": {
            "content": format!("{secret} candidate skill"),
            "applicability": "",
            "counterexample": "",
            "required_capabilities": [],
            "dependencies": [],
        },
        "improver": Strategy::default(),
        "origins": [],
        "digest": digest(id),
    });
    json!({
        "id": id,
        "schema_version": "rsia.release_candidate.v1",
        "bundle": bundle,
        "bundle_digest": digest(id),
        "environment_digest": digest("env"),
        "profile_id": "profile",
        "parent_digest": digest("parent"),
        "proposer_actor": "worker",
        "sources": [{"kind": "run", "id": source_run, "content_digest": digest(source_run)}],
        "revoke_watermark": 0,
    })
}

fn physical_id(record_kind: &str, logical: &str) -> String {
    format!("e05-{}", fingerprint(&(record_kind, logical)).unwrap())
}

fn envelope_json(record_kind: &str, logical: &str, payload: &Value) -> (String, String) {
    let id = physical_id(record_kind, logical);
    let payload_str = serde_json::to_string(payload).unwrap();
    let raw = format!(
        "{{\"schema_version\":\"rsia.typed_artifact_envelope.v1\",\"id\":\"{id}\",\"record_kind\":\"{record_kind}\",\"payload\":{payload_str}}}"
    );
    (id, raw)
}

fn complete_batch_payload(ticket_id: &str) -> Value {
    json!({
        "variant": "complete_batch",
        "evidence_scope": "program_fixture",
        "cost_evidence_scope": "ticket_execution_only",
        "ticket_id": ticket_id,
        "ticket_digest": digest("ticket"),
        "manifest_digest": digest("manifest"),
        "candidate_bundle_digest": digest("cand-1"),
        "baseline_bundle_digest": digest("baseline"),
        "environment_digest": digest("env"),
        "verdict": "noninferior",
        "report": {},
        "anchor_evidence_digest": digest("anchor"),
        "resource_evidence_digest": digest("resource"),
    })
}

fn early_stopped_payload(ticket_id: &str) -> Value {
    json!({
        "variant": "early_stopped",
        "evidence_scope": "program_fixture",
        "ticket_id": ticket_id,
        "ticket_digest": digest("ticket-early"),
        "certificate": {"reason": "boundary_hit"},
    })
}

fn build_phase1_db_with_projectables(db_path: &Path) {
    let mig_dir = repo_root().join("crates/evo-storage/migrations");
    let cand1 =
        serde_json::to_string(&candidate_v1("cand-1", "run-cand-1", SECRET_CAND_1)).unwrap();
    let cand2 =
        serde_json::to_string(&candidate_v1("cand-2", "run-cand-2", SECRET_CAND_2)).unwrap();
    let (ticket1_id, ticket1_raw) = envelope_json(
        "evaluation_ticket_v2",
        "rep-complete",
        &json!({
            "schema_version": "rsia.evaluation_ticket.v2",
            "id": "rep-complete",
            "lifecycle": "complete_batch",
            "candidate_digest": "cand-1",
        }),
    );
    let (rep1_id, rep1_raw) = envelope_json(
        "formal_evaluation_v2",
        "rep-complete",
        &complete_batch_payload("rep-complete"),
    );
    let (ticket2_id, ticket2_raw) = envelope_json(
        "evaluation_ticket_v2",
        "rep-early",
        &json!({
            "schema_version": "rsia.evaluation_ticket.v2",
            "id": "rep-early",
            "lifecycle": "early_stopped",
            "candidate_digest": "cand-2",
        }),
    );
    let (rep2_id, rep2_raw) = envelope_json(
        "formal_evaluation_v2",
        "rep-early",
        &early_stopped_payload("rep-early"),
    );
    let seed = serde_json::to_string(&json!({
        "wm_digest": digest("wm-init"),
        "cand1": cand1,
        "cand2": cand2,
        "ticket1_id": ticket1_id,
        "ticket1_raw": ticket1_raw,
        "rep1_id": rep1_id,
        "rep1_raw": rep1_raw,
        "ticket2_id": ticket2_id,
        "ticket2_raw": ticket2_raw,
        "rep2_id": rep2_id,
        "rep2_raw": rep2_raw,
    }))
    .unwrap();

    run_python(
        r#"
import hashlib, json, pathlib, sqlite3, sys
db_path = pathlib.Path(sys.argv[1])
mig_dir = pathlib.Path(sys.argv[2])
seed = json.loads(sys.argv[3])
con = sqlite3.connect(db_path)
con.execute("PRAGMA journal_mode = WAL;")
con.execute("PRAGMA foreign_keys = ON;")
con.execute("""CREATE TABLE IF NOT EXISTS _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    success BOOLEAN NOT NULL,
    checksum BLOB NOT NULL,
    execution_time BIGINT NOT NULL
)""")
for sql_file in sorted(mig_dir.glob("*.sql")):
    ver_str, desc = sql_file.stem.split("_", 1)
    ver = int(ver_str)
    if ver > 8:
        continue
    raw = sql_file.read_bytes()
    checksum = hashlib.sha384(raw).digest()
    con.executescript(raw.decode("utf-8"))
    con.execute(
        "INSERT INTO _sqlx_migrations(version, description, success, checksum, execution_time) VALUES(?, ?, 1, ?, 1)",
        (ver, desc.replace("_", " "), sqlite3.Binary(checksum)),
    )

con.execute("INSERT INTO revoke_watermark(namespace, seq, digest) VALUES('default', 1, ?)", (seed["wm_digest"],))
for run_id in ("run-cand-1", "run-cand-2"):
    con.execute(
        "INSERT INTO objects(namespace, kind, id, owner, body) VALUES('default', 'run', ?, 'admin', ?)",
        (run_id, json.dumps({"id": run_id, "state": "completed"})),
    )
for obj_id, body in (
    ("cand-1", seed["cand1"]),
    ("cand-2", seed["cand2"]),
    (seed["ticket1_id"], seed["ticket1_raw"]),
    (seed["rep1_id"], seed["rep1_raw"]),
    (seed["ticket2_id"], seed["ticket2_raw"]),
    (seed["rep2_id"], seed["rep2_raw"]),
):
    con.execute(
        "INSERT INTO objects(namespace, kind, id, owner, body) VALUES('default', 'artifact', ?, 'admin', ?)",
        (obj_id, body),
    )
con.execute("INSERT INTO dependencies(namespace, src_kind, src_id, dst_kind, dst_id) VALUES('default', 'artifact', 'cand-1', 'run', 'run-cand-1')")
con.execute("INSERT INTO dependencies(namespace, src_kind, src_id, dst_kind, dst_id) VALUES('default', 'artifact', 'cand-2', 'run', 'run-cand-2')")

# Valid hash-chained audit rows for timed candidate/report rows; rep-early has
# intentionally no audit row so its created_at_ms derives from 0009 installed_on.
prev = ""
for op, entity, ts in (
    ("stage_candidate", "cand-1", 1700000100),
    ("stage_candidate", "cand-2", 1700000110),
    ("complete_formal_evaluation", "rep-complete", 1700000200),
):
    payload = json.dumps(
        {"actor": "admin", "role": "admin", "operation": op, "entity": entity, "timestamp": ts},
        separators=(",", ":"),
    )
    digest = hashlib.sha256(f"{prev}\n{payload}".encode("utf-8")).hexdigest()
    con.execute(
        "INSERT INTO audit(namespace, payload, previous_hash, digest) VALUES('default', ?, ?, ?)",
        (payload, prev, digest),
    )
    prev = digest

con.commit()
con.execute("PRAGMA wal_checkpoint(TRUNCATE);")
con.close()
for suffix in ("-wal", "-shm"):
    p = pathlib.Path(str(db_path) + suffix)
    if p.exists():
        p.unlink()
"#,
        &[db_path.to_str().unwrap(), mig_dir.to_str().unwrap(), &seed],
    );
    fs::set_permissions(db_path, fs::Permissions::from_mode(0o600)).unwrap();
}

struct Phase1UpgradeScenario {
    _scratch: Scratch,
    root: PathBuf,
    phase1_db: PathBuf,
    snapshot_dir: PathBuf,
    delta_path: PathBuf,
    live_db: PathBuf,
}

impl Phase1UpgradeScenario {
    async fn new(label: &str) -> Self {
        let scratch = Scratch::new(label);
        let root = scratch.0.clone();
        let phase1_dir = root.join("phase1");
        mk_private_dir(&phase1_dir);
        let phase1_db = phase1_dir.join("rsia.sqlite3");
        build_phase1_db_with_projectables(&phase1_db);

        // Run real `rsia upgrade-snapshot --check` to obtain confirmation_list_sha256,
        // then run `rsia upgrade-snapshot --accept-listed` on the 0001..0008 directory.
        let check_out = Command::new(rsia_bin())
            .args([
                "upgrade-snapshot",
                "--data-dir",
                phase1_dir.to_str().unwrap(),
                "--name",
                "pre-upgrade",
                "--check",
            ])
            .output()
            .expect("run rsia upgrade-snapshot --check");
        assert!(
            matches!(check_out.status.code(), Some(0 | 3)),
            "upgrade-snapshot --check failed: status={:?} stdout={} stderr={}",
            check_out.status.code(),
            String::from_utf8_lossy(&check_out.stdout),
            String::from_utf8_lossy(&check_out.stderr)
        );
        let check_doc: Value = serde_json::from_slice(&check_out.stdout).unwrap();
        let confirm_sha = check_doc["confirmation_list_sha256"]
            .as_str()
            .expect("confirmation_list_sha256");

        let mut snap_cmd = Command::new(rsia_bin());
        snap_cmd.args([
            "upgrade-snapshot",
            "--data-dir",
            phase1_dir.to_str().unwrap(),
            "--name",
            "pre-upgrade",
        ]);
        if !check_doc["confirmation_list"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            snap_cmd.args(["--accept-listed", confirm_sha]);
        }
        let snap_out = snap_cmd.output().expect("run rsia upgrade-snapshot");
        assert!(
            snap_out.status.success(),
            "upgrade-snapshot failed: stdout={} stderr={}",
            String::from_utf8_lossy(&snap_out.stdout),
            String::from_utf8_lossy(&snap_out.stderr)
        );
        let snapshot_dir = phase1_dir.join("backups/pre-upgrade");
        let delta_path = phase1_dir.join("backups/pre-upgrade.revoke-delta.json");
        let manifest: BackupManifest =
            serde_json::from_slice(&fs::read(snapshot_dir.join("backup-manifest.json")).unwrap())
                .unwrap();
        assert_eq!(manifest.schema_version, BACKUP_SCHEMA_V2);
        assert_eq!(
            manifest
                .migrations
                .iter()
                .map(|m| m.version)
                .collect::<Vec<_>>(),
            vec![1, 2, 4, 5, 6, 7, 8]
        );

        // Upgrade a separate live directory to 0009/0010, pin 0009 installed_on
        // to an earlier timestamp, and run Rust projection backfill.
        let live_dir = root.join("live");
        mk_private_dir(&live_dir);
        let live_db = live_dir.join("rsia.sqlite3");
        fs::copy(&phase1_db, &live_db).unwrap();
        fs::set_permissions(&live_db, fs::Permissions::from_mode(0o600)).unwrap();
        {
            let store = Store::open(&live_db).await.unwrap();
            store.close().await;
            // Pin migration 0009 installed_on to an earlier timestamp so untimed
            // rep-early verifies deterministic created_at_ms preservation on restore.
            exec_sql(
                &live_db,
                "UPDATE _sqlx_migrations SET installed_on='2026-12-20 00:00:00' WHERE version=9;",
            )
            .await;
            let store = Store::open(&live_db).await.unwrap();
            let backfill = backfill_projections(&store).await.unwrap();
            assert_eq!(backfill.candidates.projected, 2);
            assert_eq!(backfill.reports.projected, 2);
            store.close().await;
        }

        // First startup must leave all three 0010 routing tables completely empty.
        for table in ROUTING_TABLES {
            assert_eq!(
                count_rows(&live_db, table).await,
                0,
                "first startup must not write to routing table {table}"
            );
        }
        assert_eq!(count_rows(&live_db, "view_candidate_index").await, 2);
        assert_eq!(count_rows(&live_db, "view_report_index").await, 2);

        Self {
            _scratch: scratch,
            root,
            phase1_db,
            snapshot_dir,
            delta_path,
            live_db,
        }
    }

    fn copy_live(&self, name: &str) -> PathBuf {
        let dir = self.root.join(name);
        mk_private_dir(&dir);
        let db = dir.join("rsia.sqlite3");
        fs::copy(&self.live_db, &db).unwrap();
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
        db
    }
}

fn run_current_restore(
    backup: &Path,
    dest: &Path,
    delta: &Path,
    anchor: &Path,
    rsia: Option<&Path>,
    defer_scrub: bool,
) -> Output {
    let mut cmd = Command::new("python3");
    cmd.env("PYTHONDONTWRITEBYTECODE", "1")
        .env_remove("RSIA_BIN")
        .arg(restore_script())
        .args(["--backup", backup.to_str().unwrap()])
        .args(["--dest", dest.to_str().unwrap()])
        .args(["--revoke-delta", delta.to_str().unwrap()])
        .args(["--trusted-revocations-db", anchor.to_str().unwrap()]);
    if let Some(bin) = rsia {
        cmd.args(["--rsia-bin", bin.to_str().unwrap()]);
    }
    if defer_scrub {
        cmd.arg("--defer-scrub");
    }
    cmd.output().expect("run restore_backup.py")
}

fn write_empty_delta(backup_dir: &Path, delta_path: &Path) {
    let manifest_bytes = fs::read(backup_dir.join("backup-manifest.json")).unwrap();
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let namespaces: Vec<Value> = manifest
        .watermarks
        .iter()
        .map(|w| {
            json!({
                "namespace": w.namespace,
                "base_seq": w.seq,
                "base_digest": w.digest,
                "events": [],
                "latest_seq": w.seq,
                "latest_digest": w.digest,
            })
        })
        .collect();
    write_private_file(
        delta_path,
        &serde_json::to_vec(&json!({
            "schema_version": "rsia.revoke_delta.v1",
            "base_manifest_sha256": hash(&manifest_bytes),
            "namespaces": namespaces,
        }))
        .unwrap(),
    );
}

fn extract_v101_restore_script(root: &Path) -> PathBuf {
    let v101 = root.join("v101-tag");
    let scripts_dir = v101.join("scripts");
    let mig_dst = v101.join("crates/evo-storage/migrations");
    mk_private_dir(&scripts_dir);
    mk_private_dir(&mig_dst);

    let show = Command::new("git")
        .current_dir(repo_root())
        .args(["show", "rsia-v1.0.1-kernel:scripts/restore_backup.py"])
        .output()
        .expect("git show rsia-v1.0.1-kernel:scripts/restore_backup.py");
    assert!(
        show.status.success(),
        "failed to read rsia-v1.0.1-kernel tag script: {}",
        String::from_utf8_lossy(&show.stderr)
    );
    let script_path = scripts_dir.join("restore_backup.py");
    write_private_file(&script_path, &show.stdout);
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700)).unwrap();

    // Copy 0001..0008 SQL files so the v1.0.1 script checks its exact known set.
    let mig_src = repo_root().join("crates/evo-storage/migrations");
    for entry in fs::read_dir(&mig_src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("sql") {
            let name = path.file_name().unwrap().to_str().unwrap();
            let ver: i64 = name.split('_').next().unwrap().parse().unwrap();
            if ver <= 8 {
                fs::copy(&path, mig_dst.join(name)).unwrap();
            }
        }
    }
    script_path
}

async fn apply_real_routing_bind(db_path: &Path) {
    let store = Store::open(db_path).await.unwrap();
    let ctx = admin(NS);
    let reg_req = parse_service_register_request(&json!({
        "request_key": "register-svc-a",
        "service_id": "svc-a",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "http://127.0.0.1:8080/v1/chat/completions",
        "model": "example-model",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "example-account",
        "max_output_tokens": 4096,
        "timeout_ms": 60000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 3,
            "output_micros_per_mtok": 6
        },
        "sampling_support": ["vendor_default_v1"],
        "declared_default_effort": null,
    }))
    .unwrap();
    let mut session = store.session().await.unwrap();
    apply_loopback_request(&mut session, &ctx, &reg_req, 100)
        .await
        .unwrap();
    session.commit().await.unwrap();

    let mut stages = serde_json::Map::new();
    for stage in RoutingStage::ALL {
        stages.insert(stage.as_str().into(), json!({"mode": "none"}));
    }
    stages.insert(
        "reflection".into(),
        json!({"mode": "service", "service_id": "svc-a"}),
    );
    let bind_payload = json!({
        "request_key": "bind-svc-a",
        "expected_current_binding_seq": 0,
        "policy": {
            "schema": "rsia.model_routing_policy.v1",
            "namespace": NS,
            "sampling_profile": "vendor_default_v1",
            "stages": stages,
        }
    });
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![ctx.clone()]).unwrap();
    let outcome = dispatcher
        .execute(&ctx, "service.routing.bind", bind_payload)
        .await
        .expect("service.routing.bind must succeed");
    assert!(matches!(outcome, ManagementOutcome::Command(_)));
    store.close().await;
}

/// Test (a): 0001..0008 upgrade-snapshot + backfilled live DB with no other
/// changes restores cleanly via real `rsia restore-scrub`, marks
/// `upgraded_from == "rsia.backup.v2"`, matches projectable source counts on
/// both projection tables, keeps all 3 routing tables empty, and passes
/// `StartupGate::new`.
#[tokio::test]
async fn test_a_v2_upgrade_snapshot_restores_against_backfilled_live_db_and_passes_gate() {
    let scenario = Phase1UpgradeScenario::new("case-a").await;
    let dest = scenario.root.join("restored-a");
    let out = run_current_restore(
        &scenario.snapshot_dir,
        &dest,
        &scenario.delta_path,
        &scenario.live_db,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert!(
        out.status.success(),
        "restore failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt: Value =
        serde_json::from_slice(&fs::read(dest.join("restore.json")).unwrap()).unwrap();
    assert_eq!(receipt["upgraded_from"], BACKUP_SCHEMA_V2);

    let restored_db = dest.join("rsia.sqlite3");
    assert_eq!(count_rows(&restored_db, "view_candidate_index").await, 2);
    assert_eq!(count_rows(&restored_db, "view_report_index").await, 2);
    for table in ROUTING_TABLES {
        assert_eq!(count_rows(&restored_db, table).await, 0);
    }

    let decision = StartupGate::new(&restored_db, Some(&scenario.live_db))
        .evaluate()
        .await
        .expect("restored directory must pass StartupGate");
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
}

/// Test (b): Same as (a), but live DB projection table has +1 row, -1 row, or
/// a modified digest column -> each isolates without publishing `dest`.
#[tokio::test]
async fn test_b_v2_restore_isolates_on_live_projection_row_count_or_digest_diff() {
    let scenario = Phase1UpgradeScenario::new("case-b").await;
    let d9 = "9".repeat(64);
    let cases = [
        (
            "extra-row",
            format!(
                "INSERT INTO view_candidate_index(namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,report_id,report_digest,profile_id,proposer_actor,state,created_at_ms) \
                 VALUES('default',99,'cand-extra','{d9}','{d9}','{d9}',NULL,NULL,'profile','worker','pending',1700000999000);"
            ),
        ),
        (
            "missing-row",
            "DELETE FROM view_report_index WHERE report_id='rep-complete';".to_owned(),
        ),
        (
            "modified-candidate-digest",
            format!(
                "UPDATE view_candidate_index SET bundle_digest='{d9}' WHERE candidate_id='cand-1';"
            ),
        ),
        (
            "modified-report-digest",
            format!(
                "UPDATE view_report_index SET report_digest='{d9}' WHERE report_id='rep-complete';"
            ),
        ),
    ];
    for (label, stmt) in cases {
        let live_copy = scenario.copy_live(&format!("live-b-{label}"));
        exec_sql(&live_copy, &stmt).await;
        let dest = scenario.root.join(format!("restored-b-{label}"));
        let out = run_current_restore(
            &scenario.snapshot_dir,
            &dest,
            &scenario.delta_path,
            &live_copy,
            Some(Path::new(rsia_bin())),
            false,
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "{label}: expected isolation, got stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !dest.exists(),
            "{label}: isolated restore must not publish dest"
        );
    }

    // Also verify `rsia restore-scrub` invoked directly against a staged v2
    // restored directory refuses and clears `restore.scrub.json` when the live
    // anchor's projection table differs after backfill.
    let staged_direct = scenario.root.join("staged-b-direct");
    let ok_base = run_current_restore(
        &scenario.snapshot_dir,
        &staged_direct,
        &scenario.delta_path,
        &scenario.live_db,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert!(ok_base.status.success());
    let live_diff = scenario.copy_live("live-b-direct-diff");
    exec_sql(
        &live_diff,
        &format!(
            "UPDATE view_candidate_index SET bundle_digest='{d9}' WHERE candidate_id='cand-1';"
        ),
    )
    .await;
    // Reset pending-scrub marker & clear projections so `rsia restore-scrub`
    // re-runs backfill from scratch against the mismatched live anchor.
    let staged_db = staged_direct.join("rsia.sqlite3");
    exec_sql(
        &staged_db,
        "DELETE FROM view_candidate_index; DELETE FROM view_report_index; PRAGMA user_version = 1;",
    )
    .await;
    let direct_scrub = Command::new(rsia_bin())
        .args([
            "restore-scrub",
            "--data-dir",
            staged_direct.to_str().unwrap(),
        ])
        .args(["--trusted-revocations-db", live_diff.to_str().unwrap()])
        .output()
        .expect("run rsia restore-scrub directly");
    assert!(
        !direct_scrub.status.success(),
        "direct rsia restore-scrub must fail post-backfill gate on live projection diff"
    );
    assert!(
        !staged_direct.join("restore.scrub.json").exists(),
        "failed post-backfill gate must clear restore.scrub.json"
    );
}

/// Test (c): Same as (a), live DB revokes a projected candidate source:
/// with matching revoke-delta -> restored projection row is `revoked` and
/// candidate content is physically erased; without delta -> refused.
#[tokio::test]
async fn test_c_v2_restore_with_revoked_projection_row_and_delta_vs_without_delta() {
    let scenario = Phase1UpgradeScenario::new("case-c").await;
    let ctx = admin(NS);
    let store = Store::open(&scenario.live_db).await.unwrap();
    let mut status = LifecycleStore::begin_revoke(
        &ctx,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-cand-1".into(),
        },
        "revoked after upgrade snapshot",
        1_700_000_500,
    )
    .await
    .unwrap();
    let wm_seq = status.watermark_seq;
    let wm_digest = status.watermark_digest.clone();
    while !matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
        status = LifecycleStore::cleanup_step(&ctx, &store, &status.job_id, 64, 1_700_000_501)
            .await
            .unwrap();
    }
    assert_eq!(
        status.state,
        CleanupState::Complete,
        "{:?}",
        status.last_error
    );
    store.close().await;

    assert_eq!(
        query_scalar_string(
            &scenario.live_db,
            "SELECT state FROM view_candidate_index WHERE candidate_id='cand-1'"
        )
        .await,
        "revoked"
    );

    // Without delta (old empty upgrade-snapshot delta) -> must refuse.
    let dest_no_delta = scenario.root.join("restored-c-no-delta");
    let refused = run_current_restore(
        &scenario.snapshot_dir,
        &dest_no_delta,
        &scenario.delta_path,
        &scenario.live_db,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(!dest_no_delta.exists());

    // Build matching revoke-delta for the live tombstone.
    let tombstone_raw = query_scalar_string(
        &scenario.live_db,
        "SELECT body FROM objects WHERE namespace='default' AND kind='tombstone' AND id='run-cand-1'",
    )
    .await;
    let manifest_bytes = fs::read(scenario.snapshot_dir.join("backup-manifest.json")).unwrap();
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let base = &manifest.watermarks[0];
    let delta_with_rev = scenario.root.join("delta-c.json");
    write_private_file(
        &delta_with_rev,
        &serde_json::to_vec(&json!({
            "schema_version": "rsia.revoke_delta.v1",
            "base_manifest_sha256": hash(&manifest_bytes),
            "namespaces": [{
                "namespace": base.namespace,
                "base_seq": base.seq,
                "base_digest": base.digest,
                "events": [{
                    "seq": wm_seq,
                    "previous_digest": base.digest,
                    "digest": wm_digest,
                    "source_kind": "run",
                    "source_id": "run-cand-1",
                    "tombstone_digest": hash(tombstone_raw.as_bytes()),
                    "reason": "revoked after upgrade snapshot",
                    "created_at": 1_700_000_500,
                }],
                "latest_seq": wm_seq,
                "latest_digest": wm_digest,
            }]
        }))
        .unwrap(),
    );

    let dest_ok = scenario.root.join("restored-c-ok");
    let ok = run_current_restore(
        &scenario.snapshot_dir,
        &dest_ok,
        &delta_with_rev,
        &scenario.live_db,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert!(
        ok.status.success(),
        "restore with delta failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    let restored_db = dest_ok.join("rsia.sqlite3");
    assert_eq!(
        query_scalar_string(
            &restored_db,
            "SELECT state FROM view_candidate_index WHERE candidate_id='cand-1'"
        )
        .await,
        "revoked"
    );
    assert_eq!(
        query_scalar_string(
            &restored_db,
            "SELECT state FROM view_candidate_index WHERE candidate_id='cand-2'"
        )
        .await,
        "pending"
    );
    let cand1_body: Value = serde_json::from_str(
        &query_scalar_string(
            &restored_db,
            "SELECT body FROM objects WHERE namespace='default' AND kind='artifact' AND id='cand-1'",
        )
        .await,
    )
    .unwrap();
    assert_eq!(cand1_body["schema_version"], "rsia.redacted.v1");
    let raw_bytes = fs::read(&restored_db).unwrap();
    assert!(
        !raw_bytes
            .windows(SECRET_CAND_1.len())
            .any(|w| w == SECRET_CAND_1.as_bytes()),
        "revoked candidate content must be physically scrubbed from restored SQLite bytes"
    );
    assert!(
        raw_bytes
            .windows(SECRET_CAND_2.len())
            .any(|w| w == SECRET_CAND_2.as_bytes()),
        "unrevoked candidate content must remain intact"
    );
    let decision = StartupGate::new(&restored_db, Some(&scenario.live_db))
        .evaluate()
        .await
        .expect("restored revoked DB must pass StartupGate");
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
}

/// Test (d): Skipping projection backfill (--defer-scrub or a stub --rsia-bin
/// that omits backfill) or failing --rsia-bin must never publish `dest`.
#[tokio::test]
async fn test_d_v2_restore_does_not_publish_when_backfill_skipped_or_fails() {
    let scenario = Phase1UpgradeScenario::new("case-d").await;

    // 1. --defer-scrub skips backfill against already-backfilled live DB -> isolated.
    let dest_defer = scenario.root.join("restored-d-defer");
    let out_defer = run_current_restore(
        &scenario.snapshot_dir,
        &dest_defer,
        &scenario.delta_path,
        &scenario.live_db,
        None,
        true,
    );
    assert_eq!(out_defer.status.code(), Some(1));
    assert!(!dest_defer.exists());

    // 2. Stub --rsia-bin clears pending-scrub marker & writes receipt WITHOUT backfilling -> isolated.
    let stub_skip = scenario.root.join("stub-skip-backfill");
    write_private_file(
        &stub_skip,
        br#"#!/usr/bin/env python3
import hashlib, json, os, sqlite3, sys
from pathlib import Path
args = sys.argv[1:]
data_dir = Path(args[args.index("--data-dir") + 1])
con = sqlite3.connect(data_dir / "rsia.sqlite3")
con.execute("PRAGMA user_version = 0")
con.commit()
con.close()
sha = hashlib.sha256((data_dir / "restore.json").read_bytes()).hexdigest()
scrub = data_dir / "restore.scrub.json"
with os.fdopen(os.open(scrub, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as h:
    h.write(json.dumps({"format": "restore_scrub_v1", "receipt_sha256": sha, "scrubbed_at": 1, "scope": "local_only_not_for_export"}) + "\n")
print("{}")
"#,
    );
    fs::set_permissions(&stub_skip, fs::Permissions::from_mode(0o700)).unwrap();
    let dest_skip = scenario.root.join("restored-d-skip");
    let out_skip = run_current_restore(
        &scenario.snapshot_dir,
        &dest_skip,
        &scenario.delta_path,
        &scenario.live_db,
        Some(&stub_skip),
        false,
    );
    assert_eq!(out_skip.status.code(), Some(1));
    assert!(!dest_skip.exists());

    // 3. Failing --rsia-bin (exits non-zero) -> isolated.
    let stub_fail = scenario.root.join("stub-fail-backfill");
    write_private_file(
        &stub_fail,
        b"#!/usr/bin/env python3\nimport sys; sys.stderr.write('backfill failed\\n'); raise SystemExit(1)\n",
    );
    fs::set_permissions(&stub_fail, fs::Permissions::from_mode(0o700)).unwrap();
    let dest_fail = scenario.root.join("restored-d-fail");
    let out_fail = run_current_restore(
        &scenario.snapshot_dir,
        &dest_fail,
        &scenario.delta_path,
        &scenario.live_db,
        Some(&stub_fail),
        false,
    );
    assert_eq!(out_fail.status.code(), Some(1));
    assert!(!dest_fail.exists());
}

/// Test (e): Real routing bind via `ManagementDispatcher` (`service.routing.bind`)
/// after backup is refused for BOTH v2 (0001..0008) and v3 (0001..0010) backups
/// by BOTH `restore_backup.py` and `StartupGate::new`.
#[tokio::test]
async fn test_e_real_routing_bind_after_backup_refused_for_v2_and_v3_by_script_and_gate() {
    // Part 1: v2 (0001..0008) backup vs live DB after real routing bind.
    let scenario = Phase1UpgradeScenario::new("case-e-v2").await;
    let pre_bind_restored = scenario.root.join("restored-e-v2-pre");
    let ok = run_current_restore(
        &scenario.snapshot_dir,
        &pre_bind_restored,
        &scenario.delta_path,
        &scenario.live_db,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    apply_real_routing_bind(&scenario.live_db).await;
    assert_eq!(
        count_rows(&scenario.live_db, "model_routing_bindings").await,
        1
    );
    assert_eq!(
        count_rows(&scenario.live_db, "model_routing_policies").await,
        1
    );
    assert_eq!(
        count_rows(&scenario.live_db, "model_service_registrations").await,
        1
    );

    let dest_v2 = scenario.root.join("restored-e-v2-post");
    let ref_v2 = run_current_restore(
        &scenario.snapshot_dir,
        &dest_v2,
        &scenario.delta_path,
        &scenario.live_db,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert_eq!(ref_v2.status.code(), Some(1));
    assert!(!dest_v2.exists());
    let gate_v2 = StartupGate::new(
        &pre_bind_restored.join("rsia.sqlite3"),
        Some(&scenario.live_db),
    )
    .evaluate()
    .await;
    assert!(
        matches!(gate_v2, Err(StartupGateError::Quarantine(ref msg)) if msg.contains("model routing tables differ")),
        "expected routing quarantine on v2 restored dir, got {gate_v2:?}"
    );

    // Part 2: v3 (0001..0010) backup via Store::backup vs live DB after real routing bind.
    let scratch_v3 = Scratch::new("case-e-v3");
    let live_v3_dir = scratch_v3.0.join("live");
    mk_private_dir(&live_v3_dir);
    let live_v3 = live_v3_dir.join("rsia.sqlite3");
    {
        let store = Store::open(&live_v3).await.unwrap();
        let ctx = admin(NS);
        let mut session = store.session().await.unwrap();
        session
            .bump_watermark(&ctx, &digest("wm-v3"))
            .await
            .unwrap();
        session
            .put(
                &ctx,
                "artifact",
                "seed-v3",
                "admin",
                &json!({"id": "seed-v3"}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        store
            .backup(&ctx, BackupName::parse("snap-v3").unwrap())
            .unwrap()
            .complete()
            .await
            .unwrap();
        store.close().await;
    }
    let backup_v3 = live_v3_dir.join("backups/snap-v3");
    let delta_v3 = scratch_v3.0.join("delta-v3.json");
    write_empty_delta(&backup_v3, &delta_v3);

    let pre_bind_v3 = scratch_v3.0.join("restored-v3-pre");
    let ok_v3 = run_current_restore(
        &backup_v3,
        &pre_bind_v3,
        &delta_v3,
        &live_v3,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert!(
        ok_v3.status.success(),
        "{}",
        String::from_utf8_lossy(&ok_v3.stderr)
    );

    apply_real_routing_bind(&live_v3).await;
    let dest_v3 = scratch_v3.0.join("restored-v3-post");
    let ref_v3 = run_current_restore(
        &backup_v3,
        &dest_v3,
        &delta_v3,
        &live_v3,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert_eq!(ref_v3.status.code(), Some(1));
    assert!(!dest_v3.exists());
    let gate_v3 = StartupGate::new(&pre_bind_v3.join("rsia.sqlite3"), Some(&live_v3))
        .evaluate()
        .await;
    assert!(
        matches!(gate_v3, Err(StartupGateError::Quarantine(ref msg)) if msg.contains("model routing tables differ")),
        "expected routing quarantine on v3 restored dir, got {gate_v3:?}"
    );
}

/// Test (g): `upgrade-snapshot` on a 0001..0008 directory writes `rsia.backup.v2`
/// and is restorable by BOTH the `rsia-v1.0.1-kernel` tag script and the current
/// `scripts/restore_backup.py`.
#[tokio::test]
async fn test_g_v2_upgrade_snapshot_restorable_by_old_release_tag_and_current_script() {
    let scenario = Phase1UpgradeScenario::new("case-g").await;
    let old_script = extract_v101_restore_script(&scenario.root);

    // 1. Old release-tag script restores the v2 upgrade-snapshot cleanly.
    let anchor_phase1_dir = scenario.root.join("anchor-phase1");
    mk_private_dir(&anchor_phase1_dir);
    let anchor_phase1 = anchor_phase1_dir.join("rsia.sqlite3");
    fs::copy(&scenario.phase1_db, &anchor_phase1).unwrap();
    fs::set_permissions(&anchor_phase1, fs::Permissions::from_mode(0o600)).unwrap();

    let dest_old = scenario.root.join("restored-by-v101");
    let out_old = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(&old_script)
        .args(["--backup", scenario.snapshot_dir.to_str().unwrap()])
        .args(["--dest", dest_old.to_str().unwrap()])
        .args(["--revoke-delta", scenario.delta_path.to_str().unwrap()])
        .args(["--trusted-revocations-db", anchor_phase1.to_str().unwrap()])
        .output()
        .expect("run rsia-v1.0.1-kernel restore_backup.py");
    assert!(
        out_old.status.success(),
        "v1.0.1 script failed on v2 snapshot: stdout={} stderr={}",
        String::from_utf8_lossy(&out_old.stdout),
        String::from_utf8_lossy(&out_old.stderr)
    );
    assert!(dest_old.join("rsia.sqlite3").is_file());

    // 2. Current script also restores the exact same v2 snapshot against the upgraded live DB.
    let dest_new = scenario.root.join("restored-by-current");
    let out_new = run_current_restore(
        &scenario.snapshot_dir,
        &dest_new,
        &scenario.delta_path,
        &scenario.live_db,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert!(
        out_new.status.success(),
        "current script failed on v2 snapshot: stdout={} stderr={}",
        String::from_utf8_lossy(&out_new.stdout),
        String::from_utf8_lossy(&out_new.stderr)
    );
    let decision = StartupGate::new(&dest_new.join("rsia.sqlite3"), Some(&scenario.live_db))
        .evaluate()
        .await
        .unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
}

/// Test (h): Backup on a database carrying migration 0009+ writes `rsia.backup.v3`;
/// the `rsia-v1.0.1-kernel` tag script rejects it and creates no destination or DB files.
#[tokio::test]
async fn test_h_v3_backup_on_0009_db_rejected_by_old_release_tag_with_zero_files() {
    let scratch = Scratch::new("case-h");
    let live_dir = scratch.0.join("live");
    mk_private_dir(&live_dir);
    let live_db = live_dir.join("rsia.sqlite3");
    {
        let store = Store::open(&live_db).await.unwrap();
        let ctx = admin(NS);
        let mut session = store.session().await.unwrap();
        session.bump_watermark(&ctx, &digest("wm-h")).await.unwrap();
        session
            .put(
                &ctx,
                "artifact",
                "seed-h",
                "admin",
                &json!({"id": "seed-h"}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        store
            .backup(&ctx, BackupName::parse("snap-v3").unwrap())
            .unwrap()
            .complete()
            .await
            .unwrap();
        store.close().await;
    }
    let backup_dir = live_dir.join("backups/snap-v3");
    let manifest: BackupManifest =
        serde_json::from_slice(&fs::read(backup_dir.join("backup-manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest.schema_version, BACKUP_SCHEMA);

    let delta = scratch.0.join("delta-h.json");
    write_empty_delta(&backup_dir, &delta);
    let old_script = extract_v101_restore_script(&scratch.0);

    let target_parent = scratch.0.join("target-parent");
    mk_private_dir(&target_parent);
    let dest = target_parent.join("restored-v3-by-old");
    let out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(&old_script)
        .args(["--backup", backup_dir.to_str().unwrap()])
        .args(["--dest", dest.to_str().unwrap()])
        .args(["--revoke-delta", delta.to_str().unwrap()])
        .args(["--trusted-revocations-db", live_db.to_str().unwrap()])
        .output()
        .expect("run v1.0.1 script against v3 backup");
    assert_eq!(
        out.status.code(),
        Some(1),
        "v1.0.1 script must reject v3 backup: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("incomplete or unsupported backup"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dest.exists());
    assert_eq!(
        fs::read_dir(&target_parent).unwrap().count(),
        0,
        "rejected v1.0.1 restore must create zero files or staging dirs"
    );
}

/// Test (i): All five conditions of the `backup.create` job exemption pass
/// together and each individual negation isolates in BOTH `restore_backup.py`
/// and `StartupGate::new`.
#[tokio::test]
async fn test_i_backup_create_exemption_all_five_conditions_script_and_gate() {
    let scratch = Scratch::new("case-i");
    let live_dir = scratch.0.join("live");
    mk_private_dir(&live_dir);
    let live_db = live_dir.join("rsia.sqlite3");

    let preparing = json!({
        "id": "bk-1",
        "schema_version": "rsia.management_job.v2",
        "operation": "backup.create",
        "request_key": "rk-bk-1",
        "payload_digest": "b".repeat(64),
        "owner_actor": "admin",
        "owner_role": "admin",
        "state": "running",
        "step": "claimed",
        "private_input_ref": "priv-bk-1",
        "result": null,
        "error_code": null,
        "cancel_requested": false,
        "lease_token": "lease-1",
        "lease_until": 300,
        "generation": 1,
        "diagnostics": [],
        "created_at": 123,
        "backup": {
            "phase": "preparing",
            "durability": "unverified",
            "snapshot_generation": 1,
            "snapshot_lease_token": "lease-1",
        }
    });
    let done = |sha: &str| {
        json!({
            "id": "bk-1",
            "schema_version": "rsia.management_job.v2",
            "operation": "backup.create",
            "request_key": "rk-bk-1",
            "payload_digest": "b".repeat(64),
            "owner_actor": "admin",
            "owner_role": "admin",
            "state": "succeeded",
            "step": "backup_published",
            "private_input_ref": "priv-bk-1",
            "result": {
                "result": "backup_created",
                "relative_name": "snap-i",
                "manifest_sha256": sha,
                "durability": "verified",
            },
            "error_code": null,
            "cancel_requested": false,
            "lease_token": null,
            "lease_until": 0,
            "generation": 1,
            "diagnostics": [],
            "created_at": 123,
            "backup": {
                "phase": "published",
                "durability": "verified",
                "snapshot_generation": 1,
                "snapshot_lease_token": null,
                "manifest_sha256": sha,
            }
        })
    };

    {
        let store = Store::open(&live_db).await.unwrap();
        let ctx = admin(NS);
        let mut session = store.session().await.unwrap();
        session.bump_watermark(&ctx, &digest("wm-i")).await.unwrap();
        session
            .put(&ctx, "job", "bk-1", "admin", &preparing)
            .await
            .unwrap();
        session.commit().await.unwrap();
        store
            .backup(&ctx, BackupName::parse("snap-i").unwrap())
            .unwrap()
            .complete()
            .await
            .unwrap();
        store.close().await;
    }
    let backup_dir = live_dir.join("backups/snap-i");
    let manifest_sha = hash(&fs::read(backup_dir.join("backup-manifest.json")).unwrap());
    let delta = scratch.0.join("delta-i.json");
    write_empty_delta(&backup_dir, &delta);

    let put_job_sql = |body: &Value| {
        let escaped = serde_json::to_string(body).unwrap().replace('\'', "''");
        format!(
            "UPDATE objects SET body='{escaped}' WHERE namespace='default' AND kind='job' AND id='bk-1';"
        )
    };

    // Positive: all five conditions hold -> both restore_backup.py and StartupGate pass.
    let anchor_ok_dir = scratch.0.join("anchor-ok");
    mk_private_dir(&anchor_ok_dir);
    let anchor_ok = anchor_ok_dir.join("rsia.sqlite3");
    fs::copy(&live_db, &anchor_ok).unwrap();
    fs::set_permissions(&anchor_ok, fs::Permissions::from_mode(0o600)).unwrap();
    exec_sql(&anchor_ok, &put_job_sql(&done(&manifest_sha))).await;

    let restored_ok = scratch.0.join("restored-i-ok");
    let out_ok = run_current_restore(
        &backup_dir,
        &restored_ok,
        &delta,
        &anchor_ok,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert!(
        out_ok.status.success(),
        "valid backup.create exemption must pass: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ok.stdout),
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let decision = StartupGate::new(&restored_ok.join("rsia.sqlite3"), Some(&anchor_ok))
        .evaluate()
        .await
        .unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);

    // Negate each of conditions (1) operation, (2) identity fields,
    // (4) trusted Succeeded/Verified, and (5) manifest_sha256.
    let mut negations: Vec<(&str, Value)> = Vec::new();
    {
        let mut op = done(&manifest_sha);
        op["operation"] = json!("source.revoke");
        negations.push(("cond1-operation", op));
    }
    for (field, val) in [
        ("request_key", json!("rk-other")),
        ("payload_digest", json!("c".repeat(64))),
        ("owner_actor", json!("other-admin")),
        ("owner_role", json!("host")),
        ("private_input_ref", json!("priv-other")),
        ("created_at", json!(999)),
    ] {
        let mut id_bad = done(&manifest_sha);
        id_bad[field] = val;
        negations.push((field, id_bad));
    }
    {
        let mut state_bad = done(&manifest_sha);
        state_bad["state"] = json!("blocked");
        state_bad["result"]["durability"] = json!("unverified");
        state_bad["backup"]["durability"] = json!("unverified");
        negations.push(("cond4-blocked-unverified", state_bad));
    }
    {
        let mut dur_bad = done(&manifest_sha);
        dur_bad["result"]["durability"] = json!("unverified");
        dur_bad["backup"]["durability"] = json!("unverified");
        negations.push(("cond4-succeeded-unverified", dur_bad));
    }
    {
        let mut sha_bad = done(&"f".repeat(64));
        sha_bad["result"]["manifest_sha256"] = json!("f".repeat(64));
        negations.push(("cond5-manifest-sha", sha_bad));
    }

    for (label, bad_anchor_job) in negations {
        let dir = scratch.0.join(format!("anchor-bad-{label}"));
        mk_private_dir(&dir);
        let anchor = dir.join("rsia.sqlite3");
        fs::copy(&live_db, &anchor).unwrap();
        fs::set_permissions(&anchor, fs::Permissions::from_mode(0o600)).unwrap();
        exec_sql(&anchor, &put_job_sql(&bad_anchor_job)).await;

        let dest = scratch.0.join(format!("restored-bad-{label}"));
        let out = run_current_restore(
            &backup_dir,
            &dest,
            &delta,
            &anchor,
            Some(Path::new(rsia_bin())),
            false,
        );
        assert_eq!(out.status.code(), Some(1), "{label} must isolate in script");
        assert!(!dest.exists(), "{label} must not publish dest");

        let gate = StartupGate::new(&restored_ok.join("rsia.sqlite3"), Some(&anchor))
            .evaluate()
            .await;
        assert!(
            matches!(gate, Err(StartupGateError::Quarantine(_))),
            "{label} must quarantine in StartupGate, got {gate:?}"
        );
    }

    // Condition (3): backup side phase != preparing -> isolated by both script and StartupGate.
    let mut prepared = preparing.clone();
    prepared["backup"]["phase"] = json!("prepared");
    exec_sql(&live_db, &put_job_sql(&prepared)).await;
    {
        let store = Store::open(&live_db).await.unwrap();
        store
            .backup(&admin(NS), BackupName::parse("snap-i-prepared").unwrap())
            .unwrap()
            .complete()
            .await
            .unwrap();
        store.close().await;
    }
    let backup_prep = live_dir.join("backups/snap-i-prepared");
    let sha_prep = hash(&fs::read(backup_prep.join("backup-manifest.json")).unwrap());
    let delta_prep = scratch.0.join("delta-i-prep.json");
    write_empty_delta(&backup_prep, &delta_prep);
    let anchor_prep_dir = scratch.0.join("anchor-prep");
    mk_private_dir(&anchor_prep_dir);
    let anchor_prep = anchor_prep_dir.join("rsia.sqlite3");
    fs::copy(&live_db, &anchor_prep).unwrap();
    fs::set_permissions(&anchor_prep, fs::Permissions::from_mode(0o600)).unwrap();
    exec_sql(&anchor_prep, &put_job_sql(&done(&sha_prep))).await;

    let dest_prep = scratch.0.join("restored-i-prep");
    let out_prep = run_current_restore(
        &backup_prep,
        &dest_prep,
        &delta_prep,
        &anchor_prep,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert_eq!(out_prep.status.code(), Some(1));
    assert!(!dest_prep.exists());
    exec_sql(&restored_ok.join("rsia.sqlite3"), &put_job_sql(&prepared)).await;
    let gate_prep = StartupGate::new(&restored_ok.join("rsia.sqlite3"), Some(&anchor_ok))
        .evaluate()
        .await;
    assert!(matches!(gate_prep, Err(StartupGateError::Quarantine(_))));
}

/// Test (j): v2 manifest without a level-0 watermark row while live DB has
/// backfilled level-0 -> accepted (not falsely rejected) and passes StartupGate;
/// out-of-manifest namespace on live DB (revoked/unwatermarked/protected, or
/// under a v2 receipt) -> refused.
#[tokio::test]
async fn test_j_v2_manifest_level0_and_out_of_manifest_namespaces_script_and_gate() {
    let scenario = Phase1UpgradeScenario::new("case-j").await;
    let zero_digest = "0".repeat(64);

    // 1. Live DB has a level-0 watermark row for a namespace absent from the v2 manifest -> accepted.
    let live_l0 = scenario.copy_live("live-j-l0");
    exec_sql(
        &live_l0,
        &format!("INSERT INTO revoke_watermark(namespace, seq, digest) VALUES('ns-zero', 0, '{zero_digest}');"),
    )
    .await;
    let dest_ok = scenario.root.join("restored-j-l0");
    let ok = run_current_restore(
        &scenario.snapshot_dir,
        &dest_ok,
        &scenario.delta_path,
        &live_l0,
        Some(Path::new(rsia_bin())),
        false,
    );
    assert!(
        ok.status.success(),
        "level-0 backfilled namespace must not be falsely rejected: stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    let receipt: Value =
        serde_json::from_slice(&fs::read(dest_ok.join("restore.json")).unwrap()).unwrap();
    assert_eq!(receipt["upgraded_from"], BACKUP_SCHEMA_V2);
    assert_eq!(receipt["new_namespaces"], json!(["ns-zero"]));
    let decision = StartupGate::new(&dest_ok.join("rsia.sqlite3"), Some(&live_l0))
        .evaluate()
        .await
        .unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);

    // 2. Out-of-manifest namespace on live DB violating level-0 -> refused by script and StartupGate.
    let one_digest = "1".repeat(64);
    for (label, stmt) in [
        (
            "revoked-seq",
            format!(
                "INSERT INTO revoke_watermark(namespace, seq, digest) VALUES('ns-extra', 1, '{one_digest}');"
            ),
        ),
        (
            "missing-watermark",
            "INSERT INTO objects(namespace, kind, id, owner, body) VALUES('ns-extra', 'artifact', 'a1', 'admin', '{\"id\":\"a1\"}');"
                .to_owned(),
        ),
        (
            "protected-fact",
            format!(
                "INSERT INTO revoke_watermark(namespace, seq, digest) VALUES('ns-extra', 0, '{zero_digest}');\
                 INSERT INTO objects(namespace, kind, id, owner, body) VALUES('ns-extra', 'budget', 'b1', 'admin', '{{\"id\":\"b1\"}}');"
            ),
        ),
    ] {
        let live_bad = scenario.copy_live(&format!("live-j-{label}"));
        exec_sql(&live_bad, &stmt).await;
        let dest_bad = scenario.root.join(format!("restored-j-{label}"));
        let out_bad = run_current_restore(
            &scenario.snapshot_dir,
            &dest_bad,
            &scenario.delta_path,
            &live_bad,
            Some(Path::new(rsia_bin())),
            false,
        );
        assert_eq!(out_bad.status.code(), Some(1), "{label} must isolate");
        assert!(!dest_bad.exists(), "{label} must not publish dest");

        let gate_bad = StartupGate::new(&dest_ok.join("rsia.sqlite3"), Some(&live_bad))
            .evaluate()
            .await;
        assert!(
            matches!(gate_bad, Err(StartupGateError::Quarantine(_))),
            "{label} must quarantine in StartupGate, got {gate_bad:?}"
        );
    }

    // 3. Under a v2 restore receipt, any out-of-manifest namespace in live DB -> refused by StartupGate.
    let v2_receipt = json!({
        "schema_version": "rsia.restore_receipt.v2",
        "backup_manifest_sha256": receipt["backup_manifest_sha256"],
        "replayed_revoke_events": 0,
        "isolated": false,
        "trusted_anchor": receipt["trusted_anchor"],
        "receipt_scope": "local_only_not_for_export",
    });
    write_private_file(
        &dest_ok.join("restore.json"),
        &serde_json::to_vec(&v2_receipt).unwrap(),
    );
    evo_engine::startup_gate::write_restore_scrub_receipt(&dest_ok.join("rsia.sqlite3")).unwrap();
    let gate_v2 = StartupGate::new(&dest_ok.join("rsia.sqlite3"), Some(&live_l0))
        .evaluate()
        .await;
    assert!(
        matches!(gate_v2, Err(StartupGateError::Quarantine(ref msg)) if msg.contains("new namespace")),
        "v2 receipt must refuse out-of-manifest namespace in live DB, got {gate_v2:?}"
    );
}
