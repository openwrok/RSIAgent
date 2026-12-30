//! Integration tests for read-only Phase-1 upgrade hard-blocker and advisory
//! scanning (`plan2:AM-59`, `plan2:D-119`, `plan2:A1-21`).

use evo_core::hash;
use evo_storage::upgrade_scan::{UpgradeAdvisory, UpgradeHardBlocker, scan_upgrade_directory_at};
use serde_json::{Value, json};
use sqlx::{
    ConnectOptions, Connection, SqliteConnection,
    sqlite::{SqliteConnectOptions, SqliteJournalMode},
};
use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const PHASE1_MIGRATIONS: &[(i64, &str, &str)] = &[
    (1, "runtime", include_str!("../migrations/0001_runtime.sql")),
    (
        2,
        "revoke_graph",
        include_str!("../migrations/0002_revoke_graph.sql"),
    ),
    (
        4,
        "replay_worlds",
        include_str!("../migrations/0004_replay_worlds.sql"),
    ),
    (
        5,
        "root_budget",
        include_str!("../migrations/0005_root_budget.sql"),
    ),
    (
        6,
        "revoke_cleanup",
        include_str!("../migrations/0006_revoke_cleanup.sql"),
    ),
    (
        7,
        "formal_parent_kind",
        include_str!("../migrations/0007_formal_parent_kind.sql"),
    ),
    (
        8,
        "root_stage_plan",
        include_str!("../migrations/0008_root_stage_plan.sql"),
    ),
];

const FIXED_NOW_MS: i64 = 1_800_000_000_000;
const FIXED_TS_S: i64 = 1_790_000_000;

struct Phase1Fixture {
    dir: TempDir,
}

impl Phase1Fixture {
    async fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        #[cfg(unix)]
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod dir");
        let db = dir.path().join("rsia.sqlite3");
        let mut conn = SqliteConnectOptions::new()
            .filename(&db)
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .connect()
            .await
            .expect("open phase1 db");

        sqlx::query(
            "CREATE TABLE _sqlx_migrations (
                version BIGINT PRIMARY KEY,
                description TEXT NOT NULL,
                installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN NOT NULL,
                checksum BLOB NOT NULL,
                execution_time BIGINT NOT NULL
            )",
        )
        .execute(&mut conn)
        .await
        .expect("create _sqlx_migrations");

        let compiled = sqlx::migrate!("./migrations");
        for &(version, _name, sql) in PHASE1_MIGRATIONS {
            sqlx::raw_sql(sql)
                .execute(&mut conn)
                .await
                .unwrap_or_else(|e| panic!("apply phase1 migration {version}: {e}"));
            let m = compiled
                .iter()
                .find(|m| m.version == version)
                .expect("compiled migration");
            sqlx::query(
                "INSERT INTO _sqlx_migrations(version, description, installed_on, success, checksum, execution_time)
                 VALUES(?, ?, '2026-01-01 00:00:00', 1, ?, 1)",
            )
            .bind(m.version)
            .bind(m.description.as_ref())
            .bind(m.checksum.as_ref())
            .execute(&mut conn)
            .await
            .expect("record migration");
        }

        // Checkpoint WAL so the fixture starts cleanly with no sidecars.
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut conn)
            .await
            .expect("checkpoint");
        conn.close().await.expect("close");
        #[cfg(unix)]
        fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).expect("chmod db");
        let _ = fs::remove_file(dir.path().join("rsia.sqlite3-wal"));
        let _ = fs::remove_file(dir.path().join("rsia.sqlite3-shm"));
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn db_path(&self) -> PathBuf {
        self.dir.path().join("rsia.sqlite3")
    }

    async fn open_rw(&self) -> SqliteConnection {
        SqliteConnectOptions::new()
            .filename(self.db_path())
            .create_if_missing(false)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .connect()
            .await
            .expect("open rw")
    }

    async fn close_clean(&self, mut conn: SqliteConnection) {
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut conn)
            .await
            .expect("checkpoint");
        conn.close().await.expect("close");
        let _ = fs::remove_file(self.dir.path().join("rsia.sqlite3-wal"));
        let _ = fs::remove_file(self.dir.path().join("rsia.sqlite3-shm"));
    }

    async fn insert_object(
        &self,
        conn: &mut SqliteConnection,
        ns: &str,
        kind: &str,
        id: &str,
        body: &Value,
    ) {
        sqlx::query(
            "INSERT INTO objects(namespace, kind, id, owner, body) VALUES(?, ?, ?, 'admin', ?)",
        )
        .bind(ns)
        .bind(kind)
        .bind(id)
        .bind(serde_json::to_string(body).unwrap())
        .execute(&mut *conn)
        .await
        .expect("insert object");
    }

    async fn insert_watermark(
        &self,
        conn: &mut SqliteConnection,
        ns: &str,
        seq: i64,
        digest: &str,
    ) {
        sqlx::query("INSERT INTO revoke_watermark(namespace, seq, digest) VALUES(?, ?, ?)")
            .bind(ns)
            .bind(seq)
            .bind(digest)
            .execute(&mut *conn)
            .await
            .expect("insert watermark");
    }

    async fn append_valid_audit(
        &self,
        conn: &mut SqliteConnection,
        ns: &str,
        seq: i64,
        prev: &str,
        op: &str,
        entity: &str,
    ) -> String {
        let payload = serde_json::to_string(&json!({
            "actor": "service-admin",
            "role": "admin",
            "operation": op,
            "entity": entity,
            "timestamp": FIXED_TS_S,
        }))
        .unwrap();
        let digest = hash(format!("{prev}\n{payload}").as_bytes());
        sqlx::query(
            "INSERT INTO audit(namespace, seq, payload, previous_hash, digest) VALUES(?, ?, ?, ?, ?)",
        )
        .bind(ns)
        .bind(seq)
        .bind(&payload)
        .bind(prev)
        .bind(&digest)
        .execute(&mut *conn)
        .await
        .expect("insert audit");
        digest
    }

    async fn insert_budget_root(&self, conn: &mut SqliteConnection, scope: &str, ns: &str) {
        sqlx::query(
            "INSERT INTO root_budgets(
                billing_scope, root_budget_id, authorizing_namespace, currency,
                pricing_version, payment_subject, authorization_receipt_digest,
                per_call_cap_micros, total_limit_micros, created_at
             ) VALUES(?, ?, ?, 'USD', 'v1', 'owner', ?, 100000, 1000000, ?)",
        )
        .bind(scope)
        .bind(format!("rb-{scope}"))
        .bind(ns)
        .bind("a".repeat(64))
        .bind(FIXED_TS_S)
        .execute(&mut *conn)
        .await
        .expect("insert root_budget");
        sqlx::query("INSERT INTO root_budget_namespaces(billing_scope, namespace) VALUES(?, ?)")
            .bind(scope)
            .bind(ns)
            .execute(&mut *conn)
            .await
            .expect("insert root_budget_namespaces");
        sqlx::query(
            "INSERT INTO root_budget_dispatch_groups(billing_scope, dispatch_group_id, owner_namespace, created_at)
             VALUES(?, 'dg-1', ?, ?)",
        )
        .bind(scope)
        .bind(ns)
        .bind(FIXED_TS_S)
        .execute(&mut *conn)
        .await
        .expect("insert dispatch group");
    }

    async fn insert_budget_call(
        conn: &mut SqliteConnection,
        scope: &str,
        call_id: &str,
        state: &str,
        dispatch_id: Option<&str>,
        execution_closed: i64,
        lease_until: i64,
    ) {
        let (closed_at, close_reason): (Option<i64>, Option<&str>) =
            if execution_closed == 1 && dispatch_id.is_some() {
                (Some(FIXED_TS_S), Some("done"))
            } else {
                (None, None)
            };
        sqlx::query(
            "INSERT INTO root_budget_calls(
                billing_scope, call_id, dispatch_group_id, namespace, stage,
                actual_input_digest, reserved_micros, state, lease_token,
                lease_epoch, lease_until, dispatch_id, execution_closed,
                execution_closed_at, execution_close_reason, created_at
             ) VALUES(?, ?, 'dg-1', 'ns_a', 'search', ?, 100, ?, 'lt-1', 1, ?, ?, ?, ?, ?, ?)",
        )
        .bind(scope)
        .bind(call_id)
        .bind("0".repeat(64))
        .bind(state)
        .bind(lease_until)
        .bind(dispatch_id)
        .bind(execution_closed)
        .bind(closed_at)
        .bind(close_reason)
        .bind(FIXED_TS_S)
        .execute(&mut *conn)
        .await
        .expect("insert budget call");
    }
}

fn directory_snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(entry.path()).expect("meta");
        if meta.is_file() {
            out.insert(name, fs::read(entry.path()).expect("read"));
        } else {
            out.insert(format!("{name}/"), Vec::new());
        }
    }
    out
}

fn valid_management_job(id: &str, op: &str, state: &str) -> Value {
    json!({
        "id": id,
        "schema_version": "rsia.management_job.v2",
        "operation": op,
        "request_key": format!("rk-{id}"),
        "payload_digest": "a".repeat(64),
        "owner_actor": "service-admin",
        "owner_role": "admin",
        "state": state,
        "step": state,
        "private_input_ref": format!("priv-{id}"),
        "result": null,
        "error_code": null,
        "cancel_requested": false,
        "lease_token": null,
        "lease_until": 0,
        "generation": 1,
        "diagnostics": [],
        "created_at": FIXED_TS_S
    })
}

fn valid_trusted_run_body(id: &str) -> Value {
    json!({
        "schema_version": "rsia.optimization.source.v1",
        "record": {
            "id": id,
            "body": id.as_bytes(),
            "parent_family": format!("family-{id}"),
            "task_origin": "trusted_run",
            "execution_attestation": "trusted_host",
            "purpose": "development"
        },
        "trace": {
            "run_id": id,
            "parent_family": format!("family-{id}"),
            "source_digest": hash(id.as_bytes()),
            "purpose": "development",
            "outcome": "success",
            "diagnosis": null,
            "excerpt": id,
            "seed": 1
        },
        "excerpt_start": 0,
        "excerpt_end": id.len()
    })
}

fn valid_service_run_body(id: &str, snapshot_id: &str) -> Value {
    json!({
        "id": id,
        "owner": "http-agent",
        "goal": "test goal",
        "snapshot_id": snapshot_id,
        "improver_version": "0.2.0",
        "capabilities": ["fs_read"],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": FIXED_TS_S
    })
}

#[tokio::test]
async fn clean_phase1_directory_passes_lists_missing_watermarks_and_writes_zero_bytes() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_object(&mut conn, "ns_obj", "artifact", "n1", &json!({"k": 1}))
        .await;
    fix.append_valid_audit(&mut conn, "ns_audit", 1, "", "host.register", "e1")
        .await;
    fix.insert_budget_root(&mut conn, "scope-1", "ns_budget")
        .await;
    fix.insert_object(&mut conn, "ns_has_wm", "artifact", "n2", &json!({"k": 2}))
        .await;
    fix.insert_watermark(&mut conn, "ns_has_wm", 0, &"0".repeat(64))
        .await;
    fix.close_clean(conn).await;

    let before = directory_snapshot(fix.path());
    let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
    let after = directory_snapshot(fix.path());

    assert_eq!(
        before, after,
        "read-only scan must leave directory byte-for-byte unchanged"
    );
    assert!(!fix.path().join(".rsia.lock").exists());
    assert!(!fix.path().join("rsia.sqlite3-wal").exists());
    assert!(!fix.path().join("rsia.sqlite3-shm").exists());
    assert!(report.hard_blockers.is_empty(), "{report:?}");
    assert_eq!(
        report.namespaces_needing_level0_watermark,
        vec!["ns_audit", "ns_budget", "ns_obj"]
    );
}

#[tokio::test]
async fn missing_watermark_hard_refusal_traces_all_five_are_caught_and_non_triggers_pass() {
    // 1. Tombstone
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_object(
            &mut conn,
            "ns_t",
            "tombstone",
            "r1",
            &json!({"schema_version": "rsia.revoke_tombstone.v1"}),
        )
        .await;
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(report.hard_blockers.iter().any(|b| matches!(
            b, UpgradeHardBlocker::MissingWatermarkHasTombstone { namespace } if namespace == "ns_t"
        )), "{report:?}");
        assert!(report.namespaces_needing_level0_watermark.is_empty());
    }

    // 2. All three revoke cleanup tables individually
    for table in [
        "revoke_cleanup_jobs",
        "revoke_cleanup_frontier",
        "revoke_cleanup_events",
    ] {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_object(&mut conn, "ns_c", "artifact", "n1", &json!({}))
            .await;
        match table {
            "revoke_cleanup_jobs" => {
                sqlx::query(
                    "INSERT INTO revoke_cleanup_jobs(namespace, job_id, source_kind, source_id, watermark_seq, watermark_digest, state, created_at, updated_at)
                     VALUES('ns_c', 'cj-1', 'run', 'r1', 1, ?, 'complete', ?, ?)",
                )
                .bind("1".repeat(64)).bind(FIXED_TS_S).bind(FIXED_TS_S)
                .execute(&mut conn).await.unwrap();
            }
            "revoke_cleanup_frontier" => {
                sqlx::query("PRAGMA foreign_keys = OFF")
                    .execute(&mut conn)
                    .await
                    .unwrap();
                sqlx::query(
                    "INSERT INTO revoke_cleanup_frontier(namespace, job_id, node_kind, node_id, expanded)
                     VALUES('ns_c', 'cj-1', 'run', 'r1', 1)",
                )
                .execute(&mut conn).await.unwrap();
            }
            "revoke_cleanup_events" => {
                sqlx::query("PRAGMA foreign_keys = OFF")
                    .execute(&mut conn)
                    .await
                    .unwrap();
                sqlx::query(
                    "INSERT INTO revoke_cleanup_events(namespace, job_id, event_kind, node_kind, node_id, details, event_at)
                     VALUES('ns_c', 'cj-1', 'content_redacted', 'run', 'r1', '{}', ?)",
                )
                .bind(FIXED_TS_S)
                .execute(&mut conn).await.unwrap();
            }
            _ => unreachable!(),
        }
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report.hard_blockers.iter().any(|b| matches!(
                b, UpgradeHardBlocker::MissingWatermarkHasCleanupRows { namespace, tables }
                if namespace == "ns_c" && tables.iter().any(|t| t == table)
            )),
            "table={table} report={report:?}"
        );
    }

    // 3. Redacted object top-level schema_version (and negative control in root_budget_calls)
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_object(
            &mut conn,
            "ns_red",
            "artifact",
            "a1",
            &json!({"schema_version": "rsia.redacted.v1"}),
        )
        .await;
        // Negative control: ns_ok only mentions rsia.redacted.v1 inside root_budget_calls.response_artifact_body
        fix.insert_budget_root(&mut conn, "scope-ok", "ns_ok").await;
        sqlx::query(
            "INSERT INTO root_budget_calls(
                billing_scope, call_id, dispatch_group_id, namespace, stage,
                actual_input_digest, reserved_micros, state, lease_token,
                lease_epoch, lease_until, execution_closed, created_at,
                response_artifact_schema, response_artifact_digest,
                response_artifact_body, response_usable
             ) VALUES('scope-ok', 'c-ok', 'dg-1', 'ns_ok', 'search',
                '0000000000000000000000000000000000000000000000000000000000000000',
                100, 'finalized', 'lt-1', 1, 0, 1, ?,
                'rsia.redacted.v1', '0000000000000000000000000000000000000000000000000000000000000000',
                '{\"schema_version\":\"rsia.redacted.v1\"}', 1)",
        )
        .bind(FIXED_TS_S)
        .execute(&mut conn).await.unwrap();
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(report.hard_blockers.iter().any(|b| matches!(
            b, UpgradeHardBlocker::MissingWatermarkHasRedactedObject { namespace } if namespace == "ns_red"
        )), "{report:?}");
        assert!(!report.hard_blockers.iter().any(|b| matches!(
            b, UpgradeHardBlocker::MissingWatermarkHasRedactedObject { namespace } if namespace == "ns_ok"
        )), "{report:?}");
        assert_eq!(report.namespaces_needing_level0_watermark, vec!["ns_ok"]);
    }

    // 4. Succeeded source.revoke job (failed/cancelled do not trigger)
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_object(
            &mut conn,
            "ns_rev",
            "job",
            "j-ok",
            &valid_management_job("j-ok", "source.revoke", "succeeded"),
        )
        .await;
        fix.insert_object(
            &mut conn,
            "ns_fail",
            "job",
            "j-fail",
            &valid_management_job("j-fail", "source.revoke", "failed"),
        )
        .await;
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report.hard_blockers.iter().any(|b| matches!(
                b, UpgradeHardBlocker::MissingWatermarkHasSucceededRevokeJob { namespace, job_ids }
                if namespace == "ns_rev" && job_ids == &vec!["j-ok".to_string()]
            )),
            "{report:?}"
        );
        assert!(!report.hard_blockers.iter().any(|b| matches!(
            b, UpgradeHardBlocker::MissingWatermarkHasSucceededRevokeJob { namespace, .. } if namespace == "ns_fail"
        )), "{report:?}");
        assert_eq!(report.namespaces_needing_level0_watermark, vec!["ns_fail"]);
    }

    // 5. Broken audit chain (tampered digest and extra payload key)
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        sqlx::query(
            "INSERT INTO audit(namespace, seq, payload, previous_hash, digest)
             VALUES('ns_bad_hash', 1, '{\"actor\":\"admin\",\"role\":\"admin\",\"operation\":\"op\",\"entity\":\"e\",\"timestamp\":1}', '', ?)",
        )
        .bind("f".repeat(64))
        .execute(&mut conn).await.unwrap();
        let extra_payload = r#"{"actor":"admin","role":"admin","operation":"op","entity":"e","timestamp":1,"extra":true}"#;
        let extra_digest = hash(format!("\n{extra_payload}").as_bytes());
        sqlx::query(
            "INSERT INTO audit(namespace, seq, payload, previous_hash, digest)
             VALUES('ns_bad_key', 2, ?, '', ?)",
        )
        .bind(extra_payload)
        .bind(&extra_digest)
        .execute(&mut conn)
        .await
        .unwrap();
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(report.hard_blockers.iter().any(|b| matches!(
            b, UpgradeHardBlocker::MissingWatermarkAuditChainInvalid { namespace, .. } if namespace == "ns_bad_hash"
        )), "{report:?}");
        assert!(report.hard_blockers.iter().any(|b| matches!(
            b, UpgradeHardBlocker::MissingWatermarkAuditChainInvalid { namespace, .. } if namespace == "ns_bad_key"
        )), "{report:?}");
    }
}

#[tokio::test]
async fn upgrade_preconditions_refuse_non_terminal_jobs_open_budget_calls_and_run_collisions() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
        .await;

    // Non-terminal vs terminal management jobs
    for (id, state) in [
        ("j-q", "queued"),
        ("j-r", "running"),
        ("j-d", "draining"),
        ("j-s", "succeeded"),
        ("j-f", "failed"),
        ("j-c", "cancelled"),
        ("j-b", "blocked"),
    ] {
        fix.insert_object(
            &mut conn,
            "ns_a",
            "job",
            id,
            &valid_management_job(id, "meta.start", state),
        )
        .await;
    }

    // Open budget executions: all 3 union branches (including within future lease) + negative controls
    fix.insert_budget_root(&mut conn, "scope-a", "ns_a").await;
    Phase1Fixture::insert_budget_call(
        &mut conn,
        "scope-a",
        "c-disp",
        "dispatched",
        Some("d1"),
        0,
        FIXED_TS_S + 3600,
    )
    .await;
    Phase1Fixture::insert_budget_call(
        &mut conn,
        "scope-a",
        "c-unc-open",
        "uncertain",
        Some("d2"),
        0,
        FIXED_TS_S + 3600,
    )
    .await;
    Phase1Fixture::insert_budget_call(
        &mut conn,
        "scope-a",
        "c-fin-open",
        "finalized",
        Some("d3"),
        0,
        0,
    )
    .await;
    // Negative controls: none of these should block
    Phase1Fixture::insert_budget_call(&mut conn, "scope-a", "c-res", "reserved", None, 1, 0).await;
    Phase1Fixture::insert_budget_call(&mut conn, "scope-a", "c-rel", "released", None, 1, 0).await;
    Phase1Fixture::insert_budget_call(&mut conn, "scope-a", "c-can", "cancelled", None, 1, 0).await;
    Phase1Fixture::insert_budget_call(
        &mut conn,
        "scope-a",
        "c-unc-closed",
        "uncertain",
        Some("d4"),
        1,
        0,
    )
    .await;
    Phase1Fixture::insert_budget_call(
        &mut conn,
        "scope-a",
        "c-unc-nodisp",
        "uncertain",
        None,
        0,
        0,
    )
    .await;
    Phase1Fixture::insert_budget_call(
        &mut conn,
        "scope-a",
        "c-fin-closed",
        "finalized",
        Some("d5"),
        1,
        0,
    )
    .await;

    // Trusted run + service run same-id collision in ns_a, plus non-colliding redacted pair
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "snap-1",
        &json!({"id": "snap-1"}),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "run",
        "collide-1",
        &valid_trusted_run_body("collide-1"),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "collide-1",
        &valid_service_run_body("collide-1", "snap-1"),
    )
    .await;
    sqlx::query("INSERT INTO dependencies(namespace, src_kind, src_id, dst_kind, dst_id) VALUES('ns_a', 'artifact', 'collide-1', 'artifact', 'snap-1')")
        .execute(&mut conn).await.unwrap();
    // Redacted trusted run + service run with same id must NOT collide
    fix.insert_object(
        &mut conn,
        "ns_a",
        "run",
        "cleaned-1",
        &json!({"schema_version": "rsia.redacted.v1", "id": "cleaned-1"}),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "cleaned-1",
        &valid_service_run_body("cleaned-1", "snap-1"),
    )
    .await;
    sqlx::query("INSERT INTO dependencies(namespace, src_kind, src_id, dst_kind, dst_id) VALUES('ns_a', 'artifact', 'cleaned-1', 'artifact', 'snap-1')")
        .execute(&mut conn).await.unwrap();
    // Cross-namespace same id must NOT collide
    fix.insert_watermark(&mut conn, "ns_b", 0, &"0".repeat(64))
        .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "run",
        "cross-ns-1",
        &valid_trusted_run_body("cross-ns-1"),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_b",
        "artifact",
        "snap-b",
        &json!({"id": "snap-b"}),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_b",
        "artifact",
        "cross-ns-1",
        &valid_service_run_body("cross-ns-1", "snap-b"),
    )
    .await;
    sqlx::query("INSERT INTO dependencies(namespace, src_kind, src_id, dst_kind, dst_id) VALUES('ns_b', 'artifact', 'cross-ns-1', 'artifact', 'snap-b')")
        .execute(&mut conn).await.unwrap();
    fix.close_clean(conn).await;

    let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;

    let non_terminal: Vec<&str> = report
        .hard_blockers
        .iter()
        .filter_map(|b| match b {
            UpgradeHardBlocker::NonTerminalManagementJob { job_id, .. } => Some(job_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(non_terminal, vec!["j-d", "j-q", "j-r"]);

    let open_calls: Vec<&str> = report
        .hard_blockers
        .iter()
        .filter_map(|b| match b {
            UpgradeHardBlocker::OpenBudgetExecution { call_id, .. } => Some(call_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(open_calls, vec!["c-disp", "c-fin-open", "c-unc-open"]);

    let collisions: Vec<(&str, &str)> = report
        .hard_blockers
        .iter()
        .filter_map(|b| match b {
            UpgradeHardBlocker::RunServiceRunIdCollision { namespace, id } => {
                Some((namespace.as_str(), id.as_str()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(collisions, vec![("ns_a", "collide-1")]);
}

#[tokio::test]
async fn migration_ledger_integrity_fk_restore_admission_permissions_and_wal_semantics() {
    // 1. Extra post-kernel migration version 9 refused
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        sqlx::query(
            "INSERT INTO _sqlx_migrations(version, description, installed_on, success, checksum, execution_time)
             VALUES(9, 'memory_substrate', '2026-01-01 00:00:00', 1, X'00', 1)",
        )
        .execute(&mut conn).await.unwrap();
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::MigrationLedgerMismatch { .. })),
            "{report:?}"
        );
    }

    // 2. Missing migration 0008 refused
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 8")
            .execute(&mut conn)
            .await
            .unwrap();
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::MigrationLedgerMismatch { .. })),
            "{report:?}"
        );
    }

    // 3. Checksum mismatch refused
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        sqlx::query("UPDATE _sqlx_migrations SET checksum = X'deadbeef' WHERE version = 1")
            .execute(&mut conn)
            .await
            .unwrap();
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::MigrationLedgerMismatch { .. })),
            "{report:?}"
        );
    }

    // 4. Foreign key violation refused
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        sqlx::query("PRAGMA foreign_keys = OFF")
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query("INSERT INTO root_budget_namespaces(billing_scope, namespace) VALUES('missing-scope', 'ns_fk')")
            .execute(&mut conn).await.unwrap();
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(report.hard_blockers.iter().any(|b| matches!(b, UpgradeHardBlocker::ForeignKeyCheckFailed { violation_count, .. } if *violation_count == 1)), "{report:?}");
    }

    // 5. Restore receipt without admission refused; valid admission passes
    {
        let fix = Phase1Fixture::new().await;
        let receipt = br#"{"schema_version":"rsia.restore_receipt.v2"}"#;
        let receipt_path = fix.path().join("restore.json");
        fs::write(&receipt_path, receipt).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o600)).unwrap();
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::RestoreNotAdmitted { .. })),
            "{report:?}"
        );

        let admission = serde_json::to_vec(&json!({
            "schema_version": "rsia.restore_admission.v1",
            "receipt_sha256": hash(receipt),
            "anchor_path_local_only": "/tmp/anchor.sqlite3",
            "verified_facts_digest": "0".repeat(64),
            "namespaces": [],
            "admitted_at": FIXED_TS_S,
            "scope": "local_only_not_for_export"
        }))
        .unwrap();
        let adm_path = fix.path().join("restore.admission.json");
        fs::write(&adm_path, admission).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&adm_path, fs::Permissions::from_mode(0o600)).unwrap();
        let report_ok = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(report_ok.hard_blockers.is_empty(), "{report_ok:?}");
    }

    // 6. Loose directory permissions refused
    #[cfg(unix)]
    {
        let fix = Phase1Fixture::new().await;
        fs::set_permissions(fix.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::LocalPermissions { .. })),
            "{report:?}"
        );
    }

    // 7. Non-empty WAL is NOT refused; scan reads committed WAL state
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        sqlx::query("PRAGMA wal_autocheckpoint = 0")
            .execute(&mut conn)
            .await
            .unwrap();
        fix.insert_object(
            &mut conn,
            "ns_wal",
            "artifact",
            "w1",
            &json!({"from": "wal"}),
        )
        .await;
        let wal_size = fs::metadata(fix.path().join("rsia.sqlite3-wal"))
            .expect("wal exists")
            .len();
        assert!(wal_size > 0, "expected non-empty WAL");
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(report.hard_blockers.is_empty(), "{report:?}");
        assert_eq!(report.namespaces_needing_level0_watermark, vec!["ns_wal"]);
        conn.close().await.unwrap();
    }
}

#[tokio::test]
async fn advisories_cover_external_services_event_skill_full_and_clock_without_blocking() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
        .await;

    // 48 external services used -> remaining = 2
    for i in 0..48 {
        fix.insert_object(
            &mut conn,
            "ns_a",
            "artifact",
            &format!("prov-{i}"),
            &json!({"schema_version": "rsia.registered_external_provider.v1"}),
        )
        .await;
    }

    // Two active formal release pointers: p1 without meter (+1), p2 with meter (+2) => expected = 3 > remaining 2!
    // Plus p3 with active_release_id = null => +0.
    fix.insert_object(&mut conn, "ns_a", "pointer", "profile-pointer-p1", &json!({
        "id": "profile-pointer-p1", "schema_version": "rsia.profile_pointer.v1",
        "profile_id": "p1", "active_release_id": "rel-1", "active_bundle_digest": "a".repeat(64), "epoch": 1
    })).await;
    fix.insert_object(&mut conn, "ns_a", "release", "rel-1", &json!({
        "id": "rel-1", "schema_version": "rsia.persistent_release.v1", "profile_id": "p1", "state": "active"
    })).await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "formal-profile-p1",
        &json!({
            "id": "formal-profile-p1", "schema_version": "rsia.formal_profile_selection.v1",
            "profile_id": "p1", "registration_id": "fprof-1", "registration_digest": "b".repeat(64)
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "fprof-1",
        &json!({
            "id": "fprof-1", "schema_version": "rsia.frozen_compiler_profile.v1",
            "profile_id": "p1", "resource_instrumentation_id": null
        }),
    )
    .await;

    fix.insert_object(&mut conn, "ns_a", "pointer", "profile-pointer-p2", &json!({
        "id": "profile-pointer-p2", "schema_version": "rsia.profile_pointer.v1",
        "profile_id": "p2", "active_release_id": "rel-2", "active_bundle_digest": "c".repeat(64), "epoch": 1
    })).await;
    fix.insert_object(&mut conn, "ns_a", "release", "rel-2", &json!({
        "id": "rel-2", "schema_version": "rsia.persistent_release.v1", "profile_id": "p2", "state": "active"
    })).await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "formal-profile-p2",
        &json!({
            "id": "formal-profile-p2", "schema_version": "rsia.formal_profile_selection.v1",
            "profile_id": "p2", "registration_id": "fprof-2", "registration_digest": "d".repeat(64)
        }),
    )
    .await;
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "fprof-2",
        &json!({
            "id": "fprof-2", "schema_version": "rsia.frozen_compiler_profile.v2",
            "profile_id": "p2", "resource_instrumentation_id": "meter-1"
        }),
    )
    .await;

    fix.insert_object(
        &mut conn,
        "ns_a",
        "pointer",
        "profile-pointer-p3",
        &json!({
            "id": "profile-pointer-p3", "schema_version": "rsia.profile_pointer.v1",
            "profile_id": "p3", "active_release_id": null, "active_bundle_digest": null, "epoch": 0
        }),
    )
    .await;

    // Event cap reached (10,000 via E16 import result aggregate_summary.total_events)
    fix.insert_object(
        &mut conn,
        "ns_a",
        "artifact",
        "imp-res-1",
        &json!({
            "schema_version": "rsia.e16.import_result.v3",
            "payload": { "aggregate_summary": { "total_events": 10000 } }
        }),
    )
    .await;

    // Skill cap reached (1,000 release candidates)
    for i in 0..1000 {
        sqlx::query("INSERT INTO objects(namespace, kind, id, owner, body) VALUES('ns_a', 'artifact', ?, 'admin', '{\"schema_version\":\"rsia.release_candidate.v2\"}')")
            .bind(format!("rc-{i}"))
            .execute(&mut conn).await.unwrap();
    }

    // Add audit row at FIXED_TS_S so clock behind storage triggers when now_ms < FIXED_TS_S * 1000
    fix.append_valid_audit(&mut conn, "ns_a", 1, "", "host.register", "e1")
        .await;
    fix.close_clean(conn).await;

    let report = scan_upgrade_directory_at(fix.path(), (FIXED_TS_S - 60) * 1000).await;
    assert!(
        report.hard_blockers.is_empty(),
        "advisories must not add hard blockers: {report:?}"
    );

    let ext = report
        .external_services
        .as_ref()
        .expect("external_services");
    assert_eq!(ext.used, 48);
    assert_eq!(ext.remaining, 2);
    assert_eq!(ext.limit, 50);
    assert_eq!(ext.expected, 3);
    assert!(ext.shortage_advisory.is_some());

    assert_eq!(
        report.capacity_full_advisories.len(),
        2,
        "{:?}",
        report.capacity_full_advisories
    );
    for (item, limit) in [("Event", 10_000u64), ("Skill", 1_000u64)] {
        let adv = report
            .capacity_full_advisories
            .iter()
            .find(|a| a.item == item)
            .expect(item);
        assert_eq!(adv.used, limit);
        assert_eq!(adv.limit, limit);
        assert!(adv.upgrade_effect.to_lowercase().contains("new runs"));
        assert!(adv.remediation.to_lowercase().contains("new instance"));
    }

    assert!(
        report.advisories.iter().any(|a| matches!(
            a, UpgradeAdvisory::ClockBehindStorage { floor_ms, now_ms }
            if *floor_ms == FIXED_TS_S * 1000 && *now_ms == (FIXED_TS_S - 60) * 1000
        )),
        "{:?}",
        report.advisories
    );

    // Just below all advisory thresholds: remaining == expected (3 == 3), events=9999, skills=999, clock ok
    let mut conn = fix.open_rw().await;
    sqlx::query("DELETE FROM objects WHERE namespace='ns_a' AND kind='artifact' AND id='prov-47'")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("UPDATE objects SET body='{\"schema_version\":\"rsia.e16.import_result.v3\",\"payload\":{\"aggregate_summary\":{\"total_events\":9999}}}' WHERE namespace='ns_a' AND kind='artifact' AND id='imp-res-1'")
        .execute(&mut conn).await.unwrap();
    sqlx::query("DELETE FROM objects WHERE namespace='ns_a' AND kind='artifact' AND id='rc-999'")
        .execute(&mut conn)
        .await
        .unwrap();
    fix.close_clean(conn).await;

    let report_below = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
    assert!(report_below.hard_blockers.is_empty(), "{report_below:?}");
    let ext_below = report_below.external_services.as_ref().expect("ext");
    assert_eq!(ext_below.used, 47);
    assert_eq!(ext_below.remaining, 3);
    assert_eq!(ext_below.expected, 3);
    assert!(ext_below.shortage_advisory.is_none());
    assert!(report_below.capacity_full_advisories.is_empty());
    assert!(report_below.advisories.is_empty());
}

#[tokio::test]
async fn corrupt_db_invalid_occurrence_time_and_collect_all_blockers() {
    // 1. Corrupt SQLite database fails integrity check
    {
        let fix = Phase1Fixture::new().await;
        let mut bytes = fs::read(fix.db_path()).unwrap();
        let len = bytes.len();
        for b in &mut bytes[len / 2..len / 2 + 128] {
            *b ^= 0xff;
        }
        fs::write(fix.db_path(), bytes).unwrap();
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report.hard_blockers.iter().any(|b| matches!(
                b,
                UpgradeHardBlocker::IntegrityCheckFailed { .. }
                    | UpgradeHardBlocker::DatabaseOpenFailed { .. }
            )),
            "{report:?}"
        );
    }

    // 2. Invalid occurrence-time column value is reported as hard blocker
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_watermark(&mut conn, "ns_bad_time", 0, &"0".repeat(64))
            .await;
        sqlx::query(
            "INSERT INTO audit(namespace, seq, payload, previous_hash, digest)
             VALUES('ns_bad_time', 1, '{\"actor\":\"admin\",\"role\":\"admin\",\"operation\":\"op\",\"entity\":\"e\",\"timestamp\":-5}', '', ?)",
        )
        .bind("0".repeat(64))
        .execute(&mut conn)
        .await
        .unwrap();
        fix.close_clean(conn).await;
        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::OccurrenceTimeColumnInvalid { .. })),
            "{report:?}"
        );
    }

    // 3. Multiple simultaneous blockers are ALL collected without stopping at the first
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        sqlx::query("PRAGMA foreign_keys = OFF")
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query("INSERT INTO root_budget_namespaces(billing_scope, namespace) VALUES('missing-scope', 'ns_multi')")
            .execute(&mut conn).await.unwrap();
        fix.insert_object(
            &mut conn,
            "ns_multi",
            "tombstone",
            "t1",
            &json!({"schema_version": "rsia.revoke_tombstone.v1"}),
        )
        .await;
        fix.insert_object(
            &mut conn,
            "ns_multi",
            "job",
            "j-run",
            &valid_management_job("j-run", "meta.start", "running"),
        )
        .await;
        fix.insert_budget_root(&mut conn, "scope-m", "ns_multi")
            .await;
        Phase1Fixture::insert_budget_call(
            &mut conn,
            "scope-m",
            "c-m",
            "dispatched",
            Some("d1"),
            0,
            0,
        )
        .await;
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 8")
            .execute(&mut conn)
            .await
            .unwrap();
        fix.close_clean(conn).await;

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::ForeignKeyCheckFailed { .. })),
            "{report:?}"
        );
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::MigrationLedgerMismatch { .. })),
            "{report:?}"
        );
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::MissingWatermarkHasTombstone { .. })),
            "{report:?}"
        );
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::NonTerminalManagementJob { .. })),
            "{report:?}"
        );
        assert!(
            report
                .hard_blockers
                .iter()
                .any(|b| matches!(b, UpgradeHardBlocker::OpenBudgetExecution { .. })),
            "{report:?}"
        );
    }
}

#[tokio::test]
async fn db_read_errors_and_invalid_utf8_never_swallow_blockers_or_leak_body() {
    // 1. Exact review repro: a running management job PLUS a kind='job' row
    //    whose body passes json_valid() but is invalid UTF-8 must STILL report
    //    NonTerminalManagementJob AND emit a scan-read-failure hard blocker
    //    naming the check and table without leaking raw body bytes.
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
            .await;
        fix.insert_object(
            &mut conn,
            "ns_a",
            "job",
            "j-running",
            &valid_management_job("j-running", "meta.start", "running"),
        )
        .await;
        sqlx::query(
            "INSERT INTO objects(namespace, kind, id, owner, body)
             VALUES('ns_a', 'job', 'zz', 'admin', CAST(X'7b226964223a227a7a222c2278223a22ff227d' AS TEXT))",
        )
        .execute(&mut conn)
        .await
        .expect("insert invalid utf8 job body");
        fix.close_clean(conn).await;

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report.hard_blockers.iter().any(|b| matches!(
                b,
                UpgradeHardBlocker::NonTerminalManagementJob { namespace, job_id, state, .. }
                if namespace == "ns_a" && job_id == "j-running" && state == "running"
            )),
            "running job must not vanish when another job row has invalid UTF-8: {report:?}"
        );
        let serialized = serde_json::to_value(&report).expect("serialize report");
        let blockers = serialized["hard_blockers"].as_array().expect("blockers");
        assert!(
            blockers.iter().any(|b| {
                b["code"] == "scan_read_failed"
                    && b["table"] == "objects"
                    && b["check"].as_str().is_some_and(|s| !s.is_empty())
            }),
            "invalid UTF-8 body must record scan_read_failed: {serialized}"
        );
        let json_text = serialized.to_string();
        assert!(
            !json_text.contains("\"x\":"),
            "scan_read_failed must never include raw body content: {json_text}"
        );
    }

    // 2. Invalid UTF-8 in objects.body or idempotency.response in a
    //    missing-watermark namespace must record scan_read_failed and exclude
    //    that namespace from level-0 watermark backfill.
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        sqlx::query(
            "INSERT INTO objects(namespace, kind, id, owner, body)
             VALUES('ns_bad_obj', 'artifact', 'a1', 'admin', CAST(X'7b226964223a226131222c2278223a22ff227d' AS TEXT))",
        )
        .execute(&mut conn)
        .await
        .expect("insert invalid utf8 artifact");
        fix.insert_object(
            &mut conn,
            "ns_bad_idem",
            "artifact",
            "ok1",
            &json!({"id": "ok1"}),
        )
        .await;
        sqlx::query(
            "INSERT INTO idempotency(namespace, actor, operation, request_key, payload_hash, subject_id, response, redacted)
             VALUES('ns_bad_idem', 'admin', 'op', 'rk1', ?, 's1', CAST(X'7b2278223a22ff227d' AS TEXT), 0)",
        )
        .bind("a".repeat(64))
        .execute(&mut conn)
        .await
        .expect("insert invalid utf8 idempotency");
        fix.close_clean(conn).await;

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            !report
                .namespaces_needing_level0_watermark
                .iter()
                .any(|ns| ns == "ns_bad_obj" || ns == "ns_bad_idem"),
            "unreadable namespaces must not be cleared for level-0 backfill: {report:?}"
        );
        let serialized = serde_json::to_value(&report).expect("serialize");
        let blockers = serialized["hard_blockers"].as_array().expect("blockers");
        assert!(
            blockers
                .iter()
                .any(|b| b["code"] == "scan_read_failed" && b["table"] == "objects"),
            "{serialized}"
        );
        assert!(
            blockers
                .iter()
                .any(|b| b["code"] == "scan_read_failed" && b["table"] == "idempotency"),
            "{serialized}"
        );
    }

    // 3. Invalid UTF-8 in root_budget_calls (open budget execution query) must
    //    produce scan_read_failed instead of silently returning empty.
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
            .await;
        fix.insert_budget_root(&mut conn, "scope-utf8", "ns_a")
            .await;
        sqlx::query(
            "INSERT INTO root_budget_calls(
                billing_scope, call_id, dispatch_group_id, namespace, stage,
                actual_input_digest, reserved_micros, state, lease_token,
                lease_epoch, lease_until, dispatch_id, execution_closed, created_at
             ) VALUES('scope-utf8', CAST(X'63ff' AS TEXT), 'dg-1', 'ns_a', 'search',
                ?, 100, 'dispatched', 'lt-1', 1, 0, 'd1', 0, ?)",
        )
        .bind("0".repeat(64))
        .bind(FIXED_TS_S)
        .execute(&mut conn)
        .await
        .expect("insert invalid utf8 call_id");
        fix.close_clean(conn).await;

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        let serialized = serde_json::to_value(&report).expect("serialize");
        let blockers = serialized["hard_blockers"].as_array().expect("blockers");
        assert!(
            blockers
                .iter()
                .any(|b| b["code"] == "scan_read_failed" && b["table"] == "root_budget_calls"),
            "root_budget_calls read failure must emit scan_read_failed: {serialized}"
        );
    }
}

#[tokio::test]
async fn strict_json_parse_failures_and_unknown_job_shapes_are_hard_blockers() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_watermark(&mut conn, "ns_a", 0, &"0".repeat(64))
        .await;

    // Duplicate-key JSON on a management job (passes SQLite json_valid, fails strict JSON)
    sqlx::query(
        "INSERT INTO objects(namespace, kind, id, owner, body)
         VALUES('ns_a', 'job', 'j-dup', 'admin',
           '{\"id\":\"j-dup\",\"schema_version\":\"rsia.management_job.v2\",\"operation\":\"meta.start\",\"state\":\"succeeded\",\"state\":\"running\",\"created_at\":1790000000}')",
    )
    .execute(&mut conn)
    .await
    .expect("insert duplicate-key job");

    // Job row missing schema_version (where parse_management_job_op_and_state previously returned None)
    sqlx::query(
        "INSERT INTO objects(namespace, kind, id, owner, body)
         VALUES('ns_a', 'job', 'j-noschema', 'admin',
           '{\"id\":\"j-noschema\",\"operation\":\"meta.start\",\"state\":\"running\"}')",
    )
    .execute(&mut conn)
    .await
    .expect("insert unknown-shape job");

    // Positive control: genuine Phase-1 evo_core::Job validation job must NOT hard-block
    let legacy_job = evo_core::Job {
        id: "j-legacy-ok".into(),
        owner: "agent-a".into(),
        run_id: "run-1".into(),
        state: evo_core::JobState::Succeeded,
        lease_token: None,
        lease_until: 0,
        deadline: FIXED_TS_S,
        attempts: 1,
        improver_version: "0.2.0".into(),
        task_snapshot: "snap-1".into(),
        result_ids: vec![],
        error_code: None,
    };
    fix.insert_object(
        &mut conn,
        "ns_a",
        "job",
        "j-legacy-ok",
        &serde_json::to_value(&legacy_job).unwrap(),
    )
    .await;

    // Positive control: redacted job in watermarked namespace must NOT hard-block
    fix.insert_object(
        &mut conn,
        "ns_a",
        "job",
        "j-redacted-ok",
        &json!({"id": "j-redacted-ok", "schema_version": "rsia.redacted.v1"}),
    )
    .await;

    // Missing-watermark namespace with a duplicate-key job must NOT be cleared for backfill
    sqlx::query(
        "INSERT INTO objects(namespace, kind, id, owner, body)
         VALUES('ns_bad_job', 'job', 'j-mw-dup', 'admin',
           '{\"id\":\"j-mw-dup\",\"schema_version\":\"rsia.management_job.v2\",\"operation\":\"source.revoke\",\"state\":\"succeeded\",\"state\":\"succeeded\",\"created_at\":1790000000}')",
    )
    .execute(&mut conn)
    .await
    .expect("insert missing-watermark duplicate-key job");

    fix.close_clean(conn).await;

    let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
    let serialized = serde_json::to_value(&report).expect("serialize");
    let blockers = serialized["hard_blockers"].as_array().expect("blockers");

    for (ns, id) in [
        ("ns_a", "j-dup"),
        ("ns_a", "j-noschema"),
        ("ns_bad_job", "j-mw-dup"),
    ] {
        assert!(
            blockers.iter().any(|b| {
                b["code"] == "unparseable_object_record"
                    && b["namespace"] == ns
                    && b["kind"] == "job"
                    && b["id"] == id
            }),
            "missing unparseable_object_record for {ns}/job/{id}: {serialized}"
        );
    }
    for ok_id in ["j-legacy-ok", "j-redacted-ok"] {
        assert!(
            !blockers.iter().any(|b| b["id"] == ok_id),
            "valid job {ok_id} must not hard-block: {serialized}"
        );
    }
    assert!(
        !report
            .namespaces_needing_level0_watermark
            .iter()
            .any(|ns| ns == "ns_bad_job"),
        "{report:?}"
    );
}

#[tokio::test]
async fn mutation_guards_cover_audit_prev_actor_ts_failed_migration_admission_fields_and_wal_ro() {
    // 1. Audit chain previous_hash mismatch with self-consistent digest (:1086)
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        let _d1 = fix
            .append_valid_audit(&mut conn, "ns_prev", 1, "", "host.register", "e1")
            .await;
        let wrong_prev = "e".repeat(64);
        let payload2 = serde_json::to_string(&json!({
            "actor": "service-admin",
            "role": "admin",
            "operation": "host.register",
            "entity": "e2",
            "timestamp": FIXED_TS_S + 1,
        }))
        .unwrap();
        let digest2 = hash(format!("{wrong_prev}\n{payload2}").as_bytes());
        sqlx::query(
            "INSERT INTO audit(namespace, seq, payload, previous_hash, digest)
             VALUES('ns_prev', 2, ?, ?, ?)",
        )
        .bind(&payload2)
        .bind(&wrong_prev)
        .bind(&digest2)
        .execute(&mut conn)
        .await
        .unwrap();
        fix.close_clean(conn).await;

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report.hard_blockers.iter().any(|b| matches!(
                b,
                UpgradeHardBlocker::MissingWatermarkAuditChainInvalid { namespace, detail }
                if namespace == "ns_prev" && detail.contains("previous_hash")
            )),
            "{report:?}"
        );
        assert!(report.namespaces_needing_level0_watermark.is_empty());
    }

    // 2. Audit payload invalid actor (:1105 branch 1) and negative timestamp (:1105 branch 2)
    //    both with valid hash chain digests
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        let bad_actor_payload = serde_json::to_string(&json!({
            "actor": "bad actor!",
            "role": "admin",
            "operation": "host.register",
            "entity": "e1",
            "timestamp": FIXED_TS_S,
        }))
        .unwrap();
        let bad_actor_digest = hash(format!("\n{bad_actor_payload}").as_bytes());
        sqlx::query(
            "INSERT INTO audit(namespace, seq, payload, previous_hash, digest)
             VALUES('ns_bad_actor', 1, ?, '', ?)",
        )
        .bind(&bad_actor_payload)
        .bind(&bad_actor_digest)
        .execute(&mut conn)
        .await
        .unwrap();

        let neg_ts_payload = serde_json::to_string(&json!({
            "actor": "service-admin",
            "role": "admin",
            "operation": "host.register",
            "entity": "e2",
            "timestamp": -1,
        }))
        .unwrap();
        let neg_ts_digest = hash(format!("\n{neg_ts_payload}").as_bytes());
        sqlx::query(
            "INSERT INTO audit(namespace, seq, payload, previous_hash, digest)
             VALUES('ns_neg_ts', 2, ?, '', ?)",
        )
        .bind(&neg_ts_payload)
        .bind(&neg_ts_digest)
        .execute(&mut conn)
        .await
        .unwrap();
        fix.close_clean(conn).await;

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        for ns in ["ns_bad_actor", "ns_neg_ts"] {
            assert!(
                report.hard_blockers.iter().any(|b| matches!(
                    b,
                    UpgradeHardBlocker::MissingWatermarkAuditChainInvalid { namespace, detail }
                    if namespace == ns && detail.contains("actor or timestamp")
                )),
                "missing audit actor/timestamp failure for {ns}: {report:?}"
            );
            assert!(
                !report
                    .namespaces_needing_level0_watermark
                    .iter()
                    .any(|item| item == ns),
                "{report:?}"
            );
        }
    }

    // 3. Failed migration row (success = 0, :816) with intact versions & checksums
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        sqlx::query("UPDATE _sqlx_migrations SET success = 0 WHERE version = 8")
            .execute(&mut conn)
            .await
            .unwrap();
        fix.close_clean(conn).await;

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report.hard_blockers.iter().any(|b| matches!(
                b,
                UpgradeHardBlocker::MigrationLedgerMismatch { detail, .. }
                if detail.contains("failed migrations")
            )),
            "{report:?}"
        );
    }

    // 4. Restore admission wrong scope (:653) and wrong receipt_sha256 (:659)
    for (label, scope, sha_override, expected_substr) in [
        ("bad_scope", "exportable_wrong_scope", None, "scope"),
        (
            "bad_receipt_sha256",
            "local_only_not_for_export",
            Some("e".repeat(64)),
            "receipt_sha256",
        ),
    ] {
        let fix = Phase1Fixture::new().await;
        let receipt = br#"{"schema_version":"rsia.restore_receipt.v2"}"#;
        let receipt_path = fix.path().join("restore.json");
        fs::write(&receipt_path, receipt).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o600)).unwrap();

        let admission = serde_json::to_vec(&json!({
            "schema_version": "rsia.restore_admission.v1",
            "receipt_sha256": sha_override.unwrap_or_else(|| hash(receipt)),
            "anchor_path_local_only": "/tmp/anchor.sqlite3",
            "verified_facts_digest": "0".repeat(64),
            "namespaces": [],
            "admitted_at": FIXED_TS_S,
            "scope": scope,
        }))
        .unwrap();
        let adm_path = fix.path().join("restore.admission.json");
        fs::write(&adm_path, admission).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&adm_path, fs::Permissions::from_mode(0o600)).unwrap();

        let report = scan_upgrade_directory_at(fix.path(), FIXED_NOW_MS).await;
        assert!(
            report.hard_blockers.iter().any(|b| matches!(
                b,
                UpgradeHardBlocker::RestoreNotAdmitted { detail }
                if detail.contains(expected_substr)
            )),
            "case={label} report={report:?}"
        );
    }

    // 5. read_only(true) (:467): standalone directory with uncheckpointed -wal
    //    must keep both main db and -wal bytes AND mtimes strictly unchanged.
    {
        let src = Phase1Fixture::new().await;
        let mut conn = src.open_rw().await;
        sqlx::query("PRAGMA wal_autocheckpoint = 0")
            .execute(&mut conn)
            .await
            .unwrap();
        src.insert_object(
            &mut conn,
            "ns_unmerged_wal",
            "artifact",
            "wal-row-1",
            &json!({"id": "wal-row-1", "from": "uncheckpointed-wal"}),
        )
        .await;
        let src_db = src.db_path();
        let src_wal = src.path().join("rsia.sqlite3-wal");
        assert!(
            fs::metadata(&src_wal).expect("src wal").len() > 0,
            "source fixture must have non-empty -wal"
        );

        // Copy db + -wal into an isolated directory with NO open writer connection
        // so that an accidental read-write open would checkpoint and mutate both files.
        let isolated = TempDir::new().expect("isolated dir");
        #[cfg(unix)]
        fs::set_permissions(isolated.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let iso_db = isolated.path().join("rsia.sqlite3");
        let iso_wal = isolated.path().join("rsia.sqlite3-wal");
        fs::copy(&src_db, &iso_db).expect("copy db");
        fs::copy(&src_wal, &iso_wal).expect("copy wal");
        conn.close().await.unwrap();

        #[cfg(unix)]
        {
            fs::set_permissions(&iso_db, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&iso_wal, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let pinned_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        fs::OpenOptions::new()
            .write(true)
            .open(&iso_db)
            .unwrap()
            .set_modified(pinned_mtime)
            .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(&iso_wal)
            .unwrap()
            .set_modified(pinned_mtime)
            .unwrap();

        let db_bytes_before = fs::read(&iso_db).unwrap();
        let wal_bytes_before = fs::read(&iso_wal).unwrap();
        let db_mtime_before = fs::metadata(&iso_db).unwrap().modified().unwrap();
        let wal_mtime_before = fs::metadata(&iso_wal).unwrap().modified().unwrap();

        let report = scan_upgrade_directory_at(isolated.path(), FIXED_NOW_MS).await;
        assert!(report.hard_blockers.is_empty(), "{report:?}");
        assert_eq!(
            report.namespaces_needing_level0_watermark,
            vec!["ns_unmerged_wal"]
        );

        assert_eq!(
            fs::read(&iso_db).unwrap(),
            db_bytes_before,
            "main db bytes changed during read-only WAL scan"
        );
        assert_eq!(
            fs::read(&iso_wal).unwrap(),
            wal_bytes_before,
            "-wal bytes changed during read-only WAL scan"
        );
        assert_eq!(
            fs::metadata(&iso_db).unwrap().modified().unwrap(),
            db_mtime_before,
            "main db mtime changed during read-only WAL scan"
        );
        assert_eq!(
            fs::metadata(&iso_wal).unwrap().modified().unwrap(),
            wal_mtime_before,
            "-wal mtime changed during read-only WAL scan"
        );
    }
}
