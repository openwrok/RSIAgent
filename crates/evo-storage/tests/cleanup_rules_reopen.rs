//! Cleanup rules version tracking and startup reopen of outdated cleanup jobs
//! (plan2:D-124, plan2:AM-58, plan2:LC-07).

use evo_core::capacity::CapacityItem;
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Role, fingerprint, hash};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetArtifact, BudgetCallReservation, BudgetStage, RootBudgetAuthorization,
};
use evo_storage::lifecycle::{
    CLEANUP_RULES_VERSION, CleanupReopenReport, CleanupState, LifecycleStore, ReopenedCleanupJob,
    TypedObjectRef, read_control_plane_facts,
};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::ingest::{IngestCandidate, IngestInput};
use evo_storage::memory::scrub::restore_scrub;
use serde_json::{Value, json};
use sqlx::{Connection, Row, SqliteConnection, sqlite::SqliteConnectOptions};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

const RESTORE_SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/restore_backup.py"
);

const SECRET_TEXT: &str = "cleanup-reopen-secret-body-marker";

fn ctx(namespace: &str, actor: &str, role: Role) -> Context {
    Context::new(namespace, actor, role).unwrap()
}

fn source_ref(id: &str) -> TypedObjectRef {
    TypedObjectRef {
        kind: "run".into(),
        id: id.into(),
    }
}

async fn open_raw(path: &Path) -> SqliteConnection {
    SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .foreign_keys(true),
    )
    .await
    .unwrap()
}

async fn put_source(store: &Store, namespace: &str, id: &str) {
    let mut s = store.session().await.unwrap();
    let admin = ctx(namespace, "admin", Role::Admin);
    s.put(
        &admin,
        "run",
        id,
        admin.actor(),
        &json!({"id": id, "payload": SECRET_TEXT}),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
}

async fn put_object(
    store: &Store,
    namespace: &str,
    kind: &str,
    id: &str,
    body: &Value,
    source: Option<&str>,
) {
    let mut s = store.session().await.unwrap();
    let admin = ctx(namespace, "admin", Role::Admin);
    s.put(&admin, kind, id, admin.actor(), body).await.unwrap();
    if let Some(src) = source {
        s.put_edge(&admin, kind, id, "run", src).await.unwrap();
    }
    s.commit().await.unwrap();
}

async fn drive_to_terminal(
    store: &Store,
    namespace: &str,
    job_id: &str,
    start_at: i64,
) -> CleanupState {
    let admin = ctx(namespace, "admin", Role::Admin);
    for now in (start_at..).take(64) {
        let status = LifecycleStore::cleanup_step(&admin, store, job_id, 64, now)
            .await
            .unwrap();
        if matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
            return status.state;
        }
    }
    panic!("cleanup job {job_id} did not settle");
}

async fn cleanup_events(path: &Path, namespace: &str, job_id: &str) -> Vec<(String, i64, Value)> {
    let mut conn = open_raw(path).await;
    let rows = sqlx::query(
        "SELECT event_kind, event_at, details FROM revoke_cleanup_events
         WHERE namespace=? AND job_id=? ORDER BY seq",
    )
    .bind(namespace)
    .bind(job_id)
    .fetch_all(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    rows.into_iter()
        .map(|row| {
            let kind: String = row.get("event_kind");
            let at: i64 = row.get("event_at");
            let raw: String = row.get("details");
            (kind, at, serde_json::from_str(&raw).unwrap())
        })
        .collect()
}

async fn delete_rules_applied_events(path: &Path, namespace: &str, job_id: &str) {
    let mut conn = open_raw(path).await;
    sqlx::query(
        "DELETE FROM revoke_cleanup_events
         WHERE namespace=? AND job_id=? AND event_kind='cleanup_rules_applied'",
    )
    .bind(namespace)
    .bind(job_id)
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
}

async fn table_dump(path: &Path, query: &'static str) -> Vec<String> {
    let mut conn = open_raw(path).await;
    let rows: Vec<String> = sqlx::query_scalar(query)
        .fetch_all(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    rows
}

#[tokio::test]
async fn new_revoke_job_records_cleanup_rules_applied_and_reopen_is_noop() {
    const { assert!(CLEANUP_RULES_VERSION == 3) };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    put_source(&store, "n", "src-1").await;

    let admin = ctx("n", "admin", Role::Admin);
    let status = LifecycleStore::begin_revoke(&admin, &store, source_ref("src-1"), "test", 10)
        .await
        .unwrap();
    assert_eq!(status.state, CleanupState::Pending);

    let events = cleanup_events(&path, "n", &status.job_id).await;
    let applied: Vec<_> = events
        .iter()
        .filter(|(kind, _, _)| kind == "cleanup_rules_applied")
        .collect();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0].1, 10);
    assert_eq!(
        applied[0].2,
        json!({"rules_version": CLEANUP_RULES_VERSION})
    );

    // Already at current rules version: reopen must scan 1 job, reopen 0, and write nothing.
    store.close().await;
    let bytes_before = std::fs::read(&path).unwrap();
    let store = Store::open(&path).await.unwrap();
    let report: CleanupReopenReport = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 50)
        .await
        .unwrap();
    assert_eq!(report.current_rules_version, CLEANUP_RULES_VERSION);
    assert_eq!(report.jobs_scanned, 1);
    assert!(report.reopened.is_empty());
    store.close().await;
    let bytes_after = std::fs::read(&path).unwrap();
    assert_eq!(
        hash(&bytes_before),
        hash(&bytes_after),
        "reopen on up-to-date database must perform zero writes"
    );
    assert_eq!(cleanup_events(&path, "n", &status.job_id).await, events);
}

#[tokio::test]
async fn reopen_transitions_all_four_states_resets_frontier_and_preserves_control_plane_facts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();

    // Seed four legacy (version-0) jobs across two namespaces covering every CleanupState.
    put_source(&store, "ns-a", "src-pending").await;
    put_source(&store, "ns-a", "src-running").await;
    put_source(&store, "ns-b", "src-complete").await;
    put_source(&store, "ns-b", "src-failed").await;
    put_object(
        &store,
        "ns-b",
        "artifact",
        "unknown-dep",
        &json!({"id": "unknown-dep", "schema_version": "rsia.unknown_future.v9"}),
        Some("src-failed"),
    )
    .await;

    // Historical management job carrying cleanup_state = "complete" must never be rewritten.
    let historical_job = json!({
        "id": "job-hist-1",
        "schema_version": "rsia.management_job.v2",
        "operation": "source.revoke",
        "state": "succeeded",
        "step": "source_revoked",
        "request_key": "rk-hist-1",
        "payload_digest": hash(b"rk-hist-1"),
        "owner_actor": "admin",
        "owner_role": "admin",
        "private_input_ref": null,
        "result": {
            "result": "source_revoked",
            "source_kind": "run",
            "source_id": "src-complete",
            "watermark_seq": 1,
            "cleanup_job_id": "cleanup-hist",
            "cleanup_state": "complete"
        },
        "error_code": null,
        "created_at": 1,
        "updated_at": 2
    });
    put_object(&store, "ns-b", "job", "job-hist-1", &historical_job, None).await;

    let admin_a = ctx("ns-a", "admin", Role::Admin);
    let admin_b = ctx("ns-b", "admin", Role::Admin);
    let j_pending = LifecycleStore::begin_revoke(
        &admin_a,
        &store,
        source_ref("src-pending"),
        "legacy pending",
        10,
    )
    .await
    .unwrap();
    let j_running = LifecycleStore::begin_revoke(
        &admin_a,
        &store,
        source_ref("src-running"),
        "legacy running",
        11,
    )
    .await
    .unwrap();
    let j_complete = LifecycleStore::begin_revoke(
        &admin_b,
        &store,
        source_ref("src-complete"),
        "legacy complete",
        12,
    )
    .await
    .unwrap();
    assert_eq!(
        drive_to_terminal(&store, "ns-b", &j_complete.job_id, 13).await,
        CleanupState::Complete
    );
    let j_failed = LifecycleStore::begin_revoke(
        &admin_b,
        &store,
        source_ref("src-failed"),
        "legacy failed",
        20,
    )
    .await
    .unwrap();
    assert_eq!(
        drive_to_terminal(&store, "ns-b", &j_failed.job_id, 21).await,
        CleanupState::Failed
    );

    // Strip `cleanup_rules_applied` and craft realistic Phase-1 state across all 4 jobs.
    for (ns, job_id) in [
        ("ns-a", j_pending.job_id.as_str()),
        ("ns-a", j_running.job_id.as_str()),
        ("ns-b", j_complete.job_id.as_str()),
        ("ns-b", j_failed.job_id.as_str()),
    ] {
        delete_rules_applied_events(&path, ns, job_id).await;
    }
    {
        let mut conn = open_raw(&path).await;
        sqlx::query(
            "UPDATE revoke_cleanup_jobs SET state='running', processed_nodes=3 WHERE namespace='ns-a' AND job_id=?",
        )
        .bind(&j_running.job_id)
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE revoke_cleanup_frontier SET expanded=1, cursor_src_kind='artifact', cursor_src_id='c-1'
             WHERE namespace='ns-a' AND job_id=?",
        )
        .bind(&j_running.job_id)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    // Snapshot objects, audit, watermarks, and control-plane facts before reopen.
    let objects_before = table_dump(
        &path,
        "SELECT namespace || '|' || kind || '|' || id || '|' || revision || '|' || body FROM objects ORDER BY namespace, kind, id",
    )
    .await;
    let audit_before = table_dump(
        &path,
        "SELECT seq || '|' || namespace || '|' || payload || '|' || digest FROM audit ORDER BY seq",
    )
    .await;
    let watermarks_before = table_dump(
        &path,
        "SELECT namespace || '|' || seq || '|' || digest FROM revoke_watermark ORDER BY namespace",
    )
    .await;
    let facts_before = read_control_plane_facts(&path).await.unwrap();

    // Run startup reopen.
    let report = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 500)
        .await
        .unwrap();
    assert_eq!(report.current_rules_version, CLEANUP_RULES_VERSION);
    assert_eq!(report.jobs_scanned, 4);
    assert_eq!(report.reopened.len(), 4);

    let mut expected = vec![
        ReopenedCleanupJob {
            namespace: "ns-a".into(),
            job_id: j_pending.job_id.clone(),
            source_kind: "run".into(),
            source_id: "src-pending".into(),
            from_version: 0,
            to_version: CLEANUP_RULES_VERSION,
            previous_state: CleanupState::Pending,
        },
        ReopenedCleanupJob {
            namespace: "ns-a".into(),
            job_id: j_running.job_id.clone(),
            source_kind: "run".into(),
            source_id: "src-running".into(),
            from_version: 0,
            to_version: CLEANUP_RULES_VERSION,
            previous_state: CleanupState::Running,
        },
        ReopenedCleanupJob {
            namespace: "ns-b".into(),
            job_id: j_complete.job_id.clone(),
            source_kind: "run".into(),
            source_id: "src-complete".into(),
            from_version: 0,
            to_version: CLEANUP_RULES_VERSION,
            previous_state: CleanupState::Complete,
        },
        ReopenedCleanupJob {
            namespace: "ns-b".into(),
            job_id: j_failed.job_id.clone(),
            source_kind: "run".into(),
            source_id: "src-failed".into(),
            from_version: 0,
            to_version: CLEANUP_RULES_VERSION,
            previous_state: CleanupState::Failed,
        },
    ];
    expected.sort_by(|a, b| (&a.namespace, &a.job_id).cmp(&(&b.namespace, &b.job_id)));
    assert_eq!(report.reopened, expected);

    // Every job is now pending with processed_nodes=0, last_error=NULL, all frontier unexpanded & cursors NULL.
    for item in &expected {
        let admin = ctx(&item.namespace, "admin", Role::Admin);
        let st = LifecycleStore::cleanup_status(&admin, &store, &item.job_id)
            .await
            .unwrap();
        assert_eq!(st.state, CleanupState::Pending);
        assert_eq!(st.processed_nodes, 0);
        assert_eq!(st.last_error, None);
        assert!(st.pending_nodes >= 1);

        let mut conn = open_raw(&path).await;
        let bad_frontier: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM revoke_cleanup_frontier
             WHERE namespace=? AND job_id=?
               AND (expanded != 0 OR cursor_src_kind IS NOT NULL OR cursor_src_id IS NOT NULL)",
        )
        .bind(&item.namespace)
        .bind(&item.job_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(bad_frontier, 0);
        let updated_at: i64 = sqlx::query_scalar(
            "SELECT updated_at FROM revoke_cleanup_jobs WHERE namespace=? AND job_id=?",
        )
        .bind(&item.namespace)
        .bind(&item.job_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(updated_at, 500);
        conn.close().await.unwrap();

        let events = cleanup_events(&path, &item.namespace, &item.job_id).await;
        let reopened_ev: Vec<_> = events
            .iter()
            .filter(|(k, _, _)| k == "cleanup_resweep_reopened")
            .collect();
        assert_eq!(reopened_ev.len(), 1);
        assert_eq!(reopened_ev[0].1, 500);
        let prev_str = serde_json::to_value(item.previous_state).unwrap();
        assert_eq!(
            reopened_ev[0].2,
            json!({
                "from_version": 0,
                "to_version": CLEANUP_RULES_VERSION,
                "previous_state": prev_str
            })
        );
        let applied_ev: Vec<_> = events
            .iter()
            .filter(|(k, _, _)| k == "cleanup_rules_applied")
            .collect();
        assert_eq!(applied_ev.len(), 1);
        assert_eq!(applied_ev[0].1, 500);
        assert_eq!(
            applied_ev[0].2,
            json!({"rules_version": CLEANUP_RULES_VERSION})
        );
    }

    // Open-jobs partial index sees all 4 reopened jobs.
    {
        let mut conn = open_raw(&path).await;
        let open_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM revoke_cleanup_jobs INDEXED BY revoke_cleanup_jobs_open
             WHERE state <> 'complete'",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(open_count, 4);
        conn.close().await.unwrap();
    }

    // Objects (including tombstones & historical management job), audit, watermarks,
    // and ControlPlaneFacts are untouched -> rollback window remains open.
    assert_eq!(
        table_dump(
            &path,
            "SELECT namespace || '|' || kind || '|' || id || '|' || revision || '|' || body FROM objects ORDER BY namespace, kind, id",
        )
        .await,
        objects_before
    );
    assert_eq!(
        table_dump(
            &path,
            "SELECT seq || '|' || namespace || '|' || payload || '|' || digest FROM audit ORDER BY seq",
        )
        .await,
        audit_before
    );
    assert_eq!(
        table_dump(
            &path,
            "SELECT namespace || '|' || seq || '|' || digest FROM revoke_watermark ORDER BY namespace",
        )
        .await,
        watermarks_before
    );
    let facts_after = read_control_plane_facts(&path).await.unwrap();
    assert_eq!(facts_after, facts_before);

    // Second reopen at the same version is strictly zero-write and idempotent.
    let second = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 600)
        .await
        .unwrap();
    assert_eq!(second.jobs_scanned, 4);
    assert!(second.reopened.is_empty());
    let mut conn = open_raw(&path).await;
    let max_updated: i64 = sqlx::query_scalar("SELECT MAX(updated_at) FROM revoke_cleanup_jobs")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    assert_eq!(max_updated, 500);
}

#[tokio::test]
async fn reopen_selectively_reopens_outdated_and_malformed_and_supports_version_bumps() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();

    for id in ["src-current", "src-v0", "src-v1", "src-bad"] {
        put_source(&store, "n", id).await;
    }
    let admin = ctx("n", "admin", Role::Admin);
    let j_cur = LifecycleStore::begin_revoke(&admin, &store, source_ref("src-current"), "cur", 10)
        .await
        .unwrap();
    assert_eq!(
        drive_to_terminal(&store, "n", &j_cur.job_id, 11).await,
        CleanupState::Complete
    );
    let j_v0 = LifecycleStore::begin_revoke(&admin, &store, source_ref("src-v0"), "v0", 20)
        .await
        .unwrap();
    let j_v1 = LifecycleStore::begin_revoke(&admin, &store, source_ref("src-v1"), "v1", 21)
        .await
        .unwrap();
    let j_bad = LifecycleStore::begin_revoke(&admin, &store, source_ref("src-bad"), "bad", 22)
        .await
        .unwrap();

    delete_rules_applied_events(&path, "n", &j_v0.job_id).await;
    {
        let mut conn = open_raw(&path).await;
        sqlx::query(
            "UPDATE revoke_cleanup_events SET details='{\"rules_version\":1}'
             WHERE namespace='n' AND job_id=? AND event_kind='cleanup_rules_applied'",
        )
        .bind(&j_v1.job_id)
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE revoke_cleanup_events SET details='{\"unexpected\":true}'
             WHERE namespace='n' AND job_id=? AND event_kind='cleanup_rules_applied'",
        )
        .bind(&j_bad.job_id)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    // Invalid inputs refused with zero writes.
    assert!(matches!(
        LifecycleStore::reopen_outdated_cleanup_jobs_to_version(&store, 0, 100).await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        LifecycleStore::reopen_outdated_cleanup_jobs(&store, -1).await,
        Err(Error::Invalid(_))
    ));

    let report = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 100)
        .await
        .unwrap();
    assert_eq!(report.jobs_scanned, 4);
    let ids: Vec<&str> = report.reopened.iter().map(|r| r.job_id.as_str()).collect();
    // Current build uses CLEANUP_RULES_VERSION == 3: j_cur is already at
    // version 3 and must remain untouched; j_v1 (rules_version 1 < 3), j_v0
    // (no event -> 0), and j_bad (malformed event -> 0) are reopened to 3.
    assert!(!ids.contains(&j_cur.job_id.as_str()));
    assert!(ids.contains(&j_v1.job_id.as_str()));
    assert!(ids.contains(&j_v0.job_id.as_str()));
    assert!(ids.contains(&j_bad.job_id.as_str()));
    let v1_entry = report
        .reopened
        .iter()
        .find(|r| r.job_id == j_v1.job_id)
        .unwrap();
    assert_eq!(v1_entry.from_version, 1);
    assert_eq!(v1_entry.to_version, CLEANUP_RULES_VERSION);
    let v0_entry = report
        .reopened
        .iter()
        .find(|r| r.job_id == j_v0.job_id)
        .unwrap();
    assert_eq!(v0_entry.from_version, 0);
    assert_eq!(v0_entry.to_version, CLEANUP_RULES_VERSION);
    let bad_entry = report
        .reopened
        .iter()
        .find(|r| r.job_id == j_bad.job_id)
        .unwrap();
    assert_eq!(bad_entry.from_version, 0);
    assert_eq!(bad_entry.to_version, CLEANUP_RULES_VERSION);

    // Current job stayed Complete and untouched.
    assert_eq!(
        LifecycleStore::cleanup_status(&admin, &store, &j_cur.job_id)
            .await
            .unwrap()
            .state,
        CleanupState::Complete
    );

    // Bumping target_version by +1 (3 -> 4) reopens all 4 jobs (including j_cur).
    let bumped = LifecycleStore::reopen_outdated_cleanup_jobs_to_version(
        &store,
        CLEANUP_RULES_VERSION + 1,
        200,
    )
    .await
    .unwrap();
    assert_eq!(bumped.jobs_scanned, 4);
    assert_eq!(bumped.reopened.len(), 4);
    assert!(
        bumped
            .reopened
            .iter()
            .all(|r| r.from_version == CLEANUP_RULES_VERSION
                && r.to_version == CLEANUP_RULES_VERSION + 1)
    );
    assert_eq!(
        LifecycleStore::cleanup_status(&admin, &store, &j_cur.job_id)
            .await
            .unwrap()
            .state,
        CleanupState::Pending
    );

    // Re-running at target_version = CLEANUP_RULES_VERSION + 1 is a zero-reopen no-op.
    let bumped_again = LifecycleStore::reopen_outdated_cleanup_jobs_to_version(
        &store,
        CLEANUP_RULES_VERSION + 1,
        201,
    )
    .await
    .unwrap();
    assert_eq!(bumped_again.jobs_scanned, 4);
    assert!(bumped_again.reopened.is_empty());
}

#[tokio::test]
async fn reopened_complete_job_reclaims_capacity_until_cleanup_continue_completes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();

    // Seed a source run and a dependent bare service run + bare improver proposal.
    put_source(&store, "n", "src-cap").await;
    let service_run = json!({
        "id": "svc-run-1",
        "owner": "admin",
        "goal": "secret goal text",
        "snapshot_id": "snap-1",
        "improver_version": "0.1.0",
        "capabilities": ["fs_read"],
        "status": "open",
        "source": "trusted_host_snapshot",
        "created_at": 1
    });
    put_object(
        &store,
        "n",
        "artifact",
        "svc-run-1",
        &service_run,
        Some("src-cap"),
    )
    .await;
    let improver_proposal = json!({
        "id": "prop-imp-1",
        "owner": "admin",
        "proposal": {
            "request_key": "rk-prop-1",
            "run_id": "svc-run-1",
            "kind": "improver",
            "parent_snapshot": hash(b"parent"),
            "hypothesis": "h",
            "applicability": "a",
            "counterexample": "c",
            "content": "secret improver body",
            "evidence_refs": [],
            "required_capabilities": [],
            "dependencies": []
        },
        "digest": hash(b"prop-imp-1"),
        "state": "proposed",
        "improver_version": "0.1.0",
        "evaluation_id": null,
        "approved_by": null,
        "created_at": 1
    });
    put_object(
        &store,
        "n",
        "candidate",
        "prop-imp-1",
        &improver_proposal,
        Some("src-cap"),
    )
    .await;

    let admin = ctx("n", "admin", Role::Admin);
    let job = LifecycleStore::begin_revoke(&admin, &store, source_ref("src-cap"), "cap test", 10)
        .await
        .unwrap();
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 11).await,
        CleanupState::Complete
    );

    // After completed cleanup: lawful redaction frees Run place of svc-run-1 and Skill place of prop-imp-1.
    let counts_complete = {
        let mut s = store.session().await.unwrap();
        let runs = s.capacity_used(CapacityItem::Run).await.unwrap();
        let skills = s.capacity_used(CapacityItem::Skill).await.unwrap();
        s.commit().await.unwrap();
        (runs, skills)
    };
    assert_eq!(counts_complete, (0, 0));

    // Simulate legacy version-0 job and reopen on startup.
    delete_rules_applied_events(&path, "n", &job.job_id).await;
    let report = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 100)
        .await
        .unwrap();
    assert_eq!(report.reopened.len(), 1);
    assert_eq!(report.reopened[0].previous_state, CleanupState::Complete);

    // While reopened (Pending, not Complete), cleared rows re-occupy capacity places (plan2:D-124).
    let counts_reopened = {
        let mut s = store.session().await.unwrap();
        let runs = s.capacity_used(CapacityItem::Run).await.unwrap();
        let skills = s.capacity_used(CapacityItem::Skill).await.unwrap();
        s.commit().await.unwrap();
        (runs, skills)
    };
    assert_eq!(counts_reopened, (1, 1));

    // Explicit cleanup.continue drives the reopened job back to Complete and releases capacity.
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 101).await,
        CleanupState::Complete
    );
    let counts_after_continue = {
        let mut s = store.session().await.unwrap();
        let runs = s.capacity_used(CapacityItem::Run).await.unwrap();
        let skills = s.capacity_used(CapacityItem::Skill).await.unwrap();
        s.commit().await.unwrap();
        (runs, skills)
    };
    assert_eq!(counts_after_continue, (0, 0));
}

#[tokio::test]
async fn reopened_complete_job_clears_missed_candidate_bundle_and_fails_unknown_candidate_placeholder()
 {
    // 1. A0A-19 resweep: legacy completed job cleared candidate v2, leaving its v3 bundle plaintext.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("resweep.sqlite3");
    let store = Store::open(&path).await.unwrap();

    put_source(&store, "n", "S").await;
    let digest = hash(b"bundle-v3");
    let bundle_id = format!("formal-bundle-{digest}");
    let bundle_plain = json!({
        "id": bundle_id,
        "schema_version": "rsia.authenticated_bundle.v3",
        "bundle": {"skill": {"content": SECRET_TEXT}}
    });
    let cand_body = json!({
        "id": "cand-1",
        "schema_version": "rsia.release_candidate.v2",
        "bundle_digest": digest,
        "bundle": {"skill": {"content": SECRET_TEXT}}
    });
    put_object(&store, "n", "artifact", &bundle_id, &bundle_plain, None).await;
    put_object(&store, "n", "artifact", "cand-1", &cand_body, Some("S")).await;

    let admin = ctx("n", "admin", Role::Admin);
    let job = LifecycleStore::begin_revoke(&admin, &store, source_ref("S"), "a0a19", 10)
        .await
        .unwrap();
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 11).await,
        CleanupState::Complete
    );

    // Restore the legacy pre-A0A-19 state: candidate already redacted, bundle still plaintext, no rules_version event.
    put_object(&store, "n", "artifact", &bundle_id, &bundle_plain, None).await;
    delete_rules_applied_events(&path, "n", &job.job_id).await;

    // Startup reopen must NOT auto-resume cleanup; bundle stays plaintext until cleanup.continue.
    let report = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 100)
        .await
        .unwrap();
    assert_eq!(report.reopened.len(), 1);
    {
        let mut s = store.session().await.unwrap();
        let b: Value = s.need(&admin, "artifact", &bundle_id).await.unwrap();
        assert_eq!(b["schema_version"], "rsia.authenticated_bundle.v3");
        s.commit().await.unwrap();
    }

    // Explicit cleanup.continue re-walks from source through redacted candidate and clears the bundle.
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 101).await,
        CleanupState::Complete
    );
    {
        let mut s = store.session().await.unwrap();
        let b: Value = s.need(&admin, "artifact", &bundle_id).await.unwrap();
        assert_eq!(b["schema_version"], "rsia.redacted.v1");
        assert_eq!(b["original_schema"], "rsia.authenticated_bundle.v3");
        assert!(!b.to_string().contains(SECRET_TEXT));
        s.commit().await.unwrap();
    }

    // 2. Unrecognized redacted candidate schema (ancillary content this build cannot clear) must FAIL, never complete.
    let dir2 = tempfile::tempdir().unwrap();
    let path2 = dir2.path().join("unknown-cand.sqlite3");
    let store2 = Store::open(&path2).await.unwrap();
    put_source(&store2, "n", "S2").await;
    let unknown_redacted_cand = json!({
        "id": "cand-future",
        "schema_version": "rsia.redacted.v1",
        "state": "source_revoked",
        "original_kind": "artifact",
        "original_schema": "rsia.release_candidate.v99",
        "original_digest": hash(b"cand-future"),
        "metadata": {"bundle_digest": hash(b"bundle-v99")}
    });
    put_object(
        &store2,
        "n",
        "artifact",
        "cand-future",
        &unknown_redacted_cand,
        Some("S2"),
    )
    .await;
    let job2 = LifecycleStore::begin_revoke(&admin, &store2, source_ref("S2"), "unknown cand", 10)
        .await
        .unwrap();
    assert_eq!(
        drive_to_terminal(&store2, "n", &job2.job_id, 11).await,
        CleanupState::Failed
    );
    let st2 = LifecycleStore::cleanup_status(&admin, &store2, &job2.job_id)
        .await
        .unwrap();
    assert!(
        st2.last_error
            .as_deref()
            .is_some_and(|e| e.contains("blocked_unknown_scope:redacted_candidate_schema")),
        "expected unknown redacted candidate schema failure, got {:?}",
        st2.last_error
    );
}

#[tokio::test]
async fn admin_retry_of_failed_job_records_cleanup_rules_applied() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("retry.sqlite3");
    let store = Store::open(&path).await.unwrap();
    put_source(&store, "n", "S").await;
    put_object(
        &store,
        "n",
        "artifact",
        "u1",
        &json!({"id": "u1", "schema_version": "rsia.unknown_future.v9"}),
        Some("S"),
    )
    .await;
    let admin = ctx("n", "admin", Role::Admin);
    let job = LifecycleStore::begin_revoke(&admin, &store, source_ref("S"), "retry test", 10)
        .await
        .unwrap();
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 11).await,
        CleanupState::Failed
    );

    // Strip old rules_applied to simulate a failed legacy job retried directly by Admin.
    delete_rules_applied_events(&path, "n", &job.job_id).await;
    // Resolve unknown node to a known redactable body, then Admin retries via cleanup_step.
    put_object(
        &store,
        "n",
        "artifact",
        "u1",
        &json!({"id": "u1", "schema_version": "rsia.repair_template.v1", "payload": SECRET_TEXT}),
        None,
    )
    .await;
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 50).await,
        CleanupState::Complete
    );
    let events = cleanup_events(&path, "n", &job.job_id).await;
    let applied: Vec<_> = events
        .iter()
        .filter(|(k, _, _)| k == "cleanup_rules_applied")
        .collect();
    assert_eq!(applied.len(), 1);
    assert_eq!(
        applied[0].2,
        json!({"rules_version": CLEANUP_RULES_VERSION})
    );
}

fn sqlite_header_change_counter(path: &Path) -> [u8; 4] {
    let bytes = std::fs::read(path).unwrap();
    assert!(bytes.len() >= 28);
    [bytes[24], bytes[25], bytes[26], bytes[27]]
}

#[tokio::test]
async fn reopen_and_resweep_memory_record_source_clears_missed_content_at_current_version() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mem-reopen.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = ctx("n", "admin", Role::Admin);
    let host = ctx("n", "host-1", Role::Host);

    let (bank_id, bank_epoch_id) = {
        let mut s = store.session().await.unwrap();
        let created = s
            .create_memory_bank(
                &admin,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "create-mem-reopen".into(),
                    repo_id: "repo".into(),
                    bank_label: "main".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        s.configure_memory_bank(
            &admin,
            &ConfigureBankRequest {
                request_key: "enable-mem-reopen".into(),
                bank_id: created.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
        s.put(
            &admin,
            "artifact",
            "svc-run-mem-1",
            "admin",
            &json!({
                "id": "svc-run-mem-1",
                "owner": "agent",
                "goal": "g",
                "snapshot_id": "snap-mem-1",
                "improver_version": "unavailable",
                "capabilities": [],
                "status": "prepared",
                "source": "trusted_host_snapshot",
                "created_at": 1,
                "host_class": "claude",
                "ingress": "http"
            }),
        )
        .await
        .unwrap();
        s.put_edge(
            &admin,
            "artifact",
            "svc-run-mem-1",
            "artifact",
            "snap-mem-1",
        )
        .await
        .unwrap();
        let ingested = s
            .ingest_memory_trace(
                ExtractionPermit::test_only_bypass_kill_switch(),
                &host,
                &IngestInput {
                    bank_id: created.bank_id.clone(),
                    bank_epoch_id: created.bank_epoch_id.clone(),
                    ingest_id: "ing-mem-reopen-1".into(),
                    run_id: "svc-run-mem-1".into(),
                    scope_id: "project".into(),
                    role_tag: "coder".into(),
                    payload_sha256: "a".repeat(64),
                    actor_host: "host-1".into(),
                    actor_host_class: "claude".into(),
                    echo_spans_json: "[]".into(),
                    echo_spans_truncated: false,
                    redactions: BTreeMap::new(),
                    gap_reasons: Vec::new(),
                    candidates: vec![IngestCandidate {
                        signal_sha256: hash(b"sig-mem-reopen-1"),
                        narrative_summary: format!("secret narrative {SECRET_TEXT}"),
                        own_details: Some(format!("secret details {SECRET_TEXT}")),
                    }],
                    code_round: None,
                },
            )
            .await
            .unwrap();
        let record_id = ingested.records[0].record_id.clone();
        s.put(
            &admin,
            "artifact",
            "derived-from-mem",
            "admin",
            &json!({
                "id": "derived-from-mem",
                "schema_version": "rsia.repair_template.v1",
                "payload": SECRET_TEXT
            }),
        )
        .await
        .unwrap();
        s.put_edge(
            &admin,
            "artifact",
            "derived-from-mem",
            "memory_record",
            &record_id,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        (created.bank_id, record_id)
    };
    let record_id = bank_epoch_id;

    let mem_source = TypedObjectRef {
        kind: "memory_record".into(),
        id: record_id.clone(),
    };
    let job = LifecycleStore::begin_revoke(&admin, &store, mem_source, "revoke mem record", 10)
        .await
        .unwrap();
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 11).await,
        CleanupState::Complete
    );

    // Simulate an older version-0 completed sweep that missed record text, token postings,
    // and downstream artifact content, and lacked a cleanup_rules_applied event.
    delete_rules_applied_events(&path, "n", &job.job_id).await;
    {
        let mut conn = open_raw(&path).await;
        sqlx::query(
            "UPDATE memory_records
             SET state='active', ended_seq=NULL, narrative_summary=?, own_details=?
             WHERE bank_id=? AND record_id=?",
        )
        .bind(format!("legacy missed {SECRET_TEXT}"))
        .bind(format!("legacy details {SECRET_TEXT}"))
        .bind(&bank_id)
        .bind(&record_id)
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query("UPDATE memory_banks SET active_count = active_count + 1 WHERE bank_id=?")
            .bind(&bank_id)
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version)
             VALUES(?,'legacysecret',?,1,2,'tok-v1')",
        )
        .bind(&bank_id)
        .bind(&record_id)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }
    put_object(
        &store,
        "n",
        "artifact",
        "derived-from-mem",
        &json!({
            "id": "derived-from-mem",
            "schema_version": "rsia.repair_template.v1",
            "payload": SECRET_TEXT
        }),
        None,
    )
    .await;

    // Startup reopen resets the memory_record-sourced job to pending without auto-cleaning.
    let report = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 100)
        .await
        .unwrap();
    assert_eq!(
        report.reopened,
        vec![ReopenedCleanupJob {
            namespace: "n".into(),
            job_id: job.job_id.clone(),
            source_kind: "memory_record".into(),
            source_id: record_id.clone(),
            from_version: 0,
            to_version: CLEANUP_RULES_VERSION,
            previous_state: CleanupState::Complete,
        }]
    );
    // Reopen must not auto-execute cleanup before explicit continuation.
    let pre_state: String = {
        let mut conn = open_raw(&path).await;
        let v: String =
            sqlx::query_scalar("SELECT state FROM memory_records WHERE bank_id=? AND record_id=?")
                .bind(&bank_id)
                .bind(&record_id)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        conn.close().await.unwrap();
        v
    };
    assert_eq!(pre_state, "active");

    // Continuing the reopened job rescans from the memory_record source and clears all missed content.
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 101).await,
        CleanupState::Complete
    );
    {
        let mut conn = open_raw(&path).await;
        let row = sqlx::query(
            "SELECT state, narrative_summary, own_details, inherited_details_block
             FROM memory_records WHERE bank_id=? AND record_id=?",
        )
        .bind(&bank_id)
        .bind(&record_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(row.get::<String, _>("state"), "revoked");
        assert!(row.get::<Option<String>, _>("narrative_summary").is_none());
        assert!(row.get::<Option<String>, _>("own_details").is_none());
        assert!(
            row.get::<Option<String>, _>("inherited_details_block")
                .is_none()
        );
        let postings: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM memory_token_postings WHERE bank_id=? AND record_id=?",
        )
        .bind(&bank_id)
        .bind(&record_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(postings, 0);
        conn.close().await.unwrap();
    }
    {
        let mut s = store.session().await.unwrap();
        let derived: Value = s
            .need(&admin, "artifact", "derived-from-mem")
            .await
            .unwrap();
        assert_eq!(derived["schema_version"], "rsia.redacted.v1");
        assert!(!derived.to_string().contains(SECRET_TEXT));
        s.commit().await.unwrap();
    }

    // Subsequent startup reopen sees current rules version and writes nothing.
    store.close().await;
    let counter_before = sqlite_header_change_counter(&path);
    let sha_before = hash(&std::fs::read(&path).unwrap());
    let store = Store::open(&path).await.unwrap();
    let again = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 200)
        .await
        .unwrap();
    assert!(again.reopened.is_empty());
    store.close().await;
    assert_eq!(sqlite_header_change_counter(&path), counter_before);
    assert_eq!(hash(&std::fs::read(&path).unwrap()), sha_before);
}

#[tokio::test]
async fn restore_scrub_stamps_rules_version_on_replayed_job_so_startup_reopen_writes_zero() {
    let dir = tempfile::tempdir().unwrap();
    let live_path = dir.path().join("live.sqlite3");
    let backup_path = dir.path().join("restored.sqlite3");
    let store = Store::open(&live_path).await.unwrap();
    let admin = ctx("n", "admin", Role::Admin);
    let host = ctx("n", "host-1", Role::Host);

    let (bank_id, record_id) = {
        let mut s = store.session().await.unwrap();
        let created = s
            .create_memory_bank(
                &admin,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "create-scrub-reopen".into(),
                    repo_id: "repo".into(),
                    bank_label: "main".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        s.configure_memory_bank(
            &admin,
            &ConfigureBankRequest {
                request_key: "enable-scrub-reopen".into(),
                bank_id: created.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
        s.bump_watermark(&admin, &"0".repeat(64)).await.unwrap();
        s.put(
            &admin,
            "artifact",
            "svc-run-scrub-1",
            "admin",
            &json!({
                "id": "svc-run-scrub-1",
                "owner": "agent",
                "goal": "g",
                "snapshot_id": "snap-scrub-1",
                "improver_version": "unavailable",
                "capabilities": [],
                "status": "prepared",
                "source": "trusted_host_snapshot",
                "created_at": 1,
                "host_class": "claude",
                "ingress": "http"
            }),
        )
        .await
        .unwrap();
        s.put_edge(
            &admin,
            "artifact",
            "svc-run-scrub-1",
            "artifact",
            "snap-scrub-1",
        )
        .await
        .unwrap();
        let ingested = s
            .ingest_memory_trace(
                ExtractionPermit::test_only_bypass_kill_switch(),
                &host,
                &IngestInput {
                    bank_id: created.bank_id.clone(),
                    bank_epoch_id: created.bank_epoch_id.clone(),
                    ingest_id: "ing-scrub-1".into(),
                    run_id: "svc-run-scrub-1".into(),
                    scope_id: "project".into(),
                    role_tag: "coder".into(),
                    payload_sha256: "b".repeat(64),
                    actor_host: "host-1".into(),
                    actor_host_class: "claude".into(),
                    echo_spans_json: "[]".into(),
                    echo_spans_truncated: false,
                    redactions: BTreeMap::new(),
                    gap_reasons: Vec::new(),
                    candidates: vec![IngestCandidate {
                        signal_sha256: hash(b"sig-scrub-1"),
                        narrative_summary: format!("scrubbed {SECRET_TEXT}"),
                        own_details: Some(format!("scrubbed detail {SECRET_TEXT}")),
                    }],
                    code_round: None,
                },
            )
            .await
            .unwrap();
        s.commit().await.unwrap();
        (created.bank_id, ingested.records[0].record_id.clone())
    };

    // Snapshot backup DB before revoking on live.
    {
        let mut conn = open_raw(&live_path).await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "VACUUM INTO '{}'",
            backup_path.display()
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    // Revoke on live DB and replay via scripts/restore_backup.py::replay_delta (which writes
    // a pending cleanup job without any cleanup_rules_applied event).
    let revoked = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: "svc-run-scrub-1".into(),
        },
        "revoked after backup",
        10,
    )
    .await
    .unwrap();
    store.close().await;

    let event = json!([{
        "namespace": "n",
        "source_kind": "artifact",
        "source_id": "svc-run-scrub-1",
        "reason": "revoked after backup",
        "seq": revoked.watermark_seq,
        "digest": revoked.watermark_digest,
        "created_at": 10
    }]);
    let py = "import importlib.util,json,sys
spec=importlib.util.spec_from_file_location('restore_backup',sys.argv[1])
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.replay_delta(sys.argv[2],json.loads(sys.argv[3]))";
    let out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .args(["-c", py, RESTORE_SCRIPT])
        .arg(&backup_path)
        .arg(event.to_string())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");

    // Confirm restore_backup.py created the pending cleanup job with zero rules_applied events.
    let replayed_job_id: String = {
        let mut conn = open_raw(&backup_path).await;
        let jid: String = sqlx::query_scalar(
            "SELECT job_id FROM revoke_cleanup_jobs WHERE namespace='n' AND state='pending'",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        jid
    };
    let events_before = cleanup_events(&backup_path, "n", &replayed_job_id).await;
    assert!(
        events_before
            .iter()
            .all(|(k, _, _)| k != "cleanup_rules_applied"),
        "restore script must not write cleanup_rules_applied: {events_before:?}"
    );

    // Offline restore_scrub stamps CLEANUP_RULES_VERSION before running the job to complete.
    {
        let scrub_store = Store::open_for_restore_scrub(&backup_path).await.unwrap();
        let report = restore_scrub(&scrub_store).await.unwrap();
        assert_eq!(report.cleanup_jobs_run, 1);
        scrub_store.close().await;
    }

    let events_after = cleanup_events(&backup_path, "n", &replayed_job_id).await;
    let last_applied = events_after
        .iter()
        .rev()
        .find(|(k, _, _)| k == "cleanup_rules_applied")
        .expect("restore_scrub must stamp cleanup_rules_applied");
    assert_eq!(
        last_applied.2,
        json!({"rules_version": CLEANUP_RULES_VERSION})
    );
    assert!(
        events_after
            .iter()
            .any(|(k, _, d)| k == "cleanup_resweep_reopened"
                && d["from_version"] == 0
                && d["to_version"] == CLEANUP_RULES_VERSION
                && d["previous_state"] == "pending"),
        "expected cleanup_resweep_reopened audit trail: {events_after:?}"
    );

    // Verify revoked record was cleared by scrub.
    {
        let mut conn = open_raw(&backup_path).await;
        let state: String =
            sqlx::query_scalar("SELECT state FROM memory_records WHERE bank_id=? AND record_id=?")
                .bind(&bank_id)
                .bind(&record_id)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(state, "revoked");
        conn.close().await.unwrap();
    }

    // Immediate startup reopen after restore_scrub must perform zero SQLite writes.
    let counter_before = sqlite_header_change_counter(&backup_path);
    let sha_before = hash(&std::fs::read(&backup_path).unwrap());
    let store = Store::open(&backup_path).await.unwrap();
    let reopen = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 500)
        .await
        .unwrap();
    assert_eq!(reopen.jobs_scanned, 1);
    assert!(
        reopen.reopened.is_empty(),
        "startup reopen after restore_scrub must not reopen replayed job: {reopen:?}"
    );
    store.close().await;
    assert_eq!(sqlite_header_change_counter(&backup_path), counter_before);
    assert_eq!(hash(&std::fs::read(&backup_path).unwrap()), sha_before);
}

#[tokio::test]
async fn restore_scrub_resets_and_stamps_half_finished_v0_pending_job_and_skips_v0_complete() {
    // Part 1: backup containing a half-finished version-0 pending cleanup job (frontier partially
    // expanded and earlier version missed content) is reset, stamped, re-swept to complete, and
    // leaves immediate startup reopen with zero writes.
    let dir1 = tempfile::tempdir().unwrap();
    let db1 = dir1.path().join("half-pending.sqlite3");
    let store1 = Store::open(&db1).await.unwrap();
    let admin = ctx("n", "admin", Role::Admin);
    put_source(&store1, "n", "src-half").await;
    put_object(
        &store1,
        "n",
        "artifact",
        "dep-half-1",
        &json!({
            "id": "dep-half-1",
            "schema_version": "rsia.repair_template.v1",
            "payload": SECRET_TEXT
        }),
        Some("src-half"),
    )
    .await;
    put_object(
        &store1,
        "n",
        "artifact",
        "dep-half-2",
        &json!({
            "id": "dep-half-2",
            "schema_version": "rsia.repair_template.v1",
            "payload": SECRET_TEXT
        }),
        Some("src-half"),
    )
    .await;
    let half_job =
        LifecycleStore::begin_revoke(&admin, &store1, source_ref("src-half"), "half", 10)
            .await
            .unwrap();
    // Advance one small step so frontier rows are partially expanded, then strip version-0
    // event and restore dep-half-1 plaintext to simulate a half-done version-0 pending job.
    let _ = LifecycleStore::cleanup_step(&admin, &store1, &half_job.job_id, 1, 11)
        .await
        .unwrap();
    put_object(
        &store1,
        "n",
        "artifact",
        "dep-half-1",
        &json!({
            "id": "dep-half-1",
            "schema_version": "rsia.repair_template.v1",
            "payload": SECRET_TEXT
        }),
        None,
    )
    .await;
    store1.close().await;
    delete_rules_applied_events(&db1, "n", &half_job.job_id).await;
    {
        let mut conn = open_raw(&db1).await;
        sqlx::query(
            "UPDATE revoke_cleanup_jobs SET state='pending', processed_nodes=1
             WHERE namespace='n' AND job_id=?",
        )
        .bind(&half_job.job_id)
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE revoke_cleanup_frontier SET expanded=1
             WHERE namespace='n' AND job_id=? AND node_kind='run' AND node_id='src-half'",
        )
        .bind(&half_job.job_id)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    {
        let scrub_store = Store::open_for_restore_scrub(&db1).await.unwrap();
        let report = restore_scrub(&scrub_store).await.unwrap();
        assert_eq!(report.cleanup_jobs_run, 1);
        scrub_store.close().await;
    }

    let events1 = cleanup_events(&db1, "n", &half_job.job_id).await;
    let last_applied1 = events1
        .iter()
        .rev()
        .find(|(k, _, _)| k == "cleanup_rules_applied")
        .expect("half-finished v0 pending job must receive cleanup_rules_applied");
    assert_eq!(
        last_applied1.2,
        json!({"rules_version": CLEANUP_RULES_VERSION})
    );
    assert!(
        events1
            .iter()
            .any(|(k, _, d)| k == "cleanup_resweep_reopened"
                && d["from_version"] == 0
                && d["to_version"] == CLEANUP_RULES_VERSION
                && d["previous_state"] == "pending")
    );

    // Verify both dependent artifacts were cleared (proving frontier was reset before resweep)
    // and immediate startup reopen writes zero bytes.
    let counter_before = sqlite_header_change_counter(&db1);
    let sha_before = hash(&std::fs::read(&db1).unwrap());
    {
        let store = Store::open(&db1).await.unwrap();
        let reopen = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 500)
            .await
            .unwrap();
        assert_eq!(reopen.jobs_scanned, 1);
        assert!(reopen.reopened.is_empty());
        store.close().await;
    }
    assert_eq!(sqlite_header_change_counter(&db1), counter_before);
    assert_eq!(hash(&std::fs::read(&db1).unwrap()), sha_before);
    {
        let store = Store::open(&db1).await.unwrap();
        let mut s = store.session().await.unwrap();
        for dep in ["dep-half-1", "dep-half-2"] {
            let v: Value = s.need(&admin, "artifact", dep).await.unwrap();
            assert_eq!(v["schema_version"], "rsia.redacted.v1", "{dep}");
            assert!(!v.to_string().contains(SECRET_TEXT), "{dep}");
        }
        s.commit().await.unwrap();
        store.close().await;
    }

    // Part 2: backup containing BOTH an older-version `complete` job AND a version-0 `pending` job.
    // Offline restore_scrub must stamp and finish only the non-complete job while leaving the
    // older-version `complete` job untouched for first startup.
    let dir2 = tempfile::tempdir().unwrap();
    let db2 = dir2.path().join("mixed-complete-and-pending.sqlite3");
    let store2 = Store::open(&db2).await.unwrap();
    put_source(&store2, "n", "src-old-complete").await;
    put_source(&store2, "n", "src-old-pending").await;
    let j_complete = LifecycleStore::begin_revoke(
        &admin,
        &store2,
        source_ref("src-old-complete"),
        "old complete",
        10,
    )
    .await
    .unwrap();
    assert_eq!(
        drive_to_terminal(&store2, "n", &j_complete.job_id, 11).await,
        CleanupState::Complete
    );
    let j_pending = LifecycleStore::begin_revoke(
        &admin,
        &store2,
        source_ref("src-old-pending"),
        "old pending",
        20,
    )
    .await
    .unwrap();
    store2.close().await;
    delete_rules_applied_events(&db2, "n", &j_complete.job_id).await;
    delete_rules_applied_events(&db2, "n", &j_pending.job_id).await;

    {
        let scrub_store = Store::open_for_restore_scrub(&db2).await.unwrap();
        let report = restore_scrub(&scrub_store).await.unwrap();
        assert_eq!(report.cleanup_jobs_run, 1);
        scrub_store.close().await;
    }

    // Old-version complete job must NOT have been reopened or stamped by restore_scrub.
    let complete_events = cleanup_events(&db2, "n", &j_complete.job_id).await;
    assert!(
        complete_events
            .iter()
            .all(|(k, _, _)| k != "cleanup_resweep_reopened" && k != "cleanup_rules_applied"),
        "restore_scrub must not touch older-version complete jobs: {complete_events:?}"
    );
    // Pending job must be complete and stamped at current version.
    let pending_events = cleanup_events(&db2, "n", &j_pending.job_id).await;
    assert_eq!(
        pending_events
            .iter()
            .rev()
            .find(|(k, _, _)| k == "cleanup_rules_applied")
            .map(|(_, _, d)| d),
        Some(&json!({"rules_version": CLEANUP_RULES_VERSION}))
    );

    // First startup afterwards reopens ONLY the older-version complete job.
    let store2 = Store::open(&db2).await.unwrap();
    let startup_report = LifecycleStore::reopen_outdated_cleanup_jobs(&store2, 500)
        .await
        .unwrap();
    assert_eq!(startup_report.jobs_scanned, 2);
    assert_eq!(startup_report.reopened.len(), 1);
    assert_eq!(startup_report.reopened[0].job_id, j_complete.job_id);
    assert_eq!(
        startup_report.reopened[0].previous_state,
        CleanupState::Complete
    );
    store2.close().await;
}

#[tokio::test]
async fn redacted_release_candidate_v3_placeholder_clears_bundle_and_passes_restore_scrub() {
    // Part 1: live cleanup/resweep encountering a redacted `rsia.release_candidate.v3`
    // placeholder must treat v3 as a known candidate schema (reaching Complete, not
    // failing as blocked_unknown_scope), mark its candidate projection revoked, and
    // clear its lingering compiled bundle.
    let dir1 = tempfile::tempdir().unwrap();
    let db1 = dir1.path().join("v3-placeholder-live.sqlite3");
    let store1 = Store::open(&db1).await.unwrap();
    let admin = ctx("n", "admin", Role::Admin);
    put_source(&store1, "n", "S-v3-placeholder").await;

    let digest_v3 = hash(b"bundle-for-v3-placeholder");
    let bundle_id = format!("formal-bundle-{digest_v3}");
    let bundle_plain = json!({
        "id": bundle_id,
        "schema_version": "rsia.authenticated_bundle.v3",
        "bundle": {"skill": {"content": SECRET_TEXT}}
    });
    let redacted_v3 = json!({
        "id": "cand-v3-placeholder",
        "schema_version": "rsia.redacted.v1",
        "state": "source_revoked",
        "original_kind": "artifact",
        "original_schema": "rsia.release_candidate.v3",
        "original_digest": hash(b"cand-v3-placeholder"),
        "metadata": {"bundle_digest": digest_v3}
    });
    put_object(&store1, "n", "artifact", &bundle_id, &bundle_plain, None).await;
    put_object(
        &store1,
        "n",
        "artifact",
        "cand-v3-placeholder",
        &redacted_v3,
        Some("S-v3-placeholder"),
    )
    .await;
    {
        let mut conn = open_raw(&db1).await;
        sqlx::query(
            "INSERT INTO view_candidate_index \
             (namespace, seq, candidate_id, parent_digest, bundle_digest, edit_manifest_digest, \
              report_id, report_digest, profile_id, proposer_actor, state, created_at_ms) \
             VALUES ('n', 1, 'cand-v3-placeholder', ?, ?, ?, NULL, NULL, 'prof-v3', 'proposer', 'pending', 100)",
        )
        .bind(hash(b"parent-v3"))
        .bind(&digest_v3)
        .bind(hash(b"manifest-v3"))
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    let job1 = LifecycleStore::begin_revoke(
        &admin,
        &store1,
        source_ref("S-v3-placeholder"),
        "v3 placeholder live",
        10,
    )
    .await
    .unwrap();
    assert_eq!(
        drive_to_terminal(&store1, "n", &job1.job_id, 11).await,
        CleanupState::Complete
    );
    {
        let mut s = store1.session().await.unwrap();
        let b: Value = s.need(&admin, "artifact", &bundle_id).await.unwrap();
        assert_eq!(b["schema_version"], "rsia.redacted.v1");
        assert_eq!(b["original_schema"], "rsia.authenticated_bundle.v3");
        assert!(!b.to_string().contains(SECRET_TEXT));
        s.commit().await.unwrap();
    }
    store1.close().await;
    let proj_states = table_dump(
        &db1,
        "SELECT state FROM view_candidate_index WHERE namespace='n' AND candidate_id='cand-v3-placeholder'",
    )
    .await;
    assert_eq!(proj_states, vec!["revoked"]);

    // Part 2: offline restore_scrub on a backup with an unfinished cleanup job reaching a
    // redacted `rsia.release_candidate.v3` placeholder must succeed (Complete, not reject restore).
    let dir2 = tempfile::tempdir().unwrap();
    let db2 = dir2.path().join("v3-placeholder-restore.sqlite3");
    let store2 = Store::open(&db2).await.unwrap();
    put_source(&store2, "n", "S-v3-backup").await;
    let digest_v3_b = hash(b"bundle-for-v3-backup");
    let bundle_id_b = format!("formal-bundle-{digest_v3_b}");
    let bundle_plain_b = json!({
        "id": bundle_id_b,
        "schema_version": "rsia.authenticated_bundle.v3",
        "bundle": {"skill": {"content": SECRET_TEXT}}
    });
    let redacted_v3_b = json!({
        "id": "cand-v3-backup",
        "schema_version": "rsia.redacted.v1",
        "state": "source_revoked",
        "original_kind": "artifact",
        "original_schema": "rsia.release_candidate.v3",
        "original_digest": hash(b"cand-v3-backup"),
        "metadata": {"bundle_digest": digest_v3_b}
    });
    put_object(
        &store2,
        "n",
        "artifact",
        &bundle_id_b,
        &bundle_plain_b,
        None,
    )
    .await;
    put_object(
        &store2,
        "n",
        "artifact",
        "cand-v3-backup",
        &redacted_v3_b,
        Some("S-v3-backup"),
    )
    .await;
    let job2 = LifecycleStore::begin_revoke(
        &admin,
        &store2,
        source_ref("S-v3-backup"),
        "v3 placeholder backup",
        20,
    )
    .await
    .unwrap();
    store2.close().await;

    {
        let scrub_store = Store::open_for_restore_scrub(&db2).await.unwrap();
        let report = restore_scrub(&scrub_store).await.unwrap();
        assert_eq!(report.cleanup_jobs_run, 1);
        scrub_store.close().await;
    }
    let job2_state = table_dump(
        &db2,
        "SELECT state FROM revoke_cleanup_jobs WHERE namespace='n'",
    )
    .await;
    assert_eq!(job2_state, vec!["complete"]);
    let store2 = Store::open(&db2).await.unwrap();
    let st2 = LifecycleStore::cleanup_status(&admin, &store2, &job2.job_id)
        .await
        .unwrap();
    assert_eq!(st2.state, CleanupState::Complete);
    {
        let mut s = store2.session().await.unwrap();
        let b: Value = s.need(&admin, "artifact", &bundle_id_b).await.unwrap();
        assert_eq!(b["schema_version"], "rsia.redacted.v1");
        assert!(!b.to_string().contains(SECRET_TEXT));
        s.commit().await.unwrap();
    }
    store2.close().await;
}

#[tokio::test]
async fn restore_scrub_resets_and_stamps_half_finished_v0_running_job() {
    // Backup containing a half-finished version-0 `running` cleanup job (frontier partially
    // expanded and an earlier build missed dep-running-1) must be reset, stamped, and fully
    // re-swept to complete by offline restore_scrub, leaving startup reopen with zero writes.
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("half-running.sqlite3");
    let store = Store::open(&db).await.unwrap();
    let admin = ctx("n", "admin", Role::Admin);
    put_source(&store, "n", "src-half-running").await;
    put_object(
        &store,
        "n",
        "artifact",
        "dep-running-1",
        &json!({
            "id": "dep-running-1",
            "schema_version": "rsia.repair_template.v1",
            "payload": SECRET_TEXT
        }),
        Some("src-half-running"),
    )
    .await;
    put_object(
        &store,
        "n",
        "artifact",
        "dep-running-2",
        &json!({
            "id": "dep-running-2",
            "schema_version": "rsia.repair_template.v1",
            "payload": SECRET_TEXT
        }),
        Some("src-half-running"),
    )
    .await;
    let job = LifecycleStore::begin_revoke(
        &admin,
        &store,
        source_ref("src-half-running"),
        "half running",
        10,
    )
    .await
    .unwrap();
    let _ = LifecycleStore::cleanup_step(&admin, &store, &job.job_id, 1, 11)
        .await
        .unwrap();
    put_object(
        &store,
        "n",
        "artifact",
        "dep-running-1",
        &json!({
            "id": "dep-running-1",
            "schema_version": "rsia.repair_template.v1",
            "payload": SECRET_TEXT
        }),
        None,
    )
    .await;
    store.close().await;
    delete_rules_applied_events(&db, "n", &job.job_id).await;
    {
        let mut conn = open_raw(&db).await;
        sqlx::query(
            "UPDATE revoke_cleanup_jobs SET state='running', processed_nodes=1 \
             WHERE namespace='n' AND job_id=?",
        )
        .bind(&job.job_id)
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE revoke_cleanup_frontier SET expanded=1 \
             WHERE namespace='n' AND job_id=? AND node_kind='run' AND node_id='src-half-running'",
        )
        .bind(&job.job_id)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    {
        let scrub_store = Store::open_for_restore_scrub(&db).await.unwrap();
        let report = restore_scrub(&scrub_store).await.unwrap();
        assert_eq!(report.cleanup_jobs_run, 1);
        scrub_store.close().await;
    }

    let events = cleanup_events(&db, "n", &job.job_id).await;
    let last_applied = events
        .iter()
        .rev()
        .find(|(k, _, _)| k == "cleanup_rules_applied")
        .expect("half-finished v0 running job must receive cleanup_rules_applied");
    assert_eq!(
        last_applied.2,
        json!({"rules_version": CLEANUP_RULES_VERSION})
    );
    assert!(
        events
            .iter()
            .any(|(k, _, d)| k == "cleanup_resweep_reopened"
                && d["from_version"] == 0
                && d["to_version"] == CLEANUP_RULES_VERSION
                && d["previous_state"] == "running"),
        "expected cleanup_resweep_reopened from running state: {events:?}"
    );
    let states = table_dump(
        &db,
        "SELECT state FROM revoke_cleanup_jobs WHERE namespace='n'",
    )
    .await;
    assert_eq!(states, vec!["complete"]);

    // Verify immediate startup reopen performs zero writes.
    let counter_before = sqlite_header_change_counter(&db);
    let sha_before = hash(&std::fs::read(&db).unwrap());
    {
        let store = Store::open(&db).await.unwrap();
        let reopen = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 500)
            .await
            .unwrap();
        assert_eq!(reopen.jobs_scanned, 1);
        assert!(reopen.reopened.is_empty());
        store.close().await;
    }
    assert_eq!(sqlite_header_change_counter(&db), counter_before);
    assert_eq!(hash(&std::fs::read(&db).unwrap()), sha_before);

    // Verify both dependent artifacts were cleared (proving frontier was reset before resweep).
    let store = Store::open(&db).await.unwrap();
    {
        let mut s = store.session().await.unwrap();
        for dep in ["dep-running-1", "dep-running-2"] {
            let v: Value = s.need(&admin, "artifact", dep).await.unwrap();
            assert_eq!(v["schema_version"], "rsia.redacted.v1", "{dep}");
            assert!(!v.to_string().contains(SECRET_TEXT), "{dep}");
        }
        s.commit().await.unwrap();
    }
    store.close().await;
}

/// A cleanup job that completed under rules version `1` (before version `2`
/// formal capture redaction and version `3` indirect `rsia.budget_call_ref.v1`
/// ledger redaction) must reopen on startup under `CLEANUP_RULES_VERSION == 3`,
/// clear both previously missed classes when continued, reach `Complete` with
/// `{"rules_version": 3}`, and perform zero SQLite writes on subsequent startup
/// (`plan2:D-124`, `plan2:AM-58`, `plan2:LC-07`).
#[tokio::test]
async fn completed_v1_job_reopens_on_startup_under_v3_and_cleans_formal_capture_and_indirect_budget_ref()
 {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("reopen-v1-to-v3.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = ctx("n", "admin", Role::Admin);
    let host = ctx("n", "broker", Role::Host);
    let scope = "scope-reopen-v3";
    let call_id = "call-indirect-v3";

    put_source(&store, "n", "S-v1-upgrade").await;
    put_object(
        &store,
        "n",
        "run",
        "S-live",
        &json!({"id": "S-live", "payload": "unrevoked-live-run-body"}),
        None,
    )
    .await;

    // Version-2 content class: formal provider capture depending on S-v1-upgrade.
    let capture_plain = json!({
        "id": "capture-v2",
        "schema_version": "rsia.actual_formal_provider_capture.v1",
        "provider_response_utf8": format!("RAW-CAPTURE-{SECRET_TEXT}"),
    });
    put_object(
        &store,
        "n",
        "artifact",
        "capture-v2",
        &capture_plain,
        Some("S-v1-upgrade"),
    )
    .await;

    // Version-3 content class: budget call whose request names only S-live while
    // its canonical `rsia.budget_call_ref.v1` depends indirectly on S-v1-upgrade
    // via `budget-ref -> mid-v3 -> S-v1-upgrade`.
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-reopen-v3".into(),
                billing_scope: scope.into(),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                payment_subject: "payer-1".into(),
                authorization_receipt_digest: hash(b"auth-reopen-v3"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let req_artifact = BudgetArtifact::from_serializable(
        "rsia.model_request.artifact.v1",
        &json!({
            "request_id": call_id,
            "source_closure": [{"id": "S-live", "digest": hash(b"S-live")}],
            "input": [{"content": format!("RAW-BUDGET-REQ-{SECRET_TEXT}")}],
        }),
    )
    .unwrap();
    store
        .reserve_budget_call_with_sources(
            &host,
            &BudgetCallReservation {
                billing_scope: scope.into(),
                call_id: call_id.into(),
                dispatch_group_id: "grp-reopen-v3".into(),
                stage: BudgetStage::Reflection,
                actual_input_digest: hash(b"input-reopen-v3"),
                request_artifact: Some(req_artifact.clone()),
                max_cost_micros: 20,
                lease_token: "lease-reopen-v3".into(),
                lease_until: 10_000,
                now: 5,
            },
            &["S-live".to_owned()],
        )
        .await
        .unwrap();
    let ref_digest = fingerprint(&("rsia.budget_call_ref.v1", "n", scope, call_id)).unwrap();
    let ref_id = format!("budget-ref-{}", &ref_digest[..32]);
    put_object(
        &store,
        "n",
        "artifact",
        "mid-v3",
        &json!({
            "id": "mid-v3",
            "schema_version": "rsia.optimization.stage_fact.v1",
            "kind": "step_completed",
        }),
        Some("S-v1-upgrade"),
    )
    .await;
    {
        let mut s = store.session().await.unwrap();
        s.put_edge(&admin, "artifact", &ref_id, "artifact", "mid-v3")
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    let job = LifecycleStore::begin_revoke(
        &admin,
        &store,
        source_ref("S-v1-upgrade"),
        "v1-to-v3 upgrade test",
        10,
    )
    .await
    .unwrap();
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 11).await,
        CleanupState::Complete
    );

    // Restore the exact post-v1 completed state: job is Complete at rules_version 1,
    // frontier expanded=1, while v2 capture and v3 indirect budget call remain unredacted.
    put_object(&store, "n", "artifact", "capture-v2", &capture_plain, None).await;
    store.close().await;
    {
        let mut conn = open_raw(&path).await;
        sqlx::query(
            "UPDATE root_budget_calls
             SET request_artifact_schema=?, request_artifact_digest=?, request_artifact_body=?
             WHERE billing_scope=? AND call_id=?",
        )
        .bind(&req_artifact.schema_version)
        .bind(&req_artifact.digest)
        .bind(&req_artifact.body)
        .bind(scope)
        .bind(call_id)
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE revoke_cleanup_events SET details='{\"rules_version\":1}'
             WHERE namespace='n' AND job_id=? AND event_kind='cleanup_rules_applied'",
        )
        .bind(&job.job_id)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    // Reopen on startup under CLEANUP_RULES_VERSION == 3.
    let store = Store::open(&path).await.unwrap();
    let report = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 500)
        .await
        .unwrap();
    assert_eq!(report.current_rules_version, CLEANUP_RULES_VERSION);
    assert_eq!(report.jobs_scanned, 1);
    assert_eq!(
        report.reopened,
        vec![ReopenedCleanupJob {
            namespace: "n".into(),
            job_id: job.job_id.clone(),
            source_kind: "run".into(),
            source_id: "S-v1-upgrade".into(),
            from_version: 1,
            to_version: CLEANUP_RULES_VERSION,
            previous_state: CleanupState::Complete,
        }]
    );

    // Reopen transitions state to Pending without auto-cleaning content yet.
    let reopened_status = LifecycleStore::cleanup_status(&admin, &store, &job.job_id)
        .await
        .unwrap();
    assert_eq!(reopened_status.state, CleanupState::Pending);
    assert_eq!(reopened_status.processed_nodes, 0);
    {
        let mut s = store.session().await.unwrap();
        let cap: Value = s.need(&admin, "artifact", "capture-v2").await.unwrap();
        assert_eq!(
            cap["schema_version"],
            "rsia.actual_formal_provider_capture.v1"
        );
        s.commit().await.unwrap();
    }
    let events = cleanup_events(&path, "n", &job.job_id).await;
    assert!(events.iter().any(|(k, at, d)| {
        k == "cleanup_resweep_reopened"
            && *at == 500
            && *d
                == json!({
                    "from_version": 1,
                    "to_version": CLEANUP_RULES_VERSION,
                    "previous_state": "complete",
                })
    }));
    let latest_applied = events
        .iter()
        .rev()
        .find(|(k, _, _)| k == "cleanup_rules_applied")
        .expect("reopen must append cleanup_rules_applied");
    assert_eq!(latest_applied.1, 500);
    assert_eq!(
        latest_applied.2,
        json!({"rules_version": CLEANUP_RULES_VERSION})
    );

    // Continuing the reopened job under version 3 cleans both v2 capture and v3 indirect budget call.
    assert_eq!(
        drive_to_terminal(&store, "n", &job.job_id, 501).await,
        CleanupState::Complete
    );
    {
        let mut s = store.session().await.unwrap();
        let cap: Value = s.need(&admin, "artifact", "capture-v2").await.unwrap();
        assert_eq!(cap["schema_version"], "rsia.redacted.v1");
        assert_eq!(
            cap["original_schema"],
            "rsia.actual_formal_provider_capture.v1"
        );
        assert!(!cap.to_string().contains(SECRET_TEXT));
        s.commit().await.unwrap();
    }
    let call_after = store
        .budget_call(&host, scope, call_id)
        .await
        .unwrap()
        .expect("budget call remains for accounting");
    assert_eq!(
        call_after.request_artifact.as_ref().unwrap().schema_version,
        "rsia.redacted.v1"
    );
    {
        let mut conn = open_raw(&path).await;
        let in_objects: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE instr(body, ?) > 0")
                .bind(SECRET_TEXT)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        let in_calls: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM root_budget_calls
             WHERE instr(COALESCE(request_artifact_body, ''), ?) > 0
                OR instr(COALESCE(transport_artifact_body, ''), ?) > 0
                OR instr(COALESCE(response_artifact_body, ''), ?) > 0",
        )
        .bind(SECRET_TEXT)
        .bind(SECRET_TEXT)
        .bind(SECRET_TEXT)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        assert_eq!((in_objects, in_calls), (0, 0));
    }

    // Subsequent startup reopen sees version 3 and performs zero SQLite writes.
    store.close().await;
    let counter_before = sqlite_header_change_counter(&path);
    let sha_before = hash(&std::fs::read(&path).unwrap());
    let store = Store::open(&path).await.unwrap();
    let again = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 600)
        .await
        .unwrap();
    assert_eq!(again.current_rules_version, CLEANUP_RULES_VERSION);
    assert_eq!(again.jobs_scanned, 1);
    assert!(again.reopened.is_empty());
    store.close().await;
    assert_eq!(sqlite_header_change_counter(&path), counter_before);
    assert_eq!(hash(&std::fs::read(&path).unwrap()), sha_before);
}
