//! Cleanup rules version tracking and startup reopen of outdated cleanup jobs
//! (plan2:D-124, plan2:AM-58, plan2:LC-07).

use evo_core::capacity::CapacityItem;
use evo_core::{Context, Error, Role, hash};
use evo_storage::Store;
use evo_storage::lifecycle::{
    CLEANUP_RULES_VERSION, CleanupReopenReport, CleanupState, LifecycleStore, ReopenedCleanupJob,
    TypedObjectRef, read_control_plane_facts,
};
use serde_json::{Value, json};
use sqlx::{Connection, Row, SqliteConnection, sqlite::SqliteConnectOptions};
use std::path::Path;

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
    const { assert!(CLEANUP_RULES_VERSION == 1) };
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
    // Initial Phase-2 build uses CLEANUP_RULES_VERSION == 1: j_cur and j_v1 are
    // already at version 1 and must remain untouched; j_v0 (no event -> 0) and
    // j_bad (malformed event -> 0) are reopened to version 1.
    assert!(!ids.contains(&j_cur.job_id.as_str()));
    assert!(!ids.contains(&j_v1.job_id.as_str()));
    assert!(ids.contains(&j_v0.job_id.as_str()));
    assert!(ids.contains(&j_bad.job_id.as_str()));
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

    // Bumping target_version by +1 (1 -> 2) reopens all 4 jobs (including j_cur and j_v1).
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

    // Re-running at target_version = 2 is a zero-reopen no-op.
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
