//! Memory cleanup async management job (`memory.cleanup.run`; plan2:AM-07,
//! plan2:AM-16, plan2:A1-13, plan2:A1-14, plan2:A1-17, plan2:D-84).
use evo_core::capacity::{CapacityItem, MAX_ARCHIVED_SERVICE_RUNS, MAX_RUNS};
use evo_core::clock::Clock;
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot,
};
use evo_core::{Context, Error, Feedback, Outcome, Prepare, Proposal, Role, hash};
use evo_engine::dispatch::{
    CommandConfig, CommandError, InstanceKind, ManagementDispatcher, ManagementJobStatusV1,
    ManagementOutcome,
};
use evo_engine::release_store::ReleaseStore;
use evo_engine::service::{HostPrepareConfig, HostService};
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse,
};
use evo_storage::memory::cleanup::DeletedReceipt;
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{IngestCandidate, IngestInput};
use evo_storage::memory::run_archive::ServiceRunArchive;
use evo_storage::sqlx::{self, Connection, Row, SqliteConnection};
use evo_storage::{ManagementJobState, Store};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

const DAY_MS: i64 = 86_400_000;

struct Fixture {
    dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    other_admin: Context,
    dispatcher: ManagementDispatcher,
    bank_id: String,
    bank_epoch_id: String,
    now_ms: i64,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let now_ms = Clock::process().millis().unwrap();
    let admin = Context::new("ns-a", "admin", Role::Admin).unwrap();
    let other_admin = Context::new("ns-b", "admin", Role::Admin).unwrap();
    let evaluator = Context::new("ns-a", "evaluator", Role::Evaluator).unwrap();
    let mut session = store.session().await.unwrap();
    let created = session
        .create_memory_bank(
            &admin,
            evo_storage::memory::banks::InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "seed-bank".into(),
                repo_id: "repo-a".into(),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    let dispatcher = ManagementDispatcher::new(
        store.clone(),
        vec![admin.clone(), other_admin.clone(), evaluator],
    )
    .unwrap()
    .with_command_config(CommandConfig {
        single_identity: true,
        instance_kind: InstanceKind::PersistentDev,
    });
    Fixture {
        dir,
        path,
        store,
        admin,
        other_admin,
        dispatcher,
        bank_id: created.bank_id,
        bank_epoch_id: created.bank_epoch_id,
        now_ms,
    }
}

async fn raw(path: &Path) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

async fn execute_sql(path: &Path, sql: &str) {
    let mut conn = raw(path).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut conn)
        .await
        .unwrap();
}

async fn db_state(path: &Path) -> (Vec<(String, i64)>, Vec<String>) {
    let mut conn = raw(path).await;
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    let mut counts = Vec::new();
    for table in tables {
        let sql = sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM \"{table}\""));
        let count: i64 = sqlx::query_scalar(sql).fetch_one(&mut conn).await.unwrap();
        counts.push((table, count));
    }
    let audits = sqlx::query("SELECT payload FROM audit ORDER BY seq")
        .fetch_all(&mut conn)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<String, _>("payload"))
        .collect();
    (counts, audits)
}

async fn audit_rows(path: &Path, operation: &str) -> i64 {
    let mut conn = raw(path).await;
    sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE json_extract(payload,'$.operation')=?")
        .bind(operation)
        .fetch_one(&mut conn)
        .await
        .unwrap()
}

async fn wait_terminal(
    dispatcher: &ManagementDispatcher,
    ctx: &Context,
    job_id: &str,
) -> ManagementJobStatusV1 {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let view = dispatcher.status_view(ctx, job_id).await.unwrap();
        if matches!(
            view.state,
            ManagementJobState::Succeeded
                | ManagementJobState::Failed
                | ManagementJobState::Cancelled
                | ManagementJobState::Blocked
        ) {
            return view;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "job {job_id} timed out: {view:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn run_cleanup(f: &Fixture, payload: Value) -> (ManagementJobStatusV1, Value) {
    let outcome = f
        .dispatcher
        .execute(&f.admin, "memory.cleanup.run", payload)
        .await
        .unwrap();
    let accepted = match outcome {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("memory.cleanup.run must run as AsyncJob"),
    };
    let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
    let result = serde_json::to_value(done.result.as_ref().expect("terminal result")).unwrap();
    (done, result)
}

fn digest() -> String {
    "a".repeat(64)
}

#[allow(clippy::too_many_arguments)]
async fn seed_record(
    path: &Path,
    bank_id: &str,
    record_id: &str,
    scope_id: &str,
    origin: &str,
    state: &str,
    commit_seq: i64,
    ended_seq: Option<i64>,
    created_at_ms: i64,
) {
    let mut conn = raw(path).await;
    let d = digest();
    let run_id = (origin != "human").then_some("run-1");
    sqlx::query(
        "INSERT INTO memory_records(
            record_id,bank_id,lineage_id,signal_sha256,parent_record_id,
            scope_id,kind,origin,state,narrative_summary,own_details,
            inherited_details_block,content_sha256,run_id,ingest_id,
            promoted_from,promotion_intent_id,commit_seq,ended_seq,created_at_ms
         ) VALUES(?,?,?,?,NULL,?,'working_fact',?,?,?,?,'',?,?,NULL,NULL,NULL,?,?,?)",
    )
    .bind(record_id)
    .bind(bank_id)
    .bind(format!("lin-{record_id}"))
    .bind(&d)
    .bind(scope_id)
    .bind(origin)
    .bind(state)
    .bind(format!("summary {record_id}"))
    .bind(format!("details {record_id}"))
    .bind(&d)
    .bind(run_id)
    .bind(commit_seq)
    .bind(ended_seq)
    .bind(created_at_ms)
    .execute(&mut conn)
    .await
    .unwrap();
}

async fn seed_snapshot(
    path: &Path,
    bank_id: &str,
    bank_epoch_id: &str,
    snapshot_id: &str,
    read_watermark_seq: i64,
    expires_at_ms: i64,
) {
    let mut conn = raw(path).await;
    let d = digest();
    sqlx::query(
        "INSERT INTO memory_snapshots(
            snapshot_id,bank_id,bank_epoch_id,freeze_request_id,anchor_run_id,
            allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
            index_version,initial_lease_secs,request_digest,first_response_digest,
            renew_count,created_at_ms,expires_at_ms
         ) VALUES(?,?,?,?,NULL,'[\"proj:p\"]',?,0,?,'tok-v1',86400,?,?,0,?,?)",
    )
    .bind(snapshot_id)
    .bind(bank_id)
    .bind(bank_epoch_id)
    .bind(format!("frq-{snapshot_id}"))
    .bind(read_watermark_seq)
    .bind(&d)
    .bind(&d)
    .bind(&d)
    .bind(expires_at_ms - DAY_MS)
    .bind(expires_at_ms)
    .execute(&mut conn)
    .await
    .unwrap();
}

async fn seed_receipt(
    path: &Path,
    bank_id: &str,
    bank_epoch_id: &str,
    receipt_id: &str,
    snapshot_id: Option<&str>,
    recorded_at_ms: i64,
    items: &[(&str, i64, &str)],
) {
    let mut conn = raw(path).await;
    let d = digest();
    let delivered = items.iter().filter(|(r, _, _)| *r == "delivered").count() as i64;
    let offered = (items.iter().filter(|(r, _, _)| *r == "offered").count() as i64).max(delivered);
    let mem_ctx = (delivered > 0).then(|| d.clone());
    sqlx::query(
        "INSERT INTO memory_recall_receipts(
            receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,
            source_ingress,request_key,request_payload_sha256,run_id,
            read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
            memory_context_sha256,policy_digest,offered_count,delivered_count,
            attached_status,recorded_at_ms
         ) VALUES(?,?,?,?,'agent','host-class','http',?,?,'run-1',1,0,?,?,?,?,?,'not_claimed',?)",
    )
    .bind(receipt_id)
    .bind(bank_id)
    .bind(bank_epoch_id)
    .bind(snapshot_id)
    .bind(format!("rk-{receipt_id}"))
    .bind(&d)
    .bind(&d)
    .bind(mem_ctx)
    .bind(&d)
    .bind(offered)
    .bind(delivered)
    .bind(recorded_at_ms)
    .execute(&mut conn)
    .await
    .unwrap();
    for (role, rank, record_id) in items {
        sqlx::query(
            "INSERT INTO memory_recall_receipt_items(receipt_id,bank_id,role,rank,record_id)
             VALUES(?,?,?,?,?)",
        )
        .bind(receipt_id)
        .bind(bank_id)
        .bind(*role)
        .bind(*rank)
        .bind(*record_id)
        .execute(&mut conn)
        .await
        .unwrap();
    }
}

async fn sync_counters(path: &Path, bank_id: &str, current_seq: i64) {
    let mut conn = raw(path).await;
    sqlx::query(
        "UPDATE memory_banks
         SET current_seq=?1,
             record_count=(SELECT COUNT(*) FROM memory_records WHERE bank_id=?2),
             active_count=(SELECT COUNT(*) FROM memory_records WHERE bank_id=?2 AND state='active'),
             session_active_count=(SELECT COUNT(*) FROM memory_records WHERE bank_id=?2 AND state='active' AND scope_id GLOB 'sess:*')
         WHERE bank_id=?2",
    )
    .bind(current_seq)
    .bind(bank_id)
    .execute(&mut conn)
    .await
    .unwrap();
}

#[tokio::test]
async fn memory_cleanup_run_applies_and_audits_once() {
    let f = fixture().await;
    let now_ms = f.now_ms;

    // Seed:
    // - 2 expired snapshots + 1 live snapshot at read_watermark_seq = 5
    // - 1 active record (seq 1), 1 inactive unseen record (seq 2..3), 1 inactive
    //   record still visible to live snapshot (seq 4..6)
    // - postings for all 3 records
    // - 2 old receipts (>= 30 days) with items + 1 fresh receipt (< 30 days)
    seed_record(
        &f.path,
        &f.bank_id,
        "r-act",
        "proj:p",
        "extracted",
        "active",
        1,
        None,
        now_ms - 40 * DAY_MS,
    )
    .await;
    seed_record(
        &f.path,
        &f.bank_id,
        "r-unseen",
        "proj:p",
        "extracted",
        "archived",
        2,
        Some(3),
        now_ms - 40 * DAY_MS,
    )
    .await;
    seed_record(
        &f.path,
        &f.bank_id,
        "r-seen",
        "proj:p",
        "extracted",
        "superseded",
        4,
        Some(6),
        now_ms - 40 * DAY_MS,
    )
    .await;
    sync_counters(&f.path, &f.bank_id, 10).await;

    {
        let mut conn = raw(&f.path).await;
        for (rec, tok) in [
            ("r-act", "tok_act"),
            ("r-unseen", "tok_unseen_1"),
            ("r-unseen", "tok_unseen_2"),
            ("r-seen", "tok_seen"),
        ] {
            sqlx::query(
                "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version)
                 VALUES(?,?,?,1,1,'tok-v1')",
            )
            .bind(&f.bank_id)
            .bind(tok)
            .bind(rec)
            .execute(&mut conn)
            .await
            .unwrap();
        }
    }

    seed_snapshot(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "snap-exp-1",
        2,
        now_ms - 5_000,
    )
    .await;
    seed_snapshot(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "snap-exp-2",
        3,
        now_ms - 10_000,
    )
    .await;
    seed_snapshot(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "snap-live",
        5,
        now_ms + DAY_MS,
    )
    .await;

    seed_receipt(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "rcpt-old-1",
        Some("snap-exp-1"),
        now_ms - 31 * DAY_MS,
        &[("delivered", 1, "r-act"), ("offered", 1, "r-unseen")],
    )
    .await;
    seed_receipt(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "rcpt-old-2",
        None,
        now_ms - 45 * DAY_MS,
        &[("delivered", 1, "r-act")],
    )
    .await;
    seed_receipt(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "rcpt-fresh",
        Some("snap-live"),
        now_ms - 29 * DAY_MS,
        &[("delivered", 1, "r-act")],
    )
    .await;

    let accept_before = audit_rows(&f.path, "management.accept").await;
    let finish_before = audit_rows(&f.path, "management.job.finish").await;

    // Without optional archive params (plan2:A1-17(8)): records_archived and runs_archived stay 0.
    let payload = json!({
        "request_key": "cleanup-1",
        "bank_id": f.bank_id,
        "receipt_retention_days": 30,
    });
    let (done, result) = run_cleanup(&f, payload.clone()).await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    let expected_export = format!("exports/cleanup-{}.jsonl", done.id);
    assert_eq!(
        result,
        json!({
            "result": "memory_cleanup_completed",
            "snapshots_deleted": 2,
            "receipts_deleted": 2,
            "postings_deleted": 2,
            "runs_archived": 0,
            "records_archived": 0,
            "export_file": expected_export,
        })
    );
    assert_eq!(
        audit_rows(&f.path, "management.accept").await,
        accept_before + 1
    );
    assert_eq!(
        audit_rows(&f.path, "management.job.finish").await,
        finish_before + 1
    );
    f.store.verify_audit(&f.admin).await.unwrap();

    // Verify JSONL export file content and exact deleted receipts (oldest first).
    let export_path = f.dir.path().join(&expected_export);
    let raw_lines = std::fs::read_to_string(&export_path).unwrap();
    let exported: Vec<DeletedReceipt> = raw_lines
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let exported_ids: Vec<&str> = exported.iter().map(|r| r.receipt_id.as_str()).collect();
    assert_eq!(exported_ids, vec!["rcpt-old-2", "rcpt-old-1"]);
    assert_eq!(exported[1].items.len(), 2);

    // Verify live snapshot, fresh receipt, active record, and live-visible postings remain.
    let mut conn = raw(&f.path).await;
    let remaining_snaps: Vec<String> =
        sqlx::query_scalar("SELECT snapshot_id FROM memory_snapshots ORDER BY snapshot_id")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(remaining_snaps, vec!["snap-live"]);
    let remaining_rcpts: Vec<String> =
        sqlx::query_scalar("SELECT receipt_id FROM memory_recall_receipts ORDER BY receipt_id")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(remaining_rcpts, vec!["rcpt-fresh"]);
    let remaining_tokens: Vec<String> =
        sqlx::query_scalar("SELECT token FROM memory_token_postings ORDER BY token")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(remaining_tokens, vec!["tok_act", "tok_seen"]);

    // Replay with the same request_key returns the same terminal job with zero writes.
    let state_after = db_state(&f.path).await;
    let replay = match f
        .dispatcher
        .execute(&f.admin, "memory.cleanup.run", payload)
        .await
        .unwrap()
    {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
    };
    assert_eq!(replay.id, done.id);
    assert_eq!(db_state(&f.path).await, state_after);

    // Second run with nothing left deletes 0 rows and returns export_file: null without creating a file.
    let (done2, result2) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-2",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
        }),
    )
    .await;
    assert_eq!(done2.state, ManagementJobState::Succeeded);
    assert_eq!(
        result2,
        json!({
            "result": "memory_cleanup_completed",
            "snapshots_deleted": 0,
            "receipts_deleted": 0,
            "postings_deleted": 0,
            "runs_archived": 0,
            "records_archived": 0,
            "export_file": null,
        })
    );
    assert!(
        !f.dir
            .path()
            .join(format!("exports/cleanup-{}.jsonl", done2.id))
            .exists()
    );

    // plan2:A1-13(3) & archived bank: at 1,000,000 events on an archived bank,
    // memory.cleanup.run still deletes expired snapshots and skips record archival cleanly.
    sync_counters(&f.path, &f.bank_id, 1_000_000).await;
    seed_snapshot(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "snap-exp-arch",
        2,
        now_ms - 5_000,
    )
    .await;
    {
        let mut session = f.store.session().await.unwrap();
        session
            .archive_memory_bank(
                &f.admin,
                &ArchiveBankRequest {
                    request_key: "arch-bank".into(),
                    bank_id: f.bank_id.clone(),
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let (done3, result3) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-3-at-cap-archived",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "idle_archive_after_days": 1,
        }),
    )
    .await;
    assert_eq!(done3.state, ManagementJobState::Succeeded);
    assert_eq!(result3["snapshots_deleted"], 1);
    assert_eq!(result3["records_archived"], 0);
    let seq_after: i64 = sqlx::query_scalar("SELECT current_seq FROM memory_banks WHERE bank_id=?")
        .bind(&f.bank_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(seq_after, 1_000_001);
}

#[tokio::test]
async fn memory_cleanup_run_refuses_with_zero_writes() {
    let f = fixture().await;
    // Seed an old service run to verify the pre-24b refusal touches nothing.
    {
        let mut session = f.store.session().await.unwrap();
        let old_run = json!({
            "id": "svc-run-old",
            "owner": "agent-a",
            "goal": "sensitive goal marker must remain untouched",
            "snapshot_id": "snap-1",
            "improver_version": "unavailable",
            "capabilities": [],
            "status": "prepared",
            "source": "trusted_host_snapshot",
            "created_at": 1,
        });
        session
            .put(&f.admin, "artifact", "svc-run-old", "agent-a", &old_run)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let before = db_state(&f.path).await;

    // Non-Admin roles are refused with Forbidden and write nothing.
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let actor = if role == Role::Evaluator {
            "evaluator"
        } else {
            "other"
        };
        let ctx = Context::new("ns-a", actor, role).unwrap();
        let err = f
            .dispatcher
            .execute(
                &ctx,
                "memory.cleanup.run",
                json!({
                    "request_key": "cl-role",
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Engine(Error::Forbidden)));
    }
    assert_eq!(db_state(&f.path).await, before);

    // Invalid payloads -> 400 invalid_input, zero writes.
    for bad in [
        json!({}),
        json!({"request_key": "k", "bank_id": f.bank_id, "receipt_retention_days": 29}),
        json!({"request_key": "k", "bank_id": f.bank_id, "receipt_retention_days": 30, "session_archive_after_days": 0}),
        json!({"request_key": "k", "bank_id": f.bank_id, "receipt_retention_days": 30, "idle_archive_after_days": 0}),
        json!({"request_key": "k", "bank_id": f.bank_id, "receipt_retention_days": 30, "run_archive_after_days": 29}),
        json!({"request_key": "k", "bank_id": f.bank_id, "receipt_retention_days": 30, "extra": true}),
        json!({"request_key": "bad key", "bank_id": f.bank_id, "receipt_retention_days": 30}),
        json!({"request_key": "k", "bank_id": "", "receipt_retention_days": 30}),
    ] {
        let err = f
            .dispatcher
            .execute(&f.admin, "memory.cleanup.run", bad)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                CommandError::Engine(Error::Invalid(ref code)) if code == "invalid_input"
            ),
            "expected invalid_input, got {err:?}"
        );
    }
    assert_eq!(db_state(&f.path).await, before);

    // Missing bank and cross-namespace bank -> NotFound, zero writes.
    for (who, id) in [
        (&f.admin, "bank_missing"),
        (&f.other_admin, f.bank_id.as_str()),
    ] {
        let err = f
            .dispatcher
            .execute(
                who,
                "memory.cleanup.run",
                json!({
                    "request_key": "cl-nf",
                    "bank_id": id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Engine(Error::NotFound)));
    }
    assert_eq!(db_state(&f.path).await, before);

    // Same request_key with changed payload -> Conflict, zero writes.
    let (first, _) = run_cleanup(
        &f,
        json!({
            "request_key": "cl-conflict-key",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
        }),
    )
    .await;
    assert_eq!(first.state, ManagementJobState::Succeeded);
    let after_first = db_state(&f.path).await;
    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.cleanup.run",
            json!({
                "request_key": "cl-conflict-key",
                "bank_id": f.bank_id,
                "receipt_retention_days": 31,
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, CommandError::Engine(Error::Conflict(_))));
    assert_eq!(db_state(&f.path).await, after_first);
}

/// plan2:AM-07, plan2:A1-13(4): 10,000 expired snapshots still cited by
/// `memory_recall_receipts.snapshot_id` are all deleted by `memory.cleanup.run`
/// with zero foreign key errors.
#[tokio::test]
async fn expired_snapshots_cited_by_receipts_are_all_deleted() {
    let f = fixture().await;
    let now_ms = f.now_ms;
    let d = digest();
    let sql = format!(
        "BEGIN;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10000)
         INSERT INTO memory_snapshots(
             snapshot_id,bank_id,bank_epoch_id,freeze_request_id,anchor_run_id,
             allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
             index_version,initial_lease_secs,request_digest,first_response_digest,
             renew_count,created_at_ms,expires_at_ms
         )
         SELECT 'snap-exp-' || i, '{bank}', '{epoch}', 'frq-' || i, NULL,
                '[\"proj:p\"]', 0, 0, '{d}', 'tok-v1', 86400, '{d}', '{d}',
                0, {created}, {exp}
         FROM n;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<10000)
         INSERT INTO memory_recall_receipts(
             receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,
             source_ingress,request_key,request_payload_sha256,run_id,
             read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
             memory_context_sha256,policy_digest,offered_count,delivered_count,
             attached_status,recorded_at_ms
         )
         SELECT 'rcpt-cite-' || i, '{bank}', '{epoch}', 'snap-exp-' || i,
                'agent', 'host-class', 'http', 'rk-cite-' || i, '{d}', 'run-1',
                0, 0, '{d}', NULL, '{d}', 0, 0, 'not_claimed', {recent}
         FROM n;
         COMMIT;",
        bank = f.bank_id,
        epoch = f.bank_epoch_id,
        created = now_ms - 2 * DAY_MS,
        exp = now_ms - 10_000,
        recent = now_ms - DAY_MS,
    );
    execute_sql(&f.path, &sql).await;
    seed_snapshot(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "snap-live-keep",
        0,
        now_ms + DAY_MS,
    )
    .await;

    let (done, result) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-10k-snaps",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(
        result,
        json!({
            "result": "memory_cleanup_completed",
            "snapshots_deleted": 10_000,
            "receipts_deleted": 0,
            "postings_deleted": 0,
            "runs_archived": 0,
            "records_archived": 0,
            "export_file": null,
        })
    );

    let mut conn = raw(&f.path).await;
    let remaining_snaps: Vec<String> =
        sqlx::query_scalar("SELECT snapshot_id FROM memory_snapshots")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(remaining_snaps, vec!["snap-live-keep"]);
    let receipt_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(receipt_count, 10_000);
    let fk_violations: Vec<(String, i64, String, i64)> = sqlx::query_as("PRAGMA foreign_key_check")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    assert!(fk_violations.is_empty(), "FK violations: {fk_violations:?}");
}

/// Frozen `record-archive.json` vectors + plan2:A1-17(7)-(8) day boundaries.
#[tokio::test]
async fn memory_cleanup_record_archive_matches_n5_vectors_and_day_boundaries() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../docs/phase2/norms/n5-memory-manage-ops/vectors/record-archive.json"
    ))
    .unwrap();
    let vector_now_ms = vector["now_ms"].as_i64().unwrap();
    let records = vector["records"].as_array().unwrap();

    for case in vector["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let f = fixture().await;
        let shift = f.now_ms - vector_now_ms;
        for (idx, rec) in records.iter().enumerate() {
            let rec_id = rec["record_id"].as_str().unwrap();
            let scope = rec["scope_id"].as_str().unwrap();
            let origin = rec["origin"].as_str().unwrap();
            let state = rec["state"].as_str().unwrap();
            let created = rec["created_at_ms"].as_i64().unwrap() + shift;
            let seq = (idx as i64) + 1;
            let ended = (state != "active").then_some(seq + 100);
            seed_record(
                &f.path, &f.bank_id, rec_id, scope, origin, state, seq, ended, created,
            )
            .await;
            if let Some(delivered_at) = rec["last_delivered_at_ms"].as_i64() {
                seed_receipt(
                    &f.path,
                    &f.bank_id,
                    &f.bank_epoch_id,
                    &format!("rcpt-{rec_id}"),
                    None,
                    delivered_at + shift,
                    &[("delivered", 1, rec_id)],
                )
                .await;
            }
        }
        sync_counters(&f.path, &f.bank_id, 200).await;

        let mut payload = json!({
            "request_key": format!("vec-{name}"),
            "bank_id": f.bank_id,
            "receipt_retention_days": 365,
        });
        if let Some(days) = case["session_archive_after_days"].as_u64() {
            payload["session_archive_after_days"] = json!(days);
        }
        if let Some(days) = case["idle_archive_after_days"].as_u64() {
            payload["idle_archive_after_days"] = json!(days);
        }
        let (done, result) = run_cleanup(&f, payload).await;
        assert_eq!(
            done.state,
            ManagementJobState::Succeeded,
            "{name}: {done:?}"
        );
        let expected_archived: BTreeSet<String> = case["archived_record_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            result["records_archived"].as_u64().unwrap(),
            expected_archived.len() as u64,
            "{name}"
        );

        let mut conn = raw(&f.path).await;
        let actual_archived: BTreeSet<String> = sqlx::query_scalar(
            "SELECT record_id FROM memory_records WHERE bank_id=? AND state='archived'",
        )
        .bind(&f.bank_id)
        .fetch_all(&mut conn)
        .await
        .unwrap()
        .into_iter()
        .collect();
        assert_eq!(actual_archived, expected_archived, "{name}");

        let actual_events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM memory_diff_events WHERE bank_id=? AND op='archive'",
        )
        .bind(&f.bank_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(
            actual_events,
            case["archive_events"].as_i64().unwrap(),
            "{name}"
        );

        let (rc, ac, sac): (i64, i64, i64) = sqlx::query_as(
            "SELECT record_count, active_count, session_active_count FROM memory_banks WHERE bank_id=?",
        )
        .bind(&f.bank_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let after = &case["counts_after"];
        assert_eq!(
            (rc, ac, sac),
            (
                after["record_count"].as_i64().unwrap(),
                after["active_count"].as_i64().unwrap(),
                after["session_active_count"].as_i64().unwrap(),
            ),
            "{name}"
        );
    }

    // Day-boundary checks (plan2:A1-17(7)): 7d vs 6d for session, 14d vs 13d for idle,
    // plus human protection & recent delivered receipt protection.
    let f = fixture().await;
    let now_ms = f.now_ms;
    seed_record(
        &f.path,
        &f.bank_id,
        "s-old-enough",
        "sess:a",
        "extracted",
        "active",
        1,
        None,
        now_ms - 7 * DAY_MS - 10_000,
    )
    .await;
    seed_record(
        &f.path,
        &f.bank_id,
        "s-one-day-shy",
        "sess:a",
        "extracted",
        "active",
        2,
        None,
        now_ms - 6 * DAY_MS,
    )
    .await;
    seed_record(
        &f.path,
        &f.bank_id,
        "s-human",
        "sess:a",
        "human",
        "active",
        3,
        None,
        now_ms - 30 * DAY_MS,
    )
    .await;
    seed_record(
        &f.path,
        &f.bank_id,
        "p-old-enough",
        "proj:p",
        "extracted",
        "active",
        4,
        None,
        now_ms - 14 * DAY_MS - 10_000,
    )
    .await;
    seed_record(
        &f.path,
        &f.bank_id,
        "p-one-day-shy",
        "proj:p",
        "extracted",
        "active",
        5,
        None,
        now_ms - 13 * DAY_MS,
    )
    .await;
    seed_record(
        &f.path,
        &f.bank_id,
        "p-delivered-recent",
        "proj:p",
        "extracted",
        "active",
        6,
        None,
        now_ms - 30 * DAY_MS,
    )
    .await;
    seed_record(
        &f.path,
        &f.bank_id,
        "p-human",
        "proj:p",
        "human",
        "active",
        7,
        None,
        now_ms - 30 * DAY_MS,
    )
    .await;
    seed_receipt(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "rcpt-recent-deliv",
        None,
        now_ms - 13 * DAY_MS,
        &[("delivered", 1, "p-delivered-recent")],
    )
    .await;
    sync_counters(&f.path, &f.bank_id, 10).await;

    let (done, result) = run_cleanup(
        &f,
        json!({
            "request_key": "exact-boundaries",
            "bank_id": f.bank_id,
            "receipt_retention_days": 365,
            "session_archive_after_days": 7,
            "idle_archive_after_days": 14,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded);
    assert_eq!(result["records_archived"], 2);
    let mut conn = raw(&f.path).await;
    let archived: Vec<String> = sqlx::query_scalar(
        "SELECT record_id FROM memory_records WHERE bank_id=? AND state='archived' ORDER BY record_id",
    )
    .bind(&f.bank_id)
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(archived, vec!["p-old-enough", "s-old-enough"]);

    let (rc, ac, sac): (i64, i64, i64) = sqlx::query_as(
        "SELECT record_count, active_count, session_active_count FROM memory_banks WHERE bank_id=?",
    )
    .bind(&f.bank_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!((rc, ac, sac), (7, 5, 2));

    let mut session = f.store.session().await.unwrap();
    session
        .configure_memory_bank(
            &f.admin,
            &ConfigureBankRequest {
                request_key: "cfg-check".into(),
                bank_id: f.bank_id.clone(),
                allow_host_scope_promotion: Some(false),
                extraction_enabled: None,
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
}

// ===========================================================================
// Service-run archiving engine wiring (plan2:AM-50, plan2:A1-13, plan2:A1-17,
// plan2:D-84, plan2:RV-60, plan2:RV-61)
// ===========================================================================

async fn test_host_service(
    admin: &Context,
    store: Store,
) -> (HostService, Context, Context, HostPrepareConfig) {
    let source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: concat!(
            "{\"schema_version\":\"rsia.host_reviewed_declarations.v1\",",
            "\"host\":\"reference-host\",\"host_version\":\"1.0.0\",\"declarations\":[",
            "{\"name\":\"model\",\"value_type\":\"string\",\"enum_values\":[],",
            "\"default\":{\"kind\":\"none\"}}]}"
        )
        .into(),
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
    ReleaseStore::register_host_surface_from_source(
        admin,
        &store,
        "surface-1",
        source,
        registration,
        None,
    )
    .await
    .unwrap();
    let host = Context::new("ns-a", "host-1", Role::Host).unwrap();
    let agent = Context::new("ns-a", "agent-1", Role::Agent).unwrap();
    let service = HostService::new(store, host.clone()).unwrap();
    let config = HostPrepareConfig {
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
        host_surface_id: "surface-1".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::from(["fs_read".into()]),
            granted: BTreeSet::from(["fs_read".into()]),
        },
        evolution_enabled: false,
        capability_level: CapabilityLevel::ToolOnly,
    };
    (service, host, agent, config)
}

async fn backdate_service_run(path: &Path, run_id: &str, created_at_secs: i64) {
    let mut conn = raw(path).await;
    let body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id=?",
    )
    .bind(run_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let mut value: Value = serde_json::from_str(&body).unwrap();
    value["created_at"] = json!(created_at_secs);
    sqlx::query("UPDATE objects SET body=? WHERE namespace='ns-a' AND kind='artifact' AND id=?")
        .bind(value.to_string())
        .bind(run_id)
        .execute(&mut conn)
        .await
        .unwrap();
}

async fn set_run_host_class(path: &Path, run_id: &str, host_class: &str) {
    let mut conn = raw(path).await;
    let body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id=?",
    )
    .bind(run_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let mut value: Value = serde_json::from_str(&body).unwrap();
    value["host_class"] = json!(host_class);
    value["ingress"] = json!("http");
    sqlx::query("UPDATE objects SET body=? WHERE namespace='ns-a' AND kind='artifact' AND id=?")
        .bind(value.to_string())
        .bind(run_id)
        .execute(&mut conn)
        .await
        .unwrap();
}

async fn seed_archived_service_runs(path: &Path, count: u64) {
    if count == 0 {
        return;
    }
    let d = digest();
    execute_sql(
        path,
        &format!(
            "BEGIN;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{count})
             INSERT INTO objects(namespace,kind,id,owner,body)
             SELECT 'seed-ns-'||(i%3),'artifact','seed-arch-'||i,'agent',
                    json_object(
                        'schema_version','rsia.service_run_archive.v1',
                        'id','seed-arch-'||i,
                        'owner','agent',
                        'snapshot_id','snap-seed',
                        'created_at',1,
                        'original_sha256','{d}',
                        'archived_at_ms',2000
                    )
             FROM n;
             COMMIT;"
        ),
    )
    .await;
}

async fn seed_old_service_run_direct(path: &Path, id: &str, created_at_secs: i64) {
    let body = json!({
        "id": id,
        "owner": "agent-1",
        "goal": format!("goal-marker-{id}"),
        "snapshot_id": "snap-direct",
        "improver_version": "unavailable",
        "capabilities": ["fs_read"],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": created_at_secs,
        "host_class": "claude",
        "ingress": "http",
    });
    let mut conn = raw(path).await;
    sqlx::query(
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ns-a','artifact',?,'agent-1',?)",
    )
    .bind(id)
    .bind(body.to_string())
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO dependencies(namespace,src_kind,src_id,dst_kind,dst_id) VALUES('ns-a','artifact',?,'artifact','snap-direct')",
    )
    .bind(id)
    .execute(&mut conn)
    .await
    .unwrap();
}

async fn archived_service_run_count(path: &Path) -> i64 {
    let mut conn = raw(path).await;
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects WHERE kind='artifact' AND json_extract(body,'$.schema_version')='rsia.service_run_archive.v1'",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap()
}

#[tokio::test]
async fn archived_service_runs_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    seed_archived_service_runs(&f.path, MAX_ARCHIVED_SERVICE_RUNS - 1).await;
    let old_secs = f.now_ms / 1000 - 31 * 86_400;
    seed_old_service_run_direct(&f.path, "run-200k", old_secs).await;

    let (done, result) = run_cleanup(
        &f,
        json!({
            "request_key": "arch-200k-ok",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(done.error_code, None);
    assert_eq!(result["runs_archived"], 1);
    assert_eq!(
        archived_service_run_count(&f.path).await,
        MAX_ARCHIVED_SERVICE_RUNS as i64
    );
}

#[tokio::test]
async fn archived_service_runs_is_refused_at_the_limit() {
    // Part A: at 200,000 archived service runs, submit with run_archive_after_days
    // refuses with 409 service_run_archive_capacity_exceeded and writes nothing.
    let f = fixture().await;
    let old_secs = f.now_ms / 1000 - 31 * 86_400;
    seed_archived_service_runs(&f.path, MAX_ARCHIVED_SERVICE_RUNS - 1).await;
    seed_old_service_run_direct(&f.path, "run-fill-last", old_secs).await;

    // First job fills the final slot so we can also verify same-key replay at cap.
    let fill_req = json!({
        "request_key": "arch-fill-200k",
        "bank_id": f.bank_id,
        "receipt_retention_days": 30,
        "run_archive_after_days": 30,
    });
    let (filled, _) = run_cleanup(&f, fill_req.clone()).await;
    assert_eq!(filled.state, ManagementJobState::Succeeded);
    assert_eq!(
        archived_service_run_count(&f.path).await,
        MAX_ARCHIVED_SERVICE_RUNS as i64
    );

    seed_old_service_run_direct(&f.path, "run-over-cap", old_secs).await;
    let before = db_state(&f.path).await;
    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.cleanup.run",
            json!({
                "request_key": "arch-over-cap",
                "bank_id": f.bank_id,
                "receipt_retention_days": 30,
                "run_archive_after_days": 30,
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            CommandError::Engine(Error::Conflict(ref code))
                if code == "service_run_archive_capacity_exceeded"
        ),
        "expected service_run_archive_capacity_exceeded, got {err:?}"
    );
    assert_eq!(
        db_state(&f.path).await,
        before,
        "submit refusal must write nothing"
    );

    // Same-key replay of the earlier job still succeeds at the bound with zero writes.
    let replay = f
        .dispatcher
        .execute(&f.admin, "memory.cleanup.run", fill_req)
        .await
        .unwrap();
    let ManagementOutcome::Job(replayed_job) = replay else {
        panic!("expected Job outcome");
    };
    assert_eq!(replayed_job.id, filled.id);
    assert_eq!(db_state(&f.path).await, before);

    // Cleanup without run_archive_after_days still succeeds at the archive bound.
    let (plain, plain_res) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-no-run-archive-at-cap",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
        }),
    )
    .await;
    assert_eq!(plain.state, ManagementJobState::Succeeded);
    assert_eq!(plain_res["runs_archived"], 0);

    // Part B (plan2:A1-17(5)): pre-seeded to 199,999 with 2 eligible runs and
    // 1 eligible idle memory record -> archives 1 run, completes memory record
    // archiving, and finishes `blocked` with `service_run_archive_capacity_exceeded`.
    let f2 = fixture().await;
    seed_archived_service_runs(&f2.path, MAX_ARCHIVED_SERVICE_RUNS - 1).await;
    seed_old_service_run_direct(&f2.path, "run-older", f2.now_ms / 1000 - 40 * 86_400).await;
    seed_old_service_run_direct(&f2.path, "run-newer", f2.now_ms / 1000 - 31 * 86_400).await;
    seed_record(
        &f2.path,
        &f2.bank_id,
        "rec-idle-still-archives",
        "proj:p",
        "extracted",
        "active",
        1,
        None,
        f2.now_ms - 20 * DAY_MS,
    )
    .await;
    sync_counters(&f2.path, &f2.bank_id, 1).await;

    let (blocked, blocked_res) = run_cleanup(
        &f2,
        json!({
            "request_key": "arch-midway-blocked",
            "bank_id": f2.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
            "idle_archive_after_days": 14,
        }),
    )
    .await;
    assert_eq!(blocked.state, ManagementJobState::Blocked, "{blocked:?}");
    assert_eq!(
        blocked.error_code.as_deref(),
        Some("service_run_archive_capacity_exceeded")
    );
    assert_eq!(blocked_res["runs_archived"], 1);
    assert_eq!(blocked_res["records_archived"], 1);
    assert_eq!(
        archived_service_run_count(&f2.path).await,
        MAX_ARCHIVED_SERVICE_RUNS as i64
    );

    // Older run archived; newer run left unarchived; idle memory record archived.
    let mut conn = raw(&f2.path).await;
    let older_schema: Option<String> = sqlx::query_scalar(
        "SELECT json_extract(body,'$.schema_version') FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id='run-older'",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let newer_schema: Option<String> = sqlx::query_scalar(
        "SELECT json_extract(body,'$.schema_version') FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id='run-newer'",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let rec_state: String = sqlx::query_scalar(
        "SELECT state FROM memory_records WHERE record_id='rec-idle-still-archives'",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(older_schema.as_deref(), Some("rsia.service_run_archive.v1"));
    assert_eq!(newer_schema, None);
    assert_eq!(rec_state, "archived");
}

#[tokio::test]
async fn archived_run_leaves_the_run_count() {
    let f = fixture().await;
    let (service, _host, agent, config) = test_host_service(&f.admin, f.store.clone()).await;

    // Prepare 2 real service runs: one 31 days old (archivable), one 29 days old (unarchivable).
    let old_run = service
        .prepare(
            &agent,
            Prepare {
                request_key: "prep-old-31d".into(),
                goal: "old-goal-count-test".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap();
    let young_run = service
        .prepare(
            &agent,
            Prepare {
                request_key: "prep-young-29d".into(),
                goal: "young-goal-count-test".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap();
    backdate_service_run(&f.path, &old_run.run.id, f.now_ms / 1000 - 31 * 86_400).await;
    backdate_service_run(&f.path, &young_run.run.id, f.now_ms / 1000 - 29 * 86_400).await;

    // Fill the remaining run capacity up to MAX_RUNS.
    let fill = MAX_RUNS - 2;
    execute_sql(
        &f.path,
        &format!(
            "BEGIN;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{fill})
             INSERT INTO objects(namespace,kind,id,owner,body)
             SELECT 'ns-a','run','filler-run-'||i,'agent-1',json_object('id','filler-run-'||i) FROM n;
             COMMIT;"
        ),
    )
    .await;

    // At MAX_RUNS, one more prepare is refused with Capacity(Run).
    let refused = service
        .prepare(
            &agent,
            Prepare {
                request_key: "prep-after-archive".into(),
                goal: "new-run-after-slot-freed".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(refused, Error::Capacity(ref c) if c.item == CapacityItem::Run && c.used == MAX_RUNS),
        "expected Run capacity conflict, got {refused:?}"
    );

    // Archiving frees 1 slot (only the 31-day-old run; the 29-day-old run still counts).
    let (done, result) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-free-run-slot",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded);
    assert_eq!(result["runs_archived"], 1);

    let mut session = f.store.session().await.unwrap();
    assert_eq!(
        session.capacity_used(CapacityItem::Run).await.unwrap(),
        MAX_RUNS - 1
    );
    drop(session);

    // Now the new prepare succeeds, filling capacity back to MAX_RUNS.
    let admitted = service
        .prepare(
            &agent,
            Prepare {
                request_key: "prep-after-archive".into(),
                goal: "new-run-after-slot-freed".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap();
    assert_eq!(admitted.run.owner, "agent-1");

    // The unarchived 29-day-old run still counts, so one more prepare is refused again.
    let refused_again = service
        .prepare(
            &agent,
            Prepare {
                request_key: "prep-over-again".into(),
                goal: "blocked-by-unarchived-run".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        refused_again,
        Error::Capacity(c) if c.item == CapacityItem::Run
    ));
}

/// plan2:A1-17(1)-(4): exact admission filtering (31d / 29d / snapshot-anchored /
/// open-revocation), goal redaction, 410 `run_archived` on prepare replay,
/// feedback, propose, and new ingest_trace, RV-60/RV-61 replay precedence, and
/// revocation cleanup of an archived run and its derived memory record.
#[tokio::test]
async fn service_run_archive_end_to_end_admission_410_and_revocation() {
    let f = fixture().await;
    let (service, host, agent, config) = test_host_service(&f.admin, f.store.clone()).await;
    let other_agent = Context::new("ns-a", "agent-2", Role::Agent).unwrap();

    // Enable extraction on the bank so we can test pre- and post-archive ingest.
    {
        let mut session = f.store.session().await.unwrap();
        session
            .configure_memory_bank(
                &f.admin,
                &ConfigureBankRequest {
                    request_key: "enable-ext".into(),
                    bank_id: f.bank_id.clone(),
                    allow_host_scope_promotion: None,
                    extraction_enabled: Some(true),
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let secret_marker = "UNIQUE_ARCHIVED_GOAL_MARKER_9481";
    let p_archive = Prepare {
        request_key: "k-31d-eligible".into(),
        goal: secret_marker.into(),
        capabilities: vec!["fs_read".into()],
    };
    let run_31d = service
        .prepare(&agent, p_archive.clone(), &config)
        .await
        .unwrap();
    let run_29d = service
        .prepare(
            &agent,
            Prepare {
                request_key: "k-29d-young".into(),
                goal: "keep-29d".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap();
    let run_anchored = service
        .prepare(
            &agent,
            Prepare {
                request_key: "k-31d-anchored".into(),
                goal: "keep-anchored".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap();
    let run_revoking = service
        .prepare(
            &agent,
            Prepare {
                request_key: "k-31d-revoking".into(),
                goal: "keep-revoking".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap();

    let now_secs = f.now_ms / 1000;
    backdate_service_run(&f.path, &run_31d.run.id, now_secs - 31 * 86_400).await;
    set_run_host_class(&f.path, &run_31d.run.id, "claude").await;
    backdate_service_run(&f.path, &run_29d.run.id, now_secs - 29 * 86_400).await;
    backdate_service_run(&f.path, &run_anchored.run.id, now_secs - 31 * 86_400).await;
    backdate_service_run(&f.path, &run_revoking.run.id, now_secs - 31 * 86_400).await;

    // Anchor run_anchored with an unexpired memory snapshot.
    let d = digest();
    execute_sql(
        &f.path,
        &format!(
            "INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,anchor_run_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms)
             VALUES('snap-anchor-live','{bank}','{epoch}','fr-anchor','{run_id}','[\"project\"]',0,0,'{d}','v1',3600,'{d}','{d}',{created},{exp})",
            bank = f.bank_id,
            epoch = f.bank_epoch_id,
            run_id = run_anchored.run.id,
            created = f.now_ms - 1_000,
            exp = f.now_ms + DAY_MS,
        ),
    )
    .await;

    // Create an incomplete revocation cleanup job targeting run_revoking.
    execute_sql(
        &f.path,
        &format!(
            "INSERT INTO revoke_cleanup_jobs(namespace,job_id,source_kind,source_id,watermark_seq,watermark_digest,state,processed_nodes,created_at,updated_at)
             VALUES('ns-a','rcj-open','artifact','{}',1,'{}','running',0,1,1)",
            run_revoking.run.id, d
        ),
    )
    .await;

    // Record one pre-archive ingest on run_31d so we verify RV-61 replay & revocation.
    let pre_ingest = IngestInput {
        bank_id: f.bank_id.clone(),
        bank_epoch_id: f.bank_epoch_id.clone(),
        ingest_id: "ing-before-archive".into(),
        run_id: run_31d.run.id.clone(),
        scope_id: "project".into(),
        role_tag: "coder".into(),
        payload_sha256: d.clone(),
        actor_host: "host-1".into(),
        actor_host_class: "claude".into(),
        echo_spans_json: "[]".into(),
        echo_spans_truncated: false,
        redactions: BTreeMap::new(),
        gap_reasons: Vec::new(),
        candidates: vec![IngestCandidate {
            signal_sha256: format!("{:064x}", 77),
            narrative_summary: "fact derived from run_31d".into(),
            own_details: Some("derived detail".into()),
        }],
        code_round: None,
    };
    let pre_resp = {
        let mut session = f.store.session().await.unwrap();
        let out = session
            .ingest_memory_trace(&host, &pre_ingest)
            .await
            .unwrap();
        session.commit().await.unwrap();
        out
    };
    let derived_rec_id = pre_resp.records[0].record_id.clone();

    // Snapshot edges of run_31d before archiving.
    let mut conn = raw(&f.path).await;
    let edges_before: Vec<(String, String)> = sqlx::query_as(
        "SELECT dst_kind, dst_id FROM dependencies WHERE namespace='ns-a' AND src_kind='artifact' AND src_id=? ORDER BY dst_kind, dst_id",
    )
    .bind(&run_31d.run.id)
    .fetch_all(&mut conn)
    .await
    .unwrap();

    // Run cleanup with run_archive_after_days=30: ONLY run_31d is archived.
    let (done, result) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-a1-17-1",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(result["runs_archived"], 1);

    // Verify only run_31d became rsia.service_run_archive.v1, goal marker is 0 in
    // objects & idempotency, and dependency edges are unchanged.
    let archived_body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id=?",
    )
    .bind(&run_31d.run.id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let parsed_archive: ServiceRunArchive = serde_json::from_str(&archived_body).unwrap();
    assert_eq!(parsed_archive.id, run_31d.run.id);
    assert_eq!(parsed_archive.owner, "agent-1");

    for untouched in [&run_29d.run.id, &run_anchored.run.id, &run_revoking.run.id] {
        let schema: Option<String> = sqlx::query_scalar(
            "SELECT json_extract(body,'$.schema_version') FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id=?",
        )
        .bind(untouched)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(schema, None, "run {untouched} must not be archived");
    }
    let obj_hits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE instr(body, ?)>0")
        .bind(secret_marker)
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let idem_hits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM idempotency WHERE instr(response, ?)>0")
            .bind(secret_marker)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!((obj_hits, idem_hits), (0, 0));
    let edges_after: Vec<(String, String)> = sqlx::query_as(
        "SELECT dst_kind, dst_id FROM dependencies WHERE namespace='ns-a' AND src_kind='artifact' AND src_id=? ORDER BY dst_kind, dst_id",
    )
    .bind(&run_31d.run.id)
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(edges_after, edges_before);

    // plan2:A1-17(3): same-key prepare replay -> run_archived (410), zero writes;
    // same-key with different goal -> generic Conflict (409, plan2:RV-60), zero writes.
    let before_410 = db_state(&f.path).await;
    let err = service
        .prepare(&agent, p_archive.clone(), &config)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref code) if code == "run_archived"),
        "expected run_archived on prepare replay, got {err:?}"
    );
    assert_eq!(db_state(&f.path).await, before_410);

    let mut diff_prepare = p_archive;
    diff_prepare.goal = "different-goal-same-key".into();
    let err = service
        .prepare(&agent, diff_prepare, &config)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref code) if code != "run_archived"),
        "RV-60 payload mismatch must stay generic conflict, got {err:?}"
    );
    assert_eq!(db_state(&f.path).await, before_410);

    // feedback and propose on archived run -> run_archived (410), zero writes;
    // cross-agent feedback -> NotFound.
    let err = service
        .feedback(
            &agent,
            Feedback {
                request_key: "fb-on-archived".into(),
                run_id: run_31d.run.id.clone(),
                outcome: Outcome::Success,
                details: "late feedback".into(),
                failure_class: Default::default(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(ref code) if code == "run_archived"));
    assert_eq!(db_state(&f.path).await, before_410);

    let err = service
        .feedback(
            &other_agent,
            Feedback {
                request_key: "fb-cross-agent".into(),
                run_id: run_31d.run.id.clone(),
                outcome: Outcome::Success,
                details: "cross agent".into(),
                failure_class: Default::default(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NotFound));

    let err = service
        .propose(
            &agent,
            Proposal {
                request_key: "prop-on-archived".into(),
                run_id: run_31d.run.id.clone(),
                kind: evo_core::ArtifactKind::Skill,
                parent_snapshot: run_31d.run.snapshot_id.clone(),
                hypothesis: "h".into(),
                applicability: "a".into(),
                counterexample: "c".into(),
                content: "body".into(),
                evidence_refs: vec![],
                dependencies: vec![],
                required_capabilities: vec![],
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(ref code) if code == "run_archived"));
    assert_eq!(db_state(&f.path).await, before_410);

    // New ingest_id on archived run -> run_archived (410), zero writes;
    // pre-archive ingest replay -> first response (replayed=true);
    // stale bank_epoch_id -> epoch_mismatch (plan2:RV-61).
    let mut new_ing = pre_ingest.clone();
    new_ing.ingest_id = "ing-after-archive".into();
    let ing_err = {
        let mut session = f.store.session().await.unwrap();
        let out = session.ingest_memory_trace(&host, &new_ing).await;
        session.commit().await.unwrap();
        out.unwrap_err()
    };
    assert!(matches!(
        ing_err,
        MemoryError::Refused(ref r) if r.code == "run_archived"
    ));
    assert_eq!(db_state(&f.path).await, before_410);

    let replay_ing = {
        let mut session = f.store.session().await.unwrap();
        let out = session
            .ingest_memory_trace(&host, &pre_ingest)
            .await
            .unwrap();
        session.commit().await.unwrap();
        out
    };
    assert!(replay_ing.replayed);
    assert_eq!(replay_ing.records, pre_resp.records);

    let mut wrong_epoch = pre_ingest;
    wrong_epoch.bank_epoch_id = "epoch_stale".into();
    let epoch_err = {
        let mut session = f.store.session().await.unwrap();
        let out = session.ingest_memory_trace(&host, &wrong_epoch).await;
        session.commit().await.unwrap();
        out.unwrap_err()
    };
    assert!(matches!(
        epoch_err,
        MemoryError::Refused(ref r) if r.code == "epoch_mismatch"
    ));

    // plan2:A1-17(4): revoking the archived service run cleans its derived memory record.
    let mut rev = LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: run_31d.run.id.clone(),
        },
        "revoke archived run",
        now_secs,
    )
    .await
    .unwrap();
    for step in 1..20 {
        if matches!(rev.state, CleanupState::Complete | CleanupState::Failed) {
            break;
        }
        rev = LifecycleStore::cleanup_step(&f.admin, &f.store, &rev.job_id, 16, now_secs + step)
            .await
            .unwrap();
    }
    assert_eq!(rev.state, CleanupState::Complete, "{rev:?}");
    let (rec_state, rec_summary): (String, Option<String>) =
        sqlx::query_as("SELECT state, narrative_summary FROM memory_records WHERE record_id=?")
            .bind(&derived_rec_id)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(rec_state, "revoked");
    assert_eq!(rec_summary, None);
}
