//! Memory cleanup async management job (`memory.cleanup.run`; plan2:AM-07,
//! plan2:AM-16, plan2:A1-13, plan2:A1-14, plan2:A1-17, plan2:D-84).
use evo_core::clock::Clock;
use evo_core::{Context, Error, Role};
use evo_engine::dispatch::{
    CommandConfig, CommandError, InstanceKind, ManagementDispatcher, ManagementJobStatusV1,
    ManagementOutcome,
};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse,
};
use evo_storage::memory::cleanup::DeletedReceipt;
use evo_storage::sqlx::{self, Connection, Row, SqliteConnection};
use evo_storage::{ManagementJobState, Store};
use serde_json::{Value, json};
use std::collections::BTreeSet;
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

    // Service-run archiving entry point is explicitly unwired until 24b lands:
    // passing run_archive_after_days >= 30 refuses with management_operation_not_wired
    // and writes nothing.
    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.cleanup.run",
            json!({
                "request_key": "cl-run-arch-blocked",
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
            CommandError::Engine(Error::Invalid(ref code))
                if code == "management_operation_not_wired"
        ),
        "expected management_operation_not_wired, got {err:?}"
    );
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
