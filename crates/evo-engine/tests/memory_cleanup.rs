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
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("rsia.sqlite3");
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
    // Seed an old service run to verify the unwired refusal leaves existing runs untouched.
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
        json!({"request_key": "k", "bank_id": f.bank_id, "receipt_retention_days": 30, "run_archive_after_days": null}),
        json!({"request_key": "k", "bank_id": f.bank_id, "receipt_retention_days": 30, "session_archive_after_days": null}),
        json!({"request_key": "k", "bank_id": f.bank_id, "receipt_retention_days": 30, "idle_archive_after_days": null}),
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

    // Service-run archiving entry point stays explicitly unwired until its dedicated wiring lands:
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

/// Idle archiving vs receipt retention invariants (plan2:AM-16, plan2:D-84):
/// - `idle_archive_after_days > receipt_retention_days` returns 400 `invalid_input`
///   with zero writes and no job created (`30/90` and `30/31`).
/// - Equal (`30/30`) is accepted; idle archiving runs BEFORE receipt deletion
///   (`archive` diff event `commit_seq < cleanup(receipts)` diff event `commit_seq`).
/// - A record delivered 40 days ago is archived under `30/30` and protected under
///   `90/90`, while `receipt_retention_days = 45` keeps a 40d receipt and deletes
///   a 50d receipt.
#[tokio::test]
async fn idle_archive_retention_ordering_and_custom_retention_days_enforced() {
    // 1. Greater-than rejection (`idle > retention`) -> 400 invalid_input, zero writes, no job.
    let f = fixture().await;
    let now_ms = f.now_ms;
    seed_record(
        &f.path,
        &f.bank_id,
        "r-deliv-40d",
        "proj:p",
        "extracted",
        "active",
        1,
        None,
        now_ms - 120 * DAY_MS,
    )
    .await;
    seed_receipt(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "rcpt-40d",
        None,
        now_ms - 40 * DAY_MS,
        &[("delivered", 1, "r-deliv-40d")],
    )
    .await;
    seed_receipt(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "rcpt-95d",
        None,
        now_ms - 95 * DAY_MS,
        &[("delivered", 1, "r-deliv-40d")],
    )
    .await;
    sync_counters(&f.path, &f.bank_id, 10).await;

    let before = db_state(&f.path).await;
    for (retention, idle) in [(30u64, 31u64), (30, 90)] {
        let err = f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": format!("idle-gt-ret-{retention}-{idle}"),
                    "bank_id": f.bank_id,
                    "receipt_retention_days": retention,
                    "idle_archive_after_days": idle,
                }),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, CommandError::Engine(Error::Invalid(ref code)) if code == "invalid_input"),
            "expected invalid_input for retention={retention}, idle={idle}, got {err:?}"
        );
    }
    assert_eq!(db_state(&f.path).await, before, "zero writes and no job");

    // 2. Under `retention=90, idle=90` (equal, 40d < 90d) and `retention=90, idle=60`:
    //    40d-delivered record is NOT archived, 40d receipt SURVIVES, only 95d receipt deleted.
    let (done_90, res_90) = run_cleanup(
        &f,
        json!({
            "request_key": "idle-90-ret-90",
            "bank_id": f.bank_id,
            "receipt_retention_days": 90,
            "idle_archive_after_days": 90,
        }),
    )
    .await;
    assert_eq!(done_90.state, ManagementJobState::Succeeded);
    assert_eq!(res_90["records_archived"], 0);
    assert_eq!(res_90["receipts_deleted"], 1);
    let mut conn = raw(&f.path).await;
    let remaining_rcpts: Vec<String> =
        sqlx::query_scalar("SELECT receipt_id FROM memory_recall_receipts ORDER BY receipt_id")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    assert_eq!(
        remaining_rcpts,
        vec!["rcpt-40d"],
        "40d receipt must survive when receipt_retention_days=90"
    );
    let state_90: String =
        sqlx::query_scalar("SELECT state FROM memory_records WHERE record_id='r-deliv-40d'")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(state_90, "active");

    // 3. Under `retention=30, idle=30` (equal, 40d > 30d):
    //    40d-delivered record IS archived AND 40d receipt IS deleted, with archive commit_seq < cleanup commit_seq.
    let (done_30, res_30) = run_cleanup(
        &f,
        json!({
            "request_key": "idle-30-ret-30",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "idle_archive_after_days": 30,
        }),
    )
    .await;
    assert_eq!(done_30.state, ManagementJobState::Succeeded);
    assert_eq!(res_30["records_archived"], 1);
    assert_eq!(res_30["receipts_deleted"], 1);
    let archive_seq: i64 = sqlx::query_scalar(
        "SELECT commit_seq FROM memory_diff_events WHERE bank_id=? AND op='archive' AND record_id='r-deliv-40d'",
    )
    .bind(&f.bank_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let latest_cleanup_seq: i64 = sqlx::query_scalar(
        "SELECT MAX(commit_seq) FROM memory_diff_events WHERE bank_id=? AND op='cleanup'",
    )
    .bind(&f.bank_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert!(
        archive_seq < latest_cleanup_seq,
        "idle archiving (seq={archive_seq}) must commit BEFORE receipt cleanup (seq={latest_cleanup_seq})"
    );

    // 4. Custom `receipt_retention_days = 45` without idle_archive_after_days:
    //    40d receipt survives while 50d receipt is deleted.
    let f2 = fixture().await;
    seed_receipt(
        &f2.path,
        &f2.bank_id,
        &f2.bank_epoch_id,
        "rcpt-40d-keep",
        None,
        f2.now_ms - 40 * DAY_MS,
        &[],
    )
    .await;
    seed_receipt(
        &f2.path,
        &f2.bank_id,
        &f2.bank_epoch_id,
        "rcpt-50d-drop",
        None,
        f2.now_ms - 50 * DAY_MS,
        &[],
    )
    .await;
    let (done_45, res_45) = run_cleanup(
        &f2,
        json!({
            "request_key": "ret-45-custom",
            "bank_id": f2.bank_id,
            "receipt_retention_days": 45,
        }),
    )
    .await;
    assert_eq!(done_45.state, ManagementJobState::Succeeded);
    assert_eq!(res_45["receipts_deleted"], 1);
    let mut conn2 = raw(&f2.path).await;
    let kept: Vec<String> =
        sqlx::query_scalar("SELECT receipt_id FROM memory_recall_receipts ORDER BY receipt_id")
            .fetch_all(&mut conn2)
            .await
            .unwrap();
    assert_eq!(kept, vec!["rcpt-40d-keep"]);
}

/// Multi-page receipt export appends every page (never overwrites) and loops
/// until every expired receipt across all pages is deleted (plan2:AM-16, plan2:D-84).
#[tokio::test]
async fn multi_page_receipt_cleanup_appends_every_page_and_deletes_all_pages() {
    let f = fixture().await;
    let now_ms = f.now_ms;
    seed_record(
        &f.path,
        &f.bank_id,
        "rec-1",
        "proj:p",
        "extracted",
        "active",
        1,
        None,
        now_ms - 90 * DAY_MS,
    )
    .await;
    sync_counters(&f.path, &f.bank_id, 2).await;
    let d = digest();
    // 520 old receipts with 1 item each = 1,040 rows -> 3 pages (250 + 250 + 20) under MAX_CLEANUP_PAGE=500.
    let sql = format!(
        "BEGIN;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<520)
         INSERT INTO memory_recall_receipts(
             receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,
             source_ingress,request_key,request_payload_sha256,run_id,
             read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
             memory_context_sha256,policy_digest,offered_count,delivered_count,
             attached_status,recorded_at_ms
         )
         SELECT printf('rcpt-mp-%04d', i), '{bank}', '{epoch}', NULL,
                'agent', 'host-class', 'http', printf('rk-mp-%04d', i), '{d}', 'run-1',
                1, 0, '{d}', '{d}', '{d}', 1, 1, 'not_claimed', {base} + i
         FROM n;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<520)
         INSERT INTO memory_recall_receipt_items(receipt_id,bank_id,role,rank,record_id)
         SELECT printf('rcpt-mp-%04d', i), '{bank}', 'delivered', 1, 'rec-1' FROM n;
         COMMIT;",
        bank = f.bank_id,
        epoch = f.bank_epoch_id,
        base = now_ms - 60 * DAY_MS,
    );
    execute_sql(&f.path, &sql).await;

    let (done, result) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-multipage-receipts",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(result["receipts_deleted"], 520);
    let export_rel = result["export_file"].as_str().unwrap();
    let exported: Vec<DeletedReceipt> = std::fs::read_to_string(f.dir.path().join(export_rel))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        exported.len(),
        520,
        "multi-page export must append all 3 pages (520 lines), not overwrite"
    );
    let ids: Vec<&str> = exported.iter().map(|r| r.receipt_id.as_str()).collect();
    assert_eq!(ids.first().copied(), Some("rcpt-mp-0001"));
    assert_eq!(ids.last().copied(), Some("rcpt-mp-0520"));
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), 520);

    let mut conn = raw(&f.path).await;
    let remaining_rcpts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    let remaining_items: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipt_items")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!((remaining_rcpts, remaining_items), (0, 0));
}

/// Postings cleanup loops across multiple pages (> MAX_CLEANUP_PAGE=500) while
/// preserving active and live-snapshot-visible postings (plan2:A1-13, plan2:A1-17).
#[tokio::test]
async fn multi_page_postings_cleanup_deletes_beyond_one_page_and_preserves_live_visible() {
    let f = fixture().await;
    let now_ms = f.now_ms;
    seed_record(
        &f.path,
        &f.bank_id,
        "r-mp-dead",
        "proj:p",
        "extracted",
        "archived",
        1,
        Some(2),
        now_ms - 40 * DAY_MS,
    )
    .await;
    seed_record(
        &f.path,
        &f.bank_id,
        "r-mp-live",
        "proj:p",
        "extracted",
        "active",
        3,
        None,
        now_ms - 40 * DAY_MS,
    )
    .await;
    sync_counters(&f.path, &f.bank_id, 5).await;

    let sql = format!(
        "BEGIN;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<650)
         INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version)
         SELECT '{bank}', printf('dead_tok_%04d', i), 'r-mp-dead', 1, 650, 'tok-v1' FROM n;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<5)
         INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version)
         SELECT '{bank}', printf('live_tok_%04d', i), 'r-mp-live', 1, 5, 'tok-v1' FROM n;
         COMMIT;",
        bank = f.bank_id,
    );
    execute_sql(&f.path, &sql).await;

    let (done, result) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-multipage-postings",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(result["postings_deleted"], 650);

    let mut conn = raw(&f.path).await;
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_token_postings")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(remaining, 5);
}

/// Export-before-commit rollback and filesystem security checks (`O_NOFOLLOW`,
/// non-symlink `0700` `exports/`, `0600` single-link regular target): when JSONL
/// export fails, SQLite MUST roll back receipt deletion so zero receipts are lost
/// and symlink targets stay untouched (plan2:AM-16, plan2:D-84).
#[cfg(unix)]
#[tokio::test]
async fn receipt_export_failure_and_symlinks_roll_back_db_deletion_with_zero_receipts_lost() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    // Helper: deterministic job_id for a request_key (same formula as dispatch::stable_id).
    let stable_job_id = |ctx: &Context, rk: &str| {
        let digest = evo_core::hash(
            format!(
                "{}\0{}\0memory.cleanup.run\0{rk}",
                ctx.namespace(),
                ctx.actor()
            )
            .as_bytes(),
        );
        format!("management-job-{}", &digest[..24])
    };

    // 1. Symlink at `exports/cleanup-<job_id>.jsonl` -> refused by O_NOFOLLOW,
    //    symlink target untouched, ALL seeded receipts remain in SQLite!
    {
        let f = fixture().await;
        seed_record(
            &f.path,
            &f.bank_id,
            "rec-1",
            "proj:p",
            "extracted",
            "active",
            1,
            None,
            f.now_ms - 90 * DAY_MS,
        )
        .await;
        sync_counters(&f.path, &f.bank_id, 2).await;
        for id in ["rcpt-sym-1", "rcpt-sym-2"] {
            seed_receipt(
                &f.path,
                &f.bank_id,
                &f.bank_epoch_id,
                id,
                None,
                f.now_ms - 45 * DAY_MS,
                &[("delivered", 1, "rec-1")],
            )
            .await;
        }
        let rk = "cleanup-symlink-file";
        let job_id = stable_job_id(&f.admin, rk);
        let exports_dir = f.dir.path().join("exports");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&exports_dir)
            .unwrap();
        let outside = f.dir.path().join("outside-secret.jsonl");
        std::fs::write(&outside, b"untouched").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(
            &outside,
            exports_dir.join(format!("cleanup-{job_id}.jsonl")),
        )
        .unwrap();

        let outcome = f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": rk,
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap();
        let accepted = match outcome {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };
        assert_eq!(accepted.id, job_id);
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched");

        let mut conn = raw(&f.path).await;
        let rcpt_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        let item_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipt_items")
                .fetch_one(&mut conn)
                .await
                .unwrap();
        assert_eq!(
            (rcpt_count, item_count),
            (2, 2),
            "DB deletion must roll back when JSONL export fails"
        );
    }

    // 2. Symlink at `exports/` itself -> refused, zero receipts deleted.
    {
        let f = fixture().await;
        seed_receipt(
            &f.path,
            &f.bank_id,
            &f.bank_epoch_id,
            "rcpt-dir-sym",
            None,
            f.now_ms - 45 * DAY_MS,
            &[],
        )
        .await;
        let outside_dir = f.dir.path().join("outside-dir");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&outside_dir)
            .unwrap();
        symlink(&outside_dir, f.dir.path().join("exports")).unwrap();

        let outcome = f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": "cleanup-symlink-dir",
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap();
        let accepted = match outcome {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        let mut conn = raw(&f.path).await;
        let rcpt_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(rcpt_count, 1);
    }

    // 3. Pre-existing `0644` file at `exports/cleanup-<job_id>.jsonl` -> refused, zero receipts deleted.
    {
        let f = fixture().await;
        seed_receipt(
            &f.path,
            &f.bank_id,
            &f.bank_epoch_id,
            "rcpt-bad-mode",
            None,
            f.now_ms - 45 * DAY_MS,
            &[],
        )
        .await;
        let rk = "cleanup-bad-mode-file";
        let job_id = stable_job_id(&f.admin, rk);
        let exports_dir = f.dir.path().join("exports");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&exports_dir)
            .unwrap();
        let bad_file = exports_dir.join(format!("cleanup-{job_id}.jsonl"));
        std::fs::write(&bad_file, b"").unwrap();
        std::fs::set_permissions(&bad_file, std::fs::Permissions::from_mode(0o644)).unwrap();

        let outcome = f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": rk,
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap();
        let accepted = match outcome {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        let mut conn = raw(&f.path).await;
        let rcpt_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(rcpt_count, 1);
    }

    // 4. Hard-linked target (`nlink == 2`) at `exports/cleanup-<job_id>.jsonl` -> refused, zero receipts deleted.
    {
        let f = fixture().await;
        seed_receipt(
            &f.path,
            &f.bank_id,
            &f.bank_epoch_id,
            "rcpt-hardlink",
            None,
            f.now_ms - 45 * DAY_MS,
            &[],
        )
        .await;
        let rk = "cleanup-hardlink-file";
        let job_id = stable_job_id(&f.admin, rk);
        let exports_dir = f.dir.path().join("exports");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&exports_dir)
            .unwrap();
        let target = exports_dir.join(format!("cleanup-{job_id}.jsonl"));
        std::fs::write(&target, b"").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let alias = f.dir.path().join("cleanup-hardlink-alias.jsonl");
        std::fs::hard_link(&target, &alias).unwrap();

        let outcome = f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": rk,
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap();
        let accepted = match outcome {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        let mut conn = raw(&f.path).await;
        let rcpt_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(rcpt_count, 1);
    }

    // 5. Insecure pre-existing `exports/` directory mode (`0755`) -> refused, zero receipts deleted.
    {
        let f = fixture().await;
        seed_receipt(
            &f.path,
            &f.bank_id,
            &f.bank_epoch_id,
            "rcpt-bad-dir-mode",
            None,
            f.now_ms - 45 * DAY_MS,
            &[],
        )
        .await;
        let exports_dir = f.dir.path().join("exports");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&exports_dir)
            .unwrap();
        std::fs::set_permissions(&exports_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let outcome = f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": "cleanup-bad-dir-mode",
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap();
        let accepted = match outcome {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        let mut conn = raw(&f.path).await;
        let rcpt_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(rcpt_count, 1);
    }
}

/// Mid-job failure, live cancellation, and `recover_pending()` restart all converge
/// to terminal states (never trapped in `Draining`) while exposing committed counts
/// and `export_file` through `result` and `committed_side_effects`.
#[cfg(unix)]
#[tokio::test]
async fn mid_job_failure_cancellation_and_restart_expose_partial_cleanup_counts_and_export_file() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

    let stable_job_id = |ctx: &Context, rk: &str| {
        let digest = evo_core::hash(
            format!(
                "{}\0{}\0memory.cleanup.run\0{rk}",
                ctx.namespace(),
                ctx.actor()
            )
            .as_bytes(),
        );
        format!("management-job-{}", &digest[..24])
    };

    // 1. Mid-job failure after Step 1 deletes 520 expired snapshots across 2 pages,
    //    then Step 3 fails on symlinked `exports/cleanup-<job_id>.jsonl`:
    //    terminal `Failed` job STILL exposes `snapshots_deleted == 520` in `result` and `committed_side_effects`.
    let f = fixture().await;
    let d = digest();
    let sql = format!(
        "BEGIN;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<520)
         INSERT INTO memory_snapshots(
             snapshot_id,bank_id,bank_epoch_id,freeze_request_id,anchor_run_id,
             allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
             index_version,initial_lease_secs,request_digest,first_response_digest,
             renew_count,created_at_ms,expires_at_ms
         )
         SELECT 'snap-part-' || i, '{bank}', '{epoch}', 'frq-part-' || i, NULL,
                '[\"proj:p\"]', 0, 0, '{d}', 'tok-v1', 86400, '{d}', '{d}',
                0, {created}, {exp}
         FROM n;
         COMMIT;",
        bank = f.bank_id,
        epoch = f.bank_epoch_id,
        created = f.now_ms - 2 * DAY_MS,
        exp = f.now_ms - 10_000,
    );
    execute_sql(&f.path, &sql).await;
    seed_receipt(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "rcpt-part-fail",
        None,
        f.now_ms - 45 * DAY_MS,
        &[],
    )
    .await;

    let rk = "cleanup-partial-fail";
    let job_id = stable_job_id(&f.admin, rk);
    let exports_dir = f.dir.path().join("exports");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&exports_dir)
        .unwrap();
    let outside = f.dir.path().join("outside-part.jsonl");
    std::fs::write(&outside, b"safe").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(
        &outside,
        exports_dir.join(format!("cleanup-{job_id}.jsonl")),
    )
    .unwrap();

    let outcome = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.cleanup.run",
            json!({
                "request_key": rk,
                "bank_id": f.bank_id,
                "receipt_retention_days": 30,
            }),
        )
        .await
        .unwrap();
    let accepted = match outcome {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
    };
    let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
    assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
    let res = serde_json::to_value(done.result.as_ref().expect("partial result")).unwrap();
    assert_eq!(
        res,
        json!({
            "result": "memory_cleanup_partial",
            "snapshots_deleted": 520,
            "receipts_deleted": 0,
            "postings_deleted": 0,
            "runs_archived": 0,
            "records_archived": 0,
            "export_file": null,
        })
    );
    let effects = serde_json::to_value(done.committed_side_effects.as_ref().unwrap()).unwrap();
    assert_eq!(effects[0]["snapshots_deleted"], 520);

    // 2. Restart / cancellation after a committed receipt page persists `MemoryCleanupPartial`
    //    with `receipts_deleted` and `export_file`: verify `status_view` & `cancel` preserve both.
    let f2 = fixture().await;
    let rk2 = "rk-partial-restart";
    let job_id2 = stable_job_id(&f2.admin, rk2);
    let input_id2 = {
        let digest = evo_core::hash(
            format!(
                "{}\0{}\0memory.cleanup.run\0{rk2}",
                f2.admin.namespace(),
                f2.admin.actor()
            )
            .as_bytes(),
        );
        format!("management-input-{}", &digest[..24])
    };
    let export_rel = format!("exports/cleanup-{job_id2}.jsonl");
    let running_job = evo_storage::ManagementJobV2 {
        schema_version: evo_storage::MANAGEMENT_JOB_V2_SCHEMA.into(),
        id: job_id2,
        operation: "memory.cleanup.run".into(),
        request_key: rk2.into(),
        payload_digest: digest(),
        owner_actor: f2.admin.actor().into(),
        owner_role: f2.admin.role(),
        state: ManagementJobState::Running,
        step: "claimed".into(),
        private_input_ref: input_id2,
        result: Some(evo_storage::ManagementResultV2::Memory(
            evo_storage::ManagementMemoryResultV2::MemoryCleanupPartial {
                snapshots_deleted: 3,
                receipts_deleted: 250,
                postings_deleted: 0,
                runs_archived: 0,
                records_archived: 1,
                export_file: Some(export_rel.clone()),
            },
        )),
        error_code: None,
        cancel_requested: false,
        cancel_arrival: None,
        lease_token: Some("lease-1".into()),
        lease_until: Clock::process().seconds().unwrap() + 60,
        generation: 1,
        diagnostics: Vec::new(),
        created_at: 1,
        finished_at: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        development_control_id: None,
        routing_policy_digest: None,
        routing_model_digest: None,
    };
    {
        let mut session = f2.store.session().await.unwrap();
        session
            .put(
                &f2.admin,
                "job",
                &running_job.id,
                f2.admin.actor(),
                &running_job,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    // Simulated restart: fresh dispatcher inspects `status_view` and cancels mid-job.
    let fresh_dispatcher =
        ManagementDispatcher::new(f2.store.clone(), vec![f2.admin.clone()]).unwrap();
    let restart_view = fresh_dispatcher
        .status_view(&f2.admin, &running_job.id)
        .await
        .unwrap();
    let restart_res = serde_json::to_value(restart_view.result.as_ref().unwrap()).unwrap();
    assert_eq!(restart_res["result"], "memory_cleanup_partial");
    assert_eq!(restart_res["receipts_deleted"], 250);
    assert_eq!(restart_res["export_file"], export_rel);
    let restart_eff =
        serde_json::to_value(restart_view.committed_side_effects.as_ref().unwrap()).unwrap();
    assert_eq!(restart_eff[0]["receipts_deleted"], 250);
    assert_eq!(restart_eff[0]["export_file"], export_rel);

    fresh_dispatcher
        .cancel(&f2.admin, &running_job.id)
        .await
        .unwrap();
    let cancelled_view = fresh_dispatcher
        .status_view(&f2.admin, &running_job.id)
        .await
        .unwrap();
    assert!(cancelled_view.cancel_requested);
    assert_eq!(
        cancelled_view.cancel_arrival,
        Some(evo_storage::ManagementCancelArrival::AfterSideEffect)
    );
    let cancel_res = serde_json::to_value(cancelled_view.result.as_ref().unwrap()).unwrap();
    assert_eq!(cancel_res["receipts_deleted"], 250);
    assert_eq!(cancel_res["export_file"], export_rel);
}

/// After `memory.cleanup.run` writes `exports/cleanup-<job_id>.jsonl`, `backup.create`
/// succeeds and excludes `exports/` (listing only `rsia.sqlite3` and `blobs/`).
#[tokio::test]
async fn backup_excludes_cleanup_jsonl_and_succeeds_after_cleanup() {
    let f = fixture().await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            f.path.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&f.path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // Seed an old receipt so cleanup writes `exports/cleanup-<job_id>.jsonl`.
    seed_receipt(
        &f.path,
        &f.bank_id,
        &f.bank_epoch_id,
        "rcpt-backup-old",
        None,
        f.now_ms - 45 * DAY_MS,
        &[],
    )
    .await;
    let (done, res) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-before-backup",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded);
    let export_rel = res["export_file"].as_str().unwrap();
    assert!(f.dir.path().join(export_rel).is_file());

    // Run `backup.create` on the same data directory.
    let outcome = f
        .dispatcher
        .execute(
            &f.admin,
            "backup.create",
            json!({
                "schema_version": "rsia.management.backup_create.v1",
                "request_key": "backup-after-cleanup",
                "relative_name": "after-cleanup",
            }),
        )
        .await
        .unwrap();
    let accepted = match outcome {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
    };
    let backup_done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
    assert_eq!(
        backup_done.state,
        ManagementJobState::Succeeded,
        "{backup_done:?}"
    );
    let backup_dir = f.dir.path().join("backups/after-cleanup");
    assert!(backup_dir.join("rsia.sqlite3").is_file());
    assert!(backup_dir.join("backup-manifest.json").is_file());
    assert!(
        !backup_dir.join("exports").exists(),
        "Store::backup must exclude exports/cleanup-<job_id>.jsonl"
    );
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(backup_dir.join("backup-manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["database"]["path"], "rsia.sqlite3");
    for blob in manifest["blobs"].as_array().unwrap() {
        assert!(blob["path"].as_str().unwrap().starts_with("blobs/"));
    }
}

/// Live mid-job cancellation on a multi-page `memory.cleanup.run` must land on
/// `Cancelled` (never `Failed` with `"conflict"` or trapped in `Draining`), with
/// `cancel_arrival == AfterSideEffect` and exact `MemoryCleanupPartial` counts.
#[tokio::test]
async fn live_mid_job_cancel_of_cleanup_converges_to_cancelled_with_partial_result() {
    let f = fixture().await;
    let d = digest();
    // 15,000 expired snapshots = 30 pages of 500, giving plenty of committed pages to race cleanly.
    let sql = format!(
        "BEGIN;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<15000)
         INSERT INTO memory_snapshots(
             snapshot_id,bank_id,bank_epoch_id,freeze_request_id,anchor_run_id,
             allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
             index_version,initial_lease_secs,request_digest,first_response_digest,
             renew_count,created_at_ms,expires_at_ms
         )
         SELECT 'snap-cancel-' || i, '{bank}', '{epoch}', 'frq-cancel-' || i, NULL,
                '[\"proj:p\"]', 0, 0, '{d}', 'tok-v1', 86400, '{d}', '{d}',
                0, {created}, {exp}
         FROM n;
         COMMIT;",
        bank = f.bank_id,
        epoch = f.bank_epoch_id,
        created = f.now_ms - 2 * DAY_MS,
        exp = f.now_ms - 10_000,
    );
    execute_sql(&f.path, &sql).await;

    let accepted = match f
        .dispatcher
        .execute(
            &f.admin,
            "memory.cleanup.run",
            json!({
                "request_key": "cleanup-live-cancel",
                "bank_id": f.bank_id,
                "receipt_retention_days": 30,
            }),
        )
        .await
        .unwrap()
    {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
    };

    // Wait until page 1 has committed `MemoryCleanupPartial`, then cancel the live worker.
    let poll_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut saw_partial_before_cancel = false;
    loop {
        let view = f
            .dispatcher
            .status_view(&f.admin, &accepted.id)
            .await
            .unwrap();
        if view.state == ManagementJobState::Succeeded {
            break;
        }
        if matches!(
            view.result,
            Some(evo_storage::ManagementResultV2::Memory(
                evo_storage::ManagementMemoryResultV2::MemoryCleanupPartial { .. }
            ))
        ) {
            saw_partial_before_cancel = true;
            f.dispatcher.cancel(&f.admin, &accepted.id).await.unwrap();
            break;
        }
        assert!(
            tokio::time::Instant::now() < poll_deadline,
            "job did not commit page 1 in time: {view:?}"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(
        saw_partial_before_cancel,
        "expected to observe committed MemoryCleanupPartial before completion"
    );

    let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
    assert_eq!(done.state, ManagementJobState::Cancelled, "{done:?}");
    assert_eq!(done.step, "memory_cleanup_cancelled_partial");
    assert_eq!(done.error_code.as_deref(), Some("cancelled"));
    assert_eq!(
        done.cancel_arrival,
        Some(evo_storage::ManagementCancelArrival::AfterSideEffect)
    );
    let res = serde_json::to_value(done.result.as_ref().expect("partial result")).unwrap();
    assert_eq!(res["result"], "memory_cleanup_partial");
    let deleted = res["snapshots_deleted"].as_u64().unwrap();
    assert!((500..15_000).contains(&deleted), "deleted={deleted}");

    let mut conn = raw(&f.path).await;
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_snapshots")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(remaining as u64 + deleted, 15_000);
}

/// Real `recover_pending()` on interrupted `MemoryCleanupPartial` (both uncancelled
/// crash and cancelled `Draining`) and `MemoryRecordsArchivePartial` jobs must
/// finalize cleanly to terminal states (never spinning in `Draining`) while
/// preserving committed counts, `export_file`, and `KnownNone` fee knowledge.
#[tokio::test]
async fn recover_pending_finalizes_partial_cleanup_and_archive_jobs_without_draining_loop() {
    let f = fixture().await;
    let stable_id = |prefix: &str, op: &str, rk: &str| {
        let digest = evo_core::hash(
            format!("{}\0{}\0{op}\0{rk}", f.admin.namespace(), f.admin.actor()).as_bytes(),
        );
        format!("{prefix}-{}", &digest[..24])
    };

    let jobs = [
        (
            "memory.cleanup.run",
            "rk-recover-crash",
            ManagementJobState::Running,
            false,
            None,
            evo_storage::ManagementResultV2::Memory(
                evo_storage::ManagementMemoryResultV2::MemoryCleanupPartial {
                    snapshots_deleted: 12,
                    receipts_deleted: 250,
                    postings_deleted: 0,
                    runs_archived: 0,
                    records_archived: 4,
                    export_file: Some("exports/cleanup-crash.jsonl".into()),
                },
            ),
        ),
        (
            "memory.cleanup.run",
            "rk-recover-cancelled",
            ManagementJobState::Draining,
            true,
            Some(evo_storage::ManagementCancelArrival::AfterSideEffect),
            evo_storage::ManagementResultV2::Memory(
                evo_storage::ManagementMemoryResultV2::MemoryCleanupPartial {
                    snapshots_deleted: 5,
                    receipts_deleted: 500,
                    postings_deleted: 10,
                    runs_archived: 0,
                    records_archived: 0,
                    export_file: Some("exports/cleanup-cancelled.jsonl".into()),
                },
            ),
        ),
        (
            "memory.records.archive",
            "rk-recover-archive-partial",
            ManagementJobState::Running,
            false,
            None,
            evo_storage::ManagementResultV2::Memory(
                evo_storage::ManagementMemoryResultV2::MemoryRecordsArchivePartial {
                    archived: 500,
                    not_active: vec!["rec-missing".into()],
                },
            ),
        ),
    ];

    let mut job_ids = Vec::new();
    {
        let mut session = f.store.session().await.unwrap();
        for (op, rk, state, cancel_requested, cancel_arrival, result) in &jobs {
            let job_id = stable_id("management-job", op, rk);
            let input_id = stable_id("management-input", op, rk);
            let job = evo_storage::ManagementJobV2 {
                schema_version: evo_storage::MANAGEMENT_JOB_V2_SCHEMA.into(),
                id: job_id.clone(),
                operation: (*op).into(),
                request_key: (*rk).into(),
                payload_digest: digest(),
                owner_actor: f.admin.actor().into(),
                owner_role: f.admin.role(),
                state: *state,
                step: "claimed".into(),
                private_input_ref: input_id,
                result: Some(result.clone()),
                error_code: None,
                cancel_requested: *cancel_requested,
                cancel_arrival: *cancel_arrival,
                lease_token: Some("expired-lease".into()),
                lease_until: 1,
                generation: 1,
                diagnostics: Vec::new(),
                created_at: 1,
                finished_at: None,
                pending_terminal_state: None,
                optimization: None,
                backup: None,
                development_control_id: None,
                routing_policy_digest: None,
                routing_model_digest: None,
            };
            session
                .put(&f.admin, "job", &job.id, f.admin.actor(), &job)
                .await
                .unwrap();
            job_ids.push(job_id);
        }
        session.commit().await.unwrap();
    }

    let fresh = ManagementDispatcher::new(f.store.clone(), vec![f.admin.clone()]).unwrap();
    let recovered = fresh.recover_pending().await.unwrap();
    assert_eq!(recovered, 3);

    // 1. Crashed cleanup partial -> terminal Failed with exact counts and export_file.
    let done0 = wait_terminal(&fresh, &f.admin, &job_ids[0]).await;
    assert_eq!(done0.state, ManagementJobState::Failed, "{done0:?}");
    assert_eq!(done0.step, "memory_cleanup_failed_partial");
    assert_eq!(
        done0.error_code.as_deref(),
        Some("management_worker_exited")
    );
    let r0 = serde_json::to_value(done0.result.as_ref().unwrap()).unwrap();
    assert_eq!(r0["result"], "memory_cleanup_partial");
    assert_eq!(r0["receipts_deleted"], 250);
    assert_eq!(r0["export_file"], "exports/cleanup-crash.jsonl");
    assert_eq!(
        serde_json::to_value(&done0.fee_knowledge).unwrap(),
        json!({"state": "known_none"})
    );

    // 2. Cancelled Draining cleanup partial -> terminal Cancelled with exact counts and export_file.
    let done1 = wait_terminal(&fresh, &f.admin, &job_ids[1]).await;
    assert_eq!(done1.state, ManagementJobState::Cancelled, "{done1:?}");
    assert_eq!(done1.step, "memory_cleanup_cancelled_partial");
    assert_eq!(done1.error_code.as_deref(), Some("cancelled"));
    let r1 = serde_json::to_value(done1.result.as_ref().unwrap()).unwrap();
    assert_eq!(r1["receipts_deleted"], 500);
    assert_eq!(r1["export_file"], "exports/cleanup-cancelled.jsonl");

    // 3. Crashed records.archive partial -> terminal Failed preserving 500 archived & not_active.
    let done2 = wait_terminal(&fresh, &f.admin, &job_ids[2]).await;
    assert_eq!(done2.state, ManagementJobState::Failed, "{done2:?}");
    assert_eq!(done2.step, "memory_records_archive_failed_partial");
    let r2 = serde_json::to_value(done2.result.as_ref().unwrap()).unwrap();
    assert_eq!(
        r2,
        json!({
            "result": "memory_records_archive_partial",
            "archived": 500,
            "not_active": ["rec-missing"],
        })
    );
}

/// Multi-page (>500) session & idle record archiving in `memory.cleanup.run` and
/// multi-page (>500) explicit archiving in `memory.records.archive`.
#[tokio::test]
async fn multi_page_session_idle_and_explicit_record_archiving_complete_across_pages() {
    let f = fixture().await;
    let d = digest();
    let old_ts = f.now_ms - 60 * DAY_MS;
    // Seed 520 old session records + 520 old idle project records + 520 fresh project records for explicit archive.
    let sql = format!(
        "BEGIN;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<520)
         INSERT INTO memory_records(
             record_id,bank_id,lineage_id,signal_sha256,parent_record_id,
             scope_id,kind,origin,state,narrative_summary,own_details,
             inherited_details_block,content_sha256,run_id,ingest_id,
             promoted_from,promotion_intent_id,commit_seq,ended_seq,created_at_ms
         )
         SELECT printf('s-mp-%04d', i), '{bank}', printf('ls-%04d', i), '{d}', NULL,
                'sess:mp', 'working_fact', 'extracted', 'active', 's', 'd', '', '{d}',
                'run-1', NULL, NULL, NULL, i, NULL, {old_ts}
         FROM n;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<520)
         INSERT INTO memory_records(
             record_id,bank_id,lineage_id,signal_sha256,parent_record_id,
             scope_id,kind,origin,state,narrative_summary,own_details,
             inherited_details_block,content_sha256,run_id,ingest_id,
             promoted_from,promotion_intent_id,commit_seq,ended_seq,created_at_ms
         )
         SELECT printf('i-mp-%04d', i), '{bank}', printf('li-%04d', i), '{d}', NULL,
                'proj:mp', 'working_fact', 'extracted', 'active', 's', 'd', '', '{d}',
                'run-1', NULL, NULL, NULL, 1000 + i, NULL, {old_ts}
         FROM n;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<520)
         INSERT INTO memory_records(
             record_id,bank_id,lineage_id,signal_sha256,parent_record_id,
             scope_id,kind,origin,state,narrative_summary,own_details,
             inherited_details_block,content_sha256,run_id,ingest_id,
             promoted_from,promotion_intent_id,commit_seq,ended_seq,created_at_ms
         )
         SELECT printf('e-mp-%04d', i), '{bank}', printf('le-%04d', i), '{d}', NULL,
                'proj:explicit', 'working_fact', 'extracted', 'active', 's', 'd', '', '{d}',
                'run-1', NULL, NULL, NULL, 2000 + i, NULL, {fresh_ts}
         FROM n;
         COMMIT;",
        bank = f.bank_id,
        fresh_ts = f.now_ms - DAY_MS,
    );
    execute_sql(&f.path, &sql).await;
    sync_counters(&f.path, &f.bank_id, 3000).await;

    // 1. Multi-page session + idle archiving via memory.cleanup.run (520 + 520 = 1040 records).
    let (done, res) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-multipage-archive",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "session_archive_after_days": 7,
            "idle_archive_after_days": 14,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(res["records_archived"], 1040);

    // 2. Multi-page explicit memory.records.archive (520 active + 1 missing across 2 chunks of 500 + 21).
    let mut ids: Vec<String> = (1..=520).map(|i| format!("e-mp-{i:04}")).collect();
    ids.push("e-mp-missing".into());
    let accepted = match f
        .dispatcher
        .execute(
            &f.admin,
            "memory.records.archive",
            json!({
                "request_key": "explicit-multipage-archive",
                "bank_id": f.bank_id,
                "record_ids": ids,
            }),
        )
        .await
        .unwrap()
    {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
    };
    let done_exp = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
    assert_eq!(
        done_exp.state,
        ManagementJobState::Succeeded,
        "{done_exp:?}"
    );
    let exp_res = serde_json::to_value(done_exp.result.as_ref().unwrap()).unwrap();
    assert_eq!(
        exp_res,
        json!({
            "result": "memory_records_archived",
            "archived": 520,
            "not_active": ["e-mp-missing"],
        })
    );
}

/// Append-side non-0600 file, non-0700 `exports/` dir, and fault-injected partial
/// write failures must all leave the export file intact/truncated at `orig_len`
/// and delete zero recall receipts or items from SQLite (plan2:AM-16, plan2:D-84).
#[cfg(unix)]
#[tokio::test]
async fn append_side_bad_modes_and_partial_write_fault_rollback_with_zero_deletions() {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let stable_job_id = |ctx: &Context, rk: &str| {
        let digest = evo_core::hash(
            format!(
                "{}\0{}\0memory.cleanup.run\0{rk}",
                ctx.namespace(),
                ctx.actor()
            )
            .as_bytes(),
        );
        format!("management-job-{}", &digest[..24])
    };

    // 1. Non-0700 exports/ (0750 & 01700 when supported) -> Failed, zero receipts/items deleted.
    for (idx, bad_mode) in [0o750u32, 0o1700].into_iter().enumerate() {
        let f = fixture().await;
        seed_record(
            &f.path,
            &f.bank_id,
            "rec-dir",
            "proj:p",
            "extracted",
            "active",
            1,
            None,
            f.now_ms - 90 * DAY_MS,
        )
        .await;
        sync_counters(&f.path, &f.bank_id, 2).await;
        seed_receipt(
            &f.path,
            &f.bank_id,
            &f.bank_epoch_id,
            "rcpt-bad-dir",
            None,
            f.now_ms - 45 * DAY_MS,
            &[("delivered", 1, "rec-dir")],
        )
        .await;
        let exports_dir = f.dir.path().join("exports");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&exports_dir)
            .unwrap();
        std::fs::set_permissions(&exports_dir, std::fs::Permissions::from_mode(bad_mode)).unwrap();
        if (std::fs::symlink_metadata(&exports_dir).unwrap().mode() & 0o7777) != bad_mode {
            continue;
        }
        let accepted = match f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": format!("cleanup-dir-bad-{idx}"),
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap()
        {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        let mut conn = raw(&f.path).await;
        let r_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        let i_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipt_items")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!((r_cnt, i_cnt), (1, 1));
    }

    // 2. Non-0600 pre-existing export file (0640 & 0400) -> Failed, existing bytes untouched, zero deleted.
    for (idx, bad_mode) in [0o640u32, 0o400].into_iter().enumerate() {
        let f = fixture().await;
        seed_receipt(
            &f.path,
            &f.bank_id,
            &f.bank_epoch_id,
            "rcpt-bad-file",
            None,
            f.now_ms - 45 * DAY_MS,
            &[],
        )
        .await;
        let rk = format!("cleanup-file-bad-{idx}");
        let job_id = stable_job_id(&f.admin, &rk);
        let exports_dir = f.dir.path().join("exports");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&exports_dir)
            .unwrap();
        let target = exports_dir.join(format!("cleanup-{job_id}.jsonl"));
        let orig = b"{\"preserved\":true}\n";
        std::fs::write(&target, orig).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(bad_mode)).unwrap();

        let accepted = match f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": rk,
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap()
        {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        assert_eq!(std::fs::read(&target).unwrap(), orig);
        let mut conn = raw(&f.path).await;
        let r_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(r_cnt, 1);
    }

    // 3. Fault-injected partial write failure during `memory.cleanup.run`:
    //    export file truncates back to exact `orig_len` and SQLite rolls back all deletions.
    {
        let f = fixture().await;
        seed_record(
            &f.path,
            &f.bank_id,
            "rec-fault",
            "proj:p",
            "extracted",
            "active",
            1,
            None,
            f.now_ms - 90 * DAY_MS,
        )
        .await;
        sync_counters(&f.path, &f.bank_id, 2).await;
        for id in ["rcpt-fault-1", "rcpt-fault-2", "rcpt-fault-3"] {
            seed_receipt(
                &f.path,
                &f.bank_id,
                &f.bank_epoch_id,
                id,
                None,
                f.now_ms - 45 * DAY_MS,
                &[("delivered", 1, "rec-fault")],
            )
            .await;
        }
        let rk = "cleanup-partial-write-fault";
        let job_id = stable_job_id(&f.admin, rk);
        let exports_dir = f.dir.path().join("exports");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&exports_dir)
            .unwrap();
        let target = exports_dir.join(format!("cleanup-{job_id}.jsonl"));
        let orig = b"{\"prior_page\":1}\n";
        std::fs::write(&target, orig).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();

        f.store.fail_next_cleanup_export_after_bytes(23);
        let accepted = match f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": rk,
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                }),
            )
            .await
            .unwrap()
        {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        assert_eq!(
            std::fs::read(&target).unwrap(),
            orig,
            "export file must truncate cleanly back to orig_len on injected write failure"
        );
        let mut conn = raw(&f.path).await;
        let r_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipts")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        let i_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM memory_recall_receipt_items")
            .fetch_one(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            (r_cnt, i_cnt),
            (3, 3),
            "all 3 receipts and items must remain in SQLite when export fails partway"
        );
    }
}

/// Measures concurrent writer wait latency while `memory.cleanup.run` exports
/// full 500-receipt pages (including JSONL append, `fsync`, and SQLite commit),
/// verifying concurrent writers succeed without busy errors (plan2:AM-16, plan2:D-84).
#[tokio::test]
async fn concurrent_writer_wait_during_full_page_receipt_export() {
    let f = fixture().await;
    let d = digest();
    // 5,000 item-less expired receipts = 10 full pages of MAX_CLEANUP_PAGE (500 receipts/page).
    let sql = format!(
        "BEGIN;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<5000)
         INSERT INTO memory_recall_receipts(
             receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,
             source_ingress,request_key,request_payload_sha256,run_id,
             read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
             memory_context_sha256,policy_digest,offered_count,delivered_count,
             attached_status,recorded_at_ms
         )
         SELECT printf('rcpt-lat-%05d', i), '{bank}', '{epoch}', NULL,
                'agent', 'host-class', 'http', printf('rk-lat-%05d', i), '{d}', 'run-1',
                1, 0, '{d}', NULL, '{d}', 0, 0, 'not_claimed', {base} + i
         FROM n;
         COMMIT;",
        bank = f.bank_id,
        epoch = f.bank_epoch_id,
        base = f.now_ms - 60 * DAY_MS,
    );
    execute_sql(&f.path, &sql).await;

    // 1. Measure single-page full lock-hold time (500 receipts deleted + JSONL fsync + commit)
    //    across 10 full pages with a concurrent in-process writer contending on Store::session().
    let accepted = match f
        .dispatcher
        .execute(
            &f.admin,
            "memory.cleanup.run",
            json!({
                "request_key": "cleanup-latency-probe",
                "bank_id": f.bank_id,
                "receipt_retention_days": 30,
            }),
        )
        .await
        .unwrap()
    {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
    };

    let writer_store = f.store.clone();
    let writer_ctx = f.admin.clone();
    let done_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag_clone = done_flag.clone();
    let writer_task = tokio::spawn(async move {
        let mut waits_ms = Vec::new();
        let mut seq = 0u64;
        while !flag_clone.load(std::sync::atomic::Ordering::Acquire) {
            let started = std::time::Instant::now();
            let mut session = writer_store.session().await.unwrap();
            session
                .put(
                    &writer_ctx,
                    "artifact",
                    &format!("concurrent-writer-{seq}"),
                    writer_ctx.actor(),
                    &json!({"id": format!("concurrent-writer-{seq}"), "seq": seq}),
                )
                .await
                .unwrap();
            session.commit().await.unwrap();
            waits_ms.push(started.elapsed().as_secs_f64() * 1000.0);
            seq += 1;
            tokio::task::yield_now().await;
        }
        waits_ms
    });

    let cleanup_start = std::time::Instant::now();
    let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
    let total_cleanup_ms = cleanup_start.elapsed().as_secs_f64() * 1000.0;
    done_flag.store(true, std::sync::atomic::Ordering::Release);
    let mut waits_ms = writer_task.await.unwrap();

    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    let res = serde_json::to_value(done.result.as_ref().unwrap()).unwrap();
    assert_eq!(res["receipts_deleted"], 5000);
    assert!(
        !waits_ms.is_empty(),
        "expected concurrent writer iterations"
    );
    waits_ms.sort_by(|a, b| a.total_cmp(b));
    let n = waits_ms.len();
    let median = waits_ms[n / 2];
    let p95 = waits_ms[((n - 1) * 95) / 100];
    let max = waits_ms[n - 1];
    println!(
        "CLEANUP_EXPORT_WRITER_WAIT_STATS pages=10 total_cleanup_ms={total_cleanup_ms:.2} writer_ops={n} median_ms={median:.2} p95_ms={p95:.2} max_ms={max:.2}"
    );
}
