//! Memory cleanup async management job (`memory.cleanup.run`; plan2:AM-07,
//! plan2:AM-16, plan2:AM-50, plan2:A1-13, plan2:A1-14, plan2:A1-17, plan2:D-84,
//! plan2:RV-60, plan2:RV-61).
use evo_core::capacity::{CapacityItem, MAX_ARCHIVED_SERVICE_RUNS, MAX_RUNS};
use evo_core::clock::Clock;
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshot,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{
    Context, EntityKind, Error, Feedback, HostAttribution, Inspect, Outcome, Prepare, Proposal,
    Role, ServiceRunIngress, hash,
};
use evo_engine::dispatch::{
    CommandConfig, CommandError, InstanceKind, ManagementDispatcher, ManagementJobStatusV1,
    ManagementOutcome,
};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority};
use evo_engine::release_store::{ReleaseStore, TrustedHostExecutionEvidence};
use evo_engine::service::{
    CompleteHostPrepareConfig, HostPrepareConfig, HostService, RunHostScope,
};
use evo_storage::lifecycle::{BackupManifest, CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse,
};
use evo_storage::memory::cleanup::DeletedReceipt;
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{
    CodeRoundInput, IngestCandidate, IngestInput, IngestPreflight, IngestPreflightRequest,
    IngestStatus,
};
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

// ===========================================================================
// Service-run archiving engine wiring (plan2:AM-50, plan2:A1-13, plan2:A1-14,
// plan2:A1-17, plan2:D-84, plan2:RV-60, plan2:RV-61)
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

async fn set_run_host_meta(path: &Path, run_id: &str, host_class: &str, session_id: Option<&str>) {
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
    if let Some(sid) = session_id {
        value["session_id"] = json!(sid);
    }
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

async fn seed_many_old_service_runs(path: &Path, prefix: &str, count: usize, base_ts: i64) {
    let mut sql = String::from("BEGIN;\n");
    for i in 1..=count {
        let id = format!("{prefix}-{i:04}");
        let ts = base_ts + i as i64;
        sql.push_str(&format!(
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ns-a','artifact','{id}','agent-1',\
             '{{\"id\":\"{id}\",\"owner\":\"agent-1\",\"goal\":\"goal-{id}\",\"snapshot_id\":\"snap-direct\",\
             \"improver_version\":\"unavailable\",\"capabilities\":[\"fs_read\"],\"status\":\"prepared\",\
             \"source\":\"trusted_host_snapshot\",\"created_at\":{ts},\"host_class\":\"claude\",\"ingress\":\"http\"}}');\n\
             INSERT INTO dependencies(namespace,src_kind,src_id,dst_kind,dst_id) VALUES('ns-a','artifact','{id}','artifact','snap-direct');\n"
        ));
    }
    sql.push_str("COMMIT;\n");
    execute_sql(path, &sql).await;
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

fn session_capture_trace(
    trace_id: &str,
    run_id: &str,
    session_id: &str,
    excerpt: &str,
) -> StoredTraceAuthority {
    let header = format!(
        "{{\"batch\":1,\"project_scope\":\"proj:3d6616fc5184f154f01ace6a707c2465\",\"run_id\":\"{run_id}\",\"schema\":\"rsia.capture_source_header.v1\",\"session_id\":\"{session_id}\",\"tool\":\"claude-code\"}}\n"
    );
    let mut body = Vec::new();
    body.extend_from_slice(header.as_bytes());
    let excerpt_start = body.len();
    body.extend_from_slice(excerpt.as_bytes());
    let excerpt_end = body.len();
    StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: trace_id.into(),
            body: body.clone(),
            parent_family: "rsia-capture-sessions".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: trace_id.into(),
            parent_family: "rsia-capture-sessions".into(),
            source_digest: hash(&body),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: excerpt.into(),
            seed: 1,
        },
        excerpt_start,
        excerpt_end,
    }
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

    // Part B (plan2:A1-17): pre-seeded to 199,999 with 2 eligible runs and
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

/// plan2:AM-50, plan2:A1-17: exact eligibility filtering (31d eligible,
/// expired-snapshot-freed in the same cleanup job, 29d untouched, unexpired
/// snapshot-anchored untouched, open-revocation-cleanup untouched), in-place
/// rewrite without `goal` in `objects` or `idempotency`, and edges preserved.
#[tokio::test]
async fn service_run_archive_rewrites_only_eligible_runs() {
    let f = fixture().await;
    let (service, _host, agent, config) = test_host_service(&f.admin, f.store.clone()).await;

    let secret_marker = "UNIQUE_ARCHIVED_GOAL_MARKER_9481";
    let run_31d = service
        .prepare(
            &agent,
            Prepare {
                request_key: "k-31d-eligible".into(),
                goal: secret_marker.into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap();
    let run_exp_snap = service
        .prepare(
            &agent,
            Prepare {
                request_key: "k-31d-exp-snap".into(),
                goal: "freed-after-expired-snapshot".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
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
    backdate_service_run(&f.path, &run_exp_snap.run.id, now_secs - 31 * 86_400).await;
    backdate_service_run(&f.path, &run_29d.run.id, now_secs - 29 * 86_400).await;
    backdate_service_run(&f.path, &run_anchored.run.id, now_secs - 31 * 86_400).await;
    backdate_service_run(&f.path, &run_revoking.run.id, now_secs - 31 * 86_400).await;

    let d = digest();
    // Expired snapshot anchoring run_exp_snap must be deleted in Step 1 so Step 1b
    // archives run_exp_snap in the same cleanup job.
    execute_sql(
        &f.path,
        &format!(
            "INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,anchor_run_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms)
             VALUES('snap-anchor-exp','{bank}','{epoch}','fr-exp','{exp_run}','[\"project\"]',0,0,'{d}','v1',3600,'{d}','{d}',{exp_created},{exp_at});
             INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,anchor_run_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms)
             VALUES('snap-anchor-live','{bank}','{epoch}','fr-live','{live_run}','[\"project\"]',0,0,'{d}','v1',3600,'{d}','{d}',{live_created},{live_exp});
             INSERT INTO revoke_cleanup_jobs(namespace,job_id,source_kind,source_id,watermark_seq,watermark_digest,state,processed_nodes,created_at,updated_at)
             VALUES('ns-a','rcj-open','artifact','{rev_run}',1,'{d}','running',0,1,1);",
            bank = f.bank_id,
            epoch = f.bank_epoch_id,
            exp_run = run_exp_snap.run.id,
            exp_created = f.now_ms - 2 * DAY_MS,
            exp_at = f.now_ms - 5_000,
            live_run = run_anchored.run.id,
            live_created = f.now_ms - 1_000,
            live_exp = f.now_ms + DAY_MS,
            rev_run = run_revoking.run.id,
        ),
    )
    .await;

    let mut conn = raw(&f.path).await;
    let edges_before: Vec<(String, String)> = sqlx::query_as(
        "SELECT dst_kind, dst_id FROM dependencies WHERE namespace='ns-a' AND src_kind='artifact' AND src_id=? ORDER BY dst_kind, dst_id",
    )
    .bind(&run_31d.run.id)
    .fetch_all(&mut conn)
    .await
    .unwrap();

    let (done, result) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-eligible-runs",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(result["snapshots_deleted"], 1);
    assert_eq!(result["runs_archived"], 2);

    for archived_id in [&run_31d.run.id, &run_exp_snap.run.id] {
        let body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id=?",
        )
        .bind(archived_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let parsed: ServiceRunArchive = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed.id, *archived_id);
        assert_eq!(parsed.owner, "agent-1");
    }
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
}

/// plan2:AM-50, plan2:A1-17, plan2:RV-60, plan2:RV-61: every write path on an
/// archived service run (`prepare` replay, `feedback`, `propose`, session
/// `record_trace_with_attribution`, `record_service_facts`, new `ingest_trace`)
/// refuses with `run_archived` (410) and zero writes, cross-caller/scope checks
/// stay 404, pre-archive `ingest_trace` replays with `replayed=true`, and
/// read-only `run_host_scope` + scoped `inspect_with_host_class` (`Run` without
/// `goal`, and `Receipt`) keep working.
#[tokio::test]
async fn archived_run_refuses_new_work_and_replays_old_ingest() {
    let f = fixture().await;
    let (service, host, agent, config) = test_host_service(&f.admin, f.store.clone()).await;
    let other_agent = Context::new("ns-a", "agent-2", Role::Agent).unwrap();
    let sid = "80e1389982d550e59904e270c13f226e";

    {
        let mut session = f.store.session().await.unwrap();
        session
            .configure_memory_bank(
                &f.admin,
                &ConfigureBankRequest {
                    request_key: "enable-ext-410".into(),
                    bank_id: f.bank_id.clone(),
                    allow_host_scope_promotion: None,
                    extraction_enabled: Some(true),
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let tool_source = evo_core::contract::ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.3.0".into(),
        definitions: serde_json::from_str(include_str!(
            "fixtures/ag168-actual-mcp-descriptors.json"
        ))
        .unwrap(),
    };
    let complete_cfg = CompleteHostPrepareConfig::from_producer(&config, tool_source).unwrap();
    let p_archive = Prepare {
        request_key: "k-arch-410".into(),
        goal: "SECRET_GOAL_410_CHECK".into(),
        capabilities: vec!["fs_read".into()],
    };
    let run_31d = service
        .prepare_complete(&agent, p_archive.clone(), &complete_cfg)
        .await
        .unwrap();
    set_run_host_meta(&f.path, &run_31d.run.id, "claude", Some(sid)).await;

    // Record a real HostApplicationRecord receipt referencing run_31d before archiving
    // so scoped inspect_with_host_class(EntityKind::Receipt) is verified post-archive.
    let snap = service
        .read_run_snapshot(&host, &run_31d.run.id)
        .await
        .unwrap();
    let app_rec = service
        .record_application(
            &host,
            &run_31d.run.id,
            TrustedHostExecutionEvidence {
                actual_request_material: snap.request_material.clone(),
                environment_digest: snap.environment_digest.clone(),
                host_surface_digest: snap.host_surface_digest.clone(),
                host_capabilities_digest: snap.host_capabilities_digest.clone(),
                offered: vec![],
                attached: vec![],
                used: vec![],
                execution_receipt_id: None,
                truncated: false,
            },
        )
        .await
        .unwrap();

    // Commit one pre-archive ingest on run_31d.
    let d = digest();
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
            .ingest_memory_trace(
                ExtractionPermit::test_only_bypass_kill_switch(),
                &host,
                &pre_ingest,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        out
    };

    let now_secs = f.now_ms / 1000;
    backdate_service_run(&f.path, &run_31d.run.id, now_secs - 31 * 86_400).await;
    let (done, res) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-410-wiring",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(res["runs_archived"], 1);

    let before_410 = db_state(&f.path).await;

    // 1. prepare replay -> 410 run_archived; payload mismatch -> generic 409 (plan2:RV-60).
    let err = service
        .prepare_complete(&agent, p_archive.clone(), &complete_cfg)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(ref c) if c == "run_archived"));
    let mut diff_prepare = p_archive.clone();
    diff_prepare.goal = "different-goal-same-key".into();
    let err = service
        .prepare_complete(&agent, diff_prepare, &complete_cfg)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(ref c) if c != "run_archived"));

    // 2. feedback & propose -> 410 run_archived for owner, 404 for cross-agent.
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
    assert!(matches!(err, Error::Conflict(ref c) if c == "run_archived"));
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
    assert!(matches!(err, Error::Conflict(ref c) if c == "run_archived"));
    let err = service
        .propose(
            &other_agent,
            Proposal {
                request_key: "prop-cross-agent".into(),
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
    assert!(matches!(err, Error::NotFound));

    // 3. Session record_trace_with_attribution: matching host_class & session_id -> 410 run_archived;
    //    wrong host_class or wrong session_id -> 404 NotFound (scope check precedes 410).
    let matching_attr = HostAttribution {
        actor_host: "host-claude".into(),
        actor_host_class: "claude".into(),
        source_ingress: Some(ServiceRunIngress::Http),
    };
    let wrong_host_attr = HostAttribution {
        actor_host: "host-codex".into(),
        actor_host_class: "codex".into(),
        source_ingress: Some(ServiceRunIngress::Http),
    };
    let good_session_trace =
        session_capture_trace("trace-sess-arch-1", &run_31d.run.id, sid, "session note");
    let err = service
        .record_trace_with_attribution(&host, &good_session_trace, Some(&matching_attr))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref c) if c == "run_archived"),
        "expected run_archived on matching session trace, got {err:?}"
    );
    let err = service
        .record_trace_with_attribution(&host, &good_session_trace, Some(&wrong_host_attr))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::NotFound),
        "cross-host session trace on archived run must return 404 NotFound, got {err:?}"
    );
    let bad_sid_trace = session_capture_trace(
        "trace-sess-arch-2",
        &run_31d.run.id,
        "11111111111111111111111111111111",
        "session note",
    );
    let err = service
        .record_trace_with_attribution(&host, &bad_sid_trace, Some(&matching_attr))
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::NotFound),
        "wrong session_id on archived run must return 404 NotFound, got {err:?}"
    );

    // 4. record_service_facts -> 410 run_archived.
    let err = service
        .record_service_facts(&host, &run_31d.run.id)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref c) if c == "run_archived"),
        "expected run_archived on record_service_facts, got {err:?}"
    );

    // 5. Read-only run_host_scope & scoped inspect_with_host_class (Run without goal, Receipt).
    assert_eq!(
        service
            .run_host_scope(&host, &run_31d.run.id)
            .await
            .unwrap(),
        RunHostScope {
            host_class: Some("claude".into()),
            ingress: Some(ServiceRunIngress::Http),
        }
    );
    let inspected_run = service
        .inspect_with_host_class(
            &host,
            Inspect {
                kind: EntityKind::Run,
                id: run_31d.run.id.clone(),
            },
            Some("claude"),
        )
        .await
        .unwrap();
    assert_eq!(inspected_run["kind"], "run");
    assert_eq!(inspected_run["id"], run_31d.run.id);
    assert_eq!(inspected_run["status"], "archived");
    assert!(
        inspected_run.get("goal").is_none(),
        "archived run inspect must omit goal: {inspected_run}"
    );
    assert!(matches!(
        service
            .inspect_with_host_class(
                &host,
                Inspect {
                    kind: EntityKind::Run,
                    id: run_31d.run.id.clone(),
                },
                Some("codex"),
            )
            .await,
        Err(Error::NotFound)
    ));
    let inspected_rcpt = service
        .inspect_with_host_class(
            &host,
            Inspect {
                kind: EntityKind::Receipt,
                id: app_rec.id.clone(),
            },
            Some("claude"),
        )
        .await
        .unwrap();
    assert_eq!(inspected_rcpt["run_id"], run_31d.run.id);
    assert!(matches!(
        service
            .inspect_with_host_class(
                &host,
                Inspect {
                    kind: EntityKind::Receipt,
                    id: app_rec.id.clone(),
                },
                Some("codex"),
            )
            .await,
        Err(Error::NotFound)
    ));

    // 6. ingest_memory_trace & preflight_memory_ingest on archived run (plan2:RV-61).
    let make_preflight = |input: &IngestInput| IngestPreflightRequest {
        bank_id: input.bank_id.clone(),
        bank_epoch_id: input.bank_epoch_id.clone(),
        ingest_id: input.ingest_id.clone(),
        run_id: input.run_id.clone(),
        scope_id: input.scope_id.clone(),
        payload_sha256: input.payload_sha256.clone(),
        actor_host_class: input.actor_host_class.clone(),
    };
    let mut new_ing = pre_ingest.clone();
    new_ing.ingest_id = "ing-after-archive".into();
    assert!(matches!(
        f.store
            .preflight_memory_ingest(&host, &make_preflight(&new_ing))
            .await,
        Err(MemoryError::Refused(ref r)) if r.code == "run_archived"
    ));
    let ing_err = {
        let mut session = f.store.session().await.unwrap();
        let out = session
            .ingest_memory_trace(
                ExtractionPermit::test_only_bypass_kill_switch(),
                &host,
                &new_ing,
            )
            .await;
        session.commit().await.unwrap();
        out.unwrap_err()
    };
    assert!(matches!(
        ing_err,
        MemoryError::Refused(ref r) if r.code == "run_archived"
    ));

    match f
        .store
        .preflight_memory_ingest(&host, &make_preflight(&pre_ingest))
        .await
    {
        Ok(IngestPreflight::Replayed(resp)) => {
            assert!(resp.replayed);
            assert_eq!(resp.status, IngestStatus::Committed);
            assert_eq!(resp.records, pre_resp.records);
        }
        other => panic!("expected Replayed from preflight, got {other:?}"),
    }
    let replay_ing = {
        let mut session = f.store.session().await.unwrap();
        let out = session
            .ingest_memory_trace(
                ExtractionPermit::test_only_bypass_kill_switch(),
                &host,
                &pre_ingest,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        out
    };
    assert!(replay_ing.replayed);
    assert_eq!(replay_ing.records, pre_resp.records);

    let mut wrong_epoch = new_ing.clone();
    wrong_epoch.bank_epoch_id = "epoch_stale".into();
    assert!(matches!(
        f.store
            .preflight_memory_ingest(&host, &make_preflight(&wrong_epoch))
            .await,
        Err(MemoryError::Refused(ref r)) if r.code == "epoch_mismatch"
    ));
    let mut wrong_host_ing = new_ing.clone();
    wrong_host_ing.actor_host_class = "codex".into();
    assert!(matches!(
        f.store
            .preflight_memory_ingest(&host, &make_preflight(&wrong_host_ing))
            .await,
        Err(MemoryError::Store(Error::NotFound))
    ));
    let mut bad_payload = pre_ingest.clone();
    bad_payload.payload_sha256 = "b".repeat(64);
    assert!(matches!(
        f.store
            .preflight_memory_ingest(&host, &make_preflight(&bad_payload))
            .await,
        Err(MemoryError::Refused(ref r)) if r.code == "ingest_payload_mismatch"
    ));

    // Zero writes across every refusal and read/replay check above.
    assert_eq!(db_state(&f.path).await, before_410);

    // 7. After revoking the archived run, prepare replay must report revoked conflict (not 410).
    LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: run_31d.run.id.clone(),
        },
        "revoke after archive",
        now_secs,
    )
    .await
    .unwrap();
    let err = service
        .prepare_complete(&agent, p_archive, &complete_cfg)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref c) if c != "run_archived"),
        "revoked archived run prepare replay must stay generic 409, got {err:?}"
    );
}

/// plan2:A1-17, plan2:AM-50, plan2:D-84, plan2:RV-61: a new `record_application`
/// on an archived service run returns HTTP 410 `run_archived` with zero writes,
/// and revoking the archived run takes 409 precedence over 410.
#[tokio::test]
async fn record_application_on_archived_service_run_returns_410_zero_writes_with_revocation_409_precedence()
 {
    let f = fixture().await;
    let (service, host, agent, config) = test_host_service(&f.admin, f.store.clone()).await;
    let sid = "80e1389982d550e59904e270c13f226e";
    let tool_source = evo_core::contract::ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.3.0".into(),
        definitions: serde_json::from_str(include_str!(
            "fixtures/ag168-actual-mcp-descriptors.json"
        ))
        .unwrap(),
    };
    let complete_cfg = CompleteHostPrepareConfig::from_producer(&config, tool_source).unwrap();
    let run_unapplied = service
        .prepare_complete(
            &agent,
            Prepare {
                request_key: "k-app-arch-410".into(),
                goal: "SECRET_GOAL_APP_410".into(),
                capabilities: vec!["fs_read".into()],
            },
            &complete_cfg,
        )
        .await
        .unwrap();
    set_run_host_meta(&f.path, &run_unapplied.run.id, "claude", Some(sid)).await;
    let snap = service
        .read_run_snapshot(&host, &run_unapplied.run.id)
        .await
        .unwrap();
    let valid_evidence = TrustedHostExecutionEvidence {
        actual_request_material: snap.request_material.clone(),
        environment_digest: snap.environment_digest.clone(),
        host_surface_digest: snap.host_surface_digest.clone(),
        host_capabilities_digest: snap.host_capabilities_digest.clone(),
        offered: vec![],
        attached: vec![],
        used: vec![],
        execution_receipt_id: None,
        truncated: false,
    };
    let matching_attr = HostAttribution {
        actor_host: "host-claude".into(),
        actor_host_class: "claude".into(),
        source_ingress: Some(ServiceRunIngress::Http),
    };

    let now_secs = f.now_ms / 1000;
    backdate_service_run(&f.path, &run_unapplied.run.id, now_secs - 31 * 86_400).await;
    let (done, res) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-app-arch-410",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(res["runs_archived"], 1);

    let before_410 = db_state(&f.path).await;
    let err = service
        .record_application(&host, &run_unapplied.run.id, valid_evidence.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref c) if c == "run_archived"),
        "new record_application on archived run must return run_archived, got {err:?}"
    );
    let err = service
        .record_application_with_attribution(
            &host,
            &run_unapplied.run.id,
            valid_evidence.clone(),
            Some(&matching_attr),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref c) if c == "run_archived"),
        "new record_application_with_attribution on archived run must return run_archived, got {err:?}"
    );
    assert_eq!(db_state(&f.path).await, before_410);

    // Revocation takes 409 precedence over 410 run_archived, with zero writes.
    LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: run_unapplied.run.id.clone(),
        },
        "revoke archived unapplied",
        now_secs,
    )
    .await
    .unwrap();
    let after_revoke = db_state(&f.path).await;
    let err = service
        .record_application(&host, &run_unapplied.run.id, valid_evidence)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref c) if c != "run_archived" && c.contains("revoked")),
        "revoked archived run record_application must return 409 revoked before 410, got {err:?}"
    );
    assert_eq!(db_state(&f.path).await, after_revoke);
}

/// plan2:A1-17, plan2:AM-50, plan2:D-84, plan2:RV-61: a `record_application`
/// recorded before archiving replays identically with zero writes after
/// archiving, rejects differing evidence with 409, and yields to revocation
/// 409 precedence once revoked.
#[tokio::test]
async fn record_application_pre_archive_identical_replay_succeeds_after_archiving_until_revoked() {
    let f = fixture().await;
    let (service, host, agent, config) = test_host_service(&f.admin, f.store.clone()).await;
    let sid = "80e1389982d550e59904e270c13f226e";
    let tool_source = evo_core::contract::ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.3.0".into(),
        definitions: serde_json::from_str(include_str!(
            "fixtures/ag168-actual-mcp-descriptors.json"
        ))
        .unwrap(),
    };
    let complete_cfg = CompleteHostPrepareConfig::from_producer(&config, tool_source).unwrap();
    let run_applied = service
        .prepare_complete(
            &agent,
            Prepare {
                request_key: "k-app-arch-replay".into(),
                goal: "SECRET_GOAL_APP_REPLAY".into(),
                capabilities: vec!["fs_read".into()],
            },
            &complete_cfg,
        )
        .await
        .unwrap();
    set_run_host_meta(&f.path, &run_applied.run.id, "claude", Some(sid)).await;
    let snap = service
        .read_run_snapshot(&host, &run_applied.run.id)
        .await
        .unwrap();
    let valid_evidence = TrustedHostExecutionEvidence {
        actual_request_material: snap.request_material.clone(),
        environment_digest: snap.environment_digest.clone(),
        host_surface_digest: snap.host_surface_digest.clone(),
        host_capabilities_digest: snap.host_capabilities_digest.clone(),
        offered: vec![],
        attached: vec![],
        used: vec![],
        execution_receipt_id: None,
        truncated: false,
    };
    let matching_attr = HostAttribution {
        actor_host: "host-claude".into(),
        actor_host_class: "claude".into(),
        source_ingress: Some(ServiceRunIngress::Http),
    };
    let first = service
        .record_application_with_attribution(
            &host,
            &run_applied.run.id,
            valid_evidence.clone(),
            Some(&matching_attr),
        )
        .await
        .unwrap();

    let now_secs = f.now_ms / 1000;
    backdate_service_run(&f.path, &run_applied.run.id, now_secs - 31 * 86_400).await;
    let (done, res) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-app-arch-replay",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(res["runs_archived"], 1);

    let before_replay = db_state(&f.path).await;
    let replayed = service
        .record_application_with_attribution(
            &host,
            &run_applied.run.id,
            valid_evidence.clone(),
            Some(&matching_attr),
        )
        .await
        .unwrap();
    assert_eq!(
        evo_core::fingerprint(&replayed).unwrap(),
        evo_core::fingerprint(&first).unwrap()
    );
    assert_eq!(db_state(&f.path).await, before_replay);

    let mut differing_evidence = valid_evidence.clone();
    differing_evidence
        .actual_request_material
        .mandatory_context_digest = "b".repeat(64);
    let err = service
        .record_application_with_attribution(
            &host,
            &run_applied.run.id,
            differing_evidence,
            Some(&matching_attr),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref c) if c != "run_archived"),
        "differing evidence on pre-archive recorded application must return 409, got {err:?}"
    );
    assert_eq!(db_state(&f.path).await, before_replay);

    // Revocation takes 409 precedence over pre-archive identical replay as well.
    LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: run_applied.run.id.clone(),
        },
        "revoke archived replayed",
        now_secs,
    )
    .await
    .unwrap();
    let after_revoke = db_state(&f.path).await;
    let err = service
        .record_application_with_attribution(
            &host,
            &run_applied.run.id,
            valid_evidence,
            Some(&matching_attr),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref c) if c != "run_archived" && c.contains("revoked")),
        "revoked archived run identical replay must return 409 revoked, got {err:?}"
    );
    assert_eq!(db_state(&f.path).await, after_revoke);
}

/// plan2:AM-50, plan2:A1-17: revoking an archived service run cleans its
/// derived memory records and code-round patches while preserving the archived
/// run record and dependency edges.
#[tokio::test]
async fn archived_run_stays_a_revocation_source() {
    let f = fixture().await;
    let (service, host, agent, config) = test_host_service(&f.admin, f.store.clone()).await;

    {
        let mut session = f.store.session().await.unwrap();
        session
            .configure_memory_bank(
                &f.admin,
                &ConfigureBankRequest {
                    request_key: "enable-ext-rev".into(),
                    bank_id: f.bank_id.clone(),
                    allow_host_scope_promotion: None,
                    extraction_enabled: Some(true),
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let run = service
        .prepare(
            &agent,
            Prepare {
                request_key: "k-rev-arch".into(),
                goal: "goal-to-archive-then-revoke".into(),
                capabilities: vec!["fs_read".into()],
            },
            &config,
        )
        .await
        .unwrap();
    set_run_host_meta(&f.path, &run.run.id, "claude", None).await;

    let patch = "secret patch text derived from run";
    let pre_ingest = IngestInput {
        bank_id: f.bank_id.clone(),
        bank_epoch_id: f.bank_epoch_id.clone(),
        ingest_id: "ing-rev-arch".into(),
        run_id: run.run.id.clone(),
        scope_id: "project".into(),
        role_tag: "coder".into(),
        payload_sha256: digest(),
        actor_host: "host-1".into(),
        actor_host_class: "claude".into(),
        echo_spans_json: "[]".into(),
        echo_spans_truncated: false,
        redactions: BTreeMap::new(),
        gap_reasons: Vec::new(),
        candidates: vec![IngestCandidate {
            signal_sha256: format!("{:064x}", 88),
            narrative_summary: "derived memory summary".into(),
            own_details: Some("derived memory detail".into()),
        }],
        code_round: Some(CodeRoundInput {
            step_key: "step-rev".into(),
            pre_tree_sha: "pre".into(),
            post_tree_sha: "post".into(),
            worktree_side: "none".into(),
            worktree_state_sha256: None,
            patch: patch.into(),
            original_patch_sha256: hash(patch.as_bytes()),
            redacted_patch_sha256: None,
            exact_replayable: false,
            gap_reasons: Vec::new(),
        }),
    };
    let pre_resp = {
        let mut session = f.store.session().await.unwrap();
        let out = session
            .ingest_memory_trace(
                ExtractionPermit::test_only_bypass_kill_switch(),
                &host,
                &pre_ingest,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        out
    };
    let derived_rec_id = pre_resp.records[0].record_id.clone();

    let now_secs = f.now_ms / 1000;
    backdate_service_run(&f.path, &run.run.id, now_secs - 31 * 86_400).await;
    let (done, res) = run_cleanup(
        &f,
        json!({
            "request_key": "cleanup-rev-source",
            "bank_id": f.bank_id,
            "receipt_retention_days": 30,
            "run_archive_after_days": 30,
        }),
    )
    .await;
    assert_eq!(done.state, ManagementJobState::Succeeded);
    assert_eq!(res["runs_archived"], 1);

    let mut conn = raw(&f.path).await;
    let archived_body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id=?",
    )
    .bind(&run.run.id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let edges_before: Vec<(String, String)> = sqlx::query_as(
        "SELECT dst_kind, dst_id FROM dependencies WHERE namespace='ns-a' AND src_kind='artifact' AND src_id=? ORDER BY dst_kind, dst_id",
    )
    .bind(&run.run.id)
    .fetch_all(&mut conn)
    .await
    .unwrap();

    let mut rev = LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: run.run.id.clone(),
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

    let live_patches: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM code_rounds WHERE patch_blob IS NOT NULL")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(live_patches, 0);

    let body_after: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id=?",
    )
    .bind(&run.run.id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let edges_after: Vec<(String, String)> = sqlx::query_as(
        "SELECT dst_kind, dst_id FROM dependencies WHERE namespace='ns-a' AND src_kind='artifact' AND src_id=? ORDER BY dst_kind, dst_id",
    )
    .bind(&run.run.id)
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(body_after, archived_body);
    assert_eq!(edges_after, edges_before);
}

/// Multi-page (> 500) service-run archiving, live mid-job cancellation with
/// committed `runs_archived` partial progress, simulated restart recovery, and
/// `rsia.backup.v3` + `scripts/restore_backup.py` post-archive restore and
/// pre-archive backup rejection (`plan2:A1-17`, `plan2:AM-50`, `plan2:D-84`).
#[cfg(unix)]
#[tokio::test]
async fn service_run_archive_multipage_cancel_kill_progress_and_backup_restore() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Multi-page (> 500) service-run archiving: 1,050 eligible runs (500 + 500 + 50).
    {
        let f = fixture().await;
        let base_ts = f.now_ms / 1000 - 60 * 86_400;
        seed_many_old_service_runs(&f.path, "mp-run", 1_050, base_ts).await;
        let (done, res) = run_cleanup(
            &f,
            json!({
                "request_key": "cleanup-mp-1050",
                "bank_id": f.bank_id,
                "receipt_retention_days": 30,
                "run_archive_after_days": 30,
            }),
        )
        .await;
        assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
        assert_eq!(res["runs_archived"], 1_050);
        assert_eq!(archived_service_run_count(&f.path).await, 1_050);
    }

    // 2. Live mid-job cancel persists exact `runs_archived` committed in the same
    //    transaction as each <= 500-run page.
    {
        let f = fixture().await;
        let base_ts = f.now_ms / 1000 - 60 * 86_400;
        seed_many_old_service_runs(&f.path, "cancel-run", 3_000, base_ts).await;
        let accepted = match f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": "cleanup-live-cancel-runs",
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                    "run_archive_after_days": 30,
                }),
            )
            .await
            .unwrap()
        {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };

        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let mut saw_partial = false;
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
                    evo_storage::ManagementMemoryResultV2::MemoryCleanupPartial {
                        runs_archived,
                        ..
                    }
                )) if runs_archived >= 500
            ) {
                saw_partial = true;
                f.dispatcher.cancel(&f.admin, &accepted.id).await.unwrap();
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "did not observe committed runs_archived partial progress: {view:?}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(
            saw_partial,
            "expected to observe committed MemoryCleanupPartial with runs_archived >= 500"
        );
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Cancelled, "{done:?}");
        assert_eq!(
            done.cancel_arrival,
            Some(evo_storage::ManagementCancelArrival::AfterSideEffect)
        );
        let res = serde_json::to_value(done.result.as_ref().unwrap()).unwrap();
        let archived_reported = res["runs_archived"].as_u64().unwrap();
        let archived_in_db = archived_service_run_count(&f.path).await as u64;
        assert_eq!(archived_reported, archived_in_db);
        assert!(
            (500..3_000).contains(&archived_reported),
            "archived_reported={archived_reported}"
        );
    }

    // 3. Simulated kill/restart recovery preserves committed `runs_archived` in
    //    both `result` and `committed_side_effects`.
    {
        let f = fixture().await;
        let rk = "rk-kill-runs-archived";
        let job_id = format!(
            "management-job-{}",
            &evo_core::hash(
                format!(
                    "{}\0{}\0memory.cleanup.run\0{rk}",
                    f.admin.namespace(),
                    f.admin.actor()
                )
                .as_bytes(),
            )[..24]
        );
        let input_id = format!(
            "management-input-{}",
            &evo_core::hash(
                format!(
                    "{}\0{}\0memory.cleanup.run\0{rk}",
                    f.admin.namespace(),
                    f.admin.actor()
                )
                .as_bytes(),
            )[..24]
        );
        let job = evo_storage::ManagementJobV2 {
            schema_version: evo_storage::MANAGEMENT_JOB_V2_SCHEMA.into(),
            id: job_id.clone(),
            operation: "memory.cleanup.run".into(),
            request_key: rk.into(),
            payload_digest: digest(),
            owner_actor: f.admin.actor().into(),
            owner_role: f.admin.role(),
            state: ManagementJobState::Running,
            step: "claimed".into(),
            private_input_ref: input_id,
            result: Some(evo_storage::ManagementResultV2::Memory(
                evo_storage::ManagementMemoryResultV2::MemoryCleanupPartial {
                    snapshots_deleted: 2,
                    receipts_deleted: 0,
                    postings_deleted: 0,
                    runs_archived: 500,
                    records_archived: 0,
                    export_file: None,
                },
            )),
            error_code: None,
            cancel_requested: false,
            cancel_arrival: None,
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
        {
            let mut session = f.store.session().await.unwrap();
            session
                .put(&f.admin, "job", &job.id, f.admin.actor(), &job)
                .await
                .unwrap();
            session.commit().await.unwrap();
        }
        let fresh = ManagementDispatcher::new(f.store.clone(), vec![f.admin.clone()]).unwrap();
        assert_eq!(fresh.recover_pending().await.unwrap(), 1);
        let done = wait_terminal(&fresh, &f.admin, &job_id).await;
        assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
        assert_eq!(done.error_code.as_deref(), Some("management_worker_exited"));
        let res = serde_json::to_value(done.result.as_ref().unwrap()).unwrap();
        assert_eq!(res["runs_archived"], 500);
        let eff = serde_json::to_value(done.committed_side_effects.as_ref().unwrap()).unwrap();
        assert_eq!(eff[0]["runs_archived"], 500);
    }

    // 4. Backup v3 & restore after archiving + pre-archive backup rejection in a
    //    watermarked namespace.
    {
        let f = fixture().await;
        let root_dir = f.path.parent().unwrap();
        std::fs::set_permissions(root_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&f.path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Establish a non-zero revocation watermark in `ns-a`.
        {
            let mut session = f.store.session().await.unwrap();
            session
                .bump_watermark(&f.admin, &hash(b"seed-watermark"))
                .await
                .unwrap();
            session.commit().await.unwrap();
        }
        seed_old_service_run_direct(&f.path, "run-bkp-arch", f.now_ms / 1000 - 35 * 86_400).await;

        let make_backup = |rk: &str, name: &str| {
            let dispatcher = f.dispatcher.clone();
            let admin = f.admin.clone();
            let rk = rk.to_owned();
            let name = name.to_owned();
            async move {
                let outcome = dispatcher
                    .execute(
                        &admin,
                        "backup.create",
                        json!({
                            "schema_version": "rsia.management.backup_create.v1",
                            "request_key": rk,
                            "relative_name": name,
                        }),
                    )
                    .await
                    .unwrap();
                let ManagementOutcome::Job(view) = outcome else {
                    panic!("expected AsyncJob");
                };
                let done = wait_terminal(&dispatcher, &admin, &view.id).await;
                assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
            }
        };

        let write_empty_delta = |backup_dir: &Path, delta_path: &Path| {
            let manifest_bytes = std::fs::read(backup_dir.join("backup-manifest.json")).unwrap();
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
            std::fs::write(
                delta_path,
                serde_json::to_vec(&json!({
                    "schema_version": "rsia.revoke_delta.v1",
                    "base_manifest_sha256": hash(&manifest_bytes),
                    "namespaces": namespaces,
                }))
                .unwrap(),
            )
            .unwrap();
        };

        // Pre-archive backup.
        make_backup("bkp-pre-arch", "before-archive").await;
        let pre_backup_dir = root_dir.join("backups/before-archive");

        // Archive `run-bkp-arch` via `memory.cleanup.run`.
        let (arch_done, arch_res) = run_cleanup(
            &f,
            json!({
                "request_key": "cleanup-arch-for-backup",
                "bank_id": f.bank_id,
                "receipt_retention_days": 30,
                "run_archive_after_days": 30,
            }),
        )
        .await;
        assert_eq!(arch_done.state, ManagementJobState::Succeeded);
        assert_eq!(arch_res["runs_archived"], 1);

        let restore_script =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/restore_backup.py");

        // Pre-archive backup MUST be rejected against the post-archive live DB.
        let pre_delta = root_dir.join("pre-delta.json");
        write_empty_delta(&pre_backup_dir, &pre_delta);
        let dest_rej = root_dir.join("restored-pre-rej");
        let pre_out = std::process::Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg(&restore_script)
            .args([
                "--backup",
                pre_backup_dir.to_str().unwrap(),
                "--dest",
                dest_rej.to_str().unwrap(),
                "--revoke-delta",
                pre_delta.to_str().unwrap(),
                "--trusted-revocations-db",
                f.path.to_str().unwrap(),
                "--defer-scrub",
            ])
            .output()
            .unwrap();
        assert!(
            !pre_out.status.success(),
            "pre-archive backup must be rejected after service-run archiving in watermarked namespace"
        );
        let pre_stderr = String::from_utf8_lossy(&pre_out.stderr);
        assert!(
            !pre_stderr.contains("invalid revoke delta"),
            "rejection must come from control-plane fact check, not delta format: {pre_stderr}"
        );

        // Fresh post-archive backup (`rsia.backup.v3`) restores cleanly and passes StartupGate.
        make_backup("bkp-post-arch", "after-archive").await;
        let post_backup_dir = root_dir.join("backups/after-archive");
        let post_manifest: Value = serde_json::from_slice(
            &std::fs::read(post_backup_dir.join("backup-manifest.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(post_manifest["schema_version"], "rsia.backup.v3");

        let post_delta = root_dir.join("post-delta.json");
        write_empty_delta(&post_backup_dir, &post_delta);
        let dest_ok = root_dir.join("restored-post-ok");
        let post_out = std::process::Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg(&restore_script)
            .args([
                "--backup",
                post_backup_dir.to_str().unwrap(),
                "--dest",
                dest_ok.to_str().unwrap(),
                "--revoke-delta",
                post_delta.to_str().unwrap(),
                "--trusted-revocations-db",
                f.path.to_str().unwrap(),
                "--defer-scrub",
            ])
            .output()
            .unwrap();
        assert!(
            post_out.status.success(),
            "post-archive restore failed: stdout={} stderr={}",
            String::from_utf8_lossy(&post_out.stdout),
            String::from_utf8_lossy(&post_out.stderr),
        );
        let restored_db = dest_ok.join("rsia.sqlite3");
        {
            let scrub_store = Store::open_for_restore_scrub(&restored_db).await.unwrap();
            evo_storage::memory::scrub::restore_scrub(&scrub_store)
                .await
                .unwrap();
            scrub_store.close().await;
            evo_engine::startup_gate::write_restore_scrub_receipt(&restored_db).unwrap();
        }
        let decision = evo_engine::startup_gate::StartupGate::new(&restored_db, Some(&f.path))
            .evaluate()
            .await
            .unwrap();
        assert_eq!(
            decision.posture(),
            evo_engine::startup_gate::RecoveryPosture::RestoredVerified
        );

        let mut live_conn = raw(&f.path).await;
        let live_body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id='run-bkp-arch'",
        )
        .fetch_one(&mut live_conn)
        .await
        .unwrap();
        let mut rest_conn = raw(&restored_db).await;
        let rest_body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id='run-bkp-arch'",
        )
        .fetch_one(&mut rest_conn)
        .await
        .unwrap();
        assert_eq!(rest_body, live_body);
        let parsed: ServiceRunArchive = serde_json::from_str(&rest_body).unwrap();
        assert_eq!(parsed.id, "run-bkp-arch");
    }
}

/// Shared concurrent `ingest_memory_trace` queue-wait (`write_session`
/// acquisition) and lock-hold (`ingest_memory_trace` + `commit`) latency
/// sampler run while `memory.cleanup.run` archives multi-page service runs
/// (`plan2:A1-17`, `plan2:D-84`).
async fn run_service_run_archive_concurrent_ingest_probe(target_samples: usize, max_waves: usize) {
    let writer_sample_cap = target_samples + 50;
    const LIVE_RUNS: usize = 50;
    const RUNS_PER_WAVE: usize = 5_000;

    let f = fixture().await;
    let host = Context::new("ns-a", "host-1", Role::Host).unwrap();
    {
        let mut session = f.store.session().await.unwrap();
        session
            .configure_memory_bank(
                &f.admin,
                &ConfigureBankRequest {
                    request_key: "enable-ext-p99".into(),
                    bank_id: f.bank_id.clone(),
                    allow_host_scope_promotion: None,
                    extraction_enabled: Some(true),
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let base_ts = f.now_ms / 1000 - 60 * 86_400;
    let live_ts = f.now_ms / 1000 - 2 * 86_400;
    seed_many_old_service_runs(&f.path, "run-live-p99", LIVE_RUNS, live_ts).await;

    let writer_store = f.store.clone();
    let bank_id = f.bank_id.clone();
    let bank_epoch_id = f.bank_epoch_id.clone();
    let archiving_active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let active_samples = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let done_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let wake = std::sync::Arc::new(tokio::sync::Notify::new());

    let active_clone = archiving_active.clone();
    let samples_clone = active_samples.clone();
    let done_clone = done_flag.clone();
    let wake_clone = wake.clone();
    let writer_task = tokio::spawn(async move {
        let mut queue_waits_ms = Vec::with_capacity(writer_sample_cap);
        let mut lock_holds_ms = Vec::with_capacity(writer_sample_cap);
        let mut seq = 0u64;
        while !done_clone.load(std::sync::atomic::Ordering::Acquire) {
            if !active_clone.load(std::sync::atomic::Ordering::Acquire)
                || samples_clone.load(std::sync::atomic::Ordering::Acquire) >= writer_sample_cap
            {
                let notified = wake_clone.notified();
                if (!active_clone.load(std::sync::atomic::Ordering::Acquire)
                    || samples_clone.load(std::sync::atomic::Ordering::Acquire)
                        >= writer_sample_cap)
                    && !done_clone.load(std::sync::atomic::Ordering::Acquire)
                {
                    notified.await;
                }
                continue;
            }
            let live_idx = (seq as usize % LIVE_RUNS) + 1;
            let input = IngestInput {
                bank_id: bank_id.clone(),
                bank_epoch_id: bank_epoch_id.clone(),
                ingest_id: format!("ing-p99-{seq}"),
                run_id: format!("run-live-p99-{live_idx:04}"),
                scope_id: "project".into(),
                role_tag: "coder".into(),
                payload_sha256: format!("{seq:064x}"),
                actor_host: "host-1".into(),
                actor_host_class: "claude".into(),
                echo_spans_json: "[]".into(),
                echo_spans_truncated: false,
                redactions: BTreeMap::new(),
                gap_reasons: Vec::new(),
                candidates: vec![IngestCandidate {
                    signal_sha256: format!("{:064x}", seq + 10_000),
                    narrative_summary: format!("concurrent summary {seq}"),
                    own_details: None,
                }],
                code_round: None,
            };
            let was_active = active_clone.load(std::sync::atomic::Ordering::Acquire);
            let t_queue = std::time::Instant::now();
            let mut session = writer_store.write_session().await.unwrap();
            let queue_wait_ms = t_queue.elapsed().as_secs_f64() * 1000.0;

            let t_hold = std::time::Instant::now();
            let resp = session
                .ingest_memory_trace(
                    ExtractionPermit::test_only_bypass_kill_switch(),
                    &host,
                    &input,
                )
                .await
                .unwrap();
            session.commit().await.unwrap();
            let lock_hold_ms = t_hold.elapsed().as_secs_f64() * 1000.0;

            let still_active = active_clone.load(std::sync::atomic::Ordering::Acquire);
            assert_eq!(resp.status, IngestStatus::Committed);
            if was_active && still_active {
                queue_waits_ms.push(queue_wait_ms);
                lock_holds_ms.push(lock_hold_ms);
                samples_clone.fetch_add(1, std::sync::atomic::Ordering::Release);
            }
            seq += 1;
        }
        (queue_waits_ms, lock_holds_ms)
    });

    let mut waves = 0usize;
    let mut total_archived = 0u64;
    let mut retained_archived = 0u64;
    while waves < max_waves
        && active_samples.load(std::sync::atomic::Ordering::Acquire) < target_samples
    {
        // Drain any in-flight writer session before seeding the next wave directly.
        archiving_active.store(false, std::sync::atomic::Ordering::Release);
        {
            let drain = f.store.write_session().await.unwrap();
            drop(drain);
        }
        if retained_archived + RUNS_PER_WAVE as u64 > 190_000 {
            execute_sql(
                &f.path,
                "BEGIN;
                 DELETE FROM objects WHERE namespace='ns-a' AND kind='artifact' AND id LIKE 'p99-w%';
                 DELETE FROM dependencies WHERE namespace='ns-a' AND src_kind='artifact' AND src_id LIKE 'p99-w%';
                 COMMIT;",
            )
            .await;
            retained_archived = 0;
        }
        let prefix = format!("p99-w{waves:02}");
        seed_many_old_service_runs(&f.path, &prefix, RUNS_PER_WAVE, base_ts).await;

        archiving_active.store(true, std::sync::atomic::Ordering::Release);
        wake.notify_one();
        let accepted = match f
            .dispatcher
            .execute(
                &f.admin,
                "memory.cleanup.run",
                json!({
                    "request_key": format!("cleanup-run-arch-p99-w{waves:02}"),
                    "bank_id": f.bank_id,
                    "receipt_retention_days": 30,
                    "run_archive_after_days": 30,
                }),
            )
            .await
            .unwrap()
        {
            ManagementOutcome::Job(view) => view,
            ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
        };
        let done = wait_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
        archiving_active.store(false, std::sync::atomic::Ordering::Release);

        assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
        let res = serde_json::to_value(done.result.as_ref().unwrap()).unwrap();
        let archived = res["runs_archived"].as_u64().unwrap();
        assert_eq!(archived, RUNS_PER_WAVE as u64);
        total_archived += archived;
        retained_archived += archived;
        waves += 1;
    }

    done_flag.store(true, std::sync::atomic::Ordering::Release);
    wake.notify_one();
    let (mut queue_waits_ms, mut lock_holds_ms) = writer_task.await.unwrap();

    assert!(
        queue_waits_ms.len() >= target_samples,
        "expected at least {target_samples} concurrent ingest_memory_trace samples while archiving, got {}",
        queue_waits_ms.len()
    );
    assert_eq!(queue_waits_ms.len(), lock_holds_ms.len());
    assert!(queue_waits_ms.iter().all(|v| v.is_finite() && *v >= 0.0));
    assert!(lock_holds_ms.iter().all(|v| v.is_finite() && *v >= 0.0));

    let percentiles = |values: &mut Vec<f64>| {
        values.sort_by(|a, b| a.total_cmp(b));
        let n = values.len();
        (
            values[n / 2],
            values[((n - 1) * 95) / 100],
            values[((n - 1) * 99) / 100],
            values[n - 1],
        )
    };
    let n = queue_waits_ms.len();
    let (q50, q95, q99, qmax) = percentiles(&mut queue_waits_ms);
    let (h50, h95, h99, hmax) = percentiles(&mut lock_holds_ms);
    let pages = total_archived / 500;
    println!(
        "SERVICE_RUN_ARCHIVE_CONCURRENT_INGEST_STATS waves={waves} pages={pages} runs_archived={total_archived} samples={n} queue_p50_ms={q50:.2} queue_p95_ms={q95:.2} queue_p99_ms={q99:.2} queue_max_ms={qmax:.2} hold_p50_ms={h50:.2} hold_p95_ms={h95:.2} hold_p99_ms={h99:.2} hold_max_ms={hmax:.2}"
    );
}

/// Fast default CI test verifying that queue-wait and lock-hold latency are
/// recorded separately, equal-length, and finite across at least 100 samples
/// while `memory.cleanup.run` archives multi-page service runs
/// (`plan2:A1-17`, `plan2:D-84`).
#[tokio::test]
async fn service_run_archive_concurrent_ingest_in_lock_p99() {
    run_service_run_archive_concurrent_ingest_probe(100, 40).await;
}

/// Release-build benchmark collecting at least 1,000 concurrent samples for
/// P50/P95/P99/max reporting (`plan2:A1-17`, `plan2:D-84`). Run manually with:
/// `cargo test --release --locked -p evo-engine --test memory_cleanup service_run_archive_concurrent_ingest_in_lock_p99_benchmark -- --exact --ignored --nocapture`
#[tokio::test]
#[ignore = "manual release benchmark (>=1,000 samples); see docs/operations.md"]
async fn service_run_archive_concurrent_ingest_in_lock_p99_benchmark() {
    run_service_run_archive_concurrent_ingest_probe(1_000, 80).await;
}
