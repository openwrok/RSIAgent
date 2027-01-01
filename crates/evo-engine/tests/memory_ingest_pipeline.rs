//! Integration tests for the memory ingest orchestration pipeline, `plan2:D-38` deadline
//! boundaries, echo truncation, and diff redaction (`plan2:A1-05`, `plan2:D-38`,
//! `plan2:D-64`, `plan2:AM-42`).
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Role, hash};
use evo_engine::memory_extract::candidates::Extraction;
use evo_engine::memory_extract::prepare::{DiffInput, TraceEvent};
use evo_engine::memory_ingest::{
    HostAttribution, IngestDeadlineConfig, IngestError, MAX_CONCURRENT_EXTRACTIONS,
    execute_ingest_trace_with_permit, execute_ingest_trace_with_permit_and_slots,
    parse_ingest_request,
};
use evo_engine::service::HostService;
use evo_storage::Store;
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::ids::session_scope_id;
use evo_storage::memory::ingest::IngestStatus;
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct TestEnv {
    _dir: tempfile::TempDir,
    db_path: PathBuf,
    service: HostService,
    host: Context,
    attribution: HostAttribution,
    bank_id: String,
    bank_epoch_id: String,
}

async fn setup() -> TestEnv {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ingest-pipeline.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let host = Context::new("ns_vec", "reference-host-gateway", Role::Host).unwrap();
    let admin = Context::new("ns_vec", "service-admin", Role::Admin).unwrap();
    let mut session = store.session().await.unwrap();
    let created = session
        .create_memory_bank(
            &admin,
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "bank-create".into(),
                repo_id: "repo-1".into(),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session
        .configure_memory_bank(
            &admin,
            &ConfigureBankRequest {
                request_key: "bank-cfg".into(),
                bank_id: created.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    for (run_id, session_id) in [
        ("run-with-session", Some("00000000000000000000000000000000")),
        ("run-without-session", None),
    ] {
        let mut body = json!({
            "id": run_id,
            "owner": "agent-a",
            "goal": "g",
            "snapshot_id": "snapshot",
            "improver_version": "unavailable",
            "capabilities": [],
            "status": "prepared",
            "source": "trusted_host_snapshot",
            "created_at": 1,
            "host_class": "claude-code",
            "ingress": "http"
        });
        if let Some(sid) = session_id {
            body["session_id"] = json!(sid);
        }
        session
            .put(&admin, "artifact", run_id, "agent-a", &body)
            .await
            .unwrap();
        session
            .put_edge(&admin, "artifact", run_id, "artifact", "snapshot")
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
    let service = HostService::new(store, host.clone()).unwrap();
    TestEnv {
        _dir: dir,
        db_path,
        service,
        host,
        attribution: HostAttribution {
            actor_host: "claude-code-host".into(),
            actor_host_class: "claude-code".into(),
        },
        bank_id: created.bank_id,
        bank_epoch_id: created.bank_epoch_id,
    }
}

fn sample_payload(env: &TestEnv, ingest_id: &str, run_id: &str, scope_id: &str) -> Value {
    json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": env.bank_id,
        "bank_epoch_id": env.bank_epoch_id,
        "ingest_id": ingest_id,
        "run_id": run_id,
        "scope_id": scope_id,
        "role_tag": "main",
        "trace_events": [
            {
                "event_index": 0,
                "kind": "tool_call",
                "role": "assistant",
                "tool_class": "exec",
                "call_id": "call-1",
                "command": "cargo test -p demo",
                "path": null,
                "outcome": null,
                "exit_code": null,
                "content": null
            },
            {
                "event_index": 1,
                "kind": "tool_result",
                "role": null,
                "tool_class": "exec",
                "call_id": "call-1",
                "command": null,
                "path": null,
                "outcome": "ok",
                "exit_code": 0,
                "content": "test result: ok. 4 passed; 0 failed"
            }
        ],
        "workspace_diff_attachment": null
    })
}

async fn count_rows(db_path: &Path, table: &str) -> i64 {
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
        .fetch_one(&mut conn)
        .await
        .unwrap()
}

fn prepare_only_extractor(
    events: &[TraceEvent],
    diff: Option<DiffInput<'_>>,
) -> evo_core::Result<Extraction> {
    let prepared = evo_engine::memory_extract::prepare::prepare(events, diff)?;
    let gap_reasons = prepared.gap_reasons.clone();
    Ok(Extraction {
        candidates: Vec::new(),
        gap_reasons,
        prepared,
    })
}

#[tokio::test]
async fn session_scope_resolves_from_run_and_rejects_missing_session_id() {
    let env = setup().await;
    let missing_sid = sample_payload(&env, "ing-no-sid", "run-without-session", "@session");
    let parsed = parse_ingest_request(&missing_sid).unwrap();
    let err = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parsed,
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        prepare_only_extractor,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        IngestError::Refused(ref r) if r.code == "session_scope_unavailable"
    ));
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
    assert_eq!(count_rows(&env.db_path, "memory_records").await, 0);

    let with_sid = sample_payload(&env, "ing-with-sid", "run-with-session", "@session");
    let parsed = parse_ingest_request(&with_sid).unwrap();
    let resp = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parsed,
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        prepare_only_extractor,
    )
    .await
    .unwrap();
    assert_eq!(resp.status, IngestStatus::NoCandidates);
    let expected_scope =
        session_scope_id("ns_vec", "agent-a", "00000000000000000000000000000000").unwrap();
    assert_eq!(expected_scope, "sess:e3889dd150b1af1be523f48386a6aff5");
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", env.db_path.display()))
        .await
        .unwrap();
    let stored_scope: String =
        sqlx::query_scalar("SELECT scope_id FROM memory_ingests WHERE ingest_id = 'ing-with-sid'")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(stored_scope, expected_scope);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
}

#[tokio::test]
async fn d38_deadline_budget_covers_timeout_and_replay_boundaries() {
    let env = setup().await;
    let short = IngestDeadlineConfig {
        hard_deadline: Duration::from_millis(240),
        extract_timeout: Duration::from_millis(40),
        write_timeout: Duration::from_millis(60),
    };

    // 1. Off-lock extraction exceeds extract_timeout while below hard_deadline -> 503, zero writes.
    let p1 = parse_ingest_request(&sample_payload(
        &env,
        "ing-d38-extract",
        "run-with-session",
        "proj:demo",
    ))
    .unwrap();
    let err1 = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        p1,
        Instant::now(),
        short,
        |events, diff| {
            std::thread::sleep(Duration::from_millis(90));
            prepare_only_extractor(events, diff)
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err1, IngestError::BudgetExceeded));
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
    assert_eq!(count_rows(&env.db_path, "memory_records").await, 0);

    // 2. Remaining write budget == 0 at write-phase entry -> 503, zero writes.
    let p2 = parse_ingest_request(&sample_payload(
        &env,
        "ing-d38-prewrite",
        "run-with-session",
        "proj:demo",
    ))
    .unwrap();
    let err2 = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        p2,
        Instant::now(),
        IngestDeadlineConfig {
            hard_deadline: Duration::from_millis(500),
            extract_timeout: Duration::from_millis(200),
            write_timeout: Duration::ZERO,
        },
        prepare_only_extractor,
    )
    .await
    .unwrap_err();
    assert!(matches!(err2, IngestError::BudgetExceeded));
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
    assert_eq!(count_rows(&env.db_path, "memory_records").await, 0);

    // 3. Committed row replays through preflight: stale epoch fails first with epoch_mismatch,
    //    matching epoch returns original 200 (replayed=true) with zero duplicates.
    let raw4 = sample_payload(
        &env,
        "ing-d38-committed",
        "run-with-session",
        "proj:committed",
    );
    let committed = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parse_ingest_request(&raw4).unwrap(),
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        prepare_only_extractor,
    )
    .await
    .unwrap();
    assert_eq!(committed.status, IngestStatus::NoCandidates);
    assert!(!committed.replayed);
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 1);

    let mut stale4 = raw4.clone();
    stale4["bank_epoch_id"] = json!("bep_stale");
    let stale_err = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parse_ingest_request(&stale4).unwrap(),
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        prepare_only_extractor,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        stale_err,
        IngestError::Refused(ref r) if r.code == "epoch_mismatch"
    ));

    let replay4 = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parse_ingest_request(&raw4).unwrap(),
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        prepare_only_extractor,
    )
    .await
    .unwrap();
    assert_eq!(replay4.status, IngestStatus::NoCandidates);
    assert!(replay4.replayed);
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 1);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
}

#[tokio::test]
async fn echo_truncation_diff_redaction_and_write_lock_503_hold_in_pipeline() {
    let env = setup().await;

    // 1. Echo spans over 16,384 B truncate deterministically and diff secret is redacted.
    let inner = "\nrecalled memory fact\n";
    let digest = hash(inner.as_bytes());
    let wrapper = format!(
        "<rsia_memory_context watermark=\"rsia-derived:{digest}\">{inner}</rsia_memory_context>"
    );
    let mut big_content = String::new();
    for _ in 0..160 {
        big_content.push_str(&wrapper);
    }
    big_content.push_str("test result: ok. 5 passed; 0 failed");
    let secret_token = "ghp_1234567890abcdef1234567890abcdef1234";
    let raw_diff = format!(
        "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n fn ok() {{}}\n+// token={secret_token}\n+fn added() {{}}\n"
    );
    let orig_patch_sha = hash(raw_diff.as_bytes());
    let req = json!({
        "schema_version": "rsia.memory_ingest.v1",
        "bank_id": env.bank_id,
        "bank_epoch_id": env.bank_epoch_id,
        "ingest_id": "ing-echo-diff",
        "run_id": "run-with-session",
        "scope_id": "proj:echo",
        "role_tag": "main",
        "trace_events": [
            {
                "event_index": 0,
                "kind": "tool_call",
                "role": "assistant",
                "tool_class": "exec",
                "call_id": "c1",
                "command": "cargo test -p demo",
                "path": null,
                "outcome": null,
                "exit_code": null,
                "content": null
            },
            {
                "event_index": 1,
                "kind": "tool_result",
                "role": null,
                "tool_class": "exec",
                "call_id": "c1",
                "command": null,
                "path": null,
                "outcome": "ok",
                "exit_code": 0,
                "content": big_content
            }
        ],
        "workspace_diff_attachment": {
            "step_key": "step-1",
            "turn": 0,
            "pre_tree_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "post_tree_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "worktree_side": "none",
            "worktree_state_sha256": null,
            "diff": raw_diff,
            "patch_sha256": orig_patch_sha,
            "exact_replayable": true,
            "gap_reasons": []
        }
    });
    let resp = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parse_ingest_request(&req).unwrap(),
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        prepare_only_extractor,
    )
    .await
    .unwrap();
    assert!(resp.echo_spans_truncated);
    assert!(resp.thread_id.is_some());
    assert_eq!(resp.round_seq, Some(1));
    assert!(resp.redactions.values().any(|&v| v >= 1));

    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", env.db_path.display()))
        .await
        .unwrap();
    let (exact_replayable, orig_sha, red_sha, patch_blob): (i64, String, Option<String>, Vec<u8>) =
        sqlx::query_as(
            "SELECT exact_replayable, original_patch_sha256, redacted_patch_sha256, patch_blob FROM code_rounds LIMIT 1",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(exact_replayable, 0);
    assert_eq!(orig_sha, orig_patch_sha);
    assert_eq!(red_sha.as_deref(), Some(hash(&patch_blob).as_str()));
    let patch_text = String::from_utf8(patch_blob).unwrap();
    assert!(!patch_text.contains(secret_token));
    assert!(patch_text.contains("[REDACTED:"));

    // 2. Real SQLite BEGIN IMMEDIATE write lock triggers 503 BudgetExceeded with zero writes,
    //    and replaying once lock releases commits cleanly.
    let lock_req = sample_payload(&env, "ing-write-lock", "run-with-session", "proj:lock");
    let mut blocker = SqliteConnection::connect(&format!("sqlite://{}", env.db_path.display()))
        .await
        .unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut blocker)
        .await
        .unwrap();
    let lock_err = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parse_ingest_request(&lock_req).unwrap(),
        Instant::now(),
        IngestDeadlineConfig {
            hard_deadline: Duration::from_millis(300),
            extract_timeout: Duration::from_millis(100),
            write_timeout: Duration::from_millis(200),
        },
        prepare_only_extractor,
    )
    .await
    .unwrap_err();
    assert!(matches!(lock_err, IngestError::BudgetExceeded));
    sqlx::query("ROLLBACK").execute(&mut blocker).await.unwrap();
    drop(blocker);
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 1);

    let after_unlock = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parse_ingest_request(&lock_req).unwrap(),
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        prepare_only_extractor,
    )
    .await
    .unwrap();
    assert!(!after_unlock.replayed);
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 2);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
}

#[tokio::test]
async fn extraction_concurrency_cap_bounds_timed_out_spawn_blocking_threads() {
    use std::sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };

    assert_eq!(MAX_CONCURRENT_EXTRACTIONS, 8);
    let env = setup().await;
    let slots = Arc::new(tokio::sync::Semaphore::new(2));
    struct ReleaseGuard(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for ReleaseGuard {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.0;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
    }
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let _release_on_unwind = ReleaseGuard(Arc::clone(&gate));
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (exited_tx, exited_rx) = mpsc::channel::<()>();

    let short = IngestDeadlineConfig {
        hard_deadline: Duration::from_millis(250),
        extract_timeout: Duration::from_millis(40),
        write_timeout: Duration::from_millis(100),
    };

    // 1. Two blocking extractions time out at the caller while their blocking threads
    //    keep running and hold both concurrency slots.
    let spawn_blocking_call = |ingest_id: &str| {
        let store = env.service.store().clone();
        let host = env.host.clone();
        let attr = env.attribution.clone();
        let req = parse_ingest_request(&sample_payload(
            &env,
            ingest_id,
            "run-with-session",
            "proj:cap",
        ))
        .unwrap();
        let slots = Arc::clone(&slots);
        let gate = Arc::clone(&gate);
        let entered_tx = entered_tx.clone();
        let exited_tx = exited_tx.clone();
        tokio::spawn(async move {
            execute_ingest_trace_with_permit_and_slots(
                ExtractionPermit::test_only_bypass_kill_switch(),
                &store,
                &host,
                &attr,
                req,
                Instant::now(),
                short,
                &slots,
                move |events, diff| {
                    let _ = entered_tx.send(());
                    let (lock, cvar) = &*gate;
                    let mut released = lock.lock().unwrap();
                    while !*released {
                        released = cvar.wait(released).unwrap();
                    }
                    drop(released);
                    let res = prepare_only_extractor(events, diff);
                    let _ = exited_tx.send(());
                    res
                },
            )
            .await
        })
    };

    let h1 = spawn_blocking_call("ing-slot-1");
    let h2 = spawn_blocking_call("ing-slot-2");

    let e1 = h1.await.unwrap().unwrap_err();
    let e2 = h2.await.unwrap().unwrap_err();
    assert!(matches!(e1, IngestError::BudgetExceeded));
    assert!(matches!(e2, IngestError::BudgetExceeded));
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(slots.available_permits(), 0);

    // 2. A 3rd request arriving while the 2 timed-out blocking threads still run fails
    //    closed immediately with BudgetExceeded without spawning or invoking extractor.
    let called_3 = Arc::new(AtomicBool::new(false));
    let called_3_clone = Arc::clone(&called_3);
    let p3 = parse_ingest_request(&sample_payload(
        &env,
        "ing-slot-3",
        "run-with-session",
        "proj:cap",
    ))
    .unwrap();
    let err3 = execute_ingest_trace_with_permit_and_slots(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        p3,
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        &slots,
        move |events, diff| {
            called_3_clone.store(true, Ordering::SeqCst);
            prepare_only_extractor(events, diff)
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err3, IngestError::BudgetExceeded));
    assert!(
        !called_3.load(Ordering::SeqCst),
        "extractor must not run when all concurrency slots are occupied"
    );
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);

    // 3. Once the timed-out blocking threads finish and drop their owned permits,
    //    new requests succeed normally.
    {
        let (lock, cvar) = &*gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    exited_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    exited_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    for _ in 0..50 {
        if slots.available_permits() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(slots.available_permits(), 2);

    let p4 = parse_ingest_request(&sample_payload(
        &env,
        "ing-slot-4",
        "run-with-session",
        "proj:cap",
    ))
    .unwrap();
    let resp4 = execute_ingest_trace_with_permit_and_slots(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        p4,
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        &slots,
        prepare_only_extractor,
    )
    .await
    .unwrap();
    assert_eq!(resp4.status, IngestStatus::NoCandidates);
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 1);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
}

#[tokio::test]
async fn zero_remaining_write_budget_returns_budget_exceeded_without_polling_write_session() {
    let env = setup().await;
    let req = parse_ingest_request(&sample_payload(
        &env,
        "ing-zero-write-budget",
        "run-with-session",
        "proj:zero-write",
    ))
    .unwrap();
    let store_for_close = env.service.store().clone();
    let err = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        req,
        Instant::now(),
        IngestDeadlineConfig {
            hard_deadline: Duration::from_secs(5),
            extract_timeout: Duration::from_millis(500),
            write_timeout: Duration::ZERO,
        },
        move |events, diff| {
            // Close the pool after preflight succeeds and before the write phase starts:
            // if the pre-write budget check is bypassed and `write_session()` is polled
            // inside `timeout(Duration::ZERO, ...)`, sqlx returns `PoolClosed` (`Store(Internal)`)
            // synchronously on the first poll instead of `BudgetExceeded`.
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(store_for_close.close());
            prepare_only_extractor(events, diff)
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, IngestError::BudgetExceeded),
        "expected BudgetExceeded before polling write_session, got {err:?}"
    );
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 0);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
}

#[tokio::test]
async fn post_commit_timeout_returns_503_and_same_key_replay_returns_200_replayed_true() {
    let env = setup().await;
    let diff = "diff --git a/src/lib.rs b/src/lib.rs\n\
                --- a/src/lib.rs\n\
                +++ b/src/lib.rs\n\
                @@ -1 +1 @@\n\
                -pub fn v() -> u32 { 1 }\n\
                +pub fn v() -> u32 { 2 }\n";
    let mut payload = sample_payload(
        &env,
        "ing-post-commit-timeout",
        "run-with-session",
        "@session",
    );
    payload["workspace_diff_attachment"] = json!({
        "step_key": "step-post-commit-1",
        "turn": 1,
        "pre_tree_sha": "1".repeat(40),
        "post_tree_sha": "2".repeat(40),
        "worktree_side": "none",
        "worktree_state_sha256": null,
        "diff": diff,
        "patch_sha256": evo_core::hash(diff.as_bytes()),
        "exact_replayable": true,
        "gap_reasons": []
    });
    let parsed = parse_ingest_request(&payload).unwrap();

    // 1. Arm the deterministic post-COMMIT notification seam: SQLite COMMIT
    //    finishes on disk first (no wall-clock race on slow hosts), notifies
    //    this test, and only then fires the write-stage timeout -> 503
    //    BudgetExceeded while the committed rows persist (plan2:A1-05, plan2:D-38).
    let mut timeout_handle = env.service.store().arm_post_commit_timeout().unwrap();
    let generous_budget = IngestDeadlineConfig {
        hard_deadline: Duration::from_secs(30),
        extract_timeout: Duration::from_secs(30),
        write_timeout: Duration::from_secs(30),
    };
    let (ingest_res, ()) = tokio::join!(
        execute_ingest_trace_with_permit(
            ExtractionPermit::test_only_bypass_kill_switch(),
            env.service.store(),
            &env.host,
            &env.attribution,
            parsed.clone(),
            Instant::now(),
            generous_budget,
            prepare_only_extractor,
        ),
        async {
            timeout_handle.wait_committed().await;
            timeout_handle.trigger_write_timeout();
        }
    );
    let err = ingest_res.unwrap_err();
    assert!(
        matches!(err, IngestError::BudgetExceeded),
        "expected BudgetExceeded on post-COMMIT timeout, got {err:?}"
    );
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 1);
    assert_eq!(count_rows(&env.db_path, "code_threads").await, 1);
    assert_eq!(count_rows(&env.db_path, "code_rounds").await, 1);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);

    // 2. Same-key, same-payload replay once returns 200 with replayed=true and
    //    zero duplicate rows across every table.
    let replayed = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parsed.clone(),
        Instant::now(),
        IngestDeadlineConfig::PRODUCTION,
        prepare_only_extractor,
    )
    .await
    .unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.ingest_id, "ing-post-commit-timeout");
    assert_eq!(replayed.bank_epoch_id, env.bank_epoch_id);
    assert!(replayed.thread_id.is_some());
    assert_eq!(replayed.round_seq, Some(1));

    // Production HostService::ingest_trace also serves the committed replay
    // through preflight with replayed=true.
    let replayed_prod = env
        .service
        .ingest_trace(&env.host, &env.attribution, parsed, Instant::now())
        .await
        .unwrap();
    assert_eq!(replayed_prod, replayed);
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 1);
    assert_eq!(count_rows(&env.db_path, "memory_records").await, 0);
    assert_eq!(count_rows(&env.db_path, "memory_diff_events").await, 0);
    assert_eq!(count_rows(&env.db_path, "code_threads").await, 1);
    assert_eq!(count_rows(&env.db_path, "code_rounds").await, 1);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);

    // 3. Same key with a different payload is refused with 409
    //    `ingest_payload_mismatch`, zero writes.
    let mut mutated = payload.clone();
    mutated["trace_events"][1]["content"] = json!("test result: ok. 99 passed; 0 failed");
    let mismatch = env
        .service
        .ingest_trace(
            &env.host,
            &env.attribution,
            parse_ingest_request(&mutated).unwrap(),
            Instant::now(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        mismatch,
        IngestError::Refused(ref r) if r.code == "ingest_payload_mismatch"
    ));
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 1);
    assert_eq!(count_rows(&env.db_path, "code_threads").await, 1);
    assert_eq!(count_rows(&env.db_path, "code_rounds").await, 1);

    // 4. Repeat deterministically under IngestDeadlineConfig::PRODUCTION so
    //    the production deadline values are also exercised without racing.
    let mut prod_payload = sample_payload(
        &env,
        "ing-post-commit-prod-timeout",
        "run-with-session",
        "@session",
    );
    prod_payload["workspace_diff_attachment"] = json!({
        "step_key": "step-post-commit-prod",
        "turn": 1,
        "pre_tree_sha": "3".repeat(40),
        "post_tree_sha": "4".repeat(40),
        "worktree_side": "none",
        "worktree_state_sha256": null,
        "diff": diff,
        "patch_sha256": evo_core::hash(diff.as_bytes()),
        "exact_replayable": true,
        "gap_reasons": []
    });
    let prod_parsed = parse_ingest_request(&prod_payload).unwrap();
    let mut prod_handle = env.service.store().arm_post_commit_timeout().unwrap();
    let (prod_res, ()) = tokio::join!(
        execute_ingest_trace_with_permit(
            ExtractionPermit::test_only_bypass_kill_switch(),
            env.service.store(),
            &env.host,
            &env.attribution,
            prod_parsed.clone(),
            Instant::now(),
            IngestDeadlineConfig::PRODUCTION,
            prepare_only_extractor,
        ),
        async {
            prod_handle.wait_committed().await;
            prod_handle.trigger_write_timeout();
        }
    );
    let prod_err = prod_res.unwrap_err();
    assert!(matches!(prod_err, IngestError::BudgetExceeded));
    let prod_replayed = env
        .service
        .ingest_trace(&env.host, &env.attribution, prod_parsed, Instant::now())
        .await
        .unwrap();
    assert!(prod_replayed.replayed);
    assert_eq!(prod_replayed.ingest_id, "ing-post-commit-prod-timeout");
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 2);
    assert_eq!(count_rows(&env.db_path, "code_threads").await, 2);
    assert_eq!(count_rows(&env.db_path, "code_rounds").await, 2);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);

    // 5. Once `Session::commit` returns inside `memory_ingest.rs`, an in-call
    //    test-seam delay that crosses the hard deadline must still return 200
    //    (plan2:D-38). Mutating `memory_ingest.rs` to re-check `deadline` after
    //    `commit` returns and return 503 fails this assertion.
    let fresh_payload = sample_payload(&env, "ing-post-return-ok", "run-with-session", "@session");
    let post_return_budget = IngestDeadlineConfig::PRODUCTION;
    env.service
        .store()
        .arm_after_commit_return_delay(post_return_budget.hard_deadline + Duration::from_millis(80))
        .unwrap();
    let t0 = Instant::now();
    let fresh_resp = execute_ingest_trace_with_permit(
        ExtractionPermit::test_only_bypass_kill_switch(),
        env.service.store(),
        &env.host,
        &env.attribution,
        parse_ingest_request(&fresh_payload).unwrap(),
        t0,
        post_return_budget,
        prepare_only_extractor,
    )
    .await
    .expect("delay after commit returns must still yield 200 even after crossing hard_deadline");
    assert!(
        t0.elapsed() > post_return_budget.hard_deadline,
        "post-commit-return seam must have crossed hard_deadline ({:?} <= {:?})",
        t0.elapsed(),
        post_return_budget.hard_deadline
    );
    assert!(!fresh_resp.replayed);
    assert_eq!(count_rows(&env.db_path, "memory_ingests").await, 3);
    assert_eq!(count_rows(&env.db_path, "root_budget_calls").await, 0);
}
