//! Integration tests for the memory ingest orchestration pipeline, D-38 deadline
//! boundaries, echo truncation, and diff redaction (`plan2:A1-05`, `plan2:D-38`,
//! `plan2:D-64`, `plan2:AM-42`).
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Role, hash};
use evo_engine::memory_extract::candidates::Extraction;
use evo_engine::memory_extract::prepare::{DiffInput, TraceEvent};
use evo_engine::memory_ingest::{
    HostAttribution, IngestDeadlineConfig, IngestError, execute_ingest_trace_with_permit,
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
