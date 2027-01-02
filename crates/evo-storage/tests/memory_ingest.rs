//! The write transaction of one trace ingest (plan2:D-63, plan2:D-64,
//! plan2:A1-05, plan2:A1-13, plan2:RV-66).
use evo_core::capacity::{
    CapacityLimits, MAX_CODE_ROUND_PATCH_BYTES, MAX_CODE_ROUNDS, MAX_CODE_THREADS,
};
use evo_core::clock::Clock;
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Role, hash};
use evo_storage::Store;
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ids::{content_sha256, extracted_record_id, lineage_id, thread_id};
use evo_storage::memory::ingest::{
    CodeRoundInput, IngestCandidate, IngestInput, IngestPreflight, IngestPreflightRequest,
    IngestResponse, IngestStatus,
};
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    bank: String,
    epoch: String,
}

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

fn host(namespace: &str) -> Context {
    Context::new(namespace, "host-1", Role::Host).unwrap()
}

async fn fixture_with(limits: CapacityLimits) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open_with_seams(&path, Clock::injected(std::time::SystemTime::now), limits)
        .await
        .unwrap();
    let mut session = store.session().await.unwrap();
    let request = CreateBankRequest {
        request_key: "create".into(),
        repo_id: "repo".into(),
        bank_label: "main".into(),
        data_use: DataUse::Development,
    };
    let created = session
        .create_memory_bank(&admin("n"), InstanceKind::PersistentDev, &request)
        .await
        .unwrap();
    session.commit().await.unwrap();
    let f = Fixture {
        _dir: dir,
        path,
        store,
        bank: created.bank_id,
        epoch: created.bank_epoch_id,
    };
    extraction(&f, "on", true).await;
    run(&f, "run1", Some("claude"), Some("http")).await;
    f
}

async fn fixture() -> Fixture {
    fixture_with(CapacityLimits::default()).await
}

async fn extraction(f: &Fixture, key: &str, enabled: bool) {
    let mut session = f.store.session().await.unwrap();
    let request = ConfigureBankRequest {
        request_key: key.into(),
        bank_id: f.bank.clone(),
        allow_host_scope_promotion: None,
        extraction_enabled: Some(enabled),
    };
    session
        .configure_memory_bank(&admin("n"), &request)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

fn service_run_body(id: &str, host_class: Option<&str>, ingress: Option<&str>) -> Value {
    let mut body = json!({
        "id": id,
        "owner": "host-1",
        "goal": "work",
        "snapshot_id": "snap-shared",
        "improver_version": "0.2.0",
        "capabilities": ["fs_read"],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": 1,
    });
    if let Some(host_class) = host_class {
        body["host_class"] = json!(host_class);
    }
    if let Some(ingress) = ingress {
        body["ingress"] = json!(ingress);
    }
    body
}

async fn run(f: &Fixture, id: &str, host_class: Option<&str>, ingress: Option<&str>) {
    let mut session = f.store.session().await.unwrap();
    let body = service_run_body(id, host_class, ingress);
    session
        .put(&admin("n"), "artifact", id, "admin", &body)
        .await
        .unwrap();
    session
        .put_edge(&admin("n"), "artifact", id, "artifact", "snap-shared")
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// Edges from each node to the next; the first is an artifact run.
async fn chain(f: &Fixture, ids: &[&str]) {
    let mut session = f.store.session().await.unwrap();
    for pair in ids.windows(2) {
        session
            .put_edge(&admin("n"), "artifact", pair[0], "artifact", pair[1])
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
}

fn signal(n: u32) -> String {
    format!("{n:064x}")
}

fn candidate(n: u32, summary: &str) -> IngestCandidate {
    IngestCandidate {
        signal_sha256: signal(n),
        narrative_summary: summary.into(),
        own_details: None,
    }
}

fn input(f: &Fixture, ingest_id: &str, candidates: Vec<IngestCandidate>) -> IngestInput {
    IngestInput {
        bank_id: f.bank.clone(),
        bank_epoch_id: f.epoch.clone(),
        ingest_id: ingest_id.into(),
        run_id: "run1".into(),
        scope_id: "project".into(),
        role_tag: "coder".into(),
        payload_sha256: "a".repeat(64),
        actor_host: "host-1".into(),
        actor_host_class: "claude".into(),
        echo_spans_json: "[]".into(),
        echo_spans_truncated: false,
        redactions: BTreeMap::new(),
        gap_reasons: Vec::new(),
        candidates,
        code_round: None,
    }
}

async fn ingest_as(
    f: &Fixture,
    who: &Context,
    input: &IngestInput,
) -> Result<IngestResponse, MemoryError> {
    let mut session = f.store.session().await.unwrap();
    let out = session
        .ingest_memory_trace(ExtractionPermit::test_only_bypass_kill_switch(), who, input)
        .await;
    // Commits after a refusal too: the call itself must leave nothing behind.
    session.commit().await.unwrap();
    out
}

async fn ingest(f: &Fixture, input: &IngestInput) -> IngestResponse {
    ingest_as(f, &host("n"), input).await.unwrap()
}

async fn raw(f: &Fixture) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", f.path.display()))
        .await
        .unwrap()
}

async fn execute(f: &Fixture, sql: &str) {
    let mut conn = raw(f).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(&mut conn)
        .await
        .unwrap();
}

/// The first column of every row, as text.
async fn texts(f: &Fixture, sql: &str) -> Vec<String> {
    let mut conn = raw(f).await;
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_all(&mut conn)
        .await
        .unwrap()
}

/// Every table's row count, the banks and the records that can change in place.
async fn state(f: &Fixture) -> Vec<String> {
    let tables = texts(
        f,
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
    )
    .await;
    let mut out = Vec::new();
    for table in tables {
        let sql = format!("SELECT '{table}:' || COUNT(*) FROM \"{table}\"");
        out.extend(texts(f, &sql).await);
    }
    out.extend(
        texts(
            f,
            "SELECT json_array(bank_id,current_seq,record_count,active_count,session_active_count,
             state,extraction_enabled,updated_at_ms) FROM memory_banks ORDER BY bank_id",
        )
        .await,
    );
    out.extend(
        texts(
            f,
            "SELECT json_array(record_id,state,ended_seq,origin) FROM memory_records ORDER BY record_id",
        )
        .await,
    );
    out
}

async fn refused(f: &Fixture, input: &IngestInput, code: &str) -> Option<Value> {
    let before = state(f).await;
    let error = ingest_as(f, &host("n"), input).await.unwrap_err();
    assert_eq!(state(f).await, before, "{code} must write nothing");
    match error {
        MemoryError::Refused(refusal) => {
            assert_eq!(refusal.code, code);
            refusal.details
        }
        MemoryError::Store(error) => panic!("expected {code}, got {error}"),
    }
}

async fn store_error(f: &Fixture, who: &Context, input: &IngestInput) -> Error {
    let before = state(f).await;
    let error = ingest_as(f, who, input).await.unwrap_err();
    assert_eq!(state(f).await, before);
    match error {
        MemoryError::Store(error) => error,
        MemoryError::Refused(refusal) => panic!("unexpected refusal {}", refusal.code),
    }
}

fn over(details: Option<Value>, name: &str, used: u64, limit: u64, delta: u64) {
    assert_eq!(
        details,
        Some(json!({"limit_name": name, "used": used, "limit": limit, "delta": delta}))
    );
}

/// The three counter columns, and one event per sequence number, match the rows.
async fn counters_match(f: &Fixture) {
    let stored = texts(
        f,
        "SELECT json_array(current_seq,record_count,active_count,session_active_count) FROM memory_banks",
    )
    .await;
    let counted = texts(
        f,
        "SELECT json_array(
           (SELECT COUNT(*) FROM memory_diff_events),
           (SELECT COUNT(*) FROM memory_records),
           (SELECT COUNT(*) FROM memory_records WHERE state='active'),
           (SELECT COUNT(*) FROM memory_records WHERE state='active' AND scope_id LIKE 'sess:%'))",
    )
    .await;
    assert_eq!(stored, counted);
}

#[tokio::test]
async fn a_first_ingest_writes_records_events_edges_postings_and_its_row() {
    let f = fixture().await;
    let mut first = input(&f, "i1", vec![candidate(1, "cargo test passes")]);
    first.candidates[0].own_details = Some("exit 0".into());
    first.gap_reasons = vec!["echo_residual:3".into()];
    first.redactions = BTreeMap::from([("token".into(), 2)]);
    let response = ingest(&f, &first).await;

    let record = &response.records[0];
    let id = extracted_record_id(&f.bank, &f.epoch, "i1", &signal(1)).unwrap();
    assert_eq!(record.record_id, id);
    assert_eq!(
        record.lineage_id,
        lineage_id(&f.bank, "project", &signal(1)).unwrap()
    );
    assert_eq!(
        record.content_sha256,
        content_sha256(Some("cargo test passes"), Some("exit 0"), None).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&response).unwrap(),
        json!({"status": "committed", "ingest_id": "i1", "bank_epoch_id": f.epoch,
            "commit_seq_range": [1, 1], "thread_id": null, "round_seq": null,
            "records": [{"record_id": id, "lineage_id": record.lineage_id,
                "scope_id": "project", "state": "active", "supersedes": null,
                "content_sha256": record.content_sha256}],
            "redactions": {"token": 2}, "echo_spans_truncated": false,
            "gap_reasons": ["echo_residual:3"], "replayed": false})
    );
    assert_eq!(
        texts(&f, "SELECT json_array(op,record_id,actor,payload_sha256,commit_seq) FROM memory_diff_events").await,
        [json!(["add", id, "host-1", "a".repeat(64), 1]).to_string()]
    );
    assert_eq!(
        texts(
            &f,
            "SELECT json_array(namespace,src_kind,src_id,dst_kind,dst_id) FROM dependencies WHERE src_kind='memory_record'"
        )
        .await,
        [json!(["n", "memory_record", id, "artifact", "run1"]).to_string()]
    );
    assert_eq!(
        texts(&f, "SELECT json_array(token,term_freq,doc_len,tokenizer_version) FROM memory_token_postings ORDER BY token").await,
        ["0", "cargo", "exit", "passes", "test"]
            .map(|t| json!([t, 1, 5, "memory_tokens_v1"]).to_string())
    );
    assert_eq!(
        texts(&f, "SELECT json_array(actor_host,actor_host_class,source_ingress,run_id,scope_id,role_tag,status,json(candidate_ids_json)) FROM memory_ingests").await,
        [json!(["host-1", "claude", "http", "run1", "project", "coder", "committed", [id]]).to_string()]
    );
    assert_eq!(
        texts(&f, "SELECT CAST(COUNT(*) AS TEXT) FROM audit WHERE json_extract(payload,'$.operation')='memory.ingest_trace'").await,
        ["1"]
    );
    counters_match(&f).await;
}

#[tokio::test]
async fn an_absent_ingress_stays_null_and_no_candidates_still_writes_the_row() {
    let f = fixture().await;
    run(&f, "quiet", Some("claude"), None).await;
    let mut empty = input(&f, "i1", Vec::new());
    empty.run_id = "quiet".into();
    let response = ingest(&f, &empty).await;
    assert_eq!(response.status, IngestStatus::NoCandidates);
    assert_eq!(response.commit_seq_range, None);
    assert!(response.records.is_empty());
    assert_eq!(
        texts(
            &f,
            "SELECT json_array(source_ingress,status) FROM memory_ingests"
        )
        .await,
        [json!([null, "no_candidates"]).to_string()]
    );
    counters_match(&f).await;
}

#[tokio::test]
async fn a_new_version_supersedes_the_old_one_and_an_identical_body_writes_nothing() {
    let f = fixture().await;
    let old = ingest(&f, &input(&f, "i1", vec![candidate(1, "first fact")])).await;
    let new = ingest(&f, &input(&f, "i2", vec![candidate(1, "second fact")])).await;
    let (old_id, new_id) = (&old.records[0].record_id, &new.records[0].record_id);
    assert_eq!(new.records[0].supersedes.as_ref(), Some(old_id));
    assert_eq!(new.records[0].lineage_id, old.records[0].lineage_id);
    assert_eq!(new.commit_seq_range, Some([2, 2]));
    assert_eq!(
        new.records[0].content_sha256,
        content_sha256(Some("second fact"), None, Some("previous: first fact")).unwrap()
    );
    assert_eq!(
        texts(&f, "SELECT json_array(record_id,state,ended_seq,parent_record_id,inherited_details_block) FROM memory_records ORDER BY commit_seq").await,
        [
            json!([old_id, "superseded", 2, null, null]).to_string(),
            json!([new_id, "active", null, old_id, "previous: first fact"]).to_string(),
        ]
    );
    assert_eq!(
        texts(&f, "SELECT op FROM memory_diff_events ORDER BY commit_seq").await,
        ["add", "update"]
    );
    assert_eq!(
        texts(
            &f,
            "SELECT dst_id FROM dependencies WHERE dst_kind='memory_record'"
        )
        .await,
        [old_id.as_str()]
    );
    // The inherited text is indexed with the new record.
    let found = format!(
        "SELECT token FROM memory_token_postings WHERE record_id='{new_id}' ORDER BY token"
    );
    assert_eq!(
        texts(&f, &found).await,
        ["fact", "first", "previous", "second"]
    );

    let same = ingest(&f, &input(&f, "i3", vec![candidate(1, "second fact")])).await;
    assert_eq!(same.status, IngestStatus::NoCandidates);
    assert!(same.gap_reasons.is_empty());
    assert_eq!(
        texts(&f, "SELECT ingest_id FROM memory_ingests")
            .await
            .len(),
        3
    );
    // Other details are another body.
    let mut details = input(&f, "i4", vec![candidate(1, "second fact")]);
    details.candidates[0].own_details = Some("more".into());
    assert_eq!(ingest(&f, &details).await.status, IngestStatus::Committed);
    counters_match(&f).await;
}

#[tokio::test]
async fn a_replay_returns_the_first_response_and_another_payload_is_refused() {
    let f = fixture().await;
    let first_input = input(&f, "i1", vec![candidate(1, "first fact")]);
    let first = ingest(&f, &first_input).await;
    ingest(&f, &input(&f, "i2", vec![candidate(1, "second fact")])).await;
    let before = state(&f).await;
    let replay = ingest(&f, &first_input).await;
    assert!(replay.replayed);
    let mut expected = first.clone();
    expected.replayed = true;
    assert_eq!(replay, expected);
    assert_eq!(state(&f).await, before);
    assert_eq!(
        texts(
            &f,
            "SELECT first_response_json FROM memory_ingests WHERE ingest_id='i1'"
        )
        .await,
        [serde_json::to_value(&first).unwrap().to_string()]
    );
    let mut other = first_input.clone();
    other.payload_sha256 = "b".repeat(64);
    refused(&f, &other, "ingest_payload_mismatch").await;
}

#[tokio::test]
async fn only_the_owning_host_class_of_the_namespace_reaches_a_run() {
    let f = fixture().await;
    run(&f, "codex", Some("codex"), None).await;
    run(&f, "nobody", None, Some("http")).await;
    let base = input(&f, "i1", vec![candidate(1, "fact")]);
    for run_id in ["absent", "codex", "nobody"] {
        let mut wrong = base.clone();
        wrong.run_id = run_id.into();
        assert!(matches!(
            store_error(&f, &host("n"), &wrong).await,
            Error::NotFound
        ));
    }
    assert!(matches!(
        store_error(&f, &host("other"), &base).await,
        Error::NotFound
    ));
    assert!(matches!(
        store_error(&f, &admin("n"), &base).await,
        Error::Forbidden
    ));
    let mut twice = base.clone();
    twice.candidates.push(candidate(1, "again"));
    assert!(matches!(
        store_error(&f, &host("n"), &twice).await,
        Error::Invalid(_)
    ));
    let mut many = base.clone();
    many.candidates = (0..17).map(|n| candidate(n, "fact")).collect();
    assert!(matches!(
        store_error(&f, &host("n"), &many).await,
        Error::Invalid(_)
    ));
    ingest(&f, &base).await;
}

#[tokio::test]
async fn refusals_follow_the_checking_order() {
    let f = fixture().await;
    let done = input(&f, "i1", vec![candidate(1, "fact")]);
    ingest(&f, &done).await;
    let fresh = input(&f, "i2", vec![candidate(2, "fact")]);

    let mut stale = done.clone();
    stale.bank_epoch_id = "epoch_other".into();
    stale.payload_sha256 = "b".repeat(64);
    refused(&f, &stale, "epoch_mismatch").await;

    extraction(&f, "off", false).await;
    refused(&f, &fresh, "extraction_disabled").await;
    assert!(ingest(&f, &done).await.replayed);

    let mut session = f.store.session().await.unwrap();
    let archive = ArchiveBankRequest {
        request_key: "archive".into(),
        bank_id: f.bank.clone(),
    };
    session
        .archive_memory_bank(&admin("n"), &archive)
        .await
        .unwrap();
    session.commit().await.unwrap();
    refused(&f, &fresh, "bank_archived").await;
    assert!(ingest(&f, &done).await.replayed);
}

#[tokio::test]
async fn a_human_record_is_kept_and_the_other_candidates_are_written() {
    let f = fixture().await;
    let first = ingest(&f, &input(&f, "i1", vec![candidate(1, "corrected")])).await;
    let id = first.records[0].record_id.clone();
    execute(&f, "UPDATE memory_records SET origin='human'").await;
    let next = input(&f, "i2", vec![candidate(1, "machine"), candidate(2, "new")]);
    let response = ingest(&f, &next).await;
    assert_eq!(response.records.len(), 1);
    assert_eq!(
        response.gap_reasons,
        [format!("human_record_protected:{id}")]
    );
    let only = ingest(&f, &input(&f, "i3", vec![candidate(1, "machine")])).await;
    assert_eq!(only.status, IngestStatus::NoCandidates);
    assert_eq!(
        texts(
            &f,
            "SELECT narrative_summary FROM memory_records WHERE state='active' ORDER BY commit_seq"
        )
        .await,
        ["corrected", "new"]
    );
    counters_match(&f).await;
}

#[tokio::test]
async fn a_full_layer_skips_new_signals_and_refuses_when_nothing_is_written() {
    let f = fixture_with(CapacityLimits {
        active_shared_records: 2,
        active_session_records: 1,
        ..CapacityLimits::default()
    })
    .await;
    let mut session = input(&f, "s1", vec![candidate(1, "a"), candidate(2, "b")]);
    session.scope_id = "sess:one".into();
    let response = ingest(&f, &session).await;
    assert_eq!(response.records.len(), 1);
    assert_eq!(response.gap_reasons, ["active_capacity_skipped:1"]);
    session.ingest_id = "s2".into();
    session.candidates = vec![candidate(2, "b")];
    over(
        refused(&f, &session, "memory_capacity_exceeded").await,
        "active_records_session",
        1,
        1,
        1,
    );

    // A full session layer does not touch the other one.
    let two = input(&f, "p1", vec![candidate(1, "a"), candidate(2, "b")]);
    assert_eq!(ingest(&f, &two).await.records.len(), 2);
    let mixed = input(&f, "p2", vec![candidate(1, "a2"), candidate(3, "c")]);
    let response = ingest(&f, &mixed).await;
    assert_eq!(response.records.len(), 1);
    assert_eq!(response.gap_reasons, ["active_capacity_skipped:1"]);
    // An unchanged body does not turn the skip into an empty success.
    let unchanged = input(&f, "p3", vec![candidate(2, "b"), candidate(3, "c")]);
    over(
        refused(&f, &unchanged, "memory_capacity_exceeded").await,
        "active_records_shared",
        2,
        2,
        1,
    );
    counters_match(&f).await;
}

#[tokio::test]
async fn a_lineage_restarts_when_inheriting_would_pass_the_closure_limit() {
    let f = fixture_with(CapacityLimits {
        record_upstream_nodes: 5,
        ..CapacityLimits::default()
    })
    .await;
    let first = ingest(&f, &input(&f, "i1", vec![candidate(1, "one")])).await;
    // New record, run2, old record, run1 and shared snapshot: exactly the limit.
    run(&f, "run2", Some("claude"), None).await;
    let mut second = input(&f, "i2", vec![candidate(1, "two")]);
    second.run_id = "run2".into();
    let second = ingest(&f, &second).await;
    assert!(second.gap_reasons.is_empty());

    run(&f, "run3", Some("claude"), None).await;
    let mut third = input(&f, "i3", vec![candidate(1, "three")]);
    third.run_id = "run3".into();
    let third = ingest(&f, &third).await;
    let lineage = &first.records[0].lineage_id;
    assert_eq!(third.gap_reasons, [format!("lineage_restarted:{lineage}")]);
    assert_eq!(
        third.records[0].supersedes.as_ref(),
        Some(&second.records[0].record_id)
    );
    let id = &third.records[0].record_id;
    assert_eq!(
        texts(&f, &format!("SELECT json_array(parent_record_id,inherited_details_block) FROM memory_records WHERE record_id='{id}'")).await,
        ["[null,null]"]
    );
    assert_eq!(
        texts(
            &f,
            &format!("SELECT dst_id FROM dependencies WHERE src_id='{id}'")
        )
        .await,
        ["run3"]
    );
    assert_eq!(
        texts(&f, "SELECT state FROM memory_records ORDER BY commit_seq").await,
        ["superseded", "superseded", "active"]
    );
    counters_match(&f).await;

    // The run alone is over the limit: the whole write is refused.
    run(&f, "run4", Some("claude"), None).await;
    chain(&f, &["run4", "c", "d", "e"]).await;
    let mut wide = input(&f, "i4", vec![candidate(2, "new"), candidate(1, "four")]);
    wide.run_id = "run4".into();
    refused(&f, &wide, "memory_closure_limit").await;
}

#[tokio::test]
async fn a_revoked_source_is_refused() {
    let f = fixture().await;
    put(
        &f,
        "n",
        "artifact",
        "gone",
        &json!({"schema_version": "rsia.redacted.v1"}),
    )
    .await;
    chain(&f, &["run1", "gone"]).await;
    refused(
        &f,
        &input(&f, "i1", vec![candidate(1, "fact")]),
        "source_revoked",
    )
    .await;
}

#[tokio::test]
async fn a_lineage_that_moved_underneath_rolls_the_whole_ingest_back() {
    let f = fixture().await;
    ingest(&f, &input(&f, "i1", vec![candidate(1, "old")])).await;
    execute(
        &f,
        "CREATE TRIGGER taken BEFORE UPDATE ON memory_records BEGIN SELECT RAISE(IGNORE); END",
    )
    .await;
    // The first candidate is already written when the second one fails.
    let next = input(&f, "i2", vec![candidate(2, "new"), candidate(1, "newer")]);
    refused(&f, &next, "memory_lineage_conflict").await;
}

#[tokio::test]
async fn the_bank_limits_refuse_the_whole_write() {
    let f = fixture_with(CapacityLimits {
        diff_events: 1,
        ..CapacityLimits::default()
    })
    .await;
    let two = input(&f, "i1", vec![candidate(1, "a"), candidate(2, "b")]);
    over(
        refused(&f, &two, "memory_capacity_exceeded").await,
        "diff_events",
        0,
        1,
        2,
    );
    ingest(&f, &input(&f, "i2", vec![candidate(1, "a")])).await;

    let f = fixture().await;
    execute(&f, "UPDATE memory_banks SET record_count=499999").await;
    over(
        refused(&f, &two_for(&f), "memory_capacity_exceeded").await,
        "records_total",
        499_999,
        500_000,
        2,
    );
    ingest(&f, &input(&f, "i2", vec![candidate(1, "a")])).await;
}

fn two_for(f: &Fixture) -> IngestInput {
    input(f, "i1", vec![candidate(1, "a"), candidate(2, "b")])
}

#[tokio::test]
async fn the_ingest_rows_of_a_bank_are_bounded() {
    let f = fixture().await;
    execute(
        &f,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<49999)
             INSERT INTO memory_ingests(bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,
               run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,status,first_response_json,recorded_at_ms)
             SELECT '{}','{}','seed'||i,'h','claude','r','project','coder','{}','[]','no_candidates','{{}}',0 FROM n",
            f.bank,
            f.epoch,
            "a".repeat(64)
        ),
    )
    .await;
    let last = input(&f, "last", Vec::new());
    ingest(&f, &last).await;
    over(
        refused(
            &f,
            &input(&f, "over", Vec::new()),
            "memory_capacity_exceeded",
        )
        .await,
        "ingests",
        50_000,
        50_000,
        1,
    );
    assert!(ingest(&f, &last).await.replayed);
}

#[tokio::test]
async fn sixteen_candidates_and_a_mixed_sequence_keep_the_counters_true() {
    let f = fixture().await;
    let all = input(&f, "i1", (0..16).map(|n| candidate(n, "fact")).collect());
    let response = ingest(&f, &all).await;
    assert_eq!(response.records.len(), 16);
    assert_eq!(response.commit_seq_range, Some([1, 16]));
    counters_match(&f).await;
    let mut session = input(&f, "i2", vec![candidate(1, "fact"), candidate(2, "other")]);
    session.scope_id = "sess:one".into();
    ingest(&f, &session).await;
    let mixed = input(
        &f,
        "i3",
        vec![
            candidate(1, "fact"),
            candidate(2, "changed"),
            candidate(20, "new"),
        ],
    );
    let response = ingest(&f, &mixed).await;
    assert_eq!(response.records.len(), 2);
    assert_eq!(response.commit_seq_range, Some([19, 20]));
    assert_eq!(
        texts(&f, "SELECT CAST(COUNT(*) AS TEXT) FROM memory_records WHERE state='active' GROUP BY lineage_id HAVING COUNT(*)>1").await,
        Vec::<String>::new()
    );
    counters_match(&f).await;
}

fn round(step_key: &str) -> CodeRoundInput {
    CodeRoundInput {
        step_key: step_key.into(),
        pre_tree_sha: "1".repeat(40),
        post_tree_sha: "2".repeat(40),
        worktree_side: "none".into(),
        worktree_state_sha256: None,
        patch: "@@ -1 +1 @@".into(),
        original_patch_sha256: "c".repeat(64),
        redacted_patch_sha256: None,
        exact_replayable: true,
        gap_reasons: Vec::new(),
    }
}

fn with_round(
    f: &Fixture,
    ingest_id: &str,
    step_key: &str,
    candidates: Vec<IngestCandidate>,
) -> IngestInput {
    let mut out = input(f, ingest_id, candidates);
    out.code_round = Some(round(step_key));
    out
}

/// Threads and rounds, as `[threads, rounds]`.
async fn code_rows(f: &Fixture) -> [String; 2] {
    let count = "SELECT CAST(COUNT(*) AS TEXT) FROM";
    [
        texts(f, &format!("{count} code_threads")).await.remove(0),
        texts(f, &format!("{count} code_rounds")).await.remove(0),
    ]
}

fn skipped(response: &IngestResponse) {
    assert_eq!(response.thread_id, None);
    assert_eq!(response.round_seq, None);
    assert_eq!(response.gap_reasons, ["code_round_skipped"]);
}

#[tokio::test]
async fn rounds_of_one_step_share_a_thread_and_another_step_opens_one() {
    let f = fixture().await;
    let mut first = with_round(&f, "i1", "step-a", vec![candidate(1, "a")]);
    first.candidates.push(candidate(2, "b"));
    let attached = first.code_round.as_mut().unwrap();
    attached.worktree_side = "pre".into();
    attached.worktree_state_sha256 = Some("d".repeat(64));
    attached.gap_reasons = vec!["untracked_skipped".into()];
    let one = ingest(&f, &first).await;
    let thread = thread_id(&f.bank, "run1", "step-a").unwrap();
    assert_eq!(one.thread_id.as_ref(), Some(&thread));
    assert_eq!(one.round_seq, Some(1));
    // The round's own gaps belong to the round, not to the response.
    assert!(one.gap_reasons.is_empty());
    assert_eq!(
        texts(
            &f,
            "SELECT json_array(thread_id,bank_id,run_id,step_key,scope_id,state) FROM code_threads"
        )
        .await,
        [json!([thread, f.bank, "run1", "step-a", "project", "open"]).to_string()]
    );
    assert_eq!(
        texts(&f, "SELECT json_array(thread_id,bank_id,round_seq,record_id,pre_tree_sha,post_tree_sha,worktree_side,worktree_state_sha256,original_patch_sha256,redacted_patch_sha256,CAST(patch_blob AS TEXT),exact_replayable,json(gap_reasons_json)) FROM code_rounds").await,
        [json!([thread, f.bank, 1, one.records[0].record_id, "1".repeat(40), "2".repeat(40), "pre",
            "d".repeat(64), "c".repeat(64), null, "@@ -1 +1 @@", 1, ["untracked_skipped"]])
        .to_string()]
    );

    // The first candidate repeats the active version, so the second one is first.
    let next = with_round(
        &f,
        "i2",
        "step-a",
        vec![candidate(1, "a"), candidate(3, "c")],
    );
    let two = ingest(&f, &next).await;
    assert_eq!(two.thread_id.as_ref(), Some(&thread));
    assert_eq!(two.round_seq, Some(2));
    let none = ingest(&f, &with_round(&f, "i3", "step-a", vec![candidate(1, "a")])).await;
    assert_eq!(none.status, IngestStatus::NoCandidates);
    assert_eq!(none.round_seq, Some(3));
    let other = ingest(&f, &with_round(&f, "i4", "step-b", Vec::new())).await;
    assert_eq!(other.round_seq, Some(1));
    assert_ne!(other.thread_id.as_ref(), Some(&thread));
    assert_eq!(
        texts(&f, "SELECT json_array(round_seq,record_id) FROM code_rounds r JOIN code_threads t USING(thread_id) ORDER BY step_key,round_seq").await,
        [
            json!([1, one.records[0].record_id]).to_string(),
            json!([2, two.records[0].record_id]).to_string(),
            json!([3, null]).to_string(),
            json!([1, null]).to_string(),
        ]
    );
    assert_eq!(code_rows(&f).await, ["2", "4"]);
}

#[tokio::test]
async fn an_ingest_without_an_attachment_stores_no_thread_or_round() {
    let f = fixture().await;
    let response = ingest(&f, &input(&f, "i1", vec![candidate(1, "a")])).await;
    assert_eq!((response.thread_id, response.round_seq), (None, None));
    assert_eq!(code_rows(&f).await, ["0", "0"]);
}

#[tokio::test]
async fn an_existing_thread_is_kept_as_it_is_whatever_its_scope_or_state() {
    let f = fixture().await;
    ingest(&f, &with_round(&f, "i1", "s", Vec::new())).await;
    execute(&f, "UPDATE code_threads SET state='closed'").await;
    let mut next = with_round(&f, "i2", "s", Vec::new());
    next.scope_id = "sess:one".into();
    assert_eq!(ingest(&f, &next).await.round_seq, Some(2));
    assert_eq!(
        texts(&f, "SELECT json_array(scope_id,state) FROM code_threads").await,
        [json!(["project", "closed"]).to_string()]
    );
}

#[tokio::test]
async fn a_replay_returns_the_thread_and_round_and_adds_none() {
    let f = fixture().await;
    let first_input = with_round(&f, "i1", "s", vec![candidate(1, "a")]);
    let mut expected = ingest(&f, &first_input).await;
    ingest(&f, &with_round(&f, "i2", "s", Vec::new())).await;
    let before = state(&f).await;
    expected.replayed = true;
    assert_eq!(ingest(&f, &first_input).await, expected);
    assert_eq!(expected.round_seq, Some(1));
    assert!(expected.thread_id.is_some());
    assert_eq!(state(&f).await, before);
}

async fn prefill_threads(f: &Fixture, count: u64) {
    execute(
        f,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{count})
             INSERT INTO code_threads(thread_id,bank_id,run_id,step_key,scope_id,state,created_at_ms)
             SELECT 'thr_'||printf('%032d',i),'{}','seed','s'||i,'project','open',0 FROM n",
            f.bank
        ),
    )
    .await;
}

#[tokio::test]
async fn a_full_thread_table_skips_new_threads_only() {
    let f = fixture().await;
    prefill_threads(&f, MAX_CODE_THREADS - 1).await;
    let last = ingest(&f, &with_round(&f, "i1", "last", Vec::new())).await;
    assert_eq!(last.round_seq, Some(1));
    let over = ingest(
        &f,
        &with_round(&f, "i2", "over", vec![candidate(1, "kept")]),
    )
    .await;
    skipped(&over);
    assert_eq!(over.records.len(), 1);
    let again = ingest(&f, &with_round(&f, "i3", "last", Vec::new())).await;
    assert_eq!(again.round_seq, Some(2));
    assert_eq!(
        code_rows(&f).await,
        [MAX_CODE_THREADS.to_string(), "2".into()]
    );
}

#[tokio::test]
async fn a_bank_full_of_rounds_skips_the_round_and_leaves_no_new_thread() {
    let f = fixture().await;
    ingest(&f, &with_round(&f, "i1", "s", Vec::new())).await;
    execute(
        &f,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM n WHERE i<{})
             INSERT INTO code_rounds(thread_id,bank_id,round_seq,pre_tree_sha,post_tree_sha,
               original_patch_sha256,exact_replayable,gap_reasons_json,recorded_at_ms)
             SELECT thread_id,bank_id,i,'1','2','{}',1,'[]',0 FROM n, code_threads",
            MAX_CODE_ROUNDS - 1,
            "c".repeat(64)
        ),
    )
    .await;
    let last = ingest(&f, &with_round(&f, "i2", "s", Vec::new())).await;
    assert_eq!(last.round_seq, Some(MAX_CODE_ROUNDS));
    for (ingest_id, step) in [("i3", "s"), ("i4", "new")] {
        let over = with_round(&f, ingest_id, step, vec![candidate(1, ingest_id)]);
        let over = ingest(&f, &over).await;
        skipped(&over);
        assert_eq!(over.records.len(), 1);
    }
    assert_eq!(
        code_rows(&f).await,
        ["1".into(), MAX_CODE_ROUNDS.to_string()]
    );
}

#[tokio::test]
async fn a_patch_over_the_byte_limit_is_not_stored() {
    let f = fixture().await;
    let mut fits = with_round(&f, "i1", "s", Vec::new());
    fits.code_round.as_mut().unwrap().patch = "x".repeat(MAX_CODE_ROUND_PATCH_BYTES);
    assert_eq!(ingest(&f, &fits).await.round_seq, Some(1));
    for (ingest_id, step) in [("i2", "s"), ("i3", "new")] {
        let mut over = with_round(&f, ingest_id, step, vec![candidate(1, ingest_id)]);
        over.code_round.as_mut().unwrap().patch = "x".repeat(MAX_CODE_ROUND_PATCH_BYTES + 1);
        let response = ingest(&f, &over).await;
        skipped(&response);
        assert_eq!(response.records.len(), 1);
    }
    assert_eq!(code_rows(&f).await, ["1", "1"]);
    assert_eq!(
        texts(
            &f,
            "SELECT CAST(length(patch_blob) AS TEXT) FROM code_rounds"
        )
        .await,
        [MAX_CODE_ROUND_PATCH_BYTES.to_string()]
    );
}

#[tokio::test]
async fn a_redacted_patch_keeps_both_digests_and_is_not_replayable() {
    let f = fixture().await;
    let mut redacted = with_round(&f, "i1", "s", Vec::new());
    let attached = redacted.code_round.as_mut().unwrap();
    attached.patch = "+[REDACTED:token]".into();
    attached.redacted_patch_sha256 = Some("e".repeat(64));
    attached.exact_replayable = false;
    attached.worktree_side = "post".into();
    attached.worktree_state_sha256 = Some("d".repeat(64));
    ingest(&f, &redacted).await;
    assert_eq!(
        texts(&f, "SELECT json_array(original_patch_sha256,redacted_patch_sha256,exact_replayable,CAST(patch_blob AS TEXT),worktree_side) FROM code_rounds").await,
        [json!(["c".repeat(64), "e".repeat(64), 0, "+[REDACTED:token]", "post"]).to_string()]
    );
}

#[tokio::test]
async fn a_malformed_attachment_is_refused_before_any_write() {
    let f = fixture().await;
    let bad: [fn(&mut CodeRoundInput); 11] = [
        |r| r.step_key = String::new(),
        |r| r.step_key = "k".repeat(129),
        |r| r.worktree_side = "both".into(),
        |r| r.worktree_side = "pre".into(),
        |r| r.worktree_state_sha256 = Some("d".repeat(64)),
        |r| r.original_patch_sha256 = "c".repeat(63),
        |r| r.original_patch_sha256 = "C".repeat(64),
        |r| r.original_patch_sha256 = "g".repeat(64),
        |r| {
            r.worktree_side = "post".into();
            r.worktree_state_sha256 = Some("d".repeat(65));
        },
        |r| {
            r.exact_replayable = false;
            r.redacted_patch_sha256 = Some("e".into());
        },
        |r| r.redacted_patch_sha256 = Some("e".repeat(64)),
    ];
    for spoil in bad {
        let mut wrong = with_round(&f, "i1", "s", vec![candidate(1, "a")]);
        spoil(wrong.code_round.as_mut().unwrap());
        assert!(matches!(
            store_error(&f, &host("n"), &wrong).await,
            Error::Invalid(_)
        ));
    }
    let long = with_round(&f, "i1", &"键".repeat(128), Vec::new());
    assert_eq!(ingest(&f, &long).await.round_seq, Some(1));
}

#[tokio::test]
async fn a_revoked_old_version_restarts_the_lineage_without_inheriting_it() {
    let f = fixture().await;
    run(&f, "run2", Some("claude"), Some("http")).await;
    let mut old = input(&f, "i1", vec![candidate(1, "revokedsecret old version")]);
    old.run_id = "run2".into();
    let v1 = ingest(&f, &old).await;
    let v1_id = v1.records[0].record_id.clone();
    let lineage = v1.records[0].lineage_id.clone();

    // Revoke run2 with a tombstone only (before cleanup runs).
    put(
        &f,
        "n",
        "tombstone",
        "run2",
        &json!({
            "id": "run2",
            "schema_version": "rsia.revoke_tombstone.v1",
            "source_kind": "artifact",
            "reason": "source revoked",
            "watermark_seq": 1,
            "watermark_digest": "0".repeat(64),
            "created_at": 1,
        }),
    )
    .await;

    // A fresh unrevoked run writes the same signal with new content plus a new signal.
    let next = with_round(
        &f,
        "i2",
        "s",
        vec![candidate(1, "fresh replacement"), candidate(2, "new")],
    );
    let response = ingest(&f, &next).await;
    assert_eq!(response.status, IngestStatus::Committed);
    assert_eq!(response.records.len(), 2);
    assert_eq!(
        response.gap_reasons,
        [format!("lineage_restarted:{lineage}")]
    );

    let v2 = &response.records[0];
    assert_eq!(v2.supersedes.as_deref(), Some(v1_id.as_str()));
    assert_eq!(v2.lineage_id, lineage);
    assert_eq!(
        texts(
            &f,
            &format!(
                "SELECT json_array(state,parent_record_id,inherited_details_block) FROM memory_records WHERE record_id='{}'",
                v2.record_id
            )
        )
        .await,
        [json!(["active", null, null]).to_string()]
    );
    assert_eq!(
        texts(
            &f,
            &format!("SELECT state FROM memory_records WHERE record_id='{v1_id}'")
        )
        .await,
        ["superseded"]
    );
    assert_eq!(
        texts(
            &f,
            &format!(
                "SELECT json_array(dst_kind,dst_id) FROM dependencies WHERE src_kind='memory_record' AND src_id='{}'",
                v2.record_id
            )
        )
        .await,
        [json!(["artifact", "run1"]).to_string()]
    );
    assert_eq!(
        texts(
            &f,
            &format!(
                "SELECT token FROM memory_token_postings WHERE record_id='{}' AND token='revokedsecret'",
                v2.record_id
            )
        )
        .await,
        Vec::<String>::new()
    );
    counters_match(&f).await;
}

#[tokio::test]
async fn a_response_over_the_byte_limit_refuses_the_whole_write() {
    let f = fixture().await;
    let mut long = with_round(&f, "i1", "s", vec![candidate(1, "a")]);
    long.redactions = (0..650).map(|n| (format!("rule_{n:0100}"), 1)).collect();
    assert!(matches!(
        store_error(&f, &host("n"), &long).await,
        Error::Invalid(_)
    ));
    long.redactions = (0..450).map(|n| (format!("rule_{n:0100}"), 1)).collect();
    assert_eq!(ingest(&f, &long).await.round_seq, Some(1));
}

#[tokio::test]
async fn extraction_permit_acquire_is_none_while_kill_switch_is_closed() {
    assert!(ExtractionPermit::acquire().is_none());
}

#[tokio::test]
async fn non_strict_or_unlinked_service_run_artifacts_return_not_found_with_zero_writes() {
    let f = fixture().await;

    // 1. Valid service run fields + host_class + one unknown extra key + snapshot edge -> 404.
    let mut extra = service_run_body("run-extra", Some("claude"), Some("http"));
    extra["unexpected_field"] = json!("nope");
    put(&f, "n", "artifact", "run-extra", &extra).await;
    chain(&f, &["run-extra", "snap-shared"]).await;
    let mut with_extra = input(&f, "i-extra", vec![candidate(1, "fact")]);
    with_extra.run_id = "run-extra".into();
    assert!(matches!(
        store_error(&f, &host("n"), &with_extra).await,
        Error::NotFound
    ));

    // 2. Exact strict shape + host_class, but missing dependency edge to snapshot_id -> 404.
    let unlinked = service_run_body("run-unlinked", Some("claude"), Some("http"));
    put(&f, "n", "artifact", "run-unlinked", &unlinked).await;
    let mut with_unlinked = input(&f, "i-unlinked", vec![candidate(1, "fact")]);
    with_unlinked.run_id = "run-unlinked".into();
    assert!(matches!(
        store_error(&f, &host("n"), &with_unlinked).await,
        Error::NotFound
    ));
}

#[tokio::test]
async fn gap_reasons_and_redaction_keys_enforce_whitelist_with_zero_writes() {
    let f = fixture().await;

    let bad_gap_reasons = [
        String::new(),
        "echo_".into(),
        "echo_residual:".into(),
        "echo_residual:1:2".into(),
        "echo_residual:a b".into(),
        "output_tripwire:has space".into(),
        "output_tripwire:中文".into(),
        format!("output_tripwire:{}", "a".repeat(113)),
        "orphan_tool_result:abc".into(),
        "candidates_truncated:1x".into(),
        "fragment_budget_skipped:".into(),
        "fragment_budget_skipped:a/b".into(),
        "free_text_reason".into(),
        "human_record_protected:rec_1".into(),
        "lineage_restarted:lin_1".into(),
        "code_round_skipped".into(),
    ];
    for bad in bad_gap_reasons {
        let mut req = input(&f, "i-bad-gap", vec![candidate(1, "fact")]);
        req.gap_reasons = vec![bad.clone()];
        assert!(
            matches!(store_error(&f, &host("n"), &req).await, Error::Invalid(_)),
            "expected Invalid for gap_reason={bad:?}"
        );
    }

    // Over 64 gap_reasons -> 400 zero writes.
    let mut too_many = input(&f, "i-many-gaps", vec![candidate(1, "fact")]);
    too_many.gap_reasons = (0..65).map(|n| format!("orphan_tool_result:{n}")).collect();
    assert!(matches!(
        store_error(&f, &host("n"), &too_many).await,
        Error::Invalid(_)
    ));

    // Bad code_round.gap_reasons -> 400 zero writes.
    for bad in [
        String::new(),
        "has space".into(),
        "中文".into(),
        "a".repeat(129),
        "a:b:c".into(),
    ] {
        let mut req = with_round(&f, "i-bad-round-gap", "s", vec![candidate(1, "fact")]);
        req.code_round.as_mut().unwrap().gap_reasons = vec![bad.clone()];
        assert!(
            matches!(store_error(&f, &host("n"), &req).await, Error::Invalid(_)),
            "expected Invalid for code_round gap_reason={bad:?}"
        );
    }
    let mut too_many_round = with_round(&f, "i-many-round-gaps", "s", vec![candidate(1, "fact")]);
    too_many_round.code_round.as_mut().unwrap().gap_reasons =
        (0..65).map(|n| format!("gap_{n}")).collect();
    assert!(matches!(
        store_error(&f, &host("n"), &too_many_round).await,
        Error::Invalid(_)
    ));

    // Bad redactions keys -> 400 zero writes.
    for bad in [
        String::new(),
        "bad key".into(),
        "中文".into(),
        "a:b".into(),
        "r".repeat(129),
    ] {
        let mut req = input(&f, "i-bad-redact", vec![candidate(1, "fact")]);
        req.redactions = BTreeMap::from([(bad.clone(), 1)]);
        assert!(
            matches!(store_error(&f, &host("n"), &req).await, Error::Invalid(_)),
            "expected Invalid for redaction key={bad:?}"
        );
    }

    // One valid example of every whitelisted extraction-stage gap_reason passes,
    // including an exact 128-byte entry, plus valid code_round.gap_reasons & redactions.
    let mut ok = with_round(&f, "i-valid-gaps", "s", vec![candidate(1, "fact")]);
    ok.gap_reasons = vec![
        "echo_residual:3".into(),
        "echo_truncated".into(),
        "orphan_tool_result:0".into(),
        "candidates_truncated:4".into(),
        "output_tripwire:aws_access_key".into(),
        "fragment_budget_skipped:seg-1.a".into(),
        format!("output_tripwire:{}", "a".repeat(112)),
    ];
    ok.code_round.as_mut().unwrap().gap_reasons =
        vec!["untracked_skipped".into(), "diff_cap:1024".into()];
    ok.redactions = BTreeMap::from([("aws_access_key".into(), 2), ("rule-1.a".into(), 1)]);
    let response = ingest(&f, &ok).await;
    assert_eq!(response.status, IngestStatus::Committed);
    assert_eq!(response.gap_reasons, ok.gap_reasons);
    assert_eq!(response.redactions, ok.redactions);
}

#[tokio::test]
async fn source_run_upstream_closure_over_10000_nodes_is_refused_with_zero_writes() {
    let f = fixture().await;
    run(&f, "run10k", Some("claude"), Some("http")).await;
    // run10k + snap-shared + 9,998 leaves = exactly 10,000 upstream nodes.
    execute(
        &f,
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<9998)
         INSERT INTO dependencies(namespace,src_kind,src_id,dst_kind,dst_id)
         SELECT 'n','artifact','run10k','artifact','leaf_'||i FROM n",
    )
    .await;
    let mut at_limit = input(&f, "i-at-10k", Vec::new());
    at_limit.run_id = "run10k".into();
    assert_eq!(
        ingest(&f, &at_limit).await.status,
        IngestStatus::NoCandidates
    );

    // One more node reaches 10,001 > MAX_UPSTREAM_CLOSURE_NODES: refused before revocation/planning.
    execute(
        &f,
        "INSERT INTO dependencies(namespace,src_kind,src_id,dst_kind,dst_id)
         VALUES('n','artifact','run10k','artifact','leaf_9999')",
    )
    .await;
    let mut over_empty = input(&f, "i-over-10k-empty", Vec::new());
    over_empty.run_id = "run10k".into();
    refused(&f, &over_empty, "memory_closure_limit").await;

    let mut over_cand = input(&f, "i-over-10k-cand", vec![candidate(1, "fact")]);
    over_cand.run_id = "run10k".into();
    refused(&f, &over_cand, "memory_closure_limit").await;
}

async fn put(f: &Fixture, namespace: &str, kind: &str, id: &str, body: &Value) {
    let mut session = f.store.session().await.unwrap();
    session
        .put(&admin(namespace), kind, id, "admin", body)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// The id the ingest `ingest_id` gives its candidate `n`.
fn id_of(f: &Fixture, ingest_id: &str, n: u32) -> String {
    extracted_record_id(&f.bank, &f.epoch, ingest_id, &signal(n)).unwrap()
}

fn trusted_run(id: &str) -> Value {
    let body = b"trusted body".to_vec();
    let digest = hash(&body);
    json!({
        "schema_version": "rsia.optimization.source.v1",
        "record": {
            "id": id, "body": body, "parent_family": "family", "task_origin": "trusted_run",
            "execution_attestation": "trusted_host", "purpose": "development",
        },
        "trace": {"run_id": id, "parent_family": "family", "source_digest": digest,
            "purpose": "development", "outcome": "success", "diagnosis": null,
            "excerpt": "trusted", "seed": 1},
        "excerpt_start": 0, "excerpt_end": 7,
    })
}

fn import_source(id: &str) -> Value {
    json!({
        "schema_version": "rsia.e16.import_source.v1", "id": id, "namespace": "n",
        "owner_actor": "admin", "request_key": "request", "input_digest": hash(b"input"),
        "created_at": 1, "updated_at": 1, "source_refs": [], "revoke_watermark": 0,
        "payload": {"raw_blob_digest": null, "status": "prepared"},
    })
}

async fn conflict(f: &Fixture, input: &IngestInput, what: &str) {
    let error = store_error(f, &host("n"), input).await;
    let Error::Conflict(message) = &error else {
        panic!("{what}: {error}");
    };
    assert!(!message.contains("secretive"), "{what}: {message}");
}

#[tokio::test]
async fn a_record_id_taken_by_another_source_refuses_the_whole_write() {
    type Body = fn(&str) -> Value;
    for (kind, body) in [
        ("run", trusted_run as Body),
        ("artifact", import_source as Body),
    ] {
        let f = fixture().await;
        // The second candidate is taken: the first must not be written either.
        let id = id_of(&f, "i1", 2);
        put(&f, "n", kind, &id, &body(&id)).await;
        let facts = vec![candidate(1, "secretive one"), candidate(2, "secretive two")];
        conflict(&f, &input(&f, "i1", facts), kind).await;
    }
}

#[tokio::test]
async fn a_tombstone_of_any_shape_refuses_the_record_under_its_id() {
    for body in [
        json!({"source_kind": "run"}),
        json!({"source_kind": "artifact"}),
        json!({"source_kind": "memory_record"}),
        json!({}),
        json!("unreadable"),
    ] {
        let f = fixture().await;
        put(&f, "n", "tombstone", &id_of(&f, "i1", 1), &body).await;
        let facts = vec![candidate(1, "secretive")];
        conflict(&f, &input(&f, "i1", facts), &body.to_string()).await;
    }
}

#[tokio::test]
async fn an_unregistered_row_or_another_namespace_takes_no_record_id() {
    let f = fixture().await;
    let id = id_of(&f, "i1", 1);
    put(&f, "n", "run", &id, &json!({})).await;
    put(&f, "n", "artifact", &id, &json!({})).await;
    put(&f, "other", "tombstone", &id, &json!({})).await;
    let response = ingest(&f, &input(&f, "i1", vec![candidate(1, "fact")])).await;
    assert_eq!(response.records[0].record_id, id);
}

#[tokio::test]
async fn a_replay_answers_the_first_response_after_a_tombstone_of_its_record() {
    let f = fixture().await;
    let done = input(&f, "i1", vec![candidate(1, "fact")]);
    let first = ingest(&f, &done).await;
    let id = &first.records[0].record_id;
    put(&f, "n", "tombstone", id, &json!({})).await;
    let before = state(&f).await;
    let replay = ingest(&f, &done).await;
    assert!(replay.replayed);
    assert_eq!(replay.records, first.records);
    assert_eq!(state(&f).await, before);
}

#[tokio::test]
async fn preflight_directly_enforces_bank_extraction_switch_and_service_run_snapshot_edge() {
    let f = fixture().await;

    // 1. Bank extraction_enabled = false must be rejected directly by read-only preflight
    //    before any off-lock extraction or write transaction begins.
    extraction(&f, "off-preflight", false).await;
    let req = IngestPreflightRequest {
        bank_id: f.bank.clone(),
        bank_epoch_id: f.epoch.clone(),
        ingest_id: "preflight-ext-switch".into(),
        run_id: "run1".into(),
        scope_id: "project".into(),
        payload_sha256: "a".repeat(64),
        actor_host_class: "claude".into(),
    };
    let err = f
        .store
        .preflight_memory_ingest(&host("n"), &req)
        .await
        .unwrap_err();
    match err {
        MemoryError::Refused(refusal) => assert_eq!(refusal.code, "extraction_disabled"),
        other => panic!("expected extraction_disabled refusal from preflight, got {other:?}"),
    }

    extraction(&f, "on-preflight", true).await;
    let proceed = f
        .store
        .preflight_memory_ingest(&host("n"), &req)
        .await
        .unwrap();
    assert_eq!(
        proceed,
        IngestPreflight::Proceed {
            resolved_scope_id: "project".into(),
        }
    );

    // 2. A ServiceRun artifact missing its `run -> snapshot` dependency edge must be rejected
    //    directly by read-only preflight with NotFound, and accepted once the edge exists.
    let unlinked = service_run_body("run-preflight-unlinked", Some("claude"), Some("http"));
    put(&f, "n", "artifact", "run-preflight-unlinked", &unlinked).await;
    let unlinked_req = IngestPreflightRequest {
        bank_id: f.bank.clone(),
        bank_epoch_id: f.epoch.clone(),
        ingest_id: "preflight-edge".into(),
        run_id: "run-preflight-unlinked".into(),
        scope_id: "project".into(),
        payload_sha256: "b".repeat(64),
        actor_host_class: "claude".into(),
    };
    let err = f
        .store
        .preflight_memory_ingest(&host("n"), &unlinked_req)
        .await
        .unwrap_err();
    assert!(
        matches!(err, MemoryError::Store(Error::NotFound)),
        "expected NotFound from preflight for unlinked run, got {err:?}"
    );

    chain(&f, &["run-preflight-unlinked", "snap-shared"]).await;
    let proceed = f
        .store
        .preflight_memory_ingest(&host("n"), &unlinked_req)
        .await
        .unwrap();
    assert_eq!(
        proceed,
        IngestPreflight::Proceed {
            resolved_scope_id: "project".into(),
        }
    );
}
