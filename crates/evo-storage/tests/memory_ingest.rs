//! The write transaction of one trace ingest (plan2:D-63, plan2:D-64,
//! plan2:A1-05, plan2:A1-13, plan2:RV-66).
use evo_core::capacity::CapacityLimits;
use evo_core::clock::Clock;
use evo_core::{Context, Error, Role};
use evo_storage::Store;
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ids::{content_sha256, extracted_record_id, lineage_id};
use evo_storage::memory::ingest::{IngestCandidate, IngestInput, IngestResponse, IngestStatus};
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
    run(
        &f,
        "run1",
        json!({"host_class": "claude", "ingress": "http"}),
    )
    .await;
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

async fn run(f: &Fixture, id: &str, body: Value) {
    let mut session = f.store.session().await.unwrap();
    session
        .put(&admin("n"), "artifact", id, "admin", &body)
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
    }
}

async fn ingest_as(
    f: &Fixture,
    who: &Context,
    input: &IngestInput,
) -> Result<IngestResponse, MemoryError> {
    let mut session = f.store.session().await.unwrap();
    let out = session.ingest_memory_trace(who, input).await;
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
            "SELECT json_array(namespace,src_kind,src_id,dst_kind,dst_id) FROM dependencies"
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
    run(&f, "quiet", json!({"host_class": "claude"})).await;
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
    run(&f, "codex", json!({"host_class": "codex"})).await;
    run(&f, "nobody", json!({"ingress": "http"})).await;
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
    // New record, run2, a, the old record and run1: exactly the limit.
    run(&f, "run2", json!({"host_class": "claude"})).await;
    chain(&f, &["run2", "a"]).await;
    let mut second = input(&f, "i2", vec![candidate(1, "two")]);
    second.run_id = "run2".into();
    let second = ingest(&f, &second).await;
    assert!(second.gap_reasons.is_empty());

    run(&f, "run3", json!({"host_class": "claude"})).await;
    chain(&f, &["run3", "b"]).await;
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
    run(&f, "run4", json!({"host_class": "claude"})).await;
    chain(&f, &["run4", "c", "d", "e", "g"]).await;
    let mut wide = input(&f, "i4", vec![candidate(2, "new"), candidate(1, "four")]);
    wide.run_id = "run4".into();
    refused(&f, &wide, "memory_closure_limit").await;
}

#[tokio::test]
async fn a_revoked_source_is_refused() {
    let f = fixture().await;
    run(&f, "gone", json!({"schema_version": "rsia.redacted.v1"})).await;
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
