//! The write transaction of one human correction of a memory record
//! (plan2:AM-36, plan2:A2-10, plan2:RV-71).
use evo_core::capacity::{CapacityLimits, MAX_MEMORY_RECORDS};
use evo_core::clock::Clock;
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Role, hash};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, CleanupStatus, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::correct::{CorrectRecordRequest, CorrectRecordResponse};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ids::{content_sha256, corrected_record_id};
use evo_storage::memory::ingest::{IngestCandidate, IngestInput, IngestResponse};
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

async fn fixture() -> Fixture {
    fixture_with(CapacityLimits::default()).await
}

async fn fixture_with(limits: CapacityLimits) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open_with_seams(&path, Clock::injected(std::time::SystemTime::now), limits)
        .await
        .unwrap();
    let mut session = store.session().await.unwrap();
    let bank = session
        .create_memory_bank(
            &admin("n"),
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "create".into(),
                repo_id: "repo".into(),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session
        .configure_memory_bank(
            &admin("n"),
            &ConfigureBankRequest {
                request_key: "on".into(),
                bank_id: bank.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    let f = Fixture {
        _dir: dir,
        path,
        store,
        bank: bank.bank_id,
        epoch: bank.bank_epoch_id,
    };
    // A service run, so that the run the records come from can be revoked too.
    put(
        &f,
        "artifact",
        "run1",
        &json!({"id": "run1", "owner": "agent", "goal": "g", "snapshot_id": "snapshot",
            "improver_version": "unavailable", "capabilities": [], "status": "prepared",
            "source": "trusted_host_snapshot", "created_at": 1,
            "host_class": "claude", "ingress": "http"}),
    )
    .await;
    edge(&f, ("artifact", "run1"), ("artifact", "snapshot")).await;
    f
}

async fn put(f: &Fixture, kind: &str, id: &str, body: &Value) {
    let mut session = f.store.session().await.unwrap();
    session
        .put(&admin("n"), kind, id, "admin", body)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn edge(f: &Fixture, src: (&str, &str), dst: (&str, &str)) {
    let mut session = f.store.session().await.unwrap();
    session
        .put_edge(&admin("n"), src.0, src.1, dst.0, dst.1)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn connect(f: &Fixture) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", f.path.display()))
        .await
        .unwrap()
}

/// Every table's row count.
async fn counts(f: &Fixture) -> Vec<String> {
    let mut connection = connect(f).await;
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .fetch_all(&mut connection)
            .await
            .unwrap();
    let mut out = Vec::new();
    for table in tables {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM \"{table}\""
        )))
        .fetch_one(&mut connection)
        .await
        .unwrap();
        out.push(format!("{table}:{count}"));
    }
    out
}

async fn revoke(
    f: &Fixture,
    namespace: &str,
    kind: &str,
    id: &str,
) -> Result<CleanupStatus, Error> {
    let source = TypedObjectRef {
        kind: kind.into(),
        id: id.into(),
    };
    LifecycleStore::begin_revoke(&admin(namespace), &f.store, source, "revoked", 7).await
}

async fn finish(f: &Fixture, mut status: CleanupStatus) -> CleanupStatus {
    for now in 8..40 {
        if matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
            break;
        }
        status = LifecycleStore::cleanup_step(&admin("n"), &f.store, &status.job_id, 16, now)
            .await
            .unwrap();
    }
    status
}

fn signal(n: u32) -> String {
    format!("{n:064x}")
}

fn input(f: &Fixture, ingest_id: &str, scope: &str, items: &[(u32, &str)]) -> IngestInput {
    IngestInput {
        bank_id: f.bank.clone(),
        bank_epoch_id: f.epoch.clone(),
        ingest_id: ingest_id.into(),
        run_id: "run1".into(),
        scope_id: scope.into(),
        role_tag: "coder".into(),
        payload_sha256: hash(ingest_id.as_bytes()),
        actor_host: "host-1".into(),
        actor_host_class: "claude".into(),
        echo_spans_json: "[]".into(),
        echo_spans_truncated: false,
        redactions: BTreeMap::new(),
        gap_reasons: Vec::new(),
        candidates: items
            .iter()
            .map(|&(n, summary)| IngestCandidate {
                signal_sha256: signal(n),
                narrative_summary: summary.into(),
                own_details: None,
            })
            .collect(),
        code_round: None,
    }
}

async fn ingest(f: &Fixture, input: &IngestInput) -> IngestResponse {
    let mut session = f.store.session().await.unwrap();
    let host = Context::new("n", "host-1", Role::Host).unwrap();
    let out = session
        .ingest_memory_trace(
            ExtractionPermit::test_only_bypass_kill_switch(),
            &host,
            input,
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    out
}

async fn record(f: &Fixture, scope: &str, summary: &str) -> String {
    let response = ingest(f, &input(f, "i1", scope, &[(1, summary)])).await;
    response.records[0].record_id.clone()
}

fn request(f: &Fixture, key: &str, record_id: &str, summary: &str) -> CorrectRecordRequest {
    CorrectRecordRequest {
        request_key: key.into(),
        bank_id: f.bank.clone(),
        record_id: record_id.into(),
        narrative_summary: summary.into(),
        own_details: Some("by hand".into()),
        reason: "wrong".into(),
    }
}

async fn correct_as(
    f: &Fixture,
    who: &Context,
    request: &CorrectRecordRequest,
) -> Result<CorrectRecordResponse, MemoryError> {
    let mut session = f.store.write_session().await.unwrap();
    let out = session.correct_memory_record(who, request).await;
    // Commits after a refusal too: the call itself must leave nothing behind.
    session.commit().await.unwrap();
    out
}

async fn correct(f: &Fixture, request: &CorrectRecordRequest) -> CorrectRecordResponse {
    correct_as(f, &admin("n"), request).await.unwrap()
}

/// The first column of every row, as text.
async fn texts(f: &Fixture, sql: &str) -> Vec<String> {
    let mut connection = connect(f).await;
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_all(&mut connection)
        .await
        .unwrap()
}

async fn execute(f: &Fixture, sql: &str) {
    let mut connection = connect(f).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(&mut connection)
        .await
        .unwrap();
}

/// Row counts, the bank counters and every record's state.
async fn state(f: &Fixture) -> Vec<String> {
    let mut out = counts(f).await;
    out.extend(
        texts(
            f,
            "SELECT json_array(bank_id,current_seq,record_count,active_count,session_active_count,updated_at_ms) FROM memory_banks ORDER BY bank_id",
        )
        .await,
    );
    out.extend(
        texts(
            f,
            "SELECT json_array(record_id,state,ended_seq) FROM memory_records ORDER BY record_id",
        )
        .await,
    );
    out
}

async fn refused(f: &Fixture, request: &CorrectRecordRequest, code: &str) -> Option<Value> {
    let before = state(f).await;
    let error = correct_as(f, &admin("n"), request).await.unwrap_err();
    assert_eq!(state(f).await, before, "{code} must write nothing");
    match error {
        MemoryError::Refused(refusal) => {
            assert_eq!(refusal.code, code);
            refusal.details
        }
        MemoryError::Store(error) => panic!("expected {code}, got {error}"),
    }
}

async fn store_error(f: &Fixture, who: &Context, request: &CorrectRecordRequest) -> Error {
    let before = state(f).await;
    let error = correct_as(f, who, request).await.unwrap_err();
    assert_eq!(state(f).await, before);
    match error {
        MemoryError::Store(error) => error,
        MemoryError::Refused(refusal) => panic!("unexpected refusal {}", refusal.code),
    }
}

#[tokio::test]
async fn a_correction_replaces_the_record_and_has_no_run_or_promotion_source() {
    // A full layer does not stop a correction: the old version leaves it.
    let f = fixture_with(CapacityLimits {
        active_session_records: 1,
        ..CapacityLimits::default()
    })
    .await;
    let old = record(&f, "sess:one", "machine fact").await;
    // A promoted source must not be copied.
    execute(&f, "UPDATE memory_records SET promoted_from=record_id").await;
    let response = correct(&f, &request(&f, "k1", &old, "human fact")).await;
    let new = corrected_record_id(&f.bank, &old, "k1").unwrap();
    assert_eq!(response.record.record_id, new);
    assert_eq!(response.record.supersedes.as_deref(), Some(old.as_str()));
    assert_eq!(response.record.scope_id, "sess:one");
    assert_eq!(response.record.state, "active");
    assert!(!response.replayed);
    assert_eq!(response.commit_seq, 2);
    assert_eq!(
        response.record.content_sha256,
        content_sha256(
            Some("human fact"),
            Some("by hand"),
            Some("previous: machine fact")
        )
        .unwrap()
    );
    let row = format!(
        "SELECT json_array(origin,state,run_id,promoted_from,ingest_id,parent_record_id,inherited_details_block,own_details,commit_seq) FROM memory_records WHERE record_id='{new}'"
    );
    assert_eq!(
        texts(&f, &row).await,
        [json!([
            "human",
            "active",
            null,
            null,
            null,
            old,
            "previous: machine fact",
            "by hand",
            2
        ])
        .to_string()]
    );
    assert_eq!(
        texts(
            &f,
            &format!(
                "SELECT json_array(state,ended_seq) FROM memory_records WHERE record_id='{old}'"
            )
        )
        .await,
        [r#"["superseded",2]"#]
    );
    assert_eq!(
        texts(
            &f,
            &format!("SELECT json_array(dst_kind,dst_id) FROM dependencies WHERE src_id='{new}'")
        )
        .await,
        [json!(["memory_record", old]).to_string()]
    );
    assert_eq!(
        texts(
            &f,
            "SELECT json_array(op,actor,record_id) FROM memory_diff_events WHERE commit_seq=2"
        )
        .await,
        [json!(["correct", "admin", new]).to_string()]
    );
    assert_eq!(
        texts(
            &f,
            &format!("SELECT token FROM memory_token_postings WHERE record_id='{new}' AND token IN ('human','hand','machine') ORDER BY token")
        )
        .await,
        ["hand", "human", "machine"]
    );
    assert_eq!(
        texts(
            &f,
            "SELECT json_array(current_seq,record_count,active_count,session_active_count) FROM memory_banks"
        )
        .await,
        ["[2,2,1,1]"]
    );
    // An omitted `own_details` is stored as NULL.
    let mut bare = request(&f, "k2", &new, "shorter");
    bare.own_details = None;
    let bare = correct(&f, &bare).await;
    assert_eq!(
        texts(
            &f,
            &format!(
                "SELECT json_array(own_details) FROM memory_records WHERE record_id='{}'",
                bare.record.record_id
            )
        )
        .await,
        ["[null]"]
    );
}

#[tokio::test]
async fn the_same_key_replays_and_another_payload_is_refused() {
    let f = fixture().await;
    let old = record(&f, "project", "machine fact").await;
    let first = request(&f, "k1", &old, "human fact");
    let response = correct(&f, &first).await;
    let before = state(&f).await;
    // The target is no longer active, and the replay still answers.
    let again = correct(&f, &first).await;
    assert!(again.replayed);
    assert_eq!(again.record, response.record);
    assert_eq!(again.commit_seq, response.commit_seq);
    assert_eq!(state(&f).await, before);
    let other = request(&f, "k1", &old, "another fact");
    assert!(matches!(
        store_error(&f, &admin("n"), &other).await,
        Error::Conflict(_)
    ));
}

#[tokio::test]
async fn only_an_active_record_of_the_named_bank_is_corrected() {
    let f = fixture().await;
    let old = record(&f, "project", "machine fact").await;
    let mut session = f.store.session().await.unwrap();
    let other = session
        .create_memory_bank(
            &admin("n"),
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "second".into(),
                repo_id: "repo".into(),
                bank_label: "other".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    let mut foreign = request(&f, "k1", &old, "x");
    foreign.bank_id = other.bank_id;
    refused(&f, &foreign, "source_not_active").await;
    refused(
        &f,
        &request(&f, "k1", "rec_absent", "x"),
        "source_not_active",
    )
    .await;

    let before = state(&f).await;
    let host = Context::new("n", "host-1", Role::Host).unwrap();
    assert!(matches!(
        store_error(&f, &host, &request(&f, "k1", &old, "x")).await,
        Error::Forbidden
    ));
    assert!(matches!(
        store_error(&f, &admin("other"), &request(&f, "k1", &old, "x")).await,
        Error::NotFound
    ));
    assert_eq!(state(&f).await, before);

    correct(&f, &request(&f, "k1", &old, "human fact")).await;
    refused(&f, &request(&f, "k2", &old, "x"), "source_not_active").await;
}

#[tokio::test]
async fn the_closure_of_the_new_version_is_bounded() {
    // The old record, its run and the snapshot are three nodes.
    let narrow = |nodes| {
        fixture_with(CapacityLimits {
            record_upstream_nodes: nodes,
            ..CapacityLimits::default()
        })
    };
    let f = narrow(3).await;
    let old = record(&f, "project", "machine fact").await;
    refused(&f, &request(&f, "k1", &old, "x"), "memory_closure_limit").await;
    let f = narrow(4).await;
    let old = record(&f, "project", "machine fact").await;
    correct(&f, &request(&f, "k1", &old, "x")).await;
}

#[tokio::test]
async fn an_archived_bank_and_a_full_bank_refuse() {
    let f = fixture().await;
    let old = record(&f, "project", "machine fact").await;
    execute(
        &f,
        &format!("UPDATE memory_banks SET record_count={MAX_MEMORY_RECORDS}"),
    )
    .await;
    let details = refused(
        &f,
        &request(&f, "k1", &old, "x"),
        "memory_capacity_exceeded",
    )
    .await;
    assert_eq!(details.unwrap()["limit_name"], "records_total");
    execute(&f, "UPDATE memory_banks SET record_count=1").await;

    let mut session = f.store.session().await.unwrap();
    session
        .archive_memory_bank(
            &admin("n"),
            &ArchiveBankRequest {
                request_key: "gone".into(),
                bank_id: f.bank.clone(),
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    refused(&f, &request(&f, "k1", &old, "x"), "source_not_active").await;
}

#[tokio::test]
async fn a_failure_in_the_last_steps_rolls_the_whole_correction_back() {
    let f = fixture().await;
    let old = record(&f, "project", "machine fact").await;
    for table in ["memory_token_postings", "idempotency"] {
        execute(
            &f,
            &format!("CREATE TRIGGER broken BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'broken'); END"),
        )
        .await;
        store_error(&f, &admin("n"), &request(&f, "k1", &old, "x")).await;
        execute(&f, "DROP TRIGGER broken").await;
    }
    correct(&f, &request(&f, "k1", &old, "x")).await;
}

#[tokio::test]
async fn later_ingests_skip_only_the_human_record() {
    let f = fixture().await;
    let old = record(&f, "project", "machine fact").await;
    let new = correct(&f, &request(&f, "k1", &old, "human fact"))
        .await
        .record
        .record_id;
    for round in 0..10 {
        let texts_of_round = [1, 2, 3, 4].map(|n| format!("round {round} fact {n}"));
        let items: Vec<(u32, &str)> = (1..=4)
            .zip(&texts_of_round)
            .map(|(n, text)| (n, text.as_str()))
            .collect();
        let response = ingest(&f, &input(&f, &format!("r{round}"), "project", &items)).await;
        assert_eq!(response.records.len(), 3);
        assert_eq!(
            response.gap_reasons,
            [format!("human_record_protected:{new}")]
        );
    }
    assert_eq!(
        texts(
            &f,
            &format!("SELECT json_array(state,narrative_summary) FROM memory_records WHERE record_id='{new}'")
        )
        .await,
        [r#"["active","human fact"]"#]
    );
}

#[tokio::test]
async fn revoking_the_source_run_takes_the_human_version_with_it() {
    let f = fixture().await;
    let old = record(&f, "project", "machine fact").await;
    let new = correct(&f, &request(&f, "k1", &old, "human fact"))
        .await
        .record
        .record_id;
    let status = revoke(&f, "n", "artifact", "run1").await.unwrap();
    // Refused before the cleanup reaches the record.
    refused(&f, &request(&f, "k2", &new, "x"), "source_not_active").await;
    assert_eq!(finish(&f, status).await.state, CleanupState::Complete);
    assert_eq!(
        texts(
            &f,
            &format!("SELECT json_array(state,narrative_summary,own_details,inherited_details_block) FROM memory_records WHERE record_id='{new}'")
        )
        .await,
        [r#"["revoked",null,null,null]"#]
    );
    assert!(
        texts(
            &f,
            &format!("SELECT token FROM memory_token_postings WHERE record_id='{new}'")
        )
        .await
        .is_empty()
    );
}
