//! A memory record as a revocable source and the cleanup of what a revocation
//! reaches (plan2:A1-09, plan2:A1-19, plan2:D-63, plan2:D-104, plan2:AM-39,
//! plan2:RV-47).
use evo_core::evidence::{Purpose, RevocableSourceKind};
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Role, hash};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, CleanupStatus, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ids::extracted_record_id;
use evo_storage::memory::ingest::{CodeRoundInput, IngestCandidate, IngestInput, IngestResponse};
use evo_storage::projection::{
    CandidateProjectionInput, ReportKind, ReportProjectionInput, backfill_projections,
};
use evo_storage::revocation::{RevocationCause, RevocationFinding};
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
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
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

fn input(f: &Fixture, ingest_id: &str, summary: &str) -> IngestInput {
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
        candidates: vec![IngestCandidate {
            signal_sha256: hash(b"signal"),
            narrative_summary: summary.into(),
            own_details: Some(format!("details of {summary}")),
        }],
        code_round: None,
    }
}

async fn ingest(f: &Fixture, input: &IngestInput) -> Result<IngestResponse, MemoryError> {
    let host = Context::new("n", "host-1", Role::Host).unwrap();
    let mut session = f.store.session().await.unwrap();
    let out = session
        .ingest_memory_trace(
            ExtractionPermit::test_only_bypass_kill_switch(),
            &host,
            input,
        )
        .await;
    session.commit().await.unwrap();
    out
}

async fn record(f: &Fixture, ingest_id: &str, summary: &str) -> String {
    let response = ingest(f, &input(f, ingest_id, summary)).await.unwrap();
    response.records[0].record_id.clone()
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

async fn upstream(f: &Fixture, kind: &str, id: &str) -> Option<RevocationFinding> {
    let mut session = f.store.session().await.unwrap();
    session
        .revocation_upstream(&admin("n"), &[(kind.into(), id.into())], 100)
        .await
        .unwrap()
}

/// What the plain upstream reader says of the record node: revoked, redacted.
async fn plain(f: &Fixture, root: (&str, &str), record: &str) -> (bool, bool) {
    let mut session = f.store.session().await.unwrap();
    let nodes = session
        .upstream_closure(&admin("n"), &[root], 100)
        .await
        .unwrap();
    let node = nodes
        .iter()
        .find(|node| node.kind == "memory_record" && node.id == record)
        .expect("the record is in the closure");
    (node.tombstone.is_some(), node.redacted)
}

fn finding(id: &str, cause: RevocationCause) -> Option<RevocationFinding> {
    Some(RevocationFinding {
        kind: "memory_record".into(),
        id: id.into(),
        cause,
    })
}

#[tokio::test]
async fn a_directly_revoked_record_revokes_every_dependent() {
    let f = fixture().await;
    let first = record(&f, "i1", "one").await;
    let second = record(&f, "i2", "two").await;
    put(&f, "artifact", "derived", &json!({"id": "derived"})).await;
    edge(&f, ("artifact", "derived"), ("memory_record", &first)).await;
    assert_eq!(upstream(&f, "memory_record", &second).await, None);

    let status = revoke(&f, "n", "memory_record", &first).await.unwrap();
    assert_eq!(status.source.kind, "memory_record");
    let again = revoke(&f, "n", "memory_record", &first).await.unwrap();
    assert_eq!(again.job_id, status.job_id);

    let revoked = finding(&first, RevocationCause::Revoked);
    for (kind, id) in [("memory_record", second.as_str()), ("artifact", "derived")] {
        assert_eq!(upstream(&f, kind, id).await, revoked, "{id}");
        assert_eq!(plain(&f, (kind, id), &first).await, (true, false), "{id}");
    }
    let mut session = f.store.session().await.unwrap();
    assert_eq!(
        session
            .revocation_dependency(&admin("n"), "memory_record", &first)
            .await
            .unwrap(),
        revoked
    );
    session.commit().await.unwrap();

    // The record is cleaned; the job still stops at the dependent artifact,
    // whose schema no cleanup knows.
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Failed);
    assert!(
        done.last_error
            .unwrap()
            .starts_with("blocked_unknown_scope:artifact")
    );
    assert_eq!(state_of(&f, &first).await, "revoked");
    // The second is a later version of the first.
    assert_eq!(state_of(&f, &second).await, "revoked");
}

#[tokio::test]
async fn a_run_cleanup_completes_once_the_derived_record_is_cleaned() {
    let f = fixture().await;
    let id = record(&f, "i1", "one").await;
    let status = revoke(&f, "n", "artifact", "run1").await.unwrap();
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_eq!(state_of(&f, &id).await, "revoked");
}

#[tokio::test]
async fn a_revoked_row_counts_as_redacted() {
    let f = fixture().await;
    let id = record(&f, "i1", "one").await;
    let mut connection = connect(&f).await;
    sqlx::query("UPDATE memory_records SET state='revoked', ended_seq=commit_seq+1")
        .execute(&mut connection)
        .await
        .unwrap();
    let redacted = finding(&id, RevocationCause::Redacted);
    assert_eq!(upstream(&f, "memory_record", &id).await, redacted);
    assert_eq!(plain(&f, ("memory_record", &id), &id).await, (false, true));
    let mut session = f.store.session().await.unwrap();
    assert_eq!(
        session
            .revocation_dependency(&admin("n"), "memory_record", &id)
            .await
            .unwrap(),
        redacted
    );
}

#[tokio::test]
async fn a_record_exists_when_its_row_does() {
    let f = fixture().await;
    let id = record(&f, "i1", "one").await;
    for (artifact, target, live) in [("known", id.as_str(), true), ("unknown", "absent", false)] {
        put(&f, "artifact", artifact, &json!({"id": artifact})).await;
        edge(&f, ("artifact", artifact), ("memory_record", target)).await;
        // The walk below a record reaches run1, which names a snapshot.
        put(&f, "artifact", "snapshot", &json!({"id": "snapshot"})).await;
        let mut session = f.store.session().await.unwrap();
        assert_eq!(
            session
                .seed_reset_closure_live(&admin("n"), artifact)
                .await
                .unwrap(),
            live,
            "{artifact}"
        );
    }
}

fn trusted_run(id: &str) -> Value {
    let body = b"trusted body".to_vec();
    json!({
        "schema_version": "rsia.optimization.source.v1",
        "record": {
            "id": id, "body": body, "parent_family": "family", "task_origin": "trusted_run",
            "execution_attestation": "trusted_host", "purpose": Purpose::Development,
        },
        "trace": {"run_id": id, "parent_family": "family", "source_digest": hash(&body),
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

async fn live(f: &Fixture) -> bool {
    let mut session = f.store.session().await.unwrap();
    session
        .ensure_revocation_namespace_live(&admin("n"))
        .await
        .is_ok()
}

#[tokio::test]
async fn a_record_that_shares_its_id_with_another_source_isolates_the_namespace() {
    type Body = fn(&str) -> Value;
    for (kind, body) in [
        ("run", trusted_run as Body),
        ("artifact", import_source as Body),
    ] {
        let f = fixture().await;
        let id = record(&f, "i1", "one").await;
        // An object that is no registered source is a different object.
        put(&f, "candidate", &id, &json!({"id": id})).await;
        put(&f, kind, &id, &json!({"id": id})).await;
        assert!(live(&f).await, "{kind}");
        put(&f, kind, &id, &body(&id)).await;
        assert!(!live(&f).await, "{kind}");
        let mut session = f.store.session().await.unwrap();
        assert!(
            !session
                .revocation_sources_live(&admin("n"), &[("artifact".into(), "other".into())])
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn another_namespace_neither_revokes_nor_collides_with_the_record() {
    let f = fixture().await;
    let id = record(&f, "i1", "one").await;
    let before = counts(&f).await;
    let refused = revoke(&f, "other", "memory_record", &id).await;
    assert!(matches!(refused, Err(Error::NotFound)), "{refused:?}");
    assert_eq!(counts(&f).await, before);
    let mut session = f.store.session().await.unwrap();
    let other = admin("other");
    assert!(
        !session
            .registered_revocable_source(&other, RevocableSourceKind::MemoryRecord, &id)
            .await
            .unwrap()
    );
    session
        .put(&other, "run", &id, "admin", &trusted_run(&id))
        .await
        .unwrap();
    session
        .ensure_revocation_namespace_live(&other)
        .await
        .unwrap();
}

/// A row under an id the product never writes.
async fn foreign_form_record(f: &Fixture, of: &str, id: &str, state: &str) {
    let mut connection = connect(f).await;
    sqlx::query(
        "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,narrative_summary,content_sha256,run_id,commit_seq,ended_seq,created_at_ms)
         SELECT ?,bank_id,'lin_'||?,signal_sha256,scope_id,kind,?,narrative_summary,content_sha256,run_id,(SELECT MAX(commit_seq)+1 FROM memory_records),CASE WHEN ?='active' THEN NULL ELSE (SELECT MAX(commit_seq)+2 FROM memory_records) END,created_at_ms
         FROM memory_records WHERE record_id=?",
    )
    .bind(id)
    .bind(id)
    .bind(state)
    .bind(state)
    .bind(of)
    .execute(&mut connection)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_record_id_of_another_form_is_no_source_but_is_still_judged() {
    let f = fixture().await;
    let real = record(&f, "i1", "one").await;
    let upper = format!("rec_{}", "A".repeat(32));
    for (other, state) in [
        ("record-1", "active"),
        ("rec_short", "revoked"),
        (upper.as_str(), "active"),
    ] {
        foreign_form_record(&f, &real, other, state).await;
        let before = counts(&f).await;
        let refused = revoke(&f, "n", "memory_record", other).await;
        assert!(matches!(refused, Err(Error::NotFound)), "{refused:?}");
        assert_eq!(counts(&f).await, before);
        // No registered source, so no collision either.
        put(&f, "run", other, &trusted_run(other)).await;
        assert!(live(&f).await, "{other}");
    }
    let revoked = finding("rec_short", RevocationCause::Redacted);
    assert_eq!(upstream(&f, "memory_record", "rec_short").await, revoked);
    put(
        &f,
        "tombstone",
        "record-1",
        &json!({"id": "record-1", "schema_version": "rsia.revoke_tombstone.v1",
            "source_kind": "memory_record", "reason": "fixture", "watermark_seq": 1,
            "watermark_digest": hash(b"watermark"), "created_at": 1}),
    )
    .await;
    assert_eq!(
        upstream(&f, "memory_record", "record-1").await,
        finding("record-1", RevocationCause::Revoked)
    );
}

#[tokio::test]
async fn a_tombstone_of_a_record_is_named_to_a_request_for_the_other_kind() {
    let f = fixture().await;
    let id = record(&f, "i1", "one").await;
    revoke(&f, "n", "memory_record", &id).await.unwrap();
    put(&f, "run", &id, &trusted_run(&id)).await;
    let before = counts(&f).await;
    let refused = revoke(&f, "n", "run", &id).await;
    assert!(
        matches!(&refused, Err(Error::Conflict(m)) if m.contains("already revoked as memory_record")),
        "{refused:?}"
    );
    assert_eq!(counts(&f).await, before);
}

#[tokio::test]
async fn an_ingest_never_writes_a_record_under_the_id_of_another_source() {
    type Body = fn(&str) -> Value;
    for (kind, body) in [
        ("run", trusted_run as Body),
        ("artifact", import_source as Body),
    ] {
        let f = fixture().await;
        let id = extracted_record_id(&f.bank, &f.epoch, "i1", &hash(b"signal")).unwrap();
        put(&f, kind, &id, &body(&id)).await;
        let before = counts(&f).await;
        let refused = ingest(&f, &input(&f, "i1", "one")).await;
        assert!(
            matches!(&refused, Err(MemoryError::Store(Error::Conflict(_)))),
            "{kind}: {refused:?}"
        );
        assert_eq!(counts(&f).await, before, "{kind}");
    }
}

/// Rows of a query that returns one JSON text per row.
async fn rows(f: &Fixture, sql: &str) -> Vec<Value> {
    let mut connection = connect(f).await;
    sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_all(&mut connection)
        .await
        .unwrap()
        .iter()
        .map(|row| serde_json::from_str(row).unwrap())
        .collect()
}

async fn execute(f: &Fixture, sql: &str) {
    let mut connection = connect(f).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut connection)
        .await
        .unwrap();
}

async fn state_of(f: &Fixture, record: &str) -> String {
    let mut connection = connect(f).await;
    sqlx::query_scalar("SELECT state FROM memory_records WHERE record_id=?")
        .bind(record)
        .fetch_one(&mut connection)
        .await
        .unwrap()
}

const RECORDS: &str = "SELECT json_object('id',record_id,'state',state,'commit',commit_seq,'ended',ended_seq,'summary',narrative_summary,'details',own_details,'inherited',inherited_details_block,'digest',content_sha256,'signal',signal_sha256,'lineage',lineage_id,'run',run_id,'ingest',ingest_id) FROM memory_records ORDER BY commit_seq";
const POSTINGS: &str = "SELECT json_object('id',record_id,'n',COUNT(*)) FROM memory_token_postings GROUP BY record_id ORDER BY record_id";
const ROUNDS: &str = "SELECT json_object('run',t.run_id,'step',t.step_key,'seq',r.round_seq,'record',r.record_id,'patch',CAST(r.patch_blob AS TEXT),'exact',r.exact_replayable,'original',r.original_patch_sha256) FROM code_rounds r JOIN code_threads t ON t.thread_id=r.thread_id ORDER BY t.run_id,t.step_key,r.round_seq";
const EVENTS: &str = "SELECT json_object('seq',commit_seq,'op',op,'id',record_id,'actor',actor,'digest',payload_sha256) FROM memory_diff_events ORDER BY commit_seq";
const BANK: &str = "SELECT json_object('seq',current_seq,'records',record_count,'active',active_count,'session',session_active_count) FROM memory_banks";
const RECOUNT: &str = "SELECT json_object('seq',(SELECT MAX(commit_seq) FROM memory_diff_events),'records',COUNT(*),'active',COALESCE(SUM(state='active'),0),'session',COALESCE(SUM(state='active' AND scope_id GLOB 'sess:*'),0)) FROM memory_records";
/// What a cleanup leaves as it was.
const KEPT: &str = "SELECT json_object('ingests',(SELECT json_group_array(json_array(ingest_id,run_id,payload_sha256,first_response_json)) FROM memory_ingests),'threads',(SELECT json_group_array(json_array(thread_id,run_id,state)) FROM code_threads))";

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

async fn second_run(f: &Fixture) {
    put(
        f,
        "artifact",
        "run2",
        &json!({"id": "run2", "owner": "agent", "goal": "g", "snapshot_id": "snapshot",
            "improver_version": "unavailable", "capabilities": [], "status": "prepared",
            "source": "trusted_host_snapshot", "created_at": 1,
            "host_class": "claude", "ingress": "http"}),
    )
    .await;
    edge(f, ("artifact", "run2"), ("artifact", "snapshot")).await;
}

/// One ingest of `run` with a round of `step`; the record it wrote, if any.
async fn traced(
    f: &Fixture,
    run: &str,
    ingest_id: &str,
    scope: &str,
    signal: &str,
    summary: &str,
    step: &str,
) -> Option<String> {
    let mut request = input(f, ingest_id, summary);
    request.run_id = run.into();
    request.scope_id = scope.into();
    request.candidates[0].signal_sha256 = hash(signal.as_bytes());
    request.code_round = Some(round(step));
    let response = ingest(f, &request).await.unwrap();
    response.records.first().map(|r| r.record_id.clone())
}

struct Traced {
    /// Superseded by `second`, which carries its summary forward.
    first: String,
    second: String,
    session: String,
    other: String,
}

/// Records and rounds of `run1`, one of them without a record, and of `run2`.
async fn traces(f: &Fixture) -> Traced {
    second_run(f).await;
    let first = traced(f, "run1", "i1", "project", "a", "one", "s1").await;
    let second = traced(f, "run1", "i2", "project", "a", "two", "s1").await;
    // Nothing new to say: the round has no record.
    assert_eq!(
        traced(f, "run1", "i3", "project", "a", "two", "s2").await,
        None
    );
    let session = traced(f, "run1", "i4", "sess:1", "b", "three", "s3").await;
    let other = traced(f, "run2", "i5", "project", "c", "four", "s1").await;
    execute(f, "INSERT INTO idempotency(namespace,actor,operation,request_key,payload_hash,subject_id,response) VALUES('n','admin','op','k1','h','run1','{\"goal\":\"g\"}'),('n','admin','op','k2','h','run2','{\"goal\":\"g\"}')").await;
    Traced {
        first: first.unwrap(),
        second: second.unwrap(),
        session: session.unwrap(),
        other: other.unwrap(),
    }
}

const IDEMPOTENCY: &str = "SELECT json_array(subject_id,response,redacted) FROM idempotency WHERE operation='op' ORDER BY subject_id";

fn lose_patch(round: &mut Value) {
    round["patch"] = Value::Null;
    round["exact"] = json!(0);
}

/// The rows as the cleanup of `revoked` must leave them.
fn cleaned(records: &[Value], revoked: &[(&str, u64)]) -> Vec<Value> {
    let mut out = records.to_vec();
    for row in &mut out {
        let Some((_, seq)) = revoked.iter().find(|(id, _)| row["id"] == *id) else {
            continue;
        };
        row["state"] = json!("revoked");
        if row["ended"].is_null() {
            row["ended"] = json!(seq);
        }
        for text in ["summary", "details", "inherited"] {
            row[text] = Value::Null;
        }
    }
    out
}

/// One `revoke` event per record, numbered on from `before`.
fn revoke_events(f: &Fixture, events: &[Value], before: usize) -> Vec<(String, u64)> {
    events[before..]
        .iter()
        .enumerate()
        .map(|(place, event)| {
            let id = event["id"].as_str().unwrap();
            assert_eq!(event["op"], "revoke");
            assert_eq!(event["seq"], json!(before + place + 1));
            assert_eq!(event["actor"], "admin");
            let digest = evo_core::canonical_fingerprint(&json!({
                "schema": "rsia.memory_record_revoke.v1", "bank_id": f.bank, "record_id": id}))
            .unwrap();
            assert_eq!(event["digest"], digest);
            (id.to_owned(), event["seq"].as_u64().unwrap())
        })
        .collect()
}

fn seqs(revoked: &[(String, u64)]) -> Vec<(&str, u64)> {
    revoked
        .iter()
        .map(|(id, seq)| (id.as_str(), *seq))
        .collect()
}

fn ids(revoked: &[(String, u64)]) -> std::collections::BTreeSet<&str> {
    revoked.iter().map(|(id, _)| id.as_str()).collect()
}

#[tokio::test]
async fn a_revoked_run_leaves_no_content_of_its_records_and_rounds() {
    let f = fixture().await;
    let t = traces(&f).await;
    let records = rows(&f, RECORDS).await;
    assert!(
        records
            .iter()
            .all(|row| row["summary"].is_string() && row["details"].is_string())
    );
    assert!(records[1]["inherited"].is_string());
    let events = rows(&f, EVENTS).await;
    let postings = rows(&f, POSTINGS).await;
    let rounds = rows(&f, ROUNDS).await;
    assert!(rounds.iter().any(|row| row["record"].is_null()));
    let kept = rows(&f, KEPT).await;

    let status = revoke(&f, "n", "artifact", "run1").await.unwrap();
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");

    let after = rows(&f, EVENTS).await;
    assert_eq!(after[..events.len()], events);
    let revoked = revoke_events(&f, &after, events.len());
    assert_eq!(
        ids(&revoked),
        [&t.first, &t.second, &t.session].map(String::as_str).into()
    );
    let now = rows(&f, RECORDS).await;
    assert_eq!(now, cleaned(&records, &seqs(&revoked)));
    assert!(
        now[1]["summary"].is_null() && now[1]["details"].is_null() && now[1]["inherited"].is_null()
    );
    assert_eq!(now[3], records[3]);
    // The superseded record keeps the end it already had.
    assert_eq!(now[0]["ended"], records[1]["commit"]);
    assert_eq!(
        rows(&f, POSTINGS).await,
        postings
            .into_iter()
            .filter(|row| row["id"] == t.other.as_str())
            .collect::<Vec<_>>()
    );
    let expected: Vec<Value> = rounds
        .into_iter()
        .map(|mut row| {
            if row["run"] == "run1" {
                lose_patch(&mut row);
            }
            row
        })
        .collect();
    assert_eq!(rows(&f, ROUNDS).await, expected);
    assert_eq!(rows(&f, BANK).await, rows(&f, RECOUNT).await);
    assert_eq!(rows(&f, KEPT).await, kept);
    assert_eq!(
        rows(&f, "SELECT json_array(COUNT(*)) FROM skill_fts").await,
        [json!([0])]
    );
    assert_eq!(
        rows(&f, IDEMPOTENCY).await,
        [
            json!(["run1", "null", 1]),
            json!(["run2", "{\"goal\":\"g\"}", 0])
        ]
    );
}

#[tokio::test]
async fn a_revoked_record_takes_its_later_versions_and_no_other_content() {
    let f = fixture().await;
    let t = traces(&f).await;
    let records = rows(&f, RECORDS).await;
    assert!(
        records
            .iter()
            .all(|row| row["summary"].is_string() && row["details"].is_string())
    );
    assert!(records[1]["inherited"].is_string());
    let events = rows(&f, EVENTS).await;
    let rounds = rows(&f, ROUNDS).await;
    let idempotency = rows(&f, IDEMPOTENCY).await;

    let status = revoke(&f, "n", "memory_record", &t.first).await.unwrap();
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");

    let after = rows(&f, EVENTS).await;
    let revoked = revoke_events(&f, &after, events.len());
    assert_eq!(
        ids(&revoked),
        [&t.first, &t.second].map(String::as_str).into()
    );
    let now = rows(&f, RECORDS).await;
    assert_eq!(now, cleaned(&records, &seqs(&revoked)));
    assert!(
        now[1]["summary"].is_null() && now[1]["details"].is_null() && now[1]["inherited"].is_null()
    );
    assert_eq!(now[2], records[2]);
    assert_eq!(now[3], records[3]);
    let expected: Vec<Value> = rounds
        .into_iter()
        .map(|mut row| {
            if row["record"] == t.first.as_str() || row["record"] == t.second.as_str() {
                lose_patch(&mut row);
            }
            row
        })
        .collect();
    assert_eq!(rows(&f, ROUNDS).await, expected);
    assert!(
        expected
            .iter()
            .any(|row| row["record"].is_null() && row["patch"].is_string())
    );
    assert_eq!(rows(&f, BANK).await, rows(&f, RECOUNT).await);
    assert_eq!(rows(&f, IDEMPOTENCY).await, idempotency);
    assert_eq!(
        rows(&f, "SELECT json_array(COUNT(*)) FROM skill_fts").await,
        [json!([0])]
    );
}

#[tokio::test]
async fn an_archived_bank_is_cleaned_too() {
    let f = fixture().await;
    let id = record(&f, "i1", "one").await;
    let mut session = f.store.session().await.unwrap();
    session
        .archive_memory_bank(
            &admin("n"),
            &ArchiveBankRequest {
                request_key: "archive".into(),
                bank_id: f.bank.clone(),
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    let status = revoke(&f, "n", "memory_record", &id).await.unwrap();
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_eq!(state_of(&f, &id).await, "revoked");
    assert_eq!(rows(&f, BANK).await, rows(&f, RECOUNT).await);
    assert!(rows(&f, POSTINGS).await.is_empty());
}

#[tokio::test]
async fn the_tombstone_and_the_watermark_are_written_together_and_before_the_cleanup() {
    let f = fixture().await;
    let id = record(&f, "i1", "one").await;
    let written = "SELECT json_array((SELECT seq FROM revoke_watermark WHERE namespace='n'),(SELECT COUNT(*) FROM objects WHERE kind='tombstone'),(SELECT COUNT(*) FROM revoke_cleanup_jobs))";
    let before = rows(&f, written).await;
    let records = rows(&f, RECORDS).await;
    for commit in [false, true] {
        let mut session = f.store.session().await.unwrap();
        let source = TypedObjectRef {
            kind: "memory_record".into(),
            id: id.clone(),
        };
        LifecycleStore::begin_revoke_in_session(&admin("n"), &mut session, source, "revoked", 7)
            .await
            .unwrap();
        if commit {
            session.commit().await.unwrap();
        } else {
            drop(session);
            assert_eq!(rows(&f, written).await, before);
        }
    }
    assert_eq!(rows(&f, written).await, [json!([1, 1, 1])]);
    assert_eq!(rows(&f, RECORDS).await, records);
}

#[tokio::test]
async fn a_page_is_bounded_and_the_cleanup_resumes_after_a_restart() {
    let mut f = fixture().await;
    let mut request = input(&f, "i1", "one");
    let details: String = (0..1300)
        .map(|i| char::from_u32(0x4E00 + i).unwrap())
        .collect();
    request.candidates[0].own_details = Some(details);
    request.code_round = Some(round("s1"));
    let id = ingest(&f, &request).await.unwrap().records[0]
        .record_id
        .clone();
    execute(&f, "INSERT INTO code_rounds(thread_id,bank_id,round_seq,pre_tree_sha,post_tree_sha,patch_blob,original_patch_sha256,exact_replayable,gap_reasons_json,recorded_at_ms)
        WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM n WHERE i<1201)
        SELECT thread_id,bank_id,i,pre_tree_sha,post_tree_sha,patch_blob,original_patch_sha256,exact_replayable,gap_reasons_json,recorded_at_ms FROM code_rounds,n WHERE round_seq=1").await;
    let left = "SELECT json_array((SELECT COUNT(*) FROM memory_token_postings),(SELECT COUNT(*) FROM code_rounds WHERE patch_blob IS NOT NULL))";
    let total = |row: &[Value]| row[0][0].as_u64().unwrap() + row[0][1].as_u64().unwrap();
    let mut remaining = total(&rows(&f, left).await);
    assert!(remaining > 3000, "{remaining}");

    let mut status = revoke(&f, "n", "artifact", "run1").await.unwrap();
    let mut pages = 0;
    for now in 8..80 {
        status = LifecycleStore::cleanup_step(&admin("n"), &f.store, &status.job_id, 16, now)
            .await
            .unwrap();
        let next = total(&rows(&f, left).await);
        assert!(remaining - next <= 500, "{remaining} {next}");
        if next < remaining {
            pages += 1;
        }
        remaining = next;
        if status.state == CleanupState::Complete {
            break;
        }
        assert_eq!(status.state, CleanupState::Running, "{status:?}");
        f.store.close().await;
        f.store = Store::open(&f.path).await.unwrap();
    }
    assert_eq!(status.state, CleanupState::Complete, "{status:?}");
    assert_eq!(remaining, 0);
    assert!(pages > 6, "{pages}");
    assert_eq!(state_of(&f, &id).await, "revoked");
    assert_eq!(rows(&f, BANK).await, rows(&f, RECOUNT).await);

    // The pages of the same job run again change no memory row.
    let memory = [RECORDS, ROUNDS, EVENTS, BANK];
    let mut before = Vec::new();
    for sql in memory {
        before.push(rows(&f, sql).await);
    }
    execute(&f, "UPDATE revoke_cleanup_frontier SET expanded=0,cursor_src_kind=NULL,cursor_src_id=NULL; UPDATE revoke_cleanup_jobs SET state='running'").await;
    for now in 80..100 {
        status = LifecycleStore::cleanup_step(&admin("n"), &f.store, &status.job_id, 16, now)
            .await
            .unwrap();
        if status.state == CleanupState::Complete {
            break;
        }
    }
    assert_eq!(status.state, CleanupState::Complete, "{status:?}");
    for (sql, rows_before) in memory.into_iter().zip(before) {
        assert_eq!(rows(&f, sql).await, rows_before);
    }
}

/// Every column of the rounds of one run in the banks of one namespace.
async fn all_rounds(f: &Fixture, namespace: &str, run: &str) -> Vec<Value> {
    rows(f, &format!("SELECT json_array(r.thread_id,r.bank_id,r.round_seq,r.record_id,r.pre_tree_sha,r.post_tree_sha,r.worktree_side,r.worktree_state_sha256,r.original_patch_sha256,r.redacted_patch_sha256,hex(r.patch_blob),r.exact_replayable,r.gap_reasons_json,r.recorded_at_ms) FROM code_rounds r JOIN code_threads t ON t.thread_id=r.thread_id JOIN memory_banks b ON b.bank_id=t.bank_id WHERE b.namespace='{namespace}' AND t.run_id='{run}' ORDER BY r.thread_id,r.round_seq")).await
}

/// The same rows once their patches are gone.
fn without_patches(rounds: &[Value]) -> Vec<Value> {
    let mut out = rounds.to_vec();
    for row in &mut out {
        row[10] = json!("");
        row[11] = json!(0);
    }
    out
}

fn has_patches(rounds: &[Value]) -> bool {
    !rounds.is_empty() && rounds.iter().all(|row| row[10] != "" && row[11] == 1)
}

/// A service run with a snapshot of its own, which can be made to read a record.
async fn reader(f: &Fixture, id: &str, extra: Option<&str>) {
    let snapshot = format!("snapshot_{id}");
    let mut body = json!({"id": id, "owner": "agent", "goal": "g", "snapshot_id": snapshot,
        "improver_version": "unavailable", "capabilities": [], "status": "prepared",
        "source": "trusted_host_snapshot", "created_at": 1,
        "host_class": "claude", "ingress": "http"});
    if let Some(key) = extra {
        body[key] = json!(1);
    }
    if extra.is_some() {
        let mut session = f.store.session().await.unwrap();
        match session
            .put(&admin("n"), "artifact", id, "admin", &body)
            .await
        {
            Ok(()) => session.commit().await.unwrap(),
            Err(Error::Conflict(msg))
                if msg == "service run current form is immutable in place" =>
            {
                drop(session);
                let mut conn = SqliteConnection::connect(&format!("sqlite://{}", f.path.display()))
                    .await
                    .unwrap();
                let changed = sqlx::query(
                    "UPDATE objects SET owner='admin', body=?, revision=revision+1
                     WHERE namespace='n' AND kind='artifact' AND id=?",
                )
                .bind(body.to_string())
                .bind(id)
                .execute(&mut conn)
                .await
                .unwrap();
                assert_eq!(changed.rows_affected(), 1);
                conn.close().await.unwrap();
            }
            Err(other) => panic!("unexpected put failure in reader fixture: {other:?}"),
        }
    } else {
        put(f, "artifact", id, &body).await;
    }
    edge(f, ("artifact", id), ("artifact", &snapshot)).await;
}

/// The edge a prepare that hands `record` to the run `id` will write.
async fn reads(f: &Fixture, id: &str, record: &str) {
    let snapshot = format!("snapshot_{id}");
    edge(f, ("artifact", &snapshot), ("memory_record", record)).await;
}

/// `run1` wrote the record; `run3` read it and has a round with a record and one
/// without; `run2` did not. The bank of namespace `m` holds a copy of every
/// thread and round.
async fn read_record(f: &Fixture) -> String {
    second_run(f).await;
    reader(f, "run3", None).await;
    let record = traced(f, "run1", "i1", "project", "a", "one", "s1")
        .await
        .unwrap();
    for (run, ingest_id, signal) in [("run3", "i2", "b"), ("run2", "i4", "c")] {
        traced(f, run, ingest_id, "project", signal, "new", "s1")
            .await
            .unwrap();
        let again = format!("{ingest_id}-again");
        assert_eq!(
            traced(f, run, &again, "project", signal, "new", "s2").await,
            None
        );
    }
    execute(
        f,
        "CREATE TABLE b AS SELECT * FROM memory_banks;
        UPDATE b SET bank_id='other-bank', namespace='m';
        INSERT INTO memory_banks SELECT * FROM b;
        CREATE TABLE t AS SELECT * FROM code_threads;
        UPDATE t SET bank_id='other-bank', thread_id='thr_x'||substr(thread_id,6);
        INSERT INTO code_threads SELECT * FROM t;
        CREATE TABLE r AS SELECT * FROM code_rounds;
        UPDATE r SET bank_id='other-bank', thread_id='thr_x'||substr(thread_id,6), record_id=NULL;
        INSERT INTO code_rounds SELECT * FROM r;
        DROP TABLE b; DROP TABLE t; DROP TABLE r;",
    )
    .await;
    reads(f, "run3", &record).await;
    record
}

struct Rounds {
    reader: Vec<Value>,
    outside: Vec<Value>,
    other: Vec<Vec<Value>>,
}

async fn read_rounds(f: &Fixture) -> Rounds {
    let mut other = Vec::new();
    for run in ["run1", "run2", "run3"] {
        other.push(all_rounds(f, "m", run).await);
    }
    Rounds {
        reader: all_rounds(f, "n", "run3").await,
        outside: all_rounds(f, "n", "run2").await,
        other,
    }
}

/// The reader lost every patch; nothing else of `before` changed.
async fn assert_only_the_reader_cleaned(f: &Fixture, before: &Rounds) {
    let now = read_rounds(f).await;
    assert_eq!(now.reader.len(), 2);
    assert!(now.reader.iter().any(|row| row[3].is_null()));
    assert_eq!(now.reader, without_patches(&before.reader));
    assert_eq!(now.outside, before.outside);
    assert_eq!(now.other, before.other);
}

#[tokio::test]
async fn a_run_that_read_a_revoked_record_loses_every_patch_of_its_rounds() {
    let f = fixture().await;
    let record = read_record(&f).await;
    let before = read_rounds(&f).await;
    assert!(has_patches(&before.reader) && has_patches(&before.outside));
    assert!(before.other.iter().all(|rounds| has_patches(rounds)));

    let status = revoke(&f, "n", "memory_record", &record).await.unwrap();
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_only_the_reader_cleaned(&f, &before).await;
}

#[tokio::test]
async fn a_run_that_read_a_revoked_record_also_redacts_its_idempotency_row() {
    let f = fixture().await;
    let record = read_record(&f).await;
    execute(
        &f,
        "INSERT INTO idempotency(namespace,actor,operation,request_key,payload_hash,subject_id,response) VALUES\
         ('n','admin','op','k1','h','run1','{\"goal\":\"g\"}'),\
         ('n','admin','op','k2','h','run2','{\"goal\":\"g\"}'),\
         ('n','admin','op','k3','h','run3','{\"goal\":\"g\"}')",
    )
    .await;

    let status = revoke(&f, "n", "memory_record", &record).await.unwrap();
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    // Pins current cleanup behavior: `run3` is in the downstream revocation
    // closure of `record`, so its `idempotency` row is redacted alongside its
    // content, while upstream `run1` and unrelated `run2` remain untouched.
    assert_eq!(
        rows(&f, IDEMPOTENCY).await,
        [
            json!(["run1", "{\"goal\":\"g\"}", 0]),
            json!(["run2", "{\"goal\":\"g\"}", 0]),
            json!(["run3", "null", 1]),
        ]
    );
}

#[tokio::test]
async fn a_restored_copy_with_the_tombstone_is_cleaned_the_same_way() {
    let f = fixture().await;
    let record = read_record(&f).await;
    let before = read_rounds(&f).await;
    let status = revoke(&f, "n", "memory_record", &record).await.unwrap();

    // A copy taken before the cleanup, which holds the tombstone and the job.
    let path = f.path.with_file_name("copy.sqlite3");
    execute(&f, &format!("VACUUM INTO '{}'", path.display())).await;
    let copy = Fixture {
        _dir: tempfile::tempdir().unwrap(),
        store: Store::open(&path).await.unwrap(),
        path,
        bank: f.bank.clone(),
        epoch: f.epoch.clone(),
    };
    for f in [&f, &copy] {
        let done = finish(f, status.clone()).await;
        assert_eq!(done.state, CleanupState::Complete, "{done:?}");
        assert_only_the_reader_cleaned(f, &before).await;
    }

    // Patches left beside content that is already redacted go on the next visit.
    execute(&f, "UPDATE code_rounds SET patch_blob=X'40', exact_replayable=1 WHERE thread_id IN (SELECT thread_id FROM code_threads WHERE run_id='run3' AND bank_id!='other-bank');
        UPDATE revoke_cleanup_frontier SET expanded=0,cursor_src_kind=NULL,cursor_src_id=NULL;
        UPDATE revoke_cleanup_jobs SET state='running'").await;
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_only_the_reader_cleaned(&f, &before).await;
}

#[tokio::test]
async fn the_rounds_of_a_reader_are_cleared_page_by_page() {
    let mut f = fixture().await;
    let record = read_record(&f).await;
    execute(&f, "INSERT INTO code_rounds(thread_id,bank_id,round_seq,pre_tree_sha,post_tree_sha,patch_blob,original_patch_sha256,exact_replayable,gap_reasons_json,recorded_at_ms)
        WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM n WHERE i<1201)
        SELECT r.thread_id,r.bank_id,i,pre_tree_sha,post_tree_sha,patch_blob,original_patch_sha256,exact_replayable,gap_reasons_json,recorded_at_ms FROM code_rounds r JOIN code_threads t ON t.thread_id=r.thread_id,n WHERE t.run_id='run3' AND t.step_key='s2' AND t.bank_id!='other-bank' AND r.round_seq=1").await;
    let outside = all_rounds(&f, "n", "run2").await;
    let left = "SELECT json_array(COUNT(*)) FROM code_rounds r JOIN code_threads t ON t.thread_id=r.thread_id WHERE t.run_id='run3' AND t.bank_id!='other-bank' AND r.patch_blob IS NOT NULL";
    let mut remaining = rows(&f, left).await[0][0].as_u64().unwrap();
    assert_eq!(remaining, 1202);

    let mut status = revoke(&f, "n", "memory_record", &record).await.unwrap();
    let mut pages = 0;
    for now in 8..60 {
        status = LifecycleStore::cleanup_step(&admin("n"), &f.store, &status.job_id, 16, now)
            .await
            .unwrap();
        let next = rows(&f, left).await[0][0].as_u64().unwrap();
        assert!(remaining - next <= 500, "{remaining} {next}");
        if next < remaining {
            pages += 1;
        }
        remaining = next;
        if status.state == CleanupState::Complete {
            break;
        }
        assert_eq!(status.state, CleanupState::Running, "{status:?}");
        f.store.close().await;
        f.store = Store::open(&f.path).await.unwrap();
    }
    assert_eq!(status.state, CleanupState::Complete, "{status:?}");
    assert_eq!(remaining, 0);
    assert!(pages >= 3, "{pages}");
    assert_eq!(all_rounds(&f, "n", "run2").await, outside);
    // One event for each node and each record, however many pages a node took.
    let counted = "SELECT json_array((SELECT COUNT(*) FROM revoke_cleanup_events WHERE event_kind='node_expanded'),(SELECT COUNT(*) FROM revoke_cleanup_frontier WHERE node_kind NOT GLOB '__*'),(SELECT COUNT(*) FROM memory_diff_events WHERE op='revoke'),(SELECT COUNT(*) FROM memory_records WHERE state='revoked'))";
    let counted = rows(&f, counted).await.remove(0);
    assert_eq!(counted[0], counted[1]);
    assert_eq!(counted[2], counted[3]);
}

#[tokio::test]
async fn a_reader_of_unknown_content_keeps_its_patches_and_stops_the_job() {
    let f = fixture().await;
    let record = record(&f, "i1", "one").await;
    // Write a round while `run4` is a valid service run, then give it one extra
    // field so cleanup does not recognize the stored run shape.
    reader(&f, "run4", None).await;
    // Nothing new to say, so only the run's own cleanup can reach the round.
    assert_eq!(
        traced(&f, "run4", "i2", "project", "signal", "one", "s1").await,
        None
    );
    reader(&f, "run4", Some("extra")).await;
    reads(&f, "run4", &record).await;
    let before = all_rounds(&f, "n", "run4").await;
    assert!(has_patches(&before));

    let status = revoke(&f, "n", "memory_record", &record).await.unwrap();
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Failed, "{done:?}");
    assert!(
        done.last_error
            .unwrap()
            .starts_with("blocked_unknown_scope:artifact")
    );
    assert_eq!(all_rounds(&f, "n", "run4").await, before);
}

#[tokio::test]
async fn revoking_a_memory_record_marks_closure_projections_revoked_and_keeps_skill_fts_empty() {
    let mut f = fixture().await;
    let rec = record(&f, "i1", "one").await;
    let parent_digest = hash(b"parent");
    let bundle_in = hash(b"bundle-in");
    let bundle_out = hash(b"bundle-out");
    let manifest_digest = hash(b"manifest");
    let rep_in = "ticket-in";
    let rep_out = "ticket-out";
    let rep_in_phys = format!(
        "e05-{}",
        evo_core::fingerprint(&("formal_evaluation_v2", rep_in)).unwrap()
    );
    let rep_out_phys = format!(
        "e05-{}",
        evo_core::fingerprint(&("formal_evaluation_v2", rep_out)).unwrap()
    );

    {
        let mut session = f.store.session().await.unwrap();
        let ctx = admin("n");
        for (cand_id, bundle, rep_id, rep_phys, link_record) in [
            ("cand-in", &bundle_in, rep_in, &rep_in_phys, true),
            ("cand-out", &bundle_out, rep_out, &rep_out_phys, false),
        ] {
            let cand_body = json!({
                "id": cand_id,
                "schema_version": "rsia.release_candidate.v2",
                "bundle_digest": bundle,
                "parent_digest": parent_digest,
                "profile_id": "default",
                "proposer_actor": "worker",
                "edit_manifest": {"files": []},
                "created_at": 1,
            });
            session
                .put(&ctx, "artifact", cand_id, "admin", &cand_body)
                .await
                .unwrap();
            if link_record {
                session
                    .put_edge(&ctx, "artifact", cand_id, "memory_record", &rec)
                    .await
                    .unwrap();
            }
            let rep_body = json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": rep_phys,
                "record_kind": "formal_evaluation_v2",
                "payload": {
                    "variant": "invalid",
                    "evidence_scope": "program_fixture",
                    "ticket_id": rep_id,
                    "ticket_digest": hash(rep_id.as_bytes()),
                    "reasons": ["revocation_projection_test"],
                }
            });
            session
                .put(&ctx, "artifact", rep_phys, "admin", &rep_body)
                .await
                .unwrap();
            session
                .put_edge(&ctx, "artifact", rep_phys, "artifact", cand_id)
                .await
                .unwrap();
            let rep_digest = evo_core::canonical_fingerprint(&rep_body).unwrap();
            session
                .project_candidate_staged(
                    &ctx,
                    &CandidateProjectionInput {
                        candidate_id: cand_id,
                        parent_digest: &parent_digest,
                        bundle_digest: bundle,
                        edit_manifest_digest: &manifest_digest,
                        profile_id: "default",
                        proposer_actor: "worker",
                    },
                )
                .await
                .unwrap();
            session
                .project_report_recorded(
                    &ctx,
                    &ReportProjectionInput {
                        report_id: rep_id,
                        report_digest: &rep_digest,
                        record_kind: "formal_evaluation_v2",
                        report_kind: ReportKind::Formal,
                        verdict: "invalid",
                        grader_isolation: None,
                        applicable_config_json: "null",
                        model_unverified: false,
                    },
                )
                .await
                .unwrap();
        }
        session.commit().await.unwrap();
    }

    let status = revoke(&f, "n", "memory_record", &rec).await.unwrap();
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");

    assert_eq!(
        rows(
            &f,
            "SELECT json_array(candidate_id, state) FROM view_candidate_index ORDER BY candidate_id"
        )
        .await,
        [
            json!(["cand-in", "revoked"]),
            json!(["cand-out", "pending"])
        ]
    );
    assert_eq!(
        rows(
            &f,
            "SELECT json_array(report_id, state) FROM view_report_index ORDER BY report_id"
        )
        .await,
        [
            json!(["ticket-in", "revoked"]),
            json!(["ticket-out", "active"])
        ]
    );
    assert_eq!(
        rows(&f, "SELECT json_array(COUNT(*)) FROM skill_fts").await,
        [json!([0])]
    );

    // Restart and re-run projection verification / backfill to confirm monotonicity passes.
    f.store.close().await;
    f.store = Store::open(&f.path).await.unwrap();
    let report = backfill_projections(&f.store).await.unwrap();
    assert_eq!(report.candidates.projected, 0);
    assert_eq!(report.reports.projected, 0);
}
