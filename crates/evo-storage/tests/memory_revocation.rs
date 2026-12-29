//! A memory record as a revocable source (plan2:A1-19, plan2:D-63,
//! plan2:D-104, plan2:AM-39). Its content cleanup is not built yet.
use evo_core::evidence::{Purpose, RevocableSourceKind};
use evo_core::{Context, Error, Role, hash};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, CleanupStatus, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ids::extracted_record_id;
use evo_storage::memory::ingest::{IngestCandidate, IngestInput, IngestResponse};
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
            own_details: None,
        }],
        code_round: None,
    }
}

async fn ingest(f: &Fixture, input: &IngestInput) -> Result<IngestResponse, MemoryError> {
    let host = Context::new("n", "host-1", Role::Host).unwrap();
    let mut session = f.store.session().await.unwrap();
    let out = session.ingest_memory_trace(&host, input).await;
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

    // Its content is not cleaned yet, so the job cannot complete.
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Failed);
    assert!(done.last_error.unwrap().contains("memory_record"));
}

#[tokio::test]
async fn a_run_cleanup_does_not_complete_over_a_derived_record() {
    let f = fixture().await;
    record(&f, "i1", "one").await;
    let status = revoke(&f, "n", "artifact", "run1").await.unwrap();
    let done = finish(&f, status).await;
    assert_eq!(done.state, CleanupState::Failed);
    assert!(
        done.last_error
            .unwrap()
            .contains("blocked_unknown_scope:memory_record")
    );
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
