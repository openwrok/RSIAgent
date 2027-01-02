//! Backfill of the candidate and report projection tables (plan2:A1-16,
//! plan2:D-104, plan2:D-114).
use evo_core::capacity::CapacityLimits;
use evo_core::clock::Clock;
use evo_core::evaluation::Verdict;
use evo_core::{Context, Error, Role, Strategy, canonical_fingerprint, fingerprint, hash};
use evo_storage::projection::{
    FormalOutcome, ProjectionCounts, backfill_projections, formal_verdict, projections_complete,
};
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use evo_storage::{Session, Store};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ENVELOPE: &str = "rsia.typed_artifact_envelope.v1";

/// Field order is the stored order; the report digest is over the payload bytes.
#[derive(Serialize)]
struct Envelope<'a> {
    schema_version: &'a str,
    id: &'a str,
    record_kind: &'a str,
    payload: &'a Value,
}

struct Db {
    _dir: tempfile::TempDir,
    path: PathBuf,
    time: Arc<AtomicU64>,
    start: u64,
    store: Store,
}

async fn database() -> Db {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    // Ahead of the wall clock in which a new database records its migrations.
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 60;
    let time = Arc::new(AtomicU64::new(start));
    let read = time.clone();
    let clock =
        Clock::injected(move || UNIX_EPOCH + Duration::from_secs(read.load(Ordering::SeqCst)));
    let store = Store::open_with_seams(&path, clock, CapacityLimits::default())
        .await
        .unwrap();
    Db {
        _dir: dir,
        path,
        time,
        start,
        store,
    }
}

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

async fn put<T: Serialize>(session: &mut Session, namespace: &str, kind: &str, id: &str, body: &T) {
    let ctx = admin(namespace);
    session
        .put(&ctx, kind, id, ctx.actor(), body)
        .await
        .unwrap();
}

/// One object, with its audit row at `at` seconds after the start when given.
async fn object(db: &Db, namespace: &str, kind: &str, body: Value, audit: Option<(&str, u64)>) {
    let id = body["id"].as_str().unwrap().to_owned();
    let mut session = db.store.session().await.unwrap();
    put(&mut session, namespace, kind, &id, &body).await;
    if let Some((operation, at)) = audit {
        db.time.store(db.start + at, Ordering::SeqCst);
        session
            .audit(&admin(namespace), operation, &id)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
}

fn digest(text: &str) -> String {
    hash(text.as_bytes())
}

fn candidate(id: &str, version: u8, source: &str) -> Value {
    let mut bundle = json!({
        "schema_version": "bundle", "profile_id": "profile", "parent_digest": digest("parent"),
        "baseline_digest": digest("baseline"),
        "skill": {"content": id, "applicability": "", "counterexample": "",
                  "required_capabilities": [], "dependencies": []},
        "improver": Strategy::default(), "origins": [], "digest": digest(id)
    });
    if version == 2 {
        bundle["compiler_version"] = json!("compiler");
    }
    json!({
        "id": id, "schema_version": format!("rsia.release_candidate.v{version}"),
        "bundle": bundle, "bundle_digest": digest(id), "environment_digest": digest("env"),
        "profile_id": "profile", "parent_digest": digest("parent"), "proposer_actor": "worker",
        "sources": [{"kind": "run", "id": source, "content_digest": digest(source)}],
        "revoke_watermark": 0
    })
}

fn physical(kind: &str, id: &str) -> String {
    format!("e05-{}", fingerprint(&(kind, id)).unwrap())
}

async fn envelope(db: &Db, namespace: &str, kind: &str, logical: &str, payload: &Value) {
    let id = physical(kind, logical);
    let mut session = db.store.session().await.unwrap();
    let body = Envelope {
        schema_version: ENVELOPE,
        id: &id,
        record_kind: kind,
        payload,
    };
    put(&mut session, namespace, "artifact", &id, &body).await;
    session.commit().await.unwrap();
}

fn complete(report: &str) -> Value {
    json!({"variant": "complete_batch", "evidence_scope": "program_fixture",
        "cost_evidence_scope": "ticket_execution_only", "ticket_id": report,
        "ticket_digest": digest("ticket"), "manifest_digest": digest("manifest"),
        "candidate_bundle_digest": digest("c"), "baseline_bundle_digest": digest("b"),
        "environment_digest": digest("env"), "verdict": "noninferior", "report": {},
        "anchor_evidence_digest": digest("anchor"), "resource_evidence_digest": digest("resource")})
}

/// A ticket naming `candidate` and its formal report, completed at `at`.
async fn report(db: &Db, namespace: &str, id: &str, candidate: &str, payload: &Value, at: u64) {
    let ticket = json!({"id": id, "candidate_digest": candidate});
    envelope(db, namespace, "evaluation_ticket_v2", id, &ticket).await;
    envelope(db, namespace, "formal_evaluation_v2", id, payload).await;
    db.time.store(db.start + at, Ordering::SeqCst);
    let mut session = db.store.session().await.unwrap();
    session
        .audit(&admin(namespace), "complete_formal_evaluation", id)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn connect(path: &Path) -> SqliteConnection {
    SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path))
        .await
        .unwrap()
}

async fn sql(path: &Path, statement: &'static str) {
    let mut conn = connect(path).await;
    sqlx::query(statement).execute(&mut conn).await.unwrap();
    conn.close().await.unwrap();
}

async fn lines(path: &Path, query: &'static str) -> Vec<String> {
    let mut conn = connect(path).await;
    let rows = sqlx::query_scalar(query)
        .fetch_all(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    rows
}

const CANDIDATES: &str = "SELECT namespace||' '||seq||' '||candidate_id||' '||state||' '||
    created_at_ms||' '||COALESCE(report_id,'-') FROM view_candidate_index ORDER BY namespace,seq";
const REPORTS: &str = "SELECT namespace||' '||seq||' '||report_id||' '||verdict||' '||state||' '||
    created_at_ms FROM view_report_index ORDER BY namespace,seq";

fn counts(projected: u64, source: u64, skipped_unparseable: u64) -> ProjectionCounts {
    ProjectionCounts {
        projected,
        source,
        skipped_unparseable,
    }
}

/// Two namespaces; in `a` the audit order `c-z`, `c-a` is not the id order.
async fn seed(db: &Db) {
    let stage = "release.candidate.stage";
    object(
        db,
        "b",
        "artifact",
        candidate("c-other", 2, "run-1"),
        Some((stage, 5)),
    )
    .await;
    object(
        db,
        "a",
        "artifact",
        candidate("c-z", 2, "run-1"),
        Some((stage, 10)),
    )
    .await;
    object(
        db,
        "a",
        "artifact",
        candidate("c-a", 1, "run-1"),
        Some((stage, 20)),
    )
    .await;
    report(db, "a", "r-1", "c-z", &complete("r-1"), 30).await;
    report(db, "b", "r-2", "c-other", &complete("r-2"), 40).await;
}

#[tokio::test]
async fn backfills_each_namespace_in_source_order_once() {
    let db = database().await;
    seed(&db).await;
    assert!(!projections_complete(&db.store).await.unwrap());
    assert!(lines(&db.path, CANDIDATES).await.is_empty());

    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.candidates, counts(3, 3, 0));
    assert_eq!(done.reports, counts(2, 2, 0));
    assert_eq!(done.scanned_object_rows, 7);
    assert_eq!(done.scanned_audit_rows, 5);
    assert!(done.untimed.is_empty() && done.report_only_digests.is_empty());
    assert!(done.unknown_candidate_versions.is_empty());
    assert_eq!(
        done.json_line().unwrap(),
        r#"{"event":"projection_backfill","candidates":{"projected":3,"source":3,"skipped_unparseable":0},"reports":{"projected":2,"source":2,"skipped_unparseable":0}}"#
    );
    let at = |seconds: u64| (db.start + seconds) * 1000;
    assert_eq!(
        lines(&db.path, CANDIDATES).await,
        [
            format!("a 1 c-z pending {} r-1", at(10)),
            format!("a 2 c-a pending {} -", at(20)),
            format!("b 1 c-other pending {} r-2", at(5)),
        ]
    );
    assert_eq!(
        lines(&db.path, REPORTS).await,
        [
            format!("a 1 r-1 noninferior active {}", at(30)),
            format!("b 1 r-2 noninferior active {}", at(40)),
        ]
    );
    let stored = hash(&serde_json::to_vec(&complete("r-1")).unwrap());
    assert_eq!(
        lines(
            &db.path,
            "SELECT report_digest FROM view_report_index WHERE report_id='r-1'"
        )
        .await,
        std::slice::from_ref(&stored)
    );
    assert_eq!(
        lines(
            &db.path,
            "SELECT report_digest FROM view_candidate_index WHERE candidate_id='c-z'"
        )
        .await,
        [stored]
    );
    let bundle = candidate("c-z", 2, "run-1")["bundle"].clone();
    let manifest = canonical_fingerprint(&(
        "rsia.candidate_edit_manifest.v1",
        &bundle["schema_version"],
        &bundle["parent_digest"],
        &bundle["origins"],
        &bundle["skill"],
        &bundle["improver"],
        Value::Null,
    ))
    .unwrap();
    assert_eq!(
        lines(
            &db.path,
            "SELECT edit_manifest_digest FROM view_candidate_index WHERE candidate_id='c-z'"
        )
        .await,
        [manifest]
    );
    assert!(projections_complete(&db.store).await.unwrap());

    let again = backfill_projections(&db.store).await.unwrap();
    assert_eq!(again.candidates, counts(0, 3, 0));
    assert_eq!(again.reports, counts(0, 2, 0));
    assert_eq!(lines(&db.path, "PRAGMA integrity_check").await, ["ok"]);
    let mut conn = connect(&db.path).await;
    assert!(
        sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(&mut conn)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_record_without_any_time_takes_the_migration_time_and_is_listed() {
    let db = database().await;
    sql(
        &db.path,
        "UPDATE _sqlx_migrations SET installed_on='2026-01-02 03:04:05' WHERE version=9",
    )
    .await;
    object(&db, "a", "artifact", candidate("c-1", 2, "run-1"), None).await;
    db.time.store(db.start + 100, Ordering::SeqCst);
    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.untimed.len(), 1);
    assert_eq!(
        (done.untimed[0].class, done.untimed[0].id.as_str()),
        ("candidate", "c-1")
    );
    assert_eq!(
        lines(&db.path, CANDIDATES).await,
        ["a 1 c-1 pending 1767323045000 -"]
    );
}

#[tokio::test]
async fn states_of_candidates_and_reports() {
    let db = database().await;
    let stage = "release.candidate.stage";
    for (id, source) in [
        ("c-gone", "run-gone"),
        ("c-live", "run-1"),
        ("c-old", "run-1"),
    ] {
        object(
            &db,
            "a",
            "artifact",
            candidate(id, 2, source),
            Some((stage, 1)),
        )
        .await;
    }
    report(&db, "a", "r-gone", "c-gone", &complete("r-gone"), 2).await;
    for (id, candidate, state) in [
        ("rel-1", "c-live", "active"),
        ("rel-2", "c-old", "superseded"),
    ] {
        let release = json!({"id": id, "schema_version": "rsia.persistent_release.v1",
            "candidate_id": candidate, "report_id": "r-x", "report_digest": digest(id),
            "state": state});
        object(&db, "a", "release", release, None).await;
    }
    object(&db, "a", "tombstone", json!({"id": "run-gone"}), None).await;

    backfill_projections(&db.store).await.unwrap();
    assert_eq!(
        lines(
            &db.path,
            "SELECT candidate_id||' '||state||' '||COALESCE(report_id,'-')
            FROM view_candidate_index ORDER BY candidate_id"
        )
        .await,
        [
            "c-gone revoked r-gone",
            "c-live approved -",
            "c-old superseded -"
        ]
    );
    assert_eq!(
        lines(&db.path, "SELECT state FROM view_report_index").await,
        ["revoked"]
    );
}

#[tokio::test]
async fn a_report_of_a_redacted_candidate_is_revoked_without_an_edge_to_it() {
    let db = database().await;
    // What a finished cleanup leaves of a candidate.
    let redacted = json!({"id": "c-gone", "schema_version": "rsia.redacted.v1",
        "original_schema": "rsia.release_candidate.v2"});
    object(&db, "a", "artifact", redacted, None).await;
    object(&db, "a", "artifact", candidate("c-live", 2, "run-1"), None).await;
    report(&db, "a", "r-gone", "c-gone", &complete("r-gone"), 1).await;
    report(&db, "a", "r-live", "c-live", &complete("r-live"), 2).await;

    backfill_projections(&db.store).await.unwrap();
    assert_eq!(
        lines(
            &db.path,
            "SELECT report_id||' '||state FROM view_report_index ORDER BY report_id"
        )
        .await,
        ["r-gone revoked", "r-live active"]
    );
}

#[tokio::test]
async fn redacted_and_unreadable_records_are_counted_not_projected() {
    let db = database().await;
    let redacted = json!({"id": "c-redacted", "schema_version": "rsia.redacted.v1",
        "original_schema": "rsia.release_candidate.v2"});
    object(&db, "a", "artifact", redacted, None).await;
    let mut unknown = candidate("c-extra", 2, "run-1");
    unknown["extra"] = json!(1);
    object(&db, "a", "artifact", unknown, None).await;
    envelope(
        &db,
        "a",
        "formal_evaluation_v2",
        "r-bad",
        &json!({"variant": "complete_batch"}),
    )
    .await;
    let early = json!({"variant": "early_stopped", "evidence_scope": "program_fixture",
        "ticket_id": "r-early", "ticket_digest": digest("t"), "certificate": {}});
    envelope(&db, "a", "formal_evaluation_v2", "r-early", &early).await;

    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.candidates, counts(0, 0, 2));
    assert_eq!(done.reports, counts(1, 1, 1));
    assert!(lines(&db.path, CANDIDATES).await.is_empty());
    assert_eq!(
        lines(
            &db.path,
            "SELECT report_id||' '||verdict FROM view_report_index"
        )
        .await,
        ["r-early early_stopped"]
    );
}

#[tokio::test]
async fn a_failed_write_leaves_both_tables_empty_and_a_later_run_fills_them() {
    let db = database().await;
    seed(&db).await;
    sql(
        &db.path,
        "CREATE TRIGGER fault BEFORE INSERT ON view_report_index WHEN NEW.namespace='b'
         BEGIN SELECT RAISE(ABORT,'fault'); END",
    )
    .await;
    assert!(backfill_projections(&db.store).await.is_err());
    assert!(lines(&db.path, CANDIDATES).await.is_empty());
    assert!(lines(&db.path, REPORTS).await.is_empty());
    sql(&db.path, "DROP TRIGGER fault").await;
    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!((done.candidates.projected, done.reports.projected), (3, 2));
}

#[tokio::test]
async fn a_left_out_row_is_a_mismatch_and_nothing_is_written() {
    let db = database().await;
    seed(&db).await;
    sql(
        &db.path,
        "CREATE TRIGGER leave_out BEFORE INSERT ON view_candidate_index
         WHEN NEW.candidate_id='c-a' BEGIN SELECT RAISE(IGNORE); END",
    )
    .await;
    let error = backfill_projections(&db.store).await.unwrap_err();
    assert!(
        matches!(&error, Error::Conflict(text) if text == "projection_backfill_mismatch"),
        "{error:?}"
    );
    assert!(lines(&db.path, CANDIDATES).await.is_empty());
    assert!(lines(&db.path, REPORTS).await.is_empty());
    assert!(!projections_complete(&db.store).await.unwrap());
}

#[tokio::test]
async fn a_revoked_row_without_a_source_stays_and_numbering_continues() {
    let db = database().await;
    seed(&db).await;
    sql(
        &db.path,
        "INSERT INTO view_candidate_index(namespace,seq,candidate_id,parent_digest,bundle_digest,
         edit_manifest_digest,profile_id,proposer_actor,state,created_at_ms)
         VALUES('a',7,'c-purged',printf('%064d',0),printf('%064d',0),printf('%064d',0),
         'profile','worker','revoked',1)",
    )
    .await;
    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.candidates, counts(3, 3, 0));
    assert_eq!(
        lines(
            &db.path,
            "SELECT seq||' '||candidate_id FROM view_candidate_index
            WHERE namespace='a' ORDER BY seq"
        )
        .await,
        ["7 c-purged", "8 c-z", "9 c-a"]
    );
    assert!(projections_complete(&db.store).await.unwrap());
}

fn release(id: &str, candidate: &str, state: &str) -> Value {
    json!({"id": id, "schema_version": "rsia.persistent_release.v1", "candidate_id": candidate,
        "report_id": "r-release", "report_digest": digest(id), "state": state})
}

fn early(report: &str) -> Value {
    json!({"variant": "early_stopped", "evidence_scope": "program_fixture",
        "ticket_id": report, "ticket_digest": digest("t"), "certificate": {}})
}

fn invalid(report: &str) -> Value {
    json!({"variant": "invalid", "evidence_scope": "program_fixture",
        "ticket_id": report, "ticket_digest": digest("t"), "reasons": ["reason"]})
}

#[test]
fn one_function_gives_the_verdict_of_every_outcome() {
    for (outcome, verdict) in [
        (FormalOutcome::CompleteBatch(Verdict::Improved), "improved"),
        (
            FormalOutcome::CompleteBatch(Verdict::Regressed),
            "regressed",
        ),
        (FormalOutcome::CompleteBatch(Verdict::Invalid), "invalid"),
        (FormalOutcome::EarlyStopped, "early_stopped"),
        (FormalOutcome::Invalid, "invalid"),
    ] {
        assert_eq!(formal_verdict(outcome), verdict);
    }
}

#[tokio::test]
async fn each_candidate_state_is_the_first_that_holds() {
    let db = database().await;
    for (id, source) in [
        ("c-revoked", "run-gone"),
        ("c-approved", "run-1"),
        ("c-canary", "run-1"),
        ("c-active", "run-1"),
        ("c-superseded", "run-1"),
        ("c-rolled", "run-1"),
        ("c-release-revoked", "run-1"),
        ("c-two", "run-1"),
        ("c-none", "run-1"),
        ("c-regressed", "run-1"),
    ] {
        object(&db, "a", "artifact", candidate(id, 2, source), None).await;
    }
    for (id, candidate, state) in [
        ("rel-1", "c-revoked", "active"),
        ("rel-2", "c-approved", "approved"),
        ("rel-3", "c-canary", "canary"),
        ("rel-4", "c-active", "active"),
        ("rel-5", "c-superseded", "superseded"),
        ("rel-6", "c-rolled", "rolled_back"),
        ("rel-7", "c-release-revoked", "revoked"),
        ("rel-8", "c-two", "rolled_back"),
        ("rel-9", "c-two", "active"),
    ] {
        object(&db, "a", "release", release(id, candidate, state), None).await;
    }
    let mut regressed = complete("r-regressed");
    regressed["verdict"] = json!("regressed");
    report(&db, "a", "r-regressed", "c-regressed", &regressed, 1).await;
    object(&db, "a", "tombstone", json!({"id": "run-gone"}), None).await;

    backfill_projections(&db.store).await.unwrap();
    assert_eq!(
        lines(
            &db.path,
            "SELECT candidate_id||' '||state FROM view_candidate_index ORDER BY candidate_id"
        )
        .await,
        [
            "c-active approved",
            "c-approved approved",
            "c-canary approved",
            "c-none pending",
            "c-regressed pending",
            "c-release-revoked superseded",
            "c-revoked revoked",
            "c-rolled superseded",
            "c-superseded superseded",
            "c-two approved"
        ]
    );
}

#[tokio::test]
async fn a_candidate_names_its_last_completed_complete_batch_report() {
    let db = database().await;
    for id in ["c-time", "c-tie", "c-stopped"] {
        object(&db, "a", "artifact", candidate(id, 2, "run-1"), None).await;
    }
    object(
        &db,
        "a",
        "release",
        release("rel-1", "c-time", "active"),
        None,
    )
    .await;
    object(
        &db,
        "a",
        "release",
        release("rel-2", "c-stopped", "active"),
        None,
    )
    .await;
    report(&db, "a", "r-b", "c-time", &complete("r-b"), 10).await;
    report(&db, "a", "r-a", "c-time", &complete("r-a"), 20).await;
    report(&db, "a", "r-early", "c-time", &early("r-early"), 30).await;
    report(&db, "a", "r-c", "c-tie", &complete("r-c"), 40).await;
    report(&db, "a", "r-d", "c-tie", &complete("r-d"), 40).await;
    report(
        &db,
        "a",
        "r-invalid",
        "c-stopped",
        &invalid("r-invalid"),
        50,
    )
    .await;

    backfill_projections(&db.store).await.unwrap();
    assert_eq!(
        lines(
            &db.path,
            "SELECT candidate_id||' '||COALESCE(report_id,'-')||' '||COALESCE(report_digest,'-')
             FROM view_candidate_index ORDER BY candidate_id"
        )
        .await,
        [
            "c-stopped - -".to_owned(),
            format!("c-tie r-d {}", fingerprint(&complete("r-d")).unwrap()),
            format!("c-time r-a {}", fingerprint(&complete("r-a")).unwrap()),
        ]
    );
    assert_eq!(
        lines(
            &db.path,
            "SELECT report_id||' '||verdict FROM view_report_index
             WHERE report_id IN ('r-early','r-invalid') ORDER BY report_id"
        )
        .await,
        ["r-early early_stopped", "r-invalid invalid"]
    );
}

#[tokio::test]
async fn an_external_complete_batch_takes_the_digest_with_its_authority() {
    let db = database().await;
    let external = |id: &str| {
        let mut payload = complete(id);
        payload["evidence_scope"] = json!("registered_external_host");
        payload
    };
    let authority = json!({"id": "formal-authority-r-bound",
        "schema_version": "rsia.issued_formal_authority.v2", "report_id": "r-bound"});
    object(&db, "a", "artifact", authority.clone(), None).await;
    for id in ["r-bound", "r-alone"] {
        report(&db, "a", id, "c-none", &external(id), 1).await;
    }

    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.report_only_digests.len(), 1);
    let listed = &done.report_only_digests[0];
    assert_eq!(
        (listed.report_id.as_str(), listed.reason),
        ("r-alone", "authority_missing")
    );
    assert_eq!(
        lines(
            &db.path,
            "SELECT report_id||' '||report_digest FROM view_report_index ORDER BY report_id"
        )
        .await,
        [
            format!("r-alone {}", fingerprint(&external("r-alone")).unwrap()),
            format!(
                "r-bound {}",
                fingerprint(&(&external("r-bound"), &authority)).unwrap()
            ),
        ]
    );
}

#[tokio::test]
async fn unknown_candidate_versions_are_counted_by_version() {
    let db = database().await;
    for (id, version) in [("c-3", "v3"), ("c-9a", "v9"), ("c-9b", "v9")] {
        let mut record = candidate(id, 2, "run-1");
        record["schema_version"] = json!(format!("rsia.release_candidate.{version}"));
        object(&db, "a", "artifact", record, None).await;
    }
    let redacted = json!({"id": "c-redacted", "schema_version": "rsia.redacted.v1",
        "original_schema": "rsia.release_candidate.v9"});
    object(&db, "a", "artifact", redacted, None).await;

    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.candidates, counts(0, 0, 4));
    assert_eq!(
        done.unknown_candidate_versions
            .into_iter()
            .collect::<Vec<_>>(),
        [
            ("rsia.release_candidate.v3".to_owned(), 1),
            ("rsia.release_candidate.v9".to_owned(), 3)
        ]
    );
}

/// Every row of every table.
async fn dump(path: &Path) -> Vec<String> {
    let mut conn = connect(path).await;
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    let mut rows = Vec::new();
    for table in tables {
        let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info(?)")
            .bind(&table)
            .fetch_all(&mut conn)
            .await
            .unwrap();
        let quoted: Vec<String> = columns.iter().map(|c| format!("quote(\"{c}\")")).collect();
        let query = format!(
            "SELECT '{table}:'||{} FROM \"{table}\" ORDER BY 1",
            quoted.join("||','||")
        );
        let found: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
            .fetch_all(&mut conn)
            .await
            .unwrap();
        rows.extend(found);
    }
    conn.close().await.unwrap();
    rows
}

#[tokio::test]
async fn the_check_writes_nothing() {
    let db = database().await;
    seed(&db).await;
    // A later clock would show in a watermark, had the check moved one.
    db.time.store(db.start + 1000, Ordering::SeqCst);
    let before = dump(&db.path).await;
    assert!(!projections_complete(&db.store).await.unwrap());
    assert!(dump(&db.path).await == before);
    backfill_projections(&db.store).await.unwrap();
    let filled = dump(&db.path).await;
    assert!(filled != before);
    assert!(projections_complete(&db.store).await.unwrap());
    assert!(dump(&db.path).await == filled);
}

async fn audit_at(db: &Db, namespace: &str, operation: &str, entity: &str, at: u64) {
    db.time.store(db.start + at, Ordering::SeqCst);
    let mut session = db.store.session().await.unwrap();
    session
        .audit(&admin(namespace), operation, entity)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// More records than one page of objects, and their times behind more audit rows
/// than one page of the chain. The times run against the order of the ids.
#[tokio::test]
async fn records_and_times_beyond_the_first_page_are_read() {
    const RECORDS: u64 = 70;
    const OTHER_AUDITS: u64 = 520;
    let db = database().await;
    let ctx = admin("a");
    let mut session = db.store.session().await.unwrap();
    for index in 0..RECORDS {
        let (candidate_id, report_id) = (format!("c-{index:03}"), format!("r-{index:03}"));
        let body = candidate(&candidate_id, 2, "run-1");
        put(&mut session, "a", "artifact", &candidate_id, &body).await;
        for (kind, payload) in [
            (
                "evaluation_ticket_v2",
                json!({"id": report_id, "candidate_digest": candidate_id}),
            ),
            ("formal_evaluation_v2", complete(&report_id)),
        ] {
            let id = physical(kind, &report_id);
            let body = Envelope {
                schema_version: ENVELOPE,
                id: &id,
                record_kind: kind,
                payload: &payload,
            };
            put(&mut session, "a", "artifact", &id, &body).await;
        }
    }
    for index in 0..OTHER_AUDITS {
        session
            .audit(&ctx, "other", &format!("other-{index}"))
            .await
            .unwrap();
    }
    for index in (0..RECORDS).rev() {
        db.time.store(db.start + 1000 - index, Ordering::SeqCst);
        for (operation, id) in [
            ("release.candidate.stage", format!("c-{index:03}")),
            ("complete_formal_evaluation", format!("r-{index:03}")),
        ] {
            session.audit(&ctx, operation, &id).await.unwrap();
        }
    }
    session.commit().await.unwrap();

    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.candidates, counts(RECORDS, RECORDS, 0));
    assert_eq!(done.reports, counts(RECORDS, RECORDS, 0));
    assert!(done.untimed.is_empty());
    let expected = |row: &dyn Fn(u64, u64, u64) -> String| -> Vec<String> {
        (0..RECORDS)
            .rev()
            .enumerate()
            .map(|(place, index)| row(place as u64 + 1, index, (db.start + 1000 - index) * 1000))
            .collect()
    };
    assert_eq!(
        lines(&db.path, CANDIDATES).await,
        expected(&|seq, index, at| format!("a {seq} c-{index:03} pending {at} r-{index:03}"))
    );
    assert_eq!(
        lines(&db.path, REPORTS).await,
        expected(&|seq, index, at| format!("a {seq} r-{index:03} noninferior active {at}"))
    );
}

#[tokio::test]
async fn equal_ids_in_two_namespaces_get_a_row_each() {
    let db = database().await;
    for namespace in ["a", "b"] {
        let body = candidate("c-same", 2, "run-1");
        object(&db, namespace, "artifact", body, None).await;
        report(&db, namespace, "r-same", "c-same", &complete("r-same"), 1).await;
    }
    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.candidates, counts(2, 2, 0));
    assert_eq!(done.reports, counts(2, 2, 0));
    for table in [
        "SELECT namespace||' '||seq||' '||candidate_id FROM view_candidate_index ORDER BY 1",
        "SELECT namespace||' '||seq||' '||replace(report_id,'r-','c-') FROM view_report_index ORDER BY 1",
    ] {
        assert_eq!(lines(&db.path, table).await, ["a 1 c-same", "b 1 c-same"]);
    }
    // The check looks at the namespace too, for either table.
    for removal in [
        "DELETE FROM view_candidate_index WHERE namespace='b'",
        "DELETE FROM view_report_index WHERE namespace='b'",
    ] {
        sql(&db.path, removal).await;
        assert!(!projections_complete(&db.store).await.unwrap(), "{removal}");
        let again = backfill_projections(&db.store).await.unwrap();
        assert_eq!(again.candidates.projected + again.reports.projected, 1);
        assert!(projections_complete(&db.store).await.unwrap());
    }
}

#[tokio::test]
async fn a_left_out_report_row_is_a_mismatch_too() {
    let db = database().await;
    seed(&db).await;
    sql(
        &db.path,
        "CREATE TRIGGER leave_out BEFORE INSERT ON view_report_index
         WHEN NEW.report_id='r-2' BEGIN SELECT RAISE(IGNORE); END",
    )
    .await;
    let error = backfill_projections(&db.store).await.unwrap_err();
    assert!(
        matches!(&error, Error::Conflict(text) if text == "projection_backfill_mismatch"),
        "{error:?}"
    );
    assert!(lines(&db.path, CANDIDATES).await.is_empty());
    assert!(lines(&db.path, REPORTS).await.is_empty());
}

#[tokio::test]
async fn a_first_version_candidate_of_its_own_kind_is_projected() {
    let db = database().await;
    let body = candidate("c-old-kind", 1, "run-1");
    object(&db, "a", "candidate", body, Some(("stage", 7))).await;
    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.candidates, counts(1, 1, 0));
    assert_eq!(
        lines(&db.path, CANDIDATES).await,
        [format!(
            "a 1 c-old-kind pending {} -",
            (db.start + 7) * 1000
        )]
    );
}

#[tokio::test]
async fn a_report_is_revoked_through_its_ticket_alone() {
    let db = database().await;
    for id in ["r-gone", "r-live"] {
        report(&db, "a", id, "c-none", &complete(id), 1).await;
    }
    // Nothing leads from the report to its ticket here.
    let ticket = physical("evaluation_ticket_v2", "r-gone");
    object(&db, "a", "tombstone", json!({"id": ticket}), None).await;
    backfill_projections(&db.store).await.unwrap();
    assert_eq!(
        lines(
            &db.path,
            "SELECT report_id||' '||state FROM view_report_index ORDER BY report_id"
        )
        .await,
        ["r-gone revoked", "r-live active"]
    );
}

#[tokio::test]
async fn a_time_is_that_of_the_first_audit_row_that_names_the_record() {
    let db = database().await;
    let stage = "release.candidate.stage";
    let body = candidate("c-1", 2, "run-1");
    object(&db, "a", "artifact", body, Some((stage, 10))).await;
    audit_at(&db, "a", "release.approve", "c-1", 20).await;
    // The ticket has the id of its report and is audited under it first.
    audit_at(&db, "a", "issue_evaluation_ticket", "r-done", 30).await;
    report(&db, "a", "r-done", "c-1", &complete("r-done"), 40).await;
    // A report without a completion row is named by the witness of its content.
    let id = physical("formal_evaluation_v2", "r-stopped");
    envelope(
        &db,
        "a",
        "formal_evaluation_v2",
        "r-stopped",
        &early("r-stopped"),
    )
    .await;
    let witness = fingerprint(&("a", "artifact", &id)).unwrap();
    let operation = format!("formal.evaluator.content.v1.{witness}");
    audit_at(&db, "a", &operation, "content", 50).await;

    let done = backfill_projections(&db.store).await.unwrap();
    assert!(done.untimed.is_empty(), "{:?}", done.untimed);
    let at = |seconds: u64| (db.start + seconds) * 1000;
    assert_eq!(
        lines(&db.path, CANDIDATES).await,
        [format!("a 1 c-1 pending {} r-done", at(10))]
    );
    assert_eq!(
        lines(&db.path, REPORTS).await,
        [
            format!("a 1 r-done noninferior active {}", at(40)),
            format!("a 2 r-stopped early_stopped active {}", at(50)),
        ]
    );
}

#[tokio::test]
async fn records_of_the_same_second_are_ordered_by_id() {
    let db = database().await;
    for id in ["c-z", "c-a", "c-m"] {
        let body = candidate(id, 2, "run-1");
        object(&db, "a", "artifact", body, Some(("stage", 3))).await;
    }
    backfill_projections(&db.store).await.unwrap();
    assert_eq!(
        lines(
            &db.path,
            "SELECT candidate_id FROM view_candidate_index ORDER BY seq"
        )
        .await,
        ["c-a", "c-m", "c-z"]
    );
}

/// The backfill takes the write lock before it reads: it waits for a writer
/// that is already at work and sees what that one stored.
#[tokio::test]
async fn a_backfill_waits_for_a_writer_and_sees_its_record() {
    let db = database().await;
    seed(&db).await;
    let mut writer = connect(&db.path).await;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut writer)
        .await
        .unwrap();
    let body = candidate("c-late", 2, "run-1").to_string();
    sqlx::query("INSERT INTO objects(namespace,kind,id,owner,body) VALUES('a','artifact','c-late','admin',?)")
        .bind(body)
        .execute(&mut writer)
        .await
        .unwrap();
    let finish = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        sqlx::query("COMMIT").execute(&mut writer).await.unwrap();
    };
    let (done, ()) = tokio::join!(backfill_projections(&db.store), finish);
    assert_eq!(done.unwrap().candidates, counts(4, 4, 0));
}

fn peak_memory() -> String {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find(|line| line.starts_with("VmHWM"))
        .unwrap_or("VmHWM unavailable")
        .to_owned()
}

/// `cargo test --release -p evo-storage --test projection_backfill -- --ignored --nocapture`
#[tokio::test]
#[ignore = "timing report"]
async fn backfilling_five_thousand_reports() {
    let db = database().await;
    let ctx = admin("a");
    let mut session = db.store.session().await.unwrap();
    for index in 0..5_000 {
        let report = format!("r-{index}");
        let mut payload = complete(&report);
        payload["report"] = json!({"text": "x".repeat(4096)});
        for (kind, payload) in [
            ("evaluation_ticket_v2", json!({"id": report})),
            ("formal_evaluation_v2", payload),
        ] {
            let id = physical(kind, &report);
            let body = Envelope {
                schema_version: ENVELOPE,
                id: &id,
                record_kind: kind,
                payload: &payload,
            };
            put(&mut session, "a", "artifact", &id, &body).await;
        }
        session
            .audit(&ctx, "complete_formal_evaluation", &report)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
    let before = peak_memory();
    let start = std::time::Instant::now();
    let done = backfill_projections(&db.store).await.unwrap();
    println!(
        "5000 reports: {:?}; before {before}; after {}",
        start.elapsed(),
        peak_memory()
    );
    assert_eq!(done.reports, counts(5_000, 5_000, 0));
}

#[tokio::test]
async fn backfill_verifies_evaluator_content_witness_for_environment_signature() {
    let db = database().await;
    let ns = "a";
    let evaluator = Context::new(ns, "evaluator", Role::Evaluator).unwrap();
    let admin_ctx = admin(ns);

    let make_envsig = |report_id: &str, report_digest: &str, host_model: &str, created_ms: i64| {
        let id_preimage = json!({
            "schema": "rsia.environment_signature_id.v1",
            "subject_kind": "formal_report",
            "subject_id": report_id,
        });
        let id_full = canonical_fingerprint(&id_preimage).unwrap();
        let sig_id = format!("envsig-{}", &id_full[..32]);
        let body = json!({
            "schema_version": "rsia.environment_signature.v1",
            "id": sig_id,
            "created_at_ms": created_ms,
            "subject": {
                "kind": "formal_report",
                "id": report_id,
                "digest": report_digest,
            },
            "host_class": null,
            "ingress": null,
            "host_surface_id": null,
            "host_surface_digest": null,
            "harness": {
                "name": "test-host",
                "version": "1.0.0",
                "launch_args_sha256": "unknown",
                "hook_config_sha256": null,
            },
            "host_model": host_model,
            "effort": "unknown",
            "tool_surface_digest": digest("tools"),
            "routing_policy_digest": null,
            "routing_component_sha256": null,
            "routing_model_digest": null,
            "memory_policy_sha256": null,
            "delivery": null,
            "execution_profile_sha256": "unknown",
            "grader_isolation": "distinct_uid",
            "evaluation_environment_digest": digest("eval-env"),
            "delivery_environment_digest": null,
        });
        (sig_id, body)
    };

    let attest_role = |ctx: &Context, id: &str, body: &Value| {
        let role_tag = match ctx.role() {
            Role::Admin => "admin",
            Role::Evaluator => "evaluator",
            _ => panic!("unsupported role"),
        };
        let op = format!(
            "formal.{role_tag}.content.v1.{}",
            fingerprint(&(ctx.namespace(), "artifact", id)).unwrap()
        );
        let ent = fingerprint(&(
            ctx.namespace(),
            "artifact",
            id,
            canonical_fingerprint(body).unwrap(),
        ))
        .unwrap();
        (op, ent)
    };

    // Seed four formal reports in namespace `a`.
    for (idx, rid) in ["r-wit-ok", "r-wit-none", "r-wit-admin", "r-wit-tampered"]
        .into_iter()
        .enumerate()
    {
        report(&db, ns, rid, "c-wit", &complete(rid), 10 + idx as u64).await;
    }

    let report_digest = |rid: &str| hash(&serde_json::to_vec(&complete(rid)).unwrap());

    // 1) Valid Evaluator-witnessed signature -> MUST be projected.
    let (sig_ok_id, sig_ok_body) = make_envsig(
        "r-wit-ok",
        &report_digest("r-wit-ok"),
        "model-ok",
        1_700_000_000_123,
    );
    {
        let mut s = db.store.session().await.unwrap();
        put(&mut s, ns, "artifact", &sig_ok_id, &sig_ok_body).await;
        let (op, ent) = attest_role(&evaluator, &sig_ok_id, &sig_ok_body);
        s.audit(&evaluator, &op, &ent).await.unwrap();
        s.commit().await.unwrap();
    }

    // 2) Unwitnessed signature -> MUST be ignored by backfill.
    let (sig_none_id, sig_none_body) = make_envsig(
        "r-wit-none",
        &report_digest("r-wit-none"),
        "model-unwitnessed",
        1_700_000_000_234,
    );
    {
        let mut s = db.store.session().await.unwrap();
        put(&mut s, ns, "artifact", &sig_none_id, &sig_none_body).await;
        s.commit().await.unwrap();
    }

    // 3) Admin-witnessed signature (wrong role) -> MUST be ignored by backfill.
    let (sig_admin_id, sig_admin_body) = make_envsig(
        "r-wit-admin",
        &report_digest("r-wit-admin"),
        "model-admin",
        1_700_000_000_345,
    );
    {
        let mut s = db.store.session().await.unwrap();
        put(&mut s, ns, "artifact", &sig_admin_id, &sig_admin_body).await;
        let (op, ent) = attest_role(&admin_ctx, &sig_admin_id, &sig_admin_body);
        s.audit(&admin_ctx, &op, &ent).await.unwrap();
        s.commit().await.unwrap();
    }

    // 4) Evaluator-witnessed signature whose stored body is later tampered -> MUST be ignored.
    let (sig_tamp_id, sig_tamp_orig) = make_envsig(
        "r-wit-tampered",
        &report_digest("r-wit-tampered"),
        "model-orig",
        1_700_000_000_456,
    );
    let (_, sig_tamp_forged) = make_envsig(
        "r-wit-tampered",
        &report_digest("r-wit-tampered"),
        "model-forged",
        1_700_000_000_456,
    );
    {
        let mut s = db.store.session().await.unwrap();
        put(&mut s, ns, "artifact", &sig_tamp_id, &sig_tamp_orig).await;
        let (op, ent) = attest_role(&evaluator, &sig_tamp_id, &sig_tamp_orig);
        s.audit(&evaluator, &op, &ent).await.unwrap();
        put(&mut s, ns, "artifact", &sig_tamp_id, &sig_tamp_forged).await;
        s.commit().await.unwrap();
    }

    let done = backfill_projections(&db.store).await.unwrap();
    assert_eq!(done.reports, counts(4, 4, 0));

    let row_of = |rid: &'static str| {
        let path = db.path.clone();
        async move {
            let mut conn = connect(&path).await;
            let row: (Option<String>, String, i64, i64) = sqlx::query_as(
                "SELECT grader_isolation, applicable_config_json, model_unverified, created_at_ms \
                 FROM view_report_index WHERE namespace='a' AND report_id=?",
            )
            .bind(rid)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            conn.close().await.unwrap();
            row
        }
    };

    let (iso_ok, cfg_ok, unv_ok, ts_ok) = row_of("r-wit-ok").await;
    assert_eq!(iso_ok.as_deref(), Some("distinct_uid"));
    assert_eq!(ts_ok, 1_700_000_000_123);
    assert_eq!(unv_ok, 0);
    let cfg_ok_val: Value = serde_json::from_str(&cfg_ok).unwrap();
    assert_eq!(cfg_ok_val["host_model"], "model-ok");

    for bad_rid in ["r-wit-none", "r-wit-admin", "r-wit-tampered"] {
        let (iso, cfg, unv, _ts) = row_of(bad_rid).await;
        assert_eq!(
            iso, None,
            "{bad_rid}: unwitnessed/wrong-role/tampered signature must not project grader_isolation"
        );
        assert_eq!(
            cfg, "null",
            "{bad_rid}: unwitnessed/wrong-role/tampered signature must not project applicable_config_json"
        );
        assert_eq!(unv, 0);
    }

    // 5) Corrupted audit chain digest -> backfill_projections MUST propagate error (not silently skip).
    sql(&db.path, "DELETE FROM view_report_index").await;
    sql(
        &db.path,
        "UPDATE audit SET digest='0000000000000000000000000000000000000000000000000000000000000000' WHERE seq=(SELECT MAX(seq) FROM audit)",
    )
    .await;
    // Open a fresh Store so the audit-chain cache is empty and forces full chain re-verification.
    let fresh_store = Store::open_with_seams(
        &db.path,
        Clock::injected(move || UNIX_EPOCH + Duration::from_secs(db.start + 999)),
        CapacityLimits::default(),
    )
    .await
    .unwrap();
    let err = backfill_projections(&fresh_store).await.unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(m) if m == "audit chain or payload mismatch"),
        "tampered audit chain must fail backfill_projections, got {err:?}"
    );
}
