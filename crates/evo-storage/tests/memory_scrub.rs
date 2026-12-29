//! The offline scrub of a restored database (plan2:A1-03, plan2:AM-47,
//! plan2:D-77). Each restore here is a copy taken before the revocation, into
//! which `replay_delta` of the restore script writes it.
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{CodeRoundInput, IngestCandidate, IngestInput, IngestResponse};
use evo_storage::memory::scrub::{ScrubReport, restore_scrub};
use evo_storage::projection::backfill_projections;
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use evo_storage::{Session, Store};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/restore_backup.py"
);
const MARKER: &str = "zzqxerasedmarker";

struct Bank {
    namespace: &'static str,
    id: String,
    epoch: String,
}

struct Fixture {
    dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    bank: Bank,
}

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("live.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let bank = bank(&store, "n", "main").await;
    let f = Fixture {
        dir,
        path,
        store,
        bank,
    };
    run(&f, "n", "run1").await;
    run(&f, "n", "run2").await;
    f
}

async fn bank(store: &Store, namespace: &'static str, label: &str) -> Bank {
    let mut session = store.session().await.unwrap();
    let created = session
        .create_memory_bank(
            &admin(namespace),
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: format!("create-{label}"),
                repo_id: "repo".into(),
                bank_label: label.into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session
        .configure_memory_bank(
            &admin(namespace),
            &ConfigureBankRequest {
                request_key: format!("on-{label}"),
                bank_id: created.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    // A backup takes only namespaces that have a revoke watermark.
    session
        .bump_watermark(&admin(namespace), &"0".repeat(64))
        .await
        .unwrap();
    session.commit().await.unwrap();
    Bank {
        namespace,
        id: created.bank_id,
        epoch: created.bank_epoch_id,
    }
}

async fn put(session: &mut Session, namespace: &str, kind: &str, id: &str, body: &Value) {
    session
        .put(&admin(namespace), kind, id, "admin", body)
        .await
        .unwrap();
}

async fn edge(session: &mut Session, namespace: &str, src: &str, dst: (&str, &str)) {
    session
        .put_edge(&admin(namespace), "artifact", src, dst.0, dst.1)
        .await
        .unwrap();
}

/// A service run: a revocable source.
async fn run(f: &Fixture, namespace: &str, id: &str) {
    let mut session = f.store.session().await.unwrap();
    let body = json!({"id": id, "owner": "agent", "goal": "g", "snapshot_id": "snapshot",
        "improver_version": "unavailable", "capabilities": [], "status": "prepared",
        "source": "trusted_host_snapshot", "created_at": 1,
        "host_class": "claude", "ingress": "http"});
    put(&mut session, namespace, "artifact", id, &body).await;
    edge(&mut session, namespace, id, ("artifact", "snapshot")).await;
    session.commit().await.unwrap();
}

fn input(bank: &Bank, run: &str, ingest_id: &str, signal: &str, summary: &str) -> IngestInput {
    IngestInput {
        bank_id: bank.id.clone(),
        bank_epoch_id: bank.epoch.clone(),
        ingest_id: ingest_id.into(),
        run_id: run.into(),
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
            signal_sha256: hash(signal.as_bytes()),
            narrative_summary: summary.into(),
            own_details: None,
        }],
        code_round: None,
    }
}

async fn ingest_as(
    store: &Store,
    namespace: &str,
    input: &IngestInput,
) -> Result<IngestResponse, MemoryError> {
    let host = Context::new(namespace, "host-1", Role::Host).unwrap();
    let mut session = store.session().await.unwrap();
    let out = session.ingest_memory_trace(&host, input).await;
    session.commit().await.unwrap();
    out
}

/// One ingest with a round of `step` whose patch holds `summary`; the record
/// it wrote, or an empty string.
async fn traced(
    f: &Fixture,
    bank: &Bank,
    run: &str,
    ingest_id: &str,
    signal: &str,
    summary: &str,
    step: &str,
) -> String {
    let mut request = input(bank, run, ingest_id, signal, summary);
    request.code_round = Some(CodeRoundInput {
        step_key: step.into(),
        pre_tree_sha: "1".repeat(40),
        post_tree_sha: "2".repeat(40),
        worktree_side: "none".into(),
        worktree_state_sha256: None,
        patch: format!("+{summary}"),
        original_patch_sha256: "c".repeat(64),
        redacted_patch_sha256: None,
        exact_replayable: true,
        gap_reasons: Vec::new(),
    });
    let response = ingest_as(&f.store, bank.namespace, &request).await.unwrap();
    response
        .records
        .first()
        .map_or_else(String::new, |r| r.record_id.clone())
}

async fn connect(path: &Path) -> SqliteConnection {
    SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path))
        .await
        .unwrap()
}

async fn execute(path: &Path, sql: &str) {
    let mut connection = connect(path).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
}

async fn texts(path: &Path, sql: &str) -> Vec<String> {
    let mut connection = connect(path).await;
    let rows = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_all(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
    rows
}

/// A snapshot of the bank that reads up to `watermark`.
async fn snapshot(f: &Fixture, id: &str, watermark: u64, expires: i64) {
    let (bank, epoch, d) = (&f.bank.id, &f.bank.epoch, "a".repeat(64));
    execute(&f.path, &format!(
        "INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms) VALUES('{id}','{bank}','{epoch}','{id}','[\"project\"]',{watermark},0,'x','v',60,'{d}','{d}',{},{expires})",
        expires.min(f.store.now_millis().unwrap()) - 1000
    ))
    .await;
}

/// The database as a backup takes it now.
async fn backup(f: &Fixture, name: &str) -> PathBuf {
    let path = f.dir.path().join(name);
    execute(&f.path, &format!("VACUUM INTO '{}'", path.display())).await;
    path
}

/// Revokes on the live database and replays it into `copy` as a restore does.
async fn restore_revocation(f: &Fixture, copy: &Path, namespace: &str, kind: &str, id: &str) {
    let source = TypedObjectRef {
        kind: kind.into(),
        id: id.into(),
    };
    let status = LifecycleStore::begin_revoke(&admin(namespace), &f.store, source, "revoked", 7)
        .await
        .unwrap();
    let event = json!([{"namespace": namespace, "source_kind": kind, "source_id": id,
        "reason": "revoked", "seq": status.watermark_seq, "digest": status.watermark_digest,
        "created_at": 7}]);
    let code = "import importlib.util,json,sys
spec=importlib.util.spec_from_file_location('restore_backup',sys.argv[1])
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.replay_delta(sys.argv[2],json.loads(sys.argv[3]))";
    let output = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .args(["-c", code, SCRIPT])
        .arg(copy)
        .arg(event.to_string())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

async fn scrub(path: &Path) -> Result<ScrubReport, Error> {
    let store = Store::open(path).await.unwrap();
    let out = restore_scrub(&store).await;
    store.close().await;
    out
}

const RECORDS: &str = "SELECT json_array(record_id,state,ended_seq,narrative_summary,own_details,inherited_details_block) FROM memory_records ORDER BY record_id";
const POSTINGS: &str = "SELECT json_array(bank_id,record_id,token,term_freq,doc_len,tokenizer_version) FROM memory_token_postings ORDER BY bank_id,record_id,token";
const INDEXED: &str = "SELECT DISTINCT record_id FROM memory_token_postings ORDER BY record_id";
const PATCHES: &str = "SELECT t.run_id||' '||t.step_key||' '||(r.record_id IS NULL)||' '||(r.patch_blob IS NOT NULL) FROM code_rounds r JOIN code_threads t ON t.thread_id=r.thread_id ORDER BY 1";
const EPOCHS: &str = "SELECT bank_epoch_id FROM memory_banks ORDER BY bank_id";
const COUNTERS: &str = "SELECT json_array(record_count,active_count,session_active_count) FROM memory_banks ORDER BY bank_id";
const JOBS: &str = "SELECT state FROM revoke_cleanup_jobs ORDER BY job_id";
const REVOKE_EVENTS: &str =
    "SELECT record_id FROM memory_diff_events WHERE op='revoke' ORDER BY record_id";

/// Every row of every table, the epochs of the banks left out.
async fn dump(path: &Path) -> Vec<String> {
    let tables = texts(path, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").await;
    let mut out = Vec::new();
    for table in tables {
        let columns = texts(path, &format!("SELECT name FROM pragma_table_info('{table}') WHERE name<>'bank_epoch_id' OR '{table}'<>'memory_banks'")).await;
        let columns: Vec<String> = columns.iter().map(|c| format!("quote(\"{c}\")")).collect();
        let sql = format!(
            "SELECT '{table} '||json_array({}) FROM \"{table}\" ORDER BY 1",
            columns.join(",")
        );
        out.extend(texts(path, &sql).await);
    }
    out
}

/// What must not depend on where a run stopped; times are left out.
async fn outcome(path: &Path) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for sql in [
        RECORDS,
        POSTINGS,
        PATCHES,
        COUNTERS,
        JOBS,
        "SELECT json_array(bank_id,commit_seq,op,record_id,payload_sha256) FROM memory_diff_events ORDER BY bank_id,commit_seq",
        "SELECT candidate_id||' '||state FROM view_candidate_index ORDER BY 1",
        "SELECT report_id||' '||state FROM view_report_index ORDER BY 1",
    ] {
        out.push(texts(path, sql).await);
    }
    out
}

async fn holds_marker(path: &Path) -> bool {
    let vacuumed = path.with_extension("vacuumed");
    let _ = std::fs::remove_file(&vacuumed);
    execute(path, &format!("VACUUM INTO '{}'", vacuumed.display())).await;
    let bytes = std::fs::read(vacuumed).unwrap();
    bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes())
}

fn sorted(mut ids: Vec<&String>) -> Vec<String> {
    ids.sort();
    ids.into_iter().cloned().collect()
}

#[tokio::test]
async fn a_revoked_record_is_erased_from_the_restored_copy() {
    let f = fixture().await;
    let first = traced(
        &f,
        &f.bank,
        "run1",
        "i1",
        "a",
        &format!("{MARKER} one"),
        "s1",
    )
    .await;
    let second = traced(&f, &f.bank, "run1", "i2", "a", "two", "s2").await;
    let other = traced(&f, &f.bank, "run2", "i3", "b", "three", "s1").await;
    let copy = backup(&f, "copy.sqlite3").await;
    restore_revocation(&f, &copy, "n", "memory_record", &first).await;
    let kept = texts(&copy, POSTINGS).await;
    let kept: Vec<String> = kept.into_iter().filter(|p| p.contains(&other)).collect();
    let epochs = texts(&copy, EPOCHS).await;
    assert!(holds_marker(&copy).await);
    assert_eq!(texts(&copy, JOBS).await, ["pending"]);

    let report = scrub(&copy).await.unwrap();
    assert_eq!(texts(&copy, JOBS).await, ["complete"]);
    assert_eq!(
        texts(&copy, "SELECT record_id FROM memory_records WHERE state='revoked' AND COALESCE(narrative_summary,own_details,inherited_details_block) IS NULL ORDER BY 1").await,
        sorted(vec![&first, &second])
    );
    assert_eq!(
        texts(&copy, REVOKE_EVENTS).await,
        sorted(vec![&first, &second])
    );
    assert_eq!(texts(&copy, POSTINGS).await, kept);
    assert_eq!(
        texts(&copy, PATCHES).await,
        ["run1 s1 0 0", "run1 s2 0 0", "run2 s1 0 1"]
    );
    assert_eq!(texts(&copy, COUNTERS).await, ["[3,1,0]"]);
    assert_ne!(texts(&copy, EPOCHS).await, epochs);
    assert!(!holds_marker(&copy).await);
    assert_eq!((report.cleanup_jobs_run, report.epochs_rotated), (1, 1));
}

#[tokio::test]
async fn a_revoked_service_run_loses_its_records_and_every_round() {
    let f = fixture().await;
    traced(
        &f,
        &f.bank,
        "run1",
        "i1",
        "a",
        &format!("{MARKER} one"),
        "s1",
    )
    .await;
    // Nothing new to say: the round has no record.
    let none = traced(
        &f,
        &f.bank,
        "run1",
        "i2",
        "a",
        &format!("{MARKER} one"),
        "s2",
    )
    .await;
    assert_eq!(none, "");
    let other = traced(&f, &f.bank, "run2", "i3", "b", "three", "s1").await;
    let copy = backup(&f, "copy.sqlite3").await;
    restore_revocation(&f, &copy, "n", "artifact", "run1").await;
    assert!(holds_marker(&copy).await);

    scrub(&copy).await.unwrap();
    assert_eq!(
        texts(&copy, PATCHES).await,
        ["run1 s1 0 0", "run1 s2 1 0", "run2 s1 0 1"]
    );
    assert_eq!(texts(&copy, INDEXED).await, [other]);
    assert_eq!(texts(&copy, COUNTERS).await, ["[2,1,0]"]);
    assert!(!holds_marker(&copy).await);
}

#[tokio::test]
async fn without_a_revocation_only_the_epochs_change() {
    let f = fixture().await;
    traced(&f, &f.bank, "run1", "i1", "a", "one 中文", "s1").await;
    traced(&f, &f.bank, "run1", "i2", "a", "two", "s1").await;
    traced(&f, &f.bank, "run2", "i3", "b", "three", "s2").await;
    let copy = backup(&f, "copy.sqlite3").await;
    // The superseded record has no snapshot to see it.
    execute(&copy, "DELETE FROM memory_token_postings WHERE record_id IN (SELECT record_id FROM memory_records WHERE state<>'active')").await;
    let before = dump(&copy).await;
    let epochs = texts(&copy, EPOCHS).await;

    let report = scrub(&copy).await.unwrap();
    assert_eq!(report.cleanup_jobs_run, 0);
    assert_eq!(report.records_indexed, 2);
    assert_eq!(report.postings_removed, report.postings_written);
    assert_eq!(dump(&copy).await, before);
    let rotated = texts(&copy, EPOCHS).await;
    assert_ne!(rotated, epochs);
    scrub(&copy).await.unwrap();
    assert_eq!(dump(&copy).await, before);
    assert_ne!(texts(&copy, EPOCHS).await, rotated);
}

#[tokio::test]
async fn a_request_with_the_old_epoch_is_refused() {
    let f = fixture().await;
    traced(&f, &f.bank, "run1", "i1", "a", "one", "s1").await;
    let copy = backup(&f, "copy.sqlite3").await;
    scrub(&copy).await.unwrap();
    let store = Store::open(&copy).await.unwrap();
    let refused = ingest_as(&store, "n", &input(&f.bank, "run2", "i2", "b", "two")).await;
    assert!(
        matches!(&refused, Err(MemoryError::Refused(r)) if r.code == "epoch_mismatch"),
        "{refused:?}"
    );
    store.close().await;
}

#[tokio::test]
async fn an_archived_bank_is_erased_and_rotated_too() {
    let f = fixture().await;
    let id = traced(&f, &f.bank, "run1", "i1", "a", MARKER, "s1").await;
    let mut session = f.store.session().await.unwrap();
    session
        .archive_memory_bank(
            &admin("n"),
            &ArchiveBankRequest {
                request_key: "archive".into(),
                bank_id: f.bank.id.clone(),
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    let copy = backup(&f, "copy.sqlite3").await;
    restore_revocation(&f, &copy, "n", "memory_record", &id).await;
    let epochs = texts(&copy, EPOCHS).await;

    scrub(&copy).await.unwrap();
    assert!(texts(&copy, POSTINGS).await.is_empty());
    assert_eq!(texts(&copy, COUNTERS).await, ["[1,0,0]"]);
    assert_ne!(texts(&copy, EPOCHS).await, epochs);
    assert!(!holds_marker(&copy).await);
}

#[tokio::test]
async fn a_superseded_record_keeps_postings_only_while_a_snapshot_sees_it() {
    let f = fixture().await;
    let seen = traced(&f, &f.bank, "run1", "i1", "a", "one", "s1").await;
    let now_a = traced(&f, &f.bank, "run1", "i2", "a", "two", "s1").await;
    traced(&f, &f.bank, "run1", "i3", "b", "three", "s2").await;
    let now_b = traced(&f, &f.bank, "run1", "i4", "b", "four", "s2").await;
    let future = f.store.now_millis().unwrap() + 3_600_000;
    snapshot(&f, "live", 1, future).await;
    snapshot(&f, "gone", 3, 2000).await;
    let copy = backup(&f, "copy.sqlite3").await;

    scrub(&copy).await.unwrap();
    assert_eq!(
        texts(&copy, INDEXED).await,
        sorted(vec![&seen, &now_a, &now_b])
    );
}

#[tokio::test]
async fn a_revocation_in_one_namespace_leaves_the_other_alone() {
    let f = fixture().await;
    let other = bank(&f.store, "m", "main").await;
    run(&f, "m", "run1").await;
    let gone = traced(&f, &f.bank, "run1", "i1", "a", MARKER, "s1").await;
    let kept = traced(&f, &other, "run1", "i1", "a", "stays", "s1").await;
    let copy = backup(&f, "copy.sqlite3").await;
    restore_revocation(&f, &copy, "n", "artifact", "run1").await;
    let epochs = texts(&copy, EPOCHS).await;

    let report = scrub(&copy).await.unwrap();
    assert_eq!(report.epochs_rotated, 2);
    assert_eq!(texts(&copy, INDEXED).await, [kept]);
    assert_eq!(texts(&copy, REVOKE_EVENTS).await, [gone]);
    let rotated = texts(&copy, EPOCHS).await;
    assert!(rotated.iter().all(|epoch| !epochs.contains(epoch)));
}

fn candidate(id: &str, source: &str) -> Value {
    let d = |text: &str| hash(text.as_bytes());
    json!({
        "id": id, "schema_version": "rsia.release_candidate.v2",
        "bundle": {"schema_version": "bundle", "profile_id": "profile",
            "parent_digest": d("parent"), "baseline_digest": d("baseline"),
            "skill": {"content": id, "applicability": "", "counterexample": "",
                      "required_capabilities": [], "dependencies": []},
            "improver": Strategy::default(), "origins": [], "digest": d(id),
            "compiler_version": "compiler"},
        "bundle_digest": d(id), "environment_digest": d("env"), "profile_id": "profile",
        "parent_digest": d("parent"), "proposer_actor": "worker",
        "sources": [{"kind": "artifact", "id": source, "content_digest": d(source)}],
        "revoke_watermark": 0
    })
}

/// A candidate made from `source` and the formal report about it.
async fn candidate_with_report(f: &Fixture, id: &str, source: &str, report: &str) {
    let d = |text: &str| hash(text.as_bytes());
    let mut session = f.store.session().await.unwrap();
    put(&mut session, "n", "artifact", id, &candidate(id, source)).await;
    edge(&mut session, "n", id, ("artifact", source)).await;
    let payload = json!({"variant": "early_stopped", "evidence_scope": "program_fixture",
        "ticket_id": report, "ticket_digest": d("t"), "certificate": {}});
    let ticket = json!({"id": report, "candidate_digest": id});
    for (kind, payload) in [
        ("evaluation_ticket_v2", ticket),
        ("formal_evaluation_v2", payload),
    ] {
        let physical = format!("e05-{}", fingerprint(&(kind, report)).unwrap());
        // The stored order of the envelope fields.
        let body = format!(
            "{{\"schema_version\":\"rsia.typed_artifact_envelope.v1\",\"id\":\"{physical}\",\"record_kind\":\"{kind}\",\"payload\":{payload}}}"
        );
        session.commit().await.unwrap();
        execute(&f.path, &format!(
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact','{physical}','admin','{body}')"
        ))
        .await;
        session = f.store.session().await.unwrap();
    }
    session.commit().await.unwrap();
}

/// Two candidates with a report each, projected before the backup.
async fn projected(f: &Fixture) {
    candidate_with_report(f, "c-1", "run1", "r-1").await;
    candidate_with_report(f, "c-2", "run2", "r-2").await;
    let done = backfill_projections(&f.store).await.unwrap();
    assert_eq!((done.candidates.projected, done.reports.projected), (2, 2));
}

const PROJECTIONS: &str = "SELECT candidate_id||' '||state FROM view_candidate_index UNION ALL SELECT report_id||' '||state FROM view_report_index ORDER BY 1";
const IMMUTABLE: &str = "SELECT json_array(seq,candidate_id,bundle_digest,edit_manifest_digest,report_id,report_digest,created_at_ms) FROM view_candidate_index UNION ALL SELECT json_array(seq,report_id,report_digest,created_at_ms) FROM view_report_index ORDER BY 1";

#[tokio::test]
async fn projection_rows_of_a_revoked_source_become_revoked() {
    let f = fixture().await;
    projected(&f).await;
    let copy = backup(&f, "copy.sqlite3").await;
    restore_revocation(&f, &copy, "n", "artifact", "run1").await;
    let immutable = texts(&copy, IMMUTABLE).await;

    let report = scrub(&copy).await.unwrap();
    assert_eq!(report.projection_rows_revoked, 2);
    assert_eq!(
        texts(&copy, PROJECTIONS).await,
        ["c-1 revoked", "c-2 pending", "r-1 revoked", "r-2 active"]
    );
    assert_eq!(texts(&copy, IMMUTABLE).await, immutable);
}

/// How far a scrub got.
#[derive(Debug, PartialEq)]
struct Progress {
    postings: usize,
    job: String,
    rounds_cleared: usize,
    candidate: String,
    recounted: bool,
    rotated: bool,
}

async fn progress(path: &Path, counters: &[String], epochs: &[String]) -> Progress {
    Progress {
        postings: texts(path, POSTINGS).await.len(),
        job: texts(path, JOBS).await.remove(0),
        rounds_cleared: texts(path, "SELECT 'x' FROM code_rounds WHERE patch_blob IS NULL")
            .await
            .len(),
        candidate: texts(path, PROJECTIONS).await.remove(0),
        recounted: texts(path, COUNTERS).await == counters,
        rotated: texts(path, EPOCHS).await != epochs,
    }
}

#[tokio::test]
async fn a_run_stopped_anywhere_is_finished_by_the_next() {
    let f = fixture().await;
    projected(&f).await;
    let words = |from: u32| {
        (from..from + 150)
            .map(|i| format!("w{i} "))
            .collect::<String>()
    };
    traced(&f, &f.bank, "run1", "i1", "a", MARKER, "s1").await;
    // More rounds than one cleanup page, more postings than one page to build.
    execute(&f.path, "INSERT INTO code_rounds(thread_id,bank_id,round_seq,pre_tree_sha,post_tree_sha,patch_blob,original_patch_sha256,exact_replayable,gap_reasons_json,recorded_at_ms) WITH RECURSIVE n(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM n WHERE i<601) SELECT thread_id,bank_id,i,pre_tree_sha,post_tree_sha,patch_blob,original_patch_sha256,exact_replayable,gap_reasons_json,recorded_at_ms FROM code_rounds,n").await;
    for i in 0..5 {
        let (id, signal) = (format!("i{}", i + 2), format!("b{i}"));
        let mut request = input(&f.bank, "run2", &id, &signal, "kept");
        request.candidates[0].own_details = Some(words(i * 1000));
        ingest_as(&f.store, "n", &request).await.unwrap();
    }
    let copy = backup(&f, "copy.sqlite3").await;
    restore_revocation(&f, &copy, "n", "artifact", "run1").await;
    // Something for the recount to repair.
    execute(&copy, "UPDATE memory_banks SET record_count=record_count+1").await;
    let epochs = texts(&copy, EPOCHS).await;

    let restored = f.dir.path().join("restored.sqlite3");
    execute(&copy, &format!("VACUUM INTO '{}'", restored.display())).await;
    scrub(&restored).await.unwrap();
    let expected = outcome(&restored).await;
    let counters = texts(&restored, COUNTERS).await;

    let before = progress(&copy, &counters, &epochs).await;
    let (all, built, rounds) = (before.postings, expected[1].len(), 601);
    // A page of removal, of cleanup and of building is 500 rows.
    assert!(all > 500 && built > 500);
    let at = |postings, job: &str, rounds_cleared, row: &str, recounted| Progress {
        postings,
        job: job.into(),
        rounds_cleared,
        candidate: format!("c-1 {row}"),
        recounted,
        rotated: false,
    };
    let removal = "BEFORE DELETE ON memory_token_postings";
    let cleanup = "BEFORE UPDATE OF patch_blob ON code_rounds";
    let building = "BEFORE INSERT ON memory_token_postings";
    // The write that fails, and what the runs before it have done.
    let stops = [
        (removal.to_owned(), at(all, "pending", 0, "pending", false)),
        (
            format!(
                "{removal} WHEN (SELECT COUNT(*) FROM memory_token_postings)<={}",
                all - 500
            ),
            at(all - 500, "pending", 0, "pending", false),
        ),
        (cleanup.to_owned(), at(0, "pending", 0, "pending", false)),
        (
            format!(
                "{cleanup} WHEN (SELECT COUNT(*) FROM code_rounds WHERE patch_blob IS NULL)>=500"
            ),
            at(0, "running", 500, "pending", false),
        ),
        (
            "BEFORE UPDATE ON view_candidate_index".to_owned(),
            at(0, "complete", rounds, "pending", false),
        ),
        (
            "BEFORE UPDATE ON memory_banks WHEN NEW.record_count<>OLD.record_count".to_owned(),
            at(0, "complete", rounds, "revoked", false),
        ),
        (
            building.to_owned(),
            at(0, "complete", rounds, "revoked", true),
        ),
        (
            format!(
                "{building} WHEN NEW.record_id=(SELECT record_id FROM memory_records ORDER BY commit_seq DESC LIMIT 1)"
            ),
            // Four records of 151 tokens fill the first page.
            at(604, "complete", rounds, "revoked", true),
        ),
        (
            "BEFORE UPDATE OF bank_epoch_id ON memory_banks".to_owned(),
            at(built, "complete", rounds, "revoked", true),
        ),
    ];
    for (index, (write, reached)) in stops.into_iter().enumerate() {
        let attempt = f.dir.path().join(format!("stop-{index}.sqlite3"));
        execute(&copy, &format!("VACUUM INTO '{}'", attempt.display())).await;
        execute(
            &attempt,
            &format!("CREATE TRIGGER stop {write} BEGIN SELECT RAISE(ABORT,'stop'); END"),
        )
        .await;
        assert!(scrub(&attempt).await.is_err(), "{write}");
        assert_eq!(
            progress(&attempt, &counters, &epochs).await,
            reached,
            "{write}"
        );
        execute(&attempt, "DROP TRIGGER stop").await;
        scrub(&attempt).await.unwrap();
        assert_eq!(outcome(&attempt).await, expected, "{write}");
        assert_ne!(texts(&attempt, EPOCHS).await, epochs, "{write}");
    }
}

#[tokio::test]
async fn a_failed_job_fails_the_scrub_and_a_later_run_goes_on() {
    let f = fixture().await;
    let id = traced(&f, &f.bank, "run1", "i1", "a", MARKER, "s1").await;
    let mut session = f.store.session().await.unwrap();
    put(
        &mut session,
        "n",
        "artifact",
        "derived",
        &json!({"id": "derived"}),
    )
    .await;
    edge(&mut session, "n", "derived", ("memory_record", &id)).await;
    session.commit().await.unwrap();
    let copy = backup(&f, "copy.sqlite3").await;
    restore_revocation(&f, &copy, "n", "memory_record", &id).await;
    let job = texts(&copy, "SELECT job_id FROM revoke_cleanup_jobs").await;
    let epochs = texts(&copy, EPOCHS).await;

    for _ in 0..2 {
        let error = scrub(&copy).await.unwrap_err();
        assert!(
            matches!(&error, Error::Conflict(m) if m.contains(&job[0]) && m.contains("blocked_unknown_scope")),
            "{error:?}"
        );
        assert_eq!(texts(&copy, JOBS).await, ["failed"]);
        assert!(!holds_marker(&copy).await);
        assert_eq!(texts(&copy, EPOCHS).await, epochs);
    }
    execute(&copy, "DELETE FROM objects WHERE id='derived'").await;
    scrub(&copy).await.unwrap();
    assert_eq!(texts(&copy, JOBS).await, ["complete"]);
}

#[tokio::test]
async fn content_back_under_a_finished_job_is_an_error() {
    let f = fixture().await;
    let id = traced(&f, &f.bank, "run1", "i1", "a", "one", "s1").await;
    let copy = backup(&f, "copy.sqlite3").await;
    restore_revocation(&f, &copy, "n", "memory_record", &id).await;
    scrub(&copy).await.unwrap();
    execute(
        &copy,
        "UPDATE memory_records SET state='active', ended_seq=NULL, narrative_summary='back'",
    )
    .await;
    let error = scrub(&copy).await.unwrap_err();
    assert!(
        matches!(&error, Error::Conflict(m) if m.contains("under a tombstone") && m.contains(&id)),
        "{error:?}"
    );
}
