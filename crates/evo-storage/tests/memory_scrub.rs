//! The offline scrub of a restored database (plan2:A1-03, plan2:AM-47,
//! plan2:D-77). Each restore here is a copy taken before the revocation, into
//! which `replay_delta` of the restore script writes it.
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_storage::lifecycle::{BackupName, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{CodeRoundInput, IngestCandidate, IngestInput, IngestResponse};
use evo_storage::memory::scrub::{
    ScrubReport, restore_scrub, verify_restored_scrubbed, verify_restored_scrubbed_readonly,
};
use evo_storage::projection::backfill_projections;
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use evo_storage::upgrade_snapshot::open_upgrade_database;
use evo_storage::{
    RESTORE_SCRUB_PENDING_USER_VERSION, Session, Store, check_restore_scrub_not_pending_readonly,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/restore_backup.py"
);
const MARKER: &str = "zzqxerasedmarker";
const MARKER_SUMMARY: &str = "zzqxsummarymarker0123456789";
const MARKER_DETAILS: &str = "zzqxdetailsmarker0123456789";
const MARKER_INHERITED: &str = "zzqxinheritedmarker0123456789";
const MARKER_PATCH: &str = "zzqxpatchmarker0123456789";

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
    let store = Store::open_for_restore_scrub(path).await.unwrap();
    let out = restore_scrub(&store).await;
    store.close().await;
    out
}

async fn user_version(path: &Path) -> i64 {
    let mut connection = connect(path).await;
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
    version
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

/// Inspects the raw bytes of the main SQLite file, `-wal`, and `-shm` directly
/// on disk (without `VACUUM INTO`) and returns every `(file_suffix, marker)` hit.
fn raw_files_hold_markers(path: &Path, markers: &[&str]) -> Vec<String> {
    let mut hits = Vec::new();
    let files = [
        ("db", path.to_path_buf()),
        ("wal", PathBuf::from(format!("{}-wal", path.display()))),
        ("shm", PathBuf::from(format!("{}-shm", path.display()))),
    ];
    for (label, file) in files {
        let Ok(bytes) = std::fs::read(&file) else {
            continue;
        };
        for &marker in markers {
            if bytes.windows(marker.len()).any(|w| w == marker.as_bytes()) {
                hits.push(format!("{label}:{marker}"));
            }
        }
    }
    hits
}

fn holds_marker(path: &Path) -> bool {
    !raw_files_hold_markers(path, &[MARKER]).is_empty()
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
    assert!(holds_marker(&copy));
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
    assert!(!holds_marker(&copy));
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
    assert!(holds_marker(&copy));

    scrub(&copy).await.unwrap();
    assert_eq!(
        texts(&copy, PATCHES).await,
        ["run1 s1 0 0", "run1 s2 1 0", "run2 s1 0 1"]
    );
    assert_eq!(texts(&copy, INDEXED).await, [other]);
    assert_eq!(texts(&copy, COUNTERS).await, ["[2,1,0]"]);
    assert!(!holds_marker(&copy));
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
    // Both a brand-new ingest and an exact replay of the already-committed
    // `i1` carrying the pre-scrub epoch must fail with `epoch_mismatch`.
    for (run_id, ingest_id, signal, summary) in
        [("run2", "i2", "b", "two"), ("run1", "i1", "a", "one")]
    {
        let refused = ingest_as(
            &store,
            "n",
            &input(&f.bank, run_id, ingest_id, signal, summary),
        )
        .await;
        assert!(
            matches!(&refused, Err(MemoryError::Refused(r)) if r.code == "epoch_mismatch"),
            "{ingest_id}: {refused:?}"
        );
    }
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
    assert!(!holds_marker(&copy));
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
    // Live cleanup already marks `c-1` revoked while redacting it; `revoke_projections`
    // catches the remaining report row `r-1`.
    assert_eq!(report.projection_rows_revoked, 1);
    assert_eq!(
        texts(&copy, PROJECTIONS).await,
        ["c-1 revoked", "c-2 pending", "r-1 revoked", "r-2 active"]
    );
    assert_eq!(texts(&copy, IMMUTABLE).await, immutable);

    // A stale pre-live-maintenance candidate row left `pending` beside an already-redacted
    // candidate is also caught and revoked by `revoke_projections`.
    execute(
        &copy,
        "UPDATE view_candidate_index SET state='pending' WHERE candidate_id='c-1'",
    )
    .await;
    let report = scrub(&copy).await.unwrap();
    assert_eq!(report.projection_rows_revoked, 1);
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
            at(0, "running", 500, "pending", false),
        ),
        (
            "BEFORE UPDATE ON view_report_index".to_owned(),
            at(0, "complete", rounds, "revoked", false),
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
        assert_eq!(
            texts(
                &copy,
                "SELECT state FROM memory_records WHERE narrative_summary IS NULL"
            )
            .await,
            ["revoked"]
        );
        assert_eq!(texts(&copy, EPOCHS).await, epochs);
    }
    execute(&copy, "DELETE FROM objects WHERE id='derived'").await;
    scrub(&copy).await.unwrap();
    assert_eq!(texts(&copy, JOBS).await, ["complete"]);
    assert!(!holds_marker(&copy));
}

#[tokio::test]
async fn content_back_under_a_finished_job_is_an_error() {
    let f = fixture().await;
    let id = traced(&f, &f.bank, "run1", "i1", "a", "one", "s1").await;
    let copy = backup(&f, "copy.sqlite3").await;
    restore_revocation(&f, &copy, "n", "memory_record", &id).await;
    scrub(&copy).await.unwrap();
    let epochs = texts(&copy, EPOCHS).await;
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
    assert_eq!(
        texts(&copy, EPOCHS).await,
        epochs,
        "verify failure must not rotate bank_epoch_id"
    );

    // Also verify `PATCHED_RUNS` rejects a patch restored onto a revoked run under a finished job
    // even on a round with `record_id IS NULL` (not caught by `LEFT_BEHIND[2]`).
    let copy2 = backup(&f, "copy2.sqlite3").await;
    restore_revocation(&f, &copy2, "n", "artifact", "run1").await;
    scrub(&copy2).await.unwrap();
    let epochs2 = texts(&copy2, EPOCHS).await;
    execute(
        &copy2,
        "UPDATE code_rounds SET patch_blob=X'40', record_id=NULL",
    )
    .await;
    let error2 = scrub(&copy2).await.unwrap_err();
    assert!(
        matches!(&error2, Error::Conflict(m) if m.contains("cleared run with a patch") && m.contains("run1")),
        "{error2:?}"
    );
    assert_eq!(
        texts(&copy2, EPOCHS).await,
        epochs2,
        "PATCHED_RUNS verify failure must not rotate bank_epoch_id"
    );
}

#[tokio::test]
async fn scrub_backfills_unprojected_rows_repairs_session_count_and_revokes_descriptive_reports() {
    let f = fixture().await;
    // Write a session-scoped active record and leave projections un-backfilled before backup.
    let mut sess_req = input(&f.bank, "run2", "i-sess", "sess-sig", "session text");
    sess_req.scope_id = "sess:s1".into();
    ingest_as(&f.store, "n", &sess_req).await.unwrap();

    // Candidate + v2 report NOT backfilled yet, plus a direct-id diagnostic/descriptive report
    // already in `view_report_index` depending on `run1`.
    candidate_with_report(&f, "c-1", "run1", "r-1").await;
    let mut session = f.store.session().await.unwrap();
    put(
        &mut session,
        "n",
        "artifact",
        "r-desc",
        &json!({
            "schema_version": "rsia.monitoring.environment.v2",
            "id": "r-desc",
            "record_kind": "tool_only_diagnostic",
            "payload": {}
        }),
    )
    .await;
    edge(&mut session, "n", "r-desc", ("artifact", "run1")).await;
    session.commit().await.unwrap();
    execute(
        &f.path,
        "INSERT INTO view_report_index(namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,applicable_config_json,state,created_at_ms)
         VALUES('n',11,'r-desc','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','tool_only_diagnostic','descriptive','pass','null','active',1000)",
    )
    .await;

    let copy = backup(&f, "copy.sqlite3").await;
    // Corrupt session_active_count to 0 so recount must repair it back to 1.
    execute(&copy, "UPDATE memory_banks SET session_active_count=0").await;
    restore_revocation(&f, &copy, "n", "artifact", "run1").await;

    let report = scrub(&copy).await.unwrap();
    // Backfill ran inside `restore_scrub` and added `c-1` + `r-1` (already seeing the replayed
    // tombstone), while `revoke_projections` catches the pre-existing active descriptive report `r-desc`.
    assert_eq!(report.projection_rows_added, 2);
    assert_eq!(report.projection_rows_revoked, 1);
    assert_eq!(
        texts(&copy, PROJECTIONS).await,
        ["c-1 revoked", "r-1 revoked", "r-desc revoked"]
    );
    assert_eq!(texts(&copy, COUNTERS).await, ["[1,1,1]"]);
}

#[tokio::test]
async fn physical_scrub_erases_all_four_texts_from_raw_db_wal_and_shm_and_requires_all_three_steps()
{
    let f = fixture().await;
    // Populate all four distinct revoked text pieces:
    // 1) narrative_summary (carried into child inherited_details_block via superseding),
    // 2) own_details, 3) child narrative_summary, 4) code_rounds.patch_blob.
    let mut r1 = input(&f.bank, "run1", "i1", "sig-phys", MARKER_INHERITED);
    r1.candidates[0].own_details = Some(format!("details {MARKER_DETAILS} {}", "x".repeat(512)));
    let first = ingest_as(&f.store, "n", &r1).await.unwrap().records[0]
        .record_id
        .clone();

    let mut r2 = input(&f.bank, "run1", "i2", "sig-phys", MARKER_SUMMARY);
    r2.candidates[0].own_details = Some(format!("more {MARKER_DETAILS} {}", "y".repeat(512)));
    r2.code_round = Some(CodeRoundInput {
        step_key: "s-phys".into(),
        pre_tree_sha: "1".repeat(40),
        post_tree_sha: "2".repeat(40),
        worktree_side: "none".into(),
        worktree_state_sha256: None,
        patch: format!("+{MARKER_PATCH}\n+{}", "z".repeat(512)),
        original_patch_sha256: "c".repeat(64),
        redacted_patch_sha256: None,
        exact_replayable: true,
        gap_reasons: Vec::new(),
    });
    ingest_as(&f.store, "n", &r2).await.unwrap();

    // Keep an unrevoked record on run2 to verify live data survives compaction intact.
    traced(&f, &f.bank, "run2", "i3", "sig-keep", "kept live", "s-keep").await;

    let markers = [
        MARKER_SUMMARY,
        MARKER_DETAILS,
        MARKER_INHERITED,
        MARKER_PATCH,
    ];
    let copy = backup(&f, "phys.sqlite3").await;
    // Also create a pre-backup freelist residue of MARKER_INHERITED in the backup file
    // (simulating pages freed during normal serving while secure_delete was OFF) so that
    // removing VACUUM leaves raw bytes in copy.sqlite3 even with secure_delete + checkpoint.
    execute(
        &copy,
        &format!(
            "PRAGMA secure_delete=OFF; CREATE TABLE _tmp_freelist(t TEXT); \
             INSERT INTO _tmp_freelist VALUES('{MARKER_INHERITED} {}'); \
             DROP TABLE _tmp_freelist; PRAGMA wal_checkpoint(TRUNCATE);",
            "q".repeat(4096)
        ),
    )
    .await;
    restore_revocation(&f, &copy, "n", "memory_record", &first).await;
    assert_eq!(raw_files_hold_markers(&copy, &markers).len(), 4);

    // 1. Mid-scrub check BEFORE VACUUM runs: fail on rotate_epochs so secure_delete
    //    alone must have already zeroed the cleared cells in the active DB file.
    let copy_mid = f.dir.path().join("phys-mid.sqlite3");
    std::fs::copy(&copy, &copy_mid).unwrap();
    // Clean only the pre-backup freelist in copy_mid so only cells cleared by scrub are tested.
    execute(&copy_mid, "VACUUM; PRAGMA wal_checkpoint(TRUNCATE);").await;
    execute(
        &copy_mid,
        "CREATE TRIGGER stop_before_vacuum BEFORE UPDATE OF bank_epoch_id ON memory_banks \
         BEGIN SELECT RAISE(ABORT, 'stop before vacuum'); END;",
    )
    .await;
    let mid_err = scrub(&copy_mid).await;
    assert!(mid_err.is_err(), "trigger must stop before VACUUM");
    // Checkpoint WAL without VACUUM to flush the updated B-tree pages into copy_mid.
    execute(&copy_mid, "PRAGMA wal_checkpoint(TRUNCATE);").await;
    let mid_hits = raw_files_hold_markers(&copy_mid, &markers);
    assert!(
        mid_hits.is_empty(),
        "secure_delete=ON must zero freed cells even before VACUUM, found: {mid_hits:?}"
    );

    // 2. Full scrub on the restored copy (with pre-existing freelist + live WAL):
    //    VACUUM + wal_checkpoint(TRUNCATE) must clear all four markers from all three files
    //    AND truncate `-wal` to 0 bytes before the connection closes.
    let store = Store::open_for_restore_scrub(&copy).await.unwrap();
    restore_scrub(&store).await.unwrap();
    let wal_path = PathBuf::from(format!("{}-wal", copy.display()));
    let wal_len_while_open = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        wal_len_while_open, 0,
        "PRAGMA wal_checkpoint(TRUNCATE) must truncate -wal to 0 bytes before Store::close"
    );
    let hits_while_open = raw_files_hold_markers(&copy, &markers);
    assert!(
        hits_while_open.is_empty(),
        "expected zero raw marker hits across db/wal/shm while open, found: {hits_while_open:?}"
    );
    store.close().await;
    let hits = raw_files_hold_markers(&copy, &markers);
    assert!(
        hits.is_empty(),
        "expected zero raw marker hits across db/wal/shm after close, found: {hits:?}"
    );
    if let Ok(meta) = std::fs::metadata(&wal_path) {
        assert_eq!(
            meta.len(),
            0,
            "WAL must stay truncated to 0 bytes after scrub"
        );
    }
    assert_eq!(
        texts(
            &copy,
            "SELECT narrative_summary FROM memory_records WHERE state='active'"
        )
        .await,
        ["kept live"]
    );
}

#[tokio::test]
async fn verify_restored_scrubbed_catches_miscounted_banks_and_missing_active_postings() {
    let f = fixture().await;
    let kept = traced(&f, &f.bank, "run1", "i1", "a", "kept active token", "s1").await;
    let copy = backup(&f, "verify-checks.sqlite3").await;
    scrub(&copy).await.unwrap();

    // Baseline clean copy passes both read-only and open-store verification.
    verify_restored_scrubbed_readonly(&copy).await.unwrap();
    let store = Store::open(&copy).await.unwrap();
    verify_restored_scrubbed(&store).await.unwrap();
    store.close().await;

    // 1. Tampered bank counters must be caught by both checks.
    execute(&copy, "UPDATE memory_banks SET active_count=0").await;
    let err_ro = verify_restored_scrubbed_readonly(&copy).await.unwrap_err();
    assert!(
        err_ro.to_string().contains("counters of bank"),
        "unexpected readonly error: {err_ro}"
    );
    let store = Store::open(&copy).await.unwrap();
    let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
    store.close().await;
    assert!(
        err_open.to_string().contains("counters of bank"),
        "unexpected open error: {err_open}"
    );
    execute(&copy, "UPDATE memory_banks SET active_count=1").await;

    // 2. Missing postings for an active indexable record must be caught by both checks.
    execute(
        &copy,
        &format!("DELETE FROM memory_token_postings WHERE record_id='{kept}'"),
    )
    .await;
    let err_ro = verify_restored_scrubbed_readonly(&copy).await.unwrap_err();
    assert!(
        err_ro.to_string().contains("missing postings"),
        "unexpected readonly error: {err_ro}"
    );
    let store = Store::open(&copy).await.unwrap();
    let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
    store.close().await;
    assert!(
        err_open.to_string().contains("missing postings"),
        "unexpected open error: {err_open}"
    );
}

#[tokio::test]
async fn every_verify_probe_catches_its_own_residue_and_fails_closed() {
    let f = fixture().await;
    // Record 1: superseded by Record 2 so we also cover live-snapshot-visible superseded postings.
    let first = traced(&f, &f.bank, "run1", "i1", "sig-r", "revoked summary", "s1").await;
    let superseded = traced(
        &f,
        &f.bank,
        "run2",
        "i2",
        "sig-s",
        "superseded visible",
        "s2",
    )
    .await;
    let active = traced(&f, &f.bank, "run2", "i3", "sig-s", "active visible", "s3").await;
    // Live snapshot that still sees `superseded` (commit_seq = 2).
    snapshot(&f, "snap-live", 2, f.store.now_millis().unwrap() + 600_000).await;
    // Candidate + report projections on run2 so we can test projection probes cleanly.
    candidate_with_report(&f, "cand-p", "run2", "rep-p").await;
    backfill_projections(&f.store).await.unwrap();

    let copy = backup(&f, "probes-base.sqlite3").await;
    // Revoke ONLY `memory_record` (`first`), NOT `run1`, so `PATCHED_RUNS` does NOT
    // fire for `first`'s round and `LEFT_BEHIND[2]` is tested in isolation.
    restore_revocation(&f, &copy, "n", "memory_record", &first).await;
    scrub(&copy).await.unwrap();
    verify_restored_scrubbed_readonly(&copy).await.unwrap();

    let clone_copy = |name: &str| {
        let p = f.dir.path().join(name);
        std::fs::copy(&copy, &p).unwrap();
        p
    };

    // Probe 1 — LEFT_BEHIND[0]: revoked record still has text in each of the 3 columns.
    for col in [
        "narrative_summary",
        "own_details",
        "inherited_details_block",
    ] {
        let p = clone_copy(&format!("probe-lb0-{col}.sqlite3"));
        execute(
            &p,
            &format!("UPDATE memory_records SET {col}='leaked text' WHERE record_id='{first}'"),
        )
        .await;
        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(
            err_ro.to_string().contains("revoked record with text"),
            "{col} readonly: {err_ro}"
        );
        let store = Store::open(&p).await.unwrap();
        let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
        store.close().await;
        assert!(
            err_open.to_string().contains("revoked record with text"),
            "{col} open: {err_open}"
        );
        let epochs_before = texts(&p, EPOCHS).await;
        let err_scrub = scrub(&p).await.unwrap_err();
        assert!(
            err_scrub.to_string().contains("revoked record with text"),
            "{col} scrub: {err_scrub}"
        );
        assert_eq!(texts(&p, EPOCHS).await, epochs_before);
        assert_eq!(
            user_version(&p).await,
            i64::from(RESTORE_SCRUB_PENDING_USER_VERSION)
        );
    }

    // Probe 2 — LEFT_BEHIND[1]: revoked record still has a row in memory_token_postings.
    {
        let p = clone_copy("probe-lb1.sqlite3");
        execute(
            &p,
            &format!(
                "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) \
                 VALUES('{}','leakedtok','{first}',1,1,'tok-v1')",
                f.bank.id
            ),
        )
        .await;
        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(
            err_ro.to_string().contains("revoked record with postings"),
            "{err_ro}"
        );
        let store = Store::open(&p).await.unwrap();
        let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
        store.close().await;
        assert!(
            err_open
                .to_string()
                .contains("revoked record with postings"),
            "{err_open}"
        );
    }

    // Probe 3 — LEFT_BEHIND[2]: revoked record with patch_blob (run1 is NOT revoked, isolating LEFT_BEHIND[2]).
    {
        let p = clone_copy("probe-lb2.sqlite3");
        execute(
            &p,
            &format!("UPDATE code_rounds SET patch_blob=X'4142' WHERE record_id='{first}'"),
        )
        .await;
        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(
            err_ro.to_string().contains("revoked record with a patch"),
            "{err_ro}"
        );
        let store = Store::open(&p).await.unwrap();
        let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
        store.close().await;
        assert!(
            err_open.to_string().contains("revoked record with a patch"),
            "{err_open}"
        );
        let epochs_before = texts(&p, EPOCHS).await;
        let err_scrub = scrub(&p).await.unwrap_err();
        assert!(
            err_scrub
                .to_string()
                .contains("revoked record with a patch"),
            "{err_scrub}"
        );
        assert_eq!(texts(&p, EPOCHS).await, epochs_before);
    }

    // Probe 4 — LEFT_BEHIND[3]: record under tombstone that is not revoked.
    {
        let p = clone_copy("probe-lb3.sqlite3");
        execute(
            &p,
            &format!(
                "UPDATE memory_records SET state='active', ended_seq=NULL, narrative_summary='back' WHERE record_id='{first}'"
            ),
        )
        .await;
        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(err_ro.to_string().contains("under a tombstone"), "{err_ro}");
    }

    // Probe 5 — MISSING_POSTINGS on live-snapshot-visible superseded record (not just active).
    {
        let p = clone_copy("probe-missing-snap-postings.sqlite3");
        execute(
            &p,
            &format!("DELETE FROM memory_token_postings WHERE record_id='{superseded}'"),
        )
        .await;
        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(
            err_ro.to_string().contains("missing postings")
                && err_ro.to_string().contains(&superseded),
            "{err_ro}"
        );
        let _ = &active;
    }

    // Probe 6 — PRAGMA foreign_key_check.
    {
        let p = clone_copy("probe-fk.sqlite3");
        execute(
            &p,
            "PRAGMA foreign_keys=OFF; \
             INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) \
             VALUES('missing-bank','tok','missing-rec',1,1,'tok-v1');",
        )
        .await;
        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(err_ro.to_string().contains("foreign_key_check"), "{err_ro}");
        let store = Store::open(&p).await.unwrap();
        let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
        store.close().await;
        assert!(
            err_open.to_string().contains("foreign_key_check"),
            "{err_open}"
        );
    }

    // Probe 7 — stale_revoked_projections_in_tx (active projection row under a revoked source).
    {
        let p = backup(&f, "probe-stale-proj.sqlite3").await;
        restore_revocation(&f, &p, "n", "artifact", "run2").await;
        scrub(&p).await.unwrap();
        execute(
            &p,
            "UPDATE view_candidate_index SET state='pending' WHERE candidate_id='cand-p'",
        )
        .await;
        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(err_ro.to_string().contains("projection states"), "{err_ro}");
        let store = Store::open(&p).await.unwrap();
        let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
        store.close().await;
        assert!(
            err_open.to_string().contains("projection states"),
            "{err_open}"
        );
    }

    // Probe 8 — projections_complete_in_tx (missing projection row).
    {
        let p = clone_copy("probe-missing-proj.sqlite3");
        execute(
            &p,
            "DELETE FROM view_candidate_index WHERE candidate_id='cand-p'",
        )
        .await;
        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(
            err_ro.to_string().contains("projection rows are missing"),
            "{err_ro}"
        );
        let store = Store::open(&p).await.unwrap();
        let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
        store.close().await;
        assert!(
            err_open.to_string().contains("projection rows are missing"),
            "{err_open}"
        );
    }

    // Probe 9 — OPEN_JOBS (unfinished cleanup job).
    {
        let p = clone_copy("probe-open-job.sqlite3");
        execute(&p, "UPDATE revoke_cleanup_jobs SET state='pending'").await;
        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(
            err_ro.to_string().contains("unfinished cleanup job"),
            "{err_ro}"
        );
        let store = Store::open(&p).await.unwrap();
        let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
        store.close().await;
        assert!(
            err_open.to_string().contains("unfinished cleanup job"),
            "{err_open}"
        );
    }

    // Probe 10 — PRAGMA integrity_check (corrupted index key on a table index that no earlier probe scans).
    {
        let p = clone_copy("probe-integrity.sqlite3");
        let (rootpage, page_size, repo_id): (i64, i64, String) = {
            let mut c = connect(&p).await;
            let rp: i64 = sqlx::query_scalar(
                "SELECT rootpage FROM sqlite_master \
                 WHERE type='index' AND tbl_name='memory_banks' \
                 AND name LIKE 'sqlite_autoindex_memory_banks_%' \
                 ORDER BY rootpage DESC LIMIT 1",
            )
            .fetch_one(&mut c)
            .await
            .unwrap();
            let ps: i64 = sqlx::query_scalar("PRAGMA page_size")
                .fetch_one(&mut c)
                .await
                .unwrap();
            let rid: String = sqlx::query_scalar("SELECT repo_id FROM memory_banks LIMIT 1")
                .fetch_one(&mut c)
                .await
                .unwrap();
            c.close().await.unwrap();
            (rp, ps, rid)
        };
        let mut raw = std::fs::read(&p).unwrap();
        let page_start = usize::try_from((rootpage - 1) * page_size).unwrap();
        let page_end = page_start + usize::try_from(page_size).unwrap();
        let needle = repo_id.as_bytes();
        let rel = raw[page_start..page_end]
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("unique index page must contain repo_id");
        raw[page_start + rel] ^= 0x01;
        std::fs::write(&p, raw).unwrap();

        let err_ro = verify_restored_scrubbed_readonly(&p).await.unwrap_err();
        assert!(err_ro.to_string().contains("integrity_check"), "{err_ro}");
        let store = Store::open(&p).await.unwrap();
        let err_open = verify_restored_scrubbed(&store).await.unwrap_err();
        store.close().await;
        assert!(
            err_open.to_string().contains("integrity_check"),
            "{err_open}"
        );
    }
}

#[tokio::test]
async fn second_verification_after_vacuum_catches_late_corruption_and_keeps_pending_marker() {
    let f = fixture().await;
    let revoked_id = traced(&f, &f.bank, "run1", "i1", "sig-v2", "secret v2", "s1").await;
    let copy = backup(&f, "second-verify.sqlite3").await;
    restore_revocation(&f, &copy, "n", "memory_record", &revoked_id).await;
    assert_eq!(
        user_version(&copy).await,
        i64::from(RESTORE_SCRUB_PENDING_USER_VERSION)
    );

    // Inject corruption ONLY when `rotate_epochs` updates `bank_epoch_id` (AFTER the
    // first `verify(store)` has already succeeded). Only the post-VACUUM second
    // verification inside `verify_and_clear_pending_marker` can catch this and keep
    // `PRAGMA user_version = 1` intact.
    execute(
        &copy,
        &format!(
            "CREATE TRIGGER corrupt_after_first_verify AFTER UPDATE OF bank_epoch_id ON memory_banks \
             BEGIN UPDATE memory_records SET narrative_summary='reintroduced' WHERE record_id='{revoked_id}'; END;"
        ),
    )
    .await;

    let err = scrub(&copy).await.unwrap_err();
    assert!(
        err.to_string().contains("revoked record with text"),
        "expected post-VACUUM second verification failure, got: {err}"
    );
    assert_eq!(
        user_version(&copy).await,
        i64::from(RESTORE_SCRUB_PENDING_USER_VERSION),
        "failed post-VACUUM verification must roll back clearing PRAGMA user_version"
    );
    assert!(
        Store::open(&copy).await.is_err(),
        "Store::open must still refuse after failed post-VACUUM verification"
    );

    // Clean up trigger + injected text and verify rerun clears marker cleanly.
    execute(
        &copy,
        &format!(
            "DROP TRIGGER corrupt_after_first_verify; \
             UPDATE memory_records SET narrative_summary=NULL WHERE record_id='{revoked_id}';"
        ),
    )
    .await;
    scrub(&copy).await.unwrap();
    assert_eq!(user_version(&copy).await, 0);
    let reopened = Store::open(&copy).await.unwrap();
    reopened.close().await;
}

#[tokio::test]
async fn pending_scrub_marker_refuses_store_open_upgrade_open_and_backup_with_zero_writes() {
    let f = fixture().await;
    traced(&f, &f.bank, "run1", "i1", "sig-gate", "hello", "s1").await;
    let isolated_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(isolated_dir.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }
    let root = isolated_dir.path().canonicalize().unwrap();
    let copy = root.join("rsia.sqlite3");
    execute(&f.path, &format!("VACUUM INTO '{}'", copy.display())).await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // Even with zero revocation events, `replay_delta` sets PRAGMA user_version = 1.
    let code = "import importlib.util,sys
spec=importlib.util.spec_from_file_location('restore_backup',sys.argv[1])
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.replay_delta(sys.argv[2],[])";
    let out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .args(["-c", code, SCRIPT])
        .arg(&copy)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        user_version(&copy).await,
        i64::from(RESTORE_SCRUB_PENDING_USER_VERSION)
    );

    let before_bytes = std::fs::read(&copy).unwrap();
    let before_entries = || -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let entries0 = before_entries();

    // 1. Read-only helper, Store::open, and open_upgrade_database all refuse with zero writes.
    let err_ro = check_restore_scrub_not_pending_readonly(&copy)
        .await
        .unwrap_err();
    assert!(
        err_ro.to_string().contains("restore_scrub_required"),
        "{err_ro}"
    );
    let err_open = Store::open(&copy)
        .await
        .err()
        .expect("Store::open must refuse");
    assert!(
        err_open.to_string().contains("restore_scrub_required"),
        "{err_open}"
    );
    let err_upgrade = open_upgrade_database(&copy)
        .await
        .err()
        .expect("open_upgrade_database must refuse");
    assert!(
        err_upgrade.to_string().contains("restore_scrub_required"),
        "{err_upgrade}"
    );
    assert_eq!(std::fs::read(&copy).unwrap(), before_bytes);
    assert_eq!(before_entries(), entries0);

    // 2. Store::backup must refuse a pending-scrub DB with zero writes (no `backups/` created).
    let scrub_store = Store::open_for_restore_scrub(&copy).await.unwrap();
    let err_backup = scrub_store
        .backup(&admin("n"), BackupName::parse("blocked").unwrap())
        .unwrap()
        .complete()
        .await
        .unwrap_err();
    assert!(
        err_backup.to_string().contains("restore_scrub_required"),
        "{err_backup}"
    );
    assert!(
        !root.join("backups").exists(),
        "refused backup must not create backups/ directory"
    );

    // 3. Running restore_scrub clears PRAGMA user_version = 0, unblocking Store::open & Store::backup.
    restore_scrub(&scrub_store).await.unwrap();
    scrub_store.close().await;
    assert_eq!(user_version(&copy).await, 0);

    let live_store = Store::open(&copy).await.unwrap();
    live_store
        .backup(&admin("n"), BackupName::parse("allowed").unwrap())
        .unwrap()
        .complete()
        .await
        .unwrap();
    live_store.close().await;

    // 4. Unknown non-zero user_version fails closed even for open_for_restore_scrub.
    execute(&copy, "PRAGMA user_version = 99").await;
    let err_unknown_norm = Store::open(&copy)
        .await
        .err()
        .expect("Store::open must refuse unknown user_version");
    assert!(
        err_unknown_norm
            .to_string()
            .contains("unsupported database user_version 99"),
        "{err_unknown_norm}"
    );
    let err_unknown_scrub = Store::open_for_restore_scrub(&copy)
        .await
        .err()
        .expect("Store::open_for_restore_scrub must refuse unknown user_version");
    assert!(
        err_unknown_scrub
            .to_string()
            .contains("unsupported database user_version 99"),
        "{err_unknown_scrub}"
    );
}

#[tokio::test]
async fn uncheckpointed_wal_pending_scrub_marker_refuses_with_zero_shm_or_file_writes() {
    let f = fixture().await;
    let src_dir = tempfile::tempdir().unwrap();
    let src_db = src_dir.path().join("rsia.sqlite3");
    std::fs::copy(&f.path, &src_db).unwrap();
    // Keep WAL uncheckpointed so main DB page 1 bytes 60..64 remain 0 while
    // ONLY the `-wal` file carries the committed `PRAGMA user_version = 1`.
    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(&src_db)
            .create_if_missing(false),
    )
    .await
    .unwrap();
    sqlx::query("PRAGMA journal_mode = WAL")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("PRAGMA wal_autocheckpoint = 0")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("PRAGMA user_version = 1")
        .execute(&mut conn)
        .await
        .unwrap();

    let mut hdr = [0u8; 100];
    std::io::Read::read_exact(&mut std::fs::File::open(&src_db).unwrap(), &mut hdr).unwrap();
    assert_eq!(
        i32::from_be_bytes([hdr[60], hdr[61], hdr[62], hdr[63]]),
        0,
        "main DB page 1 must still have user_version = 0 before checkpoint"
    );
    let copied_dir = tempfile::tempdir().unwrap();
    let copied_db = copied_dir.path().join("rsia.sqlite3");
    for suffix in ["", "-wal", "-shm"] {
        let mut from = src_db.as_os_str().to_os_string();
        from.push(suffix);
        let mut to = copied_db.as_os_str().to_os_string();
        to.push(suffix);
        std::fs::copy(&from, &to).unwrap();
    }
    let _ = conn.close().await;

    let snap_dir = |dir: &Path| -> std::collections::BTreeMap<String, Vec<u8>> {
        let mut out = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            out.insert(name, std::fs::read(entry.path()).unwrap());
        }
        out
    };
    let before = snap_dir(copied_dir.path());
    assert!(before["rsia.sqlite3-wal"].len() > 32);

    let err_ro = evo_storage::check_restore_scrub_not_pending_readonly(&copied_db)
        .await
        .unwrap_err();
    assert!(
        err_ro.to_string().contains("restore_scrub_required"),
        "{err_ro}"
    );
    assert_eq!(snap_dir(copied_dir.path()), before);

    let err_open = Store::open(&copied_db)
        .await
        .err()
        .expect("Store::open must refuse uncheckpointed WAL pending-scrub marker");
    assert!(
        err_open.to_string().contains("restore_scrub_required"),
        "{err_open}"
    );
    assert_eq!(snap_dir(copied_dir.path()), before);

    let err_up = evo_storage::upgrade_snapshot::open_upgrade_database(&copied_db)
        .await
        .err()
        .expect("open_upgrade_database must refuse uncheckpointed WAL pending-scrub marker");
    assert!(
        err_up.to_string().contains("restore_scrub_required"),
        "{err_up}"
    );
    assert_eq!(snap_dir(copied_dir.path()), before);

    let scrub_store = Store::open_for_restore_scrub(&copied_db).await.unwrap();
    restore_scrub(&scrub_store).await.unwrap();
    scrub_store.close().await;

    let reopened = Store::open(&copied_db).await.unwrap();
    reopened.close().await;
}
