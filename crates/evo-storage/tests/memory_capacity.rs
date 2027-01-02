//! A-1 memory capacity limits, counter parity, query-log `COUNT(*)` ban and
//! deletion-path audit (plan2:AM-07, plan2:A1-13, plan2:RV-62, plan2:D-84).
use evo_core::capacity::{
    CapacityLimits, MAX_ACTIVE_SESSION_RECORDS, MAX_ACTIVE_SHARED_RECORDS,
    MAX_CODE_ROUND_PATCH_BYTES, MAX_CODE_ROUNDS, MAX_CODE_THREADS, MAX_ECHO_SPANS_BYTES,
    MAX_MEMORY_BANKS, MAX_MEMORY_DIFF_EVENTS, MAX_MEMORY_INGESTS, MAX_MEMORY_RECORDS,
    MAX_RECORD_UPSTREAM_NODES,
};
use evo_core::clock::Clock;
use evo_core::{Context, Role};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{
    CodeRoundInput, IngestCandidate, IngestInput, IngestResponse, IngestStatus,
};
use evo_storage::memory::tokens::memory_tokens_v1;
use evo_storage::sqlx::sqlite::SqliteConnectOptions;
use evo_storage::sqlx::{self, ConnectOptions, SqliteConnection};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, UNIX_EPOCH};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

const PERSISTENT: InstanceKind = InstanceKind::PersistentDev;
const NOW_MS: i64 = 2_000_000_000_000;
const DAY_MS: i64 = 86_400_000;
const MAX_POSTINGS_PER_RECORD: usize = 5_712;

const MEMORY_TABLES: [&str; 11] = [
    "memory_banks",
    "memory_records",
    "memory_diff_events",
    "memory_token_postings",
    "memory_snapshots",
    "memory_promotions",
    "memory_ingests",
    "code_threads",
    "code_rounds",
    "memory_recall_receipts",
    "memory_recall_receipt_items",
];

// ---------------------------------------------------------------------------
// Global sqlx::query recorder used by the write-transaction query-log test.
// Only stores opened with `Store::open_for_query_log_test` emit events.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct QueryRecorder {
    statements: Mutex<Vec<String>>,
}

impl QueryRecorder {
    fn clear(&self) {
        self.statements.lock().unwrap().clear();
    }

    fn drain(&self) -> Vec<String> {
        std::mem::take(&mut *self.statements.lock().unwrap())
    }
}

struct QueryCollector {
    recorder: Arc<QueryRecorder>,
}

#[derive(Default)]
struct SqlVisitor {
    summary: String,
    statement: String,
}

impl Visit for SqlVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "summary" => self.summary = value.to_owned(),
            "db.statement" => self.statement = value.to_owned(),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "summary" if self.summary.is_empty() => {
                self.summary = format!("{value:?}").trim_matches('"').to_owned();
            }
            "db.statement" if self.statement.is_empty() => {
                self.statement = format!("{value:?}").trim_matches('"').to_owned();
            }
            _ => {}
        }
    }
}

impl Subscriber for QueryCollector {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target() == "sqlx::query"
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if event.metadata().target() != "sqlx::query" {
            return;
        }
        let mut visitor = SqlVisitor::default();
        event.record(&mut visitor);
        let sql = if visitor.statement.trim().is_empty() {
            visitor.summary.trim().to_owned()
        } else {
            visitor.statement.trim().to_owned()
        };
        if !sql.is_empty() {
            self.recorder.statements.lock().unwrap().push(sql);
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn query_recorder() -> Arc<QueryRecorder> {
    static RECORDER: OnceLock<Arc<QueryRecorder>> = OnceLock::new();
    RECORDER
        .get_or_init(|| {
            let recorder = Arc::new(QueryRecorder::default());
            tracing::subscriber::set_global_default(QueryCollector {
                recorder: recorder.clone(),
            })
            .expect("global query recorder must install");
            recorder
        })
        .clone()
}

fn query_log_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Returns true when `sql` runs any `COUNT(...)` aggregate while referencing
/// one of the memory tables.
fn sql_counts_memory_table(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    let has_count = contains_count_call(&lower);
    if !has_count {
        return false;
    }
    MEMORY_TABLES
        .iter()
        .any(|table| contains_ident(&lower, table))
}

fn contains_count_call(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = b"count";
    let mut i = 0;
    while i + needle.len() < bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            if prev_ok {
                let mut j = i + needle.len();
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn contains_ident(haystack: &str, ident: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle = ident.as_bytes();
    if needle.len() > bytes.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let next_ok =
                i + needle.len() == bytes.len() || !is_ident_byte(bytes[i + needle.len()]);
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

// ---------------------------------------------------------------------------
// Shared fixtures and helpers
// ---------------------------------------------------------------------------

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

fn fixed_clock() -> Clock {
    Clock::injected(|| UNIX_EPOCH + Duration::from_millis(NOW_MS as u64))
}

async fn empty_store(
    limits: CapacityLimits,
    log_queries: bool,
) -> (tempfile::TempDir, PathBuf, Store) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = if log_queries {
        Store::open_for_query_log_test(&path, fixed_clock(), limits)
            .await
            .unwrap()
    } else {
        Store::open_with_seams(&path, fixed_clock(), limits)
            .await
            .unwrap()
    };
    (dir, path, store)
}

async fn fixture_inner(limits: CapacityLimits, log_queries: bool) -> Fixture {
    let (dir, path, store) = empty_store(limits, log_queries).await;
    let mut session = store.session().await.unwrap();
    let created = session
        .create_memory_bank(
            &admin("n"),
            PERSISTENT,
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
                bank_id: created.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    session
        .put(
            &admin("n"),
            "artifact",
            "run1",
            "admin",
            &service_run_body("run1", None),
        )
        .await
        .unwrap();
    session
        .put_edge(&admin("n"), "artifact", "run1", "artifact", "snap_root")
        .await
        .unwrap();
    session.commit().await.unwrap();
    Fixture {
        _dir: dir,
        path,
        store,
        bank: created.bank_id,
        epoch: created.bank_epoch_id,
    }
}

async fn fixture() -> Fixture {
    fixture_inner(CapacityLimits::default(), false).await
}

fn service_run_body(id: &str, session_id: Option<&str>) -> Value {
    let mut body = json!({
        "id": id,
        "owner": "agent",
        "goal": "capacity fixture run",
        "snapshot_id": "snap_root",
        "improver_version": "unavailable",
        "capabilities": [],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": 1,
        "host_class": "host-class",
        "ingress": "http"
    });
    if let Some(sid) = session_id {
        body["session_id"] = json!(sid);
    }
    body
}

async fn put_run(f: &Fixture, id: &str, session_id: Option<&str>) {
    let mut session = f.store.session().await.unwrap();
    session
        .put(
            &admin("n"),
            "artifact",
            id,
            "admin",
            &service_run_body(id, session_id),
        )
        .await
        .unwrap();
    session
        .put_edge(&admin("n"), "artifact", id, "artifact", "snap_root")
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// Raw inspection connection with statement logging disabled so test-side
/// verification queries never pollute the write-transaction query log.
async fn raw_at(path: &Path) -> SqliteConnection {
    SqliteConnectOptions::new()
        .filename(path)
        .disable_statement_logging()
        .connect()
        .await
        .unwrap()
}

async fn execute_at(path: &Path, sql: &str) {
    let mut conn = raw_at(path).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut conn)
        .await
        .unwrap();
}

async fn texts_at(path: &Path, sql: &str) -> Vec<String> {
    let mut conn = raw_at(path).await;
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_all(&mut conn)
        .await
        .unwrap()
}

async fn count_at(path: &Path, table_and_where: &str) -> i64 {
    let mut conn = raw_at(path).await;
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM {table_and_where}"
    )))
    .fetch_one(&mut conn)
    .await
    .unwrap()
}

/// Every table's row count plus in-place mutable columns of `memory_banks` and
/// `memory_records` to verify strict zero-write refusals.
async fn db_state_at(path: &Path) -> Vec<String> {
    let tables = texts_at(
        path,
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
    )
    .await;
    let mut out = Vec::new();
    for table in tables {
        let sql = format!("SELECT '{table}:' || COUNT(*) FROM \"{table}\"");
        out.extend(texts_at(path, &sql).await);
    }
    out.extend(
        texts_at(
            path,
            "SELECT json_array(bank_id,namespace,repo_id,bank_label,current_seq,record_count,active_count,session_active_count,state,extraction_enabled,updated_at_ms) FROM memory_banks ORDER BY bank_id",
        )
        .await,
    );
    out.extend(
        texts_at(
            path,
            "SELECT json_array(record_id,state,ended_seq,origin) FROM memory_records ORDER BY record_id",
        )
        .await,
    );
    out
}

async fn assert_bank_counters_match_rows(path: &Path) {
    assert_bank_counters_match_rows_with_record_offset(path, 0).await;
}

async fn assert_bank_counters_match_rows_with_record_offset(path: &Path, record_offset: i64) {
    let rows = texts_at(
        path,
        "SELECT json_array(
            b.bank_id,
            b.record_count,
            (SELECT COUNT(*) FROM memory_records r WHERE r.bank_id=b.bank_id),
            b.active_count,
            (SELECT COUNT(*) FROM memory_records r WHERE r.bank_id=b.bank_id AND r.state='active'),
            b.session_active_count,
            (SELECT COUNT(*) FROM memory_records r WHERE r.bank_id=b.bank_id AND r.state='active' AND r.scope_id GLOB 'sess:*')
         ) FROM memory_banks b ORDER BY b.bank_id",
    )
    .await;
    for row in rows {
        let arr: Value = serde_json::from_str(&row).unwrap();
        let bank_id = arr[0].as_str().unwrap();
        let expected_records = arr[2].as_i64().unwrap() + record_offset;
        assert_eq!(
            arr[1].as_i64().unwrap(),
            expected_records,
            "record_count mismatch for {bank_id} (offset={record_offset}): {row}"
        );
        assert_eq!(arr[3], arr[4], "active_count mismatch for {bank_id}: {row}");
        assert_eq!(
            arr[5], arr[6],
            "session_active_count mismatch for {bank_id}: {row}"
        );
    }
}

fn digest() -> String {
    "a".repeat(64)
}

fn signal(n: u64) -> String {
    format!("{n:064x}")
}

fn candidate(n: u64, summary: &str) -> IngestCandidate {
    IngestCandidate {
        signal_sha256: signal(n),
        narrative_summary: summary.into(),
        own_details: None,
    }
}

fn ingest_input(f: &Fixture, ingest_id: &str, candidates: Vec<IngestCandidate>) -> IngestInput {
    IngestInput {
        bank_id: f.bank.clone(),
        bank_epoch_id: f.epoch.clone(),
        ingest_id: ingest_id.into(),
        run_id: "run1".into(),
        scope_id: "project".into(),
        role_tag: "coder".into(),
        payload_sha256: digest(),
        actor_host: "host-1".into(),
        actor_host_class: "host-class".into(),
        echo_spans_json: "[]".into(),
        echo_spans_truncated: false,
        redactions: BTreeMap::new(),
        gap_reasons: Vec::new(),
        candidates,
        code_round: None,
    }
}

fn sample_round(step_key: &str, patch: String) -> CodeRoundInput {
    CodeRoundInput {
        step_key: step_key.into(),
        pre_tree_sha: "1".repeat(40),
        post_tree_sha: "2".repeat(40),
        worktree_side: "none".into(),
        worktree_state_sha256: None,
        patch,
        original_patch_sha256: "c".repeat(64),
        redacted_patch_sha256: None,
        exact_replayable: true,
        gap_reasons: Vec::new(),
    }
}

async fn try_ingest(f: &Fixture, input: &IngestInput) -> Result<IngestResponse, MemoryError> {
    let mut session = f.store.session().await.unwrap();
    let out = session
        .ingest_memory_trace(
            evo_core::extraction_permit::ExtractionPermit::test_only_bypass_kill_switch(),
            &host("n"),
            input,
        )
        .await;
    // Commit even after refusal so any leak inside the transaction would stick.
    session.commit().await.unwrap();
    out
}

async fn ingest_ok(f: &Fixture, input: &IngestInput) -> IngestResponse {
    try_ingest(f, input).await.unwrap()
}

fn assert_capacity_exceeded(
    error: MemoryError,
    limit_name: &str,
    used: u64,
    limit: u64,
    delta: u64,
) {
    match error {
        MemoryError::Refused(refusal) => {
            assert_eq!(refusal.code, "memory_capacity_exceeded");
            assert_eq!(
                refusal.details,
                Some(json!({
                    "limit_name": limit_name,
                    "used": used,
                    "limit": limit,
                    "delta": delta,
                }))
            );
        }
        MemoryError::Store(err) => {
            panic!("expected memory_capacity_exceeded ({limit_name}), got store error: {err}")
        }
    }
}

async fn seed_active_records(f: &Fixture, prefix: &str, count: u64, scope: &str, created_at: i64) {
    if count == 0 {
        return;
    }
    let d = digest();
    let session_delta = if scope.starts_with("sess:") { count } else { 0 };
    let base = format!(
        "(SELECT current_seq FROM memory_banks WHERE bank_id='{}')",
        f.bank
    );
    execute_at(
        &f.path,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{count})
             INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,narrative_summary,content_sha256,run_id,commit_seq,created_at_ms)
             SELECT '{prefix}'||i,'{bank}','lin_{prefix}'||i,'{d}','{scope}','working_fact','active','seeded','{d}','run1',{base}+i,{created_at} FROM n;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{count})
             INSERT INTO memory_diff_events(bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms)
             SELECT '{bank}',{base}+i,'add','{prefix}'||i,'host-1','{d}',{created_at} FROM n;
             UPDATE memory_banks
                SET current_seq=current_seq+{count},
                    record_count=record_count+{count},
                    active_count=active_count+{count},
                    session_active_count=session_active_count+{session_delta}
              WHERE bank_id='{bank}'",
            bank = f.bank
        ),
    )
    .await;
}

async fn seed_banks(path: &Path, count: u64) {
    if count == 0 {
        return;
    }
    execute_at(
        path,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{count})
             INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,state,created_at_ms,updated_at_ms)
             SELECT 'seed_bank_'||i,'ns_'||(i%4),'repo','label_'||i,'development','seed_epoch_'||i,
                    CASE WHEN i%2=0 THEN 'archived' ELSE 'active' END,0,0 FROM n"
        ),
    )
    .await;
}

async fn seed_ingests(f: &Fixture, count: u64) {
    if count == 0 {
        return;
    }
    execute_at(
        &f.path,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{count})
             INSERT INTO memory_ingests(bank_id,bank_epoch_id,ingest_id,actor_host,actor_host_class,run_id,scope_id,role_tag,payload_sha256,candidate_ids_json,status,first_response_json,recorded_at_ms)
             SELECT '{bank}','{epoch}','seed_ing_'||i,'host-1','host-class','run1','project','coder','{d}','[]','no_candidates','{{}}',0 FROM n",
            bank = f.bank,
            epoch = f.epoch,
            d = digest()
        ),
    )
    .await;
}

async fn seed_code_threads(f: &Fixture, count: u64) {
    if count == 0 {
        return;
    }
    execute_at(
        &f.path,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{count})
             INSERT INTO code_threads(thread_id,bank_id,run_id,step_key,scope_id,state,created_at_ms)
             SELECT 'thr_'||printf('%032d',i),'{bank}','run1','seed_step_'||i,'project','open',0 FROM n",
            bank = f.bank
        ),
    )
    .await;
}

async fn seed_code_rounds(f: &Fixture, thread_id: &str, start_seq: u64, end_seq: u64) {
    if start_seq > end_seq {
        return;
    }
    execute_at(
        &f.path,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT {start_seq} UNION ALL SELECT i+1 FROM n WHERE i<{end_seq})
             INSERT INTO code_rounds(thread_id,bank_id,round_seq,pre_tree_sha,post_tree_sha,original_patch_sha256,exact_replayable,gap_reasons_json,recorded_at_ms)
             SELECT '{thread_id}','{bank}',i,'{pre}','{post}','{d}',1,'[]',0 FROM n",
            bank = f.bank,
            pre = "1".repeat(40),
            post = "2".repeat(40),
            d = "c".repeat(64)
        ),
    )
    .await;
}

/// Builds a linear artifact dependency chain starting at `run_id` with exactly
/// `total_nodes` nodes in `closure([("artifact", run_id)])` (including `run_id`).
async fn seed_artifact_chain(f: &Fixture, run_id: &str, prefix: &str, total_nodes: u64) {
    assert!(total_nodes >= 1);
    if total_nodes == 1 {
        return;
    }
    let hops = total_nodes - 1;
    execute_at(
        &f.path,
        &format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{hops})
             INSERT INTO dependencies(namespace,src_kind,src_id,dst_kind,dst_id)
             SELECT 'n','artifact',CASE WHEN i=1 THEN '{run_id}' ELSE '{prefix}_'||(i-1) END,'artifact','{prefix}_'||i FROM n"
        ),
    )
    .await;
}

/// Builds a compact JSON array of EchoSpan-shaped objects whose UTF-8 byte
/// length is exactly `target_bytes`.
fn exact_echo_spans_json(target_bytes: usize) -> String {
    let wm = "a".repeat(64);
    let mut items: Vec<String> = Vec::new();
    let mut len = 2usize; // "[]"
    let mut idx = 0u64;
    loop {
        let item = format!(
            "{{\"event_index\":{idx},\"field\":\"content\",\"length\":10,\"offset\":0,\"watermark_sha256\":\"{wm}\"}}"
        );
        let added = item.len() + usize::from(!items.is_empty());
        // Leave enough room (160..=300 bytes) to hit `target_bytes` exactly.
        if target_bytes.saturating_sub(len + added) < 160 {
            break;
        }
        items.push(item);
        len += added;
        idx += 1;
    }
    let remaining = target_bytes - len - usize::from(!items.is_empty());
    // Fill remaining bytes with two realistic EchoSpan elements whose combined
    // length (plus comma) equals `remaining`.
    let base_null = format!(
        "{{\"event_index\":{idx},\"field\":\"content\",\"length\":1,\"offset\":1,\"watermark_sha256\":null}}"
    );
    let pad_digits = if remaining >= base_null.len() + 1 + base_null.len() {
        let first = base_null.clone();
        items.push(first);
        len += base_null.len() + usize::from(items.len() > 1);
        idx += 1;
        target_bytes - len - 1
    } else {
        remaining
    };
    let template_len = format!(
        "{{\"event_index\":{idx},\"field\":\"content\",\"length\":1,\"offset\":,\"watermark_sha256\":null}}"
    )
    .len();
    assert!(
        pad_digits > template_len,
        "remaining={remaining} pad_digits={pad_digits} template_len={template_len}"
    );
    let offset_digits = pad_digits - template_len;
    let offset_num = "9".repeat(offset_digits);
    let tail = format!(
        "{{\"event_index\":{idx},\"field\":\"content\",\"length\":1,\"offset\":{offset_num},\"watermark_sha256\":null}}"
    );
    items.push(tail);
    let out = format!("[{}]", items.join(","));
    assert_eq!(out.len(), target_bytes);
    out
}

// ===========================================================================
// 1-2. memory_banks (MAX_MEMORY_BANKS = 100, limit_name = "bank_count")
// ===========================================================================

#[tokio::test]
async fn memory_banks_is_accepted_just_below_the_limit() {
    let (_dir, path, store) = empty_store(CapacityLimits::default(), false).await;
    seed_banks(&path, MAX_MEMORY_BANKS - 1).await;
    assert_eq!(count_at(&path, "memory_banks").await, 99);
    assert_bank_counters_match_rows(&path).await;

    let mut session = store.session().await.unwrap();
    let created = session
        .create_memory_bank(
            &admin("n"),
            PERSISTENT,
            &CreateBankRequest {
                request_key: "bank-100".into(),
                repo_id: "repo".into(),
                bank_label: "hundredth".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();

    assert!(!created.replayed);
    assert_eq!(
        count_at(&path, "memory_banks").await,
        MAX_MEMORY_BANKS as i64
    );
    assert_bank_counters_match_rows(&path).await;
}

#[tokio::test]
async fn memory_banks_is_refused_at_the_limit() {
    let (_dir, path, store) = empty_store(CapacityLimits::default(), false).await;
    seed_banks(&path, MAX_MEMORY_BANKS).await;
    assert_eq!(count_at(&path, "memory_banks").await, 100);
    assert_bank_counters_match_rows(&path).await;
    let before = db_state_at(&path).await;

    let mut session = store.session().await.unwrap();
    let err = session
        .create_memory_bank(
            &admin("n"),
            PERSISTENT,
            &CreateBankRequest {
                request_key: "bank-101".into(),
                repo_id: "repo".into(),
                bank_label: "over-limit".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap_err();
    session.commit().await.unwrap();

    assert_capacity_exceeded(err, "bank_count", MAX_MEMORY_BANKS, MAX_MEMORY_BANKS, 1);
    assert_eq!(
        db_state_at(&path).await,
        before,
        "refusal must write nothing"
    );
    assert_bank_counters_match_rows(&path).await;
}

// ===========================================================================
// 3-5. active_shared_records (MAX_ACTIVE_SHARED_RECORDS = 2000)
// ===========================================================================

#[tokio::test]
async fn active_shared_records_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    seed_active_records(&f, "sh_", MAX_ACTIVE_SHARED_RECORDS - 1, "project", 10).await;
    assert_bank_counters_match_rows(&f.path).await;

    let response = ingest_ok(
        &f,
        &ingest_input(&f, "i_2000", vec![candidate(1, "last shared slot")]),
    )
    .await;
    assert_eq!(response.status, IngestStatus::Committed);
    assert_eq!(response.records.len(), 1);
    assert_eq!(
        response.commit_seq_range,
        Some([MAX_ACTIVE_SHARED_RECORDS, MAX_ACTIVE_SHARED_RECORDS])
    );
    assert_eq!(
        count_at(
            &f.path,
            "memory_records WHERE state='active' AND scope_id NOT GLOB 'sess:*'"
        )
        .await,
        MAX_ACTIVE_SHARED_RECORDS as i64
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn active_shared_records_is_refused_at_the_limit() {
    let f = fixture().await;
    seed_active_records(&f, "sh_", MAX_ACTIVE_SHARED_RECORDS - 1, "project", 10).await;
    assert_bank_counters_match_rows(&f.path).await;
    let target = ingest_ok(
        &f,
        &ingest_input(&f, "i_target", vec![candidate(1, "original")]),
    )
    .await;
    let target_id = target.records[0].record_id.clone();
    assert_bank_counters_match_rows(&f.path).await;

    // Mixed batch at 2000: superseding candidate writes, new signals are skipped.
    let mixed = ingest_ok(
        &f,
        &ingest_input(
            &f,
            "i_mixed",
            vec![
                candidate(1, "updated"),
                candidate(900_001, "new one"),
                candidate(900_002, "new two"),
            ],
        ),
    )
    .await;
    assert_eq!(mixed.status, IngestStatus::Committed);
    assert_eq!(mixed.records.len(), 1);
    assert_eq!(
        mixed.records[0].supersedes.as_deref(),
        Some(target_id.as_str())
    );
    assert_eq!(mixed.gap_reasons, ["active_capacity_skipped:2"]);
    assert_bank_counters_match_rows(&f.path).await;

    // Only new signals remaining at 2000: 409 memory_capacity_exceeded, zero writes.
    let before = db_state_at(&f.path).await;
    let err = try_ingest(
        &f,
        &ingest_input(&f, "i_only_new", vec![candidate(900_003, "blocked new")]),
    )
    .await
    .unwrap_err();
    assert_capacity_exceeded(
        err,
        "active_records_shared",
        MAX_ACTIVE_SHARED_RECORDS,
        MAX_ACTIVE_SHARED_RECORDS,
        1,
    );
    assert_eq!(
        db_state_at(&f.path).await,
        before,
        "refusal must write nothing"
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn active_shared_records_is_refused_when_other_skips_leave_nothing_to_write() {
    let f = fixture().await;
    seed_active_records(&f, "sh_", MAX_ACTIVE_SHARED_RECORDS - 1, "project", 10).await;
    assert_bank_counters_match_rows(&f.path).await;
    let mut first = ingest_input(&f, "i_2000", vec![candidate(1, "unchanged summary")]);
    first.candidates[0].own_details = Some("unchanged details".into());
    ingest_ok(&f, &first).await;
    assert_bank_counters_match_rows(&f.path).await;

    // Byte-identical candidate (skipped without writing) + new signal (over capacity)
    // leaves nothing written in total -> 409 memory_capacity_exceeded, zero writes.
    let before = db_state_at(&f.path).await;
    let mut same = candidate(1, "unchanged summary");
    same.own_details = Some("unchanged details".into());
    let err = try_ingest(
        &f,
        &ingest_input(
            &f,
            "i_all_skipped",
            vec![same, candidate(900_001, "over cap")],
        ),
    )
    .await
    .unwrap_err();
    assert_capacity_exceeded(
        err,
        "active_records_shared",
        MAX_ACTIVE_SHARED_RECORDS,
        MAX_ACTIVE_SHARED_RECORDS,
        1,
    );
    assert_eq!(
        db_state_at(&f.path).await,
        before,
        "refusal must write nothing"
    );
    assert_bank_counters_match_rows(&f.path).await;
}

// ===========================================================================
// 6-7. active_session_records (MAX_ACTIVE_SESSION_RECORDS = 1000)
// ===========================================================================

#[tokio::test]
async fn active_session_records_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    put_run(&f, "run_sess_ok", Some("sess-cap-ok")).await;
    seed_active_records(
        &f,
        "ss_",
        MAX_ACTIVE_SESSION_RECORDS - 1,
        "sess:sess-cap-ok",
        10,
    )
    .await;
    assert_bank_counters_match_rows(&f.path).await;

    let mut req = ingest_input(&f, "i_sess_1000", vec![candidate(1, "last session slot")]);
    req.run_id = "run_sess_ok".into();
    req.scope_id = "sess:sess-cap-ok".into();
    let response = ingest_ok(&f, &req).await;
    assert_eq!(response.status, IngestStatus::Committed);
    assert_eq!(response.records.len(), 1);
    assert_eq!(
        count_at(
            &f.path,
            "memory_records WHERE state='active' AND scope_id GLOB 'sess:*'"
        )
        .await,
        MAX_ACTIVE_SESSION_RECORDS as i64
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn active_session_records_is_refused_at_the_limit() {
    let f = fixture().await;
    put_run(&f, "run_sess_full", Some("sess-cap-full")).await;
    seed_active_records(
        &f,
        "ss_",
        MAX_ACTIVE_SESSION_RECORDS - 1,
        "sess:sess-cap-full",
        10,
    )
    .await;
    assert_bank_counters_match_rows(&f.path).await;

    let mut seed_target = ingest_input(&f, "i_sess_target", vec![candidate(1, "sess v1")]);
    seed_target.run_id = "run_sess_full".into();
    seed_target.scope_id = "sess:sess-cap-full".into();
    let target = ingest_ok(&f, &seed_target).await;
    let target_id = target.records[0].record_id.clone();
    assert_bank_counters_match_rows(&f.path).await;

    // Mixed batch on session scope at 1000: superseding succeeds, new signal skips.
    let mut mixed = ingest_input(
        &f,
        "i_sess_mixed",
        vec![candidate(1, "sess v2"), candidate(900_001, "sess new")],
    );
    mixed.run_id = "run_sess_full".into();
    mixed.scope_id = "sess:sess-cap-full".into();
    let mixed_resp = ingest_ok(&f, &mixed).await;
    assert_eq!(mixed_resp.records.len(), 1);
    assert_eq!(
        mixed_resp.records[0].supersedes.as_deref(),
        Some(target_id.as_str())
    );
    assert_eq!(mixed_resp.gap_reasons, ["active_capacity_skipped:1"]);
    assert_bank_counters_match_rows(&f.path).await;

    // Only new signals on session scope at 1000: 409 active_records_session, zero writes.
    let before = db_state_at(&f.path).await;
    let mut only_new = ingest_input(&f, "i_sess_over", vec![candidate(900_002, "blocked")]);
    only_new.run_id = "run_sess_full".into();
    only_new.scope_id = "sess:sess-cap-full".into();
    let err = try_ingest(&f, &only_new).await.unwrap_err();
    assert_capacity_exceeded(
        err,
        "active_records_session",
        MAX_ACTIVE_SESSION_RECORDS,
        MAX_ACTIVE_SESSION_RECORDS,
        1,
    );
    assert_eq!(
        db_state_at(&f.path).await,
        before,
        "refusal must write nothing"
    );
    assert_bank_counters_match_rows(&f.path).await;

    // Project-layer write still succeeds while session layer is full.
    let mut proj = ingest_input(
        &f,
        "i_proj_ok",
        vec![candidate(900_003, "project still works")],
    );
    proj.run_id = "run_sess_full".into();
    proj.scope_id = "project".into();
    let proj_resp = ingest_ok(&f, &proj).await;
    assert_eq!(proj_resp.status, IngestStatus::Committed);
    assert_eq!(proj_resp.records.len(), 1);
    assert_bank_counters_match_rows(&f.path).await;
}

// ===========================================================================
// 8-9. memory_records_total (MAX_MEMORY_RECORDS = 500_000, records_total)
// ===========================================================================

#[tokio::test]
async fn memory_records_total_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    let synthetic_offset = (MAX_MEMORY_RECORDS - 1) as i64;
    execute_at(
        &f.path,
        &format!(
            "UPDATE memory_banks SET record_count={}, current_seq={} WHERE bank_id='{}'",
            MAX_MEMORY_RECORDS - 1,
            MAX_MEMORY_RECORDS - 1,
            f.bank
        ),
    )
    .await;
    assert_bank_counters_match_rows_with_record_offset(&f.path, synthetic_offset).await;

    let response = ingest_ok(
        &f,
        &ingest_input(&f, "i_500k", vec![candidate(1, "last record")]),
    )
    .await;
    assert_eq!(response.status, IngestStatus::Committed);
    assert_eq!(response.records.len(), 1);
    assert_eq!(
        texts_at(
            &f.path,
            &format!(
                "SELECT CAST(record_count AS TEXT) FROM memory_banks WHERE bank_id='{}'",
                f.bank
            )
        )
        .await,
        [MAX_MEMORY_RECORDS.to_string()]
    );
    assert_bank_counters_match_rows_with_record_offset(&f.path, synthetic_offset).await;
}

#[tokio::test]
async fn memory_records_total_is_refused_at_the_limit() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    let synthetic_offset = MAX_MEMORY_RECORDS as i64;
    execute_at(
        &f.path,
        &format!(
            "UPDATE memory_banks SET record_count={}, current_seq={} WHERE bank_id='{}'",
            MAX_MEMORY_RECORDS, MAX_MEMORY_RECORDS, f.bank
        ),
    )
    .await;
    assert_bank_counters_match_rows_with_record_offset(&f.path, synthetic_offset).await;
    let before = db_state_at(&f.path).await;

    let err = try_ingest(
        &f,
        &ingest_input(&f, "i_500k_1", vec![candidate(1, "over")]),
    )
    .await
    .unwrap_err();
    assert_capacity_exceeded(
        err,
        "records_total",
        MAX_MEMORY_RECORDS,
        MAX_MEMORY_RECORDS,
        1,
    );
    assert_eq!(
        db_state_at(&f.path).await,
        before,
        "refusal must write nothing"
    );
    assert_bank_counters_match_rows_with_record_offset(&f.path, synthetic_offset).await;
}

// ===========================================================================
// 10-12. memory_diff_events (MAX_MEMORY_DIFF_EVENTS = 1_000_000, diff_events)
// ===========================================================================

#[tokio::test]
async fn memory_diff_events_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    execute_at(
        &f.path,
        &format!(
            "UPDATE memory_banks SET current_seq={} WHERE bank_id='{}'",
            MAX_MEMORY_DIFF_EVENTS - 1,
            f.bank
        ),
    )
    .await;
    assert_bank_counters_match_rows(&f.path).await;

    let response = ingest_ok(
        &f,
        &ingest_input(&f, "i_1m", vec![candidate(1, "last event")]),
    )
    .await;
    assert_eq!(response.status, IngestStatus::Committed);
    assert_eq!(
        response.commit_seq_range,
        Some([MAX_MEMORY_DIFF_EVENTS, MAX_MEMORY_DIFF_EVENTS])
    );
    assert_eq!(
        texts_at(
            &f.path,
            &format!(
                "SELECT CAST(current_seq AS TEXT) FROM memory_banks WHERE bank_id='{}'",
                f.bank
            )
        )
        .await,
        [MAX_MEMORY_DIFF_EVENTS.to_string()]
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn memory_diff_events_is_refused_at_the_limit() {
    let f = fixture().await;
    execute_at(
        &f.path,
        &format!(
            "UPDATE memory_banks SET current_seq={} WHERE bank_id='{}'",
            MAX_MEMORY_DIFF_EVENTS, f.bank
        ),
    )
    .await;
    assert_bank_counters_match_rows(&f.path).await;
    let before = db_state_at(&f.path).await;

    let err = try_ingest(&f, &ingest_input(&f, "i_1m_1", vec![candidate(1, "over")]))
        .await
        .unwrap_err();
    assert_capacity_exceeded(
        err,
        "diff_events",
        MAX_MEMORY_DIFF_EVENTS,
        MAX_MEMORY_DIFF_EVENTS,
        1,
    );
    assert_eq!(
        db_state_at(&f.path).await,
        before,
        "refusal must write nothing"
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn memory_archive_and_cleanup_complete_at_the_event_bound() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    let seeded = ingest_ok(
        &f,
        &ingest_input(
            &f,
            "i_seed",
            vec![candidate(1, "to archive"), candidate(2, "to revoke")],
        ),
    )
    .await;
    let rec_archive = seeded.records[0].record_id.clone();
    let rec_revoke = seeded.records[1].record_id.clone();
    let d = digest();
    // Seed one expired snapshot and raise current_seq to the 1,000,000 bound.
    execute_at(
        &f.path,
        &format!(
            "INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms)
             VALUES('snap_exp','{bank}','{epoch}','fr_exp','[\"project\"]',2,0,'x','v',60,'{d}','{d}',{created},{expires});
             UPDATE memory_banks SET current_seq={bound} WHERE bank_id='{bank}'",
            bank = f.bank,
            epoch = f.epoch,
            created = NOW_MS - 2 * DAY_MS,
            expires = NOW_MS - DAY_MS,
            bound = MAX_MEMORY_DIFF_EVENTS
        ),
    )
    .await;
    assert_bank_counters_match_rows(&f.path).await;

    // Normal ingest is refused at the event bound.
    let err = try_ingest(&f, &ingest_input(&f, "i_blocked", vec![candidate(3, "no")]))
        .await
        .unwrap_err();
    assert_capacity_exceeded(
        err,
        "diff_events",
        MAX_MEMORY_DIFF_EVENTS,
        MAX_MEMORY_DIFF_EVENTS,
        1,
    );
    assert_bank_counters_match_rows(&f.path).await;

    // 1. memory.records.archive completes and writes+counts its archive event.
    let mut session = f.store.session().await.unwrap();
    let arch_page = session
        .archive_memory_records(&admin("n"), &f.bank, std::slice::from_ref(&rec_archive))
        .await
        .unwrap();
    session.commit().await.unwrap();
    assert_eq!(arch_page.archived, 1);
    assert!(arch_page.not_active.is_empty());
    assert_bank_counters_match_rows(&f.path).await;

    // 2. memory.cleanup.run (expired snapshots) completes and writes+counts its cleanup event.
    let mut session = f.store.session().await.unwrap();
    let deleted = session
        .cleanup_expired_snapshots(&admin("n"), &f.bank)
        .await
        .unwrap();
    session.commit().await.unwrap();
    assert_eq!(deleted, 1);
    assert_bank_counters_match_rows(&f.path).await;

    // 3. Revocation cleanup completes and writes+counts its revoke event.
    let mut status = LifecycleStore::begin_revoke(
        &admin("n"),
        &f.store,
        TypedObjectRef {
            kind: "memory_record".into(),
            id: rec_revoke.clone(),
        },
        "revoked at event bound",
        NOW_MS / 1000,
    )
    .await
    .unwrap();
    for step in 1..20 {
        if matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
            break;
        }
        status = LifecycleStore::cleanup_step(
            &admin("n"),
            &f.store,
            &status.job_id,
            16,
            NOW_MS / 1000 + step,
        )
        .await
        .unwrap();
    }
    assert_eq!(status.state, CleanupState::Complete);

    // All three events were written at 1_000_001..=1_000_003 and counted.
    assert_eq!(
        texts_at(
            &f.path,
            &format!(
                "SELECT json_array(commit_seq,op,record_id) FROM memory_diff_events WHERE bank_id='{}' AND commit_seq>{} ORDER BY commit_seq",
                f.bank, MAX_MEMORY_DIFF_EVENTS
            )
        )
        .await,
        [
            json!([MAX_MEMORY_DIFF_EVENTS + 1, "archive", rec_archive]).to_string(),
            json!([MAX_MEMORY_DIFF_EVENTS + 2, "cleanup", null]).to_string(),
            json!([MAX_MEMORY_DIFF_EVENTS + 3, "revoke", rec_revoke]).to_string(),
        ]
    );
    assert_eq!(
        texts_at(
            &f.path,
            &format!(
                "SELECT CAST(current_seq AS TEXT) FROM memory_banks WHERE bank_id='{}'",
                f.bank
            )
        )
        .await,
        [(MAX_MEMORY_DIFF_EVENTS + 3).to_string()]
    );
    assert_bank_counters_match_rows(&f.path).await;
}

// ===========================================================================
// 13-14. record_upstream_closure (MAX_RECORD_UPSTREAM_NODES = 9000)
// ===========================================================================

#[tokio::test]
async fn record_upstream_closure_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    // run1 -> snap_root: closure([first]) = {first, run1, snap_root} = 3 nodes.
    let first = ingest_ok(
        &f,
        &ingest_input(&f, "i_first", vec![candidate(1, "origin fact")]),
    )
    .await;
    let first_id = first.records[0].record_id.clone();
    assert_bank_counters_match_rows(&f.path).await;

    // Build run2 with 8,996 nodes in closure([run2]).
    // Together with {first, run1, snap_root} (3 nodes) + the new record itself (1 node)
    // = 8,996 + 3 + 1 = 9,000 nodes (exactly within MAX_RECORD_UPSTREAM_NODES).
    put_run(&f, "run_ok", None).await;
    seed_artifact_chain(&f, "run_ok", "ok_node", MAX_RECORD_UPSTREAM_NODES - 4).await;

    let mut second_in = ingest_input(&f, "i_second", vec![candidate(1, "updated fact")]);
    second_in.run_id = "run_ok".into();
    let second = ingest_ok(&f, &second_in).await;

    assert!(
        second.gap_reasons.is_empty(),
        "expected inheritance within 9000 nodes, got {:?}",
        second.gap_reasons
    );
    assert_eq!(
        second.records[0].supersedes.as_deref(),
        Some(first_id.as_str())
    );
    let second_id = &second.records[0].record_id;
    assert_eq!(
        texts_at(
            &f.path,
            &format!(
                "SELECT json_array(parent_record_id,inherited_details_block) FROM memory_records WHERE record_id='{second_id}'"
            )
        )
        .await,
        [json!([first_id, "previous: origin fact"]).to_string()]
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn record_upstream_closure_restarts_the_lineage_on_ingest() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    // closure([first]) = {first, run1, snap_root} = 3 nodes.
    let first = ingest_ok(
        &f,
        &ingest_input(&f, "i_first", vec![candidate(1, "origin fact")]),
    )
    .await;
    let first_id = first.records[0].record_id.clone();
    let lineage = first.records[0].lineage_id.clone();
    assert_bank_counters_match_rows(&f.path).await;

    // Build run_over with 8,997 nodes in closure([run_over]).
    // Inheriting `first` would yield 8,997 + 3 + 1 = 9,001 > 9,000 nodes, while
    // without inheriting it has 8,997 + 1 = 8,998 <= 9,000 nodes.
    put_run(&f, "run_over", None).await;
    seed_artifact_chain(&f, "run_over", "over_node", MAX_RECORD_UPSTREAM_NODES - 3).await;

    let mut second_in = ingest_input(&f, "i_restart", vec![candidate(1, "restarted fact")]);
    second_in.run_id = "run_over".into();
    let second = ingest_ok(&f, &second_in).await;

    assert_eq!(second.status, IngestStatus::Committed);
    assert_eq!(second.records.len(), 1);
    assert_eq!(
        second.records[0].supersedes.as_deref(),
        Some(first_id.as_str())
    );
    assert_eq!(second.gap_reasons, [format!("lineage_restarted:{lineage}")]);
    let second_id = &second.records[0].record_id;
    assert_eq!(
        texts_at(
            &f.path,
            &format!(
                "SELECT json_array(parent_record_id,inherited_details_block) FROM memory_records WHERE record_id='{second_id}'"
            )
        )
        .await,
        ["[null,null]"]
    );
    assert_eq!(
        texts_at(
            &f.path,
            &format!(
                "SELECT dst_kind || ':' || dst_id FROM dependencies WHERE src_kind='memory_record' AND src_id='{second_id}'"
            )
        )
        .await,
        ["artifact:run_over"]
    );
    assert_bank_counters_match_rows(&f.path).await;
}

// ===========================================================================
// 15-16. memory_ingests (MAX_MEMORY_INGESTS = 50_000, limit_name = "ingests")
// ===========================================================================

#[tokio::test]
async fn memory_ingests_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    seed_ingests(&f, MAX_MEMORY_INGESTS - 1).await;
    assert_bank_counters_match_rows(&f.path).await;

    let response = ingest_ok(&f, &ingest_input(&f, "i_50000", Vec::new())).await;
    assert_eq!(response.status, IngestStatus::NoCandidates);
    assert_eq!(
        count_at(&f.path, "memory_ingests").await,
        MAX_MEMORY_INGESTS as i64
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn memory_ingests_is_refused_at_the_limit() {
    let f = fixture().await;
    seed_ingests(&f, MAX_MEMORY_INGESTS - 1).await;
    assert_bank_counters_match_rows(&f.path).await;
    let last_in = ingest_input(&f, "i_50000", Vec::new());
    ingest_ok(&f, &last_in).await;
    assert_bank_counters_match_rows(&f.path).await;
    let before = db_state_at(&f.path).await;

    let err = try_ingest(&f, &ingest_input(&f, "i_50001", vec![candidate(1, "over")]))
        .await
        .unwrap_err();
    assert_capacity_exceeded(err, "ingests", MAX_MEMORY_INGESTS, MAX_MEMORY_INGESTS, 1);
    assert_eq!(
        db_state_at(&f.path).await,
        before,
        "refusal must write nothing"
    );
    assert_bank_counters_match_rows(&f.path).await;

    // Replaying an existing ingest at the limit still returns the cached response.
    let replay = ingest_ok(&f, &last_in).await;
    assert!(replay.replayed);
    assert_eq!(db_state_at(&f.path).await, before);
    assert_bank_counters_match_rows(&f.path).await;
}

// ===========================================================================
// 17-18. ingest_echo_spans_bytes (MAX_ECHO_SPANS_BYTES = 16_384)
// ===========================================================================

#[tokio::test]
async fn ingest_echo_spans_bytes_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    let exact = exact_echo_spans_json(MAX_ECHO_SPANS_BYTES);
    assert_eq!(exact.len(), MAX_ECHO_SPANS_BYTES);

    let mut req = ingest_input(&f, "i_echo_exact", Vec::new());
    req.echo_spans_json = exact.clone();
    req.echo_spans_truncated = false;
    let response = ingest_ok(&f, &req).await;

    assert!(!response.echo_spans_truncated);
    assert_eq!(
        texts_at(
            &f.path,
            "SELECT echo_spans_json FROM memory_ingests WHERE ingest_id='i_echo_exact'"
        )
        .await,
        [exact]
    );
    assert_eq!(
        texts_at(
            &f.path,
            "SELECT CAST(echo_spans_truncated AS TEXT) FROM memory_ingests WHERE ingest_id='i_echo_exact'"
        )
        .await,
        ["0"]
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn ingest_echo_spans_bytes_is_refused_at_the_limit() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    // Construct a compact JSON array exactly 1 byte over 16,384 bytes.
    let exact = exact_echo_spans_json(MAX_ECHO_SPANS_BYTES);
    let mut parsed: Vec<Value> = serde_json::from_str(&exact).unwrap();
    let count_at_exact = parsed.len();
    // Append one extra realistic span so compact length > MAX_ECHO_SPANS_BYTES.
    parsed.push(json!({
        "event_index": 9999,
        "field": "content",
        "length": 42,
        "offset": 12,
        "watermark_sha256": null
    }));
    let oversized = serde_json::to_string(&parsed).unwrap();
    assert!(oversized.len() > MAX_ECHO_SPANS_BYTES);

    // Also test a payload that is literally 16,385 bytes (1 byte over).
    let one_over = exact_echo_spans_json(MAX_ECHO_SPANS_BYTES + 1);
    assert_eq!(one_over.len(), MAX_ECHO_SPANS_BYTES + 1);

    let mut req1 = ingest_input(&f, "i_echo_over_1", Vec::new());
    req1.echo_spans_json = oversized.clone();
    let r1 = ingest_ok(&f, &req1).await;
    assert!(r1.echo_spans_truncated);

    let mut req2 = ingest_input(&f, "i_echo_over_2", Vec::new());
    req2.echo_spans_json = oversized;
    let r2 = ingest_ok(&f, &req2).await;
    assert!(r2.echo_spans_truncated);

    let stored_1 = texts_at(
        &f.path,
        "SELECT echo_spans_json FROM memory_ingests WHERE ingest_id='i_echo_over_1'",
    )
    .await
    .remove(0);
    let stored_2 = texts_at(
        &f.path,
        "SELECT echo_spans_json FROM memory_ingests WHERE ingest_id='i_echo_over_2'",
    )
    .await
    .remove(0);
    assert_eq!(stored_1, stored_2, "truncation must be deterministic");
    assert_eq!(stored_1.len(), MAX_ECHO_SPANS_BYTES);
    let stored_items: Vec<Value> = serde_json::from_str(&stored_1).unwrap();
    assert_eq!(stored_items.len(), count_at_exact);

    let mut req3 = ingest_input(&f, "i_echo_16385", Vec::new());
    req3.echo_spans_json = one_over;
    let r3 = ingest_ok(&f, &req3).await;
    assert!(r3.echo_spans_truncated);
    let stored_3 = texts_at(
        &f.path,
        "SELECT echo_spans_json FROM memory_ingests WHERE ingest_id='i_echo_16385'",
    )
    .await
    .remove(0);
    assert!(stored_3.len() <= MAX_ECHO_SPANS_BYTES);
    let parsed_3: Vec<Value> = serde_json::from_str(&stored_3).unwrap();
    assert!(parsed_3.len() < count_at_exact + 1);
    assert_eq!(
        texts_at(
            &f.path,
            "SELECT CAST(echo_spans_truncated AS TEXT) FROM memory_ingests WHERE ingest_id IN ('i_echo_over_1','i_echo_over_2','i_echo_16385') ORDER BY ingest_id"
        )
        .await,
        ["1", "1", "1"]
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn ingest_echo_spans_json_must_be_a_json_array() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    let before = db_state_at(&f.path).await;
    let oversized_object = format!("{{\"pad\":\"{}\"}}", "x".repeat(MAX_ECHO_SPANS_BYTES));
    let invalid_payloads = [
        ("i_echo_obj", "{}"),
        ("i_echo_null", "null"),
        ("i_echo_num", "42"),
        ("i_echo_str", "\"span\""),
        ("i_echo_malformed", "[1,"),
        ("i_echo_big_obj", oversized_object.as_str()),
    ];
    for (ingest_id, payload) in invalid_payloads {
        let mut req = ingest_input(&f, ingest_id, vec![candidate(1, "never written")]);
        req.echo_spans_json = payload.to_owned();
        let err = try_ingest(&f, &req).await.unwrap_err();
        match err {
            MemoryError::Store(evo_core::Error::Invalid(msg)) => {
                assert!(
                    msg.contains("echo_spans_json: expected a JSON array"),
                    "unexpected error message for `{payload}`: {msg}"
                );
            }
            other => panic!("expected Invalid error for `{payload}`, got {other:?}"),
        }
    }
    assert_eq!(
        db_state_at(&f.path).await,
        before,
        "invalid echo_spans_json must write nothing"
    );
    assert_bank_counters_match_rows(&f.path).await;
}

// ===========================================================================
// 19-24. code_threads (20_000), code_rounds (20_000), patch_bytes (1_048_576)
// ===========================================================================

#[tokio::test]
async fn code_threads_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    seed_code_threads(&f, MAX_CODE_THREADS - 1).await;
    assert_bank_counters_match_rows(&f.path).await;

    let mut req = ingest_input(&f, "i_thr_last", Vec::new());
    req.code_round = Some(sample_round("step_20000", "@@ -1 +1 @@".into()));
    let response = ingest_ok(&f, &req).await;

    assert!(response.thread_id.is_some());
    assert_eq!(response.round_seq, Some(1));
    assert!(response.gap_reasons.is_empty());
    assert_eq!(
        count_at(&f.path, "code_threads").await,
        MAX_CODE_THREADS as i64
    );
    assert_eq!(count_at(&f.path, "code_rounds").await, 1);
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn code_threads_is_refused_at_the_limit() {
    let f = fixture().await;
    seed_code_threads(&f, MAX_CODE_THREADS).await;
    assert_bank_counters_match_rows(&f.path).await;

    let mut req = ingest_input(
        &f,
        "i_thr_over",
        vec![candidate(1, "candidate still written")],
    );
    req.code_round = Some(sample_round("step_20001", "@@ -1 +1 @@".into()));
    let response = ingest_ok(&f, &req).await;

    assert_eq!(response.status, IngestStatus::Committed);
    assert_eq!(response.records.len(), 1);
    assert_eq!(response.thread_id, None);
    assert_eq!(response.round_seq, None);
    assert_eq!(response.gap_reasons, ["code_round_skipped"]);
    assert_eq!(
        count_at(&f.path, "code_threads").await,
        MAX_CODE_THREADS as i64
    );
    assert_eq!(count_at(&f.path, "code_rounds").await, 0);
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn code_rounds_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    let mut first = ingest_input(&f, "i_r1", Vec::new());
    first.code_round = Some(sample_round("step_a", "@@ -1 +1 @@".into()));
    let thread = ingest_ok(&f, &first).await.thread_id.unwrap();
    seed_code_rounds(&f, &thread, 2, MAX_CODE_ROUNDS - 1).await;
    assert_bank_counters_match_rows(&f.path).await;

    let mut last = ingest_input(&f, "i_r_20000", Vec::new());
    last.code_round = Some(sample_round("step_a", "@@ -2 +2 @@".into()));
    let response = ingest_ok(&f, &last).await;

    assert_eq!(response.thread_id.as_deref(), Some(thread.as_str()));
    assert_eq!(response.round_seq, Some(MAX_CODE_ROUNDS));
    assert!(response.gap_reasons.is_empty());
    assert_eq!(
        count_at(&f.path, "code_rounds").await,
        MAX_CODE_ROUNDS as i64
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn code_rounds_is_refused_at_the_limit() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    let mut first = ingest_input(&f, "i_r1", Vec::new());
    first.code_round = Some(sample_round("step_a", "@@ -1 +1 @@".into()));
    let thread = ingest_ok(&f, &first).await.thread_id.unwrap();
    seed_code_rounds(&f, &thread, 2, MAX_CODE_ROUNDS).await;
    assert_bank_counters_match_rows(&f.path).await;

    let mut over = ingest_input(
        &f,
        "i_r_20001",
        vec![candidate(1, "candidate still written")],
    );
    over.code_round = Some(sample_round("step_new", "@@ -3 +3 @@".into()));
    let response = ingest_ok(&f, &over).await;

    assert_eq!(response.status, IngestStatus::Committed);
    assert_eq!(response.records.len(), 1);
    assert_eq!(response.thread_id, None);
    assert_eq!(response.round_seq, None);
    assert_eq!(response.gap_reasons, ["code_round_skipped"]);
    assert_eq!(count_at(&f.path, "code_threads").await, 1);
    assert_eq!(
        count_at(&f.path, "code_rounds").await,
        MAX_CODE_ROUNDS as i64
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn code_round_patch_bytes_is_accepted_just_below_the_limit() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    let mut req = ingest_input(&f, "i_patch_max", Vec::new());
    req.code_round = Some(sample_round(
        "step_max",
        "x".repeat(MAX_CODE_ROUND_PATCH_BYTES),
    ));
    let response = ingest_ok(&f, &req).await;

    assert!(response.thread_id.is_some());
    assert_eq!(response.round_seq, Some(1));
    assert!(response.gap_reasons.is_empty());
    assert_eq!(
        texts_at(
            &f.path,
            "SELECT CAST(length(patch_blob) AS TEXT) FROM code_rounds"
        )
        .await,
        [MAX_CODE_ROUND_PATCH_BYTES.to_string()]
    );
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn code_round_patch_bytes_is_refused_at_the_limit() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;
    let mut req = ingest_input(&f, "i_patch_over", vec![candidate(1, "kept")]);
    req.code_round = Some(sample_round(
        "step_over",
        "x".repeat(MAX_CODE_ROUND_PATCH_BYTES + 1),
    ));
    let response = ingest_ok(&f, &req).await;

    assert_eq!(response.status, IngestStatus::Committed);
    assert_eq!(response.records.len(), 1);
    assert_eq!(response.thread_id, None);
    assert_eq!(response.round_seq, None);
    assert_eq!(response.gap_reasons, ["code_round_skipped"]);
    assert_eq!(count_at(&f.path, "code_threads").await, 0);
    assert_eq!(count_at(&f.path, "code_rounds").await, 0);
    assert_bank_counters_match_rows(&f.path).await;
}

// ===========================================================================
// 25. memory_token_postings (derived bound <= 5712, no separate refusal)
// ===========================================================================

fn distinct_cjk_of_bytes(max_bytes: usize, start_codepoint: u32) -> String {
    let mut out = String::with_capacity(max_bytes);
    let mut cp = start_codepoint;
    while out.len() + 3 <= max_bytes {
        let ch = char::from_u32(cp).unwrap();
        assert!(matches!(cp, 0x4E00..=0x9FFF));
        out.push(ch);
        cp += 1;
    }
    out
}

fn distinct_ascii_tokens_of_bytes(max_bytes: usize, start: usize) -> String {
    let mut out = String::with_capacity(max_bytes);
    let mut n = start;
    loop {
        let tok = format!("{n:x}");
        let sep = usize::from(!out.is_empty());
        if out.len() + sep + tok.len() > max_bytes {
            break;
        }
        if sep == 1 {
            out.push(' ');
        }
        out.push_str(&tok);
        n += 1;
    }
    out
}

#[tokio::test]
async fn postings_per_record_stay_within_the_field_bound() {
    let f = fixture().await;
    assert_bank_counters_match_rows(&f.path).await;

    // 1. Worst-case CJK bigrams (each 3-byte char yields unigram + bigram = 2
    //    distinct terms per 3 bytes) across full 512 B summary + 4000 B details
    //    superseding a full 512 B previous summary.
    let prev_cjk = distinct_cjk_of_bytes(512, 0x4E00);
    let next_cjk = distinct_cjk_of_bytes(512, 0x5200);
    let details_cjk = distinct_cjk_of_bytes(4_000, 0x5600);
    assert!(prev_cjk.len() <= 512 && prev_cjk.len() >= 510);
    assert!(next_cjk.len() <= 512 && next_cjk.len() >= 510);
    assert!(details_cjk.len() <= 4_000 && details_cjk.len() >= 3_998);

    ingest_ok(
        &f,
        &ingest_input(&f, "i_cjk_1", vec![candidate(1, &prev_cjk)]),
    )
    .await;
    let mut cjk_v2 = ingest_input(&f, "i_cjk_2", vec![candidate(1, &next_cjk)]);
    cjk_v2.candidates[0].own_details = Some(details_cjk.clone());
    let cjk_resp = ingest_ok(&f, &cjk_v2).await;
    let cjk_id = &cjk_resp.records[0].record_id;
    let cjk_postings = count_at(
        &f.path,
        &format!("memory_token_postings WHERE record_id='{cjk_id}'"),
    )
    .await as usize;
    assert!(
        cjk_postings > 2_500,
        "expected dense CJK postings, got {cjk_postings}"
    );
    assert!(
        cjk_postings <= MAX_POSTINGS_PER_RECORD,
        "CJK postings {cjk_postings} exceeded {MAX_POSTINGS_PER_RECORD}"
    );

    // 2. Dense distinct ASCII tokens across maximal fields.
    let prev_ascii = distinct_ascii_tokens_of_bytes(512, 0);
    let next_ascii = distinct_ascii_tokens_of_bytes(512, 500);
    let details_ascii = distinct_ascii_tokens_of_bytes(4_000, 1_000);
    ingest_ok(
        &f,
        &ingest_input(&f, "i_asc_1", vec![candidate(2, &prev_ascii)]),
    )
    .await;
    let mut asc_v2 = ingest_input(&f, "i_asc_2", vec![candidate(2, &next_ascii)]);
    asc_v2.candidates[0].own_details = Some(details_ascii.clone());
    let asc_resp = ingest_ok(&f, &asc_v2).await;
    let asc_id = &asc_resp.records[0].record_id;
    let asc_postings = count_at(
        &f.path,
        &format!("memory_token_postings WHERE record_id='{asc_id}'"),
    )
    .await as usize;
    assert!(
        asc_postings > 500,
        "expected dense ASCII postings, got {asc_postings}"
    );
    assert!(
        asc_postings <= MAX_POSTINGS_PER_RECORD,
        "ASCII postings {asc_postings} exceeded {MAX_POSTINGS_PER_RECORD}"
    );

    // 3. Pure tokenizer upper bound at the full schema ceiling 512 + 4000 + 1200 bytes.
    let inherited_cjk = distinct_cjk_of_bytes(1_200, 0x6200);
    let full_cjk_body = format!("{next_cjk}\n{details_cjk}\n{inherited_cjk}");
    let full_cjk_terms = memory_tokens_v1(&full_cjk_body).terms.len();
    assert!(
        full_cjk_terms > 3_500 && full_cjk_terms <= MAX_POSTINGS_PER_RECORD,
        "full-ceiling CJK terms = {full_cjk_terms}"
    );
    let inherited_ascii = distinct_ascii_tokens_of_bytes(1_200, 10_000);
    let full_ascii_body = format!("{next_ascii}\n{details_ascii}\n{inherited_ascii}");
    let full_ascii_terms = memory_tokens_v1(&full_ascii_body).terms.len();
    assert!(
        full_ascii_terms > 1_000 && full_ascii_terms <= MAX_POSTINGS_PER_RECORD,
        "full-ceiling ASCII terms = {full_ascii_terms}"
    );
    assert_bank_counters_match_rows(&f.path).await;
}

// ===========================================================================
// 26. Counter parity + no COUNT(*) on memory tables inside write transactions
// ===========================================================================

fn assert_no_memory_count_star(step: &str, statements: &[String]) {
    assert!(
        !statements.is_empty(),
        "query log must capture statements during `{step}`"
    );
    let offenders: Vec<&String> = statements
        .iter()
        .filter(|sql| sql_counts_memory_table(sql))
        .collect();
    assert!(
        offenders.is_empty(),
        "`{step}` executed COUNT(...) on a memory table inside a write transaction: {offenders:#?}"
    );
}

#[tokio::test]
async fn memory_bank_counters_equal_the_row_counts() {
    // Self-check the detector so a silent regex bug cannot mask real COUNT(*).
    assert!(sql_counts_memory_table("SELECT COUNT(*) FROM memory_banks"));
    assert!(sql_counts_memory_table(
        "select count( * ) from memory_records where state='active'"
    ));
    assert!(sql_counts_memory_table(
        "SELECT COUNT(record_id) FROM memory_ingests"
    ));
    assert!(!sql_counts_memory_table(
        "SELECT EXISTS(SELECT 1 FROM memory_banks LIMIT 1 OFFSET ?)"
    ));

    let _guard = query_log_lock().lock().await;
    let recorder = query_recorder();

    // Open a query-logged store with tight seams so every A-1 write path
    // exercises real rows and real counter transitions under the query logger.
    let limits = CapacityLimits {
        active_shared_records: 2,
        active_session_records: 1,
        record_upstream_nodes: 5,
        code_threads: 1,
        diff_events: 12,
        ..CapacityLimits::default()
    };
    let f = fixture_inner(limits, true).await;
    assert_bank_counters_match_rows(&f.path).await;
    assert_no_memory_count_star("fixture_create_and_configure", &recorder.drain());

    // 1. Bank creation up to capacity and refusal (directly tests create_memory_bank).
    seed_banks(&f.path, MAX_MEMORY_BANKS - 2).await; // +1 existing = 99
    assert_bank_counters_match_rows(&f.path).await;
    recorder.clear();
    {
        let mut session = f.store.session().await.unwrap();
        session
            .create_memory_bank(
                &admin("n"),
                PERSISTENT,
                &CreateBankRequest {
                    request_key: "bank-100".into(),
                    repo_id: "repo".into(),
                    bank_label: "bank-100".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        let err = session
            .create_memory_bank(
                &admin("n"),
                PERSISTENT,
                &CreateBankRequest {
                    request_key: "bank-101".into(),
                    repo_id: "repo".into(),
                    bank_label: "bank-101".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap_err();
        assert_capacity_exceeded(err, "bank_count", MAX_MEMORY_BANKS, MAX_MEMORY_BANKS, 1);
        session.commit().await.unwrap();
    }
    assert_no_memory_count_star("create_memory_bank_allow_and_refuse", &recorder.drain());
    assert_bank_counters_match_rows(&f.path).await;

    // 2. Shared active limit (fill -> mixed supersede+skip -> refusal -> unchanged+skip refusal).
    recorder.clear();
    ingest_ok(
        &f,
        &ingest_input(&f, "q_sh_1", vec![candidate(1, "s1"), candidate(2, "s2")]),
    )
    .await;
    assert_no_memory_count_star("ingest_shared_fill", &recorder.drain());
    assert_bank_counters_match_rows(&f.path).await;

    recorder.clear();
    let mixed = ingest_ok(
        &f,
        &ingest_input(
            &f,
            "q_sh_2",
            vec![candidate(1, "s1_v2"), candidate(3, "s3")],
        ),
    )
    .await;
    assert_eq!(mixed.gap_reasons, ["active_capacity_skipped:1"]);
    let err = try_ingest(
        &f,
        &ingest_input(&f, "q_sh_3", vec![candidate(2, "s2"), candidate(3, "s3")]),
    )
    .await
    .unwrap_err();
    assert_capacity_exceeded(err, "active_records_shared", 2, 2, 1);
    assert_no_memory_count_star("ingest_shared_limit", &recorder.drain());
    assert_bank_counters_match_rows(&f.path).await;

    // 3. Session active limit + code round + echo_spans truncation.
    put_run(&f, "run_sess_q", Some("sess-q")).await;
    recorder.clear();
    let mut s_req = ingest_input(&f, "q_ss_1", vec![candidate(10, "sess fact")]);
    s_req.run_id = "run_sess_q".into();
    s_req.scope_id = "sess:sess-q".into();
    s_req.echo_spans_json = exact_echo_spans_json(MAX_ECHO_SPANS_BYTES + 1);
    s_req.code_round = Some(sample_round("step_1", "@@ -1 +1 @@".into()));
    let s_resp = ingest_ok(&f, &s_req).await;
    assert!(s_resp.echo_spans_truncated);
    assert_eq!(s_resp.round_seq, Some(1));
    let sess_rec_id = s_resp.records[0].record_id.clone();

    let mut s_over = ingest_input(&f, "q_ss_2", vec![candidate(11, "over sess")]);
    s_over.run_id = "run_sess_q".into();
    s_over.scope_id = "sess:sess-q".into();
    let err = try_ingest(&f, &s_over).await.unwrap_err();
    assert_capacity_exceeded(err, "active_records_session", 1, 1, 1);
    assert_no_memory_count_star("ingest_session_and_code_round", &recorder.drain());
    assert_bank_counters_match_rows(&f.path).await;

    // 4. Lineage restart (record_upstream_nodes = 5) + code_threads skip.
    // `put_run` already links `run_chain_q -> snap_root` (2 nodes), so 2 extra
    // hops (`total_nodes = 3`) give 4 upstream nodes (< 5), while inheriting the
    // prior record exceeds 5 and restarts the lineage.
    put_run(&f, "run_chain_q", None).await;
    seed_artifact_chain(&f, "run_chain_q", "qc", 3).await;
    recorder.clear();
    let mut restart_req = ingest_input(&f, "q_restart", vec![candidate(1, "s1_v3")]);
    restart_req.run_id = "run_chain_q".into();
    restart_req.code_round = Some(sample_round("step_2_over", "@@ -2 +2 @@".into()));
    let restart_resp = ingest_ok(&f, &restart_req).await;
    assert!(
        restart_resp
            .gap_reasons
            .iter()
            .any(|g| g.starts_with("lineage_restarted:"))
    );
    assert!(
        restart_resp
            .gap_reasons
            .iter()
            .any(|g| g == "code_round_skipped")
    );
    assert_no_memory_count_star("ingest_lineage_restart_and_thread_skip", &recorder.drain());
    assert_bank_counters_match_rows(&f.path).await;

    // 5. Explicit memory.records.archive + cleanup pages (snapshots, receipts, postings, idle/session).
    let d = digest();
    execute_at(
        &f.path,
        &format!(
            "INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms)
             VALUES('snap_q','{bank}','{epoch}','fr_q','[\"project\"]',1,0,'x','v',60,'{d}','{d}',{old},{exp});
             INSERT INTO memory_recall_receipts(receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,request_key,request_payload_sha256,run_id,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,memory_context_sha256,policy_digest,offered_count,delivered_count,recorded_at_ms)
             VALUES('rcpt_q','{bank}','{epoch}','snap_q','h','host-class','rk_q','{d}','run1',1,0,'x',NULL,'p',1,0,{very_old});
             INSERT INTO memory_recall_receipt_items(receipt_id,bank_id,role,rank,record_id)
             VALUES('rcpt_q','{bank}','offered',1,'{sess_rec_id}');",
            bank = f.bank,
            epoch = f.epoch,
            old = NOW_MS - 2 * DAY_MS,
            exp = NOW_MS - DAY_MS,
            very_old = NOW_MS - 40 * DAY_MS,
        ),
    )
    .await;
    assert_bank_counters_match_rows(&f.path).await;

    recorder.clear();
    {
        let mut session = f.store.session().await.unwrap();
        let archived = session
            .archive_memory_records(&admin("n"), &f.bank, std::slice::from_ref(&sess_rec_id))
            .await
            .unwrap();
        assert_eq!(archived.archived, 1);
        assert_eq!(
            session
                .cleanup_expired_snapshots(&admin("n"), &f.bank)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            session
                .cleanup_recall_receipts(&admin("n"), &f.bank, 30)
                .await
                .unwrap()
                .len(),
            1
        );
        let page = session
            .cleanup_token_postings(&admin("n"), &f.bank, 0)
            .await
            .unwrap();
        assert!(page.deleted > 0);
        session.commit().await.unwrap();
    }
    assert_no_memory_count_star("archive_and_cleanup_pages", &recorder.drain());
    assert_bank_counters_match_rows(&f.path).await;

    // 6. Revocation cleanup of an active memory record + bank archive.
    let active_rec = restart_resp.records[0].record_id.clone();
    recorder.clear();
    let mut status = LifecycleStore::begin_revoke(
        &admin("n"),
        &f.store,
        TypedObjectRef {
            kind: "memory_record".into(),
            id: active_rec,
        },
        "query log revocation",
        NOW_MS / 1000,
    )
    .await
    .unwrap();
    for step in 1..20 {
        if matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
            break;
        }
        status = LifecycleStore::cleanup_step(
            &admin("n"),
            &f.store,
            &status.job_id,
            16,
            NOW_MS / 1000 + step,
        )
        .await
        .unwrap();
    }
    assert_eq!(status.state, CleanupState::Complete);
    {
        let mut session = f.store.session().await.unwrap();
        session
            .archive_memory_bank(
                &admin("n"),
                &ArchiveBankRequest {
                    request_key: "arch-bank".into(),
                    bank_id: f.bank.clone(),
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    assert_no_memory_count_star("revoke_cleanup_and_archive_bank", &recorder.drain());
    assert_bank_counters_match_rows(&f.path).await;
}

#[tokio::test]
async fn production_store_open_disables_sql_statement_logging() {
    let _guard = query_log_lock().lock().await;
    let recorder = query_recorder();
    let dir = tempfile::tempdir().unwrap();

    // Production Store::open must disable sqlx::query statement logging so
    // memory content and SQL statements are never emitted on the query target.
    let prod_path = dir.path().join("prod.sqlite3");
    recorder.clear();
    let prod_store = Store::open(&prod_path).await.unwrap();
    {
        let mut session = prod_store.session().await.unwrap();
        session
            .create_memory_bank(
                &admin("n"),
                PERSISTENT,
                &CreateBankRequest {
                    request_key: "prod-sql-log-check".into(),
                    repo_id: "repo".into(),
                    bank_label: "prod".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let prod_logged = recorder.drain();
    assert!(
        prod_logged.is_empty(),
        "production Store::open must not emit sqlx::query statements, got: {prod_logged:#?}"
    );
    assert_bank_counters_match_rows(&prod_path).await;

    // Control check: Store::open_for_query_log_test on the same subscriber DOES
    // record sqlx::query statements, proving the subscriber is active.
    let logged_path = dir.path().join("logged.sqlite3");
    recorder.clear();
    let logged_store =
        Store::open_for_query_log_test(&logged_path, fixed_clock(), CapacityLimits::default())
            .await
            .unwrap();
    {
        let mut session = logged_store.session().await.unwrap();
        session
            .create_memory_bank(
                &admin("n"),
                PERSISTENT,
                &CreateBankRequest {
                    request_key: "logged-sql-log-check".into(),
                    repo_id: "repo".into(),
                    bank_label: "logged".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let test_logged = recorder.drain();
    assert!(
        !test_logged.is_empty(),
        "open_for_query_log_test must record sqlx::query statements"
    );
    assert_bank_counters_match_rows(&logged_path).await;
}

// ===========================================================================
// 27. Static audit: DELETE on Phase-2 tables only on the allowed paths
// ===========================================================================

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}

/// Every Phase-2 memory, projection, and routing table whose rows must never
/// be deleted outside the three deletion paths and postings upkeep.
const PHASE2_TABLES: [&str; 16] = [
    "memory_banks",
    "memory_records",
    "memory_diff_events",
    "memory_token_postings",
    "memory_snapshots",
    "memory_promotions",
    "memory_ingests",
    "code_threads",
    "code_rounds",
    "memory_recall_receipts",
    "memory_recall_receipt_items",
    "view_candidate_index",
    "view_report_index",
    "model_routing_policies",
    "model_routing_bindings",
    "model_service_registrations",
];

/// Strips Rust line/block comments and removes any `#[cfg(test)]` item blocks
/// so only non-test production source code is scanned.
fn strip_rust_comments_and_cfg_test(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut no_comments = String::with_capacity(source.len());
    let mut i = 0;
    while i < bytes.len() {
        // Line comment
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        no_comments.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal r###"..."###
        if bytes[i] == b'r'
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && let Some(end) = raw_string_end(bytes, i)
        {
            no_comments.push_str(&source[i..end]);
            i = end;
            continue;
        }
        // Normal string literal
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            no_comments.push_str(&source[start..i]);
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    // Remove every `#[cfg(test)]` annotated item (either `;`-terminated or `{...}`).
    let mut out = String::with_capacity(no_comments.len());
    let chars = no_comments.as_bytes();
    let mut pos = 0;
    while pos < chars.len() {
        if no_comments[pos..].starts_with("#[cfg(test)]") {
            pos += "#[cfg(test)]".len();
            // Skip any stacked attributes like `#[path = "..."]`, then skip the item.
            loop {
                while pos < chars.len() && chars[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if no_comments[pos..].starts_with("#[") {
                    pos = skip_balanced(chars, pos + 1, b'[', b']');
                } else {
                    break;
                }
            }
            while pos < chars.len() {
                match chars[pos] {
                    b';' => {
                        pos += 1;
                        break;
                    }
                    b'{' => {
                        pos = skip_balanced(chars, pos, b'{', b'}');
                        break;
                    }
                    b'"' => {
                        pos += 1;
                        while pos < chars.len() {
                            if chars[pos] == b'\\' && pos + 1 < chars.len() {
                                pos += 2;
                            } else if chars[pos] == b'"' {
                                pos += 1;
                                break;
                            } else {
                                pos += 1;
                            }
                        }
                    }
                    _ => pos += 1,
                }
            }
            continue;
        }
        let ch = no_comments[pos..].chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }
    out
}

fn raw_string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'"' {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut k = j + 1;
            let mut matched = 0usize;
            while k < bytes.len() && matched < hashes && bytes[k] == b'#' {
                matched += 1;
                k += 1;
            }
            if matched == hashes {
                return Some(k);
            }
        }
        j += 1;
    }
    Some(bytes.len())
}

fn skip_balanced(bytes: &[u8], start: usize, open: u8, close: u8) -> usize {
    let mut i = start;
    let mut depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn skip_sql_space(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'\\'
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b'n' | b'r' | b't' | b'\n' | b'\r')
        {
            i += 2;
        } else {
            break;
        }
    }
    i
}

/// Returns every table name targeted by a `DELETE FROM <table>` phrase in `text`.
fn extract_delete_targets(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut targets = Vec::new();
    let mut i = 0;
    while i + 6 <= bytes.len() {
        if &bytes[i..i + 6] == b"delete"
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && (i + 6 == bytes.len() || !is_ident_byte(bytes[i + 6]))
        {
            let j = skip_sql_space(bytes, i + 6);
            if j > i + 6
                && j + 4 <= bytes.len()
                && &bytes[j..j + 4] == b"from"
                && (j + 4 == bytes.len() || !is_ident_byte(bytes[j + 4]))
            {
                let mut k = skip_sql_space(bytes, j + 4);
                while k < bytes.len() && matches!(bytes[k], b'"' | b'\'' | b'`' | b'\\') {
                    k += 1;
                }
                let start = k;
                while k < bytes.len() && is_ident_byte(bytes[k]) {
                    k += 1;
                }
                if k > start {
                    targets.push(lower[start..k].to_owned());
                } else {
                    targets.push("<dynamic>".to_owned());
                }
                i = k;
                continue;
            }
        }
        i += 1;
    }
    targets
}

fn collect_rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rust_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn collect_cfg_test_path_files(dir: &Path, files: &[PathBuf]) -> BTreeSet<PathBuf> {
    let mut skipped = BTreeSet::new();
    for file in files {
        let text = std::fs::read_to_string(file).unwrap();
        let parent = file.parent().unwrap_or(dir);
        let lines: Vec<&str> = text.lines().collect();
        for w in lines.windows(2) {
            if w[0].trim() == "#[cfg(test)]"
                && let Some(rest) = w[1].trim().strip_prefix("#[path = \"")
                && let Some(rel) = rest.strip_suffix("\"]")
            {
                skipped.insert(parent.join(rel));
            }
        }
    }
    skipped
}

#[tokio::test]
async fn memory_tables_are_deleted_from_only_on_the_three_paths() {
    let root = workspace_root();
    // Confirm every protected Phase-2 table exists in a freshly migrated store
    // and that every memory, code, view, or model table in the schema is listed.
    let (_dir, path, _store) = empty_store(CapacityLimits::default(), false).await;
    let schema_tables: BTreeSet<String> = texts_at(
        &path,
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations'",
    )
    .await
    .into_iter()
    .collect();
    let protected: BTreeSet<String> = PHASE2_TABLES.iter().map(|t| (*t).to_owned()).collect();
    for table in &protected {
        assert!(
            schema_tables.contains(table),
            "expected Phase-2 table `{table}` in migrated schema"
        );
    }
    for table in &schema_tables {
        if table.starts_with("memory_")
            || table.starts_with("code_")
            || table.starts_with("view_")
            || table.starts_with("model_")
        {
            assert!(
                protected.contains(table),
                "untracked Phase-2 table `{table}` must be added to PHASE2_TABLES"
            );
        }
    }

    // Self-check scanner against synthetic unauthorized DELETE statements.
    assert_eq!(
        extract_delete_targets("sqlx::query(\"DELETE FROM memory_records WHERE record_id=?\")"),
        ["memory_records"]
    );
    assert_eq!(
        extract_delete_targets("sqlx::query(\"delete\\n  from model_routing_policies\")"),
        ["model_routing_policies"]
    );

    // Only the three deletion paths (memory.cleanup.run, revocation cleanup,
    // offline restore-scrub) and postings upkeep may DELETE from Phase-2 memory
    // tables; view projection and model routing tables have zero allowed DELETEs.
    let allowed: BTreeSet<(&str, &str)> = BTreeSet::from([
        (
            "crates/evo-storage/src/memory/cleanup.rs",
            "memory_snapshots",
        ),
        (
            "crates/evo-storage/src/memory/cleanup.rs",
            "memory_recall_receipt_items",
        ),
        (
            "crates/evo-storage/src/memory/cleanup.rs",
            "memory_recall_receipts",
        ),
        (
            "crates/evo-storage/src/memory/cleanup.rs",
            "memory_token_postings",
        ),
        (
            "crates/evo-storage/src/memory/revoke.rs",
            "memory_token_postings",
        ),
        (
            "crates/evo-storage/src/memory/scrub.rs",
            "memory_token_postings",
        ),
    ]);

    let mut rust_files = Vec::new();
    for top in ["crates", "apps"] {
        for member in std::fs::read_dir(root.join(top)).unwrap() {
            let src = member.unwrap().path().join("src");
            collect_rust_sources(&src, &mut rust_files);
        }
    }
    assert!(!rust_files.is_empty());
    let cfg_test_files = collect_cfg_test_path_files(&root, &rust_files);

    let mut violations = Vec::new();
    let mut observed_allowed = BTreeSet::new();
    for file in &rust_files {
        if cfg_test_files.contains(file) {
            continue;
        }
        let rel = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(file).unwrap();
        let prod = strip_rust_comments_and_cfg_test(&source);
        for target in extract_delete_targets(&prod) {
            if protected.contains(&target) {
                if allowed.contains(&(rel.as_str(), target.as_str())) {
                    observed_allowed.insert((rel.clone(), target));
                } else {
                    violations.push(format!("{rel}: unauthorized DELETE FROM {target}"));
                }
            } else if target == "<dynamic>" {
                violations.push(format!("{rel}: dynamic DELETE FROM target"));
            }
        }
    }

    // Also audit non-test scripts under `scripts/`.
    if let Ok(entries) = std::fs::read_dir(root.join("scripts")) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !path.is_file() || !name.ends_with(".py") || name.starts_with("test_") {
                continue;
            }
            let rel = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let source = std::fs::read_to_string(&path).unwrap();
            for target in extract_delete_targets(&source) {
                if protected.contains(&target) {
                    violations.push(format!("{rel}: unauthorized DELETE FROM {target}"));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "unauthorized DELETE statements on Phase-2 memory/view/routing tables:\n{}",
        violations.join("\n")
    );
    // Confirm the scanner actually saw the real allowed DELETE statements.
    assert!(
        observed_allowed.contains(&(
            "crates/evo-storage/src/memory/cleanup.rs".to_owned(),
            "memory_snapshots".to_owned()
        )) && observed_allowed.contains(&(
            "crates/evo-storage/src/memory/revoke.rs".to_owned(),
            "memory_token_postings".to_owned()
        )),
        "scanner missed expected allowed DELETE statements: {observed_allowed:?}"
    );
}
