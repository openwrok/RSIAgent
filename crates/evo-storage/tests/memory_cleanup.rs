//! The storage pages of the memory cleanup job (plan2:A1-13, plan2:A1-17,
//! plan2:AM-07, plan2:D-84).
use evo_core::capacity::{CapacityLimits, MAX_MEMORY_DIFF_EVENTS};
use evo_core::clock::Clock;
use evo_core::extraction_permit::ExtractionPermit;
use evo_core::{Context, Error, Role};
use evo_storage::Store;
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind,
};
use evo_storage::memory::cleanup::{DeletedReceipt, MAX_CLEANUP_PAGE, PostingPage};
use evo_storage::memory::error::MemoryError;
use evo_storage::memory::ingest::{IngestCandidate, IngestInput};
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

const NOW: i64 = 2_000_000_000_000;
const DAY: i64 = 86_400_000;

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

fn host() -> Context {
    Context::new("n", "host-1", Role::Host).unwrap()
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let clock = Clock::injected(|| UNIX_EPOCH + Duration::from_millis(NOW as u64));
    let store = Store::open_with_seams(&path, clock, CapacityLimits::default())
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
    let configure = ConfigureBankRequest {
        request_key: "on".into(),
        bank_id: created.bank_id.clone(),
        allow_host_scope_promotion: None,
        extraction_enabled: Some(true),
    };
    session
        .configure_memory_bank(&admin("n"), &configure)
        .await
        .unwrap();
    let body = json!({
        "id": "run1",
        "owner": "agent",
        "goal": "g",
        "snapshot_id": "snapshot",
        "improver_version": "unavailable",
        "capabilities": [],
        "status": "prepared",
        "source": "trusted_host_snapshot",
        "created_at": 1,
        "host_class": "claude",
        "ingress": "http"
    });
    session
        .put(&admin("n"), "artifact", "run1", "admin", &body)
        .await
        .unwrap();
    session
        .put_edge(&admin("n"), "artifact", "run1", "artifact", "snapshot")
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

async fn texts(f: &Fixture, sql: &str) -> Vec<String> {
    let mut conn = raw(f).await;
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string()))
        .fetch_all(&mut conn)
        .await
        .unwrap()
}

async fn count(f: &Fixture, from: &str) -> i64 {
    let mut conn = raw(f).await;
    let sql = format!("SELECT COUNT(*) FROM {from}");
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_one(&mut conn)
        .await
        .unwrap()
}

fn numbers(last: usize) -> String {
    format!("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{last})")
}

fn digest() -> String {
    "a".repeat(64)
}

/// Snapshots `{prefix}1..=count`, live for one day before their expiry.
async fn snapshots(f: &Fixture, prefix: &str, count: usize, watermark: u64, expires: i64) {
    let (bank, epoch, d) = (&f.bank, &f.epoch, digest());
    let created = expires - DAY;
    execute(f, &format!(
        "{} INSERT INTO memory_snapshots(snapshot_id,bank_id,bank_epoch_id,freeze_request_id,allowed_scopes_json,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,index_version,initial_lease_secs,request_digest,first_response_digest,created_at_ms,expires_at_ms) SELECT '{prefix}'||i,'{bank}','{epoch}','{prefix}'||i,'[\"project\"]',{watermark},0,'x','v',60,'{d}','{d}',{created},{expires} FROM n",
        numbers(count)
    ))
    .await;
}

/// A receipt with the given `(role, rank, record_id)` items.
async fn receipt(f: &Fixture, id: &str, recorded: i64, items: &[(&str, u32, &str)]) {
    let (bank, epoch, d) = (&f.bank, &f.epoch, digest());
    let delivered = items.iter().filter(|item| item.0 == "delivered").count();
    let offered = items.len().clamp(delivered, 50);
    let context = if delivered == 0 {
        "NULL".into()
    } else {
        format!("'{d}'")
    };
    let mut sql = format!(
        "INSERT INTO memory_recall_receipts(receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,request_key,request_payload_sha256,run_id,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,memory_context_sha256,policy_digest,offered_count,delivered_count,recorded_at_ms) VALUES('{id}','{bank}','{epoch}','snap1','h','claude','{id}','{d}','run1',0,0,'x',{context},'p',{offered},{delivered},{recorded});"
    );
    for (role, rank, record) in items {
        sql.push_str(&format!(
            "INSERT INTO memory_recall_receipt_items(receipt_id,bank_id,role,rank,record_id) VALUES('{id}','{bank}','{role}',{rank},'{record}');"
        ));
    }
    execute(f, &sql).await;
}

/// Active records `{prefix}1..=count` with their events and counters.
async fn records(f: &Fixture, prefix: &str, count: usize, scope: &str, created: i64) {
    let (bank, d) = (&f.bank, digest());
    let session = if scope.starts_with("sess:") { count } else { 0 };
    let n = numbers(count);
    let base = format!("(SELECT current_seq FROM memory_banks WHERE bank_id='{bank}')");
    execute(f, &format!(
        "{n} INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,narrative_summary,content_sha256,run_id,commit_seq,created_at_ms) SELECT '{prefix}'||i,'{bank}','{prefix}'||i,'{d}','{scope}','working_fact','active','s','{d}','run1',{base}+i,{created} FROM n;
         {n} INSERT INTO memory_diff_events(bank_id,commit_seq,op,record_id,actor,payload_sha256,occurred_at_ms) SELECT '{bank}',{base}+i,'add','{prefix}'||i,'h','{d}',0 FROM n;
         UPDATE memory_banks SET current_seq=current_seq+{count}, record_count=record_count+{count}, active_count=active_count+{count}, session_active_count=session_active_count+{session} WHERE bank_id='{bank}'"
    ))
    .await;
}

async fn ingest(f: &Fixture, ingest_id: &str, summary: &str) -> (String, String, Option<String>) {
    let input = IngestInput {
        bank_id: f.bank.clone(),
        bank_epoch_id: f.epoch.clone(),
        ingest_id: ingest_id.into(),
        run_id: "run1".into(),
        scope_id: "project".into(),
        role_tag: "coder".into(),
        payload_sha256: digest(),
        actor_host: "host-1".into(),
        actor_host_class: "claude".into(),
        echo_spans_json: "[]".into(),
        echo_spans_truncated: false,
        redactions: BTreeMap::new(),
        gap_reasons: Vec::new(),
        candidates: vec![IngestCandidate {
            signal_sha256: format!("{:064x}", 1),
            narrative_summary: summary.into(),
            own_details: None,
        }],
        code_round: None,
    };
    let mut session = f.store.session().await.unwrap();
    let out = session
        .ingest_memory_trace(
            ExtractionPermit::test_only_bypass_kill_switch(),
            &host(),
            &input,
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    let record = out.records[0].clone();
    (record.record_id, record.lineage_id, record.supersedes)
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Snapshots,
    Postings,
    Receipts(u64),
    Session(u64),
    Idle(u64),
}

/// One page in its own transaction, committed after a refusal too.
async fn page_as(
    f: &Fixture,
    who: &Context,
    bank: &str,
    step: Step,
) -> Result<(u64, Vec<DeletedReceipt>), MemoryError> {
    let mut session = f.store.session().await.unwrap();
    let out = match step {
        Step::Snapshots => session.cleanup_expired_snapshots(who, bank).await,
        Step::Postings => session
            .cleanup_token_postings(who, bank, 0)
            .await
            .map(|out| out.deleted),
        Step::Session(days) => session.archive_session_memory(who, bank, days).await,
        Step::Idle(days) => session.archive_idle_memory(who, bank, days).await,
        Step::Receipts(days) => {
            let out = session.cleanup_recall_receipts(who, bank, days).await;
            let out = out.map(|receipts| (receipts.len() as u64, receipts));
            session.commit().await.unwrap();
            return out;
        }
    };
    session.commit().await.unwrap();
    out.map(|changed| (changed, Vec::new()))
}

async fn page(f: &Fixture, step: Step) -> u64 {
    page_as(f, &admin("n"), &f.bank, step).await.unwrap().0
}

async fn postings(f: &Fixture, from: u64) -> PostingPage {
    let mut session = f.store.session().await.unwrap();
    let out = session
        .cleanup_token_postings(&admin("n"), &f.bank, from)
        .await
        .unwrap();
    session.commit().await.unwrap();
    out
}

/// Pages until one changes nothing; postings follow the cursor to its end.
async fn drain(f: &Fixture, step: Step) -> Vec<u64> {
    let mut pages = Vec::new();
    if let Step::Postings = step {
        let mut from = Some(0);
        while let Some(seq) = from {
            let out = postings(f, seq).await;
            pages.extend(Some(out.deleted).filter(|deleted| *deleted > 0));
            from = out.next;
        }
        return pages;
    }
    loop {
        match page(f, step).await {
            0 => return pages,
            changed => pages.push(changed),
        }
    }
}

/// Everything a page could write.
async fn state(f: &Fixture) -> Vec<String> {
    let mut out = Vec::new();
    for table in [
        "memory_snapshots",
        "memory_recall_receipts",
        "memory_recall_receipt_items",
        "memory_token_postings",
        "memory_diff_events",
    ] {
        out.push(format!("{table}:{}", count(f, table).await));
    }
    out.extend(texts(f, "SELECT json_array(current_seq,record_count,active_count,session_active_count,updated_at_ms) FROM memory_banks").await);
    out.extend(
        texts(
            f,
            "SELECT json_array(record_id,state,ended_seq) FROM memory_records ORDER BY record_id",
        )
        .await,
    );
    out
}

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
           (SELECT COUNT(*) FROM memory_records WHERE state='active' AND scope_id GLOB 'sess:*'))",
    )
    .await;
    assert_eq!(stored, counted);
    assert_eq!(
        count(f, "memory_records WHERE ended_seq<=commit_seq").await,
        0
    );
}

async fn active_ids(f: &Fixture) -> Vec<String> {
    texts(
        f,
        "SELECT record_id FROM memory_records WHERE state='active' ORDER BY record_id",
    )
    .await
}

#[tokio::test]
async fn ten_thousand_expired_snapshots_named_by_receipts_are_deleted_in_pages() {
    let f = fixture().await;
    snapshots(&f, "snap", 9_999, 0, NOW - 1).await;
    snapshots(&f, "due", 1, 0, NOW).await;
    snapshots(&f, "live", 1, 0, NOW + 1).await;
    let (bank, epoch, d) = (&f.bank, &f.epoch, digest());
    execute(&f, &format!(
        "{} INSERT INTO memory_recall_receipts(receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,request_key,request_payload_sha256,run_id,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,policy_digest,offered_count,delivered_count,recorded_at_ms) SELECT 'r'||i,'{bank}','{epoch}','snap'||i,'h','claude','r'||i,'{d}','run1',0,0,'x','p',0,0,{NOW} FROM n",
        numbers(9_999)
    ))
    .await;

    let pages = drain(&f, Step::Snapshots).await;
    assert_eq!(pages, [MAX_CLEANUP_PAGE as u64; 20]);
    assert_eq!(
        texts(&f, "SELECT snapshot_id FROM memory_snapshots").await,
        ["live1"]
    );
    assert_eq!(count(&f, "pragma_foreign_key_check").await, 0);
    assert_eq!(count(&f, "memory_recall_receipts").await, 9_999);
    // One event per page that changed something, none for the last page.
    assert_eq!(
        count(
            &f,
            "memory_diff_events WHERE op='cleanup' AND record_id IS NULL AND actor='admin'"
        )
        .await,
        20
    );
    snapshots(&f, "new", 1, 0, NOW + DAY).await;
    counters_match(&f).await;
}

#[tokio::test]
async fn receipts_past_the_retention_are_deleted_with_their_items_and_returned() {
    let f = fixture().await;
    records(&f, "rec", 2, "project", NOW).await;
    let items = [
        ("offered", 2, "rec2"),
        ("offered", 1, "rec1"),
        ("delivered", 1, "rec1"),
    ];
    receipt(&f, "due", NOW - 30 * DAY, &items).await;
    receipt(&f, "older", NOW - 31 * DAY, &[]).await;
    receipt(&f, "ms", NOW - 30 * DAY + 1, &items).await;
    receipt(&f, "day", NOW - 29 * DAY, &[]).await;

    let before = state(&f).await;
    for days in [0, 29] {
        let error = page_as(&f, &admin("n"), &f.bank, Step::Receipts(days)).await;
        assert!(matches!(error, Err(MemoryError::Store(Error::Invalid(_)))));
    }
    assert_eq!(page(&f, Step::Receipts(u64::MAX)).await, 0);
    assert_eq!(state(&f).await, before);

    let (changed, receipts) = page_as(&f, &admin("n"), &f.bank, Step::Receipts(30))
        .await
        .unwrap();
    assert_eq!(changed, 2);
    let out = serde_json::to_value(&receipts).unwrap();
    assert_eq!(out[0]["receipt_id"], "older");
    assert_eq!(out[0]["items"], json!([]));
    assert_eq!(
        out[1],
        json!({"receipt_id": "due", "bank_id": f.bank, "bank_epoch_id": f.epoch,
            "snapshot_id": "snap1", "actor": "h", "actor_host_class": "claude",
            "source_ingress": null, "request_key": "due",
            "request_payload_sha256": digest(), "run_id": "run1", "read_watermark_seq": 0,
            "ns_revoke_seq": 0, "ns_revoke_digest": "x", "memory_context_sha256": digest(),
            "policy_digest": "p", "offered_count": 3, "delivered_count": 1,
            "attached_status": "not_claimed", "recorded_at_ms": NOW - 30 * DAY,
            "items": [
                {"role": "delivered", "rank": 1, "record_id": "rec1"},
                {"role": "offered", "rank": 1, "record_id": "rec1"},
                {"role": "offered", "rank": 2, "record_id": "rec2"}]})
    );
    assert_eq!(
        texts(
            &f,
            "SELECT receipt_id FROM memory_recall_receipts ORDER BY receipt_id"
        )
        .await,
        ["day", "ms"]
    );
    assert_eq!(count(&f, "memory_recall_receipt_items").await, 3);
    assert_eq!(page(&f, Step::Receipts(30)).await, 0);
    counters_match(&f).await;
}

#[tokio::test]
async fn a_page_the_caller_drops_keeps_its_receipts() {
    let f = fixture().await;
    receipt(&f, "old", NOW - 31 * DAY, &[]).await;
    let before = state(&f).await;
    let mut session = f.store.session().await.unwrap();
    let out = session
        .cleanup_recall_receipts(&admin("n"), &f.bank, 30)
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    drop(session);
    assert_eq!(state(&f).await, before);
}

#[tokio::test]
async fn postings_stay_while_an_unexpired_snapshot_sees_their_record() {
    let f = fixture().await;
    let (old, ..) = ingest(&f, "i1", "first fact").await;
    ingest(&f, "i2", "second fact").await;
    let of = |id: &str| format!("memory_token_postings WHERE record_id='{id}'");
    // The old version has commit_seq 1 and ended_seq 2.
    snapshots(&f, "sees", 1, 1, NOW + 1).await;
    snapshots(&f, "after", 1, 2, NOW + 1).await;
    let all = count(&f, "memory_token_postings").await;
    assert_eq!(page(&f, Step::Postings).await, 0);
    assert_eq!(count(&f, "memory_token_postings").await, all);
    assert_eq!(count(&f, "memory_diff_events WHERE op='cleanup'").await, 0);

    execute(
        &f,
        &format!(
            "UPDATE memory_snapshots SET expires_at_ms={NOW}, created_at_ms={NOW}-1 WHERE snapshot_id='sees1'"
        ),
    )
    .await;
    let old_rows = count(&f, &of(&old)).await;
    assert!(old_rows > 0);
    assert_eq!(page(&f, Step::Postings).await, old_rows as u64);
    assert_eq!(count(&f, &of(&old)).await, 0);
    assert_eq!(
        count(&f, "memory_token_postings").await,
        all - old_rows,
        "the active record keeps its postings"
    );
    assert_eq!(page(&f, Step::Postings).await, 0);
    assert_eq!(count(&f, "memory_diff_events WHERE op='cleanup'").await, 1);
    counters_match(&f).await;
}

/// `count` postings of one record.
async fn tokens(f: &Fixture, record: &str, count: usize) {
    let bank = &f.bank;
    execute(f, &format!(
        "{} INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) SELECT '{bank}','t'||i,'{record}',1,1,'v' FROM n",
        numbers(count)
    ))
    .await;
}

/// Ends every record with the prefix, so that no snapshot to come sees it.
async fn end(f: &Fixture, prefix: &str, state: &str) {
    execute(f, &format!(
        "UPDATE memory_records SET state='{state}', ended_seq=commit_seq+1 WHERE record_id GLOB '{prefix}*'"
    ))
    .await;
}

#[tokio::test]
async fn a_posting_page_stops_inside_a_record_at_the_row_limit() {
    let f = fixture().await;
    records(&f, "a", 1, "project", NOW).await;
    records(&f, "b", 1, "project", NOW).await;
    end(&f, "a", "superseded").await;
    end(&f, "b", "archived").await;
    tokens(&f, "a1", 300).await;
    tokens(&f, "b1", 300).await;

    let first = postings(&f, 0).await;
    assert_eq!((first.deleted, first.next), (500, Some(2)));
    assert_eq!(
        count(&f, "memory_token_postings WHERE record_id='b1'").await,
        100
    );
    let second = postings(&f, 2).await;
    assert_eq!((second.deleted, second.next), (100, None));
    assert_eq!(count(&f, "memory_token_postings").await, 0);
    assert_eq!(count(&f, "memory_diff_events WHERE op='cleanup'").await, 2);
}

#[tokio::test]
async fn a_posting_page_stops_between_records_at_the_row_limit() {
    let f = fixture().await;
    for prefix in ["a", "b", "live", "c"] {
        records(&f, prefix, 1, "project", NOW).await;
    }
    for prefix in ["a", "b", "c"] {
        end(&f, prefix, "superseded").await;
    }
    tokens(&f, "a1", 250).await;
    tokens(&f, "b1", 250).await;
    tokens(&f, "live1", 2).await;
    tokens(&f, "c1", 1).await;

    let first = postings(&f, 0).await;
    assert_eq!((first.deleted, first.next), (500, Some(4)));
    let second = postings(&f, 4).await;
    assert_eq!((second.deleted, second.next), (1, None));
    assert_eq!(
        texts(&f, "SELECT DISTINCT record_id FROM memory_token_postings").await,
        ["live1"]
    );
}

#[tokio::test]
async fn a_posting_page_looks_at_no_more_records_than_a_page() {
    let f = fixture().await;
    records(&f, "bare", MAX_CLEANUP_PAGE + 1, "project", NOW).await;
    records(&f, "live", 1, "project", NOW).await;
    records(&f, "last", 1, "project", NOW).await;
    end(&f, "bare", "superseded").await;
    end(&f, "last", "superseded").await;
    tokens(&f, "live1", 2).await;
    tokens(&f, "last1", 3).await;
    let before = state(&f).await;

    let first = postings(&f, 0).await;
    let next = MAX_CLEANUP_PAGE as u64 + 1;
    assert_eq!((first.deleted, first.next), (0, Some(next)));
    assert_eq!(state(&f).await, before, "no event for an empty page");
    let second = postings(&f, next).await;
    assert_eq!((second.deleted, second.next), (3, None));
    assert_eq!(count(&f, "memory_token_postings").await, 2);
    let end = postings(&f, u64::MAX).await;
    assert_eq!((end.deleted, end.next), (0, None));
}

/// `count` receipts `r000..`, each with `offered` and `delivered` items.
async fn full_receipts(f: &Fixture, count: usize, offered: u32, delivered: u32) {
    records(f, "rec", offered as usize, "project", NOW).await;
    let names: Vec<String> = (1..=offered).map(|i| format!("rec{i}")).collect();
    let mut items = Vec::new();
    for (role, ranks) in [("offered", offered), ("delivered", delivered)] {
        for rank in 1..=ranks {
            items.push((role, rank, names[rank as usize - 1].as_str()));
        }
    }
    for i in 0..count {
        receipt(f, &format!("r{i:03}"), NOW - 30 * DAY, &items).await;
    }
}

#[tokio::test]
async fn a_receipt_page_counts_items_and_holds_whole_receipts() {
    let f = fixture().await;
    full_receipts(&f, 20, 50, 5).await;
    let mut pages = Vec::new();
    let mut seen = Vec::new();
    loop {
        let (changed, receipts) = page_as(&f, &admin("n"), &f.bank, Step::Receipts(30))
            .await
            .unwrap();
        if changed == 0 {
            break;
        }
        assert!(receipts.iter().all(|r| r.items.len() == 55));
        pages.push(changed);
        seen.extend(receipts.into_iter().map(|r| r.receipt_id));
    }
    // 8 receipts of 56 rows are 448; a ninth would make 504.
    assert_eq!(pages, [8, 8, 4]);
    let all: Vec<String> = (0..20).map(|i| format!("r{i:03}")).collect();
    assert_eq!(seen, all);
    assert_eq!(count(&f, "memory_recall_receipts").await, 0);
    assert_eq!(count(&f, "memory_recall_receipt_items").await, 0);
}

#[tokio::test]
async fn receipts_may_fill_a_page_exactly_and_a_single_one_goes() {
    let f = fixture().await;
    full_receipts(&f, 11, 45, 4).await;
    assert_eq!(drain(&f, Step::Receipts(30)).await, [10, 1]);
    assert_eq!(count(&f, "memory_recall_receipt_items").await, 0);
}

#[tokio::test]
async fn session_records_are_archived_after_a_full_n_days_unless_human() {
    let f = fixture().await;
    records(&f, "due", 1, "sess:a", NOW - 7 * DAY).await;
    records(&f, "short", 1, "sess:a", NOW - 6 * DAY).await;
    records(&f, "ms", 1, "sess:b", NOW - 7 * DAY + 1).await;
    records(&f, "human", 1, "sess:a", NOW - 70 * DAY).await;
    records(&f, "shared", 1, "project", NOW - 70 * DAY).await;
    records(&f, "upper", 1, "SESS:a", NOW - 70 * DAY).await;
    execute(
        &f,
        "UPDATE memory_records SET origin='human' WHERE record_id='human1'",
    )
    .await;

    let before = state(&f).await;
    let error = page_as(&f, &admin("n"), &f.bank, Step::Session(0)).await;
    assert!(matches!(error, Err(MemoryError::Store(Error::Invalid(_)))));
    assert_eq!(page(&f, Step::Session(u64::MAX)).await, 0);
    assert_eq!(state(&f).await, before);

    assert_eq!(drain(&f, Step::Session(7)).await, [1]);
    assert_eq!(
        active_ids(&f).await,
        ["human1", "ms1", "shared1", "short1", "upper1"]
    );
    assert_eq!(
        texts(
            &f,
            "SELECT json_array(state,ended_seq) FROM memory_records WHERE record_id='due1'"
        )
        .await,
        [json!(["archived", 7]).to_string()]
    );
    assert_eq!(
        texts(&f, "SELECT json_array(commit_seq,record_id,actor) FROM memory_diff_events WHERE op='archive'").await,
        [json!([7, "due1", "admin"]).to_string()]
    );
    counters_match(&f).await;
}

#[tokio::test]
async fn idle_records_are_archived_unless_young_delivered_recently_or_human() {
    let f = fixture().await;
    let old = NOW - 100 * DAY;
    records(&f, "due", 1, "project", NOW - 30 * DAY).await;
    records(&f, "short", 1, "project", NOW - 29 * DAY).await;
    records(&f, "recent", 1, "project", old).await;
    records(&f, "long_ago", 1, "project", old).await;
    records(&f, "offered", 1, "project", old).await;
    records(&f, "human", 1, "project", old).await;
    records(&f, "sessioned", 1, "sess:a", old).await;
    execute(
        &f,
        "UPDATE memory_records SET origin='human' WHERE record_id='human1'",
    )
    .await;
    receipt(&f, "a", NOW - 30 * DAY + 1, &[("delivered", 1, "recent1")]).await;
    receipt(&f, "b", NOW - 30 * DAY, &[("delivered", 1, "long_ago1")]).await;
    receipt(&f, "c", NOW, &[("offered", 1, "offered1")]).await;

    let before = state(&f).await;
    let error = page_as(&f, &admin("n"), &f.bank, Step::Idle(0)).await;
    assert!(matches!(error, Err(MemoryError::Store(Error::Invalid(_)))));
    assert_eq!(page(&f, Step::Idle(u64::MAX)).await, 0);
    assert_eq!(state(&f).await, before);

    assert_eq!(drain(&f, Step::Idle(30)).await, [3]);
    assert_eq!(
        active_ids(&f).await,
        ["human1", "recent1", "sessioned1", "short1"]
    );
    counters_match(&f).await;
}

#[tokio::test]
async fn an_archived_signal_is_written_again_as_a_new_version() {
    let f = fixture().await;
    let (old, lineage, _) = ingest(&f, "i1", "a fact").await;
    execute(
        &f,
        &format!("UPDATE memory_records SET created_at_ms={}", NOW - 30 * DAY),
    )
    .await;
    assert_eq!(page(&f, Step::Idle(30)).await, 1);
    assert!(active_ids(&f).await.is_empty());

    let (new, same_lineage, supersedes) = ingest(&f, "i2", "a fact").await;
    assert_ne!(new, old);
    assert_eq!(same_lineage, lineage);
    assert_eq!(supersedes, None);
    assert_eq!(active_ids(&f).await, [new]);
    counters_match(&f).await;
}

#[tokio::test]
async fn one_record_over_a_page_takes_two_pages() {
    let f = fixture().await;
    records(&f, "rec", MAX_CLEANUP_PAGE + 1, "sess:a", NOW - DAY).await;
    assert_eq!(drain(&f, Step::Session(1)).await, [500, 1]);
    counters_match(&f).await;
    // Every record is now inactive, so its postings go too.
    let bank = &f.bank;
    execute(&f, &format!(
        "INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) SELECT bank_id,'t',record_id,1,1,'v' FROM memory_records WHERE bank_id='{bank}'"
    ))
    .await;
    assert_eq!(drain(&f, Step::Postings).await, [500, 1]);
    for i in 0..=MAX_CLEANUP_PAGE {
        receipt(&f, &format!("r{i:03}"), NOW - 30 * DAY, &[]).await;
    }
    assert_eq!(drain(&f, Step::Receipts(30)).await, [500, 1]);
    counters_match(&f).await;
}

#[tokio::test]
async fn the_event_limit_stops_neither_cleanup_nor_archiving() {
    let f = fixture().await;
    records(&f, "s", 1, "sess:a", NOW - 40 * DAY).await;
    records(&f, "p", 1, "project", NOW - 40 * DAY).await;
    snapshots(&f, "old", 1, 0, NOW).await;
    receipt(&f, "old", NOW - 30 * DAY, &[]).await;
    execute(
        &f,
        &format!("UPDATE memory_banks SET current_seq={MAX_MEMORY_DIFF_EVENTS}"),
    )
    .await;
    for step in [
        Step::Snapshots,
        Step::Receipts(30),
        Step::Session(1),
        Step::Idle(30),
    ] {
        assert_eq!(page(&f, step).await, 1, "{step:?}");
    }
}

#[tokio::test]
async fn an_archived_bank_is_cleaned_but_its_records_are_not_archived() {
    let f = fixture().await;
    ingest(&f, "i1", "first fact").await;
    ingest(&f, "i2", "second fact").await;
    records(&f, "s", 1, "sess:a", NOW - 40 * DAY).await;
    records(&f, "p", 1, "project", NOW - 40 * DAY).await;
    snapshots(&f, "old", 1, 0, NOW).await;
    receipt(&f, "old", NOW - 30 * DAY, &[]).await;
    let mut session = f.store.session().await.unwrap();
    let request = ArchiveBankRequest {
        request_key: "archive".into(),
        bank_id: f.bank.clone(),
    };
    session
        .archive_memory_bank(&admin("n"), &request)
        .await
        .unwrap();
    session.commit().await.unwrap();

    assert_eq!(page(&f, Step::Snapshots).await, 1);
    assert_eq!(page(&f, Step::Receipts(30)).await, 1);
    assert!(page(&f, Step::Postings).await > 0);
    let before = state(&f).await;
    for step in [Step::Session(1), Step::Idle(30)] {
        match page_as(&f, &admin("n"), &f.bank, step).await {
            Err(MemoryError::Refused(refusal)) => assert_eq!(refusal.code, "bank_archived"),
            other => panic!("{step:?}: {other:?}"),
        }
    }
    for ids in [&["s1".to_owned()][..], &["missing-id".to_owned()][..]] {
        let mut session = f.store.session().await.unwrap();
        match session
            .archive_memory_records(&admin("n"), &f.bank, ids)
            .await
        {
            Err(MemoryError::Refused(refusal)) => assert_eq!(refusal.code, "bank_archived"),
            other => panic!("archive_memory_records({ids:?}) on archived bank: {other:?}"),
        }
    }
    assert_eq!(state(&f).await, before);
}

#[tokio::test]
async fn only_an_admin_of_the_bank_namespace_cleans_it() {
    let f = fixture().await;
    records(&f, "s", 1, "sess:a", NOW - 40 * DAY).await;
    records(&f, "p", 1, "project", NOW - 40 * DAY).await;
    snapshots(&f, "old", 1, 0, NOW).await;
    receipt(&f, "old", NOW - 30 * DAY, &[]).await;
    let before = state(&f).await;
    for step in [
        Step::Snapshots,
        Step::Receipts(30),
        Step::Postings,
        Step::Session(1),
        Step::Idle(30),
    ] {
        let other = page_as(&f, &admin("other"), &f.bank, step).await;
        assert!(
            matches!(other, Err(MemoryError::Store(Error::NotFound))),
            "{step:?}: {other:?}"
        );
        let host = page_as(&f, &host(), &f.bank, step).await;
        assert!(
            matches!(host, Err(MemoryError::Store(Error::Forbidden))),
            "{step:?}: {host:?}"
        );
    }
    assert_eq!(state(&f).await, before);
}

#[tokio::test]
async fn revoked_record_postings_are_deleted_even_under_a_live_snapshot() {
    let f = fixture().await;
    let (id, _, _) = ingest(&f, "i1", "secret token").await;
    // Mark the record revoked while keeping residual postings and a live snapshot
    // spanning its [commit_seq, ended_seq) window.
    execute(
        &f,
        &format!(
            "UPDATE memory_records SET state='revoked', ended_seq=commit_seq+5 WHERE record_id='{id}'"
        ),
    )
    .await;
    snapshots(&f, "live", 1, 2, NOW + DAY).await;
    assert!(count(&f, "memory_token_postings").await > 0);
    assert!(page(&f, Step::Postings).await > 0);
    assert_eq!(count(&f, "memory_token_postings").await, 0);
}

/// The write lock must not be held while memory tables are counted.
#[test]
fn cleanup_storage_counts_no_table() {
    let source = include_str!("../src/memory/cleanup.rs").to_uppercase();
    assert!(!source.contains("COUNT("));
}

/// Prints the time of full pages, commit included, on a large bank.
#[tokio::test]
#[ignore = "timing probe"]
async fn page_time_probe() {
    const PAGES: usize = 20;
    const RECORDS: usize = 100_000;
    const RECEIPTS: usize = 20_000;
    let f = fixture().await;
    let (bank, d) = (f.bank.clone(), digest());
    let old = NOW - 100 * DAY;
    // The newest of the records are active; the rest are superseded.
    records(&f, "gone", RECORDS, "project", old).await;
    execute(&f, "UPDATE memory_records SET state='superseded', ended_seq=commit_seq+1; UPDATE memory_banks SET active_count=0").await;
    records(&f, "sessioned", MAX_CLEANUP_PAGE * 2, "sess:a", old).await;
    records(&f, "idle", MAX_CLEANUP_PAGE * 4, "project", old).await;
    // Postings on the last superseded records, behind all the clean ones.
    let first = RECORDS - MAX_CLEANUP_PAGE * PAGES / 40;
    execute(&f, &format!(
        "WITH RECURSIVE t(j) AS (SELECT 1 UNION ALL SELECT j+1 FROM t WHERE j<40) INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) SELECT '{bank}','token'||j,record_id,1,40,'v' FROM memory_records,t WHERE commit_seq>{first} AND commit_seq<={RECORDS}"
    ))
    .await;
    snapshots(&f, "snap", MAX_CLEANUP_PAGE * PAGES, 0, NOW).await;
    snapshots(&f, "live", 100, 1, NOW + DAY).await;
    let epoch = &f.epoch;
    execute(&f, &format!(
        "{} INSERT INTO memory_recall_receipts(receipt_id,bank_id,bank_epoch_id,actor,actor_host_class,request_key,request_payload_sha256,run_id,read_watermark_seq,ns_revoke_seq,ns_revoke_digest,memory_context_sha256,policy_digest,offered_count,delivered_count,recorded_at_ms) SELECT printf('r%06d',i),'{bank}','{epoch}','h','claude','r'||i,'{d}','run1',0,0,'x','{d}','p',50,5,{old} FROM n",
        numbers(RECEIPTS)
    ))
    .await;
    execute(&f, &format!(
        "WITH RECURSIVE t(j) AS (SELECT 0 UNION ALL SELECT j+1 FROM t WHERE j<54) INSERT INTO memory_recall_receipt_items(receipt_id,bank_id,role,rank,record_id) SELECT receipt_id,bank_id,iif(j<50,'offered','delivered'),iif(j<50,j+1,j-49),'gone'||(1+(CAST(substr(receipt_id,2) AS INTEGER)*55+j)%{RECORDS}) FROM memory_recall_receipts,t"
    ))
    .await;
    // Idle first, so that its pages read the receipts as well.
    let full = MAX_CLEANUP_PAGE as u64;
    for (step, pages, changed) in [
        (Step::Idle(30), 4, full),
        (Step::Session(1), 2, full),
        (Step::Snapshots, PAGES, full),
        // Whole receipts of 56 rows.
        (Step::Receipts(30), PAGES, full / 56),
    ] {
        let mut times = Vec::new();
        for _ in 0..pages {
            let started = std::time::Instant::now();
            assert_eq!(page(&f, step).await, changed, "{step:?}");
            times.push(started.elapsed());
        }
        report(&format!("{step:?}, {changed} a page"), times);
    }
    // Posting pages over records with nothing to delete, then over full ones.
    for (from, deleted) in [(0, 0), (first as u64 + 1, full)] {
        let mut from = from;
        let mut times = Vec::new();
        for _ in 0..PAGES {
            let started = std::time::Instant::now();
            let out = postings(&f, from).await;
            times.push(started.elapsed());
            assert_eq!(out.deleted, deleted);
            from = out.next.unwrap_or(from);
        }
        report(&format!("Postings, {deleted} a page"), times);
    }
}

fn report(what: &str, mut times: Vec<Duration>) {
    times.sort();
    println!(
        "{what}: {} pages: median {:?}, max {:?}",
        times.len(),
        times[times.len() / 2],
        times[times.len() - 1]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn append_cleanup_receipts_refuses_non_0700_exports_dir_and_non_0600_export_file() {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let sample = |id: &str| DeletedReceipt {
        receipt_id: id.into(),
        bank_id: "b1".into(),
        bank_epoch_id: "e1".into(),
        snapshot_id: None,
        actor: "agent".into(),
        actor_host_class: "host-class".into(),
        source_ingress: Some("http".into()),
        request_key: format!("rk-{id}"),
        request_payload_sha256: digest(),
        run_id: "run1".into(),
        read_watermark_seq: 1,
        ns_revoke_seq: 0,
        ns_revoke_digest: digest(),
        memory_context_sha256: Some(digest()),
        policy_digest: digest(),
        offered_count: 0,
        delivered_count: 0,
        attached_status: "not_claimed".into(),
        recorded_at_ms: NOW - 45 * DAY,
        items: Vec::new(),
    };

    // 1. Pre-existing exports/ with mode != 0700 -> refused, no export file created, DB unchanged.
    for bad_dir_mode in [0o755u32, 0o750, 0o1700] {
        let f = fixture().await;
        receipt(&f, "r-dir", NOW - 45 * DAY, &[]).await;
        let exports_dir = f._dir.path().join("exports");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&exports_dir)
            .unwrap();
        std::fs::set_permissions(&exports_dir, std::fs::Permissions::from_mode(bad_dir_mode))
            .unwrap();
        let actual_mode = std::fs::symlink_metadata(&exports_dir).unwrap().mode() & 0o7777;
        if actual_mode != bad_dir_mode {
            continue;
        }
        let err = f
            .store
            .append_cleanup_receipts_jsonl(&admin("n"), "job_dir_bad", &[sample("r-dir")])
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Invalid(_)),
            "dir mode {bad_dir_mode:#o}: expected Invalid, got {err:?}"
        );
        assert!(!exports_dir.join("cleanup-job_dir_bad.jsonl").exists());
        assert_eq!(count(&f, "memory_recall_receipts").await, 1);
    }

    // 2. Pre-existing cleanup-<job_id>.jsonl with mode != 0600 -> refused, existing bytes untouched.
    for bad_file_mode in [0o644u32, 0o640, 0o400, 0o1600] {
        let f = fixture().await;
        let exports_dir = f._dir.path().join("exports");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&exports_dir)
            .unwrap();
        let target = exports_dir.join("cleanup-job_file_bad.jsonl");
        let existing = b"{\"existing\":1}\n";
        std::fs::write(&target, existing).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(bad_file_mode)).unwrap();
        let actual_mode = std::fs::symlink_metadata(&target).unwrap().mode() & 0o7777;
        if actual_mode != bad_file_mode {
            continue;
        }
        let err = f
            .store
            .append_cleanup_receipts_jsonl(&admin("n"), "job_file_bad", &[sample("r-file")])
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Invalid(_)),
            "file mode {bad_file_mode:#o}: expected Invalid, got {err:?}"
        );
        assert_eq!(std::fs::read(&target).unwrap(), existing);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn append_cleanup_receipts_prepends_newline_only_when_existing_file_lacks_trailing_newline() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let f = fixture().await;
    let exports_dir = f._dir.path().join("exports");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&exports_dir)
        .unwrap();
    let target = exports_dir.join("cleanup-job_tail.jsonl");
    let unterminated = b"{\"truncated_tail\":";
    std::fs::write(&target, unterminated).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();

    let make = |id: &str| DeletedReceipt {
        receipt_id: id.into(),
        bank_id: f.bank.clone(),
        bank_epoch_id: f.epoch.clone(),
        snapshot_id: None,
        actor: "agent".into(),
        actor_host_class: "host-class".into(),
        source_ingress: Some("http".into()),
        request_key: format!("rk-{id}"),
        request_payload_sha256: digest(),
        run_id: "run1".into(),
        read_watermark_seq: 1,
        ns_revoke_seq: 0,
        ns_revoke_digest: digest(),
        memory_context_sha256: Some(digest()),
        policy_digest: digest(),
        offered_count: 0,
        delivered_count: 0,
        attached_status: "not_claimed".into(),
        recorded_at_ms: NOW - 45 * DAY,
        items: Vec::new(),
    };

    // Appending onto a non-empty file lacking a trailing '\n' must prepend '\n'.
    f.store
        .append_cleanup_receipts_jsonl(&admin("n"), "job_tail", &[make("r-after-tail")])
        .await
        .unwrap();
    let after_first = std::fs::read_to_string(&target).unwrap();
    assert!(after_first.ends_with('\n'));
    let lines1: Vec<&str> = after_first.lines().collect();
    assert_eq!(lines1.len(), 2, "raw={after_first:?}");
    assert_eq!(lines1[0], "{\"truncated_tail\":");
    let parsed1: DeletedReceipt = serde_json::from_str(lines1[1]).unwrap();
    assert_eq!(parsed1.receipt_id, "r-after-tail");

    // Appending onto a file that already ends with '\n' must NOT insert a blank line.
    f.store
        .append_cleanup_receipts_jsonl(&admin("n"), "job_tail", &[make("r-second")])
        .await
        .unwrap();
    let after_second = std::fs::read_to_string(&target).unwrap();
    assert!(!after_second.contains("\n\n"), "raw={after_second:?}");
    let lines2: Vec<&str> = after_second.lines().collect();
    assert_eq!(lines2.len(), 3, "raw={after_second:?}");
    let parsed2: DeletedReceipt = serde_json::from_str(lines2[2]).unwrap();
    assert_eq!(parsed2.receipt_id, "r-second");
}

#[tokio::test]
async fn append_cleanup_receipts_truncates_back_to_orig_len_on_partial_write_failure() {
    let f = fixture().await;
    let make = |id: &str| DeletedReceipt {
        receipt_id: id.into(),
        bank_id: f.bank.clone(),
        bank_epoch_id: f.epoch.clone(),
        snapshot_id: None,
        actor: "agent".into(),
        actor_host_class: "host-class".into(),
        source_ingress: Some("http".into()),
        request_key: format!("rk-{id}"),
        request_payload_sha256: digest(),
        run_id: "run1".into(),
        read_watermark_seq: 1,
        ns_revoke_seq: 0,
        ns_revoke_digest: digest(),
        memory_context_sha256: Some(digest()),
        policy_digest: digest(),
        offered_count: 0,
        delivered_count: 0,
        attached_status: "not_claimed".into(),
        recorded_at_ms: NOW - 45 * DAY,
        items: Vec::new(),
    };

    // 1. Existing file with page 1: partial write failure on page 2 truncates back to orig_len.
    let rel = f
        .store
        .append_cleanup_receipts_jsonl(&admin("n"), "job_trunc", &[make("r-page1")])
        .await
        .unwrap();
    let path = f._dir.path().join(&rel);
    let orig_bytes = std::fs::read(&path).unwrap();
    assert!(!orig_bytes.is_empty());

    f.store.fail_next_cleanup_export_after_bytes(23);
    let err = f
        .store
        .append_cleanup_receipts_jsonl(&admin("n"), "job_trunc", &[make("r-page2")])
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Internal), "got {err:?}");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        orig_bytes,
        "partial write failure must truncate file back to exact orig_len bytes"
    );

    // 2. Fresh file (orig_len == 0): partial write failure truncates back to 0 bytes.
    f.store.fail_next_cleanup_export_after_bytes(17);
    let err0 = f
        .store
        .append_cleanup_receipts_jsonl(&admin("n"), "job_trunc_fresh", &[make("r-fresh")])
        .await
        .unwrap_err();
    assert!(matches!(err0, Error::Internal), "got {err0:?}");
    let fresh_path = f._dir.path().join("exports/cleanup-job_trunc_fresh.jsonl");
    assert_eq!(std::fs::read(&fresh_path).unwrap().len(), 0);
}
