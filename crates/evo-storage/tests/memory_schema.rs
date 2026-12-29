//! Rules the draft memory schema carries by itself (plan2:AM-16, plan2:A1-10).
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use evo_storage::{PLAN2_MIGRATIONS_FROZEN, Store};

const DRAFTS: [&str; 2] = [
    include_str!("../migrations/0009_memory_substrate.sql"),
    include_str!("../migrations/0010_model_routing.sql"),
];

/// Two banks, one record in each, and one receipt in the first.
async fn receipt() -> (tempfile::TempDir, SqliteConnection) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    drop(Store::open(&path).await.unwrap());
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    for sql in [
        "PRAGMA foreign_keys=ON",
        "INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,
             created_at_ms,updated_at_ms)
         VALUES('one','a','repo','one','development','epoch',1,1),
               ('two','a','repo','two','development','epoch',1,1)",
        "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,
             narrative_summary,content_sha256,run_id,commit_seq,created_at_ms)
         SELECT 'record-'||bank_id,bank_id,'line',printf('%064d',0),'scope','working_fact','active',
             'text',printf('%064d',0),'run',1,1 FROM memory_banks",
        "INSERT INTO memory_recall_receipts(receipt_id,bank_id,bank_epoch_id,actor,actor_host_class,
             request_key,request_payload_sha256,run_id,read_watermark_seq,ns_revoke_seq,
             ns_revoke_digest,policy_digest,offered_count,delivered_count,recorded_at_ms)
         VALUES('receipt','one','epoch','host','generic','key',printf('%064d',0),'run',1,0,'','',1,0,1)",
    ] {
        sqlx::query(sql).execute(&mut conn).await.unwrap();
    }
    (dir, conn)
}

async fn item(conn: &mut SqliteConnection, bank: &str, record: &str) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO memory_recall_receipt_items(receipt_id,bank_id,role,rank,record_id)
         VALUES('receipt',?,'offered',1,?)",
    )
    .bind(bank)
    .bind(record)
    .execute(conn)
    .await
    .map(|_| ())
    .map_err(|error| error.to_string())
}

/// The key starts with the receipt and its bank, so the bank could differ
/// between two items of one rank. The reference to the receipt forbids it.
#[tokio::test]
async fn a_receipt_rank_cannot_be_used_again_under_another_bank() {
    let (_dir, mut conn) = receipt().await;
    item(&mut conn, "one", "record-one").await.unwrap();
    let error = item(&mut conn, "two", "record-two").await.unwrap_err();
    assert!(error.contains("FOREIGN KEY constraint failed"), "{error}");
    let error = item(&mut conn, "one", "record-one").await.unwrap_err();
    assert!(error.contains("UNIQUE constraint failed"), "{error}");
}

/// Deleting a receipt looks its items up by receipt and bank. The bank alone
/// would walk every item the bank ever stored.
#[tokio::test]
async fn items_of_a_receipt_are_found_by_the_receipt() {
    let (_dir, mut conn) = receipt().await;
    let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(
        "EXPLAIN QUERY PLAN SELECT 1 FROM memory_recall_receipt_items WHERE receipt_id=? AND bank_id=?",
    )
    .bind("receipt")
    .bind("one")
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(plan.len(), 1, "{plan:?}");
    assert!(
        plan[0].3.contains("(receipt_id=? AND bank_id=?)"),
        "{plan:?}"
    );
}

/// Words a draft uses for work that is still open.
fn open_notes(sql: &str) -> Vec<&str> {
    sql.lines()
        .filter(|line| line.contains("--"))
        .filter(|line| line.contains("not frozen") || line.contains("before the migration is"))
        .collect()
}

#[test]
fn a_frozen_schema_has_no_open_notes() {
    assert_eq!(
        open_notes("CREATE TABLE a(b);\n-- Draft, not frozen.").len(),
        1
    );
    assert_eq!(
        open_notes("-- x must be added before the migration is frozen.").len(),
        1
    );
    for sql in DRAFTS {
        let notes = open_notes(sql);
        if PLAN2_MIGRATIONS_FROZEN {
            assert!(notes.is_empty(), "frozen with open notes: {notes:?}");
        } else {
            assert!(!notes.is_empty(), "a draft says that it is one");
        }
    }
}
