//! The memory and view index schema of migration 0009 against the checked-in
//! snapshot, and the rows its constraints refuse (plan2:A1-01, plan2:A1-10,
//! plan2:A1-11).
use serde_json::{Map, Value, json};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{AssertSqlSafe, Connection, Row, SqliteConnection};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const SNAPSHOT: &str = "tests/snapshots/memory_schema.json";
/// Without it the ignored test fails, so `--include-ignored` hides no drift.
const REWRITE: &str = "RSIA_REWRITE_MEMORY_SCHEMA_SNAPSHOT";

const TABLES: [&str; 13] = [
    "code_rounds",
    "code_threads",
    "memory_banks",
    "memory_diff_events",
    "memory_ingests",
    "memory_promotions",
    "memory_recall_receipt_items",
    "memory_recall_receipts",
    "memory_records",
    "memory_snapshots",
    "memory_token_postings",
    "view_candidate_index",
    "view_report_index",
];

const VIEW_INDEXES: [&str; 8] = [
    "objects_view_job",
    "objects_view_job_operation",
    "objects_view_job_state",
    "root_budget_namespaces_ns",
    "view_candidate_index_keyset",
    "view_candidate_index_state",
    "view_report_index_keyset",
    "view_report_index_kind",
];

const CAPACITY_INDEXES: [&str; 4] = [
    "objects_capacity_archive",
    "objects_capacity_event",
    "objects_capacity_run",
    "objects_capacity_skill",
];

/// An empty database with foreign keys on and the migrations up to `last` applied.
async fn migrated(last: i64) -> SqliteConnection {
    let options = SqliteConnectOptions::new()
        .in_memory(true)
        .foreign_keys(true);
    let mut connection = SqliteConnection::connect_with(&options).await.unwrap();
    for migration in sqlx::migrate!("./migrations").migrations.iter() {
        if migration.version <= last {
            sqlx::raw_sql(migration.sql.clone())
                .execute(&mut connection)
                .await
                .unwrap();
        }
    }
    connection
}

/// Name and owning table of every object of `kind`.
async fn objects(connection: &mut SqliteConnection, kind: &str) -> BTreeMap<String, String> {
    sqlx::query_as::<_, (String, String)>("SELECT name,tbl_name FROM sqlite_schema WHERE type=?")
        .bind(kind)
        .fetch_all(connection)
        .await
        .unwrap()
        .into_iter()
        .collect()
}

async fn indexes(connection: &mut SqliteConnection, table: &str) -> Vec<Value> {
    let mut found = Vec::new();
    for index in
        sqlx::query("SELECT name,\"unique\",origin,partial FROM pragma_index_list(?) ORDER BY name")
            .bind(table)
            .fetch_all(&mut *connection)
            .await
            .unwrap()
    {
        let name: String = index.get(0);
        let sql: Option<String> =
            sqlx::query_scalar("SELECT sql FROM sqlite_schema WHERE type='index' AND name=?")
                .bind(&name)
                .fetch_one(&mut *connection)
                .await
                .unwrap();
        let xinfo: Vec<Value> = sqlx::query(
            "SELECT seqno,cid,name,\"desc\",coll,\"key\" FROM pragma_index_xinfo(?) ORDER BY seqno",
        )
        .bind(&name)
        .fetch_all(&mut *connection)
        .await
        .unwrap()
        .into_iter()
        .map(|r| {
            json!([
                r.get::<i64, _>(0),
                r.get::<i64, _>(1),
                r.get::<Option<String>, _>(2),
                r.get::<i64, _>(3),
                r.get::<String, _>(4),
                r.get::<i64, _>(5),
            ])
        })
        .collect();
        found.push(json!({
            "name": name,
            "unique": index.get::<i64, _>(1),
            "origin": index.get::<String, _>(2),
            "partial": index.get::<i64, _>(3),
            "sql": sql,
            "xinfo": xinfo,
        }));
    }
    found
}

/// The stored text of a table or trigger, line by line. White space is kept: a
/// line break decides whether a constraint behind a comment is one.
async fn sql_lines(connection: &mut SqliteConnection, kind: &str, name: &str) -> Vec<String> {
    let sql: String = sqlx::query_scalar("SELECT sql FROM sqlite_schema WHERE type=? AND name=?")
        .bind(kind)
        .bind(name)
        .fetch_one(connection)
        .await
        .unwrap();
    sql.split('\n').map(str::to_owned).collect()
}

async fn table(connection: &mut SqliteConnection, name: &str) -> Value {
    let columns: Vec<Value> = sqlx::query(
        "SELECT cid,name,type,\"notnull\",dflt_value,pk FROM pragma_table_info(?) ORDER BY cid",
    )
    .bind(name)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
    .into_iter()
    .map(|r| {
        json!([
            r.get::<i64, _>(0),
            r.get::<String, _>(1),
            r.get::<String, _>(2),
            r.get::<i64, _>(3),
            r.get::<Option<String>, _>(4),
            r.get::<i64, _>(5),
        ])
    })
    .collect();
    let foreign_keys: Vec<Value> = sqlx::query(
        "SELECT id,seq,\"table\",\"from\",\"to\",on_update,on_delete,\"match\"
         FROM pragma_foreign_key_list(?) ORDER BY id,seq",
    )
    .bind(name)
    .fetch_all(&mut *connection)
    .await
    .unwrap()
    .into_iter()
    .map(|r| {
        json!([
            r.get::<i64, _>(0),
            r.get::<i64, _>(1),
            r.get::<String, _>(2),
            r.get::<String, _>(3),
            r.get::<String, _>(4),
            r.get::<String, _>(5),
            r.get::<String, _>(6),
            r.get::<String, _>(7),
        ])
    })
    .collect();
    let indexes = indexes(connection, name).await;
    let sql = sql_lines(connection, "table", name).await;
    json!({"columns": columns, "indexes": indexes, "foreign_keys": foreign_keys, "sql": sql})
}

/// The tables and triggers 0009 creates, and the indexes it adds to earlier tables.
async fn describe() -> Value {
    let mut before = migrated(8).await;
    let old_tables = objects(&mut before, "table").await;
    let old_indexes = objects(&mut before, "index").await;
    let old_triggers = objects(&mut before, "trigger").await;
    let mut connection = migrated(9).await;
    let mut tables = Map::new();
    for name in objects(&mut connection, "table").await.into_keys() {
        if !old_tables.contains_key(&name) {
            let described = table(&mut connection, &name).await;
            tables.insert(name, described);
        }
    }
    let mut added = Map::new();
    for (name, owner) in objects(&mut connection, "index").await {
        if old_tables.contains_key(&owner) && !old_indexes.contains_key(&name) {
            let mut index = indexes(&mut connection, &owner)
                .await
                .into_iter()
                .find(|index| index["name"] == name.as_str())
                .unwrap();
            index["table"] = json!(owner);
            added.insert(name, index);
        }
    }
    let mut triggers = Map::new();
    for (name, owner) in objects(&mut connection, "trigger").await {
        if !old_triggers.contains_key(&name) {
            let sql = sql_lines(&mut connection, "trigger", &name).await;
            triggers.insert(name, json!({"table": owner, "sql": sql}));
        }
    }
    json!({"tables": tables, "indexes_on_existing_tables": added, "triggers": triggers})
}

fn snapshot_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(SNAPSHOT)
}

#[tokio::test]
#[ignore = "rewrites the snapshot; run by name, with the variable set, after an intended change"]
async fn regenerate_the_memory_schema_snapshot() {
    assert_eq!(
        std::env::var(REWRITE).as_deref(),
        Ok("1"),
        "set {REWRITE}=1 to rewrite the snapshot"
    );
    let mut bytes = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut bytes, formatter);
    serde::Serialize::serialize(&describe().await, &mut serializer).unwrap();
    bytes.push(b'\n');
    std::fs::write(snapshot_path(), bytes).unwrap();
}

#[tokio::test]
async fn the_memory_schema_matches_the_snapshot() {
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(snapshot_path()).unwrap()).unwrap();
    let found = describe().await;
    for section in ["tables", "indexes_on_existing_tables", "triggers"] {
        let expected = expected[section].as_object().unwrap();
        let found = found[section].as_object().unwrap();
        assert_eq!(
            found.keys().collect::<Vec<_>>(),
            expected.keys().collect::<Vec<_>>(),
            "{section}"
        );
        for (name, object) in found {
            for (item, value) in object.as_object().unwrap() {
                assert_eq!(value, &expected[name][item], "{name}.{item}");
            }
            assert_eq!(object, &expected[name], "{name}");
        }
    }
}

#[tokio::test]
async fn migration_0009_adds_the_listed_tables_and_indexes() {
    let found = describe().await;
    let tables = found["tables"].as_object().unwrap();
    assert_eq!(tables.keys().collect::<Vec<_>>(), TABLES);
    let mut connection = migrated(i64::MAX).await;
    let all = objects(&mut connection, "index").await;
    for name in VIEW_INDEXES.iter().chain(&CAPACITY_INDEXES) {
        assert!(all.contains_key(*name), "{name}");
    }
    assert!(
        !all.keys().any(|n| n.starts_with("objects_view_artifact")),
        "{all:?}"
    );
    // Nothing else lands on an earlier table besides the two cleanup indexes.
    let added: BTreeSet<&str> = found["indexes_on_existing_tables"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let listed: BTreeSet<&str> = VIEW_INDEXES
        .into_iter()
        .filter(|name| !name.starts_with("view_"))
        .chain(CAPACITY_INDEXES)
        .chain(["revoke_cleanup_events_proof", "revoke_cleanup_jobs_open"])
        .collect();
    assert_eq!(added, listed);
}

/// An added column, a changed constraint or a dropped object of an earlier
/// migration shows here; what 0009 adds is in the snapshot.
#[tokio::test]
async fn migration_0009_leaves_every_earlier_object_as_it_was() {
    let mut stored = Vec::new();
    for last in [8, 9] {
        let mut connection = migrated(last).await;
        let rows: Vec<(String, String, String, Option<String>)> =
            sqlx::query_as("SELECT type,name,tbl_name,sql FROM sqlite_schema")
                .fetch_all(&mut connection)
                .await
                .unwrap();
        stored.push(rows.into_iter().collect::<BTreeSet<_>>());
    }
    assert!(stored[0].iter().any(|row| row.1 == "objects"));
    let changed: Vec<_> = stored[0].difference(&stored[1]).collect();
    assert!(changed.is_empty(), "{changed:?}");
}

fn hex() -> String {
    "a".repeat(64)
}

fn with(mut row: Value, changes: Value) -> Value {
    for (column, value) in changes.as_object().unwrap() {
        row[column] = value.clone();
    }
    row
}

async fn insert(
    connection: &mut SqliteConnection,
    table: &str,
    row: &Value,
) -> Result<(), sqlx::Error> {
    let row = row.as_object().unwrap();
    let columns: Vec<&str> = row.keys().map(String::as_str).collect();
    let sql = format!(
        "INSERT INTO {table}({}) VALUES({})",
        columns.join(","),
        vec!["?"; columns.len()].join(",")
    );
    let mut query = sqlx::query(AssertSqlSafe(sql));
    for value in row.values() {
        query = match value {
            Value::Null => query.bind(None::<String>),
            Value::String(text) => query.bind(text.clone()),
            number => query.bind(number.as_i64().unwrap()),
        };
    }
    query.execute(connection).await.map(|_| ())
}

async fn accepted(connection: &mut SqliteConnection, table: &str, row: Value) {
    if let Err(error) = insert(connection, table, &row).await {
        panic!("{table} {row}: {error}");
    }
}

async fn refused(connection: &mut SqliteConnection, table: &str, row: Value, constraint: &str) {
    let error = insert(connection, table, &row)
        .await
        .expect_err(&format!("{table} accepted {row}"))
        .to_string();
    assert!(error.contains(constraint), "{table} {row}: {error}");
}

fn bank(id: &str) -> Value {
    json!({"bank_id":id,"namespace":"ns","repo_id":"repo","bank_label":id,"data_use":"development",
      "bank_epoch_id":"epoch","created_at_ms":1,"updated_at_ms":1})
}

fn record(id: &str, bank: &str, seq: i64) -> Value {
    json!({"record_id":id,"bank_id":bank,"lineage_id":id,"signal_sha256":hex(),"scope_id":"scope",
      "kind":"working_fact","state":"active","narrative_summary":"summary","content_sha256":hex(),
      "run_id":"run","commit_seq":seq,"created_at_ms":1})
}

fn diff_event(bank: &str, record: &str, seq: i64) -> Value {
    json!({"bank_id":bank,"commit_seq":seq,"op":"add","record_id":record,"actor":"actor",
      "payload_sha256":hex(),"occurred_at_ms":1})
}

fn posting(bank: &str, record: &str) -> Value {
    json!({"bank_id":bank,"token":"token","record_id":record,"term_freq":1,"doc_len":1,
      "tokenizer_version":"v1"})
}

fn thread_id(n: u8) -> String {
    format!("thr_{n:032}")
}

fn thread(n: u8, bank: &str) -> Value {
    json!({"thread_id":thread_id(n),"bank_id":bank,"run_id":"run","step_key":format!("step-{n}"),
      "scope_id":"scope","state":"open","created_at_ms":1})
}

fn round(n: u8, bank: &str, seq: i64, record: Option<&str>) -> Value {
    json!({"thread_id":thread_id(n),"bank_id":bank,"round_seq":seq,"record_id":record,
      "pre_tree_sha":"pre","post_tree_sha":"post","original_patch_sha256":hex(),
      "exact_replayable":1,"gap_reasons_json":"[]","recorded_at_ms":1})
}

fn receipt(id: &str, bank: &str, snapshot: Option<&str>) -> Value {
    json!({"receipt_id":id,"bank_id":bank,"bank_epoch_id":"epoch","snapshot_id":snapshot,
      "actor":"actor","actor_host_class":"host","request_key":id,"request_payload_sha256":hex(),
      "run_id":"run","read_watermark_seq":0,"ns_revoke_seq":0,"ns_revoke_digest":"digest",
      "policy_digest":"digest","offered_count":0,"delivered_count":0,"recorded_at_ms":1})
}

fn receipt_item(receipt: &str, bank: &str, rank: i64, record: &str) -> Value {
    json!({"receipt_id":receipt,"bank_id":bank,"role":"offered","rank":rank,"record_id":record})
}

/// Banks `a` and `b`, each holding one record named after it.
async fn two_banks() -> SqliteConnection {
    let mut connection = migrated(i64::MAX).await;
    let on: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    assert_eq!(on, 1);
    for id in ["a", "b"] {
        accepted(&mut connection, "memory_banks", bank(id)).await;
        let held = record(&format!("in-{id}"), id, 1);
        accepted(&mut connection, "memory_records", held).await;
    }
    connection
}

#[tokio::test]
async fn a_record_is_a_working_fact() {
    let mut c = two_banks().await;
    let row = record("r", "a", 2);
    let other = with(row.clone(), json!({"kind":"episode"}));
    refused(&mut c, "memory_records", other, "kind = 'working_fact'").await;
    accepted(&mut c, "memory_records", row).await;
}

#[tokio::test]
async fn both_origin_checks_hold() {
    let mut c = two_banks().await;
    let row = record("r", "a", 2);
    let unknown = with(row.clone(), json!({"origin":"imported"}));
    refused(
        &mut c,
        "memory_records",
        unknown,
        "origin IN ('extracted','human')",
    )
    .await;
    let sourceless = with(row.clone(), json!({"origin":"extracted","run_id":null}));
    refused(
        &mut c,
        "memory_records",
        sourceless.clone(),
        "origin = 'human' OR run_id IS NOT NULL OR promoted_from IS NOT NULL",
    )
    .await;
    accepted(&mut c, "memory_records", row).await;
    let promoted = with(
        sourceless.clone(),
        json!({"record_id":"p","lineage_id":"p","commit_seq":3,"promoted_from":"in-a"}),
    );
    accepted(&mut c, "memory_records", promoted).await;
    let human = with(
        sourceless,
        json!({"record_id":"h","lineage_id":"h","commit_seq":4,"origin":"human"}),
    );
    accepted(&mut c, "memory_records", human).await;
}

#[tokio::test]
async fn no_composite_reference_crosses_banks() {
    let mut c = two_banks().await;
    accepted(&mut c, "code_threads", thread(1, "a")).await;
    accepted(&mut c, "code_threads", thread(2, "b")).await;
    accepted(&mut c, "memory_recall_receipts", receipt("rc", "a", None)).await;

    // (child table, child columns, row pointing into bank b, row pointing into bank a)
    let cases = [
        (
            "memory_records",
            "bank_id,parent_record_id",
            with(record("r1", "a", 2), json!({"parent_record_id":"in-b"})),
            with(record("r1", "a", 2), json!({"parent_record_id":"in-a"})),
        ),
        (
            "memory_records",
            "bank_id,promoted_from",
            with(record("r2", "a", 3), json!({"promoted_from":"in-b"})),
            with(record("r2", "a", 3), json!({"promoted_from":"in-a"})),
        ),
        (
            "memory_diff_events",
            "bank_id,record_id",
            diff_event("a", "in-b", 1),
            diff_event("a", "in-a", 1),
        ),
        (
            "memory_token_postings",
            "bank_id,record_id",
            posting("a", "in-b"),
            posting("a", "in-a"),
        ),
        (
            "code_rounds",
            "thread_id,bank_id",
            round(2, "a", 1, None),
            round(1, "a", 1, None),
        ),
        (
            "code_rounds",
            "bank_id,record_id",
            round(1, "a", 2, Some("in-b")),
            round(1, "a", 2, Some("in-a")),
        ),
        (
            "memory_recall_receipt_items",
            "receipt_id,bank_id",
            receipt_item("rc", "b", 1, "in-b"),
            receipt_item("rc", "a", 1, "in-a"),
        ),
        (
            "memory_recall_receipt_items",
            "bank_id,record_id",
            receipt_item("rc", "a", 2, "in-b"),
            receipt_item("rc", "a", 2, "r1"),
        ),
    ];

    let mut declared = Vec::new();
    for name in TABLES {
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT group_concat(\"from\", ',' ORDER BY seq) FROM pragma_foreign_key_list(?)
             GROUP BY id HAVING count(*) > 1",
        )
        .bind(name)
        .fetch_all(&mut c)
        .await
        .unwrap();
        declared.extend(columns.into_iter().map(|columns| (name, columns)));
    }
    let mut covered: Vec<(&str, String)> = cases
        .iter()
        .map(|(table, columns, ..)| (*table, columns.to_string()))
        .collect();
    declared.sort();
    covered.sort();
    assert_eq!(declared, covered);

    for (table, _, foreign, own) in cases {
        refused(&mut c, table, foreign, "FOREIGN KEY constraint failed").await;
        accepted(&mut c, table, own).await;
    }
}

#[tokio::test]
async fn bank_counters_stay_within_their_bounds() {
    let mut c = migrated(i64::MAX).await;
    let full = json!({"current_seq":0,"record_count":2,"active_count":2,"session_active_count":2});
    accepted(&mut c, "memory_banks", with(bank("full"), full.clone())).await;
    accepted(
        &mut c,
        "memory_banks",
        with(
            bank("empty"),
            json!({"current_seq":0,"record_count":0,"active_count":0,"session_active_count":0}),
        ),
    )
    .await;
    let active = "active_count BETWEEN 0 AND record_count";
    let session = "session_active_count BETWEEN 0 AND active_count";
    for (column, value, check) in [
        ("current_seq", -1, "current_seq >= 0"),
        ("record_count", -1, "record_count >= 0"),
        ("active_count", -1, active),
        ("active_count", 3, active),
        ("session_active_count", -1, session),
        ("session_active_count", 3, session),
    ] {
        let mut row = with(bank("over"), full.clone());
        row[column] = json!(value);
        refused(&mut c, "memory_banks", row, check).await;
    }
}

/// Every listed value of `column` is accepted and one outside the list is not.
async fn closed_set(
    connection: &mut SqliteConnection,
    table: &str,
    column: &str,
    values: &[&str],
    row: impl Fn(usize) -> Value,
) {
    let list = values
        .iter()
        .map(|value| format!("'{value}'"))
        .collect::<Vec<_>>()
        .join(",");
    let outside = with(row(values.len()), json!({column: "unlisted"}));
    refused(connection, table, outside, &format!("{column} IN ({list})")).await;
    for (n, value) in values.iter().enumerate() {
        accepted(connection, table, with(row(n), json!({column: value}))).await;
    }
}

#[tokio::test]
async fn state_and_data_use_are_closed_sets() {
    let mut c = two_banks().await;
    closed_set(
        &mut c,
        "memory_banks",
        "data_use",
        &["development", "replay", "ephemeral_eval"],
        |n| bank(&format!("use-{n}")),
    )
    .await;
    closed_set(
        &mut c,
        "memory_banks",
        "state",
        &["active", "archived"],
        |n| bank(&format!("state-{n}")),
    )
    .await;
    // Only an active record has no end.
    closed_set(
        &mut c,
        "memory_records",
        "state",
        &["active", "superseded", "archived", "revoked"],
        |n| {
            let seq = 10 + 2 * n as i64;
            let ended = (n != 0).then_some(seq + 1);
            with(
                record(&format!("s-{n}"), "a", seq),
                json!({"ended_seq":ended}),
            )
        },
    )
    .await;
    closed_set(&mut c, "code_threads", "state", &["open", "closed"], |n| {
        thread(n as u8, "a")
    })
    .await;
    closed_set(
        &mut c,
        "view_candidate_index",
        "state",
        &["pending", "approved", "rejected", "superseded", "revoked"],
        |n| {
            json!({"namespace":"ns","seq":n + 1,"candidate_id":format!("c-{n}"),
              "parent_digest":hex(),"bundle_digest":hex(),"edit_manifest_digest":hex(),
              "profile_id":"profile","proposer_actor":"actor","created_at_ms":1})
        },
    )
    .await;
    closed_set(
        &mut c,
        "view_report_index",
        "state",
        &["active", "revoked"],
        |n| {
            json!({"namespace":"ns","seq":n + 1,"report_id":format!("r-{n}"),"report_digest":hex(),
              "record_kind":"report","report_kind":"formal","verdict":"pass",
              "applicable_config_json":"{}","created_at_ms":1})
        },
    )
    .await;
}

#[tokio::test]
async fn a_receipt_does_not_hold_its_snapshot() {
    let mut c = two_banks().await;
    let snapshot = json!({"snapshot_id":"snap","bank_id":"a","bank_epoch_id":"epoch",
      "freeze_request_id":"freeze","allowed_scopes_json":"[\"scope\"]","read_watermark_seq":0,
      "ns_revoke_seq":0,"ns_revoke_digest":"digest","index_version":"v1","initial_lease_secs":60,
      "request_digest":hex(),"first_response_digest":hex(),"created_at_ms":1,"expires_at_ms":2});
    accepted(&mut c, "memory_snapshots", snapshot).await;
    accepted(
        &mut c,
        "memory_recall_receipts",
        receipt("rc", "a", Some("snap")),
    )
    .await;
    let deleted = sqlx::query("DELETE FROM memory_snapshots WHERE snapshot_id='snap'")
        .execute(&mut c)
        .await
        .unwrap();
    assert_eq!(deleted.rows_affected(), 1);
    let kept: String = sqlx::query_scalar("SELECT snapshot_id FROM memory_recall_receipts")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(kept, "snap");
}
