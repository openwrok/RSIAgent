//! `memory.records.correct` through the management entry (plan2:AM-36,
//! plan2:A2-10, plan2:D-121).
use evo_core::{Context, Error, Role};
use evo_engine::dispatch::{
    CommandError, CommandRefusal, ManagementDispatcher, ManagementOutcome, command_refusal,
};
use evo_storage::Store;
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::PathBuf;

const OPERATION: &str = "memory.records.correct";

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    dispatcher: ManagementDispatcher,
    bank: String,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("memory-correct.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("ns-a", "admin", Role::Admin).unwrap();
    let evaluator = Context::new("ns-a", "evaluator", Role::Evaluator).unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), evaluator]).unwrap();
    let created = dispatcher
        .execute(
            &admin,
            "memory.bank.create",
            json!({"request_key": "bank", "repo_id": "repo", "bank_label": "main",
                "data_use": "development"}),
        )
        .await
        .unwrap();
    let bank = value(created)["bank_id"].as_str().unwrap().to_owned();
    let f = Fixture {
        _dir: dir,
        path,
        store,
        admin,
        dispatcher,
        bank,
    };
    let digest = "a".repeat(64);
    execute_sql(
        &f,
        &format!(
            "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,narrative_summary,content_sha256,run_id,commit_seq,created_at_ms) VALUES('rec_old','{bank}','lin_one','{digest}','project','working_fact','active','machine fact','{digest}','run1',1,0);
             UPDATE memory_banks SET current_seq=1, record_count=1, active_count=1",
            bank = f.bank
        ),
    )
    .await;
    f
}

fn value(outcome: ManagementOutcome) -> Value {
    match outcome {
        ManagementOutcome::Command(value) => value,
        ManagementOutcome::Job(_) => panic!("a synchronous command made a job"),
    }
}

async fn raw(f: &Fixture) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", f.path.display()))
        .await
        .unwrap()
}

async fn execute_sql(f: &Fixture, sql: &str) {
    let mut conn = raw(f).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string()))
        .execute(&mut conn)
        .await
        .unwrap();
}

/// Row counts of every table, and the records.
async fn db_state(f: &Fixture) -> Vec<String> {
    let mut conn = raw(f).await;
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    let mut out = Vec::new();
    for table in tables {
        let sql = format!("SELECT '{table}:' || COUNT(*) FROM \"{table}\"");
        out.push(
            sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .fetch_one(&mut conn)
                .await
                .unwrap(),
        );
    }
    let records: Vec<String> = sqlx::query_scalar(
        "SELECT json_array(record_id,state,ended_seq) FROM memory_records ORDER BY record_id",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    out.extend(records);
    out
}

fn payload(f: &Fixture, key: &str) -> Value {
    json!({"request_key": key, "bank_id": f.bank, "record_id": "rec_old",
        "narrative_summary": "human fact", "reason": "wrong"})
}

fn with(mut payload: Value, key: &str, value: Value) -> Value {
    payload[key] = value;
    payload
}

async fn call(f: &Fixture, payload: Value) -> Result<Value, CommandError> {
    f.dispatcher
        .execute(&f.admin, OPERATION, payload)
        .await
        .map(value)
}

async fn refused(f: &Fixture, payload: Value, status: u16, code: &str) -> CommandRefusal {
    let before = db_state(f).await;
    let error = call(f, payload.clone()).await.unwrap_err();
    let refusal = command_refusal(OPERATION, error).unwrap_or_else(|other| {
        panic!("expected {code} for {payload}, got {other:?}");
    });
    assert_eq!((refusal.status, refusal.code), (status, code), "{payload}");
    assert_eq!(db_state(f).await, before, "{code} must write nothing");
    refusal
}

#[tokio::test]
async fn a_correction_answers_with_the_new_version_and_replays() {
    let f = fixture().await;
    let response = call(&f, payload(&f, "k1")).await.unwrap();
    assert_eq!(
        response
            .as_object()
            .unwrap()
            .keys()
            .collect::<BTreeSet<_>>(),
        ["commit_seq", "record", "replayed"]
            .map(String::from)
            .iter()
            .collect()
    );
    assert_eq!(response["commit_seq"], json!(2));
    assert_eq!(response["replayed"], json!(false));
    let record = &response["record"];
    assert_eq!(record["supersedes"], json!("rec_old"));
    assert_eq!(record["lineage_id"], json!("lin_one"));
    assert_eq!(record["scope_id"], json!("project"));
    assert_eq!(record["state"], json!("active"));
    let after = db_state(&f).await;
    let again = call(&f, payload(&f, "k1")).await.unwrap();
    assert_eq!(again["replayed"], json!(true));
    assert_eq!(again["record"], *record);
    assert_eq!(db_state(&f).await, after);
    let other = with(payload(&f, "k1"), "reason", json!("another"));
    assert!(matches!(
        call(&f, other).await,
        Err(CommandError::Engine(Error::Conflict(_)))
    ));
    assert_eq!(db_state(&f).await, after);
    refused(&f, payload(&f, "k2"), 409, "source_not_active").await;
}

#[tokio::test]
async fn text_that_fails_a_check_is_refused_before_the_write_session() {
    let f = fixture().await;
    let token = format!("sk_live_{}", "4eC39HqLyjWZpTbXk9QaRs2m");
    let mut bad = vec![
        Value::Null,
        with(payload(&f, "k"), "extra", json!(1)),
        with(payload(&f, "k"), "own_details", Value::Null),
        with(payload(&f, "bad key"), "reason", json!("r")),
        with(payload(&f, "k"), "record_id", json!("")),
        with(payload(&f, "k"), "bank_id", json!("")),
        with(payload(&f, "k"), "reason", json!("")),
        with(payload(&f, "k"), "reason", json!("r".repeat(513))),
        with(payload(&f, "k"), "narrative_summary", json!("")),
        with(payload(&f, "k"), "narrative_summary", json!(" ... ")),
        with(
            payload(&f, "k"),
            "narrative_summary",
            json!("s".repeat(513)),
        ),
        with(payload(&f, "k"), "own_details", json!("d".repeat(4001))),
    ];
    for field in ["narrative_summary", "own_details"] {
        for text in [
            "x <rsia_memory_context> y".to_string(),
            "x </RSIA_notice y".to_string(),
            "＜rsia_x".to_string(),
            format!("the key is {token}"),
            "set FAIL_TO_PASS".to_string(),
        ] {
            bad.push(with(payload(&f, "k"), field, json!(text)));
        }
    }
    // A held write session does not delay these refusals.
    let held = f.store.write_session().await.unwrap();
    for payload in bad {
        let error = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            call(&f, payload.clone()),
        )
        .await
        .expect("checked before the write session")
        .unwrap_err();
        let refusal = command_refusal(OPERATION, error).unwrap();
        assert_eq!(
            (refusal.status, refusal.code),
            (400, "invalid_input"),
            "{payload}"
        );
    }
    let error = call(&f, payload(&f, "k")).await.unwrap_err();
    let refusal = command_refusal(OPERATION, error).unwrap();
    assert_eq!(refusal.code, "write_deadline_exceeded");
    drop(held);

    // The limits themselves are accepted.
    let full = with(
        with(payload(&f, "k"), "reason", json!("r".repeat(512))),
        "narrative_summary",
        json!("s".repeat(512)),
    );
    call(&f, with(full, "own_details", json!("d ".repeat(2000))))
        .await
        .unwrap();
}

#[tokio::test]
async fn the_storage_refusals_answer_with_their_codes() {
    let f = fixture().await;
    execute_sql(&f, "UPDATE memory_banks SET record_count=500000").await;
    let refusal = refused(&f, payload(&f, "k"), 409, "memory_capacity_exceeded").await;
    assert_eq!(
        refusal.details.unwrap()["limit_name"],
        json!("records_total")
    );
    execute_sql(
        &f,
        "UPDATE memory_banks SET record_count=1, state='archived'",
    )
    .await;
    refused(&f, payload(&f, "k"), 409, "source_not_active").await;
    execute_sql(&f, "UPDATE memory_banks SET state='active'").await;
    let absent = with(payload(&f, "k"), "bank_id", json!("bank_absent"));
    let before = db_state(&f).await;
    assert!(matches!(
        call(&f, absent).await,
        Err(CommandError::Engine(Error::NotFound))
    ));
    assert_eq!(db_state(&f).await, before);
}
