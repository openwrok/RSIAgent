//! Memory bank storage and its event sequence (plan2:D-36, plan2:D-84, plan2:AM-16,
//! plan2:RV-62, plan2:A1-10).
use evo_core::capacity::{CapacityLimits, MAX_MEMORY_RECORDS};
use evo_core::clock::Clock;
use evo_core::{Context, Error, Role};
use evo_storage::Store;
use evo_storage::memory::banks::{
    ArchiveBankRequest, ConfigureBankRequest, CountDelta, CreateBankRequest, CreateBankResponse,
    DataUse, DiffOp, InstanceKind,
};
use evo_storage::memory::error::MemoryError;
use evo_storage::sqlx::{self, Connection, Row, SqliteConnection};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const PERSISTENT: InstanceKind = InstanceKind::PersistentDev;

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
}

async fn fixture_with(limits: CapacityLimits) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open_with_seams(&path, Clock::injected(std::time::SystemTime::now), limits)
        .await
        .unwrap();
    Fixture {
        _dir: dir,
        path,
        store,
    }
}

async fn fixture() -> Fixture {
    fixture_with(CapacityLimits::default()).await
}

fn ctx(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

fn create_request(key: &str, label: &str, data_use: DataUse) -> CreateBankRequest {
    CreateBankRequest {
        request_key: key.into(),
        repo_id: "repo".into(),
        bank_label: label.into(),
        data_use,
    }
}

fn configure_request(
    key: &str,
    bank_id: &str,
    promotion: Option<bool>,
    extraction: Option<bool>,
) -> ConfigureBankRequest {
    ConfigureBankRequest {
        request_key: key.into(),
        bank_id: bank_id.into(),
        allow_host_scope_promotion: promotion,
        extraction_enabled: extraction,
    }
}

fn archive_request(key: &str, bank_id: &str) -> ArchiveBankRequest {
    ArchiveBankRequest {
        request_key: key.into(),
        bank_id: bank_id.into(),
    }
}

async fn try_create(
    f: &Fixture,
    who: &Context,
    kind: InstanceKind,
    request: &CreateBankRequest,
) -> Result<CreateBankResponse, MemoryError> {
    let mut session = f.store.session().await.unwrap();
    let out = session.create_memory_bank(who, kind, request).await;
    session.commit().await.unwrap();
    out
}

async fn new_bank(f: &Fixture, key: &str) -> String {
    let request = create_request(key, key, DataUse::Development);
    try_create(f, &ctx("n"), PERSISTENT, &request)
        .await
        .unwrap()
        .bank_id
}

async fn archive(f: &Fixture, key: &str, bank_id: &str) {
    let mut session = f.store.session().await.unwrap();
    session
        .archive_memory_bank(&ctx("n"), &archive_request(key, bank_id))
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn advance(
    f: &Fixture,
    bank_id: &str,
    op: DiffOp,
    n_events: u64,
    delta: (i64, i64, i64),
) -> Result<std::ops::RangeInclusive<u64>, MemoryError> {
    let mut session = f.store.session().await.unwrap();
    let delta = CountDelta {
        records: delta.0,
        active: delta.1,
        session_active: delta.2,
    };
    let out = session
        .advance_bank("n", bank_id, op, n_events, delta)
        .await;
    session.commit().await.unwrap();
    out
}

async fn raw(path: &Path) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

async fn execute(f: &Fixture, sql: &'static str) {
    let mut conn = raw(&f.path).await;
    sqlx::query(sql).execute(&mut conn).await.unwrap();
}

/// Every table's row count plus the full content of `memory_banks`.
async fn state(f: &Fixture) -> (Vec<(String, i64)>, Vec<String>) {
    let mut conn = raw(&f.path).await;
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .fetch_all(&mut conn)
            .await
            .unwrap();
    let mut counts = Vec::new();
    for table in tables {
        let sql = sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM \"{table}\""));
        let count: i64 = sqlx::query_scalar(sql).fetch_one(&mut conn).await.unwrap();
        counts.push((table, count));
    }
    let banks = sqlx::query(
        "SELECT json_array(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,
         current_seq,record_count,active_count,session_active_count,state,
         allow_host_scope_promotion,extraction_enabled,created_at_ms,updated_at_ms) AS b
         FROM memory_banks ORDER BY bank_id",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap()
    .iter()
    .map(|row| row.get::<String, _>("b"))
    .collect();
    (counts, banks)
}

async fn audit_rows(f: &Fixture, operation: &str) -> i64 {
    let mut conn = raw(&f.path).await;
    sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE json_extract(payload,'$.operation')=?")
        .bind(operation)
        .fetch_one(&mut conn)
        .await
        .unwrap()
}

fn refused(error: MemoryError, expected: &str) -> Option<Value> {
    match error {
        MemoryError::Refused(refusal) => {
            assert_eq!(refusal.code, expected);
            refusal.details
        }
        MemoryError::Store(error) => panic!("expected {expected}, got {error}"),
    }
}

fn over_capacity(error: MemoryError, name: &str, used: u64, limit: u64, delta: u64) {
    assert_eq!(
        refused(error, "memory_capacity_exceeded"),
        Some(json!({"limit_name": name, "used": used, "limit": limit, "delta": delta}))
    );
}

fn store_error(error: MemoryError) -> Error {
    match error {
        MemoryError::Store(error) => error,
        MemoryError::Refused(refusal) => panic!("unexpected refusal {}", refusal.code),
    }
}

#[tokio::test]
async fn create_stores_a_bank_replays_and_conflicts() {
    let f = fixture().await;
    let request = create_request("k1", "main", DataUse::Development);
    let first = try_create(&f, &ctx("n"), PERSISTENT, &request)
        .await
        .unwrap();
    assert!(!first.replayed);
    assert!(first.bank_id.starts_with("bank_") && first.bank_id.len() == 37);
    assert!(first.bank_epoch_id.starts_with("epoch_") && first.bank_epoch_id.len() == 38);
    let mut session = f.store.session().await.unwrap();
    let bank = session
        .memory_bank(&ctx("n"), &first.bank_id)
        .await
        .unwrap();
    assert_eq!(bank.repo_id, "repo");
    assert_eq!(bank.bank_label, "main");
    assert_eq!(bank.data_use, DataUse::Development);
    assert_eq!(bank.bank_epoch_id, first.bank_epoch_id);
    assert_eq!(
        (
            bank.current_seq,
            bank.record_count,
            bank.active_count,
            bank.session_active_count
        ),
        (0, 0, 0, 0)
    );
    assert!(!bank.archived && !bank.allow_host_scope_promotion && !bank.extraction_enabled);
    assert!(matches!(
        session.memory_bank(&ctx("other"), &first.bank_id).await,
        Err(Error::NotFound)
    ));
    drop(session);

    let before = state(&f).await;
    let again = try_create(&f, &ctx("n"), PERSISTENT, &request)
        .await
        .unwrap();
    assert_eq!(
        again,
        CreateBankResponse {
            replayed: true,
            ..first
        }
    );
    let other = create_request("k1", "second", DataUse::Development);
    let error = try_create(&f, &ctx("n"), PERSISTENT, &other)
        .await
        .unwrap_err();
    assert!(matches!(store_error(error), Error::Conflict(_)));
    assert_eq!(state(&f).await, before);
    assert_eq!(audit_rows(&f, "memory.bank.create").await, 1);
}

#[tokio::test]
async fn the_instance_kind_bounds_data_use() {
    let cases = [
        (PERSISTENT, DataUse::Development, true),
        (PERSISTENT, DataUse::Replay, true),
        (PERSISTENT, DataUse::EphemeralEval, false),
        (InstanceKind::EphemeralEval, DataUse::EphemeralEval, true),
        (InstanceKind::EphemeralEval, DataUse::Development, false),
        (InstanceKind::EphemeralEval, DataUse::Replay, false),
    ];
    for (kind, data_use, allowed) in cases {
        let f = fixture().await;
        let before = state(&f).await;
        let out = try_create(&f, &ctx("n"), kind, &create_request("k", "l", data_use)).await;
        if allowed {
            out.unwrap();
        } else {
            refused(out.unwrap_err(), "data_use_instance_mismatch");
            assert_eq!(state(&f).await, before);
        }
    }
}

#[tokio::test]
async fn banks_mismatching_looks_at_every_namespace() {
    let f = fixture().await;
    let mismatching = async |kind| {
        let mut session = f.store.session().await.unwrap();
        session.banks_mismatching(kind).await.unwrap()
    };
    assert!(!mismatching(PERSISTENT).await);
    assert!(!mismatching(InstanceKind::EphemeralEval).await);
    let request = create_request("k", "l", DataUse::Replay);
    try_create(&f, &ctx("elsewhere"), PERSISTENT, &request)
        .await
        .unwrap();
    assert!(!mismatching(PERSISTENT).await);
    assert!(mismatching(InstanceKind::EphemeralEval).await);
}

#[tokio::test]
async fn a_repo_label_names_one_bank_per_namespace() {
    let f = fixture().await;
    new_bank(&f, "main").await;
    let request = create_request("k2", "main", DataUse::Replay);
    let before = state(&f).await;
    let error = try_create(&f, &ctx("n"), PERSISTENT, &request)
        .await
        .unwrap_err();
    refused(error, "bank_exists");
    assert_eq!(state(&f).await, before);
    try_create(&f, &ctx("other"), PERSISTENT, &request)
        .await
        .unwrap();
    let mut other_repo = create_request("k3", "main", DataUse::Replay);
    other_repo.repo_id = "repo2".into();
    try_create(&f, &ctx("n"), PERSISTENT, &other_repo)
        .await
        .unwrap();
}

#[tokio::test]
async fn the_instance_holds_one_hundred_banks() {
    let f = fixture().await;
    execute(
        &f,
        "WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM i WHERE x<99)
         INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,
           state,created_at_ms,updated_at_ms)
         SELECT 'b'||x,'ns'||(x%3),'r','l'||x,'development','e'||x,
           CASE WHEN x%2=0 THEN 'archived' ELSE 'active' END,0,0 FROM i",
    )
    .await;
    new_bank(&f, "hundredth").await;
    let before = state(&f).await;
    let request = create_request("over", "over", DataUse::Development);
    let error = try_create(&f, &ctx("n"), PERSISTENT, &request)
        .await
        .unwrap_err();
    over_capacity(error, "bank_count", 100, 100, 1);
    assert_eq!(state(&f).await, before);
    // A name already taken is reported as taken even when the instance is full.
    let taken = create_request("over2", "hundredth", DataUse::Development);
    let error = try_create(&f, &ctx("n"), PERSISTENT, &taken)
        .await
        .unwrap_err();
    refused(error, "bank_exists");
}

#[tokio::test]
async fn malformed_requests_and_other_roles_write_nothing() {
    let f = fixture().await;
    let before = state(&f).await;
    let mut bad = Vec::new();
    for (key, repo, label) in [
        ("bad key", "r", "l"),
        ("k", "", "l"),
        ("k", "r", ""),
        ("k", "r\0", "l"),
        ("k", &"r".repeat(129), "l"),
        ("k", "r", &"l".repeat(129)),
    ] {
        bad.push(CreateBankRequest {
            request_key: key.into(),
            repo_id: repo.into(),
            bank_label: label.into(),
            data_use: DataUse::Development,
        });
    }
    for request in &bad {
        let error = try_create(&f, &ctx("n"), PERSISTENT, request)
            .await
            .unwrap_err();
        assert!(matches!(store_error(error), Error::Invalid(_)));
    }
    let agent = Context::new("n", "agent", Role::Agent).unwrap();
    let request = create_request("k", "l", DataUse::Development);
    let error = try_create(&f, &agent, PERSISTENT, &request)
        .await
        .unwrap_err();
    assert!(matches!(store_error(error), Error::Forbidden));
    let mut session = f.store.session().await.unwrap();
    for request in [
        configure_request("k", "", None, None),
        configure_request("bad key", "b", None, None),
    ] {
        let error = session
            .configure_memory_bank(&ctx("n"), &request)
            .await
            .unwrap_err();
        assert!(matches!(store_error(error), Error::Invalid(_)));
    }
    let error = session
        .archive_memory_bank(&ctx("n"), &archive_request("k", ""))
        .await
        .unwrap_err();
    assert!(matches!(store_error(error), Error::Invalid(_)));
    session.commit().await.unwrap();
    assert_eq!(state(&f).await, before);
    // 128 characters is the bound, however many bytes they take.
    let wide = create_request("wide", &"é".repeat(128), DataUse::Development);
    try_create(&f, &ctx("n"), PERSISTENT, &wide).await.unwrap();
}

#[tokio::test]
async fn only_an_admin_configures_or_archives_a_bank() {
    let f = fixture().await;
    let bank = new_bank(&f, "main").await;
    let before = state(&f).await;
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let who = Context::new("n", "other", role).unwrap();
        let mut session = f.store.session().await.unwrap();
        let request = configure_request("c", &bank, Some(true), Some(true));
        let error = session
            .configure_memory_bank(&who, &request)
            .await
            .unwrap_err();
        assert!(matches!(store_error(error), Error::Forbidden));
        let error = session
            .archive_memory_bank(&who, &archive_request("a", &bank))
            .await
            .unwrap_err();
        assert!(matches!(store_error(error), Error::Forbidden));
        session.commit().await.unwrap();
        assert_eq!(state(&f).await, before);
    }
}

#[tokio::test]
async fn configure_and_archive_never_move_the_update_time_backwards() {
    let f = fixture().await;
    let bank = new_bank(&f, "main").await;
    // A stored time ahead of the clock is what a clock that went back leaves.
    execute(
        &f,
        "UPDATE memory_banks SET updated_at_ms = 9000000000000000",
    )
    .await;
    let updated = async || {
        let mut session = f.store.session().await.unwrap();
        session
            .memory_bank(&ctx("n"), &bank)
            .await
            .unwrap()
            .updated_at_ms
    };
    let mut session = f.store.session().await.unwrap();
    let request = configure_request("c", &bank, Some(true), None);
    session
        .configure_memory_bank(&ctx("n"), &request)
        .await
        .unwrap();
    session.commit().await.unwrap();
    assert_eq!(updated().await, 9_000_000_000_000_000);
    archive(&f, "a", &bank).await;
    assert_eq!(updated().await, 9_000_000_000_000_000);
}

#[test]
fn requests_reject_unknown_fields_and_null_switches() {
    let create =
        json!({"request_key":"k","repo_id":"r","bank_label":"l","data_use":"ephemeral_eval"});
    serde_json::from_value::<CreateBankRequest>(create.clone()).unwrap();
    let mut extra = create;
    extra["extra"] = json!(1);
    assert!(serde_json::from_value::<CreateBankRequest>(extra).is_err());
    let configure = json!({"request_key":"k","bank_id":"b"});
    serde_json::from_value::<ConfigureBankRequest>(configure.clone()).unwrap();
    for (field, value) in [("extraction_enabled", Value::Null), ("x", json!(true))] {
        let mut bad = configure.clone();
        bad[field] = value;
        assert!(serde_json::from_value::<ConfigureBankRequest>(bad).is_err());
    }
    let bad = json!({"request_key":"k","bank_id":"b","x":1});
    assert!(serde_json::from_value::<ArchiveBankRequest>(bad).is_err());
}

#[tokio::test]
async fn configure_keeps_absent_switches_and_refuses_archived_or_unknown() {
    let f = fixture().await;
    let bank = new_bank(&f, "main").await;
    let admin = ctx("n");
    let run = async |who: &Context, request: &ConfigureBankRequest| {
        let mut session = f.store.session().await.unwrap();
        let out = session.configure_memory_bank(who, request).await;
        session.commit().await.unwrap();
        out
    };
    let first = configure_request("c1", &bank, Some(true), None);
    let out = run(&admin, &first).await.unwrap();
    assert!(out.allow_host_scope_promotion && !out.extraction_enabled && !out.replayed);
    let out = run(&admin, &configure_request("c2", &bank, None, Some(true)))
        .await
        .unwrap();
    assert!(out.allow_host_scope_promotion && out.extraction_enabled);
    let out = run(&admin, &configure_request("c3", &bank, None, None))
        .await
        .unwrap();
    assert!(out.allow_host_scope_promotion && out.extraction_enabled);
    assert_eq!(audit_rows(&f, "memory.bank.configure").await, 3);

    let before = state(&f).await;
    let replay = run(&admin, &first).await.unwrap();
    assert!(replay.replayed && replay.allow_host_scope_promotion && !replay.extraction_enabled);
    let changed = configure_request("c1", &bank, Some(false), None);
    let error = run(&admin, &changed).await.unwrap_err();
    assert!(matches!(store_error(error), Error::Conflict(_)));
    for (who, id) in [(&admin, "bank_missing"), (&ctx("other"), bank.as_str())] {
        let request = configure_request("c4", id, Some(false), None);
        let error = run(who, &request).await.unwrap_err();
        assert!(matches!(store_error(error), Error::NotFound));
    }
    assert_eq!(state(&f).await, before);

    archive(&f, "a1", &bank).await;
    let before = state(&f).await;
    let request = configure_request("c5", &bank, Some(false), None);
    refused(run(&admin, &request).await.unwrap_err(), "bank_archived");
    assert_eq!(state(&f).await, before);
    assert!(run(&admin, &first).await.unwrap().replayed);
}

#[tokio::test]
async fn archive_is_permanent_and_replays_survive_it() {
    let f = fixture().await;
    let request = create_request("k1", "main", DataUse::Development);
    let created = try_create(&f, &ctx("n"), PERSISTENT, &request)
        .await
        .unwrap();
    let bank = created.bank_id.clone();
    let run = async |who: &Context, key: &str, id: &str| {
        let mut session = f.store.session().await.unwrap();
        let out = session
            .archive_memory_bank(who, &archive_request(key, id))
            .await;
        session.commit().await.unwrap();
        out
    };
    let before = state(&f).await;
    for (who, id) in [(ctx("n"), "bank_missing"), (ctx("other"), bank.as_str())] {
        let error = run(&who, "a0", id).await.unwrap_err();
        assert!(matches!(store_error(error), Error::NotFound));
    }
    assert_eq!(state(&f).await, before);

    let out = run(&ctx("n"), "a1", &bank).await.unwrap();
    assert!(!out.replayed);
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        json!({"bank_id": bank, "state": "archived", "replayed": false})
    );
    let archived = state(&f).await;
    assert!(run(&ctx("n"), "a1", &bank).await.unwrap().replayed);
    assert_eq!(state(&f).await, archived);
    assert!(!run(&ctx("n"), "a2", &bank).await.unwrap().replayed);
    assert_eq!(state(&f).await.1, archived.1);
    assert_eq!(audit_rows(&f, "memory.bank.archive").await, 2);

    let again = try_create(&f, &ctx("n"), PERSISTENT, &request)
        .await
        .unwrap();
    assert_eq!(
        again,
        CreateBankResponse {
            replayed: true,
            ..created
        }
    );
    let mut session = f.store.session().await.unwrap();
    assert!(
        session
            .memory_bank(&ctx("n"), &bank)
            .await
            .unwrap()
            .archived
    );
}

#[tokio::test]
async fn advance_hands_out_contiguous_sequence_numbers() {
    let f = fixture().await;
    let bank = new_bank(&f, "main").await;
    assert_eq!(
        advance(&f, &bank, DiffOp::Add, 3, (3, 3, 1)).await.unwrap(),
        1..=3
    );
    assert_eq!(
        advance(&f, &bank, DiffOp::Update, 1, (1, 0, 0))
            .await
            .unwrap(),
        4..=4
    );
    assert_eq!(
        advance(&f, &bank, DiffOp::Promote, 1, (1, 1, 0))
            .await
            .unwrap(),
        5..=5
    );
    assert_eq!(
        advance(&f, &bank, DiffOp::Correct, 1, (1, 0, 0))
            .await
            .unwrap(),
        6..=6
    );
    assert_eq!(
        advance(&f, &bank, DiffOp::Archive, 2, (0, -2, -1))
            .await
            .unwrap(),
        7..=8
    );
    archive(&f, "a1", &bank).await;
    let before = state(&f).await;
    for op in [
        DiffOp::Add,
        DiffOp::Update,
        DiffOp::Promote,
        DiffOp::Archive,
        DiffOp::Correct,
    ] {
        let error = advance(&f, &bank, op, 1, (0, 0, 0)).await.unwrap_err();
        refused(error, "bank_archived");
    }
    for (id, n) in [("bank_missing", 1), (bank.as_str(), 0)] {
        let error = advance(&f, id, DiffOp::Cleanup, n, (0, 0, 0))
            .await
            .unwrap_err();
        store_error(error);
    }
    let mut session = f.store.session().await.unwrap();
    let error = session
        .advance_bank("other", &bank, DiffOp::Cleanup, 1, CountDelta::default())
        .await
        .unwrap_err();
    assert!(matches!(store_error(error), Error::NotFound));
    session.commit().await.unwrap();
    assert_eq!(state(&f).await, before);

    assert_eq!(
        advance(&f, &bank, DiffOp::Revoke, 2, (0, -1, 0))
            .await
            .unwrap(),
        9..=10
    );
    assert_eq!(
        advance(&f, &bank, DiffOp::Cleanup, 1, (-1, 0, 0))
            .await
            .unwrap(),
        11..=11
    );
    let mut session = f.store.session().await.unwrap();
    let row = session.memory_bank(&ctx("n"), &bank).await.unwrap();
    assert_eq!(
        (
            row.current_seq,
            row.record_count,
            row.active_count,
            row.session_active_count
        ),
        (11, 5, 1, 0)
    );
}

#[tokio::test]
async fn an_archived_bank_never_grows() {
    let f = fixture().await;
    let bank = new_bank(&f, "main").await;
    advance(&f, &bank, DiffOp::Add, 1, (5, 3, 1)).await.unwrap();
    archive(&f, "a1", &bank).await;
    let before = state(&f).await;
    for op in [DiffOp::Cleanup, DiffOp::Revoke] {
        for delta in [(1, 0, 0), (0, 1, 0), (0, 0, 1)] {
            let error = advance(&f, &bank, op, 1, delta).await.unwrap_err();
            refused(error, "bank_archived");
            assert_eq!(state(&f).await, before);
        }
    }
}

#[tokio::test]
async fn the_event_sequence_never_overflows() {
    let f = fixture().await;
    let bank = new_bank(&f, "main").await;
    advance(&f, &bank, DiffOp::Add, 1, (0, 0, 0)).await.unwrap();
    let before = state(&f).await;
    for op in [DiffOp::Cleanup, DiffOp::Archive, DiffOp::Revoke] {
        let error = advance(&f, &bank, op, i64::MAX as u64, (0, 0, 0))
            .await
            .unwrap_err();
        assert!(matches!(store_error(error), Error::Invalid(_)));
        assert_eq!(state(&f).await, before);
    }
    let fits = i64::MAX as u64 - 1;
    assert_eq!(
        advance(&f, &bank, DiffOp::Cleanup, fits, (0, 0, 0))
            .await
            .unwrap(),
        2..=i64::MAX as u64
    );
    let before = state(&f).await;
    let error = advance(&f, &bank, DiffOp::Cleanup, 1, (0, 0, 0))
        .await
        .unwrap_err();
    assert!(matches!(store_error(error), Error::Invalid(_)));
    assert_eq!(state(&f).await, before);
}

#[tokio::test]
async fn the_largest_counter_deltas_are_over_capacity() {
    let f = fixture().await;
    let bank = new_bank(&f, "main").await;
    advance(&f, &bank, DiffOp::Add, 1, (1, 1, 1)).await.unwrap();
    let before = state(&f).await;
    let max = i64::MAX;
    for (delta, name, used, limit) in [
        ((max, 0, 0), "records_total", 1, MAX_MEMORY_RECORDS),
        ((0, max, 0), "active_records_shared", 0, 2_000),
        ((0, max, max), "active_records_session", 1, 1_000),
    ] {
        let error = advance(&f, &bank, DiffOp::Add, 1, delta).await.unwrap_err();
        over_capacity(error, name, used, limit, max as u64);
        assert_eq!(state(&f).await, before);
    }
}

#[tokio::test]
async fn advance_never_moves_the_update_time_backwards() {
    let f = fixture().await;
    let bank = new_bank(&f, "main").await;
    let updated = async || {
        let mut session = f.store.session().await.unwrap();
        session
            .memory_bank(&ctx("n"), &bank)
            .await
            .unwrap()
            .updated_at_ms
    };
    execute(
        &f,
        "UPDATE memory_banks SET updated_at_ms = 1, created_at_ms = 1",
    )
    .await;
    advance(&f, &bank, DiffOp::Add, 1, (0, 0, 0)).await.unwrap();
    assert!(updated().await > 1);
    execute(
        &f,
        "UPDATE memory_banks SET updated_at_ms = 9000000000000000",
    )
    .await;
    advance(&f, &bank, DiffOp::Add, 1, (0, 0, 0)).await.unwrap();
    assert_eq!(updated().await, 9_000_000_000_000_000);
}

#[tokio::test]
async fn active_limits_are_separate_and_only_stop_growth() {
    let f = fixture_with(CapacityLimits {
        active_shared_records: 2,
        active_session_records: 1,
        ..CapacityLimits::default()
    })
    .await;
    let bank = new_bank(&f, "main").await;
    // The session layer fills; shared records are still admitted.
    advance(&f, &bank, DiffOp::Add, 1, (1, 1, 1)).await.unwrap();
    let before = state(&f).await;
    let error = advance(&f, &bank, DiffOp::Add, 1, (1, 1, 1))
        .await
        .unwrap_err();
    over_capacity(error, "active_records_session", 1, 1, 1);
    assert_eq!(state(&f).await, before);
    advance(&f, &bank, DiffOp::Add, 2, (2, 2, 0)).await.unwrap();
    let before = state(&f).await;
    let error = advance(&f, &bank, DiffOp::Add, 1, (1, 1, 0))
        .await
        .unwrap_err();
    over_capacity(error, "active_records_shared", 2, 2, 1);
    assert_eq!(state(&f).await, before);
    // A new version replaces its predecessor and leaving is always possible.
    advance(&f, &bank, DiffOp::Update, 1, (1, 0, 0))
        .await
        .unwrap();
    advance(&f, &bank, DiffOp::Archive, 1, (0, -1, -1))
        .await
        .unwrap();
    // Shared full does not stop the session layer.
    advance(&f, &bank, DiffOp::Add, 1, (1, 1, 1)).await.unwrap();
}

#[tokio::test]
async fn the_record_total_only_stops_growth() {
    let f = fixture().await;
    let bank = new_bank(&f, "main").await;
    execute(&f, "UPDATE memory_banks SET record_count = 499999").await;
    advance(&f, &bank, DiffOp::Add, 1, (1, 1, 0)).await.unwrap();
    let before = state(&f).await;
    let error = advance(&f, &bank, DiffOp::Update, 1, (1, 0, 0))
        .await
        .unwrap_err();
    over_capacity(
        error,
        "records_total",
        MAX_MEMORY_RECORDS,
        MAX_MEMORY_RECORDS,
        1,
    );
    assert_eq!(state(&f).await, before);
    advance(&f, &bank, DiffOp::Archive, 1, (0, -1, 0))
        .await
        .unwrap();
}

#[tokio::test]
async fn the_event_limit_spares_maintenance() {
    let f = fixture_with(CapacityLimits {
        diff_events: 3,
        ..CapacityLimits::default()
    })
    .await;
    let bank = new_bank(&f, "main").await;
    advance(&f, &bank, DiffOp::Add, 2, (0, 0, 0)).await.unwrap();
    let before = state(&f).await;
    let error = advance(&f, &bank, DiffOp::Add, 2, (0, 0, 0))
        .await
        .unwrap_err();
    over_capacity(error, "diff_events", 2, 3, 2);
    assert_eq!(state(&f).await, before);
    advance(&f, &bank, DiffOp::Add, 1, (0, 0, 0)).await.unwrap();
    for op in [
        DiffOp::Add,
        DiffOp::Update,
        DiffOp::Promote,
        DiffOp::Correct,
    ] {
        let error = advance(&f, &bank, op, 1, (0, 0, 0)).await.unwrap_err();
        over_capacity(error, "diff_events", 3, 3, 1);
    }
    for (op, seq) in [
        (DiffOp::Cleanup, 4),
        (DiffOp::Archive, 5),
        (DiffOp::Revoke, 6),
    ] {
        assert_eq!(
            advance(&f, &bank, op, 1, (0, 0, 0)).await.unwrap(),
            seq..=seq
        );
    }
}

/// The write lock must not be held while memory tables are counted.
/// `memory_banks` is exempt: the instance holds at most 100 banks.
#[test]
fn bank_storage_counts_no_memory_table_but_banks() {
    let source = include_str!("../src/memory/banks.rs").to_uppercase();
    for (at, _) in source.match_indices("COUNT(") {
        let query = source[at..].split('"').next().unwrap();
        for part in query.split("FROM ").skip(1) {
            let table = part
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap();
            assert!(!table.starts_with("MEMORY_") || table == "MEMORY_BANKS");
        }
    }
}
