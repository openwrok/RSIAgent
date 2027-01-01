//! Synchronous memory bank administration commands (`memory.bank.create`,
//! `memory.bank.configure`, `memory.bank.archive`; plan2:AM-16, plan2:D-36,
//! plan2:D-84, plan2:D-121, plan2:A1-14).
use evo_core::{Context, Error, Role};
use evo_engine::dispatch::{
    CommandConfig, CommandError, CommandRefusal, InstanceKind, ManagementDispatcher,
    ManagementOutcome, command_refusal,
};
use evo_storage::Store;
use evo_storage::sqlx::{self, Connection, Row, SqliteConnection};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    other_admin: Context,
    dispatcher: ManagementDispatcher,
}

async fn fixture_with(instance_kind: InstanceKind) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("memory-admin.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("ns-a", "admin", Role::Admin).unwrap();
    let other_admin = Context::new("ns-b", "admin", Role::Admin).unwrap();
    let evaluator = Context::new("ns-a", "evaluator", Role::Evaluator).unwrap();
    let dispatcher = ManagementDispatcher::new(
        store.clone(),
        vec![admin.clone(), other_admin.clone(), evaluator],
    )
    .unwrap()
    .with_command_config(CommandConfig {
        single_identity: true,
        instance_kind,
    });
    Fixture {
        _dir: dir,
        path,
        store,
        admin,
        other_admin,
        dispatcher,
    }
}

async fn fixture() -> Fixture {
    fixture_with(InstanceKind::PersistentDev).await
}

fn command_value(outcome: ManagementOutcome) -> Value {
    match outcome {
        ManagementOutcome::Command(value) => value,
        ManagementOutcome::Job(_) => panic!("memory.bank command must not create a job"),
    }
}

fn keys_of(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .expect("response must be a JSON object")
        .keys()
        .map(String::as_str)
        .collect()
}

async fn raw(path: &Path) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

async fn execute_sql(f: &Fixture, sql: &'static str) {
    let mut conn = raw(&f.path).await;
    sqlx::query(sql).execute(&mut conn).await.unwrap();
}

/// Every table row count plus the full content of `memory_banks` and `audit`.
async fn db_state(f: &Fixture) -> (Vec<(String, i64)>, Vec<String>, Vec<String>) {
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
         allow_host_scope_promotion,extraction_enabled,created_at_ms,updated_at_ms) AS row
         FROM memory_banks ORDER BY bank_id",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap()
    .iter()
    .map(|row| row.get::<String, _>("row"))
    .collect();
    let audits = sqlx::query("SELECT payload FROM audit ORDER BY seq")
        .fetch_all(&mut conn)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<String, _>("payload"))
        .collect();
    (counts, banks, audits)
}

async fn audit_rows(f: &Fixture, operation: &str) -> i64 {
    let mut conn = raw(&f.path).await;
    sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE json_extract(payload,'$.operation')=?")
        .bind(operation)
        .fetch_one(&mut conn)
        .await
        .unwrap()
}

async fn object_count(f: &Fixture, ctx: &Context, kind: &str) -> usize {
    let mut session = f.store.session().await.unwrap();
    let rows = session.object_rows_page(ctx, kind, None).await.unwrap();
    session.commit().await.unwrap();
    rows.len()
}

fn expect_refusal(
    operation: &str,
    error: CommandError,
    expected_status: u16,
    expected_code: &str,
) -> CommandRefusal {
    let refusal = command_refusal(operation, error).unwrap_or_else(|other| {
        panic!("expected registered refusal {expected_code}, got {other:?}")
    });
    assert_eq!(
        refusal.status, expected_status,
        "{operation} {expected_code}"
    );
    assert_eq!(refusal.code, expected_code, "{operation}");
    refusal
}

async fn create_bank(f: &Fixture, key: &str, label: &str, data_use: &str) -> Value {
    let outcome = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.bank.create",
            json!({
                "request_key": key,
                "repo_id": "repo-1",
                "bank_label": label,
                "data_use": data_use,
            }),
        )
        .await
        .unwrap();
    command_value(outcome)
}

#[tokio::test]
async fn memory_bank_create_applies_and_audits_once() {
    let f = fixture().await;
    let payload = json!({
        "request_key": "create-1",
        "repo_id": "repo-1",
        "bank_label": "main",
        "data_use": "development",
    });
    let first = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.create", payload.clone())
            .await
            .unwrap(),
    );
    assert_eq!(
        keys_of(&first),
        BTreeSet::from(["bank_id", "bank_epoch_id", "replayed"])
    );
    assert_eq!(first["replayed"], json!(false));
    let bank_id = first["bank_id"].as_str().unwrap();
    let epoch_id = first["bank_epoch_id"].as_str().unwrap();
    assert!(bank_id.starts_with("bank_") && bank_id.len() == 37);
    assert!(epoch_id.starts_with("epoch_") && epoch_id.len() == 38);
    assert_eq!(audit_rows(&f, "memory.bank.create").await, 1);
    assert_eq!(object_count(&f, &f.admin, "job").await, 0);
    assert_eq!(
        object_count(&f, &f.admin, "management_private_input").await,
        0
    );

    let mut session = f.store.session().await.unwrap();
    let bank = session.memory_bank(&f.admin, bank_id).await.unwrap();
    assert_eq!(bank.repo_id, "repo-1");
    assert_eq!(bank.bank_label, "main");
    assert_eq!(bank.bank_epoch_id, epoch_id);
    assert!(!bank.archived && !bank.allow_host_scope_promotion && !bank.extraction_enabled);
    drop(session);

    // Same-key replay returns the original response with replayed=true and zero extra writes.
    let before_replay = db_state(&f).await;
    let replay = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.create", payload)
            .await
            .unwrap(),
    );
    assert_eq!(
        replay,
        json!({
            "bank_id": bank_id,
            "bank_epoch_id": epoch_id,
            "replayed": true,
        })
    );
    assert_eq!(db_state(&f).await, before_replay);
    assert_eq!(audit_rows(&f, "memory.bank.create").await, 1);

    // PersistentDev also accepts replay data_use.
    let replay_bank = create_bank(&f, "create-2", "replay-label", "replay").await;
    assert_eq!(replay_bank["replayed"], json!(false));
    assert_eq!(audit_rows(&f, "memory.bank.create").await, 2);

    // EphemeralEval accepts ephemeral_eval data_use and audits once.
    let eval_f = fixture_with(InstanceKind::EphemeralEval).await;
    let eval_bank = create_bank(&eval_f, "eval-1", "eval-label", "ephemeral_eval").await;
    assert_eq!(eval_bank["replayed"], json!(false));
    assert_eq!(audit_rows(&eval_f, "memory.bank.create").await, 1);
}

#[tokio::test]
async fn memory_bank_create_refuses_with_zero_writes() {
    let f = fixture().await;
    let valid = json!({
        "request_key": "create-valid",
        "repo_id": "repo-1",
        "bank_label": "main",
        "data_use": "development",
    });

    // Wrong roles and untrusted namespaces are refused with Forbidden and zero writes.
    let before = db_state(&f).await;
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let actor = if role == Role::Evaluator {
            "evaluator"
        } else {
            "other"
        };
        let caller = Context::new("ns-a", actor, role).unwrap();
        let err = f
            .dispatcher
            .execute(&caller, "memory.bank.create", valid.clone())
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Engine(Error::Forbidden)));
    }
    let stranger = Context::new("stranger", "admin", Role::Admin).unwrap();
    let err = f
        .dispatcher
        .execute(&stranger, "memory.bank.create", valid.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, CommandError::Engine(Error::Forbidden)));
    assert_eq!(db_state(&f).await, before);

    // Invalid payloads fail strictly BEFORE acquiring the write session.
    let held_session = f.store.session().await.unwrap();
    for bad in [
        Value::Null,
        json!({}),
        json!({"request_key": "k", "repo_id": "r", "bank_label": "l", "data_use": "development", "extra": 1}),
        json!({"request_key": "bad key", "repo_id": "r", "bank_label": "l", "data_use": "development"}),
        json!({"request_key": "k\n", "repo_id": "r", "bank_label": "l", "data_use": "development"}),
        json!({"request_key": "k", "repo_id": "", "bank_label": "l", "data_use": "development"}),
        json!({"request_key": "k", "repo_id": "r", "bank_label": "", "data_use": "development"}),
        json!({"request_key": "k", "repo_id": "r\0", "bank_label": "l", "data_use": "development"}),
        json!({"request_key": "k", "repo_id": "r".repeat(129), "bank_label": "l", "data_use": "development"}),
        json!({"request_key": "k", "repo_id": "r", "bank_label": "l".repeat(129), "data_use": "development"}),
        json!({"request_key": "k", "repo_id": "r", "bank_label": "l", "data_use": "unknown"}),
    ] {
        let err = tokio::time::timeout(
            Duration::from_millis(250),
            f.dispatcher
                .execute(&f.admin, "memory.bank.create", bad.clone()),
        )
        .await
        .expect("invalid_input must not block on the held write session")
        .unwrap_err();
        let refusal = expect_refusal("memory.bank.create", err, 400, "invalid_input");
        assert_eq!(refusal.details, None);
    }

    // Write-phase deadline (1,000 ms) refuses with 503 write_deadline_exceeded and zero writes.
    let err = tokio::time::timeout(
        Duration::from_millis(2_000),
        f.dispatcher
            .execute(&f.admin, "memory.bank.create", valid.clone()),
    )
    .await
    .expect("write deadline must fire within 2 seconds")
    .unwrap_err();
    let refusal = expect_refusal("memory.bank.create", err, 503, "write_deadline_exceeded");
    assert_eq!(refusal.details, None);
    drop(held_session);
    assert_eq!(db_state(&f).await, before);

    // data_use_instance_mismatch on PersistentDev rejecting ephemeral_eval.
    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.bank.create",
            json!({
                "request_key": "mismatch-1",
                "repo_id": "repo-1",
                "bank_label": "eval",
                "data_use": "ephemeral_eval",
            }),
        )
        .await
        .unwrap_err();
    let refusal = expect_refusal("memory.bank.create", err, 409, "data_use_instance_mismatch");
    assert_eq!(refusal.details, None);
    assert_eq!(db_state(&f).await, before);

    // data_use_instance_mismatch on EphemeralEval rejecting development and replay.
    let eval_f = fixture_with(InstanceKind::EphemeralEval).await;
    let eval_before = db_state(&eval_f).await;
    for data_use in ["development", "replay"] {
        let err = eval_f
            .dispatcher
            .execute(
                &eval_f.admin,
                "memory.bank.create",
                json!({
                    "request_key": format!("eval-mismatch-{data_use}"),
                    "repo_id": "repo-1",
                    "bank_label": "main",
                    "data_use": data_use,
                }),
            )
            .await
            .unwrap_err();
        expect_refusal("memory.bank.create", err, 409, "data_use_instance_mismatch");
    }
    assert_eq!(db_state(&eval_f).await, eval_before);

    // Create one bank, then test bank_exists and same-key different-payload conflict.
    let created = create_bank(&f, "create-valid", "main", "development").await;
    assert_eq!(created["replayed"], json!(false));
    let after_one = db_state(&f).await;

    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.bank.create",
            json!({
                "request_key": "create-dup",
                "repo_id": "repo-1",
                "bank_label": "main",
                "data_use": "replay",
            }),
        )
        .await
        .unwrap_err();
    let refusal = expect_refusal("memory.bank.create", err, 409, "bank_exists");
    assert_eq!(refusal.details, None);
    assert_eq!(db_state(&f).await, after_one);

    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.bank.create",
            json!({
                "request_key": "create-valid",
                "repo_id": "repo-1",
                "bank_label": "different",
                "data_use": "development",
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        command_refusal("memory.bank.create", err),
        Err(Error::Conflict(_))
    ));
    assert_eq!(db_state(&f).await, after_one);

    // Fill to 100 banks (across namespaces, including archived) -> 101st refused with details.
    execute_sql(
        &f,
        "WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM i WHERE x<99)
         INSERT INTO memory_banks(bank_id,namespace,repo_id,bank_label,data_use,bank_epoch_id,
           state,created_at_ms,updated_at_ms)
         SELECT 'b'||x,'ns'||(x%3),'r','l'||x,'development','e'||x,
           CASE WHEN x%2=0 THEN 'archived' ELSE 'active' END,0,0 FROM i",
    )
    .await;
    let at_cap = db_state(&f).await;
    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.bank.create",
            json!({
                "request_key": "over-cap",
                "repo_id": "repo-over",
                "bank_label": "over",
                "data_use": "development",
            }),
        )
        .await
        .unwrap_err();
    let refusal = expect_refusal("memory.bank.create", err, 409, "memory_capacity_exceeded");
    assert_eq!(
        refusal.details.map(Value::Object),
        Some(json!({
            "limit_name": "bank_count",
            "used": 100,
            "limit": 100,
            "delta": 1,
        }))
    );
    assert_eq!(db_state(&f).await, at_cap);

    // Replay of an earlier key still succeeds at capacity with zero writes.
    let replay = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.create", valid)
            .await
            .unwrap(),
    );
    assert_eq!(replay["replayed"], json!(true));
    assert_eq!(replay["bank_id"], created["bank_id"]);
    assert_eq!(db_state(&f).await, at_cap);
}

#[tokio::test]
async fn memory_bank_configure_applies_and_audits_once() {
    let f = fixture().await;
    let bank_id = create_bank(&f, "b1", "main", "development").await["bank_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let first_payload = json!({
        "request_key": "cfg-1",
        "bank_id": bank_id,
        "allow_host_scope_promotion": true,
    });
    let first = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.configure", first_payload.clone())
            .await
            .unwrap(),
    );
    assert_eq!(
        keys_of(&first),
        BTreeSet::from([
            "bank_id",
            "allow_host_scope_promotion",
            "extraction_enabled",
            "replayed"
        ])
    );
    assert_eq!(
        first,
        json!({
            "bank_id": bank_id,
            "allow_host_scope_promotion": true,
            "extraction_enabled": false,
            "replayed": false,
        })
    );
    assert_eq!(audit_rows(&f, "memory.bank.configure").await, 1);
    assert_eq!(object_count(&f, &f.admin, "job").await, 0);

    let second = command_value(
        f.dispatcher
            .execute(
                &f.admin,
                "memory.bank.configure",
                json!({
                    "request_key": "cfg-2",
                    "bank_id": bank_id,
                    "extraction_enabled": true,
                }),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        second,
        json!({
            "bank_id": bank_id,
            "allow_host_scope_promotion": true,
            "extraction_enabled": true,
            "replayed": false,
        })
    );
    assert_eq!(audit_rows(&f, "memory.bank.configure").await, 2);

    // Omitting both switches keeps current values and audits once.
    let noop = command_value(
        f.dispatcher
            .execute(
                &f.admin,
                "memory.bank.configure",
                json!({"request_key": "cfg-3", "bank_id": bank_id}),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        noop,
        json!({
            "bank_id": bank_id,
            "allow_host_scope_promotion": true,
            "extraction_enabled": true,
            "replayed": false,
        })
    );
    assert_eq!(audit_rows(&f, "memory.bank.configure").await, 3);

    // Replay returns the first cached snapshot with replayed=true and zero extra writes.
    let before_replay = db_state(&f).await;
    let replay = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.configure", first_payload)
            .await
            .unwrap(),
    );
    assert_eq!(
        replay,
        json!({
            "bank_id": bank_id,
            "allow_host_scope_promotion": true,
            "extraction_enabled": false,
            "replayed": true,
        })
    );
    assert_eq!(db_state(&f).await, before_replay);
    assert_eq!(audit_rows(&f, "memory.bank.configure").await, 3);
}

#[tokio::test]
async fn memory_bank_configure_refuses_with_zero_writes() {
    let f = fixture().await;
    let bank_id = create_bank(&f, "b1", "main", "development").await["bank_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let cfg1 = json!({
        "request_key": "cfg-1",
        "bank_id": bank_id,
        "allow_host_scope_promotion": true,
    });
    f.dispatcher
        .execute(&f.admin, "memory.bank.configure", cfg1.clone())
        .await
        .unwrap();
    let before = db_state(&f).await;

    // Wrong roles refused with zero writes.
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let actor = if role == Role::Evaluator {
            "evaluator"
        } else {
            "other"
        };
        let caller = Context::new("ns-a", actor, role).unwrap();
        let err = f
            .dispatcher
            .execute(&caller, "memory.bank.configure", cfg1.clone())
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Engine(Error::Forbidden)));
    }

    // Invalid payloads refused strictly before acquiring the write session.
    let held_session = f.store.session().await.unwrap();
    for bad in [
        Value::Null,
        json!({}),
        json!({"request_key": "cfg-bad", "bank_id": bank_id, "allow_host_scope_promotion": null}),
        json!({"request_key": "cfg-bad", "bank_id": bank_id, "extraction_enabled": null}),
        json!({"request_key": "cfg-bad", "bank_id": bank_id, "extra": true}),
        json!({"request_key": "bad key", "bank_id": bank_id}),
        json!({"request_key": "cfg-bad", "bank_id": ""}),
        json!({"request_key": "cfg-bad", "bank_id": "b\0"}),
        json!({"request_key": "cfg-bad", "bank_id": "b".repeat(129)}),
    ] {
        let err = tokio::time::timeout(
            Duration::from_millis(250),
            f.dispatcher.execute(&f.admin, "memory.bank.configure", bad),
        )
        .await
        .expect("invalid_input must not block on the held write session")
        .unwrap_err();
        expect_refusal("memory.bank.configure", err, 400, "invalid_input");
    }

    // Write-phase deadline refuses with 503 write_deadline_exceeded and zero writes.
    let err = tokio::time::timeout(
        Duration::from_millis(2_000),
        f.dispatcher.execute(
            &f.admin,
            "memory.bank.configure",
            json!({"request_key": "cfg-timeout", "bank_id": bank_id, "extraction_enabled": true}),
        ),
    )
    .await
    .expect("write deadline must fire within 2 seconds")
    .unwrap_err();
    expect_refusal("memory.bank.configure", err, 503, "write_deadline_exceeded");
    drop(held_session);
    assert_eq!(db_state(&f).await, before);

    // Same key with different payload -> Conflict, zero writes.
    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.bank.configure",
            json!({
                "request_key": "cfg-1",
                "bank_id": bank_id,
                "allow_host_scope_promotion": false,
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        command_refusal("memory.bank.configure", err),
        Err(Error::Conflict(_))
    ));

    // Missing bank and cross-namespace bank -> NotFound, zero writes.
    for (who, id) in [
        (&f.admin, "bank_missing"),
        (&f.other_admin, bank_id.as_str()),
    ] {
        let err = f
            .dispatcher
            .execute(
                who,
                "memory.bank.configure",
                json!({"request_key": "cfg-nf", "bank_id": id, "extraction_enabled": true}),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            command_refusal("memory.bank.configure", err),
            Err(Error::NotFound)
        ));
    }
    assert_eq!(db_state(&f).await, before);

    // Archived bank refuses new configure with 409 bank_archived, while prior replay still works.
    f.dispatcher
        .execute(
            &f.admin,
            "memory.bank.archive",
            json!({"request_key": "arch-1", "bank_id": bank_id}),
        )
        .await
        .unwrap();
    let after_archive = db_state(&f).await;
    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.bank.configure",
            json!({"request_key": "cfg-after-arch", "bank_id": bank_id, "extraction_enabled": false}),
        )
        .await
        .unwrap_err();
    let refusal = expect_refusal("memory.bank.configure", err, 409, "bank_archived");
    assert_eq!(refusal.details, None);
    assert_eq!(db_state(&f).await, after_archive);

    let replay = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.configure", cfg1)
            .await
            .unwrap(),
    );
    assert_eq!(replay["replayed"], json!(true));
    assert_eq!(db_state(&f).await, after_archive);
}

#[tokio::test]
async fn memory_bank_archive_applies_and_audits_once() {
    let f = fixture().await;
    let create_payload = json!({
        "request_key": "b1",
        "repo_id": "repo-1",
        "bank_label": "main",
        "data_use": "development",
    });
    let created = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.create", create_payload.clone())
            .await
            .unwrap(),
    );
    let bank_id = created["bank_id"].as_str().unwrap().to_owned();

    let arch_payload = json!({"request_key": "arch-1", "bank_id": bank_id});
    let first = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.archive", arch_payload.clone())
            .await
            .unwrap(),
    );
    assert_eq!(
        keys_of(&first),
        BTreeSet::from(["bank_id", "state", "replayed"])
    );
    assert_eq!(
        first,
        json!({"bank_id": bank_id, "state": "archived", "replayed": false})
    );
    assert_eq!(audit_rows(&f, "memory.bank.archive").await, 1);
    assert_eq!(object_count(&f, &f.admin, "job").await, 0);

    // Replay returns replayed=true and writes nothing.
    let archived_state = db_state(&f).await;
    let replay = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.archive", arch_payload)
            .await
            .unwrap(),
    );
    assert_eq!(
        replay,
        json!({"bank_id": bank_id, "state": "archived", "replayed": true})
    );
    assert_eq!(db_state(&f).await, archived_state);
    assert_eq!(audit_rows(&f, "memory.bank.archive").await, 1);

    // Archiving an already-archived bank under a new request key succeeds, leaves the bank row intact, and audits once.
    let second = command_value(
        f.dispatcher
            .execute(
                &f.admin,
                "memory.bank.archive",
                json!({"request_key": "arch-2", "bank_id": bank_id}),
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        second,
        json!({"bank_id": bank_id, "state": "archived", "replayed": false})
    );
    assert_eq!(db_state(&f).await.1, archived_state.1);
    assert_eq!(audit_rows(&f, "memory.bank.archive").await, 2);

    // Prior create replay survives archiving and bank remains permanently archived.
    let create_replay = command_value(
        f.dispatcher
            .execute(&f.admin, "memory.bank.create", create_payload)
            .await
            .unwrap(),
    );
    assert_eq!(create_replay["replayed"], json!(true));
    let mut session = f.store.session().await.unwrap();
    assert!(
        session
            .memory_bank(&f.admin, &bank_id)
            .await
            .unwrap()
            .archived
    );
}

#[tokio::test]
async fn memory_bank_archive_refuses_with_zero_writes() {
    let f = fixture().await;
    let bank_id = create_bank(&f, "b1", "main", "development").await["bank_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = db_state(&f).await;

    // Wrong roles refused with zero writes.
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let actor = if role == Role::Evaluator {
            "evaluator"
        } else {
            "other"
        };
        let caller = Context::new("ns-a", actor, role).unwrap();
        let err = f
            .dispatcher
            .execute(
                &caller,
                "memory.bank.archive",
                json!({"request_key": "arch-role", "bank_id": bank_id}),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Engine(Error::Forbidden)));
    }

    // Invalid payloads fail strictly before acquiring the write session.
    let held_session = f.store.session().await.unwrap();
    for bad in [
        Value::Null,
        json!({}),
        json!({"request_key": "arch-bad", "bank_id": bank_id, "extra": 1}),
        json!({"request_key": "bad key", "bank_id": bank_id}),
        json!({"request_key": "arch-bad", "bank_id": ""}),
        json!({"request_key": "arch-bad", "bank_id": "b\0"}),
        json!({"request_key": "arch-bad", "bank_id": "b".repeat(129)}),
    ] {
        let err = tokio::time::timeout(
            Duration::from_millis(250),
            f.dispatcher.execute(&f.admin, "memory.bank.archive", bad),
        )
        .await
        .expect("invalid_input must not block on the held write session")
        .unwrap_err();
        expect_refusal("memory.bank.archive", err, 400, "invalid_input");
    }

    // Write-phase deadline refuses with 503 write_deadline_exceeded and zero writes.
    let err = tokio::time::timeout(
        Duration::from_millis(2_000),
        f.dispatcher.execute(
            &f.admin,
            "memory.bank.archive",
            json!({"request_key": "arch-timeout", "bank_id": bank_id}),
        ),
    )
    .await
    .expect("write deadline must fire within 2 seconds")
    .unwrap_err();
    expect_refusal("memory.bank.archive", err, 503, "write_deadline_exceeded");
    drop(held_session);
    assert_eq!(db_state(&f).await, before);

    // Missing bank and cross-namespace bank -> NotFound, zero writes.
    for (who, id) in [
        (&f.admin, "bank_missing"),
        (&f.other_admin, bank_id.as_str()),
    ] {
        let err = f
            .dispatcher
            .execute(
                who,
                "memory.bank.archive",
                json!({"request_key": "arch-nf", "bank_id": id}),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            command_refusal("memory.bank.archive", err),
            Err(Error::NotFound)
        ));
    }
    assert_eq!(db_state(&f).await, before);

    // Same request key with different bank_id -> Conflict, zero writes.
    let second_bank = create_bank(&f, "b2", "second", "development").await["bank_id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.dispatcher
        .execute(
            &f.admin,
            "memory.bank.archive",
            json!({"request_key": "arch-key", "bank_id": bank_id}),
        )
        .await
        .unwrap();
    let after_first_archive = db_state(&f).await;
    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.bank.archive",
            json!({"request_key": "arch-key", "bank_id": second_bank}),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        command_refusal("memory.bank.archive", err),
        Err(Error::Conflict(_))
    ));
    assert_eq!(db_state(&f).await, after_first_archive);
}

async fn wait_job_terminal(
    dispatcher: &ManagementDispatcher,
    ctx: &Context,
    job_id: &str,
) -> evo_engine::dispatch::ManagementJobStatusV1 {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let view = dispatcher.status_view(ctx, job_id).await.unwrap();
        if matches!(
            view.state,
            evo_storage::ManagementJobState::Succeeded
                | evo_storage::ManagementJobState::Failed
                | evo_storage::ManagementJobState::Cancelled
                | evo_storage::ManagementJobState::Blocked
        ) {
            return view;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "job {job_id} did not reach terminal state: {view:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn seed_memory_record(
    f: &Fixture,
    bank_id: &str,
    record_id: &str,
    scope_id: &str,
    state: &str,
    commit_seq: i64,
    ended_seq: Option<i64>,
) {
    let mut conn = raw(&f.path).await;
    let digest = "a".repeat(64);
    sqlx::query(
        "INSERT INTO memory_records(
            record_id,bank_id,lineage_id,signal_sha256,parent_record_id,
            scope_id,kind,origin,state,narrative_summary,own_details,
            inherited_details_block,content_sha256,run_id,ingest_id,
            promoted_from,promotion_intent_id,commit_seq,ended_seq,created_at_ms
         ) VALUES(?,?,?,?,NULL,?,'working_fact','extracted',?,?,?,'',?,'run-1',NULL,NULL,NULL,?,?,1000)",
    )
    .bind(record_id)
    .bind(bank_id)
    .bind(format!("lin-{record_id}"))
    .bind(&digest)
    .bind(scope_id)
    .bind(state)
    .bind(format!("summary {record_id}"))
    .bind(format!("details {record_id}"))
    .bind(&digest)
    .bind(commit_seq)
    .bind(ended_seq)
    .execute(&mut conn)
    .await
    .unwrap();
}

async fn sync_bank_counters_from_rows(f: &Fixture, bank_id: &str, current_seq: i64) {
    let mut conn = raw(&f.path).await;
    sqlx::query(
        "UPDATE memory_banks
         SET current_seq=?1,
             record_count=(SELECT COUNT(*) FROM memory_records WHERE bank_id=?2),
             active_count=(SELECT COUNT(*) FROM memory_records WHERE bank_id=?2 AND state='active'),
             session_active_count=(SELECT COUNT(*) FROM memory_records WHERE bank_id=?2 AND state='active' AND scope_id GLOB 'sess:*')
         WHERE bank_id=?2",
    )
    .bind(current_seq)
    .bind(bank_id)
    .execute(&mut conn)
    .await
    .unwrap();
}

#[tokio::test]
async fn memory_records_archive_applies_and_audits_once() {
    let f = fixture().await;
    let created = create_bank(&f, "mra-bank", "main", "development").await;
    let bank_id = created["bank_id"].as_str().unwrap().to_owned();

    // Seed 605 active records (> 500 MAX_CLEANUP_PAGE so pagination across
    // multiple write transactions is exercised), mixing project and session
    // scopes, plus 1 already-archived and 1 superseded record.
    let mut active_ids = Vec::with_capacity(605);
    for i in 0..605i64 {
        let id = format!("rec-act-{i:04}");
        let scope = if i % 5 == 0 { "sess:s1" } else { "proj:p1" };
        seed_memory_record(&f, &bank_id, &id, scope, "active", i + 1, None).await;
        active_ids.push(id);
    }
    seed_memory_record(
        &f,
        &bank_id,
        "rec-old-arch",
        "proj:p1",
        "archived",
        606,
        Some(607),
    )
    .await;
    seed_memory_record(
        &f,
        &bank_id,
        "rec-old-sup",
        "proj:p1",
        "superseded",
        608,
        Some(609),
    )
    .await;
    sync_bank_counters_from_rows(&f, &bank_id, 610).await;

    // Interleave non-active / missing IDs to verify `not_active` preserves request order.
    let mut requested = Vec::with_capacity(608);
    requested.push("rec-missing-first".to_owned());
    requested.extend(active_ids[..300].iter().cloned());
    requested.push("rec-old-arch".to_owned());
    requested.extend(active_ids[300..].iter().cloned());
    requested.push("rec-old-sup".to_owned());

    let accept_before = audit_rows(&f, "management.accept").await;
    let finish_before = audit_rows(&f, "management.job.finish").await;
    let outcome = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.records.archive",
            json!({
                "request_key": "mra-ok-1",
                "bank_id": bank_id,
                "record_ids": requested,
            }),
        )
        .await
        .unwrap();
    let accepted = match outcome {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("memory.records.archive must run as AsyncJob"),
    };
    let done = wait_job_terminal(&f.dispatcher, &f.admin, &accepted.id).await;
    assert_eq!(
        done.state,
        evo_storage::ManagementJobState::Succeeded,
        "{done:?}"
    );
    let result_json = serde_json::to_value(done.result.as_ref().unwrap()).unwrap();
    assert_eq!(
        result_json,
        json!({
            "result": "memory_records_archived",
            "archived": 605,
            "not_active": ["rec-missing-first", "rec-old-arch", "rec-old-sup"],
        })
    );
    assert_eq!(audit_rows(&f, "management.accept").await, accept_before + 1);
    assert_eq!(
        audit_rows(&f, "management.job.finish").await,
        finish_before + 1
    );
    f.store.verify_audit(&f.admin).await.unwrap();

    // Verify every archived record, bank counters, and archive diff events.
    let mut conn = raw(&f.path).await;
    let (active_cnt, arch_cnt, diff_cnt): (i64, i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM memory_records WHERE bank_id=?1 AND state='active'),
            (SELECT COUNT(*) FROM memory_records WHERE bank_id=?1 AND state='archived' AND ended_seq IS NOT NULL),
            (SELECT COUNT(*) FROM memory_diff_events WHERE bank_id=?1 AND op='archive')",
    )
    .bind(&bank_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(active_cnt, 0);
    assert_eq!(arch_cnt, 606);
    assert_eq!(diff_cnt, 605);
    let (b_rec, b_act, b_sess): (i64, i64, i64) = sqlx::query_as(
        "SELECT record_count, active_count, session_active_count FROM memory_banks WHERE bank_id=?",
    )
    .bind(&bank_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!((b_rec, b_act, b_sess), (607, 0, 0));

    // Replaying the same request_key returns the same terminal job with zero extra writes.
    let snapshot_after = db_state(&f).await;
    let replay = match f
        .dispatcher
        .execute(
            &f.admin,
            "memory.records.archive",
            json!({
                "request_key": "mra-ok-1",
                "bank_id": bank_id,
                "record_ids": requested,
            }),
        )
        .await
        .unwrap()
    {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
    };
    assert_eq!(replay.id, done.id);
    assert_eq!(replay.state, evo_storage::ManagementJobState::Succeeded);
    assert_eq!(db_state(&f).await, snapshot_after);

    // plan2:A1-13(3): even when memory_diff_events is at the 1,000,000 bound,
    // memory.records.archive still completes and records its archive event.
    seed_memory_record(
        &f,
        &bank_id,
        "rec-at-cap",
        "proj:p1",
        "active",
        1_000_000,
        None,
    )
    .await;
    sync_bank_counters_from_rows(&f, &bank_id, 1_000_000).await;
    let cap_job = match f
        .dispatcher
        .execute(
            &f.admin,
            "memory.records.archive",
            json!({
                "request_key": "mra-at-event-cap",
                "bank_id": bank_id,
                "record_ids": ["rec-at-cap"],
            }),
        )
        .await
        .unwrap()
    {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
    };
    let cap_done = wait_job_terminal(&f.dispatcher, &f.admin, &cap_job.id).await;
    assert_eq!(cap_done.state, evo_storage::ManagementJobState::Succeeded);
    assert_eq!(
        serde_json::to_value(cap_done.result.as_ref().unwrap()).unwrap(),
        json!({
            "result": "memory_records_archived",
            "archived": 1,
            "not_active": [],
        })
    );
    let seq_after: i64 = sqlx::query_scalar("SELECT current_seq FROM memory_banks WHERE bank_id=?")
        .bind(&bank_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(seq_after, 1_000_001);

    // All-not-active request succeeds with archived=0 and writes 0 diff events.
    let noop_job = match f
        .dispatcher
        .execute(
            &f.admin,
            "memory.records.archive",
            json!({
                "request_key": "mra-noop",
                "bank_id": bank_id,
                "record_ids": ["rec-at-cap", "rec-never-existed"],
            }),
        )
        .await
        .unwrap()
    {
        ManagementOutcome::Job(view) => view,
        ManagementOutcome::Command(_) => panic!("expected AsyncJob"),
    };
    let noop_done = wait_job_terminal(&f.dispatcher, &f.admin, &noop_job.id).await;
    assert_eq!(noop_done.state, evo_storage::ManagementJobState::Succeeded);
    assert_eq!(
        serde_json::to_value(noop_done.result.as_ref().unwrap()).unwrap(),
        json!({
            "result": "memory_records_archived",
            "archived": 0,
            "not_active": ["rec-at-cap", "rec-never-existed"],
        })
    );
}

#[tokio::test]
async fn memory_records_archive_refuses_with_zero_writes() {
    let f = fixture().await;
    let created = create_bank(&f, "mra-ref-bank", "main", "development").await;
    let bank_id = created["bank_id"].as_str().unwrap().to_owned();
    seed_memory_record(&f, &bank_id, "rec-1", "proj:p1", "active", 1, None).await;
    sync_bank_counters_from_rows(&f, &bank_id, 1).await;

    let before = db_state(&f).await;

    // Non-Admin roles are refused with Forbidden and write nothing.
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let actor = if role == Role::Evaluator {
            "evaluator"
        } else {
            "other"
        };
        let ctx = Context::new("ns-a", actor, role).unwrap();
        let err = f
            .dispatcher
            .execute(
                &ctx,
                "memory.records.archive",
                json!({
                    "request_key": "mra-bad-role",
                    "bank_id": bank_id,
                    "record_ids": ["rec-1"],
                }),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Engine(Error::Forbidden)));
    }
    assert_eq!(db_state(&f).await, before);

    // Invalid inputs: empty object, unknown field, empty list, >1000 items,
    // duplicate record_ids, bad request_key, empty bank_id -> 400 invalid_input.
    let too_many: Vec<String> = (0..1_001).map(|i| format!("r-{i}")).collect();
    for bad in [
        json!({}),
        json!({"request_key": "k1", "bank_id": bank_id, "record_ids": ["rec-1"], "extra": 1}),
        json!({"request_key": "k1", "bank_id": bank_id, "record_ids": []}),
        json!({"request_key": "k1", "bank_id": bank_id, "record_ids": too_many}),
        json!({"request_key": "k1", "bank_id": bank_id, "record_ids": ["rec-1", "rec-1"]}),
        json!({"request_key": "bad key", "bank_id": bank_id, "record_ids": ["rec-1"]}),
        json!({"request_key": "k1", "bank_id": "", "record_ids": ["rec-1"]}),
    ] {
        let err = f
            .dispatcher
            .execute(&f.admin, "memory.records.archive", bad)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                CommandError::Engine(Error::Invalid(ref code)) if code == "invalid_input"
            ),
            "expected invalid_input, got {err:?}"
        );
    }
    assert_eq!(db_state(&f).await, before);

    // Missing bank and cross-namespace bank -> NotFound, zero writes.
    for (who, id) in [
        (&f.admin, "bank_missing"),
        (&f.other_admin, bank_id.as_str()),
    ] {
        let err = f
            .dispatcher
            .execute(
                who,
                "memory.records.archive",
                json!({
                    "request_key": "mra-nf",
                    "bank_id": id,
                    "record_ids": ["rec-1"],
                }),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Engine(Error::NotFound)));
    }
    assert_eq!(db_state(&f).await, before);

    // Archived bank -> 409 bank_archived, zero writes.
    f.dispatcher
        .execute(
            &f.admin,
            "memory.bank.archive",
            json!({"request_key": "arch-for-mra", "bank_id": bank_id}),
        )
        .await
        .unwrap();
    let after_bank_arch = db_state(&f).await;
    let err = f
        .dispatcher
        .execute(
            &f.admin,
            "memory.records.archive",
            json!({
                "request_key": "mra-on-archived",
                "bank_id": bank_id,
                "record_ids": ["rec-1"],
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            CommandError::Engine(Error::Conflict(ref code)) if code == "bank_archived"
        ),
        "expected bank_archived, got {err:?}"
    );
    assert_eq!(db_state(&f).await, after_bank_arch);
}
