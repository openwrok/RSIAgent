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
