//! The `memory.taint.trace` management job (plan2:A2-08, plan2:AM-32,
//! plan2:RV-71). The walk itself is tested in the storage crate.
use evo_core::{Context, Error, Role};
use evo_engine::dispatch::{
    CommandConfig, CommandError, InstanceKind, ManagementDispatcher, ManagementJobStatusV1,
    ManagementOutcome,
};
use evo_storage::memory::banks::{CreateBankRequest, DataUse};
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use evo_storage::{ManagementJobState, Store};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    admin: Context,
    dispatcher: ManagementDispatcher,
    bank_id: String,
}

fn rec(n: u32) -> String {
    format!("rec_{n:032x}")
}

/// One bank with record 1 and record 2 derived from it.
async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("ns-a", "admin", Role::Admin).unwrap();
    let other = Context::new("ns-b", "admin", Role::Admin).unwrap();
    let mut session = store.session().await.unwrap();
    let bank_id = session
        .create_memory_bank(
            &admin,
            evo_storage::memory::banks::InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "seed-bank".into(),
                repo_id: "repo-a".into(),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap()
        .bank_id;
    session.commit().await.unwrap();
    let mut connection = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    for n in [1_u32, 2] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,origin,state,narrative_summary,content_sha256,commit_seq,created_at_ms)
             VALUES('{}','{bank_id}','lin_{n}','{digest}','project','working_fact','human','active','secret text','{digest}',{n},1)",
            rec(n),
            digest = "a".repeat(64),
        )))
        .execute(&mut connection)
        .await
        .unwrap();
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO dependencies VALUES('ns-a','memory_record','{}','memory_record','{}')",
        rec(2),
        rec(1),
    )))
    .execute(&mut connection)
    .await
    .unwrap();
    let dispatcher = ManagementDispatcher::new(store, vec![admin.clone(), other])
        .unwrap()
        .with_command_config(CommandConfig {
            single_identity: true,
            instance_kind: InstanceKind::PersistentDev,
        });
    Fixture {
        _dir: dir,
        path,
        admin,
        dispatcher,
        bank_id,
    }
}

impl Fixture {
    fn request(&self, key: &str, id: &str) -> Value {
        json!({"request_key": key, "bank_id": self.bank_id,
            "source": {"kind": "record", "id": id}})
    }

    async fn run(&self, payload: Value) -> ManagementJobStatusV1 {
        let outcome = self
            .dispatcher
            .execute(&self.admin, "memory.taint.trace", payload)
            .await
            .unwrap();
        let ManagementOutcome::Job(accepted) = outcome else {
            panic!("memory.taint.trace must run as a job");
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let view = self
                .dispatcher
                .status_view(&self.admin, &accepted.id)
                .await
                .unwrap();
            if matches!(
                view.state,
                ManagementJobState::Succeeded | ManagementJobState::Failed
            ) {
                return view;
            }
            assert!(tokio::time::Instant::now() < deadline, "{view:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn rows(&self) -> i64 {
        let mut connection =
            SqliteConnection::connect(&format!("sqlite://{}", self.path.display()))
                .await
                .unwrap();
        sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM objects)+(SELECT COUNT(*) FROM audit)
                  +(SELECT COUNT(*) FROM idempotency)",
        )
        .fetch_one(&mut connection)
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn a_trace_job_answers_with_the_frozen_result_shape() {
    let f = fixture().await;
    let done = f.run(f.request("t1", &rec(1))).await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    let item = |n: u32, role: &str| {
        json!({"kind": "record", "id": rec(n), "digest": "a".repeat(64),
            "state": "active", "role": role})
    };
    assert_eq!(
        serde_json::to_value(done.result.as_ref().unwrap()).unwrap(),
        json!({"result": "memory_taint_traced", "truncated": false, "next_cursor": null,
            "items": [item(1, "root"), item(2, "derived")]})
    );
    // The same key replays the same job.
    let again = f.run(f.request("t1", &rec(1))).await;
    assert_eq!(again.id, done.id);

    let missing = f.run(f.request("t2", &rec(9))).await;
    assert_eq!(missing.state, ManagementJobState::Failed);
    assert_eq!(missing.error_code.as_deref(), Some("not_found"));
    assert!(missing.result.is_none());
}

#[tokio::test]
async fn a_refused_trace_writes_nothing() {
    let f = fixture().await;
    let before = f.rows().await;
    let good = f.request("k", &rec(1));
    let mut bad = Vec::new();
    for (field, value) in [
        ("extra", json!(1)),
        ("cursor", Value::Null),
        ("cursor", json!("t1.1.x.y")),
        ("source", json!({"kind": "receipt", "id": "r"})),
        ("source", json!({"kind": "record", "id": "a b"})),
        ("request_key", json!("a b")),
        ("bank_id", json!("")),
    ] {
        let mut payload = good.clone();
        payload[field] = value;
        bad.push(payload);
    }
    for payload in bad {
        let refused = f
            .dispatcher
            .execute(&f.admin, "memory.taint.trace", payload.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(refused, CommandError::Engine(Error::Invalid(ref code)) if code == "invalid_input"),
            "{payload}: {refused:?}"
        );
    }
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let ctx = Context::new("ns-a", "other", role).unwrap();
        let refused = f
            .dispatcher
            .execute(&ctx, "memory.taint.trace", good.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(refused, CommandError::Engine(Error::Forbidden)),
            "{refused:?}"
        );
    }
    // A bank of another namespace is not there.
    let other = Context::new("ns-b", "admin", Role::Admin).unwrap();
    let refused = f
        .dispatcher
        .execute(&other, "memory.taint.trace", good)
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CommandError::Engine(Error::NotFound)),
        "{refused:?}"
    );
    assert_eq!(f.rows().await, before);
}
