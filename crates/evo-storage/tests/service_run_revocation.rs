//! A service run (a schema-less `artifact` written by `trusted_host_snapshot`)
//! is a revocable source in its own right (plan2:A1-19, plan2:D-63,
//! plan2:D-104).
//!
//! Baseline: before this change `source.revoke` on a service run answered 400
//! `invalid_input`, and a run that carried any of the optional host fields
//! stopped a cleanup at `blocked_unknown_scope`.
//!
//! Real SQLite store, no model, no provider, zero monetary cost.

use evo_core::evidence::{Purpose, RevocableSourceKind};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{Context, Error, Role, hash};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, CleanupStatus, LifecycleStore, TypedObjectRef};
use serde_json::{Value, json};
use sqlx::Connection;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const RUN: &str = "service-run-1";
const SNAPSHOT: &str = "snapshot-1";
const GOAL: &str = "goal-marker-7f3a";

fn ctx(namespace: &str, actor: &str, role: Role) -> Context {
    Context::new(namespace, actor, role).unwrap()
}

fn admin() -> Context {
    ctx("n", "admin", Role::Admin)
}

async fn database() -> (tempfile::TempDir, PathBuf, Store) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    (dir, path, store)
}

async fn put(store: &Store, kind: &str, id: &str, body: &Value) {
    let admin = admin();
    let mut session = store.session().await.unwrap();
    session
        .put(&admin, kind, id, admin.actor(), body)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn edge(store: &Store, src_kind: &str, src: &str, dst_kind: &str, dst: &str) {
    let mut session = store.session().await.unwrap();
    session
        .put_edge(&admin(), src_kind, src, dst_kind, dst)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn get(store: &Store, kind: &str, id: &str) -> Value {
    let mut session = store.session().await.unwrap();
    let value = session.get(&admin(), kind, id).await.unwrap();
    session.commit().await.unwrap();
    value.unwrap()
}

/// The nine fields of a service run as it is written today.
fn run_body(id: &str) -> Value {
    json!({
        "id": id, "owner": "agent", "goal": GOAL, "snapshot_id": SNAPSHOT,
        "improver_version": "unavailable", "capabilities": ["fs_read"],
        "status": "prepared", "source": "trusted_host_snapshot", "created_at": 1,
    })
}

fn with_optional_fields(mut body: Value) -> Value {
    for (key, value) in [
        ("host_class", "claude-code".to_string()),
        ("ingress", "mcp_bridge".to_string()),
        ("host_registration", "unregistered".to_string()),
        ("session_id", "session-1".to_string()),
        ("host_model", "host-model-1".to_string()),
        ("eval_arm_sha256", hash(b"eval-arm")),
    ] {
        body[key] = value.into();
    }
    body
}

async fn put_service_run(store: &Store, body: &Value) {
    put(store, "artifact", RUN, body).await;
    edge(store, "artifact", RUN, "artifact", SNAPSHOT).await;
}

async fn begin_revoke(store: &Store, ctx: &Context, id: &str) -> Result<CleanupStatus, Error> {
    begin_revoke_kind(store, ctx, "artifact", id).await
}

async fn begin_revoke_kind(
    store: &Store,
    ctx: &Context,
    kind: &str,
    id: &str,
) -> Result<CleanupStatus, Error> {
    LifecycleStore::begin_revoke(
        ctx,
        store,
        TypedObjectRef {
            kind: kind.into(),
            id: id.into(),
        },
        "revoked by the operator",
        7,
    )
    .await
}

async fn finish(store: &Store, mut status: CleanupStatus) -> CleanupStatus {
    for now in 8..40 {
        if matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
            break;
        }
        status = LifecycleStore::cleanup_step(&admin(), store, &status.job_id, 16, now)
            .await
            .unwrap();
    }
    status
}

async fn connect(path: &Path) -> SqliteConnection {
    let options = SqliteConnectOptions::new().filename(path).read_only(true);
    SqliteConnection::connect_with(&options).await.unwrap()
}

async fn count(path: &Path, sql: &'static str) -> i64 {
    let mut connection = connect(path).await;
    let count = sqlx::query_scalar(sql)
        .bind(GOAL)
        .fetch_one(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
    count
}

async fn goal_rows(path: &Path) -> (i64, i64) {
    (
        count(path, "SELECT COUNT(*) FROM objects WHERE instr(body,?)>0").await,
        count(
            path,
            "SELECT COUNT(*) FROM idempotency WHERE instr(response,?)>0",
        )
        .await,
    )
}

/// Every row of every table, to prove that a refused call wrote nothing.
async fn fingerprint(path: &Path) -> BTreeMap<String, Vec<String>> {
    let mut connection = connect(path).await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master
         WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
    )
    .fetch_all(&mut connection)
    .await
    .unwrap();
    let mut out = BTreeMap::new();
    for table in tables {
        let columns: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{table}') ORDER BY cid"
        )))
        .fetch_all(&mut connection)
        .await
        .unwrap();
        let row = columns
            .iter()
            .map(|column| format!("quote(\"{column}\")"))
            .collect::<Vec<_>>()
            .join(" || '|' || ");
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {row} FROM \"{table}\" ORDER BY 1"
        )))
        .fetch_all(&mut connection)
        .await
        .unwrap();
        out.insert(table, rows);
    }
    connection.close().await.unwrap();
    out
}

async fn revokes_and_cleans(body: Value) {
    let (_dir, path, store) = database().await;
    put_service_run(&store, &body).await;
    // A direct and a transitive derivation of the run.
    for (kind, id, schema, from_kind, from) in [
        (
            "artifact",
            "derived",
            "rsia.repair_template.v1",
            "artifact",
            RUN,
        ),
        (
            "candidate",
            "derived-2",
            "rsia.release_candidate.v1",
            "artifact",
            "derived",
        ),
    ] {
        put(
            &store,
            kind,
            id,
            &json!({"id": id, "schema_version": schema, "text": GOAL}),
        )
        .await;
        edge(&store, kind, id, from_kind, from).await;
    }
    let agent = ctx("n", "agent", Role::Agent);
    let mut session = store.session().await.unwrap();
    session
        .cache(
            &agent,
            "service.prepare",
            "request-1",
            &"args",
            RUN,
            &json!({"run": body}),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    assert_eq!(goal_rows(&path).await, (3, 1));

    let status = begin_revoke(&store, &admin(), RUN).await.unwrap();
    assert_eq!(status.state, CleanupState::Pending, "{status:?}");
    let job_id = status.job_id.clone();
    let tombstone = get(&store, "tombstone", RUN).await;
    assert_eq!(tombstone["source_kind"], "artifact");
    assert_eq!(tombstone["watermark_seq"], status.watermark_seq);
    let mut session = store.session().await.unwrap();
    let watermark = session.watermark(&admin()).await.unwrap().unwrap();
    session.commit().await.unwrap();
    assert_eq!(watermark.0, i64::try_from(status.watermark_seq).unwrap());
    let repeat = begin_revoke(&store, &admin(), RUN).await.unwrap();
    assert_eq!(repeat.job_id, job_id);

    let done = finish(&store, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_eq!(goal_rows(&path).await, (0, 0));
    for (kind, id) in [
        ("artifact", RUN),
        ("artifact", "derived"),
        ("candidate", "derived-2"),
    ] {
        let value = get(&store, kind, id).await;
        assert_eq!(value["schema_version"], "rsia.redacted.v1", "{kind} {id}");
    }
    // What the redaction keeps of a run is unchanged by the optional fields.
    assert_eq!(
        get(&store, "artifact", RUN).await["metadata"],
        json!({"status": "prepared"})
    );
    let repeat = begin_revoke(&store, &admin(), RUN).await.unwrap();
    assert_eq!(repeat.job_id, job_id);
    assert_eq!(repeat.state, CleanupState::Complete);
}

#[tokio::test]
async fn a_service_run_of_the_nine_fields_is_revoked_directly() {
    revokes_and_cleans(run_body(RUN)).await;
}

#[tokio::test]
async fn a_service_run_with_all_optional_fields_is_revoked_directly() {
    revokes_and_cleans(with_optional_fields(run_body(RUN))).await;
}

// A body whose `id` differs from the object id cannot be stored (a table CHECK);
// the predicate's own refusal of it is tested beside it.
#[tokio::test]
async fn what_is_not_a_service_run_is_refused_with_nothing_written() {
    let changed = |key: &str, value: Value| {
        let mut body = run_body(RUN);
        body[key] = value;
        body
    };
    let cases = [
        ("unknown field", changed("extra", json!(1)), Some(SNAPSHOT)),
        ("no edge", run_body(RUN), None),
        ("edge to another snapshot", run_body(RUN), Some("other")),
        (
            "other source",
            changed("source", json!("agent")),
            Some(SNAPSHOT),
        ),
        (
            "schema_version",
            changed("schema_version", json!("x")),
            Some(SNAPSHOT),
        ),
        (
            "null schema_version",
            changed("schema_version", Value::Null),
            Some(SNAPSHOT),
        ),
        (
            "unknown ingress",
            changed("ingress", json!("smtp")),
            Some(SNAPSHOT),
        ),
        (
            "unknown registration",
            changed("host_registration", json!("maybe")),
            Some(SNAPSHOT),
        ),
        // The CHECK on the id passes an array: it has no `$.id` to compare.
        (
            "an array of the field values",
            json!([
                RUN,
                "agent",
                GOAL,
                SNAPSHOT,
                "unavailable",
                [],
                "prepared",
                "trusted_host_snapshot",
                1,
                null,
                null,
                null,
                null,
                null,
                null
            ]),
            Some(SNAPSHOT),
        ),
        (
            "another kind of artifact",
            json!({"id": RUN, "text": GOAL}),
            Some(SNAPSHOT),
        ),
    ];
    for (what, body, snapshot) in cases {
        let (_dir, path, store) = database().await;
        put(&store, "artifact", RUN, &body).await;
        if let Some(snapshot) = snapshot {
            edge(&store, "artifact", RUN, "artifact", snapshot).await;
        }
        let before = fingerprint(&path).await;
        let result = begin_revoke(&store, &admin(), RUN).await;
        assert!(
            matches!(result, Err(Error::Invalid(_))),
            "{what}: {result:?}"
        );
        assert_eq!(fingerprint(&path).await, before, "{what}");
    }
}

#[tokio::test]
async fn another_namespace_does_not_see_the_service_run() {
    let (_dir, path, store) = database().await;
    put_service_run(&store, &run_body(RUN)).await;
    let before = fingerprint(&path).await;
    let result = begin_revoke(&store, &ctx("other", "admin", Role::Admin), RUN).await;
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
    assert_eq!(fingerprint(&path).await, before);
}

fn trusted_run(id: &str) -> Value {
    let body = b"trusted body".to_vec();
    let trace = OptimizationTrace {
        run_id: id.into(),
        parent_family: "family".into(),
        source_digest: hash(&body),
        purpose: Purpose::Development,
        outcome: TraceOutcome::Success,
        diagnosis: None,
        excerpt: "trusted".into(),
        seed: 1,
    };
    json!({
        "schema_version": "rsia.optimization.source.v1",
        "record": {
            "id": id, "body": body, "parent_family": "family", "task_origin": "trusted_run",
            "execution_attestation": "trusted_host", "purpose": "development",
        },
        "trace": trace, "excerpt_start": 0, "excerpt_end": 7,
    })
}

#[tokio::test]
async fn a_service_run_is_a_registered_source_and_collides_with_a_trusted_run_of_its_id() {
    let (_dir, _path, store) = database().await;
    let admin = admin();
    put_service_run(&store, &run_body(RUN)).await;
    let mut session = store.session().await.unwrap();
    assert!(
        session
            .registered_revocable_source(&admin, RevocableSourceKind::ImportSource, RUN)
            .await
            .unwrap()
    );
    session
        .ensure_revocation_namespace_live(&admin)
        .await
        .unwrap();
    session.commit().await.unwrap();
    put(&store, "run", RUN, &trusted_run(RUN)).await;
    let mut session = store.session().await.unwrap();
    let result = session.ensure_revocation_namespace_live(&admin).await;
    assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
}

/// An older build could store a trusted run and a service run under one id.
/// Revoking one of them ends the isolation; the other stays unrevocable.
async fn revoking_one_of_a_stored_pair(first: &str, second: &str) {
    const OTHER: &str = "service-run-2";
    let (_dir, path, store) = database().await;
    let admin = admin();
    put_service_run(&store, &run_body(RUN)).await;
    put(&store, "run", RUN, &trusted_run(RUN)).await;
    put(&store, "artifact", OTHER, &run_body(OTHER)).await;
    edge(&store, "artifact", OTHER, "artifact", SNAPSHOT).await;
    let roots = [("artifact".to_string(), OTHER.to_string())];

    let mut session = store.session().await.unwrap();
    let result = session.ensure_revocation_namespace_live(&admin).await;
    assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
    assert!(
        !session
            .revocation_sources_live(&admin, &roots)
            .await
            .unwrap()
    );
    session.commit().await.unwrap();

    let status = begin_revoke_kind(&store, &admin, first, RUN).await.unwrap();
    let done = finish(&store, status).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");

    let mut session = store.session().await.unwrap();
    session
        .ensure_revocation_namespace_live(&admin)
        .await
        .unwrap();
    assert!(
        session
            .revocation_sources_live(&admin, &roots)
            .await
            .unwrap()
    );
    session.commit().await.unwrap();

    let before = fingerprint(&path).await;
    let result = begin_revoke_kind(&store, &admin, second, RUN).await;
    assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
    assert_eq!(fingerprint(&path).await, before);
}

#[tokio::test]
async fn revoking_the_service_run_of_a_stored_pair_frees_the_namespace() {
    revoking_one_of_a_stored_pair("artifact", "run").await;
}

#[tokio::test]
async fn revoking_the_trusted_run_of_a_stored_pair_frees_the_namespace() {
    revoking_one_of_a_stored_pair("run", "artifact").await;
}

#[tokio::test]
async fn a_derived_schema_less_artifact_that_is_not_a_service_run_still_blocks_cleanup() {
    let (_dir, _path, store) = database().await;
    put_service_run(&store, &run_body(RUN)).await;
    let mut other = with_optional_fields(run_body("derived"));
    other["extra"] = json!(1);
    put(&store, "artifact", "derived", &other).await;
    edge(&store, "artifact", "derived", "artifact", RUN).await;
    let status = begin_revoke(&store, &admin(), RUN).await.unwrap();
    let done = finish(&store, status).await;
    assert_eq!(done.state, CleanupState::Failed);
    assert!(done.last_error.unwrap().contains("blocked_unknown_scope"));
}
