//! Management command tests for `optimization.source_selection.grant`
//! (plan2:AM-57, plan2:D-107, plan2:D-119, plan2:D-121, plan2:H2-09,
//! plan2:RV-37, plan2:RV-114).

use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::optimization::{
    OptimizationTrace, SkillFailureDiagnosis, SkillFailureKind, TraceOutcome,
};
use evo_core::{Context, Error, Role, hash};
use evo_engine::dispatch::{
    CommandError, ManagementDispatcher, ManagementOutcome, command_refusal,
};
use evo_engine::evidence::{
    StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
};
use evo_storage::lifecycle::{LifecycleStore, TypedObjectRef};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const NS: &str = "ns_vec";
const GRANT_OP: &str = "optimization.source_selection.grant";
const DIAG_SENTINEL: &str = "PRIVATE_DIAGNOSIS_REASON_DO_NOT_ECHO_7741";
const VECTORS_JSON: &str =
    include_str!("../../../docs/phase2/norms/n5-memory-manage-ops/vectors/cold-start-refs.json");

struct World {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    host: Context,
    dispatcher: ManagementDispatcher,
}

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cold-start-source-grant.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    let host = Context::new(NS, "gateway-host", Role::Host).unwrap();
    let evaluator = Context::new(NS, "evaluator", Role::Evaluator).unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), evaluator]).unwrap();
    World {
        _dir: dir,
        path,
        store,
        admin,
        host,
        dispatcher,
    }
}

async fn insert_level_zero_watermark(path: &Path, namespace: &str) {
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(path);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let zeros = "0".repeat(64);
    sqlx::query("INSERT INTO revoke_watermark(namespace, seq, digest) VALUES(?, 0, ?)")
        .bind(namespace)
        .bind(zeros)
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
}

async fn store_trusted_run(world: &World, run_id: &str, diagnosis: Option<SkillFailureDiagnosis>) {
    let body = format!("trusted trace body for {run_id}").into_bytes();
    let excerpt = String::from_utf8(body.clone()).unwrap();
    let excerpt_end = body.len();
    let authority = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: run_id.into(),
            body: body.clone(),
            parent_family: "fam-grant".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: run_id.into(),
            parent_family: "fam-grant".into(),
            source_digest: hash(&body),
            purpose: Purpose::Development,
            outcome: if diagnosis.is_some() {
                TraceOutcome::TaskFailure
            } else {
                TraceOutcome::Success
            },
            diagnosis,
            excerpt,
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end,
    };
    store_trace_authority(&world.store, &world.host, &authority)
        .await
        .unwrap();
}

fn sample_diagnosis() -> SkillFailureDiagnosis {
    SkillFailureDiagnosis {
        kind: SkillFailureKind::SkillDefect,
        skill_id: "skill-1".into(),
        bundle_digest: hash(b"bundle"),
        request_digest: hash(b"request"),
        rule_id: None,
        support: vec![],
        counterexamples: vec![],
        reason: DIAG_SENTINEL.into(),
    }
}

async fn watch(path: &Path) -> (sqlx::SqliteConnection, i64) {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let v = data_version(&mut conn).await;
    (conn, v)
}

async fn data_version(conn: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(conn)
        .await
        .unwrap()
}

async fn counts(path: &Path) -> [i64; 5] {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let mut out = [0; 5];
    for (slot, sql) in out.iter_mut().zip([
        "SELECT COUNT(*) FROM objects WHERE kind = 'artifact'",
        "SELECT COUNT(*) FROM dependencies",
        "SELECT COUNT(*) FROM audit WHERE json_extract(payload, '$.operation') = 'optimization.source.grant'",
        "SELECT COUNT(*) FROM idempotency WHERE operation != 'optimization.source'",
        "SELECT COUNT(*) FROM objects WHERE kind IN ('job', 'management_private_input')",
    ]) {
        *slot = sqlx::query_scalar(sql)
            .fetch_one(&mut conn)
            .await
            .unwrap();
    }
    sqlx::Connection::close(conn).await.unwrap();
    out
}

async fn edges_for(path: &Path, src_id: &str) -> Vec<(String, String)> {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT dst_kind, dst_id FROM dependencies WHERE namespace = ? AND src_kind = 'artifact' AND src_id = ? ORDER BY dst_id",
    )
    .bind(NS)
    .bind(src_id)
    .fetch_all(&mut conn)
    .await
    .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
    rows
}

async fn exec_ok(world: &World, payload: Value) -> Value {
    match world
        .dispatcher
        .execute(&world.admin, GRANT_OP, payload)
        .await
    {
        Ok(ManagementOutcome::Command(value)) => value,
        Ok(ManagementOutcome::Job(_)) => panic!("sync command created a job"),
        Err(error) => panic!("{GRANT_OP} unexpectedly failed: {error:?}"),
    }
}

async fn exec_refusal(world: &World, payload: Value) -> (u16, &'static str, Option<Value>) {
    let error = world
        .dispatcher
        .execute(&world.admin, GRANT_OP, payload)
        .await
        .expect_err("expected refusal");
    let refusal = command_refusal(GRANT_OP, error).expect("expected registered command refusal");
    (
        refusal.status,
        refusal.code,
        refusal.details.map(Value::Object),
    )
}

fn source_selection_group() -> Value {
    let root: Value = serde_json::from_str(VECTORS_JSON).unwrap();
    root["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["id"] == "source_selection")
        .cloned()
        .unwrap()
}

#[tokio::test]
async fn source_selection_grant_matches_frozen_vectors_writes_edges_and_replays_zero_write() {
    let world = world().await;
    insert_level_zero_watermark(&world.path, NS).await;
    store_trusted_run(&world, "run_vec_1", None).await;
    store_trusted_run(&world, "run_vec_2", None).await;
    store_trusted_run(&world, "run_unrelated", None).await;

    let (mut watcher, _) = watch(&world.path).await;
    let group = source_selection_group();
    let cases = group["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);

    // 1. First vector (`runs_only`) -> watermark 0, replayed=false, 2 edges, 1 grant audit.
    let runs_only = &cases[0];
    let ref_0 = runs_only["ref"].as_str().unwrap();
    let first = exec_ok(
        &world,
        json!({"request_key": "shared-grant-key", "selection": runs_only["input"]}),
    )
    .await;
    assert_eq!(
        first,
        json!({
            "source_selection_ref": ref_0,
            "revoke_watermark": 0,
            "replayed": false,
        })
    );
    assert_eq!(
        edges_for(&world.path, ref_0).await,
        vec![
            ("run".to_owned(), "run_vec_1".to_owned()),
            ("run".to_owned(), "run_vec_2".to_owned()),
        ]
    );
    assert_eq!(counts(&world.path).await, [1, 2, 1, 0, 0]);

    let mut session = world.store.session().await.unwrap();
    let stored: SourceSelection = session.need(&world.admin, "artifact", ref_0).await.unwrap();
    session.commit().await.unwrap();
    assert_eq!(
        serde_json::to_string(&stored).unwrap(),
        runs_only["bytes_utf8"].as_str().unwrap()
    );

    // 2. Replay under a DIFFERENT request_key -> replayed=true, ZERO writes!
    let before_replay_v = data_version(&mut watcher).await;
    let replayed = exec_ok(
        &world,
        json!({"request_key": "different-grant-key", "selection": runs_only["input"]}),
    )
    .await;
    assert_eq!(
        replayed,
        json!({
            "source_selection_ref": ref_0,
            "revoke_watermark": 0,
            "replayed": true,
        })
    );
    assert_eq!(data_version(&mut watcher).await, before_replay_v);
    assert_eq!(counts(&world.path).await, [1, 2, 1, 0, 0]);

    // 3. Same request_key with DIFFERENT selection (`with_root`) -> registers new grant cleanly.
    let with_root = &cases[1];
    let ref_1 = with_root["ref"].as_str().unwrap();
    let second = exec_ok(
        &world,
        json!({"request_key": "shared-grant-key", "selection": with_root["input"]}),
    )
    .await;
    assert_eq!(
        second,
        json!({
            "source_selection_ref": ref_1,
            "revoke_watermark": 0,
            "replayed": false,
        })
    );
    assert_ne!(ref_0, ref_1);
    assert_eq!(
        edges_for(&world.path, ref_1).await,
        vec![("run".to_owned(), "run_vec_1".to_owned())]
    );
    assert_eq!(counts(&world.path).await, [2, 3, 2, 0, 0]);

    // 4. Advance watermark by revoking an UNRELATED run; replay returns live watermark=1, zero writes.
    LifecycleStore::begin_revoke(
        &world.admin,
        &world.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run_unrelated".into(),
        },
        "unrelated revoke",
        10,
    )
    .await
    .unwrap();
    let before_wm1_v = data_version(&mut watcher).await;
    let replayed_wm1 = exec_ok(
        &world,
        json!({"request_key": "wm1-replay", "selection": runs_only["input"]}),
    )
    .await;
    assert_eq!(
        replayed_wm1,
        json!({
            "source_selection_ref": ref_0,
            "revoke_watermark": 1,
            "replayed": true,
        })
    );
    assert_eq!(data_version(&mut watcher).await, before_wm1_v);
}

async fn delete_watermark_rows(path: &Path, ns: &str) {
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(path);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    sqlx::query("DELETE FROM revoke_watermark WHERE namespace = ?")
        .bind(ns)
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
}

#[tokio::test]
async fn missing_watermark_row_is_409_conflict_never_treated_as_zero() {
    let world = world().await;
    store_trusted_run(&world, "run_vec_1", None).await;
    // Storage seeds a level-0 watermark row on first write (plan2:D-119);
    // remove it explicitly to verify missing rows still fail closed with 409.
    delete_watermark_rows(&world.path, NS).await;
    let (mut watcher, before_v) = watch(&world.path).await;

    let err = world
        .dispatcher
        .execute(
            &world.admin,
            GRANT_OP,
            json!({
                "request_key": "k-no-wm",
                "selection": {
                    "roots": [],
                    "run_ids": ["run_vec_1"],
                    "purpose": "development",
                    "allow_model_excerpts": true
                }
            }),
        )
        .await
        .expect_err("missing watermark row must fail closed");
    assert!(
        matches!(
            err,
            CommandError::Engine(Error::Conflict(ref msg)) if msg.contains("watermark")
        ),
        "expected watermark conflict, got {err:?}"
    );
    assert_eq!(data_version(&mut watcher).await, before_v);
    assert_eq!(counts(&world.path).await, [0, 0, 0, 0, 0]);
}

#[tokio::test]
async fn check_order_outbound_revocation_existence_diagnosis_extra_keys_roles_and_already_exists() {
    let world = world().await;
    insert_level_zero_watermark(&world.path, NS).await;
    store_trusted_run(&world, "run_live", None).await;
    store_trusted_run(&world, "run_diag", Some(sample_diagnosis())).await;
    store_trusted_run(&world, "run_revoked_with_diag", Some(sample_diagnosis())).await;
    store_trusted_run(&world, "run_parent_revoked", None).await;
    store_trusted_run(&world, "run_child_of_revoked", None).await;

    // Store a legacy run (wrong schema), an untrusted/tampered run, an upstream edge,
    // and revoke `run_revoked_with_diag` and `run_parent_revoked`.
    {
        let mut session = world.store.session().await.unwrap();
        session
            .put(
                &world.host,
                "run",
                "run_legacy",
                world.host.actor(),
                &json!({"schema_version": "legacy.v0", "body": "old"}),
            )
            .await
            .unwrap();
        session
            .put(
                &world.host,
                "run",
                "run_tampered",
                world.host.actor(),
                &json!({"schema_version": "rsia.optimization.source.v1", "corrupt": true}),
            )
            .await
            .unwrap();
        session
            .put_edge(
                &world.host,
                "run",
                "run_child_of_revoked",
                "run",
                "run_parent_revoked",
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    LifecycleStore::begin_revoke(
        &world.admin,
        &world.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run_revoked_with_diag".into(),
        },
        "revoked direct",
        10,
    )
    .await
    .unwrap();
    LifecycleStore::begin_revoke(
        &world.admin,
        &world.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run_parent_revoked".into(),
        },
        "revoked parent",
        11,
    )
    .await
    .unwrap();

    let (mut watcher, before_v) = watch(&world.path).await;

    // 1. Non-Admin roles and wrong-namespace Admin -> 403 forbidden.
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        let actor = if role == Role::Evaluator {
            "evaluator"
        } else {
            "other"
        };
        let ctx = Context::new(NS, actor, role).unwrap();
        assert!(matches!(
            world.dispatcher.execute(&ctx, GRANT_OP, json!({})).await,
            Err(CommandError::Engine(Error::Forbidden))
        ));
    }
    let other_admin = Context::new("other_ns", "admin", Role::Admin).unwrap();
    assert!(matches!(
        world
            .dispatcher
            .execute(&other_admin, GRANT_OP, json!({}))
            .await,
        Err(CommandError::Engine(Error::Forbidden))
    ));

    // 2. Entry extra-key vector (`extra_key`) & malformed envelopes -> 400 invalid_input.
    let extra_raw: Value = serde_json::from_str(
        source_selection_group()["rejected_at_entry"][0]["raw_utf8"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    for (idx, body) in [
        Value::Null,
        json!({}),
        json!({"request_key": "k-no-sel"}),
        json!({"request_key": "bad key", "selection": {"roots": [], "run_ids": ["run_live"], "purpose": "development", "allow_model_excerpts": true}}),
        json!({"request_key": "k-null-sel", "selection": Value::Null}),
        json!({"request_key": "k-extra-top", "selection": {"roots": [], "run_ids": ["run_live"], "purpose": "development", "allow_model_excerpts": true}, "extra": 1}),
        json!({"request_key": "k-extra-sel", "selection": extra_raw}),
        // Outbound grant refusals (even when pointing at a REVOKED run -> outbound grant runs FIRST,
        // and maps Forbidden to 400 invalid_input, NOT 403 or 409 source_revoked!).
        json!({"request_key": "k-purpose-insp", "selection": {"roots": [], "run_ids": ["run_revoked_with_diag"], "purpose": "inspection", "allow_model_excerpts": true}}),
        json!({"request_key": "k-purpose-gen", "selection": {"roots": [], "run_ids": ["run_revoked_with_diag"], "purpose": "generation", "allow_model_excerpts": true}}),
        json!({"request_key": "k-no-excerpts", "selection": {"roots": [], "run_ids": ["run_revoked_with_diag"], "purpose": "development", "allow_model_excerpts": false}}),
        // selection.validate() refusals.
        json!({"request_key": "k-empty", "selection": {"roots": [], "run_ids": [], "purpose": "development", "allow_model_excerpts": true}}),
        json!({"request_key": "k-rel-root", "selection": {"roots": ["rel/path"], "run_ids": ["run_live"], "purpose": "development", "allow_model_excerpts": true}}),
        json!({"request_key": "k-bad-run-id", "selection": {"roots": [], "run_ids": ["bad id"], "purpose": "development", "allow_model_excerpts": true}}),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            exec_refusal(&world, body).await,
            (400, "invalid_input", None),
            "invalid case {idx}"
        );
    }

    // 3. Source revocation runs BEFORE existence and diagnosis checks -> 409 source_revoked.
    assert_eq!(
        exec_refusal(
            &world,
            json!({
                "request_key": "k-rev-direct",
                "selection": {"roots": [], "run_ids": ["run_revoked_with_diag"], "purpose": "development", "allow_model_excerpts": true}
            }),
        )
        .await,
        (409, "source_revoked", None)
    );
    assert_eq!(
        exec_refusal(
            &world,
            json!({
                "request_key": "k-rev-upstream",
                "selection": {"roots": [], "run_ids": ["run_child_of_revoked"], "purpose": "development", "allow_model_excerpts": true}
            }),
        )
        .await,
        (409, "source_revoked", None)
    );

    // 4. Missing run -> 404 NotFound (even when paired after a run with diagnosis, proving
    //    existence/trust runs before diagnosis!); legacy or tampered run -> 400 invalid_input.
    let missing_err = world
        .dispatcher
        .execute(
            &world.admin,
            GRANT_OP,
            json!({
                "request_key": "k-missing",
                "selection": {"roots": [], "run_ids": ["run_diag", "run_does_not_exist"], "purpose": "development", "allow_model_excerpts": true}
            }),
        )
        .await
        .expect_err("missing run must return NotFound");
    assert!(matches!(missing_err, CommandError::Engine(Error::NotFound)));
    assert_eq!(
        exec_refusal(
            &world,
            json!({
                "request_key": "k-legacy",
                "selection": {"roots": [], "run_ids": ["run_legacy"], "purpose": "development", "allow_model_excerpts": true}
            }),
        )
        .await,
        (400, "invalid_input", None)
    );
    assert_eq!(
        exec_refusal(
            &world,
            json!({
                "request_key": "k-tampered",
                "selection": {"roots": [], "run_ids": ["run_tampered"], "purpose": "development", "allow_model_excerpts": true}
            }),
        )
        .await,
        (400, "invalid_input", None)
    );

    // 5. Non-empty trace.diagnosis -> 400 invalid_input naming ONLY run_id, NEVER echoing diagnosis!
    let (status, code, details) = exec_refusal(
        &world,
        json!({
            "request_key": "k-diag",
            "selection": {"roots": [], "run_ids": ["run_live", "run_diag"], "purpose": "development", "allow_model_excerpts": true}
        }),
    )
    .await;
    assert_eq!((status, code), (400, "invalid_input"));
    assert_eq!(details, Some(json!({"field": "run_diag"})));
    assert!(
        !details.unwrap().to_string().contains(DIAG_SENTINEL),
        "diagnosis text must never be echoed"
    );

    // All refusals wrote ZERO rows.
    assert_eq!(data_version(&mut watcher).await, before_v);
    assert_eq!(counts(&world.path).await, [0, 1, 0, 0, 0]);

    // 6. Verify `evidence::store_source_selection` itself stays untouched (diagnosis check is NOT inside it).
    let diag_selection = SourceSelection {
        roots: vec![],
        run_ids: vec!["run_diag".into()],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    store_source_selection(&world.store, &world.host, &diag_selection)
        .await
        .expect("library store_source_selection stays unchanged for legacy callers");

    // 7. Even if a grant ALREADY exists for `run_live`, revoking `run_live` afterwards
    //    refuses a repeat grant with 409 source_revoked (never replayed=true).
    let live_sel = json!({
        "roots": [],
        "run_ids": ["run_live"],
        "purpose": "development",
        "allow_model_excerpts": true
    });
    let live_answer = exec_ok(
        &world,
        json!({"request_key": "k-live-1", "selection": live_sel}),
    )
    .await;
    assert_eq!(live_answer["replayed"], false);
    assert_eq!(live_answer["revoke_watermark"], 2);
    LifecycleStore::begin_revoke(
        &world.admin,
        &world.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run_live".into(),
        },
        "revoke after grant",
        12,
    )
    .await
    .unwrap();
    let after_rev_v = data_version(&mut watcher).await;
    assert_eq!(
        exec_refusal(
            &world,
            json!({"request_key": "k-live-2", "selection": live_sel}),
        )
        .await,
        (409, "source_revoked", None)
    );
    assert_eq!(data_version(&mut watcher).await, after_rev_v);

    // 8. Defensive 409 already_exists when a conflicting artifact already occupies the ref.
    store_trusted_run(&world, "run_conflict", None).await;
    let conflict_sel = SourceSelection {
        roots: vec![],
        run_ids: vec!["run_conflict".into()],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    let conflict_ref = format!("optgrant-{}", evo_core::fingerprint(&conflict_sel).unwrap());
    {
        let mut session = world.store.session().await.unwrap();
        session
            .put(
                &world.admin,
                "artifact",
                &conflict_ref,
                world.admin.actor(),
                &json!({"tampered": true}),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let before_conflict_v = data_version(&mut watcher).await;
    assert_eq!(
        exec_refusal(
            &world,
            json!({"request_key": "k-already", "selection": conflict_sel}),
        )
        .await,
        (409, "already_exists", None)
    );
    assert_eq!(data_version(&mut watcher).await, before_conflict_v);
}

#[tokio::test]
async fn replay_after_deleting_watermark_row_returns_409_conflict_with_zero_writes() {
    let world = world().await;
    insert_level_zero_watermark(&world.path, NS).await;
    store_trusted_run(&world, "run_vec_1", None).await;

    let payload = json!({
        "request_key": "k-replay-after-wm-delete",
        "selection": {
            "roots": [],
            "run_ids": ["run_vec_1"],
            "purpose": "development",
            "allow_model_excerpts": true
        }
    });
    let first = exec_ok(&world, payload.clone()).await;
    assert_eq!(first["replayed"], false);
    assert_eq!(first["revoke_watermark"], 0);

    // Delete the watermark row after a successful grant; replaying the exact
    // same request_key and selection must fail closed with 409 conflict and
    // zero writes instead of defaulting the missing row to level 0 (plan2:D-119).
    delete_watermark_rows(&world.path, NS).await;
    let (mut watcher, before_v) = watch(&world.path).await;
    let before_counts = counts(&world.path).await;

    let err = world
        .dispatcher
        .execute(&world.admin, GRANT_OP, payload)
        .await
        .expect_err("replay without watermark row must fail closed");
    assert!(
        matches!(
            err,
            CommandError::Engine(Error::Conflict(ref msg)) if msg.contains("watermark")
        ),
        "expected watermark conflict on replay, got {err:?}"
    );
    assert_eq!(data_version(&mut watcher).await, before_v);
    assert_eq!(counts(&world.path).await, before_counts);
}

#[tokio::test]
async fn empty_run_ids_with_valid_roots_writes_zero_edges_and_duplicate_run_ids_dedup_edges() {
    let world = world().await;
    insert_level_zero_watermark(&world.path, NS).await;
    store_trusted_run(&world, "run_vec_1", None).await;

    // 1. Empty run_ids with valid roots succeeds with 0 dependency edges.
    let empty_runs = exec_ok(
        &world,
        json!({
            "request_key": "k-empty-runs-with-root",
            "selection": {
                "roots": ["/work/repo"],
                "run_ids": [],
                "purpose": "development",
                "allow_model_excerpts": true
            }
        }),
    )
    .await;
    assert_eq!(empty_runs["replayed"], false);
    assert_eq!(empty_runs["revoke_watermark"], 0);
    let empty_ref = empty_runs["source_selection_ref"].as_str().unwrap();
    assert!(edges_for(&world.path, empty_ref).await.is_empty());
    assert_eq!(counts(&world.path).await, [1, 0, 1, 0, 0]);

    // 2. Duplicate run_ids succeeds and writes only a single dependency edge.
    let dup_runs = exec_ok(
        &world,
        json!({
            "request_key": "k-dup-run-ids",
            "selection": {
                "roots": [],
                "run_ids": ["run_vec_1", "run_vec_1"],
                "purpose": "development",
                "allow_model_excerpts": true
            }
        }),
    )
    .await;
    assert_eq!(dup_runs["replayed"], false);
    assert_eq!(dup_runs["revoke_watermark"], 0);
    let dup_ref = dup_runs["source_selection_ref"].as_str().unwrap();
    assert_eq!(
        edges_for(&world.path, dup_ref).await,
        vec![("run".to_owned(), "run_vec_1".to_owned())]
    );
    assert_eq!(counts(&world.path).await, [2, 1, 2, 0, 0]);
}
