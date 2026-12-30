//! Management wiring tests for `development.control.register`
//! (plan2:D-58, plan2:D-97, plan2:D-122, plan2:D-123, plan2:H2-11).

use evo_core::evaluation::config_precedence_generator::{
    build_descriptive_catalog, generate_case, parse_case_selector,
};
use evo_core::evaluation::{OptimizationBudgetPlan, RootStageBudgetPlanV1};
use evo_core::{Context, Error, Role, fingerprint, hash};
use evo_engine::development::projection::load_config_projection_control;
use evo_engine::development_evaluator::{SelectedEvaluator, select_evaluator};
use evo_engine::dispatch::{
    CommandError, ManagementCommittedEffect, ManagementDevelopmentControlResultV2,
    ManagementDispatcher, ManagementJobState, ManagementOutcome, ManagementResultV2,
};
use evo_engine::formal_authority::{
    HOST_SCHEMA_V2, PRINCIPALS_SCHEMA, RegisteredFormalHostV2, RegisteredPrincipal,
    RegisteredPrincipalSet, content_digest,
};
use evo_storage::budget::{RootBudgetAuthorization, RootStagePlanBindRequest};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::time::Duration;

const NS: &str = "dev-ctl-ns";
const SCOPE: &str = "dev-ctl-scope";
const ROOT_ID: &str = "dev-ctl-root";

fn dev_selector(template: &str, layers: u64, key_type: &str, placement: &str, seed: u64) -> Value {
    json!({
        "template": template,
        "layer_count": layers,
        "key_type": key_type,
        "placement": placement,
        "seed": seed,
    })
}

fn valid_request(request_key: &str, control_id: &str) -> Value {
    json!({
        "schema_version": "rsia.management.development_control_register.v1",
        "request_key": request_key,
        "control": {
            "evaluator": "config_precedence.v1",
            "id": control_id,
            "billing_scope": SCOPE,
            "root_budget_id": ROOT_ID,
            "executor_actor": "rsia-dev-executor",
            "grader_actor": "rsia-dev-grader",
            "proposer_actor": "rsia-engine-worker",
            "manifest_id": "manifest-1",
            "task_selectors": [
                dev_selector("F", 2, "B", "E", 0),
                dev_selector("F", 2, "H", "M", 1),
            ],
            "environment_digest": "1".repeat(64),
            "rules_digest": "2".repeat(64),
            "tools_digest": "3".repeat(64),
        }
    })
}

async fn authorize_root(store: &Store, admin: &Context, scope: &str, root_id: &str) {
    store
        .authorize_root_budget(
            admin,
            &RootBudgetAuthorization {
                root_budget_id: root_id.into(),
                billing_scope: scope.into(),
                allowed_namespaces: vec![admin.namespace().into()],
                currency: "USD".into(),
                pricing_version: "p-v1".into(),
                payment_subject: "local-dev-fixture".into(),
                authorization_receipt_digest: hash(format!("receipt:{root_id}").as_bytes()),
                per_call_cap_micros: 1_000,
                total_limit_micros: 10_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
}

async fn wait_terminal(
    dispatcher: &ManagementDispatcher,
    ctx: &Context,
    job_id: &str,
) -> evo_engine::dispatch::ManagementJobStatusV1 {
    for _ in 0..200 {
        let view = dispatcher.status_view(ctx, job_id).await.unwrap();
        if matches!(
            view.state,
            ManagementJobState::Succeeded
                | ManagementJobState::Failed
                | ManagementJobState::Cancelled
                | ManagementJobState::Blocked
        ) {
            return view;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("job {job_id} did not reach terminal state");
}

async fn db_data_version(conn: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(conn)
        .await
        .unwrap()
}

async fn watch(path: &std::path::Path) -> (sqlx::SqliteConnection, i64) {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    let v = db_data_version(&mut conn).await;
    (conn, v)
}

async fn audit_count(path: &std::path::Path, ns: &str, operation: &str) -> i64 {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&options).await.unwrap();
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit WHERE namespace = ? AND json_extract(payload, '$.operation') = ?",
    )
    .bind(ns)
    .bind(operation)
    .fetch_one(&mut conn)
    .await
    .unwrap()
}

fn assert_invalid_field(err: CommandError, expected_field: Option<&str>) {
    match (err, expected_field) {
        (
            CommandError::Refusal {
                code: "invalid_input",
                details: Some(map),
            },
            Some(field),
        ) => {
            assert_eq!(map.get("field"), Some(&json!(field)));
            assert_eq!(map.len(), 1);
        }
        (CommandError::Engine(Error::Invalid(_)), None)
        | (
            CommandError::Refusal {
                code: "invalid_input",
                ..
            },
            None,
        ) => {}
        (other, field) => panic!("expected invalid_input (field={field:?}), got {other:?}"),
    }
}

async fn seed_formal_host_v2(
    store: &Store,
    ns: &str,
    admin_actor: &str,
    grader_actor: &str,
    worker_actor: &str,
) {
    let admin = Context::new(ns, admin_actor, Role::Admin).unwrap();
    let grader = Context::new(ns, grader_actor, Role::Evaluator).unwrap();
    let host_secret = "host-fixture-secret-32-bytes-minimum!";
    let grader_secret = "grader-fixture-secret-32-bytes-mini!";
    let admin_secret = "admin-fixture-secret-32-bytes-mini!";
    let worker_secret = "worker-fixture-secret-32-bytes-min!";
    let mut host_json = json!({
        "id": "",
        "schema_version": HOST_SCHEMA_V2,
        "namespace": ns,
        "host_id": "formal-fixture-host",
        "host_version": "1.0.0",
        "code_digest": "a".repeat(64),
        "grader_code_digest": "b".repeat(64),
        "host_uid": 20001,
        "grader_uid": 20002,
        "administrator_uid": 20003,
        "host_workspace": "/tmp/formal-host-ws",
        "grader_workspace": "/tmp/formal-grader-ws",
        "grader_credential_environment_key": "RSIA_FIXTURE_GRADER_KEY",
        "host_principal": hash(b"host-principal-id"),
        "grader_principal": hash(b"grader-principal-id"),
        "administrator_principal": hash(b"admin-principal-id"),
        "worker_principal": hash(b"worker-principal-id"),
        "credential_binding_digest": "0".repeat(64),
        "isolated_workspace_digest": hash(b"/tmp/formal-host-ws"),
        "grader_workspace_digest": hash(b"/tmp/formal-grader-ws"),
        "snapshot": {
            "schema_version": "rsia.system_snapshot.v3",
            "profile_id": "default",
            "host_id": "formal-fixture-host",
            "host_version": "1.0.0",
            "model_id": "disabled",
            "mandatory_context_digest": "c".repeat(64),
            "tools": [],
            "tool_source": evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
        },
        "capabilities": {
            "available": [],
            "granted": [],
        },
        "host_surface_digest": "d".repeat(64),
        "adapter_digest": "e".repeat(64),
        "authorized_by": admin_actor,
    });
    let mut host: RegisteredFormalHostV2 = serde_json::from_value(host_json.take()).unwrap();
    let mut set = RegisteredPrincipalSet {
        id: String::new(),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: ns.into(),
        host_registration_id: String::new(),
        version: 1,
        host: RegisteredPrincipal {
            uid: host.host_uid,
            actor: "host-principal-actor".into(),
            principal: host.host_principal.clone(),
            credential_digest: hash(host_secret.as_bytes()),
        },
        grader: RegisteredPrincipal {
            uid: host.grader_uid,
            actor: grader_actor.into(),
            principal: host.grader_principal.clone(),
            credential_digest: hash(grader_secret.as_bytes()),
        },
        administrator: RegisteredPrincipal {
            uid: host.administrator_uid,
            actor: admin_actor.into(),
            principal: host.administrator_principal.clone(),
            credential_digest: hash(admin_secret.as_bytes()),
        },
        worker: RegisteredPrincipal {
            uid: 20004,
            actor: worker_actor.into(),
            principal: host.worker_principal.clone(),
            credential_digest: hash(worker_secret.as_bytes()),
        },
    };
    host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
    host.id = host.recompute_id().unwrap();
    set.host_registration_id = host.id.clone();
    set.id = format!("formal-principals-{}", host.id);
    set.validate_complete_host(&host).unwrap();

    let host_digest = fingerprint(&host).unwrap();
    let obs = json!({
        "id": set.id,
        "schema_version": "rsia.formal_principal_set_observation.v1",
        "namespace": ns,
        "host_digest": host_digest,
        "principals": set,
        "grader_pid": 42,
        "grader_uid": host.grader_uid,
        "grader_executable_digest": host.grader_code_digest,
        "grader_workspace": host.grader_workspace,
    });
    let mut s = store.session().await.unwrap();
    s.put(&admin, "artifact", &host.id, admin.actor(), &host)
        .await
        .unwrap();
    let host_op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(ns, "artifact", host.id.as_str())).unwrap()
    );
    let host_ent = fingerprint(&(
        ns,
        "artifact",
        host.id.as_str(),
        content_digest(&host).unwrap(),
    ))
    .unwrap();
    s.audit(&admin, &host_op, &host_ent).await.unwrap();

    s.put(&admin, "artifact", &set.id, admin.actor(), &obs)
        .await
        .unwrap();
    let obs_fp = fingerprint(&(ns, "artifact", set.id.as_str())).unwrap();
    let obs_ent = fingerprint(&(
        ns,
        "artifact",
        set.id.as_str(),
        content_digest(&obs).unwrap(),
    ))
    .unwrap();
    s.audit(
        &admin,
        &format!("formal.admin.content.v1.{obs_fp}"),
        &obs_ent,
    )
    .await
    .unwrap();
    s.audit(
        &grader,
        &format!("formal.evaluator.content.v1.{obs_fp}"),
        &obs_ent,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
}

#[tokio::test]
async fn admin_registers_config_control_and_replays_idempotently() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dev-ctl-ok.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    authorize_root(&store, &admin, SCOPE, ROOT_ID).await;

    // Also bind a stage plan so we verify the control reference is recorded.
    let mut s = store.session().await.unwrap();
    let mut opt_plan = OptimizationBudgetPlan::unfunded(SCOPE, "local-dev-fixture", "USD").unwrap();
    opt_plan.root_total.pricing_version = "p-v1".into();
    opt_plan.root_total.amount = "0.01".into();
    opt_plan.admin_authorization_receipt_digest =
        Some(hash(format!("receipt:{ROOT_ID}").as_bytes()));
    for stage in &mut opt_plan.stages {
        stage.per_call_limit.pricing_version = "p-v1".into();
        stage.per_call_limit.amount = "0.0005".into();
        stage.experiment_total.pricing_version = "p-v1".into();
        stage.experiment_total.amount = "0.0005".into();
    }
    s.bind_root_stage_plan(
        &admin,
        &RootStagePlanBindRequest {
            billing_scope: SCOPE.into(),
            expected_seq: 0,
            plan: RootStageBudgetPlanV1::from_optimization_budget(opt_plan),
        },
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let req = valid_request("rk-1", "ctrl-1");
    let outcome = dispatcher
        .execute(&admin, "development.control.register", req.clone())
        .await
        .unwrap();
    let ManagementOutcome::Job(accepted) = outcome else {
        panic!("expected async job");
    };
    let done = wait_terminal(&dispatcher, &admin, &accepted.id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded);
    assert_eq!(done.step, "development_control_registered");
    assert!(done.error_code.is_none());
    let Some(ManagementResultV2::DevelopmentControl(
        ManagementDevelopmentControlResultV2::DevelopmentControlRegistered {
            control_id,
            control_digest,
        },
    )) = done.result.clone()
    else {
        panic!("unexpected result: {:?}", done.result);
    };
    assert_eq!(control_id, "ctrl-1");
    assert_eq!(control_digest.len(), 64);
    assert!(matches!(
        done.committed_side_effects.as_deref(),
        Some([ManagementCommittedEffect::Control {
            control_id: cid,
            control_digest: cdig,
        }]) if cid == "ctrl-1" && cdig == &control_digest
    ));

    // Verify stored ConfigProjectionControlV1: empty source_ids, exact cluster parent_family,
    // and evaluator selection selects ConfigProjection.
    let stored = load_config_projection_control(&store, &admin, "ctrl-1")
        .await
        .unwrap();
    assert!(stored.source_ids.is_empty());
    assert_eq!(stored.tasks.len(), 2);
    let (profile, materials) = build_descriptive_catalog().unwrap();
    for (task, raw_sel) in stored.tasks.iter().zip([
        dev_selector("F", 2, "B", "E", 0),
        dev_selector("F", 2, "H", "M", 1),
    ]) {
        let case = generate_case(parse_case_selector(&raw_sel).unwrap()).unwrap();
        let expected_cluster = profile
            .registered_cluster_id_against(&materials, case.task_id())
            .unwrap();
        assert_eq!(task.parent_family, expected_cluster);
    }
    assert_eq!(fingerprint(&stored).unwrap(), control_digest);
    assert!(matches!(
        select_evaluator(&store, &admin, "ctrl-1").await.unwrap(),
        SelectedEvaluator::ConfigProjection(_)
    ));

    // Verify finished_at was stamped by put_management_job.
    let mut s = store.session().await.unwrap();
    let row = s
        .object_row(&admin, "job", &accepted.id)
        .await
        .unwrap()
        .unwrap();
    let job = evo_storage::decode_management_job(&row.body).unwrap();
    assert!(job.finished_at().is_some());
    s.commit().await.unwrap();

    // Same request_key + same payload replays with zero writes.
    let (mut watcher, before_replay) = watch(&path).await;
    let ManagementOutcome::Job(replayed) = dispatcher
        .execute(&admin, "development.control.register", req.clone())
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    assert_eq!(replayed.id, accepted.id);
    assert_eq!(db_data_version(&mut watcher).await, before_replay);

    // Same request_key + different payload -> 409 conflict, zero writes.
    let mut mutated = req.clone();
    mutated["control"]["manifest_id"] = json!("manifest-other");
    let err = dispatcher
        .execute(&admin, "development.control.register", mutated)
        .await
        .unwrap_err();
    assert!(matches!(err, CommandError::Engine(Error::Conflict(_))));
    assert_eq!(db_data_version(&mut watcher).await, before_replay);

    // Different request_key + same control id + same content -> succeeds with
    // same_control_digest and 0 new control audit rows.
    let reg_audits_before = audit_count(&path, NS, "development.control.register").await;
    assert_eq!(reg_audits_before, 1);
    let same_content = valid_request("rk-2", "ctrl-1");
    let ManagementOutcome::Job(same_job) = dispatcher
        .execute(&admin, "development.control.register", same_content)
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let same_done = wait_terminal(&dispatcher, &admin, &same_job.id).await;
    assert_eq!(same_done.state, ManagementJobState::Succeeded);
    assert_eq!(same_done.step, "development_control_already_registered");
    assert!(matches!(
        same_done.result,
        Some(ManagementResultV2::DevelopmentControl(
            ManagementDevelopmentControlResultV2::DevelopmentControlRegistered {
                ref control_id,
                control_digest: ref digest,
            }
        )) if control_id == "ctrl-1" && digest == &control_digest
    ));
    assert_eq!(
        audit_count(&path, NS, "development.control.register").await,
        1
    );

    // Different request_key + same control id + different content -> job failed with conflict.
    let mut diff_content = valid_request("rk-3", "ctrl-1");
    diff_content["control"]["manifest_id"] = json!("manifest-changed");
    let ManagementOutcome::Job(diff_job) = dispatcher
        .execute(&admin, "development.control.register", diff_content)
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let diff_done = wait_terminal(&dispatcher, &admin, &diff_job.id).await;
    assert_eq!(diff_done.state, ManagementJobState::Failed);
    assert_eq!(diff_done.error_code.as_deref(), Some("conflict"));
    assert_eq!(
        fingerprint(
            &load_config_projection_control(&store, &admin, "ctrl-1")
                .await
                .unwrap()
        )
        .unwrap(),
        control_digest
    );
}

#[tokio::test]
async fn submit_refuses_invalid_payloads_evaluators_selectors_and_actors_with_zero_writes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dev-ctl-refuse.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let admin_as_exec = Context::new(NS, "rsia-dev-executor", Role::Admin).unwrap();
    let admin_as_grader = Context::new(NS, "rsia-dev-grader", Role::Admin).unwrap();
    let agent = Context::new(NS, "agent-1", Role::Agent).unwrap();
    let host = Context::new(NS, "host-1", Role::Host).unwrap();
    let eval = Context::new(NS, "eval-1", Role::Evaluator).unwrap();
    let worker = Context::new(NS, "worker-1", Role::Worker).unwrap();
    let dispatcher = ManagementDispatcher::new(
        store.clone(),
        vec![
            admin.clone(),
            admin_as_exec.clone(),
            admin_as_grader.clone(),
            eval.clone(),
        ],
    )
    .unwrap();

    let (mut watcher, before) = watch(&path).await;

    // 1. Non-Admin roles rejected before payload parse with 403 forbidden.
    for caller in [&agent, &host, &eval, &worker] {
        let err = dispatcher
            .execute(caller, "development.control.register", Value::Null)
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Engine(Error::Forbidden)));
    }

    // 2. AdminNotExecutorOrGrader -> 403 forbidden.
    for caller in [&admin_as_exec, &admin_as_grader] {
        let err = dispatcher
            .execute(
                caller,
                "development.control.register",
                valid_request("rk-role", "ctrl-role"),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Engine(Error::Forbidden)));
    }

    // 3. Wrong schema_version -> 400 invalid_input.
    let mut bad = valid_request("rk-schema", "ctrl-x");
    bad["schema_version"] = json!("rsia.management.development_control_register.v2");
    assert_invalid_field(
        dispatcher
            .execute(&admin, "development.control.register", bad)
            .await
            .unwrap_err(),
        None,
    );

    // 4. Unknown/forbidden fields (prompt, path, source_ids, parent_family).
    for extra in [
        "prompt",
        "path",
        "hidden_tests",
        "source_ids",
        "parent_family",
    ] {
        let mut req = valid_request("rk-extra", "ctrl-x");
        req["control"][extra] = json!("forbidden-value");
        assert_invalid_field(
            dispatcher
                .execute(&admin, "development.control.register", req)
                .await
                .unwrap_err(),
            None,
        );
    }

    // 5. Unregistered / identity_only / unimplemented evaluator.
    for eval_name in ["unknown.v1", "identity_only", "model_projection.v1"] {
        let mut req = valid_request("rk-eval", "ctrl-x");
        req["control"]["evaluator"] = json!(eval_name);
        assert_invalid_field(
            dispatcher
                .execute(&admin, "development.control.register", req)
                .await
                .unwrap_err(),
            Some("evaluator"),
        );
    }

    // 6. Neither or both of task_selectors and task_pool.
    let mut neither = valid_request("rk-neither", "ctrl-x");
    neither["control"]
        .as_object_mut()
        .unwrap()
        .remove("task_selectors");
    assert_invalid_field(
        dispatcher
            .execute(&admin, "development.control.register", neither)
            .await
            .unwrap_err(),
        None,
    );
    let mut both = valid_request("rk-both", "ctrl-x");
    both["control"]["task_pool"] = json!({
        "pool_id": "pool-1",
        "pool_sha256": "a".repeat(64),
        "tasks": [{"cluster_id": "c1", "subtask_id": "s1"}],
    });
    assert_invalid_field(
        dispatcher
            .execute(&admin, "development.control.register", both)
            .await
            .unwrap_err(),
        None,
    );
    let mut null_pool = valid_request("rk-null-pool", "ctrl-x");
    null_pool["control"]["task_pool"] = Value::Null;
    assert_invalid_field(
        dispatcher
            .execute(&admin, "development.control.register", null_pool)
            .await
            .unwrap_err(),
        None,
    );
    let mut null_sel = valid_request("rk-null-sel", "ctrl-x");
    null_sel["control"]["task_selectors"] = Value::Null;
    assert_invalid_field(
        dispatcher
            .execute(&admin, "development.control.register", null_sel)
            .await
            .unwrap_err(),
        Some("task_selectors"),
    );

    // 7. task_pool alone -> 400 invalid_input with details.field = "task_pool".
    let mut pool_only = valid_request("rk-pool", "ctrl-x");
    pool_only["control"]
        .as_object_mut()
        .unwrap()
        .remove("task_selectors");
    pool_only["control"]["task_pool"] = json!({
        "pool_id": "pool-1",
        "pool_sha256": "a".repeat(64),
        "tasks": [{"cluster_id": "c1", "subtask_id": "s1"}],
    });
    assert_invalid_field(
        dispatcher
            .execute(&admin, "development.control.register", pool_only)
            .await
            .unwrap_err(),
        Some("task_pool"),
    );

    // 8. task_selectors edge cases -> details.field = "task_selectors".
    let bad_selector_lists: Vec<Value> = vec![
        json!([]),
        Value::Array(vec![dev_selector("F", 2, "B", "E", 0); 65]),
        json!([
            dev_selector("F", 2, "B", "E", 0),
            dev_selector("F", 2, "B", "E", 0),
        ]),
        json!([{"anchor": "false"}]),
        json!([{"generator": "config_precedence_a4_generator.v1", "cluster_id": "a".repeat(64)}]),
        json!([{"template": "Z", "layer_count": 2, "key_type": "B", "placement": "E", "seed": 0}]),
        // ReplayTrain partition (F2/I)
        json!([dev_selector("F", 2, "I", "E", 0)]),
        // AcceptanceEpoch partition (F2/N0)
        json!([dev_selector("F", 2, "N0", "E", 0)]),
    ];
    for (i, list) in bad_selector_lists.into_iter().enumerate() {
        let mut req = valid_request(&format!("rk-sel-{i}"), "ctrl-x");
        req["control"]["task_selectors"] = list;
        assert_invalid_field(
            dispatcher
                .execute(&admin, "development.control.register", req)
                .await
                .unwrap_err(),
            Some("task_selectors"),
        );
    }

    // 9. Non-distinct actors.
    let mut dup_exec_grader = valid_request("rk-dup1", "ctrl-x");
    dup_exec_grader["control"]["grader_actor"] = json!("rsia-dev-executor");
    assert_invalid_field(
        dispatcher
            .execute(&admin, "development.control.register", dup_exec_grader)
            .await
            .unwrap_err(),
        Some("grader_actor"),
    );
    let mut dup_prop_exec = valid_request("rk-dup2", "ctrl-x");
    dup_prop_exec["control"]["proposer_actor"] = json!("rsia-dev-executor");
    assert_invalid_field(
        dispatcher
            .execute(&admin, "development.control.register", dup_prop_exec)
            .await
            .unwrap_err(),
        Some("proposer_actor"),
    );

    // 10. Zero-formal-host dev instance rejects wrong actor names (including formal ones).
    for (field, wrong) in [
        ("proposer_actor", "worker-a"),
        ("executor_actor", "rsia-engine-dev-executor"),
        ("grader_actor", "rsia-engine-dev-grader"),
    ] {
        let mut req = valid_request(&format!("rk-actor-{field}"), "ctrl-x");
        req["control"][field] = json!(wrong);
        assert_invalid_field(
            dispatcher
                .execute(&admin, "development.control.register", req)
                .await
                .unwrap_err(),
            Some(field),
        );
    }

    assert_eq!(db_data_version(&mut watcher).await, before);
}

#[tokio::test]
async fn formal_instance_enforces_formal_actor_rule_across_all_namespaces_and_redactions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dev-ctl-formal.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "admin-a", Role::Admin).unwrap();
    authorize_root(&store, &admin, SCOPE, ROOT_ID).await;
    seed_formal_host_v2(&store, NS, "admin-a", "grader-a", "worker-formal-1").await;

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let (mut watcher, before) = watch(&path).await;

    // Dev actors must be refused on a formal instance.
    assert_invalid_field(
        dispatcher
            .execute(
                &admin,
                "development.control.register",
                valid_request("rk-dev-on-formal", "ctrl-f1"),
            )
            .await
            .unwrap_err(),
        Some("executor_actor"),
    );

    // Wrong proposer actor refused with details.field = "proposer_actor".
    let mut wrong_proposer = valid_request("rk-wrong-prop", "ctrl-f1");
    wrong_proposer["control"]["executor_actor"] = json!("rsia-engine-dev-executor");
    wrong_proposer["control"]["grader_actor"] = json!("rsia-engine-dev-grader");
    wrong_proposer["control"]["proposer_actor"] = json!("other-worker");
    assert_invalid_field(
        dispatcher
            .execute(&admin, "development.control.register", wrong_proposer)
            .await
            .unwrap_err(),
        Some("proposer_actor"),
    );
    assert_eq!(db_data_version(&mut watcher).await, before);

    // Exact formal actors succeed.
    let mut formal_req = valid_request("rk-formal-ok", "ctrl-formal-ok");
    formal_req["control"]["executor_actor"] = json!("rsia-engine-dev-executor");
    formal_req["control"]["grader_actor"] = json!("rsia-engine-dev-grader");
    formal_req["control"]["proposer_actor"] = json!("worker-formal-1");
    let ManagementOutcome::Job(accepted) = dispatcher
        .execute(&admin, "development.control.register", formal_req)
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let done = wait_terminal(&dispatcher, &admin, &accepted.id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded);

    // Redacted formal host in ANOTHER namespace still makes this a formal instance:
    // dev actors refused and missing principal set in caller namespace fails closed.
    let dir2 = tempfile::tempdir().unwrap();
    let path2 = dir2.path().join("dev-ctl-redacted-host.sqlite3");
    let store2 = Store::open(&path2).await.unwrap();
    let other_ns_admin = Context::new("other-ns", "other-admin", Role::Admin).unwrap();
    let mut s = store2.session().await.unwrap();
    s.put(
        &other_ns_admin,
        "artifact",
        "redacted-formal-host",
        other_ns_admin.actor(),
        &json!({
            "schema_version": "rsia.redacted.v1",
            "original_schema": "rsia.registered_formal_host.v3",
            "id": "redacted-formal-host"
        }),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    let caller = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let dispatcher2 = ManagementDispatcher::new(store2, vec![caller.clone()]).unwrap();
    let (mut watcher2, before2) = watch(&path2).await;
    assert_invalid_field(
        dispatcher2
            .execute(
                &caller,
                "development.control.register",
                valid_request("rk-cross-ns-dev", "ctrl-x"),
            )
            .await
            .unwrap_err(),
        Some("executor_actor"),
    );
    let mut no_principals = valid_request("rk-cross-ns-formal", "ctrl-x");
    no_principals["control"]["executor_actor"] = json!("rsia-engine-dev-executor");
    no_principals["control"]["grader_actor"] = json!("rsia-engine-dev-grader");
    no_principals["control"]["proposer_actor"] = json!("worker-formal-1");
    assert_invalid_field(
        dispatcher2
            .execute(&caller, "development.control.register", no_principals)
            .await
            .unwrap_err(),
        Some("proposer_actor"),
    );
    assert_eq!(db_data_version(&mut watcher2).await, before2);
}

#[tokio::test]
async fn in_job_failures_report_budget_unavailable_and_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dev-ctl-injob.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    // 1. Missing root budget -> job fails with budget_unavailable.
    let ManagementOutcome::Job(no_budget_job) = dispatcher
        .execute(
            &admin,
            "development.control.register",
            valid_request("rk-no-budget", "ctrl-nb"),
        )
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let done = wait_terminal(&dispatcher, &admin, &no_budget_job.id).await;
    assert_eq!(done.state, ManagementJobState::Failed);
    assert_eq!(done.error_code.as_deref(), Some("budget_unavailable"));
    assert!(
        load_config_projection_control(&store, &admin, "ctrl-nb")
            .await
            .is_err()
    );

    // 2. Mismatched root_budget_id -> job fails with conflict.
    authorize_root(&store, &admin, SCOPE, ROOT_ID).await;
    let mut bad_root = valid_request("rk-bad-root", "ctrl-br");
    bad_root["control"]["root_budget_id"] = json!("wrong-root-id");
    let ManagementOutcome::Job(bad_root_job) = dispatcher
        .execute(&admin, "development.control.register", bad_root)
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let done = wait_terminal(&dispatcher, &admin, &bad_root_job.id).await;
    assert_eq!(done.state, ManagementJobState::Failed);
    assert_eq!(done.error_code.as_deref(), Some("conflict"));
    assert!(
        load_config_projection_control(&store, &admin, "ctrl-br")
            .await
            .is_err()
    );

    // 3. Existing control under same id with another schema -> job fails with conflict.
    let other_id = "ctrl-other-schema";
    let e03_id =
        evo_engine::development::storage_id(evo_engine::development::CONTROL_KIND, other_id)
            .unwrap();
    let mut s = store.session().await.unwrap();
    s.put(
        &admin,
        "artifact",
        &e03_id,
        admin.actor(),
        &json!({
            "schema_version": "rsia.typed_artifact_envelope.v1",
            "record_kind": evo_engine::development::CONTROL_KIND,
            "logical_id": other_id,
            "payload": {"schema_version": "rsia.development_control.v1", "id": other_id}
        }),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    let ManagementOutcome::Job(other_schema_job) = dispatcher
        .execute(
            &admin,
            "development.control.register",
            valid_request("rk-other-schema", other_id),
        )
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let done = wait_terminal(&dispatcher, &admin, &other_schema_job.id).await;
    assert_eq!(done.state, ManagementJobState::Failed);
    assert_eq!(done.error_code.as_deref(), Some("conflict"));
}
