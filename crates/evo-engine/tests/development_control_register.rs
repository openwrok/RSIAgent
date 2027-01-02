//! Management wiring tests for `development.control.register`
//! (plan2:D-58, plan2:D-97, plan2:D-122, plan2:D-123, plan2:H2-11).

use evo_core::evaluation::config_precedence_generator::{
    KEY_TYPES, LAYER_COUNTS, PLACEMENTS, SEEDS, TEMPLATES, build_descriptive_catalog,
    generate_case, parse_case_selector, partition_for,
};
use evo_core::evaluation::{DataUse, OptimizationBudgetPlan, RootStageBudgetPlanV1};
use evo_core::{Context, Error, Role, fingerprint, hash, now};
use evo_engine::development::projection::load_config_projection_control;
use evo_engine::development_evaluator::{SelectedEvaluator, select_evaluator};
use evo_engine::dispatch::{
    CommandError, ManagementCancelArrival, ManagementCommittedEffect,
    ManagementDevelopmentControlResultV2, ManagementDispatcher, ManagementJobState,
    ManagementJobV2, ManagementOutcome, ManagementResultV2,
};
use evo_engine::formal_authority::{
    HOST_SCHEMA_V2, HOST_SCHEMA_V3, PRINCIPAL_SET_OBSERVATION_SCHEMA_V2, PRINCIPALS_SCHEMA,
    RegisteredFormalHostV2, RegisteredFormalHostV3, RegisteredPrincipal, RegisteredPrincipalSet,
    ServingPrincipal, content_digest,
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

fn all_development_selectors() -> Vec<Value> {
    let mut selectors = Vec::new();
    for template in TEMPLATES {
        for layers in LAYER_COUNTS {
            for key_type in KEY_TYPES {
                if partition_for(template, layers, key_type) != DataUse::Development {
                    continue;
                }
                let layer_num = match layers {
                    evo_core::evaluation::config_precedence_generator::Layers::L2 => 2,
                    evo_core::evaluation::config_precedence_generator::Layers::L3 => 3,
                    evo_core::evaluation::config_precedence_generator::Layers::Extended(_) => {
                        unreachable!("LAYER_COUNTS holds only the current catalog")
                    }
                };
                for placement in PLACEMENTS {
                    for seed in SEEDS {
                        selectors.push(dev_selector(
                            template.code(),
                            layer_num,
                            key_type.code(),
                            placement.code(),
                            u64::from(seed.number()),
                        ));
                    }
                }
            }
        }
    }
    selectors
}

fn distinct_task_selectors(count: usize) -> Vec<Value> {
    let mut selectors = all_development_selectors();
    for template in TEMPLATES {
        for layers in LAYER_COUNTS {
            for key_type in KEY_TYPES {
                if partition_for(template, layers, key_type) == DataUse::Development {
                    continue;
                }
                let layer_num = match layers {
                    evo_core::evaluation::config_precedence_generator::Layers::L2 => 2,
                    evo_core::evaluation::config_precedence_generator::Layers::L3 => 3,
                    evo_core::evaluation::config_precedence_generator::Layers::Extended(_) => {
                        unreachable!("LAYER_COUNTS holds only the current catalog")
                    }
                };
                for placement in PLACEMENTS {
                    for seed in SEEDS {
                        if selectors.len() >= count {
                            return selectors;
                        }
                        selectors.push(dev_selector(
                            template.code(),
                            layer_num,
                            key_type.code(),
                            placement.code(),
                            u64::from(seed.number()),
                        ));
                    }
                }
            }
        }
    }
    selectors.truncate(count);
    selectors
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
    let bound_plan = s
        .bind_root_stage_plan(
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

    // Verify stage plan control reference was persisted in the same transaction.
    let mut s = store.session().await.unwrap();
    let plan_ref = s
        .root_stage_plan_control_ref(&admin, evo_engine::development::CONTROL_KIND, "ctrl-1")
        .await
        .unwrap()
        .expect("stage plan control reference must be persisted");
    assert_eq!(plan_ref.billing_scope, SCOPE);
    assert_eq!(plan_ref.control_kind, evo_engine::development::CONTROL_KIND);
    assert_eq!(plan_ref.control_id, "ctrl-1");
    assert_eq!(plan_ref.control_digest, control_digest);
    assert_eq!(plan_ref.binding_seq, bound_plan.seq);
    assert_eq!(plan_ref.plan_digest, bound_plan.plan_digest);

    // Verify finished_at was stamped by put_management_job.
    let row = s
        .object_row(&admin, "job", &accepted.id)
        .await
        .unwrap()
        .unwrap();
    let job = evo_storage::decode_management_job(&row.body).unwrap();
    assert!(job.finished_at().is_some());
    s.commit().await.unwrap();

    // Same request_key + same payload replays with zero writes and reports committed_side_effects.
    let (mut watcher, before_replay) = watch(&path).await;
    let ManagementOutcome::Job(replayed) = dispatcher
        .execute(&admin, "development.control.register", req.clone())
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    assert_eq!(replayed.id, accepted.id);
    assert_eq!(replayed.state, ManagementJobState::Succeeded);
    assert_eq!(replayed.step, "development_control_registered");
    assert_eq!(
        serde_json::to_value(&replayed.result).unwrap(),
        serde_json::to_value(&done.result).unwrap()
    );
    assert!(matches!(
        replayed.committed_side_effects.as_deref(),
        Some([ManagementCommittedEffect::Control {
            control_id: cid,
            control_digest: cdig,
        }]) if cid == "ctrl-1" && cdig == &control_digest
    ));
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
    for eval_name in ["unknown.v1", "identity_only"] {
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
    let sixty_five_distinct = distinct_task_selectors(65);
    assert_eq!(sixty_five_distinct.len(), 65);
    let bad_selector_lists: Vec<Value> = vec![
        json!([]),
        Value::Array(sixty_five_distinct),
        json!([
            dev_selector("F", 2, "B", "E", 0),
            dev_selector("F", 2, "B", "E", 0),
        ]),
        json!([{"anchor": "false"}]),
        json!([{"generator": "config_precedence_a4_generator.v1", "cluster_id": "a".repeat(64)}]),
        json!([{"template": "Z", "layer_count": 2, "key_type": "B", "placement": "E", "seed": 0}]),
        // A layer set outside the current catalog.
        json!([{"template": "F", "layers": ["local", "defaults"], "key_type": "B", "placement": "E", "seed": 0}]),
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

#[derive(Clone, Copy)]
enum WitnessMode {
    Valid,
    Missing,
    Tampered,
}

#[derive(Clone, Copy)]
struct V2WitnessOptions {
    host: WitnessMode,
    wrong_host_digest: bool,
    eval: WitnessMode,
}

async fn seed_formal_host_v2_witnessed(
    store: &Store,
    ns: &str,
    admin_actor: &str,
    grader_actor: &str,
    worker_actor: &str,
    opts: V2WitnessOptions,
) {
    let V2WitnessOptions {
        host: host_witness,
        wrong_host_digest,
        eval: eval_witness,
    } = opts;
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

    let host_digest = if wrong_host_digest {
        "f".repeat(64)
    } else {
        fingerprint(&host).unwrap()
    };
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
    match host_witness {
        WitnessMode::Valid => {
            let host_ent = fingerprint(&(
                ns,
                "artifact",
                host.id.as_str(),
                content_digest(&host).unwrap(),
            ))
            .unwrap();
            s.audit(&admin, &host_op, &host_ent).await.unwrap();
        }
        WitnessMode::Tampered => {
            let bad_ent = fingerprint(&(ns, "artifact", host.id.as_str(), "0".repeat(64))).unwrap();
            s.audit(&admin, &host_op, &bad_ent).await.unwrap();
        }
        WitnessMode::Missing => {}
    }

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
    match eval_witness {
        WitnessMode::Valid => {
            s.audit(
                &grader,
                &format!("formal.evaluator.content.v1.{obs_fp}"),
                &obs_ent,
            )
            .await
            .unwrap();
        }
        WitnessMode::Tampered => {
            let bad_ent = fingerprint(&(ns, "artifact", set.id.as_str(), "0".repeat(64))).unwrap();
            s.audit(
                &grader,
                &format!("formal.evaluator.content.v1.{obs_fp}"),
                &bad_ent,
            )
            .await
            .unwrap();
        }
        WitnessMode::Missing => {}
    }
    s.commit().await.unwrap();
}

async fn seed_formal_host_v3_witnessed(
    store: &Store,
    ns: &str,
    admin_actor: &str,
    grader_actor: &str,
    worker_actor: &str,
    serving_actor: &str,
    worker_witness: WitnessMode,
) {
    let admin = Context::new(ns, admin_actor, Role::Admin).unwrap();
    let serving_worker = Context::new(ns, serving_actor, Role::Worker).unwrap();
    let host_secret = "host-fixture-secret-32-bytes-minimum!";
    let grader_secret = "grader-fixture-secret-32-bytes-mini!";
    let admin_secret = "admin-fixture-secret-32-bytes-mini!";
    let worker_secret = "worker-fixture-secret-32-bytes-min!";
    let serving = ServingPrincipal {
        uid: 20004,
        actor: serving_actor.into(),
        principal: hash(b"serving-principal-id"),
        code_digest: "9".repeat(64),
        workspace: "/tmp/formal-serving-ws".into(),
        credential_environment_key: "RSIA_FIXTURE_SERVING_KEY".into(),
    };
    let mut host_json = json!({
        "id": "",
        "schema_version": HOST_SCHEMA_V3,
        "namespace": ns,
        "host_id": "formal-fixture-host-v3",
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
            "host_id": "formal-fixture-host-v3",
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
        "serving_principal": serving,
    });
    let mut host: RegisteredFormalHostV3 = serde_json::from_value(host_json.take()).unwrap();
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
            uid: host.serving_principal.uid,
            actor: worker_actor.into(),
            principal: host.worker_principal.clone(),
            credential_digest: hash(worker_secret.as_bytes()),
        },
    };
    host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
    host.id = host.recompute_id().unwrap();
    set.host_registration_id = host.id.clone();
    set.id = format!("formal-principals-{}", host.id);
    set.validate_serving_host(&host).unwrap();

    let host_digest = fingerprint(&host).unwrap();
    let obs = json!({
        "id": set.id,
        "schema_version": PRINCIPAL_SET_OBSERVATION_SCHEMA_V2,
        "namespace": ns,
        "host_digest": host_digest,
        "principals": set,
        "serving_pid": 99,
        "serving_uid": host.serving_principal.uid,
        "serving_executable_digest": host.serving_principal.code_digest,
        "serving_workspace": host.serving_principal.workspace,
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

    s.put(&admin, "artifact", &set.id, serving_actor, &obs)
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
    match worker_witness {
        WitnessMode::Valid => {
            s.audit(
                &serving_worker,
                &format!("formal.serving.content.v1.{obs_fp}"),
                &obs_ent,
            )
            .await
            .unwrap();
        }
        WitnessMode::Tampered => {
            let bad_ent = fingerprint(&(ns, "artifact", set.id.as_str(), "0".repeat(64))).unwrap();
            s.audit(
                &serving_worker,
                &format!("formal.serving.content.v1.{obs_fp}"),
                &bad_ent,
            )
            .await
            .unwrap();
        }
        WitnessMode::Missing => {}
    }
    s.commit().await.unwrap();
}

fn formal_control_request(request_key: &str, control_id: &str, proposer: &str) -> Value {
    let mut req = valid_request(request_key, control_id);
    req["control"]["executor_actor"] = json!("rsia-engine-dev-executor");
    req["control"]["grader_actor"] = json!("rsia-engine-dev-grader");
    req["control"]["proposer_actor"] = json!(proposer);
    req
}

#[tokio::test]
async fn formal_host_witness_chain_rejects_missing_or_tampered_and_admits_v3_host() {
    // Negative cases on V2 host / V1 observation witness chain (zero writes each).
    for (label, host_w, wrong_digest, eval_w) in [
        (
            "missing_host_witness",
            WitnessMode::Missing,
            false,
            WitnessMode::Valid,
        ),
        (
            "tampered_host_witness",
            WitnessMode::Tampered,
            false,
            WitnessMode::Valid,
        ),
        (
            "host_digest_mismatch",
            WitnessMode::Valid,
            true,
            WitnessMode::Valid,
        ),
        (
            "v1_missing_eval_witness",
            WitnessMode::Valid,
            false,
            WitnessMode::Missing,
        ),
        (
            "v1_tampered_eval_witness",
            WitnessMode::Valid,
            false,
            WitnessMode::Tampered,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{label}.sqlite3"));
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new(NS, "admin-a", Role::Admin).unwrap();
        authorize_root(&store, &admin, SCOPE, ROOT_ID).await;
        seed_formal_host_v2_witnessed(
            &store,
            NS,
            "admin-a",
            "grader-a",
            "worker-formal-1",
            V2WitnessOptions {
                host: host_w,
                wrong_host_digest: wrong_digest,
                eval: eval_w,
            },
        )
        .await;
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        let (mut watcher, before) = watch(&path).await;
        assert_invalid_field(
            dispatcher
                .execute(
                    &admin,
                    "development.control.register",
                    formal_control_request("rk-witness", "ctrl-witness", "worker-formal-1"),
                )
                .await
                .unwrap_err(),
            Some("proposer_actor"),
        );
        assert_eq!(db_data_version(&mut watcher).await, before, "{label}");
    }

    // Negative cases on V3 host / V2 observation worker witness (zero writes each).
    for (label, worker_w) in [
        ("v3_missing_worker_witness", WitnessMode::Missing),
        ("v3_tampered_worker_witness", WitnessMode::Tampered),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{label}.sqlite3"));
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new(NS, "admin-a", Role::Admin).unwrap();
        authorize_root(&store, &admin, SCOPE, ROOT_ID).await;
        seed_formal_host_v3_witnessed(
            &store,
            NS,
            "admin-a",
            "grader-a",
            "worker-formal-v3",
            "serving-worker-v3",
            worker_w,
        )
        .await;
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        let (mut watcher, before) = watch(&path).await;
        assert_invalid_field(
            dispatcher
                .execute(
                    &admin,
                    "development.control.register",
                    formal_control_request("rk-v3-bad", "ctrl-v3-bad", "worker-formal-v3"),
                )
                .await
                .unwrap_err(),
            Some("proposer_actor"),
        );
        assert_eq!(db_data_version(&mut watcher).await, before, "{label}");
    }

    // Positive V3 host case: valid V3 host + V2 observation succeeds.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v3-ok.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "admin-a", Role::Admin).unwrap();
    authorize_root(&store, &admin, SCOPE, ROOT_ID).await;
    seed_formal_host_v3_witnessed(
        &store,
        NS,
        "admin-a",
        "grader-a",
        "worker-formal-v3",
        "serving-worker-v3",
        WitnessMode::Valid,
    )
    .await;
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let ManagementOutcome::Job(accepted) = dispatcher
        .execute(
            &admin,
            "development.control.register",
            formal_control_request("rk-v3-ok", "ctrl-v3-ok", "worker-formal-v3"),
        )
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let done = wait_terminal(&dispatcher, &admin, &accepted.id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded);
    let stored = load_config_projection_control(&store, &admin, "ctrl-v3-ok")
        .await
        .unwrap();
    assert_eq!(stored.proposer_actor, "worker-formal-v3");
}

#[tokio::test]
async fn all_generator_development_tasks_register_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dev-ctl-all42.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    authorize_root(&store, &admin, SCOPE, ROOT_ID).await;
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    let all_dev = all_development_selectors();
    assert_eq!(all_dev.len(), 42);
    let mut req = valid_request("rk-all42", "ctrl-all42");
    req["control"]["task_selectors"] = Value::Array(all_dev);
    let ManagementOutcome::Job(accepted) = dispatcher
        .execute(&admin, "development.control.register", req)
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let done = wait_terminal(&dispatcher, &admin, &accepted.id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded);
    let stored = load_config_projection_control(&store, &admin, "ctrl-all42")
        .await
        .unwrap();
    assert_eq!(stored.tasks.len(), 42);
}

async fn seed_dev_control_job(
    store: &Store,
    admin: &Context,
    request_key: &str,
    req: &Value,
    state: ManagementJobState,
) -> ManagementJobV2 {
    let operation = "development.control.register";
    let digest = hash(
        format!(
            "{}\0{}\0{operation}\0{request_key}",
            admin.namespace(),
            admin.actor()
        )
        .as_bytes(),
    );
    let job_id = format!("management-job-{}", &digest[..24]);
    let private_id = format!("management-input-{}", &digest[..24]);
    #[derive(serde::Serialize)]
    #[serde(rename_all = "snake_case", tag = "operation")]
    enum TaggedDevControl {
        DevelopmentControlRegister(evo_engine::dispatch::DevelopmentControlRegisterRequest),
    }
    let parsed: evo_engine::dispatch::DevelopmentControlRegisterRequest =
        serde_json::from_value(req.clone()).unwrap();
    let tagged_struct = TaggedDevControl::DevelopmentControlRegister(parsed);
    let payload_digest = fingerprint(&tagged_struct).unwrap();
    let tagged = serde_json::to_value(&tagged_struct).unwrap();
    let claimed = state != ManagementJobState::Queued;
    let running = state == ManagementJobState::Running;
    let job = ManagementJobV2 {
        id: job_id.clone(),
        schema_version: "rsia.management_job.v2".into(),
        operation: operation.into(),
        request_key: request_key.into(),
        payload_digest: payload_digest.clone(),
        owner_actor: admin.actor().into(),
        owner_role: Role::Admin,
        state,
        step: if claimed { "claimed" } else { "accepted" }.into(),
        private_input_ref: private_id.clone(),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: running.then(|| hash(b"seeded-dev-ctl-lease")),
        lease_until: if running { now().unwrap() + 60 } else { 0 },
        generation: u64::from(claimed),
        diagnostics: Vec::new(),
        created_at: now().unwrap(),
        finished_at: None,
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest: None,
        routing_model_digest: None,
        development_control_id: None,
    };
    let private = json!({
        "id": private_id,
        "schema_version": "rsia.management_private_input.v1",
        "operation": operation,
        "payload_digest": payload_digest,
        "payload": tagged,
    });
    let mut s = store.session().await.unwrap();
    s.put(admin, "artifact", &private_id, admin.actor(), &private)
        .await
        .unwrap();
    s.put(admin, "job", &job.id, admin.actor(), &job)
        .await
        .unwrap();
    s.put_edge(admin, "job", &job.id, "artifact", &private_id)
        .await
        .unwrap();
    s.commit().await.unwrap();
    job
}

#[tokio::test]
async fn in_job_actor_recheck_restart_recovery_and_cancel_preserve_invariants() {
    // 1. In-job actor re-check: job accepted while 0 formal hosts, then formal host
    //    is registered before the worker runs -> fails with conflict and writes no control.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("injob-actor.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new(NS, "admin-a", Role::Admin).unwrap();
        authorize_root(&store, &admin, SCOPE, ROOT_ID).await;
        let req = valid_request("rk-injob-actor", "ctrl-injob-actor");
        let queued = seed_dev_control_job(
            &store,
            &admin,
            "rk-injob-actor",
            &req,
            ManagementJobState::Queued,
        )
        .await;
        seed_formal_host_v2(&store, NS, "admin-a", "grader-a", "worker-formal-1").await;

        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        assert_eq!(dispatcher.recover_pending().await.unwrap(), 1);
        let done = wait_terminal(&dispatcher, &admin, &queued.id).await;
        assert_eq!(done.state, ManagementJobState::Failed);
        assert_eq!(done.error_code.as_deref(), Some("conflict"));
        assert!(
            load_config_projection_control(&store, &admin, "ctrl-injob-actor")
                .await
                .is_err()
        );
    }

    // 2. Restart recovery:
    //    (a) Queued job runs to completion after restart;
    //    (b) Interrupted Running job fails closed without draining (no control written).
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("restart-recovery.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
        authorize_root(&store, &admin, SCOPE, ROOT_ID).await;

        let req_q = valid_request("rk-recover-q", "ctrl-recover-q");
        let queued = seed_dev_control_job(
            &store,
            &admin,
            "rk-recover-q",
            &req_q,
            ManagementJobState::Queued,
        )
        .await;
        let req_r = valid_request("rk-recover-r", "ctrl-recover-r");
        let running = seed_dev_control_job(
            &store,
            &admin,
            "rk-recover-r",
            &req_r,
            ManagementJobState::Running,
        )
        .await;

        let restarted = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        assert_eq!(restarted.recover_pending().await.unwrap(), 2);

        let done_q = wait_terminal(&restarted, &admin, &queued.id).await;
        assert_eq!(done_q.state, ManagementJobState::Succeeded);
        assert_eq!(done_q.step, "development_control_registered");
        let stored = load_config_projection_control(&store, &admin, "ctrl-recover-q")
            .await
            .unwrap();
        let expected_digest = fingerprint(&stored).unwrap();
        assert!(matches!(
            done_q.committed_side_effects.as_deref(),
            Some([ManagementCommittedEffect::Control {
                control_id: cid,
                control_digest: cdig,
            }]) if cid == "ctrl-recover-q" && cdig == &expected_digest
        ));

        let done_r = wait_terminal(&restarted, &admin, &running.id).await;
        assert_eq!(done_r.state, ManagementJobState::Failed);
        assert_eq!(done_r.step, "worker_exited_before_commit");
        assert_eq!(
            done_r.error_code.as_deref(),
            Some("management_worker_exited")
        );
        assert!(done_r.result.is_none());
        assert!(
            load_config_projection_control(&store, &admin, "ctrl-recover-r")
                .await
                .is_err()
        );
    }

    // 3. Cancel before claim cancels cleanly; cancel after commit preserves result & sets AfterSideEffect.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cancel-preserve.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
        authorize_root(&store, &admin, SCOPE, ROOT_ID).await;
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

        let req_before = valid_request("rk-cancel-before", "ctrl-cancel-before");
        let queued = seed_dev_control_job(
            &store,
            &admin,
            "rk-cancel-before",
            &req_before,
            ManagementJobState::Queued,
        )
        .await;
        let cancelled_before = dispatcher.cancel(&admin, &queued.id).await.unwrap();
        assert_eq!(
            cancelled_before.identity().state,
            ManagementJobState::Cancelled
        );
        assert_eq!(
            cancelled_before.cancel_arrival(),
            Some(ManagementCancelArrival::BeforeSideEffect)
        );
        assert!(
            load_config_projection_control(&store, &admin, "ctrl-cancel-before")
                .await
                .is_err()
        );

        let ManagementOutcome::Job(accepted) = dispatcher
            .execute(
                &admin,
                "development.control.register",
                valid_request("rk-cancel-after", "ctrl-cancel-after"),
            )
            .await
            .unwrap()
        else {
            panic!("expected job");
        };
        let done = wait_terminal(&dispatcher, &admin, &accepted.id).await;
        assert_eq!(done.state, ManagementJobState::Succeeded);

        let cancelled_after = dispatcher.cancel(&admin, &accepted.id).await.unwrap();
        assert_eq!(
            cancelled_after.identity().state,
            ManagementJobState::Succeeded
        );
        assert!(cancelled_after.cancel_requested());
        assert_eq!(
            cancelled_after.cancel_arrival(),
            Some(ManagementCancelArrival::AfterSideEffect)
        );
        assert_eq!(
            serde_json::to_value(cancelled_after.result()).unwrap(),
            serde_json::to_value(&done.result).unwrap()
        );

        let view_after = dispatcher.status_view(&admin, &accepted.id).await.unwrap();
        assert_eq!(view_after.state, ManagementJobState::Succeeded);
        assert!(view_after.cancel_requested);
        assert_eq!(
            view_after.cancel_arrival,
            Some(ManagementCancelArrival::AfterSideEffect)
        );
        assert_eq!(
            serde_json::to_value(&view_after.result).unwrap(),
            serde_json::to_value(&done.result).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&view_after.committed_side_effects).unwrap(),
            serde_json::to_value(&done.committed_side_effects).unwrap()
        );

        // Second cancel is idempotent (zero writes).
        let (mut watcher, before_second) = watch(&path).await;
        let second = dispatcher.cancel(&admin, &accepted.id).await.unwrap();
        assert_eq!(
            second.cancel_arrival(),
            Some(ManagementCancelArrival::AfterSideEffect)
        );
        assert_eq!(db_data_version(&mut watcher).await, before_second);
    }
}

#[tokio::test]
async fn reregister_with_new_request_key_backfills_missing_stage_plan_ref_and_enforces_immutability()
 {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("late-stage-plan.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new(NS, "service-admin", Role::Admin).unwrap();
    authorize_root(&store, &admin, SCOPE, ROOT_ID).await;
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    // 1. Register control BEFORE any stage plan is bound.
    let ManagementOutcome::Job(first) = dispatcher
        .execute(
            &admin,
            "development.control.register",
            valid_request("rk-late-1", "ctrl-late"),
        )
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let done1 = wait_terminal(&dispatcher, &admin, &first.id).await;
    assert_eq!(done1.state, ManagementJobState::Succeeded);
    assert_eq!(done1.step, "development_control_registered");
    let Some(ManagementResultV2::DevelopmentControl(
        ManagementDevelopmentControlResultV2::DevelopmentControlRegistered {
            control_digest, ..
        },
    )) = done1.result
    else {
        panic!("unexpected result");
    };
    {
        let mut s = store.session().await.unwrap();
        assert!(
            s.root_stage_plan_control_ref(
                &admin,
                evo_engine::development::CONTROL_KIND,
                "ctrl-late"
            )
            .await
            .unwrap()
            .is_none()
        );
        s.commit().await.unwrap();
    }

    // 2. Bind stage plan seq = 1 on the same billing scope.
    let bind_plan = |expected_seq: i64, per_call: &str| {
        let mut opt_plan =
            OptimizationBudgetPlan::unfunded(SCOPE, "local-dev-fixture", "USD").unwrap();
        opt_plan.root_total.pricing_version = "p-v1".into();
        opt_plan.root_total.amount = "0.01".into();
        opt_plan.admin_authorization_receipt_digest =
            Some(hash(format!("receipt:{ROOT_ID}").as_bytes()));
        for stage in &mut opt_plan.stages {
            stage.per_call_limit.pricing_version = "p-v1".into();
            stage.per_call_limit.amount = per_call.into();
            stage.experiment_total.pricing_version = "p-v1".into();
            stage.experiment_total.amount = per_call.into();
        }
        RootStagePlanBindRequest {
            billing_scope: SCOPE.into(),
            expected_seq,
            plan: RootStageBudgetPlanV1::from_optimization_budget(opt_plan),
        }
    };
    let mut s = store.session().await.unwrap();
    let bound1 = s
        .bind_root_stage_plan(&admin, &bind_plan(0, "0.0005"))
        .await
        .unwrap();
    s.commit().await.unwrap();

    // 3. Re-register same control with a NEW request_key: backfills stage plan ref in same tx,
    //    writes 0 new development.control.register audit rows, preserves control_digest.
    let ManagementOutcome::Job(second) = dispatcher
        .execute(
            &admin,
            "development.control.register",
            valid_request("rk-late-2", "ctrl-late"),
        )
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let done2 = wait_terminal(&dispatcher, &admin, &second.id).await;
    assert_eq!(done2.state, ManagementJobState::Succeeded);
    assert_eq!(done2.step, "development_control_already_registered");
    assert_eq!(
        audit_count(&path, NS, "development.control.register").await,
        1
    );
    {
        let mut s = store.session().await.unwrap();
        let plan_ref = s
            .root_stage_plan_control_ref(&admin, evo_engine::development::CONTROL_KIND, "ctrl-late")
            .await
            .unwrap()
            .expect("stage plan control reference must be backfilled on replay");
        assert_eq!(plan_ref.billing_scope, SCOPE);
        assert_eq!(plan_ref.control_digest, control_digest);
        assert_eq!(plan_ref.binding_seq, bound1.seq);
        assert_eq!(plan_ref.plan_digest, bound1.plan_digest);
        s.commit().await.unwrap();
    }

    // 4. Bind stage plan seq = 2; re-registering an existing control bound to seq = 1 fails
    //    with conflict (immutable stage plan ref, matching store path).
    let mut s = store.session().await.unwrap();
    s.bind_root_stage_plan(&admin, &bind_plan(bound1.seq, "0.0004"))
        .await
        .unwrap();
    s.commit().await.unwrap();
    let ManagementOutcome::Job(third) = dispatcher
        .execute(
            &admin,
            "development.control.register",
            valid_request("rk-late-3", "ctrl-late"),
        )
        .await
        .unwrap()
    else {
        panic!("expected job");
    };
    let done3 = wait_terminal(&dispatcher, &admin, &third.id).await;
    assert_eq!(done3.state, ManagementJobState::Failed);
    assert_eq!(done3.error_code.as_deref(), Some("conflict"));
}
