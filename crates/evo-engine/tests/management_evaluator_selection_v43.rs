//! `optimization.step` picks its development evaluator from the type of the
//! control it names, and compares an empty root's candidate with the zero-skill
//! bundle (plan2:D-97, plan2:H2-11, plan2:H2-14). Loopback services; no external
//! provider or payment. The config target runs only for a non-root process.
#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::{Context, Role, hash, now};
use evo_engine::development::projection::{
    ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
};
use evo_engine::development::{CONTROL_KIND, RegisteredDevelopmentRunner, storage_id};
use evo_engine::development_evaluator::{process_uid_is_refused, uid_is_refused};
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementFeeKnowledge, ManagementJobState, ManagementJobStatusV1,
    ManagementJobV2, VersionedManagementJob,
};
use evo_engine::optimization::{
    ManagementOptimizationRuntime, RoutedOptimizationSettings, StageFact,
};
use evo_storage::{OwnedConfigWorkspace, sqlx};
use routed_world::{
    PaidWorld, ROUTED_CAP, ROUTED_SLOTS, RoutingTable, authorize, paid_runner, paid_world,
    register_identity_control,
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// A world whose routed services answer as `<model>-<slot>`; the model's name
/// says what its suggestions do.
async fn world(model: &str) -> (PaidWorld, RoutingTable) {
    let table = RoutingTable::named("n", "svc", model, &ROUTED_SLOTS, 200, 1_500_000);
    let mut world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    world._dir.take_turn();
    let mut session = world.store.session().await.unwrap();
    for (id, registration) in &table.registrations {
        session
            .insert_service_registration(
                &world.admin,
                id,
                &registration.registration_json,
                &registration.registration_digest,
                id,
                &hash(id.as_bytes()),
                1,
            )
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
    (world, table)
}

async fn run(world: &PaidWorld, table: &RoutingTable) -> ManagementJobV2 {
    run_with_runner(world, table, paid_runner(&world.store))
        .await
        .0
}

async fn run_with_view(
    world: &PaidWorld,
    table: &RoutingTable,
) -> (ManagementJobV2, ManagementJobStatusV1) {
    run_with_runner(world, table, paid_runner(&world.store)).await
}

async fn run_with_runner(
    world: &PaidWorld,
    table: &RoutingTable,
    runner: std::sync::Arc<RegisteredDevelopmentRunner>,
) -> (ManagementJobV2, ManagementJobStatusV1) {
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        runner,
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    let accepted = dispatcher
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    let id = accepted.identity().id.to_owned();
    let start = Instant::now();
    let job = loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(&world.admin, &id).await.unwrap()
        else {
            panic!("expected a current job")
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        assert!(start.elapsed() < Duration::from_secs(120), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let view = dispatcher.status_view(&world.admin, &id).await.unwrap();
    // An evaluator refusing an empty parent never reaches the job's code.
    assert_ne!(
        job.error_code.as_deref(),
        Some("development_projection_mismatch")
    );
    (job, view)
}

fn outcome(job: &ManagementJobV2) -> (ManagementJobState, &str, Option<&str>) {
    (job.state, job.step.as_str(), job.error_code.as_deref())
}

async fn sql(world: &PaidWorld) -> sqlx::SqlitePool {
    sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
        .await
        .unwrap()
}

async fn count(world: &PaidWorld, query: &str) -> i64 {
    let pool = sql(world).await;
    let count = sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_owned()))
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    count
}

const ROWS: &str = "SELECT COUNT(*) FROM root_budget_calls";
const DEVELOPMENT_ROWS: &str =
    "SELECT COUNT(*) FROM root_budget_calls WHERE stage='development_execution'";

fn requests(table: &RoutingTable) -> usize {
    table.services.values().map(|service| service.count()).sum()
}

async fn completed_payload(world: &PaidWorld, job: &ManagementJobV2) -> Value {
    let reference = job
        .optimization
        .as_ref()
        .unwrap()
        .stages
        .iter()
        .find(|stage| stage.kind == "step_completed")
        .unwrap();
    let mut session = world.store.session().await.unwrap();
    let fact: StageFact = session
        .need(&world.admin, "artifact", &reference.artifact_id)
        .await
        .unwrap();
    session.commit().await.unwrap();
    fact.payload
}

/// The step evaluated both sides, and every ledger row is one of the job's.
async fn assert_evaluated(world: &PaidWorld, job: &ManagementJobV2) {
    assert_eq!(count(world, DEVELOPMENT_ROWS).await, 2);
    assert_eq!(
        count(world, ROWS).await,
        job.optimization.as_ref().unwrap().calls.len() as i64
    );
}

/// The job ended before anything was reserved or sent, and holds no slot.
async fn assert_unspent(world: &PaidWorld, table: &RoutingTable, job: &ManagementJobV2) {
    assert_eq!(count(world, ROWS).await, 0);
    assert_eq!(requests(table), 0);
    assert!(job.optimization.is_none());
    let mut session = world.store.session().await.unwrap();
    let usage = session
        .capacity_usage_v41(now().unwrap() as u64)
        .await
        .unwrap();
    session.commit().await.unwrap();
    assert_eq!(usage.concurrent_dispatches, 0);
}

fn blocked(code: &str) -> (ManagementJobState, &str, Option<&str>) {
    (ManagementJobState::Blocked, code, Some(code))
}

/// A step naming `control_id` is refused as a control the runtime does not serve
/// is, before anything is reserved or sent.
async fn assert_runtime_differs(mut world: PaidWorld, table: &RoutingTable, control_id: &str) {
    world.request["development_control_id"] = json!(control_id);
    let job = run(&world, table).await;
    assert_eq!(
        outcome(&job),
        (ManagementJobState::Failed, "failed", Some("conflict"))
    );
    assert_unspent(&world, table, &job).await;
}

#[tokio::test]
async fn a_control_that_is_not_stored_is_a_conflict() {
    let (world, table) = world("scoring").await;
    // Admit a valid v2 job first, then remove the base control before claim so
    // the runtime pre-reservation conflict path is verified end to end.
    let operation = "optimization.step".to_owned();
    let store = world.store.clone();
    let admin = world.admin.clone();
    let payload = world.request.clone();
    let queued = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let job = rt.block_on(async {
            ManagementDispatcher::new(store, vec![admin.clone()])
                .unwrap()
                .submit(&admin, &operation, payload)
                .await
                .unwrap()
        });
        drop(rt);
        job
    })
    .await
    .unwrap();
    let base_sid = evo_engine::development::storage_id(
        evo_engine::development::CONTROL_KIND,
        "management-development",
    )
    .unwrap();
    let pool = sql(&world).await;
    let deleted = sqlx::query("DELETE FROM objects WHERE kind='artifact' AND id=?")
        .bind(&base_sid)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(deleted.rows_affected(), 1);
    pool.close().await;
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    dispatcher.recover_pending().await.unwrap();
    let id = queued.identity().id.to_owned();
    let job = loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(&world.admin, &id).await.unwrap()
        else {
            panic!()
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(
        outcome(&job),
        (ManagementJobState::Failed, "failed", Some("conflict"))
    );
    assert_unspent(&world, &table, &job).await;
}

#[tokio::test]
async fn a_control_of_another_billing_root_is_a_conflict() {
    let (mut world, table) = world("scoring").await;
    let environment = world.compiler.environment_digest.clone();
    authorize(
        &world.store,
        &world.admin,
        "other",
        &table.price_version(),
        ROUTED_CAP,
        &environment,
    )
    .await;
    world.request["development_control_id"] = json!("other-development");

    // 1. Direct submission on a fixed-binding runtime refuses the mismatched billing
    // scope at admission with 409 step_inputs_mismatch and zero spend.
    let direct_runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let direct_dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(direct_runtime),
    )
    .unwrap();
    let err = direct_dispatcher
        .execute(&world.admin, "optimization.step", world.request.clone())
        .await
        .expect_err("other billing root must be refused at admission on fixed-binding runtime");
    let refusal = evo_engine::dispatch::command_refusal("optimization.step", err).unwrap();
    assert_eq!(refusal.status, 409);
    assert_eq!(refusal.code, "step_inputs_mismatch");
    let details = refusal.details.expect("step_inputs_mismatch details");
    assert_eq!(details.get("field"), Some(&json!("control_billing_scope")));
    assert_eq!(count(&world, ROWS).await, 0);
    assert_eq!(requests(&table), 0);

    // 2. A job admitted via an unwired dispatcher and recovered onto the fixed-binding
    // runtime fails at runtime pre-reservation check as a conflict with zero spend.
    let operation = "optimization.step".to_owned();
    let store = world.store.clone();
    let admin = world.admin.clone();
    let payload = world.request.clone();
    let queued = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let job = rt.block_on(async {
            ManagementDispatcher::new(store, vec![admin.clone()])
                .unwrap()
                .submit(&admin, &operation, payload)
                .await
                .unwrap()
        });
        drop(rt);
        job
    })
    .await
    .unwrap();
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    dispatcher.recover_pending().await.unwrap();
    let id = queued.identity().id.to_owned();
    let job = loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(&world.admin, &id).await.unwrap()
        else {
            panic!()
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(
        outcome(&job),
        (ManagementJobState::Failed, "failed", Some("conflict"))
    );
    assert_unspent(&world, &table, &job).await;
}

#[tokio::test]
async fn a_control_of_another_proposer_is_a_conflict() {
    let (world, table) = world("scoring").await;
    let environment = world.compiler.environment_digest.as_str();
    let control = ConfigProjectionControlV1::registered(
        "proposed-elsewhere",
        "n",
        "management-scope",
        "management-root",
        "dev-executor",
        "dev-grader",
        "another-optimizer",
        "proposed-elsewhere-manifest",
        vec![
            ConfigProjectionTaskV1::registered(
                "family-a",
                json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1}),
            )
            .unwrap(),
        ],
        environment.into(),
        hash(b"rules"),
        hash(b"tools"),
        vec![],
        1,
    )
    .unwrap();
    register_config_projection_control(&world.admin, &world.store, control)
        .await
        .unwrap();
    assert_runtime_differs(world, &table, "proposed-elsewhere").await;
}

#[tokio::test]
async fn a_control_of_another_executor_is_a_conflict() {
    let (world, table) = world("scoring").await;
    let environment = world.compiler.environment_digest.as_str();
    let control = ConfigProjectionControlV1::registered(
        "executed-elsewhere",
        "n",
        "management-scope",
        "management-root",
        "another-executor",
        "dev-grader",
        "optimizer",
        "executed-elsewhere-manifest",
        vec![
            ConfigProjectionTaskV1::registered(
                "family-a",
                json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1}),
            )
            .unwrap(),
        ],
        environment.into(),
        hash(b"rules"),
        hash(b"tools"),
        vec![],
        1,
    )
    .unwrap();
    register_config_projection_control(&world.admin, &world.store, control)
        .await
        .unwrap();
    assert_runtime_differs(world, &table, "executed-elsewhere").await;
}

#[tokio::test]
async fn a_control_of_another_grader_is_a_conflict() {
    let (world, table) = world("scoring").await;
    let environment = world.compiler.environment_digest.as_str();
    let control = ConfigProjectionControlV1::registered(
        "graded-elsewhere",
        "n",
        "management-scope",
        "management-root",
        "dev-executor",
        "another-grader",
        "optimizer",
        "graded-elsewhere-manifest",
        vec![
            ConfigProjectionTaskV1::registered(
                "family-a",
                json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1}),
            )
            .unwrap(),
        ],
        environment.into(),
        hash(b"rules"),
        hash(b"tools"),
        vec![],
        1,
    )
    .unwrap();
    register_config_projection_control(&world.admin, &world.store, control)
        .await
        .unwrap();
    assert_runtime_differs(world, &table, "graded-elsewhere").await;
}

/// The step selects the evaluator from the control named in the request, not
/// the process-configured control id on the runner host.
#[tokio::test]
async fn a_request_naming_another_valid_control_uses_that_records_evaluator_type() {
    let (mut world, table) = world("scoring").await;
    let environment = world.compiler.environment_digest.clone();
    register_identity_control(
        &world.store,
        &world.admin,
        "management",
        "identity-development",
        &environment,
    )
    .await;
    let alternate = ConfigProjectionControlV1::registered(
        "alternate-development",
        "n",
        "management-scope",
        "management-root",
        "dev-executor",
        "dev-grader",
        "optimizer",
        "alternate-manifest",
        vec![
            ConfigProjectionTaskV1::registered(
                "family-a",
                json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1}),
            )
            .unwrap(),
        ],
        environment,
        hash(b"rules"),
        hash(b"tools"),
        vec![],
        1,
    )
    .unwrap();
    register_config_projection_control(&world.admin, &world.store, alternate)
        .await
        .unwrap();
    world.request["development_control_id"] = json!("alternate-development");
    let host_runner = std::sync::Arc::new(
        RegisteredDevelopmentRunner::new(
            world.store.clone(),
            Context::new("n", "dev-executor", Role::Worker).unwrap(),
            Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
            "identity-development",
            180,
        )
        .unwrap(),
    );
    let (job, _) = run_with_runner(&world, &table, host_runner).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Succeeded,
            "optimization_completed",
            None
        )
    );
    let payload = completed_payload(&world, &job).await;
    assert_eq!(payload["status"], "candidate");
    assert_evaluated(&world, &job).await;
    let pool = sql(&world).await;
    let receipt_control_id: String = sqlx::query_scalar(
        "SELECT json_extract(body, '$.payload.execution.control_id') FROM objects \
         WHERE kind='artifact' AND json_extract(body, '$.record_kind')='development_execution_receipt_v1' \
         LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    assert_eq!(
        job.development_control_id.as_deref(),
        Some("alternate-development")
    );
    let expected_step_id = evo_engine::step_control::step_control_id(
        "n",
        "alternate-development",
        &evo_engine::step_control::StepControlOwner {
            kind: evo_engine::step_control::StepOwnerKind::Job,
            id: job.id.clone(),
        },
    )
    .unwrap();
    assert_eq!(receipt_control_id, expected_step_id);
    assert_ne!(receipt_control_id, "alternate-development");
}

#[tokio::test]
async fn a_scoring_candidate_of_the_zero_skill_parent_reaches_terminal_candidate() {
    let (world, table) = world("scoring").await;
    let job = run(&world, &table).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Succeeded,
            "optimization_completed",
            None
        )
    );
    let payload = completed_payload(&world, &job).await;
    assert_eq!(payload["status"], "candidate");
    assert_eq!(payload["selection"]["parent_total_micros"], 0);
    assert_eq!(payload["selection"]["candidate_total_micros"], 1_000_000);
    // The parent is the zero-skill bundle, not the empty root's own digest.
    assert_ne!(
        payload["selection"]["parent_bundle_digest"],
        json!(world.compiler.profile.parent_digest)
    );
    assert_evaluated(&world, &job).await;
}

#[tokio::test]
async fn a_candidate_that_does_not_score_keeps_the_incumbent() {
    let (world, table) = world("losing").await;
    let job = run(&world, &table).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Blocked,
            "optimization_completed",
            Some("keep_incumbent_not_improved")
        )
    );
    assert_evaluated(&world, &job).await;
}

/// An empty root's two bundle digests name different things: the authorization
/// compiled against, and the zero-skill bundle that is evaluated.
#[tokio::test]
async fn an_empty_root_compiles_against_its_authorization_and_evaluates_the_zero_skill_bundle() {
    let (world, table) = world("scoring").await;
    // Before the step, the only stored bundle is the zero-skill one.
    let pool = sql(&world).await;
    let zero: String = sqlx::query_scalar(
        "SELECT substr(id, length('formal-bundle-') + 1) FROM objects \
         WHERE kind='artifact' AND id LIKE 'formal-bundle-%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let job = run(&world, &table).await;
    let prepared: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE kind='artifact' \
         AND json_extract(body,'$.kind')='step_prepared'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    let prepared: StageFact = serde_json::from_str(&prepared).unwrap();
    let authorization = json!(world.compiler.profile.parent_digest);
    assert_eq!(
        &prepared.payload["context"]["bundle_digest"],
        &authorization
    );
    assert_eq!(
        prepared.payload["development"]["parent_bundle_digest"],
        json!(zero)
    );
    assert_ne!(&authorization, &json!(zero));
    assert_eq!(
        completed_payload(&world, &job).await["selection"]["parent_bundle_digest"],
        json!(zero)
    );
}

/// Selecting an identity-only control blocks the job with zero reservations or requests.
#[tokio::test]
async fn a_request_naming_an_identity_only_control_is_blocked_for_the_control() {
    let (mut world, table) = world("scoring").await;
    let environment = world.compiler.environment_digest.clone();
    register_identity_control(
        &world.store,
        &world.admin,
        "management",
        "identity-development",
        &environment,
    )
    .await;
    world.request["development_control_id"] = json!("identity-development");
    let job = run(&world, &table).await;
    assert_eq!(outcome(&job), blocked("development_runner_identity_only"));
    assert_unspent(&world, &table, &job).await;
}

/// The zero-skill credential is read as of its own watermark.
#[tokio::test]
async fn a_later_revoke_watermark_leaves_the_zero_skill_parent_readable() {
    let (world, table) = world("scoring").await;
    let mut session = world.store.session().await.unwrap();
    session
        .bump_watermark(&world.admin, &hash(b"a later, unrelated revocation"))
        .await
        .unwrap();
    session.commit().await.unwrap();
    let job = run(&world, &table).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Succeeded,
            "optimization_completed",
            None
        )
    );
    assert_evaluated(&world, &job).await;
}

#[tokio::test]
async fn a_candidate_without_a_body_is_not_compiled_or_evaluated() {
    let (world, table) = world("bodyless").await;
    let job = run(&world, &table).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Blocked,
            "optimization_completed",
            Some("edit_compile_failed")
        )
    );
    let stages = &job.optimization.as_ref().unwrap().stages;
    assert!(stages.iter().all(|stage| stage.kind != "edit_compiled"));
    assert_eq!(count(&world, DEVELOPMENT_ROWS).await, 0);
}

#[tokio::test]
async fn an_identity_only_control_is_blocked_before_any_reservation() {
    let (mut world, table) = world("scoring").await;
    let environment = world.compiler.environment_digest.clone();
    register_identity_control(
        &world.store,
        &world.admin,
        "management",
        "identity-development",
        &environment,
    )
    .await;
    world.request["development_control_id"] = json!("identity-development");
    let (job, view) = run_with_view(&world, &table).await;
    assert_eq!(outcome(&job), blocked("development_runner_identity_only"));
    assert!(matches!(
        view.fee_knowledge,
        ManagementFeeKnowledge::KnownNone
    ));
    assert!(view.pending_fees.as_ref().is_some_and(Vec::is_empty));
    assert_unspent(&world, &table, &job).await;
}

/// A control this build has no evaluator for, whatever else its body says.
#[tokio::test]
async fn a_control_of_another_type_is_blocked_before_any_reservation() {
    let (mut world, table) = world("scoring").await;
    let id = storage_id(CONTROL_KIND, "other-development").unwrap();
    let mut session = world.store.session().await.unwrap();
    session
        .put(
            &world.admin,
            "artifact",
            &id,
            world.admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": id,
                "record_kind": CONTROL_KIND,
                "payload": {"schema_version": "rsia.unknown_control.v1"},
            }),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    world.request["development_control_id"] = json!("other-development");
    let job = run(&world, &table).await;
    assert_eq!(outcome(&job), blocked("development_runner_identity_only"));
    assert_unspent(&world, &table, &job).await;
}

#[tokio::test]
async fn an_empty_root_without_its_credential_is_blocked_and_nothing_is_written_for_it() {
    let (world, table) = world("scoring").await;
    // Admit the v2 job while the credential exists, then remove it before
    // execution to verify the runtime pre-reservation zero_skill_bundle_missing defense.
    let operation = "optimization.step".to_owned();
    let store = world.store.clone();
    let admin = world.admin.clone();
    let payload = world.request.clone();
    let queued = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let job = rt.block_on(async {
            ManagementDispatcher::new(store, vec![admin.clone()])
                .unwrap()
                .submit(&admin, &operation, payload)
                .await
                .unwrap()
        });
        drop(rt);
        job
    })
    .await
    .unwrap();
    let pool = sql(&world).await;
    let removed =
        sqlx::query("DELETE FROM objects WHERE kind='artifact' AND id LIKE 'formal-bundle-%'")
            .execute(&pool)
            .await
            .unwrap();
    assert_eq!(removed.rows_affected(), 1);
    pool.close().await;
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    dispatcher.recover_pending().await.unwrap();
    let id = queued.identity().id.to_owned();
    let job = loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(&world.admin, &id).await.unwrap()
        else {
            panic!()
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    let view = dispatcher.status_view(&world.admin, &id).await.unwrap();
    assert_eq!(outcome(&job), blocked("zero_skill_bundle_missing"));
    assert!(matches!(
        view.fee_knowledge,
        ManagementFeeKnowledge::KnownNone
    ));
    assert!(view.pending_fees.as_ref().is_some_and(Vec::is_empty));
    assert_unspent(&world, &table, &job).await;
    let credentials = count(
        &world,
        "SELECT COUNT(*) FROM objects WHERE id LIKE 'formal-bundle-%'",
    )
    .await;
    assert_eq!(credentials, 0);
}

#[tokio::test]
async fn a_tampered_zero_skill_credential_is_blocked_before_any_reservation() {
    let (world, table) = world("scoring").await;
    // Admit the v2 job first, then tamper with the credential before claim to
    // verify the runtime pre-reservation zero_skill_bundle_missing defense.
    let operation = "optimization.step".to_owned();
    let store = world.store.clone();
    let admin = world.admin.clone();
    let payload = world.request.clone();
    let queued = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let job = rt.block_on(async {
            ManagementDispatcher::new(store, vec![admin.clone()])
                .unwrap()
                .submit(&admin, &operation, payload)
                .await
                .unwrap()
        });
        drop(rt);
        job
    })
    .await
    .unwrap();
    let pool = sql(&world).await;
    let (id, raw): (String, String) = sqlx::query_as(
        "SELECT id, body FROM objects WHERE kind='artifact' AND id LIKE 'formal-bundle-%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut body: Value = serde_json::from_str(&raw).unwrap();
    body["bundle"]["skill"]["applicability"] = json!("tampered");
    let updated = serde_json::to_string(&body).unwrap();
    let changed = sqlx::query("UPDATE objects SET body=? WHERE kind='artifact' AND id=?")
        .bind(&updated)
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    pool.close().await;
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    dispatcher.recover_pending().await.unwrap();
    let job_id = queued.identity().id.to_owned();
    let job = loop {
        let VersionedManagementJob::V2(job) =
            dispatcher.status(&world.admin, &job_id).await.unwrap()
        else {
            panic!()
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    let view = dispatcher.status_view(&world.admin, &job_id).await.unwrap();
    assert_eq!(outcome(&job), blocked("zero_skill_bundle_missing"));
    assert!(matches!(
        view.fee_knowledge,
        ManagementFeeKnowledge::KnownNone
    ));
    assert!(view.pending_fees.as_ref().is_some_and(Vec::is_empty));
    assert_unspent(&world, &table, &job).await;
}

/// Verifies both UID 0 refusal (before any reservation or request) and non-zero
/// UID evaluation deterministically on every host via injectable process UIDs
/// (`plan2:H2-11`).
#[tokio::test]
async fn a_root_process_is_unconfigured_before_any_reservation() {
    for (real_uid, effective_uid) in [(0, 0), (0, 1000), (1000, 0), (1000, 1001)] {
        assert!(
            uid_is_refused(real_uid, effective_uid),
            "expected UID refusal for ({real_uid}, {effective_uid})"
        );
    }
    for (real_uid, effective_uid) in [(1, 1), (1000, 1000)] {
        assert!(
            !uid_is_refused(real_uid, effective_uid),
            "expected UID acceptance for ({real_uid}, {effective_uid})"
        );
    }
    let (live_real, live_effective) = OwnedConfigWorkspace::current_process_uids();
    assert_eq!(
        process_uid_is_refused(),
        uid_is_refused(live_real, live_effective)
    );

    for refused_uids in [(|| (0, 0)) as fn() -> (u32, u32), || (0, 1000)] {
        let (world, table) = world("losing").await;
        let runner = std::sync::Arc::new(
            RegisteredDevelopmentRunner::new(
                world.store.clone(),
                Context::new("n", "dev-executor", Role::Worker).unwrap(),
                Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
                "management-development",
                180,
            )
            .unwrap()
            .with_process_uids(refused_uids),
        );
        let (job, view) = run_with_runner(&world, &table, runner).await;
        assert_eq!(outcome(&job), blocked("optimization_backend_unconfigured"));
        assert!(matches!(
            view.fee_knowledge,
            ManagementFeeKnowledge::KnownNone
        ));
        assert!(view.pending_fees.as_ref().is_some_and(Vec::is_empty));
        assert_unspent(&world, &table, &job).await;
    }

    let (world, table) = world("losing").await;
    if uid_is_refused(live_real, live_effective) {
        let job = run(&world, &table).await;
        assert_eq!(outcome(&job), blocked("optimization_backend_unconfigured"));
        assert_unspent(&world, &table, &job).await;
    } else {
        let runner = std::sync::Arc::new(
            RegisteredDevelopmentRunner::new(
                world.store.clone(),
                Context::new("n", "dev-executor", Role::Worker).unwrap(),
                Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
                "management-development",
                180,
            )
            .unwrap()
            .with_process_uids(OwnedConfigWorkspace::current_process_uids),
        );
        let (job, _) = run_with_runner(&world, &table, runner).await;
        assert_evaluated(&world, &job).await;
    }
}
