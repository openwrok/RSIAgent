//! A step is bound to the routing policy that was current when it was accepted
//! and runs on the services of that policy (plan2:AM-49, plan2:RV-139;
//! acceptance plan2:H2-03). Loopback services; no external provider or payment.
#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::{Context, Role, fingerprint, hash, now};
use evo_engine::development::RegisteredDevelopmentRunner;
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementJobState, ManagementJobV2, ManagementOptimizationResultV2,
    ManagementResultV2, VersionedManagementJob,
};
use evo_engine::optimization::{
    ManagementOptimizationRuntime, RoutedOptimizationSettings, RoutedRuntimeFactory,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_engine::stage_router::StageBrokerAccount;
use evo_storage::budget::{BudgetCallReservation, BudgetCallState, BudgetStage, UsageCharge};
use evo_storage::routing::parse_routing_bind_request;
use evo_storage::{Store, sqlx};
use routed_world::{
    PaidWorld, ROUTED_CAP, ROUTED_SLOTS, RoutingTable, authorize, paid_runner, paid_world,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn table(prefix: &str, slots: &[&'static str]) -> RoutingTable {
    RoutingTable::named("n", prefix, prefix, slots, 200, 1_500_000)
}

fn requests(table: &RoutingTable) -> usize {
    table.services.values().map(|service| service.count()).sum()
}

/// The registration of `id` as another build would have stored it.
fn registration_of_build(
    table: &RoutingTable,
    namespace: &str,
    id: &str,
    build: &str,
) -> (String, String) {
    let stored: Value = serde_json::from_str(&table.registrations[id].registration_json).unwrap();
    let mut request = stored.as_object().unwrap().clone();
    for key in [
        "schema",
        "model_digest",
        "pricing_version",
        "transport_code_digest",
    ] {
        request.remove(key);
    }
    request.insert("request_key".into(), json!(format!("register-{id}")));
    let ServiceRegisterRequest::Register(description) =
        parse_service_register_request(&Value::Object(request)).unwrap()
    else {
        panic!("registration expected")
    };
    let record = registration_record(namespace, &description, build).unwrap();
    (record.registration_json, record.registration_digest)
}

async fn register(store: &Store, admin: &Context, table: &RoutingTable, build: Option<&str>) {
    let mut session = store.session().await.unwrap();
    for (id, registration) in &table.registrations {
        let (body, digest) = match build {
            None => (
                registration.registration_json.clone(),
                registration.registration_digest.clone(),
            ),
            Some(build) => registration_of_build(table, admin.namespace(), id, build),
        };
        session
            .insert_service_registration(admin, id, &body, &digest, id, &hash(id.as_bytes()), 1)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
}

/// Binds the policy of `table` as the next binding of the admin's namespace.
async fn bind_built(store: &Store, admin: &Context, table: &RoutingTable, build: &str) {
    let mut session = store.session().await.unwrap();
    let next = session
        .current_routing_binding(admin)
        .await
        .unwrap()
        .map_or(0, |binding| binding.binding_seq);
    let request = parse_routing_bind_request(&json!({
        "request_key": format!("bind-{next}"),
        "expected_current_binding_seq": next,
        "policy": serde_json::to_value(&table.policy).unwrap(),
    }))
    .unwrap();
    session
        .bind_routing_policy(admin, &request, build, 1)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn bind(store: &Store, admin: &Context, table: &RoutingTable) {
    bind_built(store, admin, table, &transport_code_digest()).await;
}

async fn install(store: &Store, admin: &Context, table: &RoutingTable) {
    register(store, admin, table, None).await;
    bind(store, admin, table).await;
}

/// A world whose root budget is at the price version of `table`.
async fn world(table: &RoutingTable) -> PaidWorld {
    let mut world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    world._dir.take_turn();
    world
}

fn settings() -> RoutedOptimizationSettings {
    RoutedOptimizationSettings {
        max_suggestions: 8,
        protected_ranges: vec![],
        allow_rank_call: true,
    }
}

fn account(scope: &str) -> StageBrokerAccount {
    StageBrokerAccount {
        billing_scope: scope.into(),
        actor: "optimizer".into(),
        lease_seconds: 180,
    }
}

fn per_job(world: &PaidWorld) -> ManagementDispatcher {
    per_job_on(world, &world.store)
}

fn per_job_on(world: &PaidWorld, store: &Store) -> ManagementDispatcher {
    let factory = RoutedRuntimeFactory::new(
        paid_runner(store),
        world.journal.clone(),
        settings(),
        account("management-scope"),
    )
    .unwrap();
    ManagementDispatcher::with_optimization_runtime_factory(
        store.clone(),
        vec![world.admin.clone()],
        factory,
    )
    .unwrap()
}

fn current(record: VersionedManagementJob) -> ManagementJobV2 {
    match record {
        VersionedManagementJob::V2(job) => job,
        VersionedManagementJob::V1(_) => panic!("expected a current job"),
    }
}

async fn submit(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    request: &Value,
) -> ManagementJobV2 {
    current(
        dispatcher
            .submit(admin, "optimization.step", request.clone())
            .await
            .unwrap(),
    )
}

async fn finished(dispatcher: &ManagementDispatcher, admin: &Context, id: &str) -> ManagementJobV2 {
    let start = Instant::now();
    loop {
        let job = current(dispatcher.status(admin, id).await.unwrap());
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            return job;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn run(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    request: &Value,
) -> ManagementJobV2 {
    let job = submit(dispatcher, admin, request).await;
    finished(dispatcher, admin, &job.id).await
}

fn keyed(request: &Value, key: &str) -> Value {
    let mut request = request.clone();
    request["request_key"] = json!(key);
    request
}

fn outcome(job: &ManagementJobV2) -> (ManagementJobState, &str, Option<&str>) {
    (job.state, job.step.as_str(), job.error_code.as_deref())
}

/// The step ran to its end: the fixture's candidate does not beat the incumbent.
#[track_caller]
fn assert_completed(job: &ManagementJobV2) {
    assert_eq!(
        outcome(job),
        (
            ManagementJobState::Blocked,
            "optimization_completed",
            Some("keep_incumbent_not_improved")
        )
    );
}

#[track_caller]
fn assert_route(job: &ManagementJobV2, world: &PaidWorld, table: &RoutingTable) {
    let router = table.router(&world.store);
    assert_eq!(
        (
            job.routing_policy_digest.as_deref(),
            job.routing_model_digest.as_deref()
        ),
        (
            Some(router.routing_policy_digest()),
            Some(router.routing_model_digest())
        )
    );
}

async fn calls(world: &PaidWorld) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
        .await
        .unwrap();
    let count = sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    count
}

async fn call_states(world: &PaidWorld) -> Vec<String> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
        .await
        .unwrap();
    let states = sqlx::query_scalar("SELECT state FROM root_budget_calls")
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    states
}

/// Accepts the request on a runtime of its own and ends that runtime, as a
/// process exit would, before any worker has claimed the job. The store hands
/// out its one connection in the order it was asked for.
async fn accepted_only(world: &PaidWorld) -> String {
    let old = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
        .await
        .unwrap();
    let dispatcher = per_job(world);
    let (admin, request) = (world.admin.clone(), world.request.clone());
    old.spawn(async move { submit(&dispatcher, &admin, &request).await });
    let start = Instant::now();
    let (held, id, generation) = loop {
        let held = world.store.session().await.unwrap();
        let job: Option<(String, i64)> = sqlx::query_as(
            "SELECT id,json_extract(body,'$.generation') FROM objects WHERE kind='job'",
        )
        .fetch_optional(&pool)
        .await
        .unwrap();
        if let Some((id, generation)) = job {
            break (held, id, generation);
        }
        held.commit().await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(60), "never accepted");
    };
    assert_eq!(generation, 0, "the worker claimed the job first");
    tokio::task::spawn_blocking(move || old.shutdown_timeout(Duration::from_secs(10)))
        .await
        .unwrap();
    drop(held);
    pool.close().await;
    id
}

#[tokio::test]
async fn a_queued_job_keeps_its_route_across_a_restart() {
    let (a, b) = (table("a", &ROUTED_SLOTS), table("b", &ROUTED_SLOTS));
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let id = accepted_only(&world).await;
    install(&world.store, &world.admin, &b).await;

    let dispatcher = per_job(&world);
    world
        .store
        .recover_interrupted_dispatches(now().unwrap())
        .await
        .unwrap();
    assert_eq!(dispatcher.recover_pending().await.unwrap(), 1);
    let job = finished(&dispatcher, &world.admin, &id).await;
    assert_completed(&job);
    assert_route(&job, &world, &a);
    assert!(requests(&a) > 0);
    assert_eq!(requests(&b), 0);
}

#[tokio::test]
async fn a_replay_returns_the_bound_job_and_later_jobs_take_the_new_route() {
    let (a, b) = (table("a", &ROUTED_SLOTS), table("b", &ROUTED_SLOTS));
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let dispatcher = per_job(&world);
    let first = submit(&dispatcher, &world.admin, &world.request).await;
    assert_route(&first, &world, &a);
    install(&world.store, &world.admin, &b).await;
    let first = finished(&dispatcher, &world.admin, &first.id).await;
    assert_completed(&first);
    assert_route(&first, &world, &a);
    assert_eq!(requests(&b), 0);

    let (sent, reserved) = (requests(&a), calls(&world).await);
    let replay = submit(&dispatcher, &world.admin, &world.request).await;
    assert_eq!(replay.id, first.id);
    assert_route(&replay, &world, &a);
    assert_eq!((requests(&a), calls(&world).await), (sent, reserved));

    let later = submit(&dispatcher, &world.admin, &keyed(&world.request, "later")).await;
    assert_route(&later, &world, &b);
    finished(&dispatcher, &world.admin, &later.id).await;
    assert_eq!(requests(&a), sent);
}

async fn retire(world: &PaidWorld, service_id: &str) {
    let mut session = world.store.session().await.unwrap();
    session
        .retire_service_registration(&world.admin, service_id, "retire", &hash(b"retire"), 2)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn pool(path: &Path) -> sqlx::SqlitePool {
    sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

/// The job ended before anything was reserved or sent.
async fn assert_unspent(world: &PaidWorld, tables: &[&RoutingTable]) {
    assert_eq!(calls(world).await, 0);
    assert!(tables.iter().all(|table| requests(table) == 0));
}

const UNCONFIGURED: (ManagementJobState, &str, Option<&str>) = (
    ManagementJobState::Blocked,
    "optimization_backend_unconfigured",
    Some("optimization_backend_unconfigured"),
);

#[tokio::test]
async fn a_job_without_a_binding_of_its_namespace_is_unconfigured() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    let other = Context::new("other", "admin", Role::Admin).unwrap();
    let foreign = RoutingTable::named("other", "f", "f", &ROUTED_SLOTS, 200, 1_500_000);
    install(&world.store, &other, &foreign).await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_eq!(outcome(&job), UNCONFIGURED);
    assert_eq!(
        (job.routing_policy_digest, job.routing_model_digest),
        (None, None)
    );
    assert_unspent(&world, &[&foreign]).await;

    // With a binding of its own, the namespace takes that one.
    install(&world.store, &world.admin, &a).await;
    let job = run(
        &per_job(&world),
        &world.admin,
        &keyed(&world.request, "own"),
    )
    .await;
    assert_completed(&job);
    assert_route(&job, &world, &a);
    assert_eq!(requests(&foreign), 0);
}

#[tokio::test]
async fn a_policy_without_a_reflection_service_is_unconfigured() {
    let a = table("a", &["ranking"]);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_eq!(outcome(&job), UNCONFIGURED);
    assert!(job.routing_policy_digest.is_some());
    assert_unspent(&world, &[&a]).await;
}

#[tokio::test]
async fn a_retired_service_fails_the_job_under_its_own_code() {
    let a = pooled("wide", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    retire(&world, "a-ranking").await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_failed_at_ranking(&job);
    assert_only_reflection_paid(&world, &a).await;
}

/// A table whose reflection answers leave the pool that `model` names.
fn pooled(model: &str, slots: &[&'static str]) -> RoutingTable {
    RoutingTable::named("n", "a", model, slots, 200, 1_500_000)
}

/// The step ran up to its ranking: the reservation of that call was refused.
#[track_caller]
fn assert_failed_at_ranking(job: &ManagementJobV2) {
    assert_eq!(
        outcome(job),
        (
            ManagementJobState::Failed,
            "optimization_completed",
            Some("routing_service_retired")
        )
    );
}

/// Both reflection calls are settled and charged; ranking holds no row and was
/// asked nothing.
async fn assert_only_reflection_paid(world: &PaidWorld, table: &RoutingTable) {
    assert_eq!(table.services["reflection"].count(), 2);
    assert_eq!(table.services["ranking"].count(), 0);
    let pool = pool(&world.path).await;
    let rows: Vec<(String, String, i64)> =
        sqlx::query_as("SELECT stage,state,COALESCE(actual_cost_micros,0) FROM root_budget_calls")
            .fetch_all(&pool)
            .await
            .unwrap();
    pool.close().await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter().all(|(stage, state, cost)| {
            stage == "reflection" && state == "finalized" && *cost > 0
        }),
        "{rows:?}"
    );
    let root = world
        .store
        .root_budget(&world.admin, "management-scope")
        .await
        .unwrap()
        .unwrap();
    let charged: i64 = rows.iter().map(|(_, _, cost)| cost).sum();
    assert_eq!((root.reserved_micros, root.spent_micros), (0, charged));
}

#[tokio::test]
async fn a_pool_within_the_final_selection_never_needs_its_retired_ranking_service() {
    // Four edits reach the compiler, which refuses them: the fixture's parent is
    // empty, so each of its three fields takes one insert.
    for (model, code) in [
        ("two", "keep_incumbent_not_improved"),
        ("four", "edit_compile_failed"),
    ] {
        let a = pooled(model, &ROUTED_SLOTS);
        let world = world(&a).await;
        install(&world.store, &world.admin, &a).await;
        retire(&world, "a-ranking").await;
        let job = run(&per_job(&world), &world.admin, &world.request).await;
        assert_eq!(
            outcome(&job),
            (
                ManagementJobState::Blocked,
                "optimization_completed",
                Some(code)
            ),
            "{model}"
        );
        assert_eq!(a.services["reflection"].count(), 2);
        assert_eq!(a.services["ranking"].count(), 0);
    }
}

#[tokio::test]
async fn a_pool_of_five_fails_at_the_ranking_of_a_retired_service() {
    let a = pooled("five", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    retire(&world, "a-ranking").await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_failed_at_ranking(&job);
    assert_only_reflection_paid(&world, &a).await;
}

#[tokio::test]
async fn a_ranking_service_retired_during_the_step_fails_it_at_the_ranking() {
    let a = pooled("five", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let (arrived, release) = a.services["reflection"].hold_next();
    let dispatcher = per_job(&world);
    let id = submit(&dispatcher, &world.admin, &world.request).await.id;
    tokio::task::spawn_blocking(move || arrived.recv().unwrap())
        .await
        .unwrap();
    retire(&world, "a-ranking").await;
    release.send(()).unwrap();
    let job = finished(&dispatcher, &world.admin, &id).await;
    assert_failed_at_ranking(&job);
    assert_only_reflection_paid(&world, &a).await;
}

/// A policy that routes no ranking is not one whose ranking was retired: its
/// batches may not leave more than the final selection.
#[tokio::test]
async fn a_policy_without_a_ranking_service_never_reports_a_retirement() {
    let a = pooled("five", &["reflection", "merge", "consolidation"]);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Blocked,
            "optimization_completed",
            Some("suggestion_shape_invalid")
        )
    );
    assert_eq!(a.services["ranking"].count(), 0);
}

/// The answer is refused after its call was paid for: the call stays settled.
#[tokio::test]
async fn a_field_name_carrying_a_null_is_refused_with_its_calls_settled() {
    let a = pooled("nulled", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Blocked,
            "optimization_completed",
            Some("suggestion_shape_invalid")
        )
    );
    let progress = job.optimization.as_ref().unwrap();
    assert!(
        progress
            .stages
            .iter()
            .all(|stage| stage.kind != "edit_compiled")
    );
    assert!(a.services["reflection"].count() > 0);
    assert_eq!(requests(&a), a.services["reflection"].count());
    let pool = pool(&world.path).await;
    let rows: Vec<(String, String, i64)> =
        sqlx::query_as("SELECT stage,state,COALESCE(actual_cost_micros,0) FROM root_budget_calls")
            .fetch_all(&pool)
            .await
            .unwrap();
    pool.close().await;
    assert_eq!(rows.len(), requests(&a), "{rows:?}");
    assert!(
        rows.iter().all(|(stage, state, cost)| {
            stage == "reflection" && state == "finalized" && *cost > 0
        }),
        "{rows:?}"
    );
    let root = world
        .store
        .root_budget(&world.admin, "management-scope")
        .await
        .unwrap()
        .unwrap();
    let charged: i64 = rows.iter().map(|(_, _, cost)| cost).sum();
    assert_eq!((root.reserved_micros, root.spent_micros), (0, charged));
}

#[tokio::test]
async fn a_registration_of_another_build_fails_the_job_under_its_own_code() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    let build = hash(b"another build");
    register(&world.store, &world.admin, &a, Some(&build)).await;
    bind_built(&world.store, &world.admin, &a, &build).await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Failed,
            "failed",
            Some("routing_service_code_changed")
        )
    );
    assert_unspent(&world, &[&a]).await;
}

/// A fixed runtime cannot run a job that is bound to another policy.
#[tokio::test]
async fn a_fixed_runtime_refuses_a_job_bound_to_another_route() {
    let (a, b) = (table("a", &ROUTED_SLOTS), table("b", &ROUTED_SLOTS));
    let world = world(&a).await;
    install(&world.store, &world.admin, &b).await;
    let runtime = ManagementOptimizationRuntime::routed(
        a.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        settings(),
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    let job = run(&dispatcher, &world.admin, &world.request).await;
    assert_eq!(outcome(&job), UNCONFIGURED);
    assert_route(&job, &world, &b);
    assert_unspent(&world, &[&a, &b]).await;
}

/// The old root refuses the call at the new price, as it refuses any request the
/// broker is not configured for: reserved, then released without being sent.
#[tokio::test]
async fn a_new_price_needs_a_new_root() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    let dearer = RoutingTable::named("n", "d", "d", &ROUTED_SLOTS, 200, 1_600_000);
    assert_ne!(dearer.price_version(), a.price_version());
    install(&world.store, &world.admin, &dearer).await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Blocked,
            "optimization_completed",
            Some("model_rejected_unauthorized")
        )
    );
    assert_eq!(requests(&dearer), 0);
    let root = world
        .store
        .root_budget(&world.admin, "management-scope")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((root.reserved_micros, root.spent_micros), (0, 0));
    assert_eq!(call_states(&world).await, ["released"]);

    let environment = world.request["compiler"]["environment_digest"]
        .as_str()
        .unwrap();
    authorize(
        &world.store,
        &world.admin,
        "repriced",
        &dearer.price_version(),
        ROUTED_CAP,
        environment,
    )
    .await;
    let runner = Arc::new(
        RegisteredDevelopmentRunner::new(
            world.store.clone(),
            Context::new("n", "dev-executor", Role::Worker).unwrap(),
            Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
            "repriced-development",
            180,
        )
        .unwrap(),
    );
    let factory = RoutedRuntimeFactory::new(
        runner,
        world.journal.clone(),
        settings(),
        account("repriced-scope"),
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime_factory(
        world.store.clone(),
        vec![world.admin.clone()],
        factory,
    )
    .unwrap();
    let mut request = keyed(&world.request, "repriced");
    request["development_control_id"] = json!("repriced-development");
    let job = run(&dispatcher, &world.admin, &request).await;
    assert_completed(&job);
    assert_route(&job, &world, &dearer);
    assert!(requests(&dearer) > 0);
}

/// Only the stages the step is about to use are judged.
#[tokio::test]
async fn a_retirement_in_a_slot_the_step_does_not_use_changes_nothing() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    retire(&world, "a-consolidation").await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_completed(&job);
    assert!(requests(&a) > 0);
}

#[tokio::test]
async fn a_retired_reflection_service_fails_the_job_before_any_reservation() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    retire(&world, "a-reflection").await;
    let job = run(&per_job(&world), &world.admin, &world.request).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Failed,
            "failed",
            Some("routing_service_retired")
        )
    );
    assert_unspent(&world, &[&a]).await;
}

/// The digests written at acceptance stand: a runtime that names others is
/// refused before anything is reserved.
#[tokio::test]
async fn a_fixed_runtime_of_other_models_never_rewrites_the_job() {
    let a = table("a", &ROUTED_SLOTS);
    // The same service ids at the same prices, so the same policy and price set.
    let twin = RoutingTable::named("n", "a", "twin", &ROUTED_SLOTS, 200, 1_500_000);
    assert_eq!(twin.price_version(), a.price_version());
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let runtime = ManagementOptimizationRuntime::routed(
        twin.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        settings(),
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    let job = run(&dispatcher, &world.admin, &world.request).await;
    assert_eq!(outcome(&job), UNCONFIGURED);
    assert_route(&job, &world, &a);
    assert_unspent(&world, &[&a, &twin]).await;
}

#[tokio::test]
async fn a_job_whose_model_digest_differs_from_its_route_is_not_run() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let id = accepted_only(&world).await;
    let stored = hash(b"another model set");
    let pool = pool(&world.path).await;
    sqlx::query("UPDATE objects SET body=json_set(body,'$.routing_model_digest',?) WHERE id=?")
        .bind(&stored)
        .bind(&id)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let dispatcher = per_job(&world);
    assert_eq!(dispatcher.recover_pending().await.unwrap(), 1);
    let job = finished(&dispatcher, &world.admin, &id).await;
    assert_eq!(
        outcome(&job),
        (ManagementJobState::Failed, "failed", Some("conflict"))
    );
    assert_eq!(job.routing_model_digest, Some(stored));
    assert_eq!(
        job.routing_policy_digest.as_deref(),
        Some(a.router(&world.store).routing_policy_digest())
    );
    assert_unspent(&world, &[&a]).await;
}

/// A copy of the database, taken while the first call of a step is held at the
/// service: the call is dispatched and the job is running. The original then
/// runs to its end.
async fn copied_at_the_first_send(world: &PaidWorld, table: &RoutingTable) -> (String, PathBuf) {
    let (arrived, release) = table.services["reflection"].hold_next();
    let dispatcher = per_job(world);
    let id = submit(&dispatcher, &world.admin, &world.request).await.id;
    tokio::task::spawn_blocking(move || arrived.recv().unwrap())
        .await
        .unwrap();
    let copy = copied(world, "ended.sqlite3").await;
    release.send(()).unwrap();
    finished(&dispatcher, &world.admin, &id).await;
    (id, copy)
}

async fn copied(world: &PaidWorld, name: &str) -> PathBuf {
    let copy = world.path.with_file_name(name);
    let original = pool(&world.path).await;
    sqlx::query("VACUUM INTO ?")
        .bind(copy.to_str().unwrap())
        .execute(&original)
        .await
        .unwrap();
    original.close().await;
    copy
}

/// The database of a process that ended after it reserved its first call and
/// before it sent it: the copy's row is put back to the state before the
/// dispatch.
async fn ended_before_the_first_send(world: &PaidWorld, table: &RoutingTable) -> (String, PathBuf) {
    let (id, copy) = copied_at_the_first_send(world, table).await;
    let copied = pool(&copy).await;
    let rows = sqlx::query(
        "UPDATE root_budget_calls
            SET state='reserved',dispatch_id=NULL,dispatched_at=NULL,execution_closed=1",
    )
    .execute(&copied)
    .await
    .unwrap();
    assert_eq!(rows.rows_affected(), 1);
    copied.close().await;
    (id, copy)
}

/// Stores the same services at `path` as another build would have.
async fn registered_by_another_build(path: &Path, admin: &Context, table: &RoutingTable) {
    let store = Store::open(path).await.unwrap();
    let raw = pool(path).await;
    sqlx::query("DELETE FROM model_service_registrations")
        .execute(&raw)
        .await
        .unwrap();
    raw.close().await;
    register(&store, admin, table, Some(&hash(b"another build"))).await;
}

/// The state and dispatch id of every budget call stored at `path`.
async fn rows(path: &Path) -> Vec<(String, Option<String>)> {
    let pool = pool(path).await;
    let rows = sqlx::query_as("SELECT state,dispatch_id FROM root_budget_calls")
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    rows
}

const RESERVED: &str = "reserved";
const CANCELLED: &str = "cancelled";

/// Starts over on `path`.
async fn restarted(world: &PaidWorld, path: &Path, id: &str) -> (ManagementJobV2, Store) {
    let store = Store::open(path).await.unwrap();
    store
        .recover_interrupted_dispatches(now().unwrap())
        .await
        .unwrap();
    let dispatcher = per_job_on(world, &store);
    assert_eq!(dispatcher.recover_pending().await.unwrap(), 1);
    let job = finished(&dispatcher, &world.admin, id).await;
    (job, store)
}

async fn assert_nothing_held(store: &Store, admin: &Context) {
    let root = store
        .root_budget(admin, "management-scope")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((root.reserved_micros, root.spent_micros), (0, 0));
}

#[tokio::test]
async fn a_recovered_step_of_another_build_fails_and_gives_its_reservation_back() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let (id, copy) = ended_before_the_first_send(&world, &a).await;
    registered_by_another_build(&copy, &world.admin, &a).await;
    assert_eq!(rows(&copy).await, [(RESERVED.into(), None)]);

    let sent = requests(&a);
    let (job, store) = restarted(&world, &copy, &id).await;
    assert_eq!(
        outcome(&job),
        (
            ManagementJobState::Failed,
            "failed",
            Some("routing_service_code_changed")
        )
    );
    assert_eq!(rows(&copy).await, [(CANCELLED.into(), None)]);
    assert_nothing_held(&store, &world.admin).await;
    assert_eq!(requests(&a), sent);
}

/// Only a changed build renames the outcome of a restart: a service retired
/// while the process was down does not.
#[tokio::test]
async fn a_recovered_step_of_a_retired_service_ends_as_a_lost_worker() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let (id, copy) = ended_before_the_first_send(&world, &a).await;
    let down = Store::open(&copy).await.unwrap();
    let mut session = down.session().await.unwrap();
    session
        .retire_service_registration(&world.admin, "a-reflection", "retire", &hash(b"retire"), 2)
        .await
        .unwrap();
    session.commit().await.unwrap();
    drop(down);
    assert_eq!(rows(&copy).await, [(RESERVED.into(), None)]);

    let sent = requests(&a);
    let (job, store) = restarted(&world, &copy, &id).await;
    assert_eq!(job.error_code.as_deref(), Some("management_worker_exited"));
    assert_eq!(rows(&copy).await, [(CANCELLED.into(), None)]);
    assert_nothing_held(&store, &world.admin).await;
    assert_eq!(requests(&a), sent);
}

#[tokio::test]
async fn a_recovered_step_of_this_build_ends_as_a_lost_worker() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let (id, copy) = ended_before_the_first_send(&world, &a).await;
    let sent = requests(&a);
    let (job, store) = restarted(&world, &copy, &id).await;
    assert_eq!(job.error_code.as_deref(), Some("management_worker_exited"));
    assert_nothing_held(&store, &world.admin).await;
    assert_eq!(requests(&a), sent);
}

/// What the step committed stands: only the job's own last write is missing. The
/// step's terminal fact is written together with the job's move to `draining`.
#[tokio::test]
async fn a_recovered_step_that_committed_its_outcome_keeps_it_under_another_build() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    // Every write that would end the job is refused.
    let raw = pool(&world.path).await;
    sqlx::query(
        "CREATE TRIGGER stop_job_finish BEFORE INSERT ON objects
          WHEN NEW.kind='job'
           AND json_extract(NEW.body,'$.state') NOT IN ('queued','running','draining')
          BEGIN SELECT RAISE(ABORT,'injected-job-stop'); END",
    )
    .execute(&raw)
    .await
    .unwrap();
    let id = submit(&per_job(&world), &world.admin, &world.request)
        .await
        .id;
    let start = Instant::now();
    loop {
        // In line behind the worker's writes, like every other reader.
        let held = world.store.session().await.unwrap();
        let terminal: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM objects WHERE kind='artifact'
              AND json_extract(body,'$.kind')='step_completed'",
        )
        .fetch_one(&raw)
        .await
        .unwrap();
        held.commit().await.unwrap();
        if terminal > 0 {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "never terminal");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let copy = copied(&world, "committed.sqlite3").await;
    raw.close().await;
    let copied = pool(&copy).await;
    sqlx::query("DROP TRIGGER stop_job_finish")
        .execute(&copied)
        .await
        .unwrap();
    let state: String =
        sqlx::query_scalar("SELECT json_extract(body,'$.state') FROM objects WHERE kind='job'")
            .fetch_one(&copied)
            .await
            .unwrap();
    assert_eq!(state, "draining");
    copied.close().await;
    registered_by_another_build(&copy, &world.admin, &a).await;

    let sent = requests(&a);
    let (job, _store) = restarted(&world, &copy, &id).await;
    assert_completed(&job);
    assert_eq!(requests(&a), sent);
}

/// A call that was sent and never answered is neither given back nor sent
/// again: the job drains until the call is reconciled, then ends under the code
/// of the changed build.
#[tokio::test]
async fn a_recovered_step_of_another_build_drains_until_its_sent_call_is_reconciled() {
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let (id, copy) = copied_at_the_first_send(&world, &a).await;
    registered_by_another_build(&copy, &world.admin, &a).await;
    let sent = requests(&a);

    let store = Store::open(&copy).await.unwrap();
    let recovered = store
        .recover_interrupted_dispatches(now().unwrap())
        .await
        .unwrap();
    assert_eq!(recovered.len(), 1);
    let dispatcher = per_job_on(&world, &store);
    assert_eq!(dispatcher.recover_pending().await.unwrap(), 1);
    let start = Instant::now();
    let draining = loop {
        let job = current(dispatcher.status(&world.admin, &id).await.unwrap());
        if job.state == ManagementJobState::Draining {
            break job;
        }
        assert_eq!(job.state, ManagementJobState::Running, "{job:?}");
        assert!(start.elapsed() < Duration::from_secs(60), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        draining.error_code.as_deref(),
        Some("routing_service_code_changed")
    );
    let call = store
        .budget_call(&world.admin, "management-scope", &recovered[0].call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Uncertain);
    let root = store
        .root_budget(&world.admin, "management-scope")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (root.reserved_micros, root.spent_micros),
        (call.reserved_micros, 0)
    );

    store
        .reconcile_budget_call_cost(
            &world.admin,
            "management-scope",
            &recovered[0].call_id,
            &UsageCharge {
                amount_micros: 1,
                currency: "USD".into(),
                pricing_version: a.price_version(),
                provider_request_id: "reconciled-provider".into(),
                usage_record_id: "reconciled-usage".into(),
                output_digest: Some(hash(b"reconciled")),
            },
            now().unwrap(),
        )
        .await
        .unwrap();
    // The supervisor reads the calls again on its own period.
    let job = finished(&dispatcher, &world.admin, &id).await;
    assert_eq!(
        (job.state, job.error_code.as_deref()),
        (
            ManagementJobState::Failed,
            Some("routing_service_code_changed")
        )
    );
    assert_eq!(job.step, "worker_exited_before_commit");
    assert_eq!(requests(&a), sent);
}

/// A job that ends after its claim without building a runtime still ends on its
/// ledger when its group already holds a row (plan2:D-122).
#[tokio::test]
async fn an_ending_after_the_claim_takes_a_foreign_row_into_the_ledger_closing() {
    for (retired, own_code) in [
        (false, "optimization_backend_unconfigured"),
        (true, "routing_service_retired"),
    ] {
        let a = table("a", &ROUTED_SLOTS);
        let world = world(&a).await;
        if retired {
            install(&world.store, &world.admin, &a).await;
        }
        let id = accepted_only(&world).await;
        if retired {
            retire(&world, "a-reflection").await;
        }
        let identity = fingerprint(&("n", world.admin.actor(), &id)).unwrap();
        world
            .store
            .reserve_budget_call(
                &world.admin,
                &BudgetCallReservation {
                    billing_scope: "management-scope".into(),
                    call_id: "foreign-call".into(),
                    dispatch_group_id: format!("management-episode-{identity}"),
                    stage: BudgetStage::Reflection,
                    actual_input_digest: hash(b"foreign"),
                    request_artifact: None,
                    max_cost_micros: 2,
                    lease_token: "foreign-lease".into(),
                    lease_until: 1001,
                    now: 1000,
                },
            )
            .await
            .unwrap();
        let dispatcher = per_job(&world);
        assert_eq!(dispatcher.recover_pending().await.unwrap(), 1);
        let job = finished(&dispatcher, &world.admin, &id).await;
        assert_eq!(
            outcome(&job),
            (
                ManagementJobState::Blocked,
                "optimization_ledger_unbalanced",
                Some("foreign_ledger_call")
            ),
            "{own_code}"
        );
        assert_eq!(job.generation, 1, "the job was claimed");
        let Some(ManagementResultV2::Optimization(
            ManagementOptimizationResultV2::OptimizationLedgerUnbalanced {
                foreign_calls,
                missing_calls,
            },
        )) = &job.result
        else {
            panic!("expected the two call lists: {job:?}");
        };
        assert_eq!(
            foreign_calls
                .iter()
                .map(|call| (call.call_id.as_str(), call.state))
                .collect::<Vec<_>>(),
            [("foreign-call", BudgetCallState::Released)]
        );
        assert!(missing_calls.is_empty());
        let codes: Vec<&str> = job
            .diagnostics
            .iter()
            .map(|one| one.code.as_str())
            .collect();
        assert_eq!(codes, [own_code]);
        assert_eq!(requests(&a), 0);
        assert_eq!(call_states(&world).await, ["released"]);
        let mut session = world.store.session().await.unwrap();
        let usage = session
            .capacity_usage_v41(now().unwrap() as u64)
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert_eq!(usage.concurrent_dispatches, 0);
    }
}
