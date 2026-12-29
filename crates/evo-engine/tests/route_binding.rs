//! A step is bound to the routing policy that was current when it was accepted
//! and runs on the services of that policy (plan2:AM-49, plan2:RV-139;
//! acceptance plan2:H2-03). Loopback services; no external provider or payment.
#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::{Context, Role, hash, now};
use evo_engine::development::RegisteredDevelopmentRunner;
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementJobState, ManagementJobV2, VersionedManagementJob,
};
use evo_engine::optimization::{
    ManagementOptimizationRuntime, RoutedOptimizationSettings, RoutedRuntimeFactory,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_engine::stage_router::StageBrokerAccount;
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
    paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await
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
        max_cost_micros: ROUTED_CAP,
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
    let a = table("a", &ROUTED_SLOTS);
    let world = world(&a).await;
    install(&world.store, &world.admin, &a).await;
    let mut session = world.store.session().await.unwrap();
    session
        .retire_service_registration(&world.admin, "a-ranking", "retire", &hash(b"retire"), 2)
        .await
        .unwrap();
    session.commit().await.unwrap();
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

/// The database of a process that ended after it reserved its first call and
/// before it sent it. It is copied while the call is held at the service, and
/// the copy's row is put back to the state before the dispatch.
async fn ended_before_the_first_send(world: &PaidWorld, table: &RoutingTable) -> (String, PathBuf) {
    let (arrived, release) = table.services["reflection"].hold_next();
    let dispatcher = per_job(world);
    let id = submit(&dispatcher, &world.admin, &world.request).await.id;
    tokio::task::spawn_blocking(move || arrived.recv().unwrap())
        .await
        .unwrap();
    let copy = world.path.with_file_name("ended.sqlite3");
    let original = pool(&world.path).await;
    sqlx::query("VACUUM INTO ?")
        .bind(copy.to_str().unwrap())
        .execute(&original)
        .await
        .unwrap();
    original.close().await;
    release.send(()).unwrap();
    finished(&dispatcher, &world.admin, &id).await;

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
    // The same services, as another build registered them.
    let store = Store::open(&copy).await.unwrap();
    let raw = pool(&copy).await;
    sqlx::query("DELETE FROM model_service_registrations")
        .execute(&raw)
        .await
        .unwrap();
    raw.close().await;
    register(&store, &world.admin, &a, Some(&hash(b"another build"))).await;
    drop(store);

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
