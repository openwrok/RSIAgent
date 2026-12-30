//! `budget.root.amend` through the management dispatcher: the answer, the
//! refusals with their status and code, replay, and what a tightened or stopped
//! root still allows (plan2:AM-28, plan2:AM-37; acceptance plan2:H2-07).
//! Local storage and loopback services; no external provider or payment.
#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::evaluation::{Money, OptimizationBudgetPlan, RootStageBudgetPlanV1};
use evo_core::{Context, Error, Role, hash, now};
use evo_engine::development::RegisteredDevelopmentRunner;
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementJobState, ManagementJobV2, ManagementOutcome,
    VersionedManagementJob, command_refusal,
};
use evo_engine::optimization::{RoutedOptimizationSettings, RoutedRuntimeFactory};
use evo_engine::stage_router::StageBrokerAccount;
use evo_storage::budget::{
    BudgetCallFence, BudgetCallRecord, BudgetCallReservation, BudgetPreDispatchRefusal,
    BudgetStage, UsageCharge,
};
use evo_storage::routing::parse_routing_bind_request;
use evo_storage::{Store, sqlx};
use routed_world::{
    PaidWorld, ROUTED_CAP, ROUTED_SLOTS, RoutingTable, authorize, paid_runner, paid_world,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const OPERATION: &str = "budget.root.amend";
const SCOPE: &str = "scope-1";

fn admin() -> Context {
    Context::new("n", "admin", Role::Admin).unwrap()
}

fn worker() -> Context {
    Context::new("n", "worker", Role::Worker).unwrap()
}

/// The payload that authorizes `scope` with a total of 1000 and a cap of 100.
fn authorization(key: &str, scope: &str) -> Value {
    json!({
        "schema_version": "rsia.management.budget_root_authorize.v1",
        "request_key": key,
        "root_budget_id": format!("root-{scope}"),
        "billing_scope": scope,
        "allowed_namespaces": ["n"],
        "currency": "USD",
        "pricing_version": "price-v1",
        "payment_subject": "payer-1",
        "authorization_receipt_digest": hash(b"receipt"),
        "per_call_cap_micros": 100,
        "total_limit_micros": 1000,
    })
}

struct World {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    dispatcher: ManagementDispatcher,
}

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin()]).unwrap();
    let world = World {
        _dir: dir,
        path,
        store,
        dispatcher,
    };
    let job = run(
        &world.dispatcher,
        "budget.root.authorize",
        authorization("authorize", SCOPE),
    )
    .await;
    assert_eq!(job.state, ManagementJobState::Succeeded, "{job:?}");
    world
}

fn current(record: VersionedManagementJob) -> ManagementJobV2 {
    match record {
        VersionedManagementJob::V2(job) => job,
        VersionedManagementJob::V1(_) => panic!("expected a current job"),
    }
}

async fn finished(dispatcher: &ManagementDispatcher, id: &str) -> ManagementJobV2 {
    let start = Instant::now();
    loop {
        let job = current(dispatcher.status(&admin(), id).await.unwrap());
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

async fn submit(
    dispatcher: &ManagementDispatcher,
    operation: &str,
    payload: Value,
) -> ManagementJobV2 {
    current(
        dispatcher
            .submit(&admin(), operation, payload)
            .await
            .unwrap(),
    )
}

async fn run(
    dispatcher: &ManagementDispatcher,
    operation: &str,
    payload: Value,
) -> ManagementJobV2 {
    let job = submit(dispatcher, operation, payload).await;
    finished(dispatcher, &job.id).await
}

async fn amend(
    dispatcher: &ManagementDispatcher,
    payload: Value,
) -> Result<Value, (u16, &'static str)> {
    match dispatcher.execute(&admin(), OPERATION, payload).await {
        Ok(ManagementOutcome::Command(value)) => Ok(value),
        Ok(ManagementOutcome::Job(_)) => panic!("a synchronous command made a job"),
        Err(error) => match command_refusal(OPERATION, error) {
            Ok(refusal) => {
                assert_eq!(refusal.details, None);
                Err((refusal.status, refusal.code))
            }
            // The HTTP layer answers this as every other route does.
            Err(Error::NotFound) => Err((404, "not_found")),
            Err(other) => panic!("unregistered refusal {other:?}"),
        },
    }
}

fn tighten(key: &str, total: Option<i64>, per_call: Option<i64>) -> Value {
    let mut payload = json!({"request_key": key, "billing_scope": SCOPE, "reason": "shrink"});
    if let Some(total) = total {
        payload["new_total_limit_micros"] = json!(total);
    }
    if let Some(per_call) = per_call {
        payload["new_per_call_cap_micros"] = json!(per_call);
    }
    payload
}

fn stop(key: &str, scope: &str) -> Value {
    json!({"request_key": key, "billing_scope": scope, "stop": true, "reason": "halt"})
}

fn answer(scope: &str, total: i64, cap: i64, stopped: bool, count: u32, replayed: bool) -> Value {
    json!({"billing_scope": scope, "total_limit_micros": total, "per_call_cap_micros": cap,
           "stopped": stopped, "limit_amend_count": count, "replayed": replayed})
}

async fn pool(path: &Path) -> sqlx::SqlitePool {
    sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

async fn texts(path: &Path, sql: String) -> Vec<String> {
    let pool = pool(path).await;
    let rows = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    rows
}

/// Every column of every row a refusal or a replay must leave as it was.
async fn ledger(path: &Path) -> Vec<Vec<String>> {
    let mut tables = Vec::new();
    for table in [
        "root_budgets",
        "root_budget_events",
        "audit",
        "root_budget_calls",
    ] {
        let columns = texts(
            path,
            format!("SELECT name FROM pragma_table_info('{table}')"),
        )
        .await
        .iter()
        .map(|column| format!("quote(\"{column}\")"))
        .collect::<Vec<_>>()
        .join("||','||");
        tables.push(texts(path, format!("SELECT {columns} FROM {table} ORDER BY 1")).await);
    }
    tables
}

/// Total, cap, stopped, spent and reserved of `scope`.
async fn root(store: &Store, scope: &str) -> (i64, i64, bool, i64, i64) {
    let root = store.root_budget(&admin(), scope).await.unwrap().unwrap();
    (
        root.total_limit_micros,
        root.per_call_cap_micros,
        root.stopped,
        root.spent_micros,
        root.reserved_micros,
    )
}

/// Kind, time and details of the events this operation and a stop write.
async fn events(path: &Path) -> Vec<(String, i64, Value)> {
    let pool = pool(path).await;
    let rows: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT event_kind,event_at,details FROM root_budget_events
         WHERE event_kind IN ('limit_amend','stop_amend','root_stopped') ORDER BY seq",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    rows.into_iter()
        .map(|(kind, at, details)| (kind, at, serde_json::from_str(&details).unwrap()))
        .collect()
}

fn reservation(scope: &str, call_id: &str, amount: i64) -> BudgetCallReservation {
    let at = now().unwrap();
    BudgetCallReservation {
        billing_scope: scope.into(),
        call_id: call_id.into(),
        dispatch_group_id: format!("group-{call_id}"),
        stage: BudgetStage::Reflection,
        actual_input_digest: hash(call_id.as_bytes()),
        request_artifact: None,
        max_cost_micros: amount,
        lease_token: format!("lease-{call_id}"),
        lease_until: at + 600,
        now: at,
    }
}

fn fence(call: &BudgetCallRecord) -> BudgetCallFence {
    BudgetCallFence {
        billing_scope: call.billing_scope.clone(),
        call_id: call.call_id.clone(),
        actual_input_digest: call.actual_input_digest.clone(),
        lease_token: call.lease_token.clone(),
        lease_epoch: call.lease_epoch,
        now: now().unwrap(),
    }
}

async fn dispatched(store: &Store, call_id: &str, amount: i64) -> BudgetCallRecord {
    let call = store
        .reserve_budget_call(&worker(), &reservation(SCOPE, call_id, amount))
        .await
        .unwrap();
    store
        .begin_budget_dispatch(&worker(), &fence(&call))
        .await
        .unwrap();
    call
}

async fn settle(store: &Store, call: &BudgetCallRecord, amount: i64) {
    let charge = UsageCharge {
        amount_micros: amount,
        currency: "USD".into(),
        pricing_version: "price-v1".into(),
        provider_request_id: format!("provider-{}", call.call_id),
        usage_record_id: format!("usage-{}", call.call_id),
        output_digest: Some(hash(b"output")),
    };
    store
        .finalize_budget_call(&worker(), &fence(call), &charge)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_amendment_answers_with_the_new_limits_and_records_them() {
    let world = world().await;
    let before = ledger(&world.path).await;
    let started = now().unwrap();
    for (payload, expected) in [
        (
            tighten("total", Some(900), None),
            answer(SCOPE, 900, 100, false, 1, false),
        ),
        (
            tighten("cap", None, Some(80)),
            answer(SCOPE, 900, 80, false, 2, false),
        ),
        (
            tighten("both", Some(500), Some(50)),
            answer(SCOPE, 500, 50, false, 3, false),
        ),
        (stop("stop", SCOPE), answer(SCOPE, 500, 50, true, 3, false)),
    ] {
        assert_eq!(amend(&world.dispatcher, payload).await, Ok(expected));
    }
    let ended = now().unwrap();
    assert_eq!(root(&world.store, SCOPE).await, (500, 50, true, 0, 0));

    let events = events(&world.path).await;
    let kinds: Vec<_> = events.iter().map(|event| event.0.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "limit_amend",
            "limit_amend",
            "limit_amend",
            "stop_amend",
            "root_stopped"
        ]
    );
    assert!(
        events
            .iter()
            .all(|event| (started..=ended).contains(&event.1))
    );
    let limits: Vec<_> = events[..4]
        .iter()
        .map(|(_, _, details)| {
            [
                "old_total",
                "new_total",
                "old_per_call_cap",
                "new_per_call_cap",
                "limit_amend_count",
            ]
            .map(|key| details[key].as_i64().unwrap())
        })
        .collect();
    assert_eq!(
        limits,
        [
            [1000, 900, 100, 100, 1],
            [900, 900, 100, 80, 2],
            [900, 500, 80, 50, 3],
            [500, 500, 50, 50, 3],
        ]
    );
    assert_eq!(ledger(&world.path).await[2].len(), before[2].len() + 4);
}

/// No raised limit is admitted, whatever else the request does.
#[tokio::test]
async fn a_refused_amendment_answers_its_code_and_writes_nothing() {
    let world = world().await;
    let settled = dispatched(&world.store, "settled", 10).await;
    settle(&world.store, &settled, 10).await;
    world
        .store
        .reserve_budget_call(&worker(), &reservation(SCOPE, "open", 60))
        .await
        .unwrap();
    amend(&world.dispatcher, tighten("first", Some(900), Some(90)))
        .await
        .unwrap();
    let before = ledger(&world.path).await;

    let good = tighten("k", Some(800), None);
    let with = |key: &str, value: Value| {
        let mut body = good.clone();
        body[key] = value;
        body
    };
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("reason");
    let mixed = |key: &str| {
        let mut body = stop("k", SCOPE);
        body[key] = json!(50);
        body
    };
    let elsewhere = |key: &str| {
        let mut body = tighten(key, Some(800), None);
        body["billing_scope"] = json!("absent");
        body
    };
    let mut cases = vec![
        (with("extra", json!(1)), 400, "invalid_input"),
        (missing, 400, "invalid_input"),
        (
            with("new_per_call_cap_micros", Value::Null),
            400,
            "invalid_input",
        ),
        (with("stop", json!(false)), 400, "invalid_input"),
        (tighten("k", None, None), 400, "invalid_input"),
        (tighten("k", Some(900), None), 400, "invalid_input"),
        (tighten("k", None, Some(90)), 400, "invalid_input"),
        (tighten("k", Some(901), None), 400, "invalid_input"),
        (tighten("k", None, Some(91)), 400, "invalid_input"),
        // One limit lower does not carry the other one up.
        (tighten("k", Some(800), Some(91)), 400, "invalid_input"),
        (tighten("k", Some(901), Some(80)), 400, "invalid_input"),
        // The cap above the total, then the total under 10 spent and 60 held.
        (tighten("k", Some(80), Some(85)), 400, "invalid_input"),
        (tighten("k", Some(69), Some(50)), 400, "invalid_input"),
        (elsewhere("k"), 404, "not_found"),
        (elsewhere("first"), 404, "not_found"),
        (
            tighten("first", Some(800), None),
            409,
            "request_key_payload_mismatch",
        ),
    ];
    for key in ["new_total_limit_micros", "new_per_call_cap_micros"] {
        cases.push((mixed(key), 400, "invalid_budget_amend_payload"));
    }
    for (body, status, code) in cases {
        let refused = amend(&world.dispatcher, body.clone()).await;
        assert_eq!(refused, Err((status, code)), "{body}");
        assert_eq!(ledger(&world.path).await, before, "{body}");
    }

    amend(&world.dispatcher, stop("halt", SCOPE)).await.unwrap();
    let before = ledger(&world.path).await;
    for body in [good, stop("again", SCOPE)] {
        let refused = amend(&world.dispatcher, body.clone()).await;
        assert_eq!(refused, Err((409, "root_budget_stopped")), "{body}");
        assert_eq!(ledger(&world.path).await, before, "{body}");
    }
}

#[tokio::test]
async fn the_hundred_and_first_tightening_is_refused_and_a_stop_is_not() {
    let world = world().await;
    for n in 1..=100 {
        let answer = amend(
            &world.dispatcher,
            tighten(&format!("k{n}"), Some(1000 - n), None),
        )
        .await
        .unwrap();
        assert_eq!(answer["limit_amend_count"], n);
    }
    let before = ledger(&world.path).await;
    assert_eq!(
        amend(&world.dispatcher, tighten("k101", Some(800), None)).await,
        Err((409, "budget_amend_limit_exceeded"))
    );
    assert_eq!(ledger(&world.path).await, before);
    assert_eq!(
        amend(&world.dispatcher, stop("stop", SCOPE)).await,
        Ok(answer(SCOPE, 900, 100, true, 100, false))
    );
}

/// A replay returns the first result even after the root has been stopped.
#[tokio::test]
async fn a_replay_returns_the_first_result_and_writes_nothing() {
    let world = world().await;
    let first = tighten("k1", Some(900), None);
    amend(&world.dispatcher, first.clone()).await.unwrap();
    amend(&world.dispatcher, stop("s1", SCOPE)).await.unwrap();
    let before = ledger(&world.path).await;
    assert_eq!(
        amend(&world.dispatcher, first).await,
        Ok(answer(SCOPE, 900, 100, false, 1, true))
    );
    assert_eq!(
        amend(&world.dispatcher, stop("s1", SCOPE)).await,
        Ok(answer(SCOPE, 900, 100, true, 1, true))
    );
    assert_eq!(ledger(&world.path).await, before);
}

fn plan() -> RootStageBudgetPlanV1 {
    let money = |amount: &str| Money {
        currency: "USD".into(),
        pricing_version: "price-v1".into(),
        amount: amount.into(),
    };
    let mut budget = OptimizationBudgetPlan::unfunded(SCOPE, "payer-1", "USD").unwrap();
    budget.root_total = money("0.001");
    budget.admin_authorization_receipt_digest = Some(hash(b"receipt"));
    for stage in &mut budget.stages {
        stage.per_call_limit = money("0");
        stage.experiment_total = money("0");
    }
    budget.validate().unwrap();
    RootStageBudgetPlanV1::from_optimization_budget(budget)
}

fn binding(key: &str) -> Value {
    json!({
        "schema_version": "rsia.management.budget_stage_plan_bind.v1",
        "request_key": key,
        "billing_scope": SCOPE,
        "expected_seq": 0,
        "plan": plan(),
    })
}

/// The same authorization or plan, sent again as a new request after a
/// tightening, no longer matches the root. A new scope is authorized instead.
#[tokio::test]
async fn an_authorization_or_plan_from_before_a_tightening_conflicts() {
    let world = world().await;
    let jobs = &world.dispatcher;
    let bound = run(jobs, "budget.stage_plan.bind", binding("bind")).await;
    assert_eq!(bound.state, ManagementJobState::Succeeded, "{bound:?}");
    amend(jobs, tighten("k", Some(900), None)).await.unwrap();
    for (operation, payload) in [
        ("budget.root.authorize", authorization("again", SCOPE)),
        ("budget.stage_plan.bind", binding("bind-again")),
    ] {
        let job = run(jobs, operation, payload).await;
        assert_eq!(
            (job.state, job.error_code.as_deref()),
            (ManagementJobState::Failed, Some("conflict")),
            "{operation}"
        );
    }
    assert_eq!(root(&world.store, SCOPE).await, (900, 100, false, 0, 0));

    amend(jobs, stop("stop", SCOPE)).await.unwrap();
    let job = run(
        jobs,
        "budget.root.authorize",
        authorization("renewed", "scope-2"),
    )
    .await;
    assert_eq!(job.state, ManagementJobState::Succeeded, "{job:?}");
    world
        .store
        .reserve_budget_call(&worker(), &reservation("scope-2", "renewed", 100))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_stopped_root_takes_no_reservation_and_settles_what_was_sent() {
    let world = world().await;
    let call = dispatched(&world.store, "sent", 80).await;
    amend(&world.dispatcher, stop("stop", SCOPE)).await.unwrap();
    let before = ledger(&world.path).await;
    let refused = world
        .store
        .reserve_budget_call_typed(&worker(), &reservation(SCOPE, "late", 1))
        .await
        .unwrap();
    assert!(
        matches!(refused, Err(BudgetPreDispatchRefusal::RootStopped)),
        "{refused:?}"
    );
    assert_eq!(ledger(&world.path).await[3], before[3]);
    settle(&world.store, &call, 70).await;
    assert_eq!(root(&world.store, SCOPE).await, (1000, 100, true, 70, 0));
}

fn routed_dispatcher(
    world: &PaidWorld,
    runner: Arc<RegisteredDevelopmentRunner>,
    scope: &str,
) -> ManagementDispatcher {
    let factory = RoutedRuntimeFactory::new(
        runner,
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
        StageBrokerAccount {
            billing_scope: scope.into(),
            actor: "optimizer".into(),
            max_cost_micros: ROUTED_CAP,
            lease_seconds: 180,
        },
    )
    .unwrap();
    ManagementDispatcher::with_optimization_runtime_factory(
        world.store.clone(),
        vec![world.admin.clone()],
        factory,
    )
    .unwrap()
}

fn requests(table: &RoutingTable) -> usize {
    table.services.values().map(|service| service.count()).sum()
}

async fn install(world: &PaidWorld, table: &RoutingTable) {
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
    let request = parse_routing_bind_request(&json!({
        "request_key": "bind",
        "expected_current_binding_seq": 0,
        "policy": serde_json::to_value(&table.policy).unwrap(),
    }))
    .unwrap();
    session
        .bind_routing_policy(
            &world.admin,
            &request,
            &evo_engine::service_registration::transport_code_digest(),
            1,
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// A stop that lands while a step's first request is out: that call settles,
/// and neither that job nor a later one sends or reserves anything else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_root_sends_nothing_more_for_optimization_steps() {
    let table = RoutingTable::named("n", "a", "a", &ROUTED_SLOTS, 200, 1_500_000);
    let world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    install(&world, &table).await;
    let dispatcher = routed_dispatcher(&world, paid_runner(&world.store), "management-scope");

    let (arrived, release) = table.services["reflection"].hold_next();
    let running = submit(&dispatcher, "optimization.step", world.request.clone()).await;
    tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(60)))
        .await
        .unwrap()
        .unwrap();
    amend(&dispatcher, stop("stop", "management-scope"))
        .await
        .unwrap();
    release.send(()).unwrap();
    let running = finished(&dispatcher, &running.id).await;
    assert_eq!(requests(&table), 1, "{running:?}");
    assert_eq!(
        running.routing_policy_digest.as_deref(),
        Some(table.router(&world.store).routing_policy_digest())
    );
    let states = "SELECT state FROM root_budget_calls";
    assert_eq!(texts(&world.path, states.into()).await, ["finalized"]);
    let (_, _, stopped, spent, reserved) = root(&world.store, "management-scope").await;
    assert!(stopped && spent > 0 && reserved == 0, "{spent} {reserved}");

    let before = ledger(&world.path).await;
    let mut request = world.request.clone();
    request["request_key"] = json!("after-the-stop");
    let job = run(&dispatcher, "optimization.step", request.clone()).await;
    assert_eq!(requests(&table), 1, "{job:?}");
    // The reservation is refused because the root is stopped.
    assert_eq!(
        job.error_code.as_deref(),
        Some("model_rejected_cancelled_before_dispatch"),
        "{job:?}"
    );
    let after = ledger(&world.path).await;
    assert_eq!(after[1], before[1], "{job:?}");
    assert_eq!(after[3], before[3], "{job:?}");
    assert_eq!(root(&world.store, "management-scope").await.3, spent);

    let environment = world.request["compiler"]["environment_digest"]
        .as_str()
        .unwrap();
    authorize(
        &world.store,
        &world.admin,
        "renewed",
        &table.price_version(),
        ROUTED_CAP,
        environment,
    )
    .await;
    let runner = Arc::new(
        RegisteredDevelopmentRunner::new(
            world.store.clone(),
            Context::new("n", "dev-executor", Role::Worker).unwrap(),
            Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
            "renewed-development",
            180,
        )
        .unwrap(),
    );
    request["request_key"] = json!("renewed");
    request["development_control_id"] = json!("renewed-development");
    let renewed = routed_dispatcher(&world, runner, "renewed-scope");
    let job = run(&renewed, "optimization.step", request).await;
    assert!(requests(&table) > 1, "{job:?}");
    assert!(root(&world.store, "renewed-scope").await.3 > 0, "{job:?}");
}
