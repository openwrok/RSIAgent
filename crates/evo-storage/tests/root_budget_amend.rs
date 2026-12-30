//! `budget.root.amend` storage transaction (plan2:AM-28, plan2:AM-37, plan2:RV-132,
//! plan2:H2-07). Local storage tests: no provider, no paid budget.

use evo_core::evaluation::{Money, OptimizationBudgetPlan, RootStageBudgetPlanV1};
use evo_core::{Context, Error, Role, hash};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetCallFence, BudgetCallRecord, BudgetCallReservation, BudgetCallState,
    BudgetPreDispatchRefusal, BudgetStage, RootBudgetAmendRequest, RootBudgetAmendResponse,
    RootBudgetAuthorization, RootBudgetUnresolvedReason, RootStagePlanBindRequest, UsageCharge,
    parse_root_budget_amend,
};
use serde_json::{Value, json};
use sqlx::{Connection, Row, SqliteConnection};

const SCOPE: &str = "scope-1";

fn ctx(namespace: &str, actor: &str, role: Role) -> Context {
    Context::new(namespace, actor, role).unwrap()
}

fn admin() -> Context {
    ctx("ns-a", "admin-a", Role::Admin)
}

fn worker() -> Context {
    ctx("ns-a", "worker-a", Role::Worker)
}

fn authorization(scope: &str, total: i64, per_call: i64) -> RootBudgetAuthorization {
    RootBudgetAuthorization {
        root_budget_id: format!("root-{scope}"),
        billing_scope: scope.into(),
        allowed_namespaces: vec!["ns-a".into(), "ns-b".into()],
        currency: "USD".into(),
        pricing_version: "price-v1".into(),
        payment_subject: "payer-1".into(),
        authorization_receipt_digest: hash(b"receipt"),
        per_call_cap_micros: per_call,
        total_limit_micros: total,
        created_at: 1,
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    store: Store,
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rsia.sqlite3")).await.unwrap();
        store
            .authorize_root_budget(&admin(), &authorization(SCOPE, 1_000, 100))
            .await
            .unwrap();
        Self { dir, store }
    }

    async fn sql(&self) -> SqliteConnection {
        let path = self.dir.path().join("rsia.sqlite3");
        SqliteConnection::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap()
    }

    /// Everything a refused or replayed request must leave untouched.
    async fn witness(&self) -> (Vec<(String, String)>, Vec<(i64, i64, i64)>, i64) {
        let mut sql = self.sql().await;
        let events = sqlx::query("SELECT event_kind,details FROM root_budget_events ORDER BY seq")
            .fetch_all(&mut sql)
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        let roots = sqlx::query(
            "SELECT total_limit_micros,per_call_cap_micros,stopped FROM root_budgets
             ORDER BY billing_scope",
        )
        .fetch_all(&mut sql)
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
        let audit = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
            .fetch_one(&mut sql)
            .await
            .unwrap();
        (events, roots, audit)
    }

    async fn events_of(&self, kind: &str) -> Vec<Value> {
        let mut sql = self.sql().await;
        sqlx::query_scalar::<_, String>(
            "SELECT details FROM root_budget_events WHERE event_kind=? ORDER BY seq",
        )
        .bind(kind)
        .fetch_all(&mut sql)
        .await
        .unwrap()
        .into_iter()
        .map(|details| serde_json::from_str(&details).unwrap())
        .collect()
    }

    async fn amend_as(
        &self,
        ctx: &Context,
        payload: &Value,
    ) -> Result<RootBudgetAmendResponse, Error> {
        let request = parse_root_budget_amend(payload)?;
        let mut session = self.store.session().await?;
        let response = session.amend_root_budget(ctx, &request, 10).await?;
        session.commit().await?;
        Ok(response)
    }

    async fn amend(&self, payload: &Value) -> Result<RootBudgetAmendResponse, Error> {
        self.amend_as(&admin(), payload).await
    }

    async fn assert_refused(&self, ctx: &Context, payload: &Value, expected: &str) {
        let before = self.witness().await;
        let error = self.amend_as(ctx, payload).await.unwrap_err();
        let code = match &error {
            Error::Invalid(code) | Error::Conflict(code) => code.clone(),
            Error::NotFound => "not_found".into(),
            Error::Forbidden => "forbidden".into(),
            other => panic!("unexpected error {other:?}"),
        };
        assert_eq!(code, expected, "payload {payload}");
        let class_ok = match expected {
            "invalid_input" | "invalid_budget_amend_payload" => matches!(error, Error::Invalid(_)),
            "not_found" | "forbidden" => true,
            _ => matches!(error, Error::Conflict(_)),
        };
        assert!(class_ok, "wrong error class for {expected}: {error:?}");
        assert_eq!(self.witness().await, before, "payload {payload}");
    }

    async fn reserve(&self, call_id: &str, amount: i64) -> Result<BudgetCallRecord, Error> {
        self.store
            .reserve_budget_call(&worker(), &reservation(call_id, amount))
            .await
    }

    async fn dispatched(&self, call_id: &str, amount: i64) -> BudgetCallRecord {
        let call = self.reserve(call_id, amount).await.unwrap();
        self.store
            .begin_budget_dispatch(&worker(), &fence(&call))
            .await
            .unwrap();
        call
    }

    async fn settle(&self, call: &BudgetCallRecord, amount: i64) {
        let charge = UsageCharge {
            provider_request_id: format!("provider-{}", call.call_id),
            usage_record_id: format!("usage-{}", call.call_id),
            ..charge(amount)
        };
        self.store
            .finalize_budget_call(&worker(), &fence(call), &charge)
            .await
            .unwrap();
    }

    /// Call ids the monetary snapshot reports as cost overruns.
    async fn overruns(&self, scope: &str) -> Vec<String> {
        let mut session = self.store.session().await.unwrap();
        session
            .root_budget_monetary_snapshot(&admin(), scope)
            .await
            .unwrap()
            .unresolved
            .into_iter()
            .filter(|issue| issue.reason == RootBudgetUnresolvedReason::CallCostOverrun)
            .map(|issue| issue.call_id.unwrap())
            .collect()
    }

    async fn root(&self) -> (i64, i64) {
        let root = self
            .store
            .root_budget(&admin(), SCOPE)
            .await
            .unwrap()
            .unwrap();
        (root.total_limit_micros, root.per_call_cap_micros)
    }
}

fn reservation(call_id: &str, amount: i64) -> BudgetCallReservation {
    BudgetCallReservation {
        billing_scope: SCOPE.into(),
        call_id: call_id.into(),
        dispatch_group_id: format!("group-{call_id}"),
        stage: BudgetStage::Reflection,
        actual_input_digest: hash(format!("input-{call_id}").as_bytes()),
        request_artifact: None,
        max_cost_micros: amount,
        lease_token: format!("lease-{call_id}"),
        lease_until: 200,
        now: 2,
    }
}

fn fence(call: &BudgetCallRecord) -> BudgetCallFence {
    BudgetCallFence {
        billing_scope: call.billing_scope.clone(),
        call_id: call.call_id.clone(),
        actual_input_digest: call.actual_input_digest.clone(),
        lease_token: call.lease_token.clone(),
        lease_epoch: call.lease_epoch,
        now: 3,
    }
}

fn charge(amount: i64) -> UsageCharge {
    UsageCharge {
        amount_micros: amount,
        currency: "USD".into(),
        pricing_version: "price-v1".into(),
        provider_request_id: "provider-1".into(),
        usage_record_id: "usage-1".into(),
        output_digest: Some(hash(b"output")),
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

fn stop(key: &str) -> Value {
    json!({"request_key": key, "billing_scope": SCOPE, "stop": true, "reason": "halt"})
}

#[test]
fn parser_checks_keys_and_nulls_before_mixed_forms() {
    fn code(payload: Value) -> Option<String> {
        match parse_root_budget_amend(&payload) {
            Ok(_) => None,
            Err(Error::Invalid(code)) => Some(code),
            Err(other) => panic!("unexpected {other:?}"),
        }
    }
    let invalid = Some("invalid_input".to_string());
    let base = tighten("k", Some(10), None);
    assert_eq!(code(base.clone()), None);
    assert_eq!(code(stop("k")), None);
    // Value checks belong to the transaction, after idempotent replay.
    assert_eq!(code(tighten("k", None, None)), None);
    assert_eq!(code(json!(1)), invalid);
    let mut unknown = base.clone();
    unknown["extra"] = json!(1);
    assert_eq!(code(unknown), invalid);
    for key in ["request_key", "billing_scope", "reason"] {
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert_eq!(code(missing), invalid, "missing {key}");
    }
    for key in [
        "request_key",
        "billing_scope",
        "reason",
        "new_total_limit_micros",
        "new_per_call_cap_micros",
        "stop",
    ] {
        let mut null = base.clone();
        null[key] = Value::Null;
        assert_eq!(code(null), invalid, "null {key}");
    }
    for (key, value) in [
        ("request_key", json!(1)),
        ("new_total_limit_micros", json!(1.5)),
        ("new_total_limit_micros", json!("10")),
        ("new_per_call_cap_micros", json!(u64::MAX)),
        ("stop", json!("true")),
    ] {
        let mut typed = base.clone();
        typed[key] = value;
        assert_eq!(code(typed), invalid, "type {key}");
    }
    let mixed = Some("invalid_budget_amend_payload".to_string());
    for key in ["new_total_limit_micros", "new_per_call_cap_micros"] {
        let mut payload = stop("k");
        payload[key] = json!(10);
        assert_eq!(code(payload.clone()), mixed, "{key}");
        // A key or null violation wins over the mixed shape.
        payload["extra"] = json!(1);
        assert_eq!(code(payload), invalid);
    }
}

#[test]
fn request_digest_is_over_the_canonical_payload() {
    let parse = |text: &str| -> RootBudgetAmendRequest {
        parse_root_budget_amend(&serde_json::from_str(text).unwrap()).unwrap()
    };
    let one = parse(r#"{"request_key":"k","billing_scope":"s","stop":true,"reason":"r"}"#);
    let two = parse(r#"{"reason":"r","stop":true,"billing_scope":"s","request_key":"k"}"#);
    assert_eq!(one.request_sha256(), two.request_sha256());
    assert_eq!(
        one.request_sha256(),
        hash(br#"{"billing_scope":"s","reason":"r","request_key":"k","stop":true}"#)
    );
}

#[tokio::test]
async fn tightening_writes_event_columns_and_audit_together() {
    let fixture = Fixture::new().await;
    let audit_before = fixture.witness().await.2;
    let response = fixture
        .amend(&tighten("k1", Some(900), None))
        .await
        .unwrap();
    assert_eq!(
        response,
        RootBudgetAmendResponse {
            billing_scope: SCOPE.into(),
            total_limit_micros: 900,
            per_call_cap_micros: 100,
            stopped: false,
            limit_amend_count: 1,
            replayed: false,
        }
    );
    assert_eq!(fixture.root().await, (900, 100));
    assert_eq!(fixture.witness().await.2, audit_before + 1);
    let events = fixture.events_of("limit_amend").await;
    assert_eq!(events.len(), 1);
    let request = parse_root_budget_amend(&tighten("k1", Some(900), None)).unwrap();
    assert_eq!(
        events[0],
        json!({
            "origin": "budget.root.amend", "namespace": "ns-a", "actor": "admin-a",
            "request_key": "k1", "request_sha256": request.request_sha256(),
            "reason": "shrink", "old_total": 1000, "new_total": 900,
            "old_per_call_cap": 100, "new_per_call_cap": 100, "limit_amend_count": 1,
        })
    );
    let response = fixture.amend(&tighten("k2", None, Some(40))).await.unwrap();
    assert_eq!(
        (response.total_limit_micros, response.per_call_cap_micros),
        (900, 40)
    );
    assert_eq!(response.limit_amend_count, 2);
    let response = fixture
        .amend(&tighten("k3", Some(40), Some(30)))
        .await
        .unwrap();
    assert_eq!(
        (response.total_limit_micros, response.per_call_cap_micros),
        (40, 30)
    );
}

#[tokio::test]
async fn refusals_write_nothing() {
    let fixture = Fixture::new().await;
    fixture.reserve("held", 60).await.unwrap();
    let admin = admin();
    for role in [Role::Agent, Role::Host, Role::Evaluator, Role::Worker] {
        fixture
            .assert_refused(
                &ctx("ns-a", "x", role),
                &tighten("k", Some(900), None),
                "forbidden",
            )
            .await;
    }
    let mut other_scope = tighten("k", Some(900), None);
    other_scope["billing_scope"] = json!("absent");
    fixture
        .assert_refused(&admin, &other_scope, "not_found")
        .await;
    fixture
        .assert_refused(
            &ctx("ns-c", "admin-c", Role::Admin),
            &tighten("k", Some(900), None),
            "not_found",
        )
        .await;

    let mut false_stop = tighten("k", Some(900), None);
    false_stop["stop"] = json!(false);
    let mut bare_false = tighten("k", None, None);
    bare_false["stop"] = json!(false);
    let mut bad_reason = tighten("k", Some(900), None);
    bad_reason["reason"] = json!("");
    let mut long_reason = tighten("k", Some(900), None);
    long_reason["reason"] = json!("r".repeat(513));
    let mut bad_key = tighten("k", Some(900), None);
    bad_key["request_key"] = json!("has space");
    for payload in [
        tighten("k", None, None),
        false_stop,
        bare_false,
        bad_reason,
        long_reason,
        bad_key,
        tighten("k", Some(1_001), None),
        tighten("k", Some(1_000), None),
        tighten("k", None, Some(101)),
        tighten("k", None, Some(100)),
        tighten("k", Some(900), Some(100)),
        tighten("k", Some(59), Some(50)),
        tighten("k", Some(90), None),
        tighten("k", Some(70), Some(80)),
        tighten("k", Some(0), None),
        tighten("k", None, Some(0)),
        tighten("k", Some(-1), Some(-1)),
    ] {
        fixture
            .assert_refused(&admin, &payload, "invalid_input")
            .await;
    }
    let mut longest = tighten("edge", Some(60), Some(60));
    longest["reason"] = json!("r".repeat(512));
    assert!(fixture.amend(&longest).await.is_ok());
}

#[tokio::test]
async fn replay_returns_the_first_result_after_later_changes() {
    let fixture = Fixture::new().await;
    let first_payload = tighten("k1", Some(900), None);
    let first = fixture.amend(&first_payload).await.unwrap();
    fixture
        .amend(&tighten("k2", Some(800), Some(50)))
        .await
        .unwrap();
    let before = fixture.witness().await;
    let replay = fixture.amend(&first_payload).await.unwrap();
    assert_eq!(
        replay,
        RootBudgetAmendResponse {
            replayed: true,
            ..first.clone()
        }
    );
    assert_eq!(fixture.witness().await, before);

    let stop_payload = stop("s1");
    let stopped = fixture.amend(&stop_payload).await.unwrap();
    assert_eq!(
        stopped,
        RootBudgetAmendResponse {
            billing_scope: SCOPE.into(),
            total_limit_micros: 800,
            per_call_cap_micros: 50,
            stopped: true,
            limit_amend_count: 2,
            replayed: false,
        }
    );
    let before = fixture.witness().await;
    assert_eq!(
        fixture.amend(&stop_payload).await.unwrap(),
        RootBudgetAmendResponse {
            replayed: true,
            ..stopped
        }
    );
    assert_eq!(
        fixture.amend(&first_payload).await.unwrap(),
        RootBudgetAmendResponse {
            replayed: true,
            ..first
        }
    );
    assert_eq!(fixture.witness().await, before);
    fixture
        .assert_refused(
            &admin(),
            &tighten("k1", Some(700), None),
            "request_key_payload_mismatch",
        )
        .await;
    fixture
        .assert_refused(&admin(), &stop("k1"), "request_key_payload_mismatch")
        .await;
    // Another actor's equal key is a new request, refused by current state.
    fixture
        .assert_refused(
            &ctx("ns-a", "admin-2", Role::Admin),
            &first_payload,
            "root_budget_stopped",
        )
        .await;
    fixture
        .assert_refused(
            &admin(),
            &tighten("k9", Some(700), None),
            "root_budget_stopped",
        )
        .await;
    fixture
        .assert_refused(&admin(), &stop("s9"), "root_budget_stopped")
        .await;
    fixture
        .assert_refused(&admin(), &tighten("k9", None, None), "invalid_input")
        .await;
}

async fn insert_register_amend(fixture: &Fixture, count: usize) {
    let mut sql = fixture.sql().await;
    for _ in 0..count {
        let details = json!({
            "origin": "service.register", "smoke_billing_scope": "smoke",
            "old_total": 1000, "new_total": 1000,
            "old_per_call_cap": 100, "new_per_call_cap": 100,
            "namespace": "ns-a", "actor": "admin-a", "request_key": "shared",
        });
        sqlx::query(
            "INSERT INTO root_budget_events(billing_scope,call_id,event_kind,event_at,details)
             VALUES(?,NULL,'limit_amend',5,?)",
        )
        .bind(SCOPE)
        .bind(details.to_string())
        .execute(&mut sql)
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn service_register_amendments_count_but_never_replay() {
    let fixture = Fixture::new().await;
    insert_register_amend(&fixture, 99).await;
    let response = fixture
        .amend(&tighten("shared", Some(900), None))
        .await
        .unwrap();
    assert!(!response.replayed);
    assert_eq!(response.limit_amend_count, 100);
    fixture
        .assert_refused(
            &admin(),
            &tighten("k101", Some(800), None),
            "budget_amend_limit_exceeded",
        )
        .await;
}

#[tokio::test]
async fn stop_still_succeeds_after_the_hundredth_tightening() {
    let fixture = Fixture::new().await;
    for index in 1..=100 {
        let response = fixture
            .amend(&tighten(&format!("k{index}"), Some(1_000 - index), None))
            .await
            .unwrap();
        assert_eq!(i64::from(response.limit_amend_count), index);
    }
    fixture
        .assert_refused(
            &admin(),
            &tighten("k101", Some(800), None),
            "budget_amend_limit_exceeded",
        )
        .await;
    // The count is checked before the values.
    fixture
        .assert_refused(
            &admin(),
            &tighten("k101", Some(2_000), None),
            "budget_amend_limit_exceeded",
        )
        .await;
    let response = fixture.amend(&stop("s")).await.unwrap();
    assert!(response.stopped);
    assert_eq!(response.limit_amend_count, 100);
    assert_eq!(fixture.events_of("stop_amend").await.len(), 1);
    assert_eq!(fixture.events_of("root_stopped").await.len(), 1);
    assert_eq!(fixture.events_of("limit_amend").await.len(), 100);
}

#[tokio::test]
async fn random_tightening_sequences_keep_the_columns_at_the_minimum() {
    let fixture = Fixture::new().await;
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |bound: i64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        i64::try_from(state % u64::try_from(bound).unwrap()).unwrap()
    };
    let mut sql = fixture.sql().await;
    for sequence in 0..1_000 {
        let scope = format!("random-{sequence}");
        let (mut total, mut cap) = (10_000 + next(10_000), 5_000 + next(5_000));
        fixture
            .store
            .authorize_root_budget(&admin(), &authorization(&scope, total, cap))
            .await
            .unwrap();
        let (mut min_total, mut min_cap) = (total, cap);
        for step in 0..1 + next(8) {
            let new_total = (next(2) == 0).then(|| total - 1 - next(total / 4));
            let new_cap = (next(2) == 0).then(|| cap - 1 - next(cap / 4));
            let effective_total = new_total.unwrap_or(total);
            let effective_cap = new_cap.unwrap_or(cap);
            let mut payload = tighten(&format!("{sequence}-{step}"), new_total, new_cap);
            payload["billing_scope"] = json!(scope);
            let result = fixture.amend(&payload).await;
            if (new_total.is_none() && new_cap.is_none()) || effective_cap > effective_total {
                assert!(matches!(result, Err(Error::Invalid(code)) if code == "invalid_input"));
            } else {
                result.unwrap();
                (total, cap) = (effective_total, effective_cap);
                min_total = new_total.map_or(min_total, |value| min_total.min(value));
                min_cap = new_cap.map_or(min_cap, |value| min_cap.min(value));
            }
        }
        let columns: (i64, i64) = sqlx::query_as(
            "SELECT total_limit_micros,per_call_cap_micros FROM root_budgets WHERE billing_scope=?",
        )
        .bind(&scope)
        .fetch_one(&mut sql)
        .await
        .unwrap();
        assert_eq!(columns, (min_total, min_cap), "sequence {sequence}");
    }
}

#[tokio::test]
async fn stop_refuses_new_reservations_and_lets_dispatched_calls_settle() {
    let fixture = Fixture::new().await;
    let call = fixture.reserve("c1", 80).await.unwrap();
    fixture
        .store
        .begin_budget_dispatch(&worker(), &fence(&call))
        .await
        .unwrap();
    fixture.amend(&stop("s")).await.unwrap();
    assert!(matches!(
        fixture
            .store
            .reserve_budget_call_typed(&worker(), &reservation("c2", 10))
            .await
            .unwrap(),
        Err(BudgetPreDispatchRefusal::RootStopped)
    ));
    let settled = fixture
        .store
        .finalize_budget_call(&worker(), &fence(&call), &charge(70))
        .await
        .unwrap();
    assert_eq!(settled.state, BudgetCallState::Finalized);
}

#[tokio::test]
async fn tightened_limits_bind_new_reservations_but_not_calls_in_flight() {
    let fixture = Fixture::new().await;
    let call = fixture.reserve("c1", 80).await.unwrap();
    fixture
        .store
        .begin_budget_dispatch(&worker(), &fence(&call))
        .await
        .unwrap();
    fixture
        .amend(&tighten("k", Some(100), Some(20)))
        .await
        .unwrap();
    assert!(matches!(
        fixture
            .store
            .reserve_budget_call_typed(&worker(), &reservation("c2", 21))
            .await
            .unwrap(),
        Err(BudgetPreDispatchRefusal::PerCallCapExceeded)
    ));
    assert!(fixture.reserve("c3", 20).await.is_ok());
    let settled = fixture
        .store
        .finalize_budget_call(&worker(), &fence(&call), &charge(70))
        .await
        .unwrap();
    assert_eq!(settled.state, BudgetCallState::Finalized);
    assert!(matches!(
        fixture
            .store
            .reserve_budget_call_typed(&worker(), &reservation("c4", 20))
            .await
            .unwrap(),
        Err(BudgetPreDispatchRefusal::RootBudgetExhausted)
    ));
    // A charge within the cap that was in force at reservation is no overrun.
    let mut session = fixture.store.session().await.unwrap();
    let snapshot = session
        .root_budget_monetary_snapshot(&admin(), SCOPE)
        .await
        .unwrap();
    assert!(
        !format!("{:?}", snapshot.unresolved).contains("CallCostOverrun"),
        "{:?}",
        snapshot.unresolved
    );
}

fn plan(root_amount: &str) -> RootStageBudgetPlanV1 {
    let money = |amount: &str| Money {
        currency: "USD".into(),
        pricing_version: "price-v1".into(),
        amount: amount.into(),
    };
    let mut budget = OptimizationBudgetPlan::unfunded(SCOPE, "payer-1", "USD").unwrap();
    budget.root_total = money(root_amount);
    budget.admin_authorization_receipt_digest = Some(hash(b"receipt"));
    for stage in &mut budget.stages {
        stage.per_call_limit = money("0");
        stage.experiment_total = money("0");
    }
    budget.validate().unwrap();
    RootStageBudgetPlanV1::from_optimization_budget(budget)
}

#[tokio::test]
async fn old_authorization_and_stage_plan_replays_conflict_after_tightening() {
    let fixture = Fixture::new().await;
    let bind = RootStagePlanBindRequest {
        billing_scope: SCOPE.into(),
        expected_seq: 0,
        plan: plan("0.001"),
    };
    let authorized = authorization(SCOPE, 1_000, 100);
    for _ in 0..2 {
        fixture
            .store
            .authorize_root_budget(&admin(), &authorized)
            .await
            .unwrap();
        fixture
            .store
            .bind_root_stage_plan(&admin(), &bind)
            .await
            .unwrap();
    }
    fixture.amend(&tighten("k", Some(900), None)).await.unwrap();
    assert!(matches!(
        fixture
            .store
            .authorize_root_budget(&admin(), &authorized)
            .await,
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        fixture.store.bind_root_stage_plan(&admin(), &bind).await,
        Err(Error::Conflict(_))
    ));
}

#[tokio::test]
async fn old_authorization_replay_conflicts_after_per_call_cap_only_tightening() {
    let fixture = Fixture::new().await;
    let authorized = authorization(SCOPE, 1_000, 100);
    fixture
        .store
        .authorize_root_budget(&admin(), &authorized)
        .await
        .unwrap();
    // Tighten ONLY per_call_cap_micros while leaving total_limit_micros unchanged.
    fixture
        .amend(&tighten("cap-only", None, Some(50)))
        .await
        .unwrap();
    assert_eq!(fixture.root().await, (1_000, 50));
    let before = fixture.witness().await;
    assert!(matches!(
        fixture
            .store
            .authorize_root_budget(&admin(), &authorized)
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(fixture.witness().await, before);
}

#[tokio::test]
async fn an_uncommitted_amendment_leaves_no_trace() {
    let fixture = Fixture::new().await;
    for payload in [tighten("k", Some(900), Some(50)), stop("s")] {
        let before = fixture.witness().await;
        let request = parse_root_budget_amend(&payload).unwrap();
        let mut session = fixture.store.session().await.unwrap();
        session
            .amend_root_budget(&admin(), &request, 10)
            .await
            .unwrap();
        drop(session);
        assert_eq!(fixture.witness().await, before);
    }
}

#[tokio::test]
async fn the_total_cannot_drop_below_what_is_already_settled() {
    let fixture = Fixture::new().await;
    let call = fixture.dispatched("c1", 60).await;
    fixture.settle(&call, 60).await;
    fixture
        .assert_refused(&admin(), &tighten("k", Some(59), Some(50)), "invalid_input")
        .await;
    fixture
        .amend(&tighten("k", Some(60), Some(50)))
        .await
        .unwrap();
    assert_eq!(fixture.root().await, (60, 50));
}

#[tokio::test]
async fn a_charge_above_its_reservation_is_an_overrun_with_or_without_tightening() {
    for tightened in [true, false] {
        let fixture = Fixture::new().await;
        let call = fixture.dispatched("over", 80).await;
        if tightened {
            fixture
                .amend(&tighten("k", Some(200), Some(20)))
                .await
                .unwrap();
        }
        assert!(fixture.overruns(SCOPE).await.is_empty(), "{tightened}");
        fixture.settle(&call, 90).await;
        assert_eq!(fixture.overruns(SCOPE).await, ["over"], "{tightened}");
    }
}

#[tokio::test]
async fn overruns_are_judged_against_the_cap_before_the_first_tightening() {
    let fixture = Fixture::new().await;
    let call = fixture.dispatched("c1", 80).await;
    fixture.amend(&tighten("k1", None, Some(50))).await.unwrap();
    fixture.amend(&tighten("k2", None, Some(40))).await.unwrap();
    fixture.settle(&call, 80).await;
    assert!(fixture.overruns(SCOPE).await.is_empty());
}

#[tokio::test]
async fn equal_actor_and_key_in_two_namespaces_are_separate_requests() {
    let fixture = Fixture::new().await;
    let (here, there) = (
        ctx("ns-a", "admin", Role::Admin),
        ctx("ns-b", "admin", Role::Admin),
    );
    let first_payload = tighten("k", Some(900), None);
    let second_payload = tighten("k", Some(800), None);
    let first = fixture.amend_as(&here, &first_payload).await.unwrap();
    let second = fixture.amend_as(&there, &second_payload).await.unwrap();
    assert!(!second.replayed);
    assert_eq!(
        (second.total_limit_micros, second.limit_amend_count),
        (800, 2)
    );
    for (who, payload, result) in [
        (&here, first_payload, first),
        (&there, second_payload, second),
    ] {
        assert_eq!(
            fixture.amend_as(who, &payload).await.unwrap(),
            RootBudgetAmendResponse {
                replayed: true,
                ..result
            }
        );
    }
}

#[tokio::test]
async fn an_unreachable_scope_is_not_found_before_replay_and_values() {
    let fixture = Fixture::new().await;
    let mut foreign = authorization("foreign", 1_000, 100);
    foreign.allowed_namespaces = vec!["ns-b".into()];
    fixture
        .store
        .authorize_root_budget(&ctx("ns-b", "admin-b", Role::Admin), &foreign)
        .await
        .unwrap();
    fixture.amend(&tighten("k", Some(900), None)).await.unwrap();
    for scope in ["absent", "foreign"] {
        // The key is already recorded for this caller and the values are invalid.
        let mut payload = tighten("k", Some(-1), None);
        payload["billing_scope"] = json!(scope);
        fixture
            .assert_refused(&admin(), &payload, "not_found")
            .await;
    }
}

#[tokio::test]
async fn a_first_amendment_without_a_readable_old_cap_fails_the_snapshot() {
    for details in [json!({}), json!({"old_per_call_cap": "100"})] {
        let fixture = Fixture::new().await;
        assert!(fixture.overruns(SCOPE).await.is_empty());
        let mut sql = fixture.sql().await;
        sqlx::query(
            "INSERT INTO root_budget_events(billing_scope,call_id,event_kind,event_at,details)
             VALUES(?,NULL,'limit_amend',5,?)",
        )
        .bind(SCOPE)
        .bind(details.to_string())
        .execute(&mut sql)
        .await
        .unwrap();
        let mut session = fixture.store.session().await.unwrap();
        let result = session.root_budget_monetary_snapshot(&admin(), SCOPE).await;
        assert!(matches!(result, Err(Error::Internal)), "{details}");
    }
}
