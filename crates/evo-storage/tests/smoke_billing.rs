//! The money side of the non-loopback smoke test: the parent is tightened, a
//! one-off root pays for one call, and ending the test settles that call and
//! stops the root (plan2:AM-38, plan2:H2-09). Local storage only: no provider,
//! no paid budget.

use evo_core::{Context, Error, Role, hash};
use evo_storage::budget::{
    BudgetCallFence, BudgetCallRecord, BudgetCallReservation, BudgetCallState,
    BudgetPreDispatchRefusal, BudgetStage, RootBudgetAuthorization, RootBudgetRecord,
    RootBudgetUnresolvedReason, SmokeCallSettlement, SmokeRootClose, SmokeRootRequest, UsageCharge,
    parse_root_budget_amend,
};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};

const PARENT: &str = "parent-scope";
const SMOKE: &str = "smoke:svc-a:0123456789abcdef";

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

fn smoke(cost: i64) -> SmokeRootRequest {
    SmokeRootRequest {
        parent_billing_scope: PARENT.into(),
        billing_scope: SMOKE.into(),
        pricing_version: "smoke-price".into(),
        cost_micros: cost,
    }
}

fn reservation(scope: &str, call_id: &str, amount: i64) -> BudgetCallReservation {
    BudgetCallReservation {
        billing_scope: scope.into(),
        call_id: call_id.into(),
        dispatch_group_id: format!("group-{call_id}"),
        stage: BudgetStage::DevelopmentExecution,
        actual_input_digest: hash(call_id.as_bytes()),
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

fn charge(amount: i64, pricing_version: &str) -> UsageCharge {
    UsageCharge {
        amount_micros: amount,
        currency: "USD".into(),
        pricing_version: pricing_version.into(),
        provider_request_id: "provider-1".into(),
        usage_record_id: "usage-1".into(),
        output_digest: Some(hash(b"output")),
    }
}

fn code(error: &Error) -> &str {
    match error {
        Error::Conflict(code) | Error::Invalid(code) => code,
        other => panic!("unexpected error {other:?}"),
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    sql: SqlitePool,
}

impl Fixture {
    async fn empty() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rsia.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let sql = SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        Self {
            _dir: dir,
            store,
            sql,
        }
    }

    async fn new(total: i64, per_call: i64) -> Self {
        let fixture = Self::empty().await;
        fixture
            .store
            .authorize_root_budget(&admin(), &authorization(PARENT, total, per_call))
            .await
            .unwrap();
        fixture
    }

    /// Every row of every table.
    async fn dump(&self) -> Vec<String> {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'
             ORDER BY name",
        )
        .fetch_all(&self.sql)
        .await
        .unwrap();
        let mut rows = Vec::new();
        for table in tables {
            let columns: Vec<String> = sqlx::query("SELECT name FROM pragma_table_info(?)")
                .bind(&table)
                .fetch_all(&self.sql)
                .await
                .unwrap()
                .iter()
                .map(|row| format!("quote(\"{}\")", row.get::<String, _>(0)))
                .collect();
            let select = format!(
                "SELECT {} FROM \"{table}\" ORDER BY 1",
                columns.join("||','||")
            );
            for row in sqlx::query(sqlx::AssertSqlSafe(select))
                .fetch_all(&self.sql)
                .await
                .unwrap()
            {
                rows.push(format!("{table}:{}", row.get::<String, _>(0)));
            }
        }
        rows
    }

    /// Commits only a success, as a job does.
    async fn open_smoke(
        &self,
        ctx: &Context,
        request: &SmokeRootRequest,
    ) -> Result<RootBudgetRecord, Error> {
        let mut session = self.store.session().await?;
        let root = session.open_smoke_root(ctx, request, 5).await?;
        session.commit().await?;
        Ok(root)
    }

    async fn close_smoke(
        &self,
        fence: &BudgetCallFence,
        settlement: &SmokeCallSettlement,
    ) -> Result<SmokeRootClose, Error> {
        let mut session = self.store.session().await?;
        let closed = session
            .close_smoke_root(&admin(), fence, settlement)
            .await?;
        session.commit().await?;
        Ok(closed)
    }

    /// Refused, and nothing is written even if the caller commits.
    async fn assert_exhausted(&self, ctx: &Context, request: &SmokeRootRequest) {
        let before = self.dump().await;
        let mut session = self.store.session().await.unwrap();
        let error = session.open_smoke_root(ctx, request, 5).await.unwrap_err();
        session.commit().await.unwrap();
        assert!(matches!(error, Error::Conflict(_)), "{error:?}");
        assert_eq!(code(&error), "smoke_parent_exhausted");
        assert_eq!(self.dump().await, before);
    }

    async fn root(&self, scope: &str) -> RootBudgetRecord {
        self.store
            .root_budget(&admin(), scope)
            .await
            .unwrap()
            .unwrap()
    }

    async fn limits(&self, scope: &str) -> (i64, i64) {
        let root = self.root(scope).await;
        (root.total_limit_micros, root.per_call_cap_micros)
    }

    async fn events(&self, scope: &str, kind: &str) -> Vec<Value> {
        sqlx::query_scalar::<_, String>(
            "SELECT details FROM root_budget_events
             WHERE billing_scope=? AND event_kind=? ORDER BY seq",
        )
        .bind(scope)
        .bind(kind)
        .fetch_all(&self.sql)
        .await
        .unwrap()
        .iter()
        .map(|details| serde_json::from_str(details).unwrap())
        .collect()
    }

    async fn dispatched(&self, scope: &str, call_id: &str, amount: i64) -> BudgetCallRecord {
        let call = self
            .store
            .reserve_budget_call(&worker(), &reservation(scope, call_id, amount))
            .await
            .unwrap();
        self.store
            .begin_budget_dispatch(&worker(), &fence(&call))
            .await
            .unwrap();
        call
    }

    /// A parent, its smoke root of 10 and that root's one dispatched call.
    async fn sent() -> (Self, BudgetCallRecord) {
        let fixture = Self::new(1_000, 100).await;
        fixture.open_smoke(&admin(), &smoke(10)).await.unwrap();
        let call = fixture.dispatched(SMOKE, "smoke-call", 10).await;
        (fixture, call)
    }
}

#[tokio::test]
async fn the_parent_is_tightened_and_the_one_off_root_holds_the_cost() {
    let fixture = Fixture::new(1_000, 100).await;
    let child = fixture.open_smoke(&admin(), &smoke(10)).await.unwrap();
    assert_eq!(fixture.limits(PARENT).await, (990, 100));
    assert_eq!(
        fixture.events(PARENT, "limit_amend").await,
        vec![json!({
            "origin": "service.register",
            "smoke_billing_scope": SMOKE,
            "old_total": 1000,
            "new_total": 990,
            "old_per_call_cap": 100,
            "new_per_call_cap": 100,
        })]
    );
    assert_eq!(child, fixture.root(SMOKE).await);
    assert_eq!(child.billing_scope, SMOKE);
    assert_eq!(child.root_budget_id, SMOKE);
    assert_eq!(child.authorizing_namespace, "ns-a");
    assert_eq!(child.allowed_namespaces, vec!["ns-a".to_string()]);
    assert_eq!(child.currency, "USD");
    assert_eq!(child.pricing_version, "smoke-price");
    assert_eq!(child.payment_subject, "payer-1");
    assert_eq!(child.authorization_receipt_digest, hash(b"receipt"));
    assert_eq!(
        (child.total_limit_micros, child.per_call_cap_micros),
        (10, 10)
    );
    assert_eq!(child.created_at, 5);
    assert!(!child.stopped);
}

#[tokio::test]
async fn a_total_below_the_per_call_cap_tightens_both_in_one_event() {
    let fixture = Fixture::new(150, 100).await;
    fixture.open_smoke(&admin(), &smoke(80)).await.unwrap();
    assert_eq!(fixture.limits(PARENT).await, (70, 70));
    let events = fixture.events(PARENT, "limit_amend").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["new_per_call_cap"], 70);
}

#[tokio::test]
async fn an_unusable_parent_is_exhausted_and_untouched() {
    // No such root, and a string that names none.
    let fixture = Fixture::new(1_000, 100).await;
    for parent in ["no-such-root", "not a scope"] {
        let mut request = smoke(10);
        request.parent_billing_scope = parent.into();
        fixture.assert_exhausted(&admin(), &request).await;
    }
    // A namespace the parent does not allow.
    let outsider = ctx("ns-c", "admin-c", Role::Admin);
    fixture.assert_exhausted(&outsider, &smoke(10)).await;
    // Stopped.
    fixture
        .store
        .stop_root_budget(&admin(), PARENT, "halt", 2)
        .await
        .unwrap();
    fixture.assert_exhausted(&admin(), &smoke(10)).await;
    // Not USD.
    let fixture = Fixture::empty().await;
    let mut parent = authorization(PARENT, 1_000, 100);
    parent.currency = "EUR".into();
    fixture
        .store
        .authorize_root_budget(&admin(), &parent)
        .await
        .unwrap();
    fixture.assert_exhausted(&admin(), &smoke(10)).await;
}

#[tokio::test]
async fn settled_and_held_amounts_stay_covered_by_the_parent() {
    let fixture = Fixture::new(1_000, 100).await;
    let call = fixture.dispatched(PARENT, "settled", 60).await;
    fixture
        .store
        .finalize_budget_call(&worker(), &fence(&call), &charge(50, "price-v1"))
        .await
        .unwrap();
    fixture
        .store
        .reserve_budget_call(&worker(), &reservation(PARENT, "held", 100))
        .await
        .unwrap();
    fixture.assert_exhausted(&admin(), &smoke(851)).await;
    fixture.open_smoke(&admin(), &smoke(850)).await.unwrap();
    assert_eq!(fixture.limits(PARENT).await, (150, 100));
}

#[tokio::test]
async fn the_parent_keeps_at_least_one_micro() {
    let fixture = Fixture::new(100, 100).await;
    fixture.assert_exhausted(&admin(), &smoke(100)).await;
    fixture.assert_exhausted(&admin(), &smoke(101)).await;
    fixture.open_smoke(&admin(), &smoke(99)).await.unwrap();
    assert_eq!(fixture.limits(PARENT).await, (1, 1));
}

#[tokio::test]
async fn a_smoke_test_is_one_of_the_hundred_limit_amendments() {
    let fixture = Fixture::new(1_000, 100).await;
    for step in 0..99 {
        let request = parse_root_budget_amend(&json!({
            "request_key": format!("amend-{step}"),
            "billing_scope": PARENT,
            "reason": "shrink",
            "new_total_limit_micros": 999 - step,
        }))
        .unwrap();
        let mut session = fixture.store.session().await.unwrap();
        session
            .amend_root_budget(&admin(), &request, 2)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    fixture.open_smoke(&admin(), &smoke(10)).await.unwrap();
    let mut another = smoke(10);
    another.billing_scope = "smoke:svc-b:0123456789abcdef".into();
    fixture.assert_exhausted(&admin(), &another).await;
}

#[tokio::test]
async fn a_taken_scope_is_a_conflict_and_the_rollback_restores_the_parent() {
    let fixture = Fixture::new(1_000, 100).await;
    fixture.open_smoke(&admin(), &smoke(10)).await.unwrap();
    let before = fixture.dump().await;
    for cost in [10, 20] {
        let error = fixture
            .open_smoke(&admin(), &smoke(cost))
            .await
            .unwrap_err();
        assert_eq!(code(&error), "conflict");
        assert_eq!(fixture.dump().await, before);
    }
}

#[tokio::test]
async fn only_an_admin_starts_or_ends_a_smoke_test() {
    let (fixture, call) = Fixture::sent().await;
    let before = fixture.dump().await;
    let mut session = fixture.store.session().await.unwrap();
    let mut another = smoke(10);
    another.billing_scope = "smoke:svc-b:0123456789abcdef".into();
    assert!(matches!(
        session.open_smoke_root(&worker(), &another, 5).await,
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        session
            .close_smoke_root(&worker(), &fence(&call), &SmokeCallSettlement::Unknown)
            .await,
        Err(Error::Forbidden)
    ));
    session.commit().await.unwrap();
    assert_eq!(fixture.dump().await, before);
}

#[tokio::test]
async fn the_parent_event_replays_no_amend_and_flags_no_earlier_call() {
    let fixture = Fixture::new(200, 100).await;
    let call = fixture.dispatched(PARENT, "earlier", 80).await;
    fixture
        .store
        .finalize_budget_call(&worker(), &fence(&call), &charge(80, "price-v1"))
        .await
        .unwrap();
    fixture.open_smoke(&admin(), &smoke(120)).await.unwrap();
    assert_eq!(fixture.limits(PARENT).await, (80, 80));
    let mut session = fixture.store.session().await.unwrap();
    let snapshot = session
        .root_budget_monetary_snapshot(&admin(), PARENT)
        .await
        .unwrap();
    assert!(snapshot.unresolved.iter().all(|issue| !matches!(
        issue.reason,
        RootBudgetUnresolvedReason::CallCostOverrun
            | RootBudgetUnresolvedReason::AuthorizationLimitExceeded
    )));
    // A key named after the smoke scope or its own request is a new request.
    let request = parse_root_budget_amend(&json!({
        "request_key": "reg-1",
        "billing_scope": PARENT,
        "reason": "halt",
        "stop": true,
    }))
    .unwrap();
    let response = session
        .amend_root_budget(&admin(), &request, 6)
        .await
        .unwrap();
    assert!(!response.replayed);
    assert_eq!(response.limit_amend_count, 1);
}

#[tokio::test]
async fn the_one_off_root_pays_for_exactly_one_call() {
    let (fixture, _) = Fixture::sent().await;
    let refusal = fixture
        .store
        .reserve_budget_call_typed(&worker(), &reservation(SMOKE, "second", 1))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal, BudgetPreDispatchRefusal::RootBudgetExhausted);
}

#[tokio::test]
async fn a_charged_end_settles_the_call_and_stops_the_root_once() {
    let (fixture, call) = Fixture::sent().await;
    let settlement = SmokeCallSettlement::Charged(charge(4, "smoke-price"));
    let ended = fixture
        .close_smoke(&fence(&call), &settlement)
        .await
        .unwrap();
    assert!(ended.response_usable());
    assert_eq!(ended.block_reason, None);
    assert_eq!(ended.call.state, BudgetCallState::Finalized);
    assert_eq!(ended.call.actual_cost_micros, Some(4));
    let root = fixture.root(SMOKE).await;
    assert_eq!((root.spent_micros, root.reserved_micros), (4, 0));
    assert!(root.stopped);
    assert_eq!(root.stop_reason.as_deref(), Some("smoke_complete"));
    // The unspent six are not reusable.
    let refusal = fixture
        .store
        .reserve_budget_call_typed(&worker(), &reservation(SMOKE, "second", 1))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal, BudgetPreDispatchRefusal::RootStopped);
    let before = fixture.dump().await;
    for again in [settlement, SmokeCallSettlement::Unknown] {
        let error = fixture
            .close_smoke(&fence(&call), &again)
            .await
            .unwrap_err();
        assert_eq!(code(&error), "conflict");
        assert_eq!(fixture.dump().await, before);
    }
}

#[tokio::test]
async fn an_overrun_is_booked_and_still_ends_the_test_once() {
    let (fixture, call) = Fixture::sent().await;
    let settlement = SmokeCallSettlement::Charged(charge(11, "smoke-price"));
    let ended = fixture
        .close_smoke(&fence(&call), &settlement)
        .await
        .unwrap();
    assert!(!ended.response_usable());
    assert_eq!(ended.call.state, BudgetCallState::Finalized);
    assert_eq!(ended.block_reason.as_deref(), Some("cost_overrun"));
    let root = fixture.root(SMOKE).await;
    assert_eq!(root.spent_micros, 11);
    assert_eq!(root.stop_reason.as_deref(), Some("cost_overrun"));
    let before = fixture.dump().await;
    let error = fixture
        .close_smoke(&fence(&call), &settlement)
        .await
        .unwrap_err();
    assert_eq!(code(&error), "conflict");
    assert_eq!(fixture.dump().await, before);
}

#[tokio::test]
async fn an_accounting_overflow_marks_uncertain_unusable_and_ends_once() {
    let (fixture, call) = Fixture::sent().await;
    sqlx::query("UPDATE root_budgets SET spent_micros = 1 WHERE billing_scope = ?")
        .bind(SMOKE)
        .execute(&fixture.sql)
        .await
        .unwrap();
    let ended = fixture
        .close_smoke(
            &fence(&call),
            &SmokeCallSettlement::Charged(charge(i64::MAX, "smoke-price")),
        )
        .await
        .unwrap();
    assert!(!ended.response_usable());
    assert_eq!(ended.call.state, BudgetCallState::Uncertain);
    assert_eq!(
        ended.call.terminal_reason.as_deref(),
        Some("cost_accounting_overflow")
    );
    assert_eq!(
        ended.block_reason.as_deref(),
        Some("cost_accounting_overflow")
    );
    let root = fixture.root(SMOKE).await;
    assert!(root.stopped);
    assert_eq!(
        root.stop_reason.as_deref(),
        Some("cost_accounting_overflow")
    );
    let before = fixture.dump().await;
    for again in [
        SmokeCallSettlement::Charged(charge(4, "smoke-price")),
        SmokeCallSettlement::Unknown,
    ] {
        let error = fixture
            .close_smoke(&fence(&call), &again)
            .await
            .unwrap_err();
        assert_eq!(code(&error), "conflict");
        assert_eq!(fixture.dump().await, before);
    }
}

#[tokio::test]
async fn lease_expiry_and_preexisting_stops_mark_response_unusable() {
    // 1. Lease expired at settlement time.
    let (fixture, call) = Fixture::sent().await;
    let mut expired = fence(&call);
    expired.now = call.lease_until + 1;
    let ended = fixture
        .close_smoke(
            &expired,
            &SmokeCallSettlement::Charged(charge(4, "smoke-price")),
        )
        .await
        .unwrap();
    assert!(!ended.response_usable());
    assert_eq!(ended.call.state, BudgetCallState::Finalized);
    assert_eq!(ended.block_reason.as_deref(), Some("lease_expired"));

    // 2. Root already stopped by another admin before settlement.
    let (fixture, call) = Fixture::sent().await;
    fixture
        .store
        .stop_root_budget(&admin(), SMOKE, "halt", 3)
        .await
        .unwrap();
    let ended = fixture
        .close_smoke(
            &fence(&call),
            &SmokeCallSettlement::Charged(charge(4, "smoke-price")),
        )
        .await
        .unwrap();
    assert!(!ended.response_usable());
    assert_eq!(ended.call.state, BudgetCallState::Finalized);
    assert_eq!(ended.block_reason.as_deref(), Some("root_stopped"));
    assert_eq!(
        fixture.root(SMOKE).await.stop_reason.as_deref(),
        Some("halt")
    );

    // 3. Dispatch group already stopped before settlement.
    let (fixture, call) = Fixture::sent().await;
    fixture
        .store
        .stop_dispatch_group(&admin(), SMOKE, &call.dispatch_group_id, "halt_group", 3)
        .await
        .unwrap();
    let ended = fixture
        .close_smoke(
            &fence(&call),
            &SmokeCallSettlement::Charged(charge(4, "smoke-price")),
        )
        .await
        .unwrap();
    assert!(!ended.response_usable());
    assert_eq!(ended.call.state, BudgetCallState::Finalized);
    assert_eq!(
        ended.block_reason.as_deref(),
        Some("dispatch_group_stopped")
    );
}

#[tokio::test]
async fn abort_smoke_root_stops_unsent_root_and_refuses_dispatched_calls() {
    // 1. Pre-dispatch failure with no reservation stops the one-off root once.
    let fixture = Fixture::new(1_000, 100).await;
    fixture.open_smoke(&admin(), &smoke(10)).await.unwrap();
    {
        let mut session = fixture.store.session().await.unwrap();
        let stopped = session
            .abort_smoke_root(&admin(), SMOKE, None, 6)
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert!(stopped.stopped);
        assert_eq!(stopped.stop_reason.as_deref(), Some("smoke_complete"));
    }
    let refusal = fixture
        .store
        .reserve_budget_call_typed(&worker(), &reservation(SMOKE, "after-abort", 1))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal, BudgetPreDispatchRefusal::RootStopped);
    let before = fixture.dump().await;
    {
        let mut session = fixture.store.session().await.unwrap();
        let error = session
            .abort_smoke_root(&admin(), SMOKE, None, 7)
            .await
            .unwrap_err();
        assert_eq!(code(&error), "conflict");
    }
    assert_eq!(fixture.dump().await, before);

    // 2. Pre-dispatch failure with a Reserved call refuses None, releases with fence.
    let fixture = Fixture::new(1_000, 100).await;
    fixture.open_smoke(&admin(), &smoke(10)).await.unwrap();
    let reserved = fixture
        .store
        .reserve_budget_call(&worker(), &reservation(SMOKE, "unsent", 10))
        .await
        .unwrap();
    let before = fixture.dump().await;
    {
        let mut session = fixture.store.session().await.unwrap();
        let error = session
            .abort_smoke_root(&admin(), SMOKE, None, 6)
            .await
            .unwrap_err();
        assert_eq!(code(&error), "conflict");
    }
    assert_eq!(fixture.dump().await, before);
    let reserved_fence = fence(&reserved);
    {
        let mut session = fixture.store.session().await.unwrap();
        let stopped = session
            .abort_smoke_root(&admin(), SMOKE, Some(&reserved_fence), 6)
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert!(stopped.stopped);
        assert_eq!(stopped.reserved_micros, 0);
        assert_eq!(stopped.spent_micros, 0);
        assert_eq!(stopped.stop_reason.as_deref(), Some("smoke_complete"));
    }
    let released = fixture
        .store
        .budget_call(&admin(), SMOKE, "unsent")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(released.state, BudgetCallState::Released);
    let before = fixture.dump().await;
    {
        let mut session = fixture.store.session().await.unwrap();
        let error = session
            .abort_smoke_root(&admin(), SMOKE, Some(&reserved_fence), 7)
            .await
            .unwrap_err();
        assert_eq!(code(&error), "conflict");
    }
    assert_eq!(fixture.dump().await, before);

    // 3. Once dispatched, abort is refused with or without fence, zero writes.
    let (fixture, call) = Fixture::sent().await;
    let call_fence = fence(&call);
    let before = fixture.dump().await;
    for maybe_fence in [None, Some(&call_fence)] {
        let mut session = fixture.store.session().await.unwrap();
        let error = session
            .abort_smoke_root(&admin(), SMOKE, maybe_fence, 6)
            .await
            .unwrap_err();
        assert_eq!(code(&error), "conflict");
    }
    assert_eq!(fixture.dump().await, before);

    // 4. Ordinary root and non-Admin caller are refused with zero writes.
    let before = fixture.dump().await;
    {
        let mut session = fixture.store.session().await.unwrap();
        let error = session
            .abort_smoke_root(&admin(), PARENT, None, 6)
            .await
            .unwrap_err();
        assert_eq!(code(&error), "invalid_input");
    }
    {
        let mut session = fixture.store.session().await.unwrap();
        let error = session
            .abort_smoke_root(&worker(), SMOKE, None, 6)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Forbidden), "{error:?}");
    }
    assert_eq!(fixture.dump().await, before);
}

#[tokio::test]
async fn an_unknown_cost_stays_uncertain_and_held() {
    let (fixture, call) = Fixture::sent().await;
    let ended = fixture
        .close_smoke(&fence(&call), &SmokeCallSettlement::Unknown)
        .await
        .unwrap();
    assert!(!ended.response_usable());
    assert_eq!(ended.call.state, BudgetCallState::Uncertain);
    assert_eq!(ended.call.actual_cost_micros, None);
    let root = fixture.root(SMOKE).await;
    assert_eq!((root.spent_micros, root.reserved_micros), (0, 10));
    assert_eq!(root.stop_reason.as_deref(), Some("smoke_complete"));
    let before = fixture.dump().await;
    let error = fixture
        .close_smoke(&fence(&call), &SmokeCallSettlement::Unknown)
        .await
        .unwrap_err();
    assert_eq!(code(&error), "conflict");
    assert_eq!(fixture.dump().await, before);
}

#[tokio::test]
async fn an_unknown_end_on_a_root_someone_else_stopped_is_still_final() {
    let (fixture, call) = Fixture::sent().await;
    fixture
        .store
        .stop_root_budget(&admin(), SMOKE, "halt", 3)
        .await
        .unwrap();
    fixture
        .close_smoke(&fence(&call), &SmokeCallSettlement::Unknown)
        .await
        .unwrap();
    let before = fixture.dump().await;
    for again in [
        SmokeCallSettlement::Charged(charge(4, "smoke-price")),
        SmokeCallSettlement::Unknown,
    ] {
        let error = fixture
            .close_smoke(&fence(&call), &again)
            .await
            .unwrap_err();
        assert_eq!(code(&error), "conflict");
        assert_eq!(fixture.dump().await, before);
    }
}

#[tokio::test]
async fn a_call_recovered_as_uncertain_can_still_be_ended_with_its_bill() {
    let (fixture, call) = Fixture::sent().await;
    fixture
        .store
        .recover_interrupted_dispatches(4)
        .await
        .unwrap();
    let ended = fixture
        .close_smoke(
            &fence(&call),
            &SmokeCallSettlement::Charged(charge(4, "smoke-price")),
        )
        .await
        .unwrap();
    assert!(ended.response_usable());
    assert_eq!(ended.call.state, BudgetCallState::Finalized);
    assert_eq!(fixture.events(SMOKE, "cost_reconciled").await.len(), 1);
    assert!(fixture.root(SMOKE).await.stopped);
}

#[tokio::test]
async fn an_end_that_does_not_match_the_call_writes_nothing() {
    let (fixture, call) = Fixture::sent().await;
    let before = fixture.dump().await;
    let mut stale = fence(&call);
    stale.lease_token = "another".into();
    assert!(matches!(
        fixture
            .close_smoke(&stale, &SmokeCallSettlement::Unknown)
            .await,
        Err(Error::Cancelled)
    ));
    // A bill in another price version than the root's.
    let error = fixture
        .close_smoke(
            &fence(&call),
            &SmokeCallSettlement::Charged(charge(4, "price-v1")),
        )
        .await
        .unwrap_err();
    assert_eq!(code(&error), "charge_pricing_identity_mismatch");
    // An ordinary root is not ended this way.
    let parent_call = fixture.dispatched(PARENT, "ordinary", 10).await;
    let after_dispatch = fixture.dump().await;
    let error = fixture
        .close_smoke(&fence(&parent_call), &SmokeCallSettlement::Unknown)
        .await
        .unwrap_err();
    assert_eq!(code(&error), "invalid_input");
    assert_eq!(fixture.dump().await, after_dispatch);
    assert_ne!(before, after_dispatch);
}

#[tokio::test]
async fn an_undispatched_call_is_not_settled() {
    let fixture = Fixture::new(1_000, 100).await;
    fixture.open_smoke(&admin(), &smoke(10)).await.unwrap();
    let call = fixture
        .store
        .reserve_budget_call(&worker(), &reservation(SMOKE, "unsent", 10))
        .await
        .unwrap();
    let before = fixture.dump().await;
    for settlement in [
        SmokeCallSettlement::Charged(charge(4, "smoke-price")),
        SmokeCallSettlement::Unknown,
    ] {
        let error = fixture
            .close_smoke(&fence(&call), &settlement)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Conflict(_)), "{error:?}");
        assert_eq!(fixture.dump().await, before);
    }
}

#[tokio::test]
async fn abort_smoke_root_with_fence_conflicts_when_another_unreleased_call_exists() {
    let fixture = Fixture::new(1_000, 100).await;
    fixture.open_smoke(&admin(), &smoke(20)).await.unwrap();
    let c1 = fixture
        .store
        .reserve_budget_call(&worker(), &reservation(SMOKE, "call-1", 10))
        .await
        .unwrap();
    let c2 = fixture
        .store
        .reserve_budget_call(&worker(), &reservation(SMOKE, "call-2", 10))
        .await
        .unwrap();
    let fence1 = fence(&c1);
    let before = fixture.dump().await;

    {
        let mut session = fixture.store.session().await.unwrap();
        let error = session
            .abort_smoke_root(&admin(), SMOKE, Some(&fence1), 6)
            .await
            .unwrap_err();
        assert_eq!(code(&error), "conflict");
    }

    assert_eq!(fixture.dump().await, before);
    let root = fixture.root(SMOKE).await;
    assert!(!root.stopped);
    assert_eq!(root.reserved_micros, 20);
    for id in [&c1.call_id, &c2.call_id] {
        let call = fixture
            .store
            .budget_call(&admin(), SMOKE, id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call.state, BudgetCallState::Reserved);
    }
}
