//! End-to-end management job wiring tests for `service.register`
//! (plan2:AM-38, plan2:H2-01, plan2:H2-02, plan2:H2-09).
//! All remote smoke tests use an in-process test transport double; zero
//! external network calls are made.

use async_trait::async_trait;
use evo_core::routing::RoutingStage;
use evo_core::{Context, Error, Result, Role, hash};
use evo_engine::dispatch::{
    ManagementCancelArrival, ManagementCommittedEffect, ManagementDispatcher,
    ManagementFeeKnowledge, ManagementJobState, ManagementResultV2,
    ManagementServiceRegistrationResultV2, VersionedManagementJob,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, SmokeOutcome, SmokeRequestSpec, SmokeTransport, begin_smoke_test,
    finish_smoke_test, parse_service_register_request, registration_record, smoke_billing_scope,
    smoke_call_id, smoke_cost_micros, smoke_request_spec, transport_code_digest,
    verify_stored_registration,
};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetCallFence, BudgetCallReservation, BudgetCallState, BudgetStage, RootBudgetAuthorization,
    UsageCharge, parse_root_budget_amend,
};
use evo_storage::routing::{ServiceState, parse_routing_bind_request};
use evo_storage::sqlx;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct ScriptedSmokeTransport {
    prepare_err: bool,
    outcome: SmokeOutcome,
    prepares: AtomicUsize,
    sends: AtomicUsize,
}

impl ScriptedSmokeTransport {
    fn passing(amount_micros: i64) -> Arc<Self> {
        Arc::new(Self {
            prepare_err: false,
            outcome: SmokeOutcome::Passed(UsageCharge {
                amount_micros,
                currency: "USD".into(),
                pricing_version: String::new(),
                provider_request_id: "smoke-req-ok".into(),
                usage_record_id: "smoke-usage-ok".into(),
                output_digest: Some(hash(b"ok")),
            }),
            prepares: AtomicUsize::new(0),
            sends: AtomicUsize::new(0),
        })
    }

    fn failed_after_send(amount_micros: i64) -> Arc<Self> {
        Arc::new(Self {
            prepare_err: false,
            outcome: SmokeOutcome::Failed(UsageCharge {
                amount_micros,
                currency: "USD".into(),
                pricing_version: String::new(),
                provider_request_id: "smoke-req-fail".into(),
                usage_record_id: "smoke-usage-fail".into(),
                output_digest: Some(hash(b"bad")),
            }),
            prepares: AtomicUsize::new(0),
            sends: AtomicUsize::new(0),
        })
    }

    fn uncertain() -> Arc<Self> {
        Arc::new(Self {
            prepare_err: false,
            outcome: SmokeOutcome::Uncertain,
            prepares: AtomicUsize::new(0),
            sends: AtomicUsize::new(0),
        })
    }

    fn prepare_fails() -> Arc<Self> {
        Arc::new(Self {
            prepare_err: true,
            outcome: SmokeOutcome::Uncertain,
            prepares: AtomicUsize::new(0),
            sends: AtomicUsize::new(0),
        })
    }

    fn sends(&self) -> usize {
        self.sends.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl SmokeTransport for ScriptedSmokeTransport {
    fn prepare(&self, _spec: &SmokeRequestSpec) -> Result<()> {
        self.prepares.fetch_add(1, Ordering::SeqCst);
        if self.prepare_err {
            Err(Error::Forbidden)
        } else {
            Ok(())
        }
    }

    async fn send(&self, spec: &SmokeRequestSpec) -> SmokeOutcome {
        let n = self.sends.fetch_add(1, Ordering::SeqCst) + 1;
        match &self.outcome {
            SmokeOutcome::Passed(charge) => {
                let mut filled = charge.clone();
                filled.pricing_version = spec.pricing_version.clone();
                filled.provider_request_id = format!("{}-{n}", filled.provider_request_id);
                filled.usage_record_id = format!("{}-{n}", filled.usage_record_id);
                SmokeOutcome::Passed(filled)
            }
            SmokeOutcome::Failed(charge) => {
                let mut filled = charge.clone();
                filled.pricing_version = spec.pricing_version.clone();
                filled.provider_request_id = format!("{}-{n}", filled.provider_request_id);
                filled.usage_record_id = format!("{}-{n}", filled.usage_record_id);
                SmokeOutcome::Failed(filled)
            }
            SmokeOutcome::Uncertain => SmokeOutcome::Uncertain,
        }
    }
}

async fn open_store() -> (tempfile::TempDir, std::path::PathBuf, Store) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("service-register.sqlite3");
    let store = Store::open(&path).await.unwrap();
    (dir, path, store)
}

fn admin_in(ns: &str) -> Context {
    Context::new(ns, "admin", Role::Admin).unwrap()
}

fn loopback_payload(request_key: &str, service_id: &str) -> Value {
    json!({
        "request_key": request_key,
        "service_id": service_id,
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "http://127.0.0.1:8080/v1/chat/completions",
        "model": "fixture/model-loopback",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "fixture-local-account",
        "max_output_tokens": 4096,
        "timeout_ms": 60_000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 100,
            "output_micros_per_mtok": 200
        },
        "sampling_support": ["vendor_default_v1", "temperature_zero_v1"],
        "declared_default_effort": null
    })
}

fn remote_payload(
    request_key: &str,
    service_id: &str,
    parent_billing_scope: &str,
    input_price: u64,
    output_price: u64,
) -> Value {
    json!({
        "request_key": request_key,
        "service_id": service_id,
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "https://api.example.test/v1/chat/completions",
        "model": format!("org/{service_id}"),
        "credential_kind": "console_api_key",
        "credential_environment_key": "EXAMPLE_API_KEY",
        "credential_principal": "example-billing-account",
        "max_output_tokens": 4096,
        "timeout_ms": 60_000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": input_price,
            "output_micros_per_mtok": output_price
        },
        "sampling_support": ["vendor_default_v1"],
        "declared_default_effort": "medium",
        "parent_billing_scope": parent_billing_scope
    })
}

fn retire_payload(request_key: &str, service_id: &str) -> Value {
    json!({
        "request_key": request_key,
        "service_id": service_id,
        "retire": true
    })
}

async fn authorize_parent(
    store: &Store,
    admin: &Context,
    scope: &str,
    currency: &str,
    allowed_namespaces: Vec<String>,
    total_limit_micros: i64,
    per_call_cap_micros: i64,
) {
    store
        .authorize_root_budget(
            admin,
            &RootBudgetAuthorization {
                root_budget_id: format!("root-{scope}"),
                billing_scope: scope.into(),
                allowed_namespaces,
                currency: currency.into(),
                pricing_version: hash(b"parent-pricing-v1"),
                payment_subject: "fixture-payer".into(),
                authorization_receipt_digest: hash(b"fixture-receipt"),
                per_call_cap_micros,
                total_limit_micros,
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
) -> evo_storage::ManagementJobV2 {
    let start = Instant::now();
    loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(ctx, job_id).await.unwrap() else {
            panic!("expected v2 management job")
        };
        if matches!(
            job.state,
            ManagementJobState::Succeeded
                | ManagementJobState::Failed
                | ManagementJobState::Blocked
                | ManagementJobState::Cancelled
        ) {
            let finished = job
                .finished_at
                .expect("terminal service.register job must stamp finished_at");
            assert!(finished >= job.created_at, "{job:?}");
            return job;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "stuck: {job:?}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn watch_version(path: &Path) -> (sqlx::SqliteConnection, i64) {
    let opts = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true);
    let mut conn = sqlx::ConnectOptions::connect(&opts).await.unwrap();
    let v: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    (conn, v)
}

async fn current_version(conn: &mut sqlx::SqliteConnection) -> i64 {
    sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(conn)
        .await
        .unwrap()
}

#[tokio::test]
async fn loopback_register_and_retire_succeed_through_async_job_and_bind() {
    let (_dir, path, store) = open_store().await;
    let admin = admin_in("ns-loopback");
    let transport = ScriptedSmokeTransport::passing(1);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(transport.clone());

    let payload = loopback_payload("req-loop-1", "svc-local");
    let submitted = dispatcher
        .submit(&admin, "service.register", payload.clone())
        .await
        .unwrap();
    let job = wait_terminal(&dispatcher, &admin, submitted.identity().id).await;
    assert_eq!(job.state, ManagementJobState::Succeeded, "{job:?}");
    assert_eq!(job.step, "service_registered");
    assert_eq!(job.error_code, None);
    assert_eq!(transport.sends(), 0, "loopback must not run smoke test");

    let ServiceRegisterRequest::Register(desc) = parse_service_register_request(&payload).unwrap()
    else {
        panic!("expected register");
    };
    let expected = registration_record("ns-loopback", &desc, &transport_code_digest()).unwrap();
    let Some(ManagementResultV2::ServiceRegistration(res)) = job.result else {
        panic!("expected ServiceRegistration result, got {:?}", job.result);
    };
    assert_eq!(
        res,
        ManagementServiceRegistrationResultV2::ServiceRegistered {
            service_id: "svc-local".into(),
            revision: 1,
            registration_digest: expected.registration_digest.clone(),
            model_digest: expected.model_digest.clone(),
            pricing_version: expected.pricing_version.clone(),
            smoke_billing_scope: None,
        }
    );

    let view = dispatcher.status_view(&admin, &job.id).await.unwrap();
    assert!(matches!(
        view.fee_knowledge,
        ManagementFeeKnowledge::KnownNone
    ));
    assert!(view.pending_fees.as_deref().unwrap().is_empty());
    assert!(matches!(
        view.committed_side_effects.as_deref(),
        Some([ManagementCommittedEffect::ServiceRegistered {
            service_id,
            revision: 1,
            smoke_billing_scope: None,
            ..
        }]) if service_id == "svc-local"
    ));

    // Bindable immediately after registration.
    let mut stages = serde_json::Map::new();
    for stage in RoutingStage::ALL {
        stages.insert(stage.as_str().into(), json!({"mode": "none"}));
    }
    stages.insert(
        "reflection".into(),
        json!({"mode": "service", "service_id": "svc-local"}),
    );
    let bind_req = parse_routing_bind_request(&json!({
        "request_key": "bind-local-1",
        "expected_current_binding_seq": 0,
        "policy": {
            "schema": "rsia.model_routing_policy.v1",
            "namespace": "ns-loopback",
            "sampling_profile": "vendor_default_v1",
            "stages": stages,
        }
    }))
    .unwrap();
    let mut session = store.session().await.unwrap();
    let bound = session
        .bind_routing_policy(&admin, &bind_req, &transport_code_digest(), 100)
        .await
        .unwrap();
    let stored = session
        .routing_policy_with_services(&admin, &bound.policy_digest)
        .await
        .unwrap()
        .unwrap();
    verify_stored_registration("ns-loopback", &stored.services["svc-local"]).unwrap();
    session.commit().await.unwrap();

    // Retire via AsyncJob.
    let retire_submitted = dispatcher
        .submit(
            &admin,
            "service.register",
            retire_payload("req-retire-1", "svc-local"),
        )
        .await
        .unwrap();
    let retire_job = wait_terminal(&dispatcher, &admin, retire_submitted.identity().id).await;
    assert_eq!(
        retire_job.state,
        ManagementJobState::Succeeded,
        "{retire_job:?}"
    );
    assert_eq!(retire_job.step, "service_retired");
    let Some(ManagementResultV2::ServiceRegistration(retire_res)) = retire_job.result else {
        panic!(
            "expected ServiceRegistration result, got {:?}",
            retire_job.result
        );
    };
    assert_eq!(
        retire_res,
        ManagementServiceRegistrationResultV2::ServiceRetired {
            service_id: "svc-local".into(),
            revision: 2,
            registration_digest: expected.registration_digest.clone(),
        }
    );

    let mut conn = sqlx::ConnectOptions::connect(
        &sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .read_only(true),
    )
    .await
    .unwrap();
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT revision, registration_json, registration_digest
           FROM model_service_registrations
          WHERE namespace='ns-loopback' AND service_id='svc-local'
          ORDER BY revision",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, 1);
    assert_eq!(rows[1].0, 2);
    assert_eq!(rows[0].1, rows[1].1);
    assert_eq!(rows[0].2, rows[1].2);
}

#[tokio::test]
async fn submission_refuses_field_errors_and_wrong_roles_with_zero_writes() {
    let (_dir, path, store) = open_store().await;
    let admin = admin_in("ns-validate");
    let evaluator = Context::new("ns-validate", "eval", Role::Evaluator).unwrap();
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), evaluator.clone()]).unwrap();
    let (mut watcher, before) = watch_version(&path).await;

    // Non-Admin roles refused before parsing or writing.
    let valid = loopback_payload("req-role", "svc-role");
    for ctx in [
        evaluator,
        Context::new("ns-validate", "agent", Role::Agent).unwrap(),
        Context::new("ns-validate", "host", Role::Host).unwrap(),
        Context::new("ns-validate", "worker", Role::Worker).unwrap(),
    ] {
        let err = dispatcher
            .submit(&ctx, "service.register", valid.clone())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Forbidden), "{err:?}");
    }

    // Forbidden credential_kind keeps its dedicated code.
    let mut bad_kind = loopback_payload("req-kind", "svc-kind");
    bad_kind["credential_kind"] = json!("oauth_token");
    let err = dispatcher
        .submit(&admin, "service.register", bad_kind)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Invalid(code) if code == "credential_kind_forbidden"),
        "{err:?}"
    );

    // Closing-rule & field violations return invalid_input with zero writes.
    let mut cases = Vec::new();
    // Loopback with parent_billing_scope
    let mut loop_with_parent = loopback_payload("req-c1", "svc-c1");
    loop_with_parent["parent_billing_scope"] = json!("parent-1");
    cases.push(("loopback_with_parent", loop_with_parent));
    // Loopback with non-null env key
    let mut loop_with_env = loopback_payload("req-c2", "svc-c2");
    loop_with_env["credential_environment_key"] = json!("EXAMPLE_API_KEY");
    cases.push(("loopback_with_env", loop_with_env));
    // Remote missing parent_billing_scope
    let mut remote_no_parent = remote_payload("req-c3", "svc-c3", "parent-1", 10, 10);
    remote_no_parent
        .as_object_mut()
        .unwrap()
        .remove("parent_billing_scope");
    cases.push(("remote_no_parent", remote_no_parent));
    // Remote with local_loopback credential_kind
    let mut remote_loop_kind = remote_payload("req-c4", "svc-c4", "parent-1", 10, 10);
    remote_loop_kind["credential_kind"] = json!("local_loopback");
    cases.push(("remote_loop_kind", remote_loop_kind));
    // https://127.0.0.1 is non-loopback -> refused with local_loopback
    let mut https_loop = loopback_payload("req-c5", "svc-c5");
    https_loop["endpoint"] = json!("https://127.0.0.1:8443/v1/chat/completions");
    cases.push(("https_loopback_as_local", https_loop));
    // Unknown key
    let mut extra_key = loopback_payload("req-c6", "svc-c6");
    extra_key["unknown"] = json!(true);
    cases.push(("extra_key", extra_key));
    // Bad retire shape
    cases.push((
        "retire_false",
        json!({"request_key": "req-c7", "service_id": "svc-c7", "retire": false}),
    ));
    // Oversized registration JCS (> 16 KiB)
    let mut huge = loopback_payload("req-c8", "svc-c8");
    huge["sampling_support"] = json!(vec!["vendor_default_v1"; 900]);
    cases.push(("oversized_jcs", huge));

    for (label, bad) in cases {
        let err = dispatcher
            .submit(&admin, "service.register", bad)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Invalid(code) if code == "invalid_input"),
            "{label}: {err:?}"
        );
    }

    assert_eq!(current_version(&mut watcher).await, before, "zero writes");
}

#[tokio::test]
async fn remote_register_deducts_parent_once_replays_same_key_and_breaks_deadlock() {
    let (_dir, _path, store) = open_store().await;
    let admin_a = admin_in("ns-alpha");
    let admin_b = admin_in("ns-beta");
    authorize_parent(
        &store,
        &admin_a,
        "parent-a",
        "USD",
        vec!["ns-alpha".into()],
        10_000,
        5_000,
    )
    .await;
    authorize_parent(
        &store,
        &admin_b,
        "parent-b",
        "USD",
        vec!["ns-beta".into()],
        10_000,
        5_000,
    )
    .await;

    let transport = ScriptedSmokeTransport::passing(1);
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin_a.clone(), admin_b.clone()])
            .unwrap()
            .with_smoke_transport(transport.clone());

    // Service 1: priced service, registered before any ModelRoutingPolicyV1 exists.
    let req1 = remote_payload(
        "shared-key",
        "svc-remote-1",
        "parent-a",
        1_500_000,
        2_000_000,
    );
    let cost1 = i64::try_from(smoke_cost_micros(1_500_000, 2_000_000)).unwrap();
    let sub1 = dispatcher
        .submit(&admin_a, "service.register", req1.clone())
        .await
        .unwrap();
    let job1 = wait_terminal(&dispatcher, &admin_a, sub1.identity().id).await;
    assert_eq!(job1.state, ManagementJobState::Succeeded, "{job1:?}");
    let scope1 = smoke_billing_scope("ns-alpha", "admin", "svc-remote-1", "shared-key").unwrap();
    assert!(matches!(
        &job1.result,
        Some(ManagementResultV2::ServiceRegistration(
            ManagementServiceRegistrationResultV2::ServiceRegistered {
                service_id,
                revision: 1,
                smoke_billing_scope: Some(scope),
                ..
            }
        )) if service_id == "svc-remote-1" && scope == &scope1
    ));
    assert_eq!(transport.sends(), 1);

    // Service 2: zero-price service (cost=1) registered right after with no routing policy bound.
    let req2 = remote_payload("req-zero", "svc-remote-2", "parent-a", 0, 0);
    let sub2 = dispatcher
        .submit(&admin_a, "service.register", req2)
        .await
        .unwrap();
    let job2 = wait_terminal(&dispatcher, &admin_a, sub2.identity().id).await;
    assert_eq!(job2.state, ManagementJobState::Succeeded, "{job2:?}");
    assert_eq!(transport.sends(), 2);

    // Parent total equals original minus sum of smoke caps; smoke root is stopped.
    let parent_after = store
        .root_budget(&admin_a, "parent-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parent_after.total_limit_micros, 10_000 - cost1 - 1);
    let smoke_root = store.root_budget(&admin_a, &scope1).await.unwrap().unwrap();
    assert!(smoke_root.stopped);
    assert_eq!(smoke_root.total_limit_micros, cost1);
    assert_eq!(smoke_root.per_call_cap_micros, cost1);

    // status_view exposes the finalized smoke call in fee_knowledge with empty pending_fees.
    let view1 = dispatcher.status_view(&admin_a, &job1.id).await.unwrap();
    match view1.fee_knowledge {
        ManagementFeeKnowledge::TrustedCalls(calls) => {
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].billing_scope, scope1);
            assert_eq!(calls[0].state, BudgetCallState::Finalized);
            assert_eq!(calls[0].actual_cost_micros, Some(1));
            assert!(calls[0].execution_closed);
        }
        other => panic!("expected TrustedCalls, got {other:?}"),
    }
    assert!(view1.pending_fees.as_deref().unwrap().is_empty());

    // Same (actor, request_key) replay returns the exact same job, zero new deduction or send.
    let replay = dispatcher
        .submit(&admin_a, "service.register", req1.clone())
        .await
        .unwrap();
    assert_eq!(replay.identity().id, job1.id);
    assert_eq!(replay.identity().state, ManagementJobState::Succeeded);
    assert_eq!(transport.sends(), 2);
    assert_eq!(
        store
            .root_budget(&admin_a, "parent-a")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        10_000 - cost1 - 1
    );

    // Same (actor, request_key) with different payload returns Conflict at submit.
    let mut different = req1.clone();
    different["timeout_ms"] = json!(30_000);
    let err = dispatcher
        .submit(&admin_a, "service.register", different)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Conflict(_)), "{err:?}");
    assert_eq!(transport.sends(), 2);

    // Subsequent budget.root.amend with the SAME request_key is NOT treated as replay (plan2:RV-132).
    let amend = parse_root_budget_amend(&json!({
        "request_key": "shared-key",
        "billing_scope": "parent-a",
        "new_total_limit_micros": 10_000 - cost1 - 1 - 10,
        "reason": "manual tightening after smoke"
    }))
    .unwrap();
    let mut session = store.session().await.unwrap();
    let amended = session
        .amend_root_budget(&admin_a, &amend, 50)
        .await
        .unwrap();
    session.commit().await.unwrap();
    assert!(!amended.replayed);

    // Second namespace with identical service_id and request_key gets a distinct smoke scope (plan2:RV-131).
    let req_b = remote_payload(
        "shared-key",
        "svc-remote-1",
        "parent-b",
        1_500_000,
        2_000_000,
    );
    let sub_b = dispatcher
        .submit(&admin_b, "service.register", req_b)
        .await
        .unwrap();
    let job_b = wait_terminal(&dispatcher, &admin_b, sub_b.identity().id).await;
    assert_eq!(job_b.state, ManagementJobState::Succeeded, "{job_b:?}");
    let scope_b = smoke_billing_scope("ns-beta", "admin", "svc-remote-1", "shared-key").unwrap();
    assert_ne!(scope_b, scope1);
    assert_eq!(transport.sends(), 3);
}

#[tokio::test]
async fn in_job_refusals_end_failed_with_exact_error_codes_and_zero_parent_deduction() {
    let (_dir, _path, store) = open_store().await;
    let admin = admin_in("ns-refuse");
    let other_admin = admin_in("other-ns");
    authorize_parent(
        &store,
        &admin,
        "parent-ok",
        "USD",
        vec!["ns-refuse".into()],
        50_000,
        50_000,
    )
    .await;
    authorize_parent(
        &store,
        &admin,
        "parent-eur",
        "EUR",
        vec!["ns-refuse".into()],
        50_000,
        50_000,
    )
    .await;
    authorize_parent(
        &store,
        &other_admin,
        "parent-other-ns",
        "USD",
        vec!["other-ns".into()],
        50_000,
        50_000,
    )
    .await;
    authorize_parent(
        &store,
        &admin,
        "parent-tiny",
        "USD",
        vec!["ns-refuse".into()],
        1,
        1,
    )
    .await;
    authorize_parent(
        &store,
        &admin,
        "parent-low-rem",
        "USD",
        vec!["ns-refuse".into()],
        10,
        10,
    )
    .await;
    {
        let now_s = store.now().unwrap();
        let mut session = store.session().await.unwrap();
        session
            .reserve_budget_call_typed(
                &admin,
                &BudgetCallReservation {
                    billing_scope: "parent-low-rem".into(),
                    call_id: "hold-call-1".into(),
                    dispatch_group_id: "hold-group-1".into(),
                    stage: BudgetStage::DevelopmentExecution,
                    actual_input_digest: hash(b"hold"),
                    request_artifact: None,
                    max_cost_micros: 10,
                    lease_token: hash(b"hold-lease"),
                    lease_until: now_s + 3600,
                    now: now_s,
                },
            )
            .await
            .unwrap()
            .unwrap();
        session.commit().await.unwrap();
    }
    authorize_parent(
        &store,
        &admin,
        "parent-100",
        "USD",
        vec!["ns-refuse".into()],
        50_000,
        1_000,
    )
    .await;
    {
        let mut session = store.session().await.unwrap();
        for i in 1..=100_i64 {
            let amend = parse_root_budget_amend(&json!({
                "request_key": format!("amend-100-{i}"),
                "billing_scope": "parent-100",
                "new_total_limit_micros": 50_000 - i,
                "reason": "fill limit_amend cap"
            }))
            .unwrap();
            session
                .amend_root_budget(&admin, &amend, 10 + i)
                .await
                .unwrap();
        }
        session.commit().await.unwrap();
    }
    authorize_parent(
        &store,
        &admin,
        "parent-stopped",
        "USD",
        vec!["ns-refuse".into()],
        50_000,
        50_000,
    )
    .await;
    {
        let stop = parse_root_budget_amend(&json!({
            "request_key": "stop-parent",
            "billing_scope": "parent-stopped",
            "stop": true,
            "reason": "stop for test"
        }))
        .unwrap();
        let mut session = store.session().await.unwrap();
        session.amend_root_budget(&admin, &stop, 5).await.unwrap();
        session.commit().await.unwrap();
    }

    let transport = ScriptedSmokeTransport::passing(1);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(transport.clone());

    // 1. Register loopback service, then duplicate active -> service_already_registered.
    let s0 = dispatcher
        .submit(
            &admin,
            "service.register",
            loopback_payload("k-orig", "svc-dup"),
        )
        .await
        .unwrap();
    assert_eq!(
        wait_terminal(&dispatcher, &admin, s0.identity().id)
            .await
            .state,
        ManagementJobState::Succeeded
    );
    let dup_active = dispatcher
        .submit(
            &admin,
            "service.register",
            remote_payload("k-dup-active", "svc-dup", "parent-ok", 100, 100),
        )
        .await
        .unwrap();
    let dup_active = wait_terminal(&dispatcher, &admin, dup_active.identity().id).await;
    assert_eq!(
        (dup_active.state, dup_active.error_code.as_deref()),
        (
            ManagementJobState::Failed,
            Some("service_already_registered")
        )
    );

    // 2. Retire svc-dup, then duplicate retired -> service_already_registered;
    //    double retire -> service_already_retired; retire missing -> not_found.
    let ret1 = dispatcher
        .submit(
            &admin,
            "service.register",
            retire_payload("k-ret-1", "svc-dup"),
        )
        .await
        .unwrap();
    assert_eq!(
        wait_terminal(&dispatcher, &admin, ret1.identity().id)
            .await
            .state,
        ManagementJobState::Succeeded
    );
    let dup_retired = dispatcher
        .submit(
            &admin,
            "service.register",
            remote_payload("k-dup-retired", "svc-dup", "parent-ok", 100, 100),
        )
        .await
        .unwrap();
    let dup_retired = wait_terminal(&dispatcher, &admin, dup_retired.identity().id).await;
    assert_eq!(
        (dup_retired.state, dup_retired.error_code.as_deref()),
        (
            ManagementJobState::Failed,
            Some("service_already_registered")
        )
    );
    let ret2 = dispatcher
        .submit(
            &admin,
            "service.register",
            retire_payload("k-ret-2", "svc-dup"),
        )
        .await
        .unwrap();
    let ret2 = wait_terminal(&dispatcher, &admin, ret2.identity().id).await;
    assert_eq!(
        (ret2.state, ret2.error_code.as_deref()),
        (ManagementJobState::Failed, Some("service_already_retired"))
    );
    let ret_missing = dispatcher
        .submit(
            &admin,
            "service.register",
            retire_payload("k-ret-missing", "svc-none"),
        )
        .await
        .unwrap();
    let ret_missing = wait_terminal(&dispatcher, &admin, ret_missing.identity().id).await;
    assert_eq!(
        (ret_missing.state, ret_missing.error_code.as_deref()),
        (ManagementJobState::Failed, Some("not_found"))
    );

    // 3. Smoke cost > 5_000_000 -> smoke_budget_refused.
    let expensive = dispatcher
        .submit(
            &admin,
            "service.register",
            remote_payload("k-expensive", "svc-exp", "parent-ok", 100_000_000_000, 0),
        )
        .await
        .unwrap();
    let expensive = wait_terminal(&dispatcher, &admin, expensive.identity().id).await;
    assert_eq!(
        (expensive.state, expensive.error_code.as_deref()),
        (ManagementJobState::Failed, Some("smoke_budget_refused"))
    );

    // 4. All 7 parent-exhausted cases -> smoke_parent_exhausted.
    for (label, parent_scope) in [
        ("missing", "parent-absent"),
        ("stopped", "parent-stopped"),
        ("non-usd", "parent-eur"),
        ("wrong-ns", "parent-other-ns"),
        ("insufficient-remaining", "parent-low-rem"),
        ("new-total-lt-1", "parent-tiny"),
        ("amend-limit-100", "parent-100"),
    ] {
        let sub = dispatcher
            .submit(
                &admin,
                "service.register",
                remote_payload(
                    &format!("k-pe-{label}"),
                    &format!("svc-pe-{label}"),
                    parent_scope,
                    0,
                    0,
                ),
            )
            .await
            .unwrap();
        let done = wait_terminal(&dispatcher, &admin, sub.identity().id).await;
        assert_eq!(
            (done.state, done.error_code.as_deref()),
            (ManagementJobState::Failed, Some("smoke_parent_exhausted")),
            "{label}: {done:?}"
        );
    }

    assert_eq!(
        transport.sends(),
        0,
        "no refused job may send a smoke request"
    );
    assert_eq!(
        store
            .root_budget(&admin, "parent-ok")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        50_000,
        "refused jobs must never deduct from parent"
    );

    // 5. Capacity full (1,000 active services): 1,001st fails with routing_capacity_exceeded
    //    (zero parent deduction), while retiring an active service still succeeds (plan2:H2-01).
    let mut session = store.session().await.unwrap();
    let digest = transport_code_digest();
    for i in 0..1_000 {
        let id = format!("cap-{i}");
        let req = loopback_payload(&format!("seed-{i}"), &id);
        let ServiceRegisterRequest::Register(desc) = parse_service_register_request(&req).unwrap()
        else {
            unreachable!()
        };
        let rec = registration_record("ns-refuse", &desc, &digest).unwrap();
        session
            .insert_service_registration(
                &admin,
                &id,
                &rec.registration_json,
                &rec.registration_digest,
                &format!("seed-{i}"),
                &hash(format!("seed-{i}").as_bytes()),
                10 + i as i64,
            )
            .await
            .unwrap();
    }
    session.commit().await.unwrap();

    let over = dispatcher
        .submit(
            &admin,
            "service.register",
            remote_payload("k-cap-over", "svc-1001", "parent-ok", 0, 0),
        )
        .await
        .unwrap();
    let over = wait_terminal(&dispatcher, &admin, over.identity().id).await;
    assert_eq!(
        (over.state, over.error_code.as_deref()),
        (
            ManagementJobState::Failed,
            Some("routing_capacity_exceeded")
        )
    );
    assert_eq!(transport.sends(), 0);
    assert_eq!(
        store
            .root_budget(&admin, "parent-ok")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        50_000
    );

    let ret_at_cap = dispatcher
        .submit(
            &admin,
            "service.register",
            retire_payload("k-ret-cap", "cap-0"),
        )
        .await
        .unwrap();
    let ret_at_cap = wait_terminal(&dispatcher, &admin, ret_at_cap.identity().id).await;
    assert_eq!(
        ret_at_cap.state,
        ManagementJobState::Succeeded,
        "{ret_at_cap:?}"
    );
}

#[tokio::test]
async fn smoke_failures_and_uncertain_do_not_register_and_allow_new_key_retry() {
    let (_dir, _path, store) = open_store().await;
    let admin = admin_in("ns-smoke-fail");
    authorize_parent(
        &store,
        &admin,
        "parent-sf",
        "USD",
        vec!["ns-smoke-fail".into()],
        10_000,
        5_000,
    )
    .await;

    // 1. Pre-dispatch prepare() failure -> Failed / smoke_failed, 0 sends, root stopped, no row.
    let t_prep = ScriptedSmokeTransport::prepare_fails();
    let d_prep = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(t_prep.clone());
    let req_prep = remote_payload("k-prep", "svc-retry", "parent-sf", 0, 0);
    let j_prep = d_prep
        .submit(&admin, "service.register", req_prep.clone())
        .await
        .unwrap();
    let j_prep = wait_terminal(&d_prep, &admin, j_prep.identity().id).await;
    assert_eq!(
        (j_prep.state, j_prep.error_code.as_deref()),
        (ManagementJobState::Failed, Some("smoke_failed"))
    );
    assert_eq!(t_prep.sends(), 0);
    let scope_prep = smoke_billing_scope("ns-smoke-fail", "admin", "svc-retry", "k-prep").unwrap();
    assert!(
        store
            .root_budget(&admin, &scope_prep)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert_eq!(
        store
            .root_budget(&admin, "parent-sf")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        9_999
    );
    // Same-key replay of failed job charges nothing more.
    let j_prep_replay = d_prep
        .submit(&admin, "service.register", req_prep)
        .await
        .unwrap();
    assert_eq!(j_prep_replay.identity().id, j_prep.id);
    assert_eq!(
        store
            .root_budget(&admin, "parent-sf")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        9_999
    );

    // 2. Post-dispatch Failed -> Failed / smoke_failed, 1 send, call finalized, root stopped, no row.
    let t_fail = ScriptedSmokeTransport::failed_after_send(1);
    let d_fail = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(t_fail.clone());
    let j_fail = d_fail
        .submit(
            &admin,
            "service.register",
            remote_payload("k-fail", "svc-retry", "parent-sf", 0, 0),
        )
        .await
        .unwrap();
    let j_fail = wait_terminal(&d_fail, &admin, j_fail.identity().id).await;
    assert_eq!(
        (j_fail.state, j_fail.error_code.as_deref()),
        (ManagementJobState::Failed, Some("smoke_failed"))
    );
    assert_eq!(t_fail.sends(), 1);
    assert_eq!(
        store
            .root_budget(&admin, "parent-sf")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        9_998
    );

    // 3. Post-dispatch Uncertain -> Failed / smoke_uncertain, call uncertain + execution_closed,
    //    root stopped, no row, pending_fees surfaces the uncertain call.
    let t_unc = ScriptedSmokeTransport::uncertain();
    let d_unc = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(t_unc.clone());
    let j_unc = d_unc
        .submit(
            &admin,
            "service.register",
            remote_payload("k-unc", "svc-retry", "parent-sf", 0, 0),
        )
        .await
        .unwrap();
    let j_unc = wait_terminal(&d_unc, &admin, j_unc.identity().id).await;
    assert_eq!(
        (j_unc.state, j_unc.error_code.as_deref()),
        (ManagementJobState::Failed, Some("smoke_uncertain"))
    );
    assert_eq!(t_unc.sends(), 1);
    let scope_unc = smoke_billing_scope("ns-smoke-fail", "admin", "svc-retry", "k-unc").unwrap();
    assert!(
        store
            .root_budget(&admin, &scope_unc)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    let view_unc = d_unc.status_view(&admin, &j_unc.id).await.unwrap();
    let pending = view_unc.pending_fees.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].state, BudgetCallState::Uncertain);
    assert!(pending[0].execution_closed);
    assert_eq!(
        store
            .root_budget(&admin, "parent-sf")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        9_997
    );

    // Still unregistered after all three failures.
    let mut session = store.session().await.unwrap();
    assert_eq!(
        session.service_state(&admin, "svc-retry").await.unwrap(),
        ServiceState::Unregistered
    );
    session.commit().await.unwrap();

    // 4. Retry with a fresh request_key succeeds and deducts parent again.
    let t_ok = ScriptedSmokeTransport::passing(1);
    let d_ok = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(t_ok.clone());
    let j_ok = d_ok
        .submit(
            &admin,
            "service.register",
            remote_payload("k-ok", "svc-retry", "parent-sf", 0, 0),
        )
        .await
        .unwrap();
    let j_ok = wait_terminal(&d_ok, &admin, j_ok.identity().id).await;
    assert_eq!(j_ok.state, ManagementJobState::Succeeded, "{j_ok:?}");
    assert_eq!(t_ok.sends(), 1);
    assert_eq!(
        store
            .root_budget(&admin, "parent-sf")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        9_996
    );
}

struct BarrierTransport {
    on_send: Option<Arc<tokio::sync::Notify>>,
    send_gate: Option<Arc<tokio::sync::Notify>>,
    sends: AtomicUsize,
}

#[async_trait]
impl SmokeTransport for BarrierTransport {
    fn prepare(&self, _spec: &SmokeRequestSpec) -> Result<()> {
        Ok(())
    }

    async fn send(&self, _spec: &SmokeRequestSpec) -> SmokeOutcome {
        self.sends.fetch_add(1, Ordering::SeqCst);
        if let Some(n) = &self.on_send {
            n.notify_one();
        }
        if let Some(g) = &self.send_gate {
            g.notified().await;
        }
        SmokeOutcome::Uncertain
    }
}

#[tokio::test]
async fn restart_recovery_never_resends_or_double_charges_across_all_crash_points() {
    let (_dir, _path, store) = open_store().await;
    let admin = admin_in("ns-crash");
    authorize_parent(
        &store,
        &admin,
        "parent-cr",
        "USD",
        vec!["ns-crash".into()],
        10_000,
        5_000,
    )
    .await;

    // Case C (live crash mid-HTTP): worker commits TX 1 + TX 1b (Dispatched),
    // enters transport.send(), then the process dies before TX 2.
    let on_send = Arc::new(tokio::sync::Notify::new());
    let send_gate = Arc::new(tokio::sync::Notify::new());
    let barrier = Arc::new(BarrierTransport {
        on_send: Some(on_send.clone()),
        send_gate: Some(send_gate.clone()),
        sends: AtomicUsize::new(0),
    });
    let payload_c = remote_payload("k-crash-c", "svc-crash-c", "parent-cr", 0, 0);
    let scope_c = smoke_billing_scope("ns-crash", "admin", "svc-crash-c", "k-crash-c").unwrap();
    let call_id_c = smoke_call_id(&scope_c);
    let job_c_id = {
        let disp_live = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
            .unwrap()
            .with_smoke_transport(barrier.clone());
        let sub = disp_live
            .submit(&admin, "service.register", payload_c.clone())
            .await
            .unwrap();
        on_send.notified().await;
        sub.identity().id.to_owned()
    };
    // Verify call is Dispatched in DB right now.
    {
        let mut session = store.session().await.unwrap();
        let call = session
            .budget_call(&admin, &scope_c, &call_id_c)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call.state, BudgetCallState::Dispatched);
        assert!(!call.execution_closed);
        session.commit().await.unwrap();
    }
    let parent_before_recover = store
        .root_budget(&admin, "parent-cr")
        .await
        .unwrap()
        .unwrap()
        .total_limit_micros;
    assert_eq!(parent_before_recover, 9_999);

    // Fresh dispatcher restarts and runs recover_pending() with a new transport.
    let fresh_transport = ScriptedSmokeTransport::passing(1);
    let disp_restart = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(fresh_transport.clone());
    assert_eq!(disp_restart.recover_pending().await.unwrap(), 1);
    let recovered_c = wait_terminal(&disp_restart, &admin, &job_c_id).await;
    assert_eq!(
        (recovered_c.state, recovered_c.error_code.as_deref()),
        (ManagementJobState::Failed, Some("smoke_uncertain"))
    );
    assert_eq!(
        fresh_transport.sends(),
        0,
        "restart must NEVER resend smoke"
    );
    assert_eq!(
        store
            .root_budget(&admin, "parent-cr")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        parent_before_recover,
        "restart must NEVER double-charge parent"
    );
    assert!(
        store
            .root_budget(&admin, &scope_c)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    {
        let mut session = store.session().await.unwrap();
        let call = session
            .budget_call(&admin, &scope_c, &call_id_c)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call.state, BudgetCallState::Uncertain);
        assert!(call.execution_closed);
        assert_eq!(
            session.service_state(&admin, "svc-crash-c").await.unwrap(),
            ServiceState::Unregistered
        );
        session.commit().await.unwrap();
    }
    // Same-key resubmit after crash recovery returns the cached Failed job, 0 sends.
    let resubmit_c = disp_restart
        .submit(&admin, "service.register", payload_c)
        .await
        .unwrap();
    assert_eq!(resubmit_c.identity().id, job_c_id);
    assert_eq!(fresh_transport.sends(), 0);
    // Let the parked background task exit cleanly.
    send_gate.notify_one();

    // Case A (crash BEFORE TX 1): start with a job that failed pre-TX1 (`smoke_parent_exhausted`),
    // rewind ONLY the job object back to Running (gen=1, lease_token=Some) pointing to a now-valid
    // parent, then recover_pending -> must NOT execute TX 1 or send!
    let payload_a = remote_payload("k-crash-a", "svc-crash-a", "parent-cr", 0, 0);
    let tmp_dir_a = tempfile::tempdir().unwrap();
    let store_a = Store::open(&tmp_dir_a.path().join("a.sqlite3"))
        .await
        .unwrap();
    let t_a1 = ScriptedSmokeTransport::passing(1);
    let d_a1 = ManagementDispatcher::new(store_a.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(t_a1.clone());
    let sub_a = d_a1
        .submit(&admin, "service.register", payload_a.clone())
        .await
        .unwrap();
    let done_a = wait_terminal(&d_a1, &admin, sub_a.identity().id).await;
    assert_eq!(done_a.error_code.as_deref(), Some("smoke_parent_exhausted"));
    authorize_parent(
        &store_a,
        &admin,
        "parent-cr",
        "USD",
        vec!["ns-crash".into()],
        10_000,
        5_000,
    )
    .await;
    {
        let mut session = store_a.session().await.unwrap();
        let mut rewound = done_a.clone();
        rewound.state = ManagementJobState::Running;
        rewound.step = "claimed".into();
        rewound.error_code = None;
        rewound.finished_at = None;
        rewound.lease_token = Some(hash(b"lease-a"));
        rewound.lease_until = 9_999_999_999;
        session
            .put(&admin, "job", &rewound.id, admin.actor(), &rewound)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let t_a2 = ScriptedSmokeTransport::passing(1);
    let d_a2 = ManagementDispatcher::new(store_a.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(t_a2.clone());
    assert_eq!(d_a2.recover_pending().await.unwrap(), 1);
    let rec_a = wait_terminal(&d_a2, &admin, &done_a.id).await;
    assert_eq!(
        (rec_a.state, rec_a.error_code.as_deref()),
        (ManagementJobState::Failed, Some("management_worker_exited"))
    );
    assert_eq!(t_a2.sends(), 0);
    assert_eq!(
        store_a
            .root_budget(&admin, "parent-cr")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        10_000
    );

    // Case B (crash AFTER TX 1, BEFORE TX 1b): smoke_root open, no call row ->
    // recover_pending stops smoke_root and ends job Failed / smoke_failed with 0 sends!
    let payload_b = remote_payload("k-crash-b", "svc-crash-b", "parent-cr", 0, 0);
    let parsed_b = parse_service_register_request(&payload_b).unwrap();
    let scope_b = smoke_billing_scope("ns-crash", "admin", "svc-crash-b", "k-crash-b").unwrap();
    let tmp_dir_b = tempfile::tempdir().unwrap();
    let store_b = Store::open(&tmp_dir_b.path().join("b.sqlite3"))
        .await
        .unwrap();
    let d_b1 = ManagementDispatcher::new(store_b.clone(), vec![admin.clone()]).unwrap();
    let sub_b = d_b1
        .submit(&admin, "service.register", payload_b.clone())
        .await
        .unwrap();
    let done_b = wait_terminal(&d_b1, &admin, sub_b.identity().id).await;
    assert_eq!(done_b.error_code.as_deref(), Some("smoke_parent_exhausted"));
    authorize_parent(
        &store_b,
        &admin,
        "parent-cr",
        "USD",
        vec!["ns-crash".into()],
        10_000,
        5_000,
    )
    .await;
    {
        let mut session = store_b.session().await.unwrap();
        let now_s = store_b.now().unwrap();
        begin_smoke_test(&mut session, &admin, &parsed_b, now_s)
            .await
            .unwrap();
        let mut rewound = done_b.clone();
        rewound.state = ManagementJobState::Running;
        rewound.step = "claimed".into();
        rewound.error_code = None;
        rewound.finished_at = None;
        rewound.lease_token = Some(hash(b"lease-b"));
        rewound.lease_until = 9_999_999_999;
        session
            .put(&admin, "job", &rewound.id, admin.actor(), &rewound)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let t_b2 = ScriptedSmokeTransport::passing(1);
    let d_b2 = ManagementDispatcher::new(store_b.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(t_b2.clone());
    assert_eq!(d_b2.recover_pending().await.unwrap(), 1);
    let rec_b = wait_terminal(&d_b2, &admin, &done_b.id).await;
    assert_eq!(
        (rec_b.state, rec_b.error_code.as_deref()),
        (ManagementJobState::Failed, Some("smoke_failed"))
    );
    assert_eq!(t_b2.sends(), 0);
    assert!(
        store_b
            .root_budget(&admin, &scope_b)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert_eq!(
        store_b
            .root_budget(&admin, "parent-cr")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        9_999
    );

    // Case B2 (crash AFTER TX 1 + Reserved call, BEFORE Dispatched): smoke_root open
    // with a Reserved (unsent) call row -> recover_pending cancels reservation, stops
    // smoke_root, and ends job Failed / smoke_failed with 0 sends!
    let payload_b2 = remote_payload("k-crash-b2", "svc-crash-b2", "parent-cr", 0, 0);
    let parsed_b2 = parse_service_register_request(&payload_b2).unwrap();
    let spec_b2 = smoke_request_spec("ns-crash", &parsed_b2).unwrap();
    let scope_b2 = smoke_billing_scope("ns-crash", "admin", "svc-crash-b2", "k-crash-b2").unwrap();
    let call_id_b2 = smoke_call_id(&scope_b2);
    let tmp_dir_b2 = tempfile::tempdir().unwrap();
    let store_b2 = Store::open(&tmp_dir_b2.path().join("b2.sqlite3"))
        .await
        .unwrap();
    let d_b2_1 = ManagementDispatcher::new(store_b2.clone(), vec![admin.clone()]).unwrap();
    let sub_b2 = d_b2_1
        .submit(&admin, "service.register", payload_b2.clone())
        .await
        .unwrap();
    let done_b2 = wait_terminal(&d_b2_1, &admin, sub_b2.identity().id).await;
    assert_eq!(
        done_b2.error_code.as_deref(),
        Some("smoke_parent_exhausted")
    );
    authorize_parent(
        &store_b2,
        &admin,
        "parent-cr",
        "USD",
        vec!["ns-crash".into()],
        10_000,
        5_000,
    )
    .await;
    {
        let now_s = store_b2.now().unwrap();
        let mut session = store_b2.session().await.unwrap();
        let root_b2 = begin_smoke_test(&mut session, &admin, &parsed_b2, now_s)
            .await
            .unwrap();
        let res_b2 = BudgetCallReservation {
            billing_scope: root_b2.billing_scope.clone(),
            call_id: call_id_b2.clone(),
            dispatch_group_id: format!(
                "smoke-group-{}",
                &hash(root_b2.billing_scope.as_bytes())[..32]
            ),
            stage: BudgetStage::DevelopmentExecution,
            actual_input_digest: hash(&spec_b2.wire),
            request_artifact: None,
            max_cost_micros: root_b2.total_limit_micros,
            lease_token: hash(b"smoke-lease-b2"),
            lease_until: now_s + 60,
            now: now_s,
        };
        session
            .reserve_budget_call_typed(&admin, &res_b2)
            .await
            .unwrap()
            .unwrap();
        let mut rewound = done_b2.clone();
        rewound.state = ManagementJobState::Running;
        rewound.step = "claimed".into();
        rewound.error_code = None;
        rewound.finished_at = None;
        rewound.lease_token = Some(hash(b"lease-b2"));
        rewound.lease_until = 9_999_999_999;
        session
            .put(&admin, "job", &rewound.id, admin.actor(), &rewound)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let t_b2_restart = ScriptedSmokeTransport::passing(1);
    let d_b2_2 = ManagementDispatcher::new(store_b2.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(t_b2_restart.clone());
    assert_eq!(d_b2_2.recover_pending().await.unwrap(), 1);
    let rec_b2 = wait_terminal(&d_b2_2, &admin, &done_b2.id).await;
    assert_eq!(
        (rec_b2.state, rec_b2.error_code.as_deref()),
        (ManagementJobState::Failed, Some("smoke_failed"))
    );
    assert_eq!(t_b2_restart.sends(), 0);
    assert!(
        store_b2
            .root_budget(&admin, &scope_b2)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    {
        let mut session = store_b2.session().await.unwrap();
        let call_b2 = session
            .budget_call(&admin, &scope_b2, &call_id_b2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call_b2.state, BudgetCallState::Released);
        assert_eq!(
            session.service_state(&admin, "svc-crash-b2").await.unwrap(),
            ServiceState::Unregistered
        );
        session.commit().await.unwrap();
    }
    assert_eq!(
        store_b2
            .root_budget(&admin, "parent-cr")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        9_999
    );

    // Case D (crash AFTER TX 2 committed rev 1, BEFORE execution closed and BEFORE job finalized):
    // recover_pending closes execution and marks job Succeeded with ServiceRegistered, 0 sends!
    let payload_d = remote_payload("k-crash-d", "svc-crash-d", "parent-cr", 0, 0);
    let parsed_d = parse_service_register_request(&payload_d).unwrap();
    let spec_d = smoke_request_spec("ns-crash", &parsed_d).unwrap();
    let scope_d = smoke_billing_scope("ns-crash", "admin", "svc-crash-d", "k-crash-d").unwrap();
    let call_id_d = smoke_call_id(&scope_d);
    let tmp_dir_d = tempfile::tempdir().unwrap();
    let store_d = Store::open(&tmp_dir_d.path().join("d.sqlite3"))
        .await
        .unwrap();
    let d_d1 = ManagementDispatcher::new(store_d.clone(), vec![admin.clone()]).unwrap();
    let sub_d = d_d1
        .submit(&admin, "service.register", payload_d.clone())
        .await
        .unwrap();
    let done_d = wait_terminal(&d_d1, &admin, sub_d.identity().id).await;
    assert_eq!(done_d.error_code.as_deref(), Some("smoke_parent_exhausted"));
    authorize_parent(
        &store_d,
        &admin,
        "parent-cr",
        "USD",
        vec!["ns-crash".into()],
        10_000,
        5_000,
    )
    .await;
    {
        let now_s = store_d.now().unwrap();
        let now_ms = store_d.now_millis().unwrap();
        let mut session = store_d.session().await.unwrap();
        let root = begin_smoke_test(&mut session, &admin, &parsed_d, now_s)
            .await
            .unwrap();
        let res = BudgetCallReservation {
            billing_scope: root.billing_scope.clone(),
            call_id: call_id_d.clone(),
            dispatch_group_id: format!(
                "smoke-group-{}",
                &hash(root.billing_scope.as_bytes())[..32]
            ),
            stage: BudgetStage::DevelopmentExecution,
            actual_input_digest: hash(&spec_d.wire),
            request_artifact: None,
            max_cost_micros: root.total_limit_micros,
            lease_token: hash(b"smoke-lease-d"),
            lease_until: now_s + 60,
            now: now_s,
        };
        let reserved = session
            .reserve_budget_call_typed(&admin, &res)
            .await
            .unwrap()
            .unwrap();
        let fence = BudgetCallFence {
            billing_scope: reserved.billing_scope,
            call_id: reserved.call_id,
            actual_input_digest: reserved.actual_input_digest,
            lease_token: reserved.lease_token,
            lease_epoch: reserved.lease_epoch,
            now: now_s,
        };
        session
            .begin_budget_dispatch_typed(&admin, &fence)
            .await
            .unwrap()
            .unwrap();
        finish_smoke_test(
            &mut session,
            &admin,
            &parsed_d,
            &fence,
            &SmokeOutcome::Passed(UsageCharge {
                amount_micros: 1,
                currency: "USD".into(),
                pricing_version: spec_d.pricing_version.clone(),
                provider_request_id: "smoke-req-d".into(),
                usage_record_id: "smoke-usage-d".into(),
                output_digest: Some(hash(b"ok")),
            }),
            now_ms,
        )
        .await
        .unwrap();
        let mut rewound = done_d.clone();
        rewound.state = ManagementJobState::Running;
        rewound.step = "claimed".into();
        rewound.error_code = None;
        rewound.finished_at = None;
        rewound.lease_token = Some(hash(b"lease-d"));
        rewound.lease_until = 9_999_999_999;
        session
            .put(&admin, "job", &rewound.id, admin.actor(), &rewound)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let t_d2 = ScriptedSmokeTransport::passing(1);
    let d_d2 = ManagementDispatcher::new(store_d.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(t_d2.clone());
    assert_eq!(d_d2.recover_pending().await.unwrap(), 1);
    let rec_d = wait_terminal(&d_d2, &admin, &done_d.id).await;
    assert_eq!(rec_d.state, ManagementJobState::Succeeded, "{rec_d:?}");
    assert_eq!(t_d2.sends(), 0);
    assert!(matches!(
        &rec_d.result,
        Some(ManagementResultV2::ServiceRegistration(
            ManagementServiceRegistrationResultV2::ServiceRegistered {
                service_id,
                revision: 1,
                smoke_billing_scope: Some(scope),
                ..
            }
        )) if service_id == "svc-crash-d" && scope == &scope_d
    ));
    let mut session = store_d.session().await.unwrap();
    let call_d = session
        .budget_call(&admin, &scope_d, &call_id_d)
        .await
        .unwrap()
        .unwrap();
    assert!(call_d.execution_closed);
    session.commit().await.unwrap();
}

struct StopParentOnPrepareTransport {
    store: Store,
    admin: Context,
    parent_scope: String,
    sends: AtomicUsize,
}

#[async_trait]
impl SmokeTransport for StopParentOnPrepareTransport {
    fn prepare(&self, _spec: &SmokeRequestSpec) -> Result<()> {
        let store = self.store.clone();
        let admin = self.admin.clone();
        let parent_scope = self.parent_scope.clone();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let amend = parse_root_budget_amend(&json!({
                    "request_key": "stop-parent-between-tx1-tx1b",
                    "billing_scope": parent_scope,
                    "stop": true,
                    "reason": "owner_stop_before_smoke_dispatch"
                }))
                .unwrap();
                let mut session = store.session().await.unwrap();
                let now_s = store.now().unwrap();
                session
                    .amend_root_budget(&admin, &amend, now_s)
                    .await
                    .unwrap();
                session.commit().await.unwrap();
            })
        });
        Ok(())
    }

    async fn send(&self, _spec: &SmokeRequestSpec) -> SmokeOutcome {
        self.sends.fetch_add(1, Ordering::SeqCst);
        SmokeOutcome::Uncertain
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_parent_between_tx1_and_tx1b_fails_job_with_smoke_parent_exhausted_and_zero_sends()
{
    let (_dir, _path, store) = open_store().await;
    let admin = admin_in("ns-tx1b-stop");
    authorize_parent(
        &store,
        &admin,
        "parent-tx1b-stop",
        "USD",
        vec!["ns-tx1b-stop".into()],
        10_000,
        5_000,
    )
    .await;

    let transport = Arc::new(StopParentOnPrepareTransport {
        store: store.clone(),
        admin: admin.clone(),
        parent_scope: "parent-tx1b-stop".into(),
        sends: AtomicUsize::new(0),
    });
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(transport.clone());

    let payload = remote_payload("k-tx1b-stop", "svc-tx1b-stop", "parent-tx1b-stop", 0, 0);
    let submitted = dispatcher
        .submit(&admin, "service.register", payload)
        .await
        .unwrap();
    let job = wait_terminal(&dispatcher, &admin, submitted.identity().id).await;
    assert_eq!(
        (job.state, job.error_code.as_deref()),
        (ManagementJobState::Failed, Some("smoke_parent_exhausted")),
        "{job:?}"
    );
    assert_eq!(transport.sends.load(Ordering::SeqCst), 0);

    let scope =
        smoke_billing_scope("ns-tx1b-stop", "admin", "svc-tx1b-stop", "k-tx1b-stop").unwrap();
    let smoke_root = store.root_budget(&admin, &scope).await.unwrap().unwrap();
    assert!(smoke_root.stopped);

    let parent = store
        .root_budget(&admin, "parent-tx1b-stop")
        .await
        .unwrap()
        .unwrap();
    assert!(parent.stopped);
    assert_eq!(parent.total_limit_micros, 9_999);

    let mut session = store.session().await.unwrap();
    assert_eq!(
        session
            .service_state(&admin, "svc-tx1b-stop")
            .await
            .unwrap(),
        ServiceState::Unregistered
    );
    session.commit().await.unwrap();
}

/// Cancelling a submitted `service.register` job before TX 1 commits prevents
/// opening any smoke sub-authorization, deducts zero parent budget, emits zero
/// upstream sends, writes no registration row, and finishes `Cancelled`
/// (`BeforeSideEffect`) (plan2:AM-38, plan2:H2-09).
#[tokio::test]
async fn cancel_after_submit_before_tx1_performs_zero_deduction_and_zero_sends() {
    let (_dir, path, store) = open_store().await;
    let admin = admin_in("ns-cancel-pre-tx1");
    authorize_parent(
        &store,
        &admin,
        "parent-cancel-pre",
        "USD",
        vec!["ns-cancel-pre-tx1".into()],
        10_000,
        5_000,
    )
    .await;

    // Deterministically simulate cancellation landing right after claim and
    // before TX 1 runs `begin_management_step`.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    sqlx::query(
        "CREATE TRIGGER cancel_service_register_after_claim
         AFTER UPDATE OF body ON objects
         WHEN NEW.kind = 'job'
           AND json_extract(NEW.body, '$.operation') = 'service.register'
           AND json_extract(NEW.body, '$.request_key') = 'k-cancel-pre-tx1'
           AND json_extract(NEW.body, '$.state') = 'running'
           AND json_extract(NEW.body, '$.cancel_requested') = 0
         BEGIN
           UPDATE objects
           SET body = json_set(NEW.body, '$.cancel_requested', json('true'), '$.state', 'draining')
           WHERE namespace = NEW.namespace AND kind = NEW.kind AND id = NEW.id;
         END",
    )
    .execute(&pool)
    .await
    .unwrap();

    let transport = ScriptedSmokeTransport::passing(1);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(transport.clone());

    let payload = remote_payload(
        "k-cancel-pre-tx1",
        "svc-cancel-pre-tx1",
        "parent-cancel-pre",
        0,
        0,
    );
    let submitted = dispatcher
        .submit(&admin, "service.register", payload)
        .await
        .unwrap();
    let job = wait_terminal(&dispatcher, &admin, submitted.identity().id).await;
    assert_eq!(job.state, ManagementJobState::Cancelled, "{job:?}");
    assert!(job.cancel_requested);
    assert_eq!(
        job.cancel_arrival,
        Some(ManagementCancelArrival::BeforeSideEffect)
    );
    assert_eq!(transport.sends(), 0);
    assert_eq!(
        store
            .root_budget(&admin, "parent-cancel-pre")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        10_000
    );
    let scope = smoke_billing_scope(
        "ns-cancel-pre-tx1",
        "admin",
        "svc-cancel-pre-tx1",
        "k-cancel-pre-tx1",
    )
    .unwrap();
    assert!(store.root_budget(&admin, &scope).await.unwrap().is_none());
    let mut session = store.session().await.unwrap();
    assert_eq!(
        session
            .service_state(&admin, "svc-cancel-pre-tx1")
            .await
            .unwrap(),
        ServiceState::Unregistered
    );
    session.commit().await.unwrap();
}

struct CancelOnPrepareTransport {
    store: Store,
    db_path: std::path::PathBuf,
    admin: Context,
    request_key: String,
    outcome: SmokeOutcome,
    sends: AtomicUsize,
}

#[async_trait]
impl SmokeTransport for CancelOnPrepareTransport {
    fn prepare(&self, _spec: &SmokeRequestSpec) -> Result<()> {
        let store = self.store.clone();
        let db_path = self.db_path.clone();
        let admin = self.admin.clone();
        let request_key = self.request_key.clone();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
                    .await
                    .unwrap();
                let job_id: String = sqlx::query_scalar(
                    "SELECT id FROM objects
                     WHERE namespace = ? AND kind = 'job'
                       AND json_extract(body, '$.request_key') = ?",
                )
                .bind(admin.namespace())
                .bind(&request_key)
                .fetch_one(&pool)
                .await
                .unwrap();
                let canceller = ManagementDispatcher::new(store, vec![admin.clone()]).unwrap();
                let cancelled = canceller.cancel(&admin, &job_id).await.unwrap();
                assert!(cancelled.cancel_requested());
            })
        });
        Ok(())
    }

    async fn send(&self, spec: &SmokeRequestSpec) -> SmokeOutcome {
        let n = self.sends.fetch_add(1, Ordering::SeqCst) + 1;
        match &self.outcome {
            SmokeOutcome::Passed(charge) => {
                let mut filled = charge.clone();
                filled.pricing_version = spec.pricing_version.clone();
                filled.provider_request_id = format!("{}-{n}", filled.provider_request_id);
                filled.usage_record_id = format!("{}-{n}", filled.usage_record_id);
                SmokeOutcome::Passed(filled)
            }
            SmokeOutcome::Failed(charge) => {
                let mut filled = charge.clone();
                filled.pricing_version = spec.pricing_version.clone();
                filled.provider_request_id = format!("{}-{n}", filled.provider_request_id);
                filled.usage_record_id = format!("{}-{n}", filled.usage_record_id);
                SmokeOutcome::Failed(filled)
            }
            SmokeOutcome::Uncertain => SmokeOutcome::Uncertain,
        }
    }
}

/// Cancelling a remote `service.register` job after TX 1 commits the smoke
/// sub-authorization and before the HTTP send still sends once, deducts the
/// parent root once, finishes in its natural terminal state (both passing and
/// failing smoke outcomes), and records `cancel_arrival = AfterSideEffect`
/// (plan2:AM-38, plan2:H2-09).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_after_tx1_before_send_still_sends_once_and_records_after_side_effect() {
    // 1. Passing smoke outcome reaches Succeeded with AfterSideEffect.
    {
        let (_dir, path, store) = open_store().await;
        let admin = admin_in("ns-cancel-mid-pass");
        authorize_parent(
            &store,
            &admin,
            "parent-cancel-mid-pass",
            "USD",
            vec!["ns-cancel-mid-pass".into()],
            10_000,
            5_000,
        )
        .await;
        let transport = Arc::new(CancelOnPrepareTransport {
            store: store.clone(),
            db_path: path.clone(),
            admin: admin.clone(),
            request_key: "k-cancel-mid-pass".into(),
            outcome: SmokeOutcome::Passed(UsageCharge {
                amount_micros: 1,
                currency: "USD".into(),
                pricing_version: String::new(),
                provider_request_id: "smoke-req-mid-pass".into(),
                usage_record_id: "smoke-usage-mid-pass".into(),
                output_digest: Some(hash(b"ok")),
            }),
            sends: AtomicUsize::new(0),
        });
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
            .unwrap()
            .with_smoke_transport(transport.clone());

        let payload = remote_payload(
            "k-cancel-mid-pass",
            "svc-cancel-mid-pass",
            "parent-cancel-mid-pass",
            0,
            0,
        );
        let submitted = dispatcher
            .submit(&admin, "service.register", payload)
            .await
            .unwrap();
        let job = wait_terminal(&dispatcher, &admin, submitted.identity().id).await;
        assert_eq!(job.state, ManagementJobState::Succeeded, "{job:?}");
        assert!(job.cancel_requested);
        assert_eq!(
            job.cancel_arrival,
            Some(ManagementCancelArrival::AfterSideEffect)
        );
        assert_eq!(transport.sends.load(Ordering::SeqCst), 1);
        assert_eq!(
            store
                .root_budget(&admin, "parent-cancel-mid-pass")
                .await
                .unwrap()
                .unwrap()
                .total_limit_micros,
            9_999
        );
        let mut session = store.session().await.unwrap();
        assert_eq!(
            session
                .service_state(&admin, "svc-cancel-mid-pass")
                .await
                .unwrap(),
            ServiceState::Active
        );
        session.commit().await.unwrap();
    }

    // 2. Failing smoke outcome reaches Failed with AfterSideEffect.
    {
        let (_dir, path, store) = open_store().await;
        let admin = admin_in("ns-cancel-mid-fail");
        authorize_parent(
            &store,
            &admin,
            "parent-cancel-mid-fail",
            "USD",
            vec!["ns-cancel-mid-fail".into()],
            10_000,
            5_000,
        )
        .await;
        let transport = Arc::new(CancelOnPrepareTransport {
            store: store.clone(),
            db_path: path.clone(),
            admin: admin.clone(),
            request_key: "k-cancel-mid-fail".into(),
            outcome: SmokeOutcome::Failed(UsageCharge {
                amount_micros: 1,
                currency: "USD".into(),
                pricing_version: String::new(),
                provider_request_id: "smoke-req-mid-fail".into(),
                usage_record_id: "smoke-usage-mid-fail".into(),
                output_digest: Some(hash(b"bad")),
            }),
            sends: AtomicUsize::new(0),
        });
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
            .unwrap()
            .with_smoke_transport(transport.clone());

        let payload = remote_payload(
            "k-cancel-mid-fail",
            "svc-cancel-mid-fail",
            "parent-cancel-mid-fail",
            0,
            0,
        );
        let submitted = dispatcher
            .submit(&admin, "service.register", payload)
            .await
            .unwrap();
        let job = wait_terminal(&dispatcher, &admin, submitted.identity().id).await;
        assert_eq!(
            (job.state, job.error_code.as_deref()),
            (ManagementJobState::Failed, Some("smoke_failed")),
            "{job:?}"
        );
        assert!(job.cancel_requested);
        assert_eq!(
            job.cancel_arrival,
            Some(ManagementCancelArrival::AfterSideEffect),
            "failing smoke job cancelled after TX 1 must record AfterSideEffect"
        );
        assert_eq!(transport.sends.load(Ordering::SeqCst), 1);
        assert_eq!(
            store
                .root_budget(&admin, "parent-cancel-mid-fail")
                .await
                .unwrap()
                .unwrap()
                .total_limit_micros,
            9_999
        );
        let mut session = store.session().await.unwrap();
        assert_eq!(
            session
                .service_state(&admin, "svc-cancel-mid-fail")
                .await
                .unwrap(),
            ServiceState::Unregistered
        );
        session.commit().await.unwrap();
    }
}

/// Cancelling an already-`Succeeded` `service.register` job preserves its
/// terminal state and registration result, records `AfterSideEffect`, and
/// performs zero new sends or budget deductions (plan2:AM-38, plan2:H2-09).
#[tokio::test]
async fn cancel_after_succeeded_preserves_result_records_after_side_effect_and_sends_nothing() {
    let (_dir, _path, store) = open_store().await;
    let admin = admin_in("ns-cancel-done");
    authorize_parent(
        &store,
        &admin,
        "parent-cancel-done",
        "USD",
        vec!["ns-cancel-done".into()],
        10_000,
        5_000,
    )
    .await;
    let transport = ScriptedSmokeTransport::passing(1);
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(transport.clone());

    let payload = remote_payload(
        "k-cancel-done",
        "svc-cancel-done",
        "parent-cancel-done",
        0,
        0,
    );
    let submitted = dispatcher
        .submit(&admin, "service.register", payload)
        .await
        .unwrap();
    let done = wait_terminal(&dispatcher, &admin, submitted.identity().id).await;
    assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
    assert_eq!(transport.sends(), 1);

    let cancelled = dispatcher.cancel(&admin, &done.id).await.unwrap();
    assert_eq!(cancelled.identity().state, ManagementJobState::Succeeded);
    assert_eq!(
        serde_json::to_value(cancelled.result()).unwrap(),
        serde_json::to_value(&done.result).unwrap()
    );
    assert!(cancelled.cancel_requested());
    assert_eq!(
        cancelled.cancel_arrival(),
        Some(ManagementCancelArrival::AfterSideEffect)
    );
    assert_eq!(transport.sends(), 1);
    assert_eq!(
        store
            .root_budget(&admin, "parent-cancel-done")
            .await
            .unwrap()
            .unwrap()
            .total_limit_micros,
        9_999
    );
}

/// Restart recovery when a remote `service.register` job has a `Dispatched`
/// unsettled smoke call under its sub-authorization reports unproven side
/// effects before recovery (`Unknown` provenance), then settles the call as
/// `Uncertain` with execution closed, stops the smoke sub-root, ends the job
/// as `Failed / smoke_uncertain`, emits zero upstream sends, deducts the
/// parent root only once, and writes no registration row (plan2:AM-38,
/// plan2:H2-09).
#[tokio::test]
async fn dispatched_smoke_call_reports_unknown_before_recovery_and_settles_smoke_uncertain_with_zero_sends()
 {
    let (_dir, path, store) = open_store().await;
    let admin = admin_in("ns-crash-dispatched");
    let payload = remote_payload("k-crash-c", "svc-crash-c", "parent-crash-c", 0, 0);
    let parsed = parse_service_register_request(&payload).unwrap();
    let spec = smoke_request_spec("ns-crash-dispatched", &parsed).unwrap();
    let scope =
        smoke_billing_scope("ns-crash-dispatched", "admin", "svc-crash-c", "k-crash-c").unwrap();
    let call_id = smoke_call_id(&scope);

    let d1 = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let sub = d1
        .submit(&admin, "service.register", payload.clone())
        .await
        .unwrap();
    let done = wait_terminal(&d1, &admin, sub.identity().id).await;
    assert_eq!(done.error_code.as_deref(), Some("smoke_parent_exhausted"));

    authorize_parent(
        &store,
        &admin,
        "parent-crash-c",
        "USD",
        vec!["ns-crash-dispatched".into()],
        10_000,
        5_000,
    )
    .await;

    // Pre-seed the exact post-TX1b crash state: opened smoke sub-root +
    // Dispatched (unsettled) budget call + Running job.
    {
        let now_s = store.now().unwrap();
        let mut session = store.session().await.unwrap();
        let root = begin_smoke_test(&mut session, &admin, &parsed, now_s)
            .await
            .unwrap();
        let reservation = BudgetCallReservation {
            billing_scope: root.billing_scope.clone(),
            call_id: call_id.clone(),
            dispatch_group_id: format!(
                "smoke-group-{}",
                &hash(root.billing_scope.as_bytes())[..32]
            ),
            stage: BudgetStage::DevelopmentExecution,
            actual_input_digest: hash(&spec.wire),
            request_artifact: None,
            max_cost_micros: root.total_limit_micros,
            lease_token: hash(b"smoke-lease-c"),
            lease_until: now_s + 60,
            now: now_s,
        };
        let reserved = session
            .reserve_budget_call_typed(&admin, &reservation)
            .await
            .unwrap()
            .unwrap();
        let fence = BudgetCallFence {
            billing_scope: reserved.billing_scope,
            call_id: reserved.call_id,
            actual_input_digest: reserved.actual_input_digest,
            lease_token: reserved.lease_token,
            lease_epoch: reserved.lease_epoch,
            now: now_s,
        };
        session
            .begin_budget_dispatch_typed(&admin, &fence)
            .await
            .unwrap()
            .unwrap();
        let mut rewound = done.clone();
        rewound.state = ManagementJobState::Running;
        rewound.step = "claimed".into();
        rewound.error_code = None;
        rewound.finished_at = None;
        rewound.lease_token = Some(hash(b"lease-c"));
        rewound.lease_until = 9_999_999_999;
        session
            .put(&admin, "job", &rewound.id, admin.actor(), &rewound)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let transport = ScriptedSmokeTransport::passing(1);
    let d2 = ManagementDispatcher::new(store.clone(), vec![admin.clone()])
        .unwrap()
        .with_smoke_transport(transport.clone());

    // Before recovery closes the Dispatched call, consumer progress must be
    // Unknown so status_view never claims proven empty side effects.
    let pre_view = d2.status_view(&admin, &done.id).await.unwrap();
    assert!(
        pre_view.committed_side_effects.is_none(),
        "in-flight Dispatched smoke call must report unproven side effects (Unknown)"
    );
    assert_eq!(pre_view.pending_fees.as_ref().map(Vec::len), Some(1));

    assert_eq!(d2.recover_pending().await.unwrap(), 1);
    let recovered = wait_terminal(&d2, &admin, &done.id).await;
    assert_eq!(
        (recovered.state, recovered.error_code.as_deref()),
        (ManagementJobState::Failed, Some("smoke_uncertain")),
        "{recovered:?}"
    );
    assert_eq!(transport.sends(), 0);

    let smoke_root = store.root_budget(&admin, &scope).await.unwrap().unwrap();
    assert!(smoke_root.stopped);
    assert_eq!(smoke_root.reserved_micros, 1);
    assert_eq!(smoke_root.spent_micros, 0);

    let call = store
        .budget_call(&admin, &scope, &call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Uncertain);
    assert!(call.execution_closed);

    let parent = store
        .root_budget(&admin, "parent-crash-c")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(parent.total_limit_micros, 9_999);
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let limit_amend_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM root_budget_events
         WHERE billing_scope = 'parent-crash-c' AND event_kind = 'limit_amend'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(limit_amend_rows, 1);

    let mut session = store.session().await.unwrap();
    assert_eq!(
        session.service_state(&admin, "svc-crash-c").await.unwrap(),
        ServiceState::Unregistered
    );
    session.commit().await.unwrap();
}
