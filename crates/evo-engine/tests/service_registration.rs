//! `service.register`: field rules, derived digests, loopback registration and
//! retirement, and the pure smoke-test figures (plan2:AM-38, plan2:RV-130,
//! plan2:RV-131, plan2:RV-133, plan2:RV-134, plan2:RV-135; acceptance
//! plan2:H2-02, plan2:H2-09).
//! The last part bills and runs the smoke test over local fixtures and doubles.
use async_trait::async_trait;
use evo_core::routing::RoutingStage;
use evo_core::{Context, Error, Result, Role, hash};
use evo_engine::service_registration::{
    BoundedChatSmokeTransport, ServiceRegisterRequest, SmokeFinishOutcome, SmokeOutcome,
    SmokeRequestSpec, SmokeTransport, abort_smoke_test, apply_loopback_request, begin_smoke_test,
    check_smoke_budget, finish_smoke_test, parse_service_register_request, registration_record,
    run_remote_smoke_registration, smoke_billing_scope, smoke_cost_micros, smoke_request_spec,
    smoke_request_wire, transport_code_digest, verify_stored_registration,
};
use evo_storage::budget::{
    BudgetCallFence, BudgetCallReservation, BudgetCallState, BudgetPreDispatchRefusal, BudgetStage,
    RootBudgetAuthorization, RootBudgetRecord, UsageCharge,
};
use evo_storage::routing::{ServiceRegistration, parse_routing_bind_request};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const NS: &str = "default";
const BUILD: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const NOW: i64 = 1_000;

fn loopback() -> Value {
    json!({
        "request_key": "reg-2",
        "service_id": "svc-local",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "http://127.0.0.1:8080/v1/chat/completions",
        "model": "example-model",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "example-account",
        "max_output_tokens": 4096,
        "timeout_ms": 60000,
        "price": {"currency": "USD", "input_micros_per_mtok": 0, "output_micros_per_mtok": 0},
        "sampling_support": ["vendor_default_v1"],
        "declared_default_effort": null,
    })
}

fn remote() -> Value {
    let mut body = loopback();
    body["endpoint"] = json!("https://api.example.com/v1/chat/completions");
    body["credential_kind"] = json!("console_api_key");
    body["credential_environment_key"] = json!("EXAMPLE_API_KEY");
    body["parent_billing_scope"] = json!("parent-scope");
    body
}

fn with(mut body: Value, key: &str, value: Value) -> Value {
    body[key] = value;
    body
}

fn without(mut body: Value, key: &str) -> Value {
    body.as_object_mut().unwrap().remove(key).unwrap();
    body
}

fn refused(body: &Value, code: &str) {
    match parse_service_register_request(body) {
        Err(Error::Invalid(found)) => assert_eq!(found, code, "{body}"),
        other => panic!("expected {code} for {body}, got {other:?}"),
    }
}

fn accepted(body: &Value) -> ServiceRegisterRequest {
    parse_service_register_request(body).unwrap_or_else(|e| panic!("{e:?} for {body}"))
}

#[test]
fn both_request_shapes_are_closed() {
    accepted(&loopback());
    accepted(&remote());
    accepted(&json!({"request_key": "k", "service_id": "svc-a", "retire": true}));
    for body in [
        json!(null),
        json!({"request_key": "k", "service_id": "svc-a", "retire": false}),
        json!({"request_key": "k", "retire": true}),
        json!({"request_key": "k", "service_id": "Svc", "retire": true}),
        json!({"request_key": "", "service_id": "svc-a", "retire": true}),
        with(loopback(), "retire", json!(true)),
        with(loopback(), "extra", json!(1)),
    ] {
        refused(&body, "invalid_input");
    }
    for key in loopback().as_object().unwrap().keys() {
        refused(&without(loopback(), key), "invalid_input");
    }
}

#[test]
fn each_field_has_bounds() {
    let price = |input: Value, output: Value| json!({"currency": "USD", "input_micros_per_mtok": input, "output_micros_per_mtok": output});
    for (key, value) in [
        ("request_key", json!("k".repeat(129))),
        ("request_key", json!("a b")),
        ("service_id", json!("a".repeat(65))),
        ("service_id", json!("a_b")),
        ("protocol", json!("chat_completions_stream_v1")),
        (
            "endpoint",
            json!(format!("http://127.0.0.1:80/{}", "a".repeat(493))),
        ),
        ("model", json!("")),
        ("model", json!("é".repeat(65))),
        ("credential_principal", json!("")),
        ("credential_principal", json!("p".repeat(129))),
        ("max_output_tokens", json!(0)),
        ("max_output_tokens", json!(32_769)),
        ("max_output_tokens", json!(1.5)),
        ("timeout_ms", json!(999)),
        ("timeout_ms", json!(600_001)),
        ("price", price(json!(1_000_000_000_001_u64), json!(0))),
        ("price", price(json!(0), json!(-1))),
        (
            "price",
            json!({"currency": "EUR", "input_micros_per_mtok": 0, "output_micros_per_mtok": 0}),
        ),
        (
            "price",
            json!({"input_micros_per_mtok": 0, "output_micros_per_mtok": 0}),
        ),
        ("sampling_support", json!([])),
        ("sampling_support", json!(["other"])),
        ("declared_default_effort", json!("High")),
        ("declared_default_effort", json!("")),
        ("declared_default_effort", json!("a".repeat(33))),
    ] {
        refused(&with(loopback(), key, value), "invalid_input");
    }
    for key in ["a", "A".repeat(65).as_str(), "1A", "_A"] {
        refused(
            &with(remote(), "credential_environment_key", json!(key)),
            "invalid_input",
        );
    }
    refused(
        &with(remote(), "parent_billing_scope", json!(7)),
        "invalid_input",
    );
    for (key, value) in [
        ("request_key", json!("k".repeat(128))),
        ("service_id", json!("a".repeat(64))),
        (
            "endpoint",
            json!(format!("http://127.0.0.1:80/{}", "a".repeat(492))),
        ),
        ("model", json!("é".repeat(64))),
        ("max_output_tokens", json!(32_768)),
        ("timeout_ms", json!(600_000)),
        ("price", price(json!(1_000_000_000_000_u64), json!(0))),
        ("declared_default_effort", json!("x_high-1")),
        (
            "sampling_support",
            json!(["temperature_zero_v1", "vendor_default_v1"]),
        ),
    ] {
        accepted(&with(loopback(), key, value));
    }
}

#[test]
fn a_credential_kind_outside_the_set_has_its_own_code() {
    for kind in [json!("consumer_subscription"), json!(null), json!(1)] {
        refused(
            &with(loopback(), "credential_kind", kind),
            "credential_kind_forbidden",
        );
    }
    for kind in ["console_api_key", "cloud_provider"] {
        accepted(&with(remote(), "credential_kind", json!(kind)));
    }
}

#[test]
fn each_of_the_eight_closing_conditions_is_required() {
    // Loopback.
    for body in [
        with(loopback(), "endpoint", json!("http://example.com:80/v1")),
        with(loopback(), "credential_kind", json!("cloud_provider")),
        with(loopback(), "credential_environment_key", json!("KEY")),
        with(loopback(), "parent_billing_scope", json!("parent-scope")),
        with(loopback(), "parent_billing_scope", json!(null)),
        // Not loopback.
        with(remote(), "endpoint", json!("http://api.example.com:80/v1")),
        with(remote(), "credential_kind", json!("local_loopback")),
        with(remote(), "credential_environment_key", json!(null)),
        without(remote(), "parent_billing_scope"),
    ] {
        refused(&body, "invalid_input");
    }
}

#[test]
fn only_the_two_ip_literals_are_loopback() {
    for endpoint in [
        "http://127.0.0.1:1",
        "http://127.0.0.1:65535/v1",
        "http://[::1]:8080/v1",
    ] {
        accepted(&with(loopback(), "endpoint", json!(endpoint)));
    }
    for endpoint in [
        "http://localhost:80/v1",
        "http://127.0.0.2:80/v1",
        "http://[::ffff:127.0.0.1]:80/v1",
        "http://0.0.0.0:80/v1",
        "http://127.0.0.1/v1",
        "http://127.0.0.1:/v1",
        "http://127.0.0.1:65536/v1",
        "http://user@127.0.0.1:80/v1",
        "http://127.0.0.1:80/v1?q=1",
        "http://127.0.0.1:80/v1#f",
        "HTTP://127.0.0.1:80/v1",
    ] {
        refused(
            &with(loopback(), "endpoint", json!(endpoint)),
            "invalid_input",
        );
    }
    for endpoint in [
        "https://user@api.example.com/v1",
        "https://api.example.com/v1?q=1",
        "https:///v1",
    ] {
        refused(
            &with(remote(), "endpoint", json!(endpoint)),
            "invalid_input",
        );
    }
    // `https` to a loopback address is an ordinary remote endpoint.
    accepted(&with(
        remote(),
        "endpoint",
        json!("https://127.0.0.1:443/v1"),
    ));
}

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../docs/phase2/norms/n6-control-plane/vectors/service-registration.json"
    ))
    .unwrap()
}

fn cases(vectors: &Value, id: &str) -> Vec<Value> {
    vectors["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["id"] == id)
        .unwrap_or_else(|| panic!("no group {id}"))["cases"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn the_derived_values_are_those_of_the_vectors() {
    let vectors = vectors();
    for (group, field) in [
        ("model_digest", "model_digest"),
        ("pricing_version", "pricing_version"),
        ("registration_digest", "registration_digest"),
    ] {
        for case in cases(&vectors, group) {
            let input = &case["input"];
            let ServiceRegisterRequest::Register(description) = accepted(&input["request"]) else {
                panic!("not a registration");
            };
            let record = registration_record(
                input["namespace"].as_str().unwrap(),
                &description,
                input["transport_code_digest"].as_str().unwrap(),
            )
            .unwrap();
            let found = match field {
                "model_digest" => &record.model_digest,
                "pricing_version" => &record.pricing_version,
                _ => {
                    assert_eq!(record.registration_json, case["jcs"].as_str().unwrap());
                    &record.registration_digest
                }
            };
            assert_eq!(found, case["sha256"].as_str().unwrap(), "{group}");
        }
    }
    for case in cases(&vectors, "smoke_billing_scope") {
        let input = |key: &str| case["input"][key].as_str().unwrap();
        assert_eq!(
            smoke_billing_scope(
                input("namespace"),
                input("actor"),
                input("service_id"),
                input("request_key")
            )
            .unwrap(),
            case["value"].as_str().unwrap()
        );
    }
    for case in vectors["cost_cases"].as_array().unwrap() {
        let price = |key: &str| case[key].as_u64().unwrap();
        assert_eq!(
            smoke_cost_micros(
                price("input_micros_per_mtok"),
                price("output_micros_per_mtok")
            ),
            price("cost_micros"),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn the_digests_follow_from_hand_written_canonical_bytes() {
    let ServiceRegisterRequest::Register(description) = accepted(&loopback()) else {
        panic!("not a registration");
    };
    let record = registration_record(NS, &description, BUILD).unwrap();
    let price = r#"{"currency":"USD","input_micros_per_mtok":0,"output_micros_per_mtok":0}"#;
    let endpoint = "http://127.0.0.1:8080/v1/chat/completions";
    let model_digest = hash(
        format!(
            r#"{{"endpoint":"{endpoint}","max_output_tokens":4096,"model":"example-model","namespace":"default","price":{price},"protocol":"chat_completions_nonstream_v1","schema":"rsia.routed_model_identity.v1","timeout_ms":60000,"transport_code_digest":"{BUILD}"}}"#
        )
        .as_bytes(),
    );
    let pricing_version = hash(
        br#"{"input_micros_per_mtok":0,"output_micros_per_mtok":0,"schema":"rsia.single_service_price.v1","service_id":"svc-local"}"#,
    );
    let body = format!(
        r#"{{"credential_environment_key":null,"credential_kind":"local_loopback","credential_principal":"example-account","declared_default_effort":null,"endpoint":"{endpoint}","max_output_tokens":4096,"model":"example-model","model_digest":"{model_digest}","price":{price},"pricing_version":"{pricing_version}","protocol":"chat_completions_nonstream_v1","sampling_support":["vendor_default_v1"],"schema":"rsia.model_service_registration.v1","service_id":"svc-local","timeout_ms":60000,"transport_code_digest":"{BUILD}"}}"#
    );
    assert_eq!(record.model_digest, model_digest);
    assert_eq!(record.pricing_version, pricing_version);
    assert_eq!(record.registration_digest, hash(body.as_bytes()));
    assert_eq!(record.registration_json, body);
    assert_eq!(
        transport_code_digest(),
        hash(include_bytes!("../src/bounded_chat.rs"))
    );
}

#[test]
fn smoke_figures() {
    let scope = |ns: &str| smoke_billing_scope(ns, "admin-1", "svc-a", "reg-1").unwrap();
    assert_ne!(scope("default"), scope("other"));
    let longest = smoke_billing_scope("n", "a", &"s".repeat(64), "k").unwrap();
    assert!(longest.len() <= 87);
    assert_eq!(smoke_cost_micros(0, 0), 1);
    assert_eq!(smoke_cost_micros(u64::MAX, u64::MAX), {
        let exact = (216 * u128::from(u64::MAX)).div_ceil(1_000_000);
        u64::try_from(exact).unwrap()
    });
    check_smoke_budget(5_000_000).unwrap();
    assert!(matches!(
        check_smoke_budget(5_000_001),
        Err(Error::Conflict(code)) if code == "smoke_budget_refused"
    ));
}

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin-1", Role::Admin).unwrap()
}

async fn open() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("rsia.sqlite3")).await.unwrap();
    (dir, store)
}

/// One request in its own write transaction, as a job would run it.
async fn apply(store: &Store, body: &Value) -> Result<()> {
    let request = accepted(body);
    let mut session = store.session().await?;
    apply_loopback_request(&mut session, &admin(NS), &request, NOW).await?;
    session.commit().await
}

fn retire(key: &str, id: &str) -> Value {
    json!({"request_key": key, "service_id": id, "retire": true})
}

fn conflict(result: Result<()>, code: &str) {
    match result {
        Err(Error::Conflict(found)) => assert_eq!(found, code),
        other => panic!("expected {code}, got {other:?}"),
    }
}

/// A policy routing `reflection` to `service`, bound with `build`; returns the
/// stored registration it references.
async fn bind(store: &Store, service: &str, build: &str) -> Result<ServiceRegistration> {
    let mut stages = serde_json::Map::new();
    for stage in RoutingStage::ALL {
        stages.insert(stage.as_str().into(), json!({"mode": "none"}));
    }
    stages.insert(
        "reflection".into(),
        json!({"mode": "service", "service_id": service}),
    );
    let request = parse_routing_bind_request(&json!({
        "request_key": "bind-1",
        "expected_current_binding_seq": 0,
        "policy": {
            "schema": "rsia.model_routing_policy.v1",
            "namespace": NS,
            "sampling_profile": "vendor_default_v1",
            "stages": stages,
        },
    }))?;
    let mut session = store.session().await?;
    session
        .bind_routing_policy(&admin(NS), &request, build, NOW)
        .await?;
    let binding = session.current_routing_binding(&admin(NS)).await?.unwrap();
    session.commit().await?;
    Ok(binding.services[service].clone())
}

#[tokio::test]
async fn a_loopback_registration_is_bindable_and_keeps_its_name() {
    let (_dir, store) = open().await;
    apply(&store, &loopback()).await.unwrap();
    conflict(
        apply(&store, &with(loopback(), "request_key", json!("again"))).await,
        "service_already_registered",
    );
    assert!(matches!(
        apply(&store, &retire("r0", "svc-missing")).await,
        Err(Error::NotFound)
    ));

    conflict(
        bind(&store, "svc-local", BUILD).await.map(drop),
        "routing_service_code_changed",
    );
    let stored = bind(&store, "svc-local", &transport_code_digest())
        .await
        .unwrap();
    let verified = verify_stored_registration(NS, &stored).unwrap();
    assert!(verified.transport_is_current());
    // Verification uses the stored values only, whatever the build.
    assert!(verify_stored_registration("other", &stored).is_err());
    let mut tampered = stored.clone();
    tampered.registration_json = tampered.registration_json.replace("4096", "4095");
    assert!(verify_stored_registration(NS, &tampered).is_err());

    apply(&store, &retire("r1", "svc-local")).await.unwrap();
    conflict(
        apply(&store, &retire("r2", "svc-local")).await,
        "service_already_retired",
    );
    conflict(
        apply(&store, &with(loopback(), "request_key", json!("new"))).await,
        "service_already_registered",
    );
}

#[test]
fn a_model_digest_other_than_the_stored_one_fails_verification() {
    let ServiceRegisterRequest::Register(description) = accepted(&loopback()) else {
        panic!("not a registration");
    };
    let record = registration_record(NS, &description, BUILD).unwrap();
    let stored = ServiceRegistration {
        registration_json: record.registration_json,
        registration_digest: record.registration_digest,
        model_digest: hash(b"other"),
        retired: false,
    };
    assert!(matches!(
        verify_stored_registration(NS, &stored),
        Err(Error::Internal)
    ));
}

#[tokio::test]
async fn a_stored_registration_of_another_build_verifies_but_is_not_current() {
    let ServiceRegisterRequest::Register(description) = accepted(&loopback()) else {
        panic!("not a registration");
    };
    let record = registration_record(NS, &description, BUILD).unwrap();
    let verified = verify_stored_registration(
        NS,
        &ServiceRegistration {
            registration_json: record.registration_json,
            registration_digest: record.registration_digest,
            model_digest: record.model_digest,
            retired: false,
        },
    )
    .unwrap();
    assert!(!verified.transport_is_current());
}

#[tokio::test]
async fn refusals_before_the_row_follow_the_order_and_write_nothing() {
    let (_dir, store) = open().await;
    let dear = json!({
        "currency": "USD",
        "input_micros_per_mtok": 1_000_000_000_000_u64,
        "output_micros_per_mtok": 0,
    });
    conflict(
        apply(&store, &with(loopback(), "price", dear.clone())).await,
        "smoke_budget_refused",
    );
    apply(&store, &loopback()).await.unwrap();
    conflict(
        apply(
            &store,
            &with(with(loopback(), "price", dear), "request_key", json!("k2")),
        )
        .await,
        "service_already_registered",
    );
}

#[tokio::test]
async fn a_remote_registration_is_internal_here_and_writes_nothing() {
    let (_dir, store) = open().await;
    apply(&store, &loopback()).await.unwrap();
    let audited = store.verify_audit(&admin(NS)).await.unwrap();
    // A fresh key and id, so only the missing smoke test stands in the way.
    let remote = with(
        with(remote(), "service_id", json!("svc-remote")),
        "request_key",
        json!("reg-remote"),
    );
    assert!(matches!(apply(&store, &remote).await, Err(Error::Internal)));
    assert_eq!(store.verify_audit(&admin(NS)).await.unwrap(), audited);
    let mut session = store.session().await.unwrap();
    session
        .check_service_admissible(&admin(NS), "svc-remote")
        .await
        .unwrap();
    assert!(
        session
            .current_routing_binding(&admin(NS))
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn control_characters_are_refused_in_the_model_and_the_principal() {
    for key in ["model", "credential_principal"] {
        for text in ["a\nb", "a\0b", "a\u{7f}b", "a\u{85}b"] {
            refused(&with(loopback(), key, json!(text)), "invalid_input");
        }
        for text in ["org/model", "two words", "中文"] {
            accepted(&with(loopback(), key, json!(text)));
        }
    }
}

/// A loopback registration with `repeats` sampling entries.
fn repeated(repeats: usize) -> Value {
    with(
        loopback(),
        "sampling_support",
        json!(vec!["vendor_default_v1"; repeats]),
    )
}

fn stored_length(body: &Value) -> usize {
    let ServiceRegisterRequest::Register(description) = accepted(body) else {
        panic!("not a registration");
    };
    registration_record(NS, &description, &transport_code_digest())
        .unwrap()
        .registration_json
        .len()
}

#[tokio::test]
async fn a_registration_too_large_to_store_is_refused_at_parse() {
    let (_dir, store) = open().await;
    apply(&store, &repeated(700)).await.unwrap();
    refused(&repeated(800), "invalid_input");

    // Exactly the limit: whole entries first, then a longer principal.
    let one = stored_length(&repeated(1));
    let entry = stored_length(&repeated(2)) - one;
    let room = 16_384 - one;
    let largest = repeated(1 + room / entry);
    let principal = "example-account".len() + room % entry;
    let exact = with(
        largest.clone(),
        "credential_principal",
        json!("p".repeat(principal)),
    );
    assert_eq!(stored_length(&exact), 16_384);
    refused(
        &with(
            largest,
            "credential_principal",
            json!("p".repeat(principal + 1)),
        ),
        "invalid_input",
    );
    // A second id of the same length, so the body is still at the limit.
    let exact = with(
        with(exact, "service_id", json!("svc-exact")),
        "request_key",
        json!("reg-exact"),
    );
    assert_eq!(stored_length(&exact), 16_384);
    apply(&store, &exact).await.unwrap();
}

const PARENT: &str = "parent-scope";
const PARENT_TOTAL: i64 = 20_000_000;

/// A store whose parent root allows `default` and `other`.
async fn funded() -> (tempfile::TempDir, Store) {
    let (dir, store) = open().await;
    store
        .authorize_root_budget(
            &admin(NS),
            &RootBudgetAuthorization {
                root_budget_id: "root-parent".into(),
                billing_scope: PARENT.into(),
                allowed_namespaces: vec![NS.into(), "other".into()],
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                payment_subject: "payer-1".into(),
                authorization_receipt_digest: hash(b"receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: PARENT_TOTAL,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    (dir, store)
}

fn priced(key: &str, id: &str, input: u64, output: u64) -> Value {
    let mut body = with(remote(), "request_key", json!(key));
    body["service_id"] = json!(id);
    body["price"] = json!({"currency": "USD",
        "input_micros_per_mtok": input, "output_micros_per_mtok": output});
    body
}

async fn begin(store: &Store, namespace: &str, body: &Value) -> Result<RootBudgetRecord> {
    let request = accepted(body);
    let mut session = store.session().await?;
    let root = begin_smoke_test(&mut session, &admin(namespace), &request, 5).await?;
    session.commit().await?;
    Ok(root)
}

async fn finish(
    store: &Store,
    body: &Value,
    fence: &BudgetCallFence,
    outcome: &SmokeOutcome,
) -> Result<SmokeFinishOutcome> {
    let request = accepted(body);
    let mut session = store.session().await?;
    let finished =
        finish_smoke_test(&mut session, &admin(NS), &request, fence, outcome, NOW).await?;
    session.commit().await?;
    Ok(finished)
}

/// Reserves and dispatches the one call of `root`; nothing is sent.
async fn dispatch(store: &Store, root: &RootBudgetRecord) -> BudgetCallFence {
    let worker = Context::new(NS, "worker-1", Role::Worker).unwrap();
    let call = store
        .reserve_budget_call(
            &worker,
            &BudgetCallReservation {
                billing_scope: root.billing_scope.clone(),
                call_id: "smoke-call".into(),
                dispatch_group_id: "smoke-group".into(),
                stage: BudgetStage::DevelopmentExecution,
                actual_input_digest: hash(b"input"),
                request_artifact: None,
                max_cost_micros: root.total_limit_micros,
                lease_token: "lease".into(),
                lease_until: 200,
                now: 6,
            },
        )
        .await
        .unwrap();
    let fence = BudgetCallFence {
        billing_scope: call.billing_scope,
        call_id: call.call_id,
        actual_input_digest: call.actual_input_digest,
        lease_token: call.lease_token,
        lease_epoch: call.lease_epoch,
        now: 7,
    };
    store.begin_budget_dispatch(&worker, &fence).await.unwrap();
    fence
}

fn bill(root: &RootBudgetRecord) -> UsageCharge {
    UsageCharge {
        amount_micros: 1,
        currency: "USD".into(),
        pricing_version: root.pricing_version.clone(),
        provider_request_id: "provider-1".into(),
        usage_record_id: "usage-1".into(),
        output_digest: Some(hash(b"")),
    }
}

async fn sql(dir: &tempfile::TempDir) -> sqlx::SqlitePool {
    let path = dir.path().join("rsia.sqlite3");
    sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

/// The limits, amounts, call states and registrations a refusal must leave.
async fn ledger(dir: &tempfile::TempDir) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'root:'||billing_scope||','||total_limit_micros||','||spent_micros||','
                ||reserved_micros||','||stopped FROM root_budgets
         UNION ALL SELECT 'call:'||billing_scope||','||state FROM root_budget_calls
         UNION ALL SELECT 'event:'||seq||','||event_kind FROM root_budget_events
         UNION ALL SELECT 'service:'||service_id||','||revision FROM model_service_registrations
         UNION ALL SELECT 'audit:'||COUNT(*) FROM audit
         ORDER BY 1",
    )
    .fetch_all(&sql(dir).await)
    .await
    .unwrap()
}

async fn parent_total(store: &Store) -> i64 {
    let root = store.root_budget(&admin(NS), PARENT).await.unwrap();
    root.unwrap().total_limit_micros
}

#[tokio::test]
async fn free_prices_still_reserve_one_micro_under_the_derived_identity() {
    let (_dir, store) = funded().await;
    let body = priced("reg-1", "svc-a", 0, 0);
    let root = begin(&store, NS, &body).await.unwrap();
    assert_eq!(root.total_limit_micros, 1);
    assert_eq!(root.per_call_cap_micros, 1);
    assert_eq!(
        root.billing_scope,
        smoke_billing_scope(NS, "admin-1", "svc-a", "reg-1").unwrap()
    );
    let ServiceRegisterRequest::Register(description) = accepted(&body) else {
        panic!("not a registration");
    };
    let record = registration_record(NS, &description, &transport_code_digest()).unwrap();
    assert_eq!(root.pricing_version, record.pricing_version);
    assert_eq!(parent_total(&store).await, PARENT_TOTAL - 1);
}

#[tokio::test]
async fn the_parent_and_every_one_off_root_add_up_to_the_authorization() {
    let (_dir, store) = funded().await;
    let mut spent_on_tests = 0;
    for (id, price) in [("svc-a", 1_000_000), ("svc-b", 2_500_000), ("svc-c", 7)] {
        let root = begin(&store, NS, &priced(id, id, price, price))
            .await
            .unwrap();
        spent_on_tests += root.total_limit_micros;
    }
    assert_eq!(spent_on_tests, 216 + 540 + 1);
    assert_eq!(parent_total(&store).await + spent_on_tests, PARENT_TOTAL);
}

#[tokio::test]
async fn two_namespaces_with_one_id_and_key_get_their_own_roots() {
    let (_dir, store) = funded().await;
    let body = priced("reg-1", "svc-a", 0, 0);
    let first = begin(&store, NS, &body).await.unwrap();
    let second = begin(&store, "other", &body).await.unwrap();
    assert_ne!(first.billing_scope, second.billing_scope);
    assert_eq!(second.allowed_namespaces, vec!["other".to_string()]);
}

#[tokio::test]
async fn the_admission_checks_come_before_the_parent_is_charged() {
    let (dir, store) = funded().await;
    // 200 tokens at this price cost exactly the ceiling.
    let ceiling = 25_000_000_000;
    let over = priced("reg-over", "svc-over", ceiling + 5_000, 0);
    let before = ledger(&dir).await;
    conflict(
        begin(&store, NS, &over).await.map(drop),
        "smoke_budget_refused",
    );
    assert_eq!(ledger(&dir).await, before);
    let root = begin(&store, NS, &priced("reg-max", "svc-max", ceiling, 0))
        .await
        .unwrap();
    assert_eq!(root.total_limit_micros, 5_000_000);

    apply(&store, &loopback()).await.unwrap();
    apply(
        &store,
        &with(
            with(loopback(), "service_id", json!("svc-gone")),
            "request_key",
            json!("reg-gone"),
        ),
    )
    .await
    .unwrap();
    apply(&store, &retire("ret-1", "svc-gone")).await.unwrap();
    let before = ledger(&dir).await;
    for id in ["svc-local", "svc-gone"] {
        // The name is judged before the cost.
        conflict(
            begin(&store, NS, &priced("reg-dup", id, ceiling + 5_000, 0))
                .await
                .map(drop),
            "service_already_registered",
        );
    }
    assert_eq!(ledger(&dir).await, before);

    // Fill the namespace: one of the two services above is still active.
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<999)
         INSERT INTO model_service_registrations
         SELECT 'default','filler-'||i,1,'active','{}',
                '0000000000000000000000000000000000000000000000000000000000000000',
                'filler',0,'filler-'||i,
                '0000000000000000000000000000000000000000000000000000000000000000'
         FROM n",
    )
    .execute(&sql(&dir).await)
    .await
    .unwrap();
    let before = ledger(&dir).await;
    conflict(
        begin(&store, NS, &over).await.map(drop),
        "routing_capacity_exceeded",
    );
    assert_eq!(ledger(&dir).await, before);
}

#[tokio::test]
async fn only_a_passed_test_registers_the_service() {
    for (outcome_of, state, expected_finish, registered) in [
        (
            SmokeOutcome::Passed as fn(UsageCharge) -> SmokeOutcome,
            BudgetCallState::Finalized,
            SmokeFinishOutcome::Registered,
            true,
        ),
        (
            SmokeOutcome::Failed,
            BudgetCallState::Finalized,
            SmokeFinishOutcome::Failed,
            false,
        ),
        (
            |_| SmokeOutcome::Uncertain,
            BudgetCallState::Uncertain,
            SmokeFinishOutcome::Uncertain,
            false,
        ),
    ] {
        let (dir, store) = funded().await;
        let body = priced("reg-1", "svc-a", 1_000_000, 0);
        let root = begin(&store, NS, &body).await.unwrap();
        let fence = dispatch(&store, &root).await;
        let outcome = outcome_of(bill(&root));
        let finished = finish(&store, &body, &fence, &outcome).await.unwrap();
        assert_eq!(finished, expected_finish, "{outcome:?}");

        let ended = store
            .budget_call(&admin(NS), &root.billing_scope, "smoke-call")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ended.state, state);
        let after = store
            .root_budget(&admin(NS), &root.billing_scope)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.stop_reason.as_deref(), Some("smoke_complete"));
        let mut session = store.session().await.unwrap();
        let service = session.check_service_admissible(&admin(NS), "svc-a").await;
        session.commit().await.unwrap();
        assert_eq!(service.is_err(), registered, "{outcome:?}");
        if registered {
            let stored = bind(&store, "svc-a", &transport_code_digest())
                .await
                .unwrap();
            verify_stored_registration(NS, &stored).unwrap();
        }

        let before = ledger(&dir).await;
        conflict(
            finish(&store, &body, &fence, &outcome).await.map(drop),
            "conflict",
        );
        assert_eq!(ledger(&dir).await, before);
    }
}

#[tokio::test]
async fn a_failed_row_insert_undoes_the_settlement_and_the_stop() {
    let (dir, store) = funded().await;
    let body = priced("reg-1", "svc-a", 1_000_000, 0);
    let root = begin(&store, NS, &body).await.unwrap();
    let fence = dispatch(&store, &root).await;
    sqlx::query(
        "CREATE TRIGGER fail_registration BEFORE INSERT ON model_service_registrations
         BEGIN SELECT RAISE(ABORT, 'injected'); END",
    )
    .execute(&sql(&dir).await)
    .await
    .unwrap();
    let before = ledger(&dir).await;
    let passed = SmokeOutcome::Passed(bill(&root));
    assert!(matches!(
        finish(&store, &body, &fence, &passed).await,
        Err(Error::Internal)
    ));
    assert_eq!(ledger(&dir).await, before);
}

#[tokio::test]
async fn an_end_for_another_request_or_without_a_test_writes_nothing() {
    let (dir, store) = funded().await;
    let body = priced("reg-1", "svc-a", 1_000_000, 0);
    let root = begin(&store, NS, &body).await.unwrap();
    let fence = dispatch(&store, &root).await;
    let before = ledger(&dir).await;
    // The same scope under another price, and another scope's fence.
    conflict(
        finish(
            &store,
            &priced("reg-1", "svc-a", 2_000_000, 0),
            &fence,
            &SmokeOutcome::Uncertain,
        )
        .await
        .map(drop),
        "conflict",
    );
    let other = priced("reg-2", "svc-a", 1_000_000, 0);
    begin(&store, NS, &other).await.unwrap();
    let after_second = ledger(&dir).await;
    conflict(
        finish(&store, &other, &fence, &SmokeOutcome::Uncertain)
            .await
            .map(drop),
        "conflict",
    );
    assert_eq!(ledger(&dir).await, after_second);
    assert_ne!(before, after_second);

    // Loopback and retirement have no smoke test.
    for body in [loopback(), retire("ret-1", "svc-a")] {
        assert!(matches!(
            begin(&store, NS, &body).await,
            Err(Error::Internal)
        ));
        assert!(matches!(
            finish(&store, &body, &fence, &SmokeOutcome::Uncertain).await,
            Err(Error::Internal)
        ));
    }
    assert_eq!(ledger(&dir).await, after_second);
}

#[tokio::test]
async fn an_accounting_overflow_leaves_the_call_uncertain_and_does_not_register() {
    let (dir, store) = funded().await;
    let body = priced("reg-ovf", "svc-ovf", 1_000_000, 0);
    let root = begin(&store, NS, &body).await.unwrap();
    let fence = dispatch(&store, &root).await;
    // Seed spent_micros = 1 so adding i64::MAX overflows checked_add.
    sqlx::query("UPDATE root_budgets SET spent_micros = 1 WHERE billing_scope = ?")
        .bind(&root.billing_scope)
        .execute(&sql(&dir).await)
        .await
        .unwrap();
    let mut overflow_bill = bill(&root);
    overflow_bill.amount_micros = i64::MAX;
    let finished = finish(&store, &body, &fence, &SmokeOutcome::Passed(overflow_bill))
        .await
        .unwrap();
    assert_eq!(finished, SmokeFinishOutcome::Uncertain);

    let ended = store
        .budget_call(&admin(NS), &root.billing_scope, "smoke-call")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ended.state, BudgetCallState::Uncertain);
    assert_eq!(
        ended.terminal_reason.as_deref(),
        Some("cost_accounting_overflow")
    );
    let after = store
        .root_budget(&admin(NS), &root.billing_scope)
        .await
        .unwrap()
        .unwrap();
    assert!(after.stopped);
    assert_eq!(
        after.stop_reason.as_deref(),
        Some("cost_accounting_overflow")
    );
    // Overflow must never write a registration row.
    let mut session = store.session().await.unwrap();
    session
        .check_service_admissible(&admin(NS), "svc-ovf")
        .await
        .unwrap();
    session.commit().await.unwrap();
    // Duplicate close after overflow must fail with conflict and zero writes.
    let before = ledger(&dir).await;
    conflict(
        finish(&store, &body, &fence, &SmokeOutcome::Uncertain)
            .await
            .map(drop),
        "conflict",
    );
    assert_eq!(ledger(&dir).await, before);
}

#[tokio::test]
async fn a_cost_overrun_does_not_register_and_keeps_cost_overrun_stop_reason() {
    let (dir, store) = funded().await;
    let body = priced("reg-over", "svc-over", 1_000_000, 0);
    let root = begin(&store, NS, &body).await.unwrap();
    let fence = dispatch(&store, &root).await;
    let mut overrun_bill = bill(&root);
    overrun_bill.amount_micros = root.total_limit_micros + 1;
    let finished = finish(&store, &body, &fence, &SmokeOutcome::Passed(overrun_bill))
        .await
        .unwrap();
    assert_eq!(finished, SmokeFinishOutcome::Failed);

    let ended = store
        .budget_call(&admin(NS), &root.billing_scope, "smoke-call")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ended.state, BudgetCallState::Finalized);
    assert_eq!(ended.actual_cost_micros, Some(root.total_limit_micros + 1));
    assert_eq!(ended.terminal_reason.as_deref(), Some("cost_overrun"));
    let after = store
        .root_budget(&admin(NS), &root.billing_scope)
        .await
        .unwrap()
        .unwrap();
    assert!(after.stopped);
    assert_eq!(after.stop_reason.as_deref(), Some("cost_overrun"));
    // Cost overrun marks the response unusable, so no registration row is written.
    let mut session = store.session().await.unwrap();
    session
        .check_service_admissible(&admin(NS), "svc-over")
        .await
        .unwrap();
    session.commit().await.unwrap();
    let before = ledger(&dir).await;
    conflict(
        finish(&store, &body, &fence, &SmokeOutcome::Uncertain)
            .await
            .map(drop),
        "conflict",
    );
    assert_eq!(ledger(&dir).await, before);
}

#[tokio::test]
async fn an_unusable_finalized_response_never_registers_the_service() {
    // 1. Lease expired before finish.
    let (_dir, store) = funded().await;
    let body = priced("reg-exp", "svc-exp", 1_000_000, 0);
    let root = begin(&store, NS, &body).await.unwrap();
    let mut fence = dispatch(&store, &root).await;
    fence.now = 201;
    let finished = finish(&store, &body, &fence, &SmokeOutcome::Passed(bill(&root)))
        .await
        .unwrap();
    assert_eq!(finished, SmokeFinishOutcome::Failed);
    let mut session = store.session().await.unwrap();
    session
        .check_service_admissible(&admin(NS), "svc-exp")
        .await
        .unwrap();
    session.commit().await.unwrap();

    // 2. Root stopped before finish.
    let (_dir, store) = funded().await;
    let body = priced("reg-stop", "svc-stop", 1_000_000, 0);
    let root = begin(&store, NS, &body).await.unwrap();
    let fence = dispatch(&store, &root).await;
    store
        .stop_root_budget(&admin(NS), &root.billing_scope, "halt", 7)
        .await
        .unwrap();
    let finished = finish(&store, &body, &fence, &SmokeOutcome::Passed(bill(&root)))
        .await
        .unwrap();
    assert_eq!(finished, SmokeFinishOutcome::Failed);
    let mut session = store.session().await.unwrap();
    session
        .check_service_admissible(&admin(NS), "svc-stop")
        .await
        .unwrap();
    session.commit().await.unwrap();
}

#[tokio::test]
async fn abort_smoke_test_closes_pre_dispatch_failure_and_refuses_mismatches() {
    let (dir, store) = funded().await;
    let body = priced("reg-abort", "svc-abort", 1_000_000, 0);
    let root = begin(&store, NS, &body).await.unwrap();
    // Wrong price version fails closed with zero writes.
    let before = ledger(&dir).await;
    {
        let mut session = store.session().await.unwrap();
        let err = abort_smoke_test(
            &mut session,
            &admin(NS),
            &accepted(&priced("reg-abort", "svc-abort", 2_000_000, 0)),
            None,
            8,
        )
        .await
        .unwrap_err();
        conflict(Err(err), "conflict");
    }
    assert_eq!(ledger(&dir).await, before);
    // Matching request stops the one-off root with zero registrations.
    {
        let mut session = store.session().await.unwrap();
        abort_smoke_test(&mut session, &admin(NS), &accepted(&body), None, 8)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let after = store
        .root_budget(&admin(NS), &root.billing_scope)
        .await
        .unwrap()
        .unwrap();
    assert!(after.stopped);
    assert_eq!(after.stop_reason.as_deref(), Some("smoke_complete"));
    let mut session = store.session().await.unwrap();
    session
        .check_service_admissible(&admin(NS), "svc-abort")
        .await
        .unwrap();
    session.commit().await.unwrap();
}

struct StubSmokeTransport {
    prepare_err: bool,
    sends: Arc<AtomicUsize>,
    handler: Arc<dyn Fn(&SmokeRequestSpec) -> SmokeOutcome + Send + Sync>,
}

#[async_trait]
impl SmokeTransport for StubSmokeTransport {
    fn prepare(&self, _spec: &SmokeRequestSpec) -> Result<()> {
        if self.prepare_err {
            Err(Error::Forbidden)
        } else {
            Ok(())
        }
    }

    async fn send(&self, spec: &SmokeRequestSpec) -> SmokeOutcome {
        self.sends.fetch_add(1, Ordering::SeqCst);
        (self.handler)(spec)
    }
}

#[tokio::test]
async fn run_remote_smoke_registration_covers_pass_fail_uncertain_abort_and_rollback() {
    // 1. Passing smoke test registers service, closes execution, stops sub-root.
    let (_dir, store) = funded().await;
    let body = priced("reg-pass", "svc-pass", 1_000_000, 500_000);
    let sends = Arc::new(AtomicUsize::new(0));
    let seen_spec: Arc<Mutex<Option<SmokeRequestSpec>>> = Arc::new(Mutex::new(None));
    let seen_clone = seen_spec.clone();
    let transport = StubSmokeTransport {
        prepare_err: false,
        sends: sends.clone(),
        handler: Arc::new(move |spec| {
            *seen_clone.lock().unwrap() = Some(spec.clone());
            SmokeOutcome::Passed(UsageCharge {
                amount_micros: 12,
                currency: "USD".into(),
                pricing_version: spec.pricing_version.clone(),
                provider_request_id: "prov-pass".into(),
                usage_record_id: "usage-pass".into(),
                output_digest: Some(hash(b"ok")),
            })
        }),
    };
    run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport)
        .await
        .unwrap();
    assert_eq!(sends.load(Ordering::SeqCst), 1);
    let spec = seen_spec.lock().unwrap().take().unwrap();
    let wire: Value = serde_json::from_slice(&spec.wire).unwrap();
    assert_eq!(wire["max_tokens"], json!(16));
    assert_eq!(wire["model"], json!("example-model"));
    assert!(wire.get("temperature").is_none());
    let scope = smoke_billing_scope(NS, "admin-1", "svc-pass", "reg-pass").unwrap();
    let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
    let call = store
        .budget_call(&admin(NS), &scope, &call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Finalized);
    assert_eq!(call.actual_cost_micros, Some(12));
    assert!(call.execution_closed);
    let sub_root = store
        .root_budget(&admin(NS), &scope)
        .await
        .unwrap()
        .unwrap();
    assert!(sub_root.stopped);
    assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
    let stored = bind(&store, "svc-pass", &transport_code_digest())
        .await
        .unwrap();
    verify_stored_registration(NS, &stored).unwrap();

    // 2. Pre-dispatch failure stops sub-root with zero sends and returns smoke_failed.
    let (_dir, store) = funded().await;
    let body = priced("reg-pre", "svc-pre", 1_000_000, 0);
    let sends = Arc::new(AtomicUsize::new(0));
    let transport = StubSmokeTransport {
        prepare_err: true,
        sends: sends.clone(),
        handler: Arc::new(|_| panic!("must not send on prepare failure")),
    };
    conflict(
        run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
        "smoke_failed",
    );
    assert_eq!(sends.load(Ordering::SeqCst), 0);
    let scope = smoke_billing_scope(NS, "admin-1", "svc-pre", "reg-pre").unwrap();
    let sub_root = store
        .root_budget(&admin(NS), &scope)
        .await
        .unwrap()
        .unwrap();
    assert!(sub_root.stopped);
    assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
    let worker = Context::new(NS, "worker-1", Role::Worker).unwrap();
    let refusal = store
        .reserve_budget_call_typed(
            &worker,
            &BudgetCallReservation {
                billing_scope: scope.clone(),
                call_id: "late".into(),
                dispatch_group_id: "late-g".into(),
                stage: BudgetStage::DevelopmentExecution,
                actual_input_digest: hash(b"late"),
                request_artifact: None,
                max_cost_micros: 1,
                lease_token: "t".into(),
                lease_until: 999,
                now: 10,
            },
        )
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal, BudgetPreDispatchRefusal::RootStopped);

    // 3. Cost overrun returns smoke_failed, keeps cost_overrun stop reason, closes execution, no registration.
    let (_dir, store) = funded().await;
    let body = priced("reg-ovr", "svc-ovr", 1_000_000, 0);
    let transport = StubSmokeTransport {
        prepare_err: false,
        sends: Arc::new(AtomicUsize::new(0)),
        handler: Arc::new(|spec| {
            SmokeOutcome::Passed(UsageCharge {
                amount_micros: 999,
                currency: "USD".into(),
                pricing_version: spec.pricing_version.clone(),
                provider_request_id: "prov-ovr".into(),
                usage_record_id: "usage-ovr".into(),
                output_digest: Some(hash(b"ok")),
            })
        }),
    };
    conflict(
        run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
        "smoke_failed",
    );
    let scope = smoke_billing_scope(NS, "admin-1", "svc-ovr", "reg-ovr").unwrap();
    let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
    let call = store
        .budget_call(&admin(NS), &scope, &call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Finalized);
    assert_eq!(call.actual_cost_micros, Some(999));
    assert_eq!(call.terminal_reason.as_deref(), Some("cost_overrun"));
    assert!(call.execution_closed);
    let sub_root = store
        .root_budget(&admin(NS), &scope)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sub_root.stop_reason.as_deref(), Some("cost_overrun"));
    let mut session = store.session().await.unwrap();
    session
        .check_service_admissible(&admin(NS), "svc-ovr")
        .await
        .unwrap();
    session.commit().await.unwrap();

    // 4. Uncertain outcome returns smoke_uncertain, holds reservation, closes execution; retry with new key charges again.
    let (_dir, store) = funded().await;
    let first_body = priced("reg-unc-1", "svc-unc", 1_000_000, 0);
    let uncertain_transport = StubSmokeTransport {
        prepare_err: false,
        sends: Arc::new(AtomicUsize::new(0)),
        handler: Arc::new(|_| SmokeOutcome::Uncertain),
    };
    conflict(
        run_remote_smoke_registration(
            &store,
            &admin(NS),
            &accepted(&first_body),
            &uncertain_transport,
        )
        .await,
        "smoke_uncertain",
    );
    let scope = smoke_billing_scope(NS, "admin-1", "svc-unc", "reg-unc-1").unwrap();
    let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
    let call = store
        .budget_call(&admin(NS), &scope, &call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Uncertain);
    assert_eq!(call.actual_cost_micros, None);
    assert!(call.execution_closed);
    assert_eq!(parent_total(&store).await, PARENT_TOTAL - 200);
    let retry_body = priced("reg-unc-2", "svc-unc", 1_000_000, 0);
    let pass_transport = StubSmokeTransport {
        prepare_err: false,
        sends: Arc::new(AtomicUsize::new(0)),
        handler: Arc::new(|spec| {
            SmokeOutcome::Passed(UsageCharge {
                amount_micros: 15,
                currency: "USD".into(),
                pricing_version: spec.pricing_version.clone(),
                provider_request_id: "prov-retry".into(),
                usage_record_id: "usage-retry".into(),
                output_digest: Some(hash(b"ok")),
            })
        }),
    };
    run_remote_smoke_registration(&store, &admin(NS), &accepted(&retry_body), &pass_transport)
        .await
        .unwrap();
    assert_eq!(parent_total(&store).await, PARENT_TOTAL - 400);

    // 5. Registration insert failure rolls back TX 2, then fallback TX 2b books the real charge and closes execution.
    let (dir, store) = funded().await;
    let body = priced("reg-insfail", "svc-insfail", 1_000_000, 0);
    sqlx::query(
        "CREATE TRIGGER fail_reg_insert BEFORE INSERT ON model_service_registrations
         BEGIN SELECT RAISE(ABORT, 'injected'); END",
    )
    .execute(&sql(&dir).await)
    .await
    .unwrap();
    let transport = StubSmokeTransport {
        prepare_err: false,
        sends: Arc::new(AtomicUsize::new(0)),
        handler: Arc::new(|spec| {
            SmokeOutcome::Passed(UsageCharge {
                amount_micros: 37,
                currency: "USD".into(),
                pricing_version: spec.pricing_version.clone(),
                provider_request_id: "prov-insfail".into(),
                usage_record_id: "usage-insfail".into(),
                output_digest: Some(hash(b"ok")),
            })
        }),
    };
    assert!(matches!(
        run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
        Err(Error::Internal)
    ));
    let scope = smoke_billing_scope(NS, "admin-1", "svc-insfail", "reg-insfail").unwrap();
    let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
    let call = store
        .budget_call(&admin(NS), &scope, &call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Finalized);
    assert_eq!(call.actual_cost_micros, Some(37));
    assert!(call.execution_closed);
    let sub_root = store
        .root_budget(&admin(NS), &scope)
        .await
        .unwrap()
        .unwrap();
    assert!(sub_root.stopped);
    assert_eq!(sub_root.spent_micros, 37);
    assert_eq!(sub_root.reserved_micros, 0);
    assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
}

/// Spawns a one-shot loopback HTTP server that records the raw request and
/// writes the exact HTTP response bytes.
fn one_shot_http(response: String) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = seen.clone();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut bytes = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&bytes);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
            }
            seen_clone
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&bytes).into_owned());
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (url, seen)
}

#[tokio::test]
async fn bounded_chat_smoke_transport_sends_through_send_bounded_chat_on_loopback_fixture() {
    // 1. Wire builder respects temperature_zero_v1-only vs vendor_default_v1.
    let temp_only_wire: Value =
        serde_json::from_slice(&smoke_request_wire("m-1", false).unwrap()).unwrap();
    assert_eq!(temp_only_wire["temperature"], json!(0));
    assert_eq!(temp_only_wire["max_tokens"], json!(16));

    // 2. Credential validation rejects missing, empty, and newline headers before sending.
    let body = priced("reg-bct", "svc-bct", 1_000_000, 2_000_000);
    let base_spec = smoke_request_spec(NS, &accepted(&body)).unwrap();
    for bad in [None, Some(""), Some("tok\nnewline")] {
        let val = bad.map(str::to_owned);
        let transport = BoundedChatSmokeTransport::with_credential_lookup(move |_| val.clone());
        assert!(matches!(
            transport.prepare(&base_spec),
            Err(Error::Forbidden)
        ));
    }

    // 3. Valid 200 response via real `send_bounded_chat` against local loopback fixture.
    let ok_json = json!({
        "id": "chatcmpl-smoke-1",
        "model": "example-model",
        "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    })
    .to_string();
    let ok_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok_json}",
        ok_json.len()
    );
    let (endpoint, seen) = one_shot_http(ok_http);
    let mut spec = base_spec.clone();
    spec.endpoint = endpoint;
    let transport = BoundedChatSmokeTransport::with_credential_lookup(|key| {
        (key == "EXAMPLE_API_KEY").then(|| "smoke-secret".into())
    });
    transport.prepare(&spec).unwrap();
    let outcome = transport.send(&spec).await;
    // 10 * 1_000_000 + 5 * 2_000_000 = 20_000_000 -> ceil(/ 1_000_000) = 20 micros.
    let SmokeOutcome::Passed(charge) = outcome else {
        panic!("expected Passed, got {outcome:?}");
    };
    assert_eq!(charge.amount_micros, 20);
    assert_eq!(charge.currency, "USD");
    assert_eq!(charge.pricing_version, spec.pricing_version);
    assert_eq!(charge.provider_request_id, "chatcmpl-smoke-1");
    {
        let captured = seen.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert!(captured[0].contains("Bearer smoke-secret"));
    }

    // 4. Empty content with valid protocol fields and usage passes smoke
    // (plan2:H2-09).
    let empty_content_json = json!({
        "id": "chatcmpl-smoke-empty",
        "model": "example-model",
        "choices": [{"message": {"content": ""}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 0},
    })
    .to_string();
    {
        let (ep, reqs) = one_shot_http(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{empty_content_json}",
            empty_content_json.len()
        ));
        let mut s = base_spec.clone();
        s.endpoint = ep;
        let SmokeOutcome::Passed(charge) = transport.send(&s).await else {
            panic!("empty content with full usage must pass smoke");
        };
        assert_eq!(charge.amount_micros, 10);
        assert_eq!(charge.provider_request_id, "chatcmpl-smoke-empty");
        assert_eq!(charge.output_digest, Some(hash(b"")));
        assert_eq!(reqs.lock().unwrap().len(), 1);
    }

    // 5. 302 redirect, HTTP 503, model mismatch, non-string content, and
    // missing choices all return Uncertain after 1 request.
    let mismatch_json = json!({
        "id": "chatcmpl-smoke-2",
        "model": "other-model",
        "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    })
    .to_string();
    let non_string_content_json = json!({
        "id": "chatcmpl-smoke-3",
        "model": "example-model",
        "choices": [{"message": {"content": 123}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 0},
    })
    .to_string();
    let empty_choices_json = json!({
        "id": "chatcmpl-smoke-4",
        "model": "example-model",
        "choices": [],
        "usage": {"prompt_tokens": 10, "completion_tokens": 0},
    })
    .to_string();
    for http_resp in [
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mismatch_json}",
            mismatch_json.len()
        ),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{non_string_content_json}",
            non_string_content_json.len()
        ),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{empty_choices_json}",
            empty_choices_json.len()
        ),
    ] {
        let (ep, reqs) = one_shot_http(http_resp);
        let mut s = base_spec.clone();
        s.endpoint = ep;
        assert_eq!(transport.send(&s).await, SmokeOutcome::Uncertain);
        assert_eq!(reqs.lock().unwrap().len(), 1);
    }
}

/// A stopped parent root cannot fund or create a one-off smoke sub-authorization:
/// both `begin_smoke_test` and `run_remote_smoke_registration` refuse with
/// `smoke_parent_exhausted`, zero writes, zero sub-root rows, and zero sends
/// (plan2:H2-07, plan2:H2-09).
#[tokio::test]
async fn a_stopped_parent_root_cannot_open_a_smoke_sub_authorization() {
    let (dir, store) = funded().await;
    store
        .stop_root_budget(&admin(NS), PARENT, "operator_halt", 3)
        .await
        .unwrap();
    let before = ledger(&dir).await;

    // 1. Direct begin_smoke_test refuses with smoke_parent_exhausted and creates no sub-root.
    let body_begin = priced("reg-stopped-begin", "svc-stopped-begin", 1_000_000, 500_000);
    conflict(
        begin(&store, NS, &body_begin).await.map(|_| ()),
        "smoke_parent_exhausted",
    );
    let scope_begin =
        smoke_billing_scope(NS, "admin-1", "svc-stopped-begin", "reg-stopped-begin").unwrap();
    assert!(
        store
            .root_budget(&admin(NS), &scope_begin)
            .await
            .unwrap()
            .is_none(),
        "stopped parent must never create a smoke sub-authorization"
    );
    assert_eq!(ledger(&dir).await, before);

    // 2. Full run_remote_smoke_registration refuses before any sub-root, call, or send.
    let body_run = priced("reg-stopped-run", "svc-stopped-run", 1_000_000, 500_000);
    let sends = Arc::new(AtomicUsize::new(0));
    let transport = StubSmokeTransport {
        prepare_err: false,
        sends: sends.clone(),
        handler: Arc::new(|_| panic!("smoke transport must never run for a stopped parent root")),
    };
    conflict(
        run_remote_smoke_registration(&store, &admin(NS), &accepted(&body_run), &transport).await,
        "smoke_parent_exhausted",
    );
    assert_eq!(sends.load(Ordering::SeqCst), 0);
    let scope_run =
        smoke_billing_scope(NS, "admin-1", "svc-stopped-run", "reg-stopped-run").unwrap();
    assert!(
        store
            .root_budget(&admin(NS), &scope_run)
            .await
            .unwrap()
            .is_none(),
        "stopped parent must never create a smoke sub-authorization"
    );
    assert_eq!(ledger(&dir).await, before);
}

type PrepareHook = Arc<dyn Fn(&SmokeRequestSpec) -> evo_core::Result<()> + Send + Sync>;
type SendHook = Arc<dyn Fn(&SmokeRequestSpec) -> SmokeOutcome + Send + Sync>;

struct HookedPrepareTransport {
    on_prepare: PrepareHook,
    sends: Arc<AtomicUsize>,
    handler: SendHook,
}

#[async_trait]
impl SmokeTransport for HookedPrepareTransport {
    fn prepare(&self, spec: &SmokeRequestSpec) -> evo_core::Result<()> {
        (self.on_prepare)(spec)
    }

    async fn send(&self, spec: &SmokeRequestSpec) -> SmokeOutcome {
        self.sends.fetch_add(1, Ordering::SeqCst);
        (self.handler)(spec)
    }
}

struct RewriteEndpointSmokeTransport {
    endpoint: String,
    inner: BoundedChatSmokeTransport,
    sends: Arc<AtomicUsize>,
}

#[async_trait]
impl SmokeTransport for RewriteEndpointSmokeTransport {
    fn prepare(&self, spec: &SmokeRequestSpec) -> evo_core::Result<()> {
        let mut rewritten = spec.clone();
        rewritten.endpoint = self.endpoint.clone();
        self.inner.prepare(&rewritten)
    }

    async fn send(&self, spec: &SmokeRequestSpec) -> SmokeOutcome {
        self.sends.fetch_add(1, Ordering::SeqCst);
        let mut rewritten = spec.clone();
        rewritten.endpoint = self.endpoint.clone();
        self.inner.send(&rewritten).await
    }
}

/// T1 (Ruling 17): stopping the parent root after TX 1 opens the smoke sub-root
/// must abort TX 1b before dispatch with `smoke_parent_exhausted`, zero sends,
/// a stopped sub-root, zero registration rows, and no refund to the parent root.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_parent_after_opening_sub_root_aborts_before_dispatch_with_zero_sends() {
    let (_dir, store) = funded().await;
    let body = priced("reg-stop-mid", "svc-stop-mid", 1_000_000, 0);
    let sends = Arc::new(AtomicUsize::new(0));
    let store_for_hook = store.clone();
    let transport = HookedPrepareTransport {
        on_prepare: Arc::new(move |_| {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    store_for_hook
                        .stop_root_budget(&admin(NS), PARENT, "stopped_after_subroot", 5)
                        .await
                        .unwrap();
                })
            });
            Ok(())
        }),
        sends: sends.clone(),
        handler: Arc::new(|_| panic!("must not send after parent root was stopped")),
    };

    conflict(
        run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
        "smoke_parent_exhausted",
    );
    assert_eq!(sends.load(Ordering::SeqCst), 0);

    let scope = smoke_billing_scope(NS, "admin-1", "svc-stop-mid", "reg-stop-mid").unwrap();
    let sub_root = store
        .root_budget(&admin(NS), &scope)
        .await
        .unwrap()
        .unwrap();
    assert!(sub_root.stopped);
    assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
    assert_eq!((sub_root.spent_micros, sub_root.reserved_micros), (0, 0));
    assert_eq!(parent_total(&store).await, PARENT_TOTAL - 200);

    let mut session = store.session().await.unwrap();
    session
        .check_service_admissible(&admin(NS), "svc-stop-mid")
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// Empty-string, null, and missing `content` responses with valid protocol
/// fields and complete usage pass remote smoke registration (plan2:H2-09),
/// settle actual cost, stop the sub-root with `smoke_complete`, charge the
/// parent root once, and write revision 1.
#[tokio::test]
async fn empty_null_and_missing_content_with_full_usage_pass_smoke_and_register_service() {
    let cases = [
        ("empty", json!({"content": ""})),
        ("null", json!({"content": Value::Null})),
        ("missing", json!({})),
    ];
    for (tag, message_val) in cases {
        let (dir, store) = funded().await;
        let req_key = format!("reg-empty-{tag}");
        let svc_id = format!("svc-empty-{tag}");
        let body = priced(&req_key, &svc_id, 1_000_000, 0);
        let resp_json = json!({
            "id": format!("chatcmpl-empty-{tag}"),
            "model": "example-model",
            "choices": [{"message": message_val, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        })
        .to_string();
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
            resp_json.len()
        );
        let (endpoint, seen) = one_shot_http(http_resp);
        let sends = Arc::new(AtomicUsize::new(0));
        let transport = RewriteEndpointSmokeTransport {
            endpoint,
            inner: BoundedChatSmokeTransport::with_credential_lookup(|key| {
                (key == "EXAMPLE_API_KEY").then(|| "smoke-secret".into())
            }),
            sends: sends.clone(),
        };

        run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport)
            .await
            .unwrap();
        assert_eq!(sends.load(Ordering::SeqCst), 1, "{tag}");
        assert_eq!(seen.lock().unwrap().len(), 1, "{tag}");

        let scope = smoke_billing_scope(NS, "admin-1", &svc_id, &req_key).unwrap();
        let sub_root = store
            .root_budget(&admin(NS), &scope)
            .await
            .unwrap()
            .unwrap();
        assert!(sub_root.stopped, "{tag}");
        assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
        assert_eq!(sub_root.total_limit_micros, 200, "{tag}");
        assert_eq!(sub_root.reserved_micros, 0, "{tag}");
        assert_eq!(sub_root.spent_micros, 10, "{tag}");

        let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
        let call = store
            .budget_call(&admin(NS), &scope, &call_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call.state, BudgetCallState::Finalized, "{tag}");
        assert_eq!(call.actual_cost_micros, Some(10), "{tag}");
        assert!(call.execution_closed, "{tag}");

        assert_eq!(parent_total(&store).await, PARENT_TOTAL - 200, "{tag}");
        let limit_amend_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM root_budget_events WHERE billing_scope = ? AND event_kind = 'limit_amend'",
        )
        .bind(PARENT)
        .fetch_one(&sql(&dir).await)
        .await
        .unwrap();
        assert_eq!(limit_amend_rows, 1, "{tag}");

        let mut session = store.session().await.unwrap();
        conflict(
            session.check_service_admissible(&admin(NS), &svc_id).await,
            "service_already_registered",
        );
        session.commit().await.unwrap();
        let stored = bind(&store, &svc_id, &transport_code_digest())
            .await
            .unwrap();
        verify_stored_registration(NS, &stored).unwrap();
    }
}

/// T3 (Ruling 17): a 1,208-micro bill against a 1,000-micro reservation ends
/// with `smoke_failed`, no registration row, sub-root `spent=1208` stopped with
/// `cost_overrun`, and parent root `total` lowered by only 1,000.
#[tokio::test]
async fn cost_overrun_1208_on_1000_reservation_stops_sub_root_without_over_deducting_parent() {
    let (_dir, store) = funded().await;
    // 200 input tokens * 5_000_000 / 1_000_000 = 1_000 micros reservation.
    let body = priced("reg-ovr-1000", "svc-ovr-1000", 5_000_000, 0);
    assert_eq!(smoke_cost_micros(5_000_000, 0), 1_000);
    let sends = Arc::new(AtomicUsize::new(0));
    let transport = StubSmokeTransport {
        prepare_err: false,
        sends: sends.clone(),
        handler: Arc::new(|spec| {
            SmokeOutcome::Passed(UsageCharge {
                amount_micros: 1_208,
                currency: "USD".into(),
                pricing_version: spec.pricing_version.clone(),
                provider_request_id: "prov-ovr-1208".into(),
                usage_record_id: "usage-ovr-1208".into(),
                output_digest: Some(hash(b"ok")),
            })
        }),
    };

    conflict(
        run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
        "smoke_failed",
    );
    assert_eq!(sends.load(Ordering::SeqCst), 1);

    let scope = smoke_billing_scope(NS, "admin-1", "svc-ovr-1000", "reg-ovr-1000").unwrap();
    let sub_root = store
        .root_budget(&admin(NS), &scope)
        .await
        .unwrap()
        .unwrap();
    assert!(sub_root.stopped);
    assert_eq!(sub_root.total_limit_micros, 1_000);
    assert_eq!(sub_root.spent_micros, 1_208);
    assert_eq!(sub_root.reserved_micros, 0);
    assert_eq!(sub_root.stop_reason.as_deref(), Some("cost_overrun"));
    assert_eq!(parent_total(&store).await, PARENT_TOTAL - 1_000);

    let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
    let call = store
        .budget_call(&admin(NS), &scope, &call_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call.state, BudgetCallState::Finalized);
    assert_eq!(call.actual_cost_micros, Some(1_208));
    assert_eq!(call.terminal_reason.as_deref(), Some("cost_overrun"));
    assert!(call.execution_closed);

    let mut session = store.session().await.unwrap();
    session
        .check_service_admissible(&admin(NS), "svc-ovr-1000")
        .await
        .unwrap();
    session.commit().await.unwrap();
}

/// T5 (Ruling 17): both a reservation refusal and a dispatch refusal inside
/// TX 1b abort the unsent smoke sub-root (`smoke_complete`), emit zero sends,
/// and return `smoke_failed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserve_refusal_and_dispatch_refusal_stop_sub_root_with_zero_sends() {
    use evo_storage::budget::parse_root_budget_amend;

    // 5a. Reservation refused (sub-root per_call_cap tightened below total_limit before TX 1b).
    {
        let (_dir, store) = funded().await;
        let body = priced("reg-res-ref", "svc-res-ref", 1_000_000, 0);
        let scope = smoke_billing_scope(NS, "admin-1", "svc-res-ref", "reg-res-ref").unwrap();
        let scope_for_hook = scope.clone();
        let store_for_hook = store.clone();
        let sends = Arc::new(AtomicUsize::new(0));
        let transport = HookedPrepareTransport {
            on_prepare: Arc::new(move |_| {
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(async {
                        let req = parse_root_budget_amend(&json!({
                            "request_key": "shrink-sub-cap",
                            "billing_scope": scope_for_hook,
                            "new_per_call_cap_micros": 1,
                            "reason": "force-reserve-refusal",
                        }))
                        .unwrap();
                        let mut session = store_for_hook.session().await.unwrap();
                        session
                            .amend_root_budget(&admin(NS), &req, 5)
                            .await
                            .unwrap();
                        session.commit().await.unwrap();
                    })
                });
                Ok(())
            }),
            sends: sends.clone(),
            handler: Arc::new(|_| panic!("must not send on reservation refusal")),
        };

        conflict(
            run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
            "smoke_failed",
        );
        assert_eq!(sends.load(Ordering::SeqCst), 0);
        let sub_root = store
            .root_budget(&admin(NS), &scope)
            .await
            .unwrap()
            .unwrap();
        assert!(sub_root.stopped);
        assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
        assert_eq!((sub_root.spent_micros, sub_root.reserved_micros), (0, 0));
    }

    // 5b. Dispatch refused (reserve succeeds, then dispatch group is marked stopped
    // inside TX 1b so begin_budget_dispatch_typed returns GroupStopped; TX 1b rolls
    // back and abort_unsent_smoke stops the sub-root with smoke_complete).
    {
        let (dir, store) = funded().await;
        let body = priced("reg-disp-ref", "svc-disp-ref", 1_000_000, 0);
        let scope = smoke_billing_scope(NS, "admin-1", "svc-disp-ref", "reg-disp-ref").unwrap();
        sqlx::query(
            "CREATE TRIGGER stop_smoke_group_after_reserve AFTER INSERT ON root_budget_calls
             BEGIN
               UPDATE root_budget_dispatch_groups
               SET stopped = 1,
                   stop_reason = 'injected_dispatch_refusal',
                   stop_committed_at = 5
               WHERE billing_scope = NEW.billing_scope
                 AND dispatch_group_id = NEW.dispatch_group_id;
             END",
        )
        .execute(&sql(&dir).await)
        .await
        .unwrap();
        let sends = Arc::new(AtomicUsize::new(0));
        let transport = StubSmokeTransport {
            prepare_err: false,
            sends: sends.clone(),
            handler: Arc::new(|_| panic!("must not send on dispatch refusal")),
        };

        conflict(
            run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
            "smoke_failed",
        );
        assert_eq!(sends.load(Ordering::SeqCst), 0);
        let sub_root = store
            .root_budget(&admin(NS), &scope)
            .await
            .unwrap()
            .unwrap();
        assert!(sub_root.stopped);
        assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
        assert_eq!((sub_root.spent_micros, sub_root.reserved_micros), (0, 0));
    }
}

/// T6 (Ruling 17): the minimum valid `timeout_ms` (1,000 ms = 1 s) still enforces
/// the 60-second minimum lease floor on the smoke budget reservation
/// (`lease_until - now >= 60`).
#[tokio::test]
async fn smoke_reservation_enforces_sixty_second_minimum_lease_floor() {
    let (dir, store) = funded().await;
    let mut body = priced("reg-lease-1s", "svc-lease-1s", 1_000_000, 0);
    body["timeout_ms"] = json!(1_000);
    let transport = StubSmokeTransport {
        prepare_err: false,
        sends: Arc::new(AtomicUsize::new(0)),
        handler: Arc::new(|spec| {
            SmokeOutcome::Passed(UsageCharge {
                amount_micros: 10,
                currency: "USD".into(),
                pricing_version: spec.pricing_version.clone(),
                provider_request_id: "prov-lease-1s".into(),
                usage_record_id: "usage-lease-1s".into(),
                output_digest: Some(hash(b"ok")),
            })
        }),
    };
    run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport)
        .await
        .unwrap();

    let scope = smoke_billing_scope(NS, "admin-1", "svc-lease-1s", "reg-lease-1s").unwrap();
    let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
    let call = store
        .budget_call(&admin(NS), &scope, &call_id)
        .await
        .unwrap()
        .unwrap();
    let reserved_at: i64 = sqlx::query_scalar(
        "SELECT event_at FROM root_budget_events WHERE billing_scope = ? AND call_id = ? AND event_kind = 'reserved'",
    )
    .bind(&scope)
    .bind(&call_id)
    .fetch_one(&sql(&dir).await)
    .await
    .unwrap();
    assert!(
        call.lease_until - reserved_at >= 60,
        "expected lease_until ({}) - reserved_at ({}) >= 60",
        call.lease_until,
        reserved_at
    );
}

/// T7 (Ruling 17): `BoundedChatSmokeTransport::prepare` rejects an unparseable
/// endpoint URL and a credential containing invalid HTTP header bytes; through
/// `run_remote_smoke_registration`, both abort with zero sends and a stopped sub-root.
#[tokio::test]
async fn prepare_rejects_unparseable_endpoint_and_invalid_credential_header_with_zero_sends() {
    // 7a. Unparseable endpoint URL: direct prepare error + full flow zero sends & sub-root stopped.
    {
        let (_dir, store) = funded().await;
        let body = priced("reg-bad-url", "svc-bad-url", 1_000_000, 0);
        let mut bad_spec = smoke_request_spec(NS, &accepted(&body)).unwrap();
        bad_spec.endpoint = "http://[::1".into();
        let inner = BoundedChatSmokeTransport::with_credential_lookup(|key| {
            (key == "EXAMPLE_API_KEY").then(|| "valid-token".into())
        });
        assert!(matches!(inner.prepare(&bad_spec), Err(Error::Forbidden)));

        let sends = Arc::new(AtomicUsize::new(0));
        let transport = RewriteEndpointSmokeTransport {
            endpoint: "http://[::1".into(),
            inner,
            sends: sends.clone(),
        };
        conflict(
            run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
            "smoke_failed",
        );
        assert_eq!(sends.load(Ordering::SeqCst), 0);
        let scope = smoke_billing_scope(NS, "admin-1", "svc-bad-url", "reg-bad-url").unwrap();
        let sub_root = store
            .root_budget(&admin(NS), &scope)
            .await
            .unwrap()
            .unwrap();
        assert!(sub_root.stopped);
        assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
        let mut session = store.session().await.unwrap();
        session
            .check_service_admissible(&admin(NS), "svc-bad-url")
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    // 7b. Invalid HTTP header byte in credential: direct prepare error + full flow zero sends & sub-root stopped.
    for (tag, bad_cred) in [("crlf", "tok\r\nInjected: 1"), ("del", "tok\x7fbad")] {
        let (_dir, store) = funded().await;
        let req_key = format!("reg-bad-hdr-{tag}");
        let svc_id = format!("svc-bad-hdr-{tag}");
        let body = priced(&req_key, &svc_id, 1_000_000, 0);
        let spec = smoke_request_spec(NS, &accepted(&body)).unwrap();
        let cred = bad_cred.to_owned();
        let transport =
            BoundedChatSmokeTransport::with_credential_lookup(move |_| Some(cred.clone()));
        assert!(
            matches!(transport.prepare(&spec), Err(Error::Forbidden)),
            "{tag}"
        );

        conflict(
            run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
            "smoke_failed",
        );
        let scope = smoke_billing_scope(NS, "admin-1", &svc_id, &req_key).unwrap();
        let sub_root = store
            .root_budget(&admin(NS), &scope)
            .await
            .unwrap()
            .unwrap();
        assert!(sub_root.stopped, "{tag}");
        assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
        let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
        assert!(
            store
                .budget_call(&admin(NS), &scope, &call_id)
                .await
                .unwrap()
                .is_none(),
            "{tag}: prepare refusal must not reserve any call"
        );
        let mut session = store.session().await.unwrap();
        session
            .check_service_admissible(&admin(NS), &svc_id)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
}

/// Empty/null/missing content combined with missing, non-integer, or negative
/// usage tokens must always settle as `SmokeOutcome::Uncertain` (never defaulting
/// missing tokens to 0).
#[tokio::test]
async fn empty_output_with_missing_non_integer_or_negative_usage_is_uncertain() {
    let usage_cases: [(&str, Value); 8] = [
        ("missing-prompt", json!({"completion_tokens": 5})),
        ("missing-completion", json!({"prompt_tokens": 10})),
        ("missing-both", json!({})),
        (
            "float-prompt",
            json!({"prompt_tokens": 1.5, "completion_tokens": 5}),
        ),
        (
            "float-completion",
            json!({"prompt_tokens": 10, "completion_tokens": 2.5}),
        ),
        (
            "string-prompt",
            json!({"prompt_tokens": "10", "completion_tokens": 5}),
        ),
        (
            "negative-prompt",
            json!({"prompt_tokens": -1, "completion_tokens": 5}),
        ),
        (
            "negative-completion",
            json!({"prompt_tokens": 10, "completion_tokens": -1}),
        ),
    ];
    let message_cases: [(&str, Value); 3] = [
        ("empty", json!({"content": ""})),
        ("null", json!({"content": Value::Null})),
        ("missing", json!({})),
    ];
    let transport = BoundedChatSmokeTransport::with_credential_lookup(|key| {
        (key == "EXAMPLE_API_KEY").then(|| "smoke-secret".into())
    });
    for (m_tag, msg) in &message_cases {
        for (u_tag, usage) in &usage_cases {
            let body = priced(
                &format!("req-{m_tag}-{u_tag}"),
                "svc-bad-usage",
                1_000_000,
                2_000_000,
            );
            let mut spec = smoke_request_spec(NS, &accepted(&body)).unwrap();
            let resp_json = json!({
                "id": format!("chatcmpl-{m_tag}-{u_tag}"),
                "model": "example-model",
                "choices": [{"message": msg, "finish_reason": "stop"}],
                "usage": usage,
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                resp_json.len()
            );
            let (endpoint, _) = one_shot_http(http);
            spec.endpoint = endpoint;
            assert_eq!(
                transport.send(&spec).await,
                SmokeOutcome::Uncertain,
                "{m_tag}/{u_tag}: empty output with invalid usage must be Uncertain"
            );
        }
    }
}

/// With `allow_empty_output = true`, non-empty content still undergoes length
/// (<= 256 KiB) and NUL validation (without rejecting whitespace-only text),
/// non-string content is still rejected, non-empty valid content is preserved
/// (not cleared), and `null`, missing, and `""` all yield the exact digest of
/// the empty string.
#[tokio::test]
async fn allow_empty_true_validates_non_empty_content_preserves_output_and_unifies_empty_digests() {
    let transport = BoundedChatSmokeTransport::with_credential_lookup(|key| {
        (key == "EXAMPLE_API_KEY").then(|| "smoke-secret".into())
    });
    let oversized = "x".repeat(256 * 1024 + 1);
    for (tag, bad_content) in [
        ("nul-mid", json!("ok\0bad")),
        ("nul-whitespace", json!(" \0\n")),
        ("nul-only", json!("\0")),
        ("over-256kib", json!(oversized)),
        ("number", json!(123)),
        ("array", json!(["a"])),
        ("object", json!({"k": "v"})),
        ("bool", json!(true)),
    ] {
        let body = priced(
            &format!("req-bad-text-{tag}"),
            "svc-bad-text",
            1_000_000,
            2_000_000,
        );
        let mut spec = smoke_request_spec(NS, &accepted(&body)).unwrap();
        let resp_json = json!({
            "id": format!("chatcmpl-bad-text-{tag}"),
            "model": "example-model",
            "choices": [{"message": {"content": bad_content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        })
        .to_string();
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
            resp_json.len()
        );
        let (endpoint, _) = one_shot_http(http);
        spec.endpoint = endpoint;
        assert_eq!(
            transport.send(&spec).await,
            SmokeOutcome::Uncertain,
            "{tag}: invalid content must remain Uncertain under allow_empty_output = true"
        );
    }

    // Valid non-empty content (including whitespace-only and exact 256 KiB
    // boundary) must pass and be preserved (never cleared to empty string).
    let exact_limit = "x".repeat(256 * 1024);
    for (tag, content) in [
        ("pong", "pong"),
        ("whitespace", " \n"),
        ("exact-256kib", exact_limit.as_str()),
    ] {
        let body = priced(&format!("req-keep-{tag}"), "svc-keep", 1_000_000, 2_000_000);
        let mut spec = smoke_request_spec(NS, &accepted(&body)).unwrap();
        let resp_json = json!({
            "id": format!("chatcmpl-keep-{tag}"),
            "model": "example-model",
            "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        })
        .to_string();
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
            resp_json.len()
        );
        let (endpoint, _) = one_shot_http(http);
        spec.endpoint = endpoint;
        let SmokeOutcome::Passed(charge) = transport.send(&spec).await else {
            panic!("{tag}: valid smoke response must pass");
        };
        assert_eq!(
            charge.output_digest.as_deref(),
            Some(hash(content.as_bytes()).as_str()),
            "{tag}: output digest must preserve exact returned content"
        );
        assert_ne!(
            charge.output_digest.as_deref(),
            Some(hash(b"").as_str()),
            "{tag}: non-empty content must not be cleared to empty string"
        );
    }

    // null, missing, and "" must all produce identical output_digest == hash(b"").
    let expected_empty_digest = hash(b"");
    let mut observed_digests = Vec::new();
    for (tag, msg) in [
        ("empty", json!({"content": ""})),
        ("null", json!({"content": Value::Null})),
        ("missing", json!({})),
    ] {
        let body = priced(
            &format!("req-digest-{tag}"),
            "svc-digest",
            1_000_000,
            2_000_000,
        );
        let mut spec = smoke_request_spec(NS, &accepted(&body)).unwrap();
        let resp_json = json!({
            "id": format!("chatcmpl-digest-{tag}"),
            "model": "example-model",
            "choices": [{"message": msg, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5},
        })
        .to_string();
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
            resp_json.len()
        );
        let (endpoint, _) = one_shot_http(http);
        spec.endpoint = endpoint;
        let SmokeOutcome::Passed(charge) = transport.send(&spec).await else {
            panic!("{tag}: empty smoke response must pass");
        };
        assert_eq!(
            charge.output_digest.as_deref(),
            Some(expected_empty_digest.as_str()),
            "{tag}: output_digest must equal hash(b\"\")"
        );
        observed_digests.push(charge.output_digest.unwrap());
    }
    assert_eq!(observed_digests[0], observed_digests[1]);
    assert_eq!(observed_digests[1], observed_digests[2]);
}

/// Missing, null, empty, or malformed response `id` must settle as
/// `SmokeOutcome::Uncertain` for both empty and non-empty outputs.
#[tokio::test]
async fn missing_or_invalid_response_id_is_uncertain() {
    let transport = BoundedChatSmokeTransport::with_credential_lookup(|key| {
        (key == "EXAMPLE_API_KEY").then(|| "smoke-secret".into())
    });
    let id_cases: [(&str, Option<Value>); 5] = [
        ("omitted", None),
        ("null", Some(Value::Null)),
        ("empty", Some(json!(""))),
        ("spaces", Some(json!("chatcmpl bad id"))),
        ("newline", Some(json!("chatcmpl\nbad"))),
    ];
    for (c_tag, content) in [("empty", ""), ("non-empty", "pong")] {
        for (id_tag, id_val) in &id_cases {
            let body = priced(
                &format!("req-id-{c_tag}-{id_tag}"),
                "svc-bad-id",
                1_000_000,
                2_000_000,
            );
            let mut spec = smoke_request_spec(NS, &accepted(&body)).unwrap();
            let mut payload = json!({
                "model": "example-model",
                "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            });
            if let Some(val) = id_val {
                payload["id"] = val.clone();
            }
            let resp_json = payload.to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                resp_json.len()
            );
            let (endpoint, _) = one_shot_http(http);
            spec.endpoint = endpoint;
            assert_eq!(
                transport.send(&spec).await,
                SmokeOutcome::Uncertain,
                "{c_tag}/{id_tag}: missing or invalid response id must be Uncertain"
            );
        }
    }
}

/// Smoke responses reporting `prompt_tokens == 0` (whether `0/0` with empty
/// output or `0/5` with empty/non-empty output) must settle as `smoke_uncertain`,
/// write no registration row, and keep the smoke budget reservation held
/// (plan2:H2-09).
#[tokio::test]
async fn zero_input_tokens_is_uncertain_holds_reservation_and_does_not_register() {
    let cases: [(&str, Value, u64); 5] = [
        ("zero-zero-empty", json!({"content": ""}), 0),
        ("zero-zero-null", json!({"content": Value::Null}), 0),
        ("zero-zero-missing", json!({}), 0),
        ("zero-five-empty", json!({"content": ""}), 5),
        ("zero-five-pong", json!({"content": "pong"}), 5),
    ];
    for (tag, message_val, completion_tokens) in cases {
        let (_dir, store) = funded().await;
        let req_key = format!("reg-zero-in-{tag}");
        let svc_id = format!("svc-zero-in-{tag}");
        let body = priced(&req_key, &svc_id, 1_000_000, 2_000_000);
        let resp_json = json!({
            "id": format!("chatcmpl-zero-in-{tag}"),
            "model": "example-model",
            "choices": [{"message": message_val, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 0, "completion_tokens": completion_tokens},
        })
        .to_string();
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
            resp_json.len()
        );
        let (endpoint, seen) = one_shot_http(http_resp);
        let sends = Arc::new(AtomicUsize::new(0));
        let transport = RewriteEndpointSmokeTransport {
            endpoint,
            inner: BoundedChatSmokeTransport::with_credential_lookup(|key| {
                (key == "EXAMPLE_API_KEY").then(|| "smoke-secret".into())
            }),
            sends: sends.clone(),
        };

        conflict(
            run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
            "smoke_uncertain",
        );
        assert_eq!(sends.load(Ordering::SeqCst), 1, "{tag}");
        assert_eq!(seen.lock().unwrap().len(), 1, "{tag}");

        let scope = smoke_billing_scope(NS, "admin-1", &svc_id, &req_key).unwrap();
        let sub_root = store
            .root_budget(&admin(NS), &scope)
            .await
            .unwrap()
            .unwrap();
        let expected_reserve = i64::try_from(smoke_cost_micros(1_000_000, 2_000_000)).unwrap();
        assert!(sub_root.stopped, "{tag}");
        assert_eq!(sub_root.spent_micros, 0, "{tag}");
        assert_eq!(
            sub_root.reserved_micros, expected_reserve,
            "{tag}: uncertain smoke must hold the reservation"
        );
        assert_eq!(
            parent_total(&store).await,
            PARENT_TOTAL - expected_reserve,
            "{tag}"
        );

        let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
        let call = store
            .budget_call(&admin(NS), &scope, &call_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call.state, BudgetCallState::Uncertain, "{tag}");
        assert_eq!(call.actual_cost_micros, None, "{tag}");
        assert!(call.execution_closed, "{tag}");

        let mut session = store.session().await.unwrap();
        session
            .check_service_admissible(&admin(NS), &svc_id)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
}

/// Smoke responses with positive `prompt_tokens` pass and register revision 1
/// when `completion_tokens == 0` with `""`, when `content` is whitespace-only
/// (`" \n"` with `10/1`), or when refusal, `content_filter`, or tool calls
/// return `content: null` or omit `content` (plan2:H2-09).
#[tokio::test]
async fn zero_output_tokens_whitespace_content_and_null_outcomes_pass_smoke_and_register() {
    let cases: [(&str, Value, &str, u64, i64); 6] = [
        ("in10-out0-empty", json!({"content": ""}), "stop", 0, 10),
        ("in10-out1-ws", json!({"content": " \n"}), "stop", 1, 12),
        (
            "refusal-null",
            json!({"role": "assistant", "content": Value::Null, "refusal": "cannot comply"}),
            "stop",
            1,
            12,
        ),
        (
            "content-filter-null",
            json!({"role": "assistant", "content": Value::Null}),
            "content_filter",
            0,
            10,
        ),
        (
            "tool-calls-null",
            json!({
                "role": "assistant",
                "content": Value::Null,
                "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "ping", "arguments": "{}"}}]
            }),
            "tool_calls",
            3,
            16,
        ),
        (
            "tool-calls-missing",
            json!({
                "role": "assistant",
                "tool_calls": [{"id": "call_2", "type": "function", "function": {"name": "ping", "arguments": "{}"}}]
            }),
            "tool_calls",
            3,
            16,
        ),
    ];
    for (tag, message_val, finish_reason, completion_tokens, expected_cost) in cases {
        let (_dir, store) = funded().await;
        let req_key = format!("reg-pass-{tag}");
        let svc_id = format!("svc-pass-{tag}");
        let body = priced(&req_key, &svc_id, 1_000_000, 2_000_000);
        let resp_json = json!({
            "id": format!("chatcmpl-pass-{tag}"),
            "model": "example-model",
            "choices": [{"message": message_val, "finish_reason": finish_reason}],
            "usage": {"prompt_tokens": 10, "completion_tokens": completion_tokens},
        })
        .to_string();
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
            resp_json.len()
        );
        let (endpoint, seen) = one_shot_http(http_resp);
        let sends = Arc::new(AtomicUsize::new(0));
        let transport = RewriteEndpointSmokeTransport {
            endpoint,
            inner: BoundedChatSmokeTransport::with_credential_lookup(|key| {
                (key == "EXAMPLE_API_KEY").then(|| "smoke-secret".into())
            }),
            sends: sends.clone(),
        };

        run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport)
            .await
            .unwrap();
        assert_eq!(sends.load(Ordering::SeqCst), 1, "{tag}");
        assert_eq!(seen.lock().unwrap().len(), 1, "{tag}");

        let scope = smoke_billing_scope(NS, "admin-1", &svc_id, &req_key).unwrap();
        let sub_root = store
            .root_budget(&admin(NS), &scope)
            .await
            .unwrap()
            .unwrap();
        assert!(sub_root.stopped, "{tag}");
        assert_eq!(sub_root.stop_reason.as_deref(), Some("smoke_complete"));
        assert_eq!(sub_root.reserved_micros, 0, "{tag}");
        assert_eq!(sub_root.spent_micros, expected_cost, "{tag}");

        let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
        let call = store
            .budget_call(&admin(NS), &scope, &call_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call.state, BudgetCallState::Finalized, "{tag}");
        assert_eq!(call.actual_cost_micros, Some(expected_cost), "{tag}");
        assert!(call.execution_closed, "{tag}");

        let mut session = store.session().await.unwrap();
        conflict(
            session.check_service_admissible(&admin(NS), &svc_id).await,
            "service_already_registered",
        );
        session.commit().await.unwrap();
        let stored = bind(&store, &svc_id, &transport_code_digest())
            .await
            .unwrap();
        verify_stored_registration(NS, &stored).unwrap();
    }
}

/// Smoke responses whose `content` contains a NUL byte settle as
/// `smoke_uncertain`, hold the smoke reservation, and write no registration
/// row (plan2:H2-09).
#[tokio::test]
async fn nul_content_in_smoke_is_uncertain_holds_reservation_and_does_not_register() {
    for (tag, bad_content) in [("mid", "ok\0bad"), ("ws", " \0\n")] {
        let (_dir, store) = funded().await;
        let req_key = format!("reg-nul-{tag}");
        let svc_id = format!("svc-nul-{tag}");
        let body = priced(&req_key, &svc_id, 1_000_000, 2_000_000);
        let resp_json = json!({
            "id": format!("chatcmpl-nul-{tag}"),
            "model": "example-model",
            "choices": [{"message": {"content": bad_content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 1},
        })
        .to_string();
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
            resp_json.len()
        );
        let (endpoint, _) = one_shot_http(http_resp);
        let sends = Arc::new(AtomicUsize::new(0));
        let transport = RewriteEndpointSmokeTransport {
            endpoint,
            inner: BoundedChatSmokeTransport::with_credential_lookup(|key| {
                (key == "EXAMPLE_API_KEY").then(|| "smoke-secret".into())
            }),
            sends: sends.clone(),
        };

        conflict(
            run_remote_smoke_registration(&store, &admin(NS), &accepted(&body), &transport).await,
            "smoke_uncertain",
        );
        assert_eq!(sends.load(Ordering::SeqCst), 1, "{tag}");

        let scope = smoke_billing_scope(NS, "admin-1", &svc_id, &req_key).unwrap();
        let sub_root = store
            .root_budget(&admin(NS), &scope)
            .await
            .unwrap()
            .unwrap();
        let expected_reserve = i64::try_from(smoke_cost_micros(1_000_000, 2_000_000)).unwrap();
        assert!(sub_root.stopped, "{tag}");
        assert_eq!(sub_root.spent_micros, 0, "{tag}");
        assert_eq!(sub_root.reserved_micros, expected_reserve, "{tag}");

        let call_id = format!("smoke-call-{}", &hash(scope.as_bytes())[..32]);
        let call = store
            .budget_call(&admin(NS), &scope, &call_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(call.state, BudgetCallState::Uncertain, "{tag}");
        assert_eq!(call.actual_cost_micros, None, "{tag}");
        assert!(call.execution_closed, "{tag}");

        let mut session = store.session().await.unwrap();
        session
            .check_service_admissible(&admin(NS), &svc_id)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
}

/// Non-loopback service registration rejects any `credential_environment_key`
/// starting with `RSIA_` so registered services cannot reference process
/// authentication secrets, while non-`RSIA_` uppercase keys remain accepted
/// (plan2:AM-38, plan2:RV-135).
#[test]
fn non_loopback_credential_environment_key_rejects_rsia_prefix_and_accepts_external_keys() {
    for reserved in [
        "RSIA_HOST_TOKEN",
        "RSIA_ADMIN_TOKEN",
        "RSIA_EVALUATOR_TOKEN",
        "RSIA_HTTP_TOKEN",
        "RSIA_ADMIN_TOKEN_SHA256",
        "RSIA_AGENT_IDENTITIES_FILE",
        "RSIA_CUSTOM_SECRET",
    ] {
        refused(
            &with(remote(), "credential_environment_key", json!(reserved)),
            "invalid_input",
        );
    }
    accepted(&with(
        remote(),
        "credential_environment_key",
        json!("EXAMPLE_API_KEY"),
    ));
}

/// Extracts every environment variable name read inside
/// `ServeAuthEnv::from_process_env` in `crates/evo-http/src/identities.rs` and
/// asserts that every single one starts with `RSIA_` (and is rejected as a
/// non-loopback `credential_environment_key`). If a new server secret variable
/// is added without the `RSIA_` prefix or via indirect lookup, this guard fails
/// (plan2:AM-22, plan2:AM-38, plan2:RV-135).
#[test]
fn server_auth_env_vars_in_from_process_env_all_share_rsia_prefix() {
    let identities_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../evo-http/src/identities.rs");
    let source = std::fs::read_to_string(&identities_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", identities_path.display()));
    let fn_start = source
        .find("pub fn from_process_env()")
        .expect("ServeAuthEnv::from_process_env not found in identities.rs");
    let rest = &source[fn_start..];
    let body_open = rest
        .find('{')
        .expect("opening brace for from_process_env not found");
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    let mut body_end = None;
    for (idx, ch) in rest[body_open..].char_indices() {
        if in_string {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    body_end = Some(body_open + idx + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    let body = &rest[body_open..body_end.expect("closing brace for from_process_env not found")];

    // Strip line comments before counting env reads and extracting literals.
    let code_only: String = body
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");

    let env_calls = code_only.matches("var_os(").count() + code_only.matches("var(").count();
    assert!(
        env_calls > 0,
        "expected at least one env var read in from_process_env"
    );

    let mut env_names = Vec::new();
    let mut chars = code_only.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            let mut literal = String::new();
            for inner in chars.by_ref() {
                if inner == '"' {
                    break;
                }
                literal.push(inner);
            }
            env_names.push(literal);
        }
    }
    assert_eq!(
        env_names.len(),
        env_calls,
        "every env var lookup in from_process_env must pass a string literal: {env_names:?}"
    );
    for required in [
        "RSIA_HOST_TOKEN",
        "RSIA_ADMIN_TOKEN",
        "RSIA_EVALUATOR_TOKEN",
    ] {
        assert!(
            env_names.iter().any(|name| name == required),
            "expected {required} in from_process_env: {env_names:?}"
        );
    }
    for name in &env_names {
        assert!(
            name.starts_with("RSIA_"),
            "server auth env var {name:?} in from_process_env lacks RSIA_ prefix"
        );
        refused(
            &with(remote(), "credential_environment_key", json!(name)),
            "invalid_input",
        );
    }
}
