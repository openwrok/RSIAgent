//! `service.register`: field rules, derived digests, loopback registration and
//! retirement, and the pure smoke-test figures (plan2:AM-38, plan2:RV-130,
//! plan2:RV-131, plan2:RV-133, plan2:RV-134, plan2:RV-135; acceptance
//! plan2:H2-02, plan2:H2-09).
use evo_core::routing::RoutingStage;
use evo_core::{Context, Error, Result, Role, hash};
use evo_engine::service_registration::{
    ServiceRegisterRequest, apply_loopback_request, check_smoke_budget,
    parse_service_register_request, registration_record, smoke_billing_scope, smoke_cost_micros,
    transport_code_digest, verify_stored_registration,
};
use evo_storage::Store;
use evo_storage::routing::{ServiceRegistration, parse_routing_bind_request};
use serde_json::{Value, json};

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
