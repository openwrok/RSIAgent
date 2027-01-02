//! One registered service against loopback fixtures: no external provider and
//! no paid dispatch.
use evo_core::evidence::Purpose;
use evo_core::model_protocol::{ModelProtocolId, routed_sampling_digest_v1};
use evo_core::optimization::{
    ModelInputPart, ModelInputRole, ModelRequest, ModelRequestContext, ModelStage,
};
use evo_core::routing::SamplingProfile;
use evo_core::skill_edit::EvidenceRef;
use evo_core::{Context, Error, Role, hash};
use evo_engine::broker::{BrokerConfig, ModelTransport, PersistentModelBroker};
use evo_engine::model::{FormalTaskRequest, ModelExecutionProvenance, ModelPort, ModelResponse};
use evo_engine::routed_transport::RoutedServiceTransport;
use evo_engine::service_registration::{
    BoundedChatSmokeTransport, ServiceRegisterRequest, SmokeOutcome, SmokeRequestSpec,
    SmokeTransport, parse_service_register_request, registration_record, smoke_request_spec,
    transport_code_digest,
};
use evo_engine::streaming_evaluator::{BrokerTaskView, ExecutionSide};
use evo_storage::Store;
use evo_storage::budget::{BudgetCallState, RootBudgetAuthorization};
use evo_storage::routing::{ServiceRegistration, model_identity_digest};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

const PRICING: &str = "price-set-v1";
const CAP: i64 = 1_000;

#[derive(Clone)]
enum Reply {
    Json(String),
    Status(u16, String),
    Raw(String),
    /// Reads the request, then closes without answering.
    Disconnect,
}

/// A loopback endpoint that records every request it receives.
struct Fixture {
    endpoint: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Fixture {
    fn new(reply: Reply) -> Self {
        Self::new_on("127.0.0.1:0", reply).unwrap()
    }

    fn new_on(bind_addr: &str, reply: Reply) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut bytes = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    let n = stream.read(&mut buffer).unwrap_or(0);
                    bytes.extend_from_slice(&buffer[..n]);
                    let text = String::from_utf8_lossy(&bytes);
                    let complete = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        let length = head
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        body.len() >= length
                    });
                    if n == 0 || complete {
                        break;
                    }
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&bytes).into_owned());
                let (status, headers, body) = match &reply {
                    Reply::Json(body) => (200, String::new(), body.clone()),
                    Reply::Status(status, headers) => (*status, headers.clone(), String::new()),
                    Reply::Raw(raw) => {
                        let _ = stream.write_all(raw.as_bytes());
                        continue;
                    }
                    Reply::Disconnect => continue,
                };
                // The client may stop reading early, as for an oversized body.
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Ok(Self { endpoint, requests })
    }

    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

fn answer(model: &str, finish_reason: &str) -> String {
    json!({
        "id": "chatcmpl-1",
        "model": model,
        "choices": [{"message": {"content": "fixture output"}, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 5},
    })
    .to_string()
}

fn registration_of(endpoint: &str, key: Option<&str>, code: &str) -> ServiceRegistration {
    registration_with(
        endpoint,
        key,
        code,
        "fixture-model",
        &["temperature_zero_v1", "vendor_default_v1"],
    )
}

fn registration_with(
    endpoint: &str,
    key: Option<&str>,
    code: &str,
    model: &str,
    sampling_support: &[&str],
) -> ServiceRegistration {
    let mut payload = json!({
        "request_key": "register-1",
        "service_id": "service-a",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": endpoint,
        "model": model,
        "credential_kind": if key.is_some() { "console_api_key" } else { "local_loopback" },
        "credential_environment_key": key,
        "credential_principal": "fixture-account",
        "max_output_tokens": 64,
        "timeout_ms": 5_000,
        "price": {"currency": "USD", "input_micros_per_mtok": 1_500_000,
                  "output_micros_per_mtok": 2_000_000},
        "sampling_support": sampling_support,
        "declared_default_effort": null,
    });
    if key.is_some() {
        payload["parent_billing_scope"] = json!("parent-1");
    }
    let ServiceRegisterRequest::Register(description) =
        parse_service_register_request(&payload).unwrap()
    else {
        panic!("registration expected")
    };
    let record = registration_record("ns-a", &description, code).unwrap();
    ServiceRegistration {
        registration_json: record.registration_json,
        registration_digest: record.registration_digest,
        model_digest: record.model_digest,
        retired: false,
    }
}

/// The same row naming `model`, with both digests recomputed.
fn with_stored_model(mut registration: ServiceRegistration, model: &str) -> ServiceRegistration {
    let mut body: Value = serde_json::from_str(&registration.registration_json).unwrap();
    body["model"] = json!(model);
    registration.model_digest = model_identity_digest("ns-a", &body).unwrap();
    body["model_digest"] = json!(registration.model_digest);
    registration.registration_json = body.to_string();
    registration.registration_digest = hash(registration.registration_json.as_bytes());
    registration
}

fn registration(endpoint: &str) -> ServiceRegistration {
    registration_of(endpoint, None, &transport_code_digest())
}

fn transport(registration: &ServiceRegistration) -> evo_core::Result<RoutedServiceTransport> {
    transport_for(registration, SamplingProfile::TemperatureZeroV1)
}

fn transport_for(
    registration: &ServiceRegistration,
    sampling: SamplingProfile,
) -> evo_core::Result<RoutedServiceTransport> {
    RoutedServiceTransport::new("ns-a", registration, sampling, PRICING)
}

fn sampling_digest(sampling: SamplingProfile) -> String {
    routed_sampling_digest_v1(ModelProtocolId::ChatCompletionsNonstreamV1, sampling).unwrap()
}

fn request(model_digest: &str) -> ModelRequest {
    request_with(model_digest, SamplingProfile::TemperatureZeroV1)
}

fn request_with(model_digest: &str, sampling: SamplingProfile) -> ModelRequest {
    ModelRequest::build(
        ModelRequestContext {
            request_id: "request-1".into(),
            namespace: "ns-a".into(),
            purpose: Purpose::Development,
            stage: ModelStage::ReflectFailure,
            episode_id: "episode-1".into(),
            step: 1,
            attempt: 1,
            parent_skill_digest: hash(b"parent"),
            bundle_digest: hash(b"bundle"),
            source_closure: vec![EvidenceRef {
                id: "evidence-1".into(),
                digest: hash(b"evidence"),
            }],
            model_digest: model_digest.into(),
            tools_digest: hash(b"tools"),
            rules_digest: hash(b"rules"),
            sampling_digest: sampling_digest(sampling),
            revoke_watermark: 0,
            max_suggestions: 4,
        },
        vec![ModelInputPart {
            role: ModelInputRole::User,
            label: "task".into(),
            content: "analyze the development evidence".into(),
        }],
    )
    .unwrap()
}

fn formal_request() -> FormalTaskRequest {
    FormalTaskRequest {
        task: BrokerTaskView {
            ticket_id: "ticket".into(),
            target_id: "target".into(),
            side: ExecutionSide::Candidate,
            input_artifact_id: "input".into(),
            input_digest: hash(b"input"),
            bundle_digest: hash(b"bundle"),
            environment_digest: hash(b"environment"),
            request_digest: hash(b"request"),
        },
        candidate_id: "candidate".into(),
        profile_registration_id: "profile".into(),
        compiler_binding_digest: hash(b"binding"),
        model_digest: hash(b"model"),
        mandatory_context: "mandatory".into(),
        projection: evo_core::contract::RunProjection {
            bundle_digest: hash(b"bundle"),
            instructions: vec![],
            tools: vec![],
        },
        task_input_utf8: "input".into(),
    }
}

/// The broker sends only for a service registered and active in the store, and
/// reads nothing else of the row.
async fn register(store: &Store, admin: &Context) {
    let row = registration("http://127.0.0.1:9/v1/chat/completions");
    let mut session = store.session().await.unwrap();
    session
        .insert_service_registration(
            admin,
            "service-a",
            &row.registration_json,
            &row.registration_digest,
            "register-1",
            &hash(b"register-1"),
            1,
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn broker(
    transport: RoutedServiceTransport,
    total_limit_micros: i64,
) -> (
    tempfile::TempDir,
    Store,
    PersistentModelBroker<RoutedServiceTransport>,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("rsia.sqlite3")).await.unwrap();
    let admin = Context::new("ns-a", "admin", Role::Admin).unwrap();
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-1".into(),
                billing_scope: "scope-1".into(),
                allowed_namespaces: vec!["ns-a".into()],
                currency: "USD".into(),
                pricing_version: PRICING.into(),
                payment_subject: "payer-1".into(),
                authorization_receipt_digest: hash(b"authorization"),
                per_call_cap_micros: CAP,
                total_limit_micros,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    register(&store, &admin).await;
    let broker = PersistentModelBroker::new(
        store.clone(),
        transport,
        BrokerConfig {
            billing_scope: "scope-1".into(),
            actor: "trusted-broker".into(),
            currency: "USD".into(),
            pricing_version: PRICING.into(),
            max_cost_micros: CAP,
            lease_seconds: 60,
        },
    )
    .unwrap();
    (dir, store, broker)
}

async fn calls(store: &Store) -> Vec<evo_storage::budget::BudgetCallRecord> {
    let admin = Context::new("ns-a", "admin", Role::Admin).unwrap();
    let mut s = store.session().await.unwrap();
    let calls = s
        .budget_calls_for_group(&admin, "scope-1", "episode-1")
        .await
        .unwrap();
    s.commit().await.unwrap();
    calls
}

/// One failed send: one request, one call held as uncertain, and a replay of
/// the same request sends nothing.
async fn assert_uncertain_once(reply: Reply) {
    let fixture = Fixture::new(reply);
    let transport = transport(&registration(&fixture.endpoint)).unwrap();
    let request = request(transport.model_digest());
    let (_dir, store, broker) = broker(transport, 10 * CAP).await;
    for _ in 0..2 {
        let response = broker.dispatch(request.clone()).await.unwrap();
        assert!(
            matches!(response, ModelResponse::Uncertain { .. }),
            "{response:?}"
        );
    }
    assert_eq!(fixture.count(), 1);
    let calls = calls(&store).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].state, BudgetCallState::Uncertain);
}

#[tokio::test]
async fn a_completion_is_sent_once_and_priced_from_the_registration() {
    let fixture = Fixture::new(Reply::Json(answer("fixture-model", "stop")));
    let transport = transport(&registration(&fixture.endpoint)).unwrap();
    assert!(transport.formal_capability().is_none());
    assert!(matches!(
        transport
            .execute_formal(&formal_request(), "dispatch-1")
            .await,
        Err(Error::Forbidden)
    ));
    assert_eq!(
        transport.provenance(),
        Some(ModelExecutionProvenance::ExternalProvider)
    );
    let request = request(transport.model_digest());
    let (_dir, store, broker) = broker(transport, 10 * CAP).await;
    let response = broker.dispatch(request.clone()).await.unwrap();
    let ModelResponse::Completed {
        output,
        actual_model_digest,
        ..
    } = response
    else {
        panic!("{response:?}")
    };
    assert_eq!(output, "fixture output");
    assert_eq!(actual_model_digest, request.model_digest);
    assert_eq!(fixture.count(), 1);
    let sent = fixture.requests.lock().unwrap()[0].clone();
    let (head, body) = sent.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("POST /v1/chat/completions "));
    let body: Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["model"], "fixture-model");
    assert_eq!(body["max_tokens"], 64);
    assert_eq!(body["temperature"], 0);
    // 3 * 1.5 + 5 * 2 = 14.5 micros, rounded up.
    let calls = calls(&store).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].actual_cost_micros, Some(15));
}

/// The body of the one request that a completed dispatch sends.
async fn sent_body(sampling: SamplingProfile) -> Value {
    let fixture = Fixture::new(Reply::Json(answer("fixture-model", "stop")));
    let transport = transport_for(&registration(&fixture.endpoint), sampling).unwrap();
    let request = request_with(transport.model_digest(), sampling);
    let (_dir, _store, broker) = broker(transport, 10 * CAP).await;
    let response = broker.dispatch(request).await.unwrap();
    assert!(
        matches!(response, ModelResponse::Completed { .. }),
        "{response:?}"
    );
    assert_eq!(fixture.count(), 1);
    let sent = fixture.requests.lock().unwrap()[0].clone();
    serde_json::from_str(sent.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[tokio::test]
async fn the_vendor_default_profile_sends_no_temperature() {
    let mut zero = sent_body(SamplingProfile::TemperatureZeroV1).await;
    let vendor = sent_body(SamplingProfile::VendorDefaultV1).await;
    assert!(!vendor.as_object().unwrap().contains_key("temperature"));
    zero.as_object_mut().unwrap().remove("temperature");
    assert_eq!(vendor, zero);
    assert_ne!(
        sampling_digest(SamplingProfile::VendorDefaultV1),
        sampling_digest(SamplingProfile::TemperatureZeroV1)
    );
}

#[tokio::test]
async fn a_request_frozen_for_the_other_profile_is_not_sent() {
    for (serving, frozen) in [
        (
            SamplingProfile::TemperatureZeroV1,
            SamplingProfile::VendorDefaultV1,
        ),
        (
            SamplingProfile::VendorDefaultV1,
            SamplingProfile::TemperatureZeroV1,
        ),
    ] {
        let fixture = Fixture::new(Reply::Json(answer("fixture-model", "stop")));
        let transport = transport_for(&registration(&fixture.endpoint), serving).unwrap();
        let request = request_with(transport.model_digest(), frozen);
        let (_dir, _store, broker) = broker(transport, 10 * CAP).await;
        let response = broker.dispatch(request).await.unwrap();
        assert!(!matches!(response, ModelResponse::Completed { .. }));
        assert_eq!(fixture.count(), 0);
    }
}

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let target = Fixture::new(Reply::Json(answer("fixture-model", "stop")));
    assert_uncertain_once(Reply::Status(
        302,
        format!("Location: {}\r\n", target.endpoint),
    ))
    .await;
    assert_eq!(target.count(), 0);
}

#[tokio::test]
async fn a_response_over_two_mib_is_refused() {
    let mut body: Value = serde_json::from_str(&answer("fixture-model", "stop")).unwrap();
    body["padding"] = json!("x".repeat(2 * 1024 * 1024));
    assert_uncertain_once(Reply::Json(body.to_string())).await;
}

#[tokio::test]
async fn another_model_in_the_response_is_refused() {
    assert_uncertain_once(Reply::Json(answer("other-model", "stop"))).await;
}

#[tokio::test]
async fn a_registered_name_outside_the_identifiers_is_sent_byte_for_byte() {
    for model in ["org/model", r#"my "quoted" 模型 name"#] {
        for (answered, completes) in [(model, true), ("org/other", false)] {
            let fixture = Fixture::new(Reply::Json(answer(answered, "stop")));
            let registered = registration_with(
                &fixture.endpoint,
                None,
                &transport_code_digest(),
                model,
                &["temperature_zero_v1"],
            );
            let transport = transport(&registered).unwrap();
            assert!(!format!("{transport:?}").contains(model));
            let request = request(transport.model_digest());
            let (_dir, _store, broker) = broker(transport, 10 * CAP).await;
            let response = broker.dispatch(request).await.unwrap();
            assert_eq!(
                matches!(response, ModelResponse::Completed { .. }),
                completes,
                "{response:?}"
            );
            assert_eq!(
                matches!(response, ModelResponse::Uncertain { .. }),
                !completes,
                "{response:?}"
            );
            assert_eq!(fixture.count(), 1);
            let sent = fixture.requests.lock().unwrap()[0].clone();
            let body = sent.split_once("\r\n\r\n").unwrap().1;
            let encoded = format!(r#""model":{}"#, serde_json::to_string(model).unwrap());
            assert!(body.contains(&encoded), "{body}");
        }
    }
}

#[tokio::test]
async fn provider_failures_are_uncertain_and_never_resent() {
    for status in [429, 503, 529] {
        assert_uncertain_once(Reply::Status(status, String::new())).await;
    }
    assert_uncertain_once(Reply::Json(answer("fixture-model", "content_filter"))).await;
    assert_uncertain_once(Reply::Disconnect).await;
    assert_uncertain_once(Reply::Raw(
        "HTTP/1.1 200 X\r\nContent-Length: 100\r\n\r\n{".into(),
    ))
    .await;
}

#[tokio::test]
async fn a_request_frozen_for_another_model_is_not_sent() {
    let fixture = Fixture::new(Reply::Json(answer("fixture-model", "stop")));
    let transport = transport(&registration(&fixture.endpoint)).unwrap();
    assert_eq!(
        transport.served_model_digest(),
        Some(transport.model_digest())
    );
    let (_dir, store, broker) = broker(transport, 10 * CAP).await;
    let response = broker.dispatch(request(&hash(b"other"))).await.unwrap();
    assert!(matches!(response, ModelResponse::Rejected { .. }));
    assert_eq!(fixture.count(), 0);
    assert!(calls(&store).await.is_empty());
}

#[tokio::test]
async fn nothing_is_sent_outside_the_broker() {
    let fixture = Fixture::new(Reply::Json(answer("fixture-model", "stop")));
    let transport = transport(&registration(&fixture.endpoint)).unwrap();
    let request = request(transport.model_digest());
    assert!(matches!(
        transport.execute(&request, "dispatch-1").await,
        Err(Error::Forbidden)
    ));
    assert_eq!(fixture.count(), 0);
}

#[tokio::test]
async fn a_refused_reservation_sends_nothing() {
    let fixture = Fixture::new(Reply::Json(answer("fixture-model", "stop")));
    let transport = transport(&registration(&fixture.endpoint)).unwrap();
    let request = request(transport.model_digest());
    let (_dir, store, broker) = broker(transport, CAP).await;
    // The root cannot cover a second reservation beside the first one.
    broker.dispatch(request.clone()).await.unwrap();
    let mut second = request.clone();
    second.request_id = "request-2".into();
    let response = broker.dispatch(second).await.unwrap();
    assert!(
        matches!(response, ModelResponse::Rejected { .. }),
        "{response:?}"
    );
    assert_eq!(fixture.count(), 1);
    assert_eq!(calls(&store).await.len(), 1);
}

#[test]
fn a_registration_that_must_not_send_builds_no_transport() {
    let fixture = Fixture::new(Reply::Disconnect);
    let changed = registration_of(&fixture.endpoint, None, &hash(b"other build"));
    assert!(matches!(
        transport(&changed),
        Err(Error::Conflict(code)) if code == "routing_service_code_changed"
    ));
    let mut retired = registration(&fixture.endpoint);
    retired.retired = true;
    assert!(matches!(
        transport(&retired),
        Err(Error::Conflict(code)) if code == "routing_service_retired"
    ));
    let mut tampered = registration(&fixture.endpoint);
    tampered.registration_digest = hash(b"other bytes");
    assert!(matches!(transport(&tampered), Err(Error::Internal)));
    for (support, asked) in [
        ("temperature_zero_v1", SamplingProfile::VendorDefaultV1),
        ("vendor_default_v1", SamplingProfile::TemperatureZeroV1),
    ] {
        let only = registration_with(
            &fixture.endpoint,
            None,
            &transport_code_digest(),
            "fixture-model",
            &[support],
        );
        assert!(matches!(
            transport_for(&only, asked),
            Err(Error::Invalid(code)) if code == "sampling_profile_unsupported"
        ));
    }
    // Registration refuses control characters; a row stored before that, or
    // altered since, can still carry one.
    for model in ["a\nb", "a\0b", "a\u{85}"] {
        let control = with_stored_model(registration(&fixture.endpoint), model);
        assert!(matches!(
            transport(&control),
            Err(Error::Invalid(code)) if code == "routing_service_invalid"
        ));
    }
    assert_eq!(fixture.count(), 0);
}

#[test]
fn the_credential_comes_from_the_named_variable_and_is_never_shown() {
    let endpoint = "https://provider.invalid/v1/chat/completions";
    let missing = registration_of(
        endpoint,
        Some("TEST_ROUTED_ABSENT_KEY"),
        &transport_code_digest(),
    );
    assert!(matches!(transport(&missing), Err(Error::Forbidden)));
    // Cargo sets this variable for every test process, so no test mutates the
    // environment.
    let present = registration_of(
        endpoint,
        Some("CARGO_MANIFEST_DIR"),
        &transport_code_digest(),
    );
    let shown = format!("{:?}", transport(&present).unwrap());
    assert!(shown.contains("service-a"));
    assert!(!shown.contains(env!("CARGO_MANIFEST_DIR")));
}

#[tokio::test]
async fn empty_null_and_missing_content_remain_refused_for_routed_transport() {
    use evo_core::model_protocol::{RoutedChatProjectionInput, project_routed_chat_v1};

    for message in [
        json!({"content": ""}),
        json!({"content": " \n"}),
        json!({"content": Value::Null}),
        json!({}),
    ] {
        let body = json!({
            "id": "chatcmpl-empty-routed",
            "model": "fixture-model",
            "choices": [{"message": message, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 5},
        });
        assert_uncertain_once(Reply::Json(body.to_string())).await;
    }

    // Request wire bytes and non-empty zero-prompt-token handling remain
    // unchanged for RoutedServiceTransport (the smoke-only input_tokens == 0
    // check lives exclusively in BoundedChatSmokeTransport::send).
    let zero_in_reply = json!({
        "id": "chatcmpl-zero-in-routed",
        "model": "fixture-model",
        "choices": [{"message": {"content": "fixture output"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 5},
    })
    .to_string();
    let fixture = Fixture::new(Reply::Json(zero_in_reply));
    let transport = transport(&registration(&fixture.endpoint)).unwrap();
    let req = request(transport.model_digest());
    let expected_wire = project_routed_chat_v1(
        &req,
        &RoutedChatProjectionInput {
            model_digest: transport.model_digest().to_owned(),
            provider_model: "fixture-model".into(),
            max_output_tokens: 64,
            protocol_id: ModelProtocolId::ChatCompletionsNonstreamV1,
            sampling_profile: SamplingProfile::TemperatureZeroV1,
        },
    )
    .unwrap();
    let (_dir, store, broker) = broker(transport, 10 * CAP).await;
    let response = broker.dispatch(req).await.unwrap();
    assert!(
        matches!(response, ModelResponse::Completed { ref output, .. } if output == "fixture output"),
        "{response:?}"
    );
    assert_eq!(fixture.count(), 1);
    let sent = fixture.requests.lock().unwrap()[0].clone();
    let (_, body) = sent.split_once("\r\n\r\n").unwrap();
    assert_eq!(body.as_bytes(), expected_wire.wire_utf8());
    let calls = calls(&store).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].actual_cost_micros, Some(10));
}

struct FakeProxy {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl FakeProxy {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut bytes = Vec::new();
                let mut buffer = [0; 4096];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            bytes.extend_from_slice(&buffer[..n]);
                            if bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let first_line = String::from_utf8_lossy(&bytes)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                seen.lock().unwrap().push(first_line);
                let _ = stream.write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.flush();
            }
        });
        Self { url, requests }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn smoke_spec_for(endpoint: &str) -> SmokeRequestSpec {
    let payload = json!({
        "request_key": "register-proxy-test",
        "service_id": "service-proxy",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": "https://provider.example.invalid/v1/chat/completions",
        "model": "fixture-model",
        "credential_kind": "console_api_key",
        "credential_environment_key": "EXAMPLE_API_KEY",
        "credential_principal": "fixture-account",
        "max_output_tokens": 64,
        "timeout_ms": 5_000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 1_500_000,
            "output_micros_per_mtok": 2_000_000,
        },
        "sampling_support": ["temperature_zero_v1", "vendor_default_v1"],
        "declared_default_effort": null,
        "parent_billing_scope": "parent-1",
    });
    let parsed = parse_service_register_request(&payload).unwrap();
    let mut spec = smoke_request_spec("ns-a", &parsed).unwrap();
    spec.endpoint = endpoint.to_owned();
    spec
}

#[tokio::test]
async fn loopback_requests_bypass_configured_proxies_and_deliver_zero_proxy_requests() {
    const CHILD_V4_ENV: &str = "RSIA_TEST_BOUNDED_CHAT_LOOPBACK_NO_PROXY_V4";
    const CHILD_V6_ENV: &str = "RSIA_TEST_BOUNDED_CHAT_LOOPBACK_NO_PROXY_V6";

    if let Ok(v4_endpoint) = std::env::var(CHILD_V4_ENV) {
        let transport_v4 = transport(&registration(&v4_endpoint)).unwrap();
        let req_v4 = request(transport_v4.model_digest());
        let (_dir_v4, _store_v4, broker_v4) = broker(transport_v4, 10 * CAP).await;
        let resp_v4 = broker_v4.dispatch(req_v4).await.unwrap();
        assert!(
            matches!(resp_v4, ModelResponse::Completed { ref output, .. } if output == "fixture output"),
            "127.0.0.1 routed dispatch must bypass HTTP_PROXY: {resp_v4:?}"
        );

        if let Ok(v6_endpoint) = std::env::var(CHILD_V6_ENV) {
            let transport_v6 = transport(&registration(&v6_endpoint)).unwrap();
            let req_v6 = request(transport_v6.model_digest());
            let (_dir_v6, _store_v6, broker_v6) = broker(transport_v6, 10 * CAP).await;
            let resp_v6 = broker_v6.dispatch(req_v6).await.unwrap();
            assert!(
                matches!(resp_v6, ModelResponse::Completed { ref output, .. } if output == "fixture output"),
                "[::1] routed dispatch must bypass HTTP_PROXY: {resp_v6:?}"
            );
        }

        let smoke =
            BoundedChatSmokeTransport::with_credential_lookup(|_| Some("smoke-secret".into()));
        let shorthand_endpoint = v4_endpoint.replace("127.0.0.1", "127.1");
        let shorthand_outcome = smoke.send(&smoke_spec_for(&shorthand_endpoint)).await;
        assert!(
            matches!(shorthand_outcome, SmokeOutcome::Passed(_)),
            "127.1 normalized loopback bounded chat call must bypass HTTP_PROXY: {shorthand_outcome:?}"
        );

        let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let https_loopback = format!("https://127.0.0.1:{closed_port}/v1/chat/completions");
        let https_outcome = smoke.send(&smoke_spec_for(&https_loopback)).await;
        assert!(
            matches!(https_outcome, SmokeOutcome::Uncertain),
            "closed https loopback port must fail directly without proxy: {https_outcome:?}"
        );
        return;
    }

    let proxy = FakeProxy::start();
    let fixture_v4 = Fixture::new(Reply::Json(answer("fixture-model", "stop")));
    let fixture_v6 = Fixture::new_on("[::1]:0", Reply::Json(answer("fixture-model", "stop"))).ok();

    let proxy_url = proxy.url.clone();
    let v4_endpoint = fixture_v4.endpoint.clone();
    let v6_endpoint = fixture_v6.as_ref().map(|f| f.endpoint.clone());
    let output = tokio::task::spawn_blocking(move || {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "loopback_requests_bypass_configured_proxies_and_deliver_zero_proxy_requests",
            "--nocapture",
        ])
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env(CHILD_V4_ENV, &v4_endpoint);
        if let Some(ep) = v6_endpoint {
            cmd.env(CHILD_V6_ENV, ep);
        }
        cmd.output().expect("spawn loopback no-proxy child test")
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "loopback child failed under proxy env vars:\nstdout:\n{}\nstderr:\n{}\nproxy_requests:\n{:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
        proxy.requests()
    );
    assert_eq!(fixture_v4.count(), 2);
    if let Some(fixture_v6) = fixture_v6 {
        assert_eq!(fixture_v6.count(), 1);
    }
    assert!(
        proxy.requests().is_empty(),
        "fake proxy must receive 0 requests for loopback endpoints, saw: {:?}",
        proxy.requests()
    );
}

#[tokio::test]
async fn external_endpoints_continue_using_configured_proxies() {
    const CHILD_ENV: &str = "RSIA_TEST_BOUNDED_CHAT_EXTERNAL_PROXY_CHILD";

    if std::env::var_os(CHILD_ENV).is_some() {
        let smoke =
            BoundedChatSmokeTransport::with_credential_lookup(|_| Some("smoke-secret".into()));
        let http_outcome = smoke
            .send(&smoke_spec_for(
                "http://198.51.100.1:18080/v1/chat/completions",
            ))
            .await;
        assert!(
            matches!(http_outcome, SmokeOutcome::Uncertain),
            "proxied external HTTP 502 must resolve as Uncertain: {http_outcome:?}"
        );
        let https_outcome = smoke
            .send(&smoke_spec_for(
                "https://provider.example.invalid:8443/v1/chat/completions",
            ))
            .await;
        assert!(
            matches!(https_outcome, SmokeOutcome::Uncertain),
            "proxied external HTTPS 502 must resolve as Uncertain: {https_outcome:?}"
        );
        for non_loopback in [
            "http://0.0.0.0:1/v1/chat/completions",
            "http://[::]:1/v1/chat/completions",
            "http://localhost:18080/v1/chat/completions",
            "http://model.localhost:18080/v1/chat/completions",
        ] {
            let outcome = smoke.send(&smoke_spec_for(non_loopback)).await;
            assert!(
                matches!(outcome, SmokeOutcome::Uncertain),
                "proxied non-loopback endpoint {non_loopback} must resolve as Uncertain: {outcome:?}"
            );
        }
        return;
    }

    let proxy = FakeProxy::start();
    let proxy_url = proxy.url.clone();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "external_endpoints_continue_using_configured_proxies",
                "--nocapture",
            ])
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("HTTP_PROXY", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("all_proxy", &proxy_url)
            .env(CHILD_ENV, "1")
            .output()
            .expect("spawn external proxy child test")
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "external proxy child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let seen = proxy.requests();
    assert_eq!(
        seen.len(),
        6,
        "external, unspecified, and localhost endpoints must continue honoring configured proxies, saw: {seen:?}"
    );
    assert!(
        seen[0].starts_with("POST http://198.51.100.1:18080/v1/chat/completions "),
        "unexpected external HTTP proxy request line: {:?}",
        seen[0]
    );
    assert!(
        seen[1].starts_with("CONNECT provider.example.invalid:8443 "),
        "unexpected external HTTPS proxy request line: {:?}",
        seen[1]
    );
    assert!(
        seen[2].starts_with("POST http://0.0.0.0:1/v1/chat/completions "),
        "unexpected 0.0.0.0 proxy request line: {:?}",
        seen[2]
    );
    assert!(
        seen[3].starts_with("POST http://[::]:1/v1/chat/completions "),
        "unexpected [::] proxy request line: {:?}",
        seen[3]
    );
    assert!(
        seen[4].starts_with("POST http://localhost:18080/v1/chat/completions "),
        "unexpected localhost proxy request line: {:?}",
        seen[4]
    );
    assert!(
        seen[5].starts_with("POST http://model.localhost:18080/v1/chat/completions "),
        "unexpected model.localhost proxy request line: {:?}",
        seen[5]
    );
}
