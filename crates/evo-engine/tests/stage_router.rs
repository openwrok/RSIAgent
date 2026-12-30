//! The per-stage router over registered services: each slot against its own
//! loopback fixture, on one root budget. No external provider and no paid
//! dispatch. The trusted sources and compiler inputs are copied from
//! `broker_bound_recovery_close_v42.rs`.
#[path = "support/small_stack.rs"]
mod small_stack;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{HostCapabilities, SkillSnapshot};
use evo_core::evaluation::{
    Money, OptimizationBudgetPlan, OptimizationStage, RootStageBudgetPlanV1,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::model_protocol::{ModelProtocolId, routed_sampling_digest_v1};
use evo_core::optimization::{
    ModelInputPart, ModelInputRole, ModelRequest, ModelRequestContext, ModelStage,
    OptimizationTrace, SkillFailureDiagnosis, SkillFailureKind, TraceOutcome,
};
use evo_core::routing::{RoutingPolicy, SamplingProfile, ServicePrice, price_set_version};
use evo_core::skill_edit::{EvidenceRef, skill_snapshot_digest};
use evo_core::{Context, Error, Role, Strategy, hash};
use evo_engine::broker::{BrokerConfig, PersistentModelBroker};
use evo_engine::evidence::{
    StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
};
use evo_engine::formal_authority::{
    CompilerInputRequest, resolve_compiler_inputs, resolve_current_compiler_inputs,
};
use evo_engine::model::{
    BoundModelRequest, CompilerInputUse, CurrentBoundModelRequest, CurrentCompilerInputUse,
    DevelopmentControlSelector, ModelPort, ModelRejectionKind, ModelResponse,
    ReadBoundModelRequest, RejectedDispatch,
};
use evo_engine::optimization::StepTerminalClass;
use evo_engine::routed_transport::RoutedServiceTransport;
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_engine::stage_router::{StageBrokerAccount, StageBrokerRouter};
use evo_storage::budget::{
    BudgetArtifact, BudgetCallRecord, BudgetCallReservation, BudgetCallState, BudgetStage,
    RootBudgetAuthorization, RootStagePlanBindRequest, parse_root_budget_amend,
};
use evo_storage::routing::{ServiceRegistration, ServiceState, model_identity_digest};
use evo_storage::{
    Store,
    sqlx::{self, Connection},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};

const NAMESPACE: &str = "n";
const PROFILE: &str = "profile";
const SCOPE: &str = "routing-scope";
const ROOT: &str = "routing-root";
const RUNS: [&str; 2] = ["run-failure", "run-success"];
const CAP: i64 = 1_000;
const EPISODE: &str = "binding-world";
/// The routing keys that have a slot, one service and one fixture each.
const SLOTS: [&str; 5] = [
    "reflection",
    "merge",
    "ranking",
    "consolidation",
    "development_execution",
];
/// Every internal stage with the slot and the ledger stage it goes to.
const STAGES: [(ModelStage, &str, BudgetStage); 5] = [
    (
        ModelStage::ReflectFailure,
        "reflection",
        BudgetStage::Reflection,
    ),
    (
        ModelStage::ReflectSuccess,
        "reflection",
        BudgetStage::Reflection,
    ),
    (ModelStage::Merge, "merge", BudgetStage::Merge),
    (ModelStage::Rank, "ranking", BudgetStage::Ranking),
    (
        ModelStage::Consolidate,
        "consolidation",
        BudgetStage::Consolidation,
    ),
];

fn admin() -> Context {
    Context::new(NAMESPACE, "fixture-admin", Role::Admin).unwrap()
}

fn worker() -> Context {
    Context::new(NAMESPACE, "worker", Role::Worker).unwrap()
}

fn host() -> Context {
    Context::new(NAMESPACE, "host", Role::Host).unwrap()
}

/// A loopback endpoint that answers as one model, or refuses with `status`, and
/// records every request it receives.
struct Fixture {
    endpoint: String,
    requests: Arc<Mutex<Vec<String>>>,
    hold: Arc<Mutex<Option<Hold>>>,
}

/// Holds the answer of the next request between the two signals.
struct Hold {
    received: Sender<()>,
    release: Receiver<()>,
}

impl Fixture {
    fn new(model: &str, status: u16) -> Self {
        Self::serving(model, "fixture output", status)
    }

    /// Answers with `text` as the model's name, output and error body.
    fn answering(text: &str, status: u16) -> Self {
        Self::serving(text, text, status)
    }

    fn serving(model: &str, output: &str, status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let hold = Arc::new(Mutex::new(None::<Hold>));
        let held = hold.clone();
        let model = model.to_owned();
        let output = output.to_owned();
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
                let count = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(String::from_utf8_lossy(&bytes).into_owned());
                    seen.len()
                };
                // The ledger refuses a repeated usage record, so ids differ.
                let body = json!({
                    "id": format!("chatcmpl-{model}-{count}"),
                    "model": model,
                    "choices": [{"message": {"content": output}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 5},
                })
                .to_string();
                let body = if status == 200 {
                    body
                } else if output == "fixture output" {
                    String::new()
                } else {
                    json!({"error": {"message": output}}).to_string()
                };
                if let Some(hold) = held.lock().unwrap().take() {
                    hold.received.send(()).unwrap();
                    hold.release.recv().unwrap();
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self {
            endpoint,
            requests,
            hold,
        }
    }

    fn hold_next(&self) -> (Receiver<()>, Sender<()>) {
        let (received, arrived) = channel();
        let (release, released) = channel();
        *self.hold.lock().unwrap() = Some(Hold {
            received,
            release: released,
        });
        (arrived, release)
    }

    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

/// Service ids take no underscore.
fn service_id(slot: &str) -> String {
    format!("svc-{}", slot.replace('_', "-"))
}

fn registration(
    service_id: &str,
    model: &str,
    endpoint: &str,
    key: Option<&str>,
    code: &str,
) -> ServiceRegistration {
    let mut payload = json!({
        "request_key": format!("register-{service_id}"),
        "service_id": service_id,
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
        "sampling_support": ["temperature_zero_v1"],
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
    let record = registration_record(NAMESPACE, &description, code).unwrap();
    ServiceRegistration {
        registration_json: record.registration_json,
        registration_digest: record.registration_digest,
        model_digest: record.model_digest,
        retired: false,
    }
}

/// A policy that routes each `(routing key, service id)` pair.
fn policy(routes: &[(&str, String)]) -> RoutingPolicy {
    let mut stages: BTreeMap<&str, Value> = [
        "history_collection",
        "reflection",
        "merge",
        "ranking",
        "development_execution",
        "development_scoring",
        "practice",
        "consolidation",
        "guidance",
        "curriculum",
        "candidate_generation",
    ]
    .into_iter()
    .map(|stage| (stage, json!({"mode": "none"})))
    .collect();
    for (stage, service) in routes {
        stages.insert(stage, json!({"mode": "service", "service_id": service}));
    }
    RoutingPolicy::parse(
        &json!({
            "schema": "rsia.model_routing_policy.v1",
            "namespace": NAMESPACE,
            "sampling_profile": "temperature_zero_v1",
            "stages": stages,
        }),
        NAMESPACE,
    )
    .unwrap()
}

fn account() -> StageBrokerAccount {
    StageBrokerAccount {
        billing_scope: SCOPE.into(),
        actor: "trusted-broker".into(),
        lease_seconds: 60,
    }
}

/// The five services, each behind its own fixture.
struct Services {
    fixtures: BTreeMap<&'static str, Fixture>,
    registrations: BTreeMap<String, ServiceRegistration>,
}

impl Services {
    fn new(failing: Option<&str>) -> Self {
        let fixtures: BTreeMap<_, _> = SLOTS
            .into_iter()
            .map(|slot| {
                let status = if failing == Some(slot) { 503 } else { 200 };
                (slot, Fixture::new(&format!("model-{slot}"), status))
            })
            .collect();
        let registrations = fixtures
            .iter()
            .map(|(slot, fixture)| {
                let registration = registration(
                    &service_id(slot),
                    &format!("model-{slot}"),
                    &fixture.endpoint,
                    None,
                    &transport_code_digest(),
                );
                (service_id(slot), registration)
            })
            .collect();
        Self {
            fixtures,
            registrations,
        }
    }

    fn model_digest(&self, slot: &str) -> String {
        self.registrations[&service_id(slot)].model_digest.clone()
    }

    fn counts(&self) -> BTreeMap<&str, usize> {
        self.fixtures
            .iter()
            .map(|(slot, fixture)| (*slot, fixture.count()))
            .collect()
    }

    /// The counts with `sent` requests at the named fixtures and none elsewhere.
    fn expected(&self, sent: &[(&'static str, usize)]) -> BTreeMap<&str, usize> {
        let mut counts: BTreeMap<_, _> = self.fixtures.keys().map(|slot| (*slot, 0)).collect();
        counts.extend(sent.iter().copied());
        counts
    }
}

fn routes(slots: &[&'static str]) -> RoutingPolicy {
    let routes: Vec<_> = slots.iter().map(|slot| (*slot, service_id(slot))).collect();
    policy(&routes)
}

/// Every service is registered in the store first: the broker sends only for an
/// active registration.
async fn router(store: &Store, services: &Services, slots: &[&'static str]) -> StageBrokerRouter {
    register_all(store, services).await;
    StageBrokerRouter::new(
        store.clone(),
        NAMESPACE,
        &routes(slots),
        &services.registrations,
        account(),
    )
    .unwrap()
}

async fn authorize_root(store: &Store, pricing_version: &str) {
    store
        .authorize_root_budget(
            &admin(),
            &RootBudgetAuthorization {
                root_budget_id: ROOT.into(),
                billing_scope: SCOPE.into(),
                allowed_namespaces: vec![NAMESPACE.into()],
                currency: "USD".into(),
                pricing_version: pricing_version.into(),
                payment_subject: "software-fixture".into(),
                authorization_receipt_digest: hash(b"fixture-authorization"),
                per_call_cap_micros: CAP,
                total_limit_micros: 100 * CAP,
                created_at: 1,
            },
        )
        .await
        .unwrap();
}

fn sampling_digest() -> String {
    routed_sampling_digest_v1(
        ModelProtocolId::ChatCompletionsNonstreamV1,
        SamplingProfile::TemperatureZeroV1,
    )
    .unwrap()
}

async fn calls(store: &Store) -> Vec<BudgetCallRecord> {
    let mut s = store.session().await.unwrap();
    let calls = s
        .budget_calls_for_group(&admin(), SCOPE, EPISODE)
        .await
        .unwrap();
    s.commit().await.unwrap();
    calls
}

/// What a refusal before the reservation leaves as it found it: the root's
/// reserved and spent money and the number of audit events.
async fn untouched(store: &Store) -> (i64, i64, usize) {
    let root = store.root_budget(&admin(), SCOPE).await.unwrap().unwrap();
    let events = store.verify_audit(&admin()).await.unwrap();
    (root.reserved_micros, root.spent_micros, events)
}

fn assert_wrong_model(response: &ModelResponse, request_id: &str) {
    let ModelResponse::Rejected {
        request_id: refused,
        kind,
        reason,
        dispatch: RejectedDispatch::NotDispatched,
    } = response
    else {
        panic!("{response:?}")
    };
    assert_eq!(refused, request_id);
    assert_eq!(reason, "broker_pre_dispatch_v1.configuration_mismatch");
    assert_eq!(
        StepTerminalClass::ModelRejected { kind: *kind }.code(),
        "model_rejected_unauthorized"
    );
}

fn trace(run: &str, family: &str, outcome: TraceOutcome) -> OptimizationTrace {
    OptimizationTrace {
        run_id: run.into(),
        parent_family: family.into(),
        source_digest: hash(run.as_bytes()),
        purpose: Purpose::Development,
        outcome,
        diagnosis: (outcome == TraceOutcome::TaskFailure).then(|| SkillFailureDiagnosis {
            kind: SkillFailureKind::SkillDefect,
            skill_id: "skill".into(),
            bundle_digest: hash(b"bundle"),
            request_digest: hash(b"request"),
            rule_id: Some("rule".into()),
            support: vec![EvidenceRef {
                id: run.into(),
                digest: hash(run.as_bytes()),
            }],
            counterexamples: vec![],
            reason: "fixture".into(),
        }),
        excerpt: run.into(),
        seed: 1,
    }
}

fn parent_skill() -> SkillSnapshot {
    SkillSnapshot {
        content: "old".into(),
        applicability: "applies".into(),
        counterexample: "counter".into(),
        required_capabilities: vec![],
        dependencies: vec![],
    }
}

fn no_capabilities() -> HostCapabilities {
    HostCapabilities {
        available: BTreeSet::new(),
        granted: BTreeSet::new(),
    }
}

/// The two Host-issued trusted runs, their selection grant and one watermark bump
/// (the watermark is 1 afterwards).
async fn seeded_store() -> (tempfile::TempDir, PathBuf, Store) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rsia.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let host = host();
    for ((id, family), outcome) in [(RUNS[0], "family-a"), (RUNS[1], "family-b")]
        .into_iter()
        .zip([TraceOutcome::TaskFailure, TraceOutcome::Success])
    {
        let authority = StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: id.into(),
                body: id.as_bytes().to_vec(),
                parent_family: family.into(),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace: trace(id, family, outcome),
            excerpt_start: 0,
            excerpt_end: id.len(),
        };
        store_trace_authority(&store, &host, &authority)
            .await
            .unwrap();
    }
    store_source_selection(
        &store,
        &host,
        &SourceSelection {
            roots: vec![],
            run_ids: RUNS.iter().map(|run| (*run).into()).collect(),
            purpose: Purpose::Development,
            allow_model_excerpts: true,
        },
    )
    .await
    .unwrap();
    let mut session = store.session().await.unwrap();
    session.bump_watermark(&host, "e09-initial").await.unwrap();
    session.commit().await.unwrap();
    (dir, path, store)
}

/// The compiler input request the step fixture's `compiler_input_request()` yields:
/// its explicit empty root (`trusted_compiler_inputs::inputs`), the parent Skill as
/// search parent and baseline, default strategies and no capability, at `watermark`.
fn compiler_request(watermark: u64) -> CompilerInputRequest {
    let environment = hash(b"environment");
    let fixture = trusted_compiler_inputs::inputs(
        NAMESPACE,
        PROFILE,
        parent_skill(),
        Strategy::default(),
        no_capabilities(),
        &environment,
    );
    CompilerInputRequest {
        profile: fixture.profile,
        search_parent: parent_skill(),
        baseline: parent_skill(),
        search_parent_strategy: Strategy::default(),
        expected_parent_strategy_digest: None,
        baseline_strategy: Strategy::default(),
        capabilities: no_capabilities(),
        environment_digest: environment,
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    }
}

/// `repair_compiler_use`: installs the explicit root once and binds the compiler
/// inputs as they are now.
async fn compiler_use(store: &Store, watermark: u64) -> CompilerInputUse {
    let request = compiler_request(watermark);
    Box::pin(trusted_compiler_inputs::install_request(store, &request))
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let verified = Box::pin(resolve_compiler_inputs(&mut s, &worker(), &request))
        .await
        .unwrap();
    s.commit().await.unwrap();
    CompilerInputUse::new(request, verified.binding().clone())
}

/// A reflection, merge, ranking or consolidation request over the trusted runs.
fn model_request(tag: &str, stage: ModelStage, model_digest: &str) -> ModelRequest {
    ModelRequest::build(
        ModelRequestContext {
            request_id: format!("optimizer-{tag}"),
            namespace: NAMESPACE.into(),
            purpose: Purpose::Development,
            stage,
            episode_id: EPISODE.into(),
            step: 1,
            attempt: 1,
            parent_skill_digest: skill_snapshot_digest(&parent_skill()).unwrap(),
            bundle_digest: hash(b"parent-bundle"),
            source_closure: RUNS
                .iter()
                .map(|run| EvidenceRef {
                    id: (*run).into(),
                    digest: hash(run.as_bytes()),
                })
                .collect(),
            model_digest: model_digest.into(),
            tools_digest: hash(b"tools"),
            rules_digest: hash(b"rules"),
            sampling_digest: sampling_digest(),
            revoke_watermark: 1,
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

async fn current_compiler_use(store: &Store, watermark: u64) -> CurrentCompilerInputUse {
    let request = compiler_request(watermark);
    Box::pin(trusted_compiler_inputs::install_request(store, &request))
        .await
        .unwrap();
    let mut session = store.session().await.unwrap();
    let actual = Box::pin(resolve_current_compiler_inputs(
        &mut session,
        &worker(),
        &request,
    ))
    .await
    .unwrap();
    let inputs = CurrentCompilerInputUse::new(request, actual.binding().clone());
    inputs
        .verify_current(&mut session, &worker())
        .await
        .unwrap();
    session.commit().await.unwrap();
    inputs
}

fn read_bound<T: serde::Serialize>(bound: &T) -> ReadBoundModelRequest {
    serde_json::from_slice(&serde_json::to_vec(bound).unwrap()).unwrap()
}

/// The three bound entry points of the port, one request each.
struct Bound {
    legacy: BoundModelRequest,
    current: ReadBoundModelRequest,
    controlled: ReadBoundModelRequest,
}

async fn bound_requests(store: &Store, stages: [(ModelStage, String); 3]) -> Bound {
    let legacy: CompilerInputUse = compiler_use(store, 1).await;
    let current = current_compiler_use(store, 1).await;
    let [first, second, third] = stages;
    let wrap = |tag: &str, (stage, model): (ModelStage, String)| {
        read_bound(
            &CurrentBoundModelRequest::new(model_request(tag, stage, &model), current.clone())
                .unwrap(),
        )
    };
    Bound {
        legacy: BoundModelRequest::new(model_request("legacy", first.0, &first.1), legacy).unwrap(),
        current: wrap("current", second),
        controlled: wrap("controlled", third),
    }
}

async fn dispatch_all(port: &dyn ModelPort, bound: Bound) -> Vec<evo_core::Result<ModelResponse>> {
    vec![
        port.dispatch_bound(bound.legacy).await,
        port.dispatch_compiler_bound(bound.current).await,
        port.dispatch_compiler_bound_with_development_control(bound.controlled, None)
            .await,
    ]
}

fn assert_completed(response: &ModelResponse, request_id: &str) {
    let ModelResponse::Completed {
        request_id: answered,
        execution_receipt,
        ..
    } = response
    else {
        panic!("{response:?}")
    };
    assert_eq!(answered, request_id);
    assert_eq!(execution_receipt.call_id, request_id);
    assert_eq!(execution_receipt.root_budget_id, ROOT);
}

fn assert_no_slot(response: &ModelResponse, request_id: &str) {
    assert!(
        matches!(
            response,
            ModelResponse::Rejected {
                request_id: refused,
                kind: ModelRejectionKind::Unauthorized,
                dispatch: RejectedDispatch::NotDispatched,
                ..
            } if refused == request_id
        ),
        "{response:?}"
    );
}

#[tokio::test]
async fn each_stage_reaches_only_its_own_service_on_one_root() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let mut sent: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (index, (stage, slot, _)) in STAGES.into_iter().enumerate() {
        let tag = format!("stage-{index}");
        let request = model_request(&tag, stage, &services.model_digest(slot));
        let response = router.dispatch(request.clone()).await.unwrap();
        assert_completed(&response, &request.request_id);
        *sent.entry(slot).or_default() += 1;
        let sent: Vec<_> = sent.iter().map(|(slot, count)| (*slot, *count)).collect();
        assert_eq!(services.counts(), services.expected(&sent), "{slot}");
    }
    assert_eq!(
        services.counts(),
        services.expected(&[
            ("reflection", 2),
            ("merge", 1),
            ("ranking", 1),
            ("consolidation", 1)
        ])
    );
    let calls = calls(&store).await;
    assert_eq!(calls.len(), 5);
    for (index, (_, slot, ledger_stage)) in STAGES.into_iter().enumerate() {
        let call_id = format!("optimizer-stage-{index}");
        let call = calls.iter().find(|call| call.call_id == call_id).unwrap();
        assert_eq!(call.stage, ledger_stage);
        assert_eq!(call.billing_scope, SCOPE);
        assert_eq!(call.state, BudgetCallState::Finalized);
        assert_eq!(
            call.actual_model_digest.as_deref(),
            Some(services.model_digest(slot).as_str())
        );
    }
}

#[tokio::test]
async fn the_bound_entry_points_reach_the_slot_of_their_stage() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let stages = [
        (ModelStage::Merge, services.model_digest("merge")),
        (ModelStage::Rank, services.model_digest("ranking")),
        (
            ModelStage::Consolidate,
            services.model_digest("consolidation"),
        ),
    ];
    let bound = bound_requests(&store, stages).await;
    let responses = dispatch_all(&router, bound).await;
    // The broker itself refuses new work on the legacy wire; a port that did not
    // forward it would answer `Forbidden` instead.
    assert!(
        matches!(&responses[0], Err(Error::Conflict(reason))
            if reason == "legacy compiler use is not Current input"),
        "{:?}",
        responses[0]
    );
    for (response, tag) in responses[1..].iter().zip(["current", "controlled"]) {
        assert_completed(response.as_ref().unwrap(), &format!("optimizer-{tag}"));
    }
    assert_eq!(
        services.counts(),
        services.expected(&[("ranking", 1), ("consolidation", 1)])
    );
    assert_eq!(calls(&store).await.len(), 2);
}

#[tokio::test]
async fn an_empty_slot_refuses_every_entry_point_without_reserving() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &["reflection", "development_execution"]).await;
    authorize_root(&store, router.pricing_version()).await;
    assert!(!router.has_ranking());
    let digest = services.model_digest("reflection");
    for (index, stage) in [ModelStage::Rank, ModelStage::Merge, ModelStage::Consolidate]
        .into_iter()
        .enumerate()
    {
        let request = model_request(&format!("empty-{index}"), stage, &digest);
        let response = router.dispatch(request.clone()).await.unwrap();
        assert_no_slot(&response, &request.request_id);
    }
    let stages = [
        (ModelStage::Merge, digest.clone()),
        (ModelStage::Rank, digest.clone()),
        (ModelStage::Consolidate, digest.clone()),
    ];
    let bound = bound_requests(&store, stages).await;
    let responses = dispatch_all(&router, bound).await;
    for (response, tag) in responses.iter().zip(["legacy", "current", "controlled"]) {
        assert_no_slot(response.as_ref().unwrap(), &format!("optimizer-{tag}"));
    }
    assert_eq!(services.counts(), services.expected(&[]));
    assert!(calls(&store).await.is_empty());
}

#[tokio::test]
async fn a_request_frozen_for_another_slots_model_is_not_sent() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let request = model_request(
        "wrong",
        ModelStage::Merge,
        &services.model_digest("ranking"),
    );
    let before = untouched(&store).await;
    for _ in 0..2 {
        let response = router.dispatch(request.clone()).await.unwrap();
        assert_wrong_model(&response, &request.request_id);
    }
    assert_eq!(services.counts(), services.expected(&[]));
    assert!(calls(&store).await.is_empty());
    assert_eq!(untouched(&store).await, before);
}

#[tokio::test]
async fn a_bound_request_for_another_slots_model_reserves_nothing() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let wrong = services.model_digest("reflection");
    let stages = [
        (ModelStage::Merge, wrong.clone()),
        (ModelStage::Rank, wrong.clone()),
        (ModelStage::Consolidate, wrong),
    ];
    let bound = bound_requests(&store, stages).await;
    let before = untouched(&store).await;
    for (request, controlled) in [(bound.current, false), (bound.controlled, true)] {
        let request_id = request.request.request_id.clone();
        let response = if controlled {
            router
                .dispatch_compiler_bound_with_development_control(request, None)
                .await
        } else {
            router.dispatch_compiler_bound(request).await
        };
        assert_wrong_model(&response.unwrap(), &request_id);
    }
    assert_eq!(services.counts(), services.expected(&[]));
    assert!(calls(&store).await.is_empty());
    assert_eq!(untouched(&store).await, before);
}

/// The routes of `SLOTS` with the merge stage handed to another service.
fn merge_moved(services: &Services, store: &Store) -> StageBrokerRouter {
    let routes: Vec<_> = SLOTS
        .iter()
        .map(|slot| {
            let served = if *slot == "merge" { "ranking" } else { slot };
            (*slot, service_id(served))
        })
        .collect();
    StageBrokerRouter::new(
        store.clone(),
        NAMESPACE,
        &policy(&routes),
        &services.registrations,
        account(),
    )
    .unwrap()
}

#[tokio::test]
async fn a_paid_call_is_replayed_after_its_stage_moved_to_another_model() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let paid = router(&store, &services, &SLOTS).await;
    authorize_root(&store, paid.pricing_version()).await;
    let digest = services.model_digest("merge");
    let request = model_request("paid", ModelStage::Merge, &digest);
    let current = current_compiler_use(&store, 1).await;
    let bound = CurrentBoundModelRequest::new(
        model_request("paid-bound", ModelStage::Merge, &digest),
        current,
    )
    .unwrap();
    let first = paid.dispatch(request.clone()).await.unwrap();
    assert_completed(&first, &request.request_id);
    let first_bound = paid
        .dispatch_compiler_bound(read_bound(&bound))
        .await
        .unwrap();
    assert_completed(&first_bound, "optimizer-paid-bound");

    let moved = merge_moved(&services, &store);
    let before = untouched(&store).await;
    let again = moved.dispatch(request).await.unwrap();
    assert_eq!(
        serde_json::to_value(&again).unwrap(),
        serde_json::to_value(&first).unwrap()
    );
    let again = moved
        .dispatch_compiler_bound(read_bound(&bound))
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&again).unwrap(),
        serde_json::to_value(&first_bound).unwrap()
    );
    assert_eq!(services.counts(), services.expected(&[("merge", 2)]));
    assert_eq!(untouched(&store).await, before);
}

/// The reservation that `dispatch` leaves when it stops before the dispatch gate.
async fn reserve(store: &Store, request: &ModelRequest) {
    let reservation = BudgetCallReservation {
        billing_scope: SCOPE.into(),
        call_id: request.request_id.clone(),
        dispatch_group_id: request.episode_id.clone(),
        stage: BudgetStage::Merge,
        actual_input_digest: request.cache_key_digest.clone(),
        request_artifact: Some(
            BudgetArtifact::from_serializable("rsia.model_request.artifact.v1", request).unwrap(),
        ),
        max_cost_micros: CAP,
        lease_token: hash(b"interrupted-owner"),
        lease_until: 2,
        now: 1,
    };
    let sources: Vec<_> = RUNS.iter().map(|run| (*run).to_string()).collect();
    let mut session = store.session().await.unwrap();
    session
        .reserve_budget_call_with_sources_typed(&worker(), &reservation, &sources)
        .await
        .unwrap()
        .unwrap();
    session.commit().await.unwrap();
}

/// The same for a request bound to its compiler inputs.
async fn reserve_bound<T: serde::Serialize>(store: &Store, bound: &T) {
    let read = read_bound(bound);
    let request = read.request.clone();
    let reservation = BudgetCallReservation {
        billing_scope: SCOPE.into(),
        call_id: request.request_id.clone(),
        dispatch_group_id: request.episode_id.clone(),
        stage: BudgetStage::Merge,
        actual_input_digest: request.cache_key_digest.clone(),
        request_artifact: Some(
            BudgetArtifact::from_serializable(read.schema_version.clone(), &read).unwrap(),
        ),
        max_cost_micros: CAP,
        lease_token: hash(b"interrupted-owner"),
        lease_until: 2,
        now: 1,
    };
    let sources: Vec<_> = RUNS.iter().map(|run| (*run).to_string()).collect();
    let mut session = store.session().await.unwrap();
    session
        .reserve_budget_call_with_sources_typed(&worker(), &reservation, &sources)
        .await
        .unwrap()
        .unwrap();
    session.commit().await.unwrap();
}

/// The unsent reservation gave its amount back; the root still holds `held`.
async fn assert_released(store: &Store, call_id: &str, code: &str, held: i64) {
    let calls = calls(store).await;
    let call = calls.iter().find(|call| call.call_id == call_id).unwrap();
    assert_eq!(call.state, BudgetCallState::Released);
    assert_eq!(
        call.terminal_reason.as_deref(),
        Some(format!("broker_pre_dispatch_v1.{code}").as_str())
    );
    assert_eq!(call.dispatch_id, None);
    assert_eq!(untouched(store).await.0, held);
}

#[tokio::test]
async fn a_reserved_call_is_recovered_by_the_present_rules() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let matching = model_request(
        "resumed",
        ModelStage::Merge,
        &services.model_digest("merge"),
    );
    reserve(&store, &matching).await;
    let response = router.dispatch(matching.clone()).await.unwrap();
    assert_completed(&response, &matching.request_id);

    // An unsent reservation for another model is released, not sent.
    let other = model_request(
        "resumed-other",
        ModelStage::Merge,
        &services.model_digest("ranking"),
    );
    reserve(&store, &other).await;
    let response = router.dispatch(other.clone()).await.unwrap();
    assert_wrong_model(&response, &other.request_id);
    assert_eq!(services.counts(), services.expected(&[("merge", 1)]));
    assert_eq!(calls(&store).await.len(), 2);
    assert_released(&store, &other.request_id, "configuration_mismatch", 0).await;
}

#[tokio::test]
async fn a_failing_slot_is_neither_retried_nor_replaced() {
    let services = Services::new(Some("ranking"));
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let request = model_request("down", ModelStage::Rank, &services.model_digest("ranking"));
    for _ in 0..2 {
        let response = router.dispatch(request.clone()).await.unwrap();
        assert!(
            matches!(response, ModelResponse::Uncertain { .. }),
            "{response:?}"
        );
    }
    assert_eq!(services.counts(), services.expected(&[("ranking", 1)]));
    let calls = calls(&store).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].state, BudgetCallState::Uncertain);
}

#[tokio::test]
async fn a_root_priced_for_another_set_releases_the_reservation() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, "another-price-set").await;
    let request = model_request(
        "mispriced",
        ModelStage::Merge,
        &services.model_digest("merge"),
    );
    let response = router.dispatch(request).await.unwrap();
    assert!(
        matches!(response, ModelResponse::Rejected { .. }),
        "{response:?}"
    );
    assert_eq!(services.counts(), services.expected(&[]));
    let calls = calls(&store).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].state, BudgetCallState::Released);
    assert_eq!(
        calls[0].terminal_reason.as_deref(),
        Some("broker_pre_dispatch_v1.configuration_mismatch")
    );
}

#[tokio::test]
async fn a_scope_without_a_root_refuses_the_unbound_call_by_name() {
    let services = Services::new(None);
    let (_dir, path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    let request = model_request(
        "rootless",
        ModelStage::Merge,
        &services.model_digest("merge"),
    );
    let response = router.dispatch(request.clone()).await.unwrap();
    assert!(
        matches!(
            &response,
            ModelResponse::Rejected {
                request_id,
                kind: ModelRejectionKind::BudgetUnavailable,
                reason,
                dispatch: RejectedDispatch::NotDispatched,
            } if *request_id == request.request_id
                && reason == "broker_pre_dispatch_v1.root_authorization_missing"
        ),
        "{response:?}"
    );
    assert_eq!(services.counts(), services.expected(&[]));
    // The group reader wants a root, so the call rows are counted directly.
    let mut sql = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(&path),
    )
    .await
    .unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
        .fetch_one(&mut sql)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn the_development_transport_is_the_bound_service_and_stays_apart() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let with = router(&store, &services, &SLOTS).await;
    assert_eq!(
        with.development_transport()
            .unwrap()
            .unwrap()
            .model_digest(),
        services.model_digest("development_execution")
    );
    let without = router(&store, &services, &["reflection"]).await;
    assert!(without.development_transport().unwrap().is_none());
}

#[tokio::test]
async fn the_derived_values_follow_the_policy() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let full = router(&store, &services, &SLOTS).await;
    let expected: BTreeMap<_, _> = STAGES
        .into_iter()
        .map(|(stage, slot, _)| (stage, (services.model_digest(slot), sampling_digest())))
        .collect();
    assert_eq!(full.stage_models(), &expected);
    assert!(full.has_ranking());
    let policy = routes(&SLOTS);
    assert_eq!(full.routing_policy_digest(), policy.digest().unwrap());
    // The canonical form written out: rows by routing key name, keys sorted.
    let rows: Vec<String> = [
        ("consolidation", "svc-consolidation"),
        ("development_execution", "svc-development-execution"),
        ("merge", "svc-merge"),
        ("ranking", "svc-ranking"),
        ("reflection", "svc-reflection"),
    ]
    .into_iter()
    .map(|(slot, service)| {
        format!(
            r#"{{"model_digest":"{}","service_id":"{service}","stage":"{slot}"}}"#,
            services.model_digest(slot)
        )
    })
    .collect();
    assert_eq!(
        full.routing_model_digest(),
        hash(format!("[{}]", rows.join(",")).as_bytes())
    );
    let model_digests = SLOTS
        .into_iter()
        .map(|slot| (service_id(slot), services.model_digest(slot)))
        .collect();
    assert_eq!(
        full.routing_model_digest(),
        evo_core::routing::model_digest(&policy, &model_digests).unwrap()
    );
    let prices = SLOTS
        .into_iter()
        .map(|slot| {
            let price = ServicePrice {
                input_micros_per_mtok: 1_500_000,
                output_micros_per_mtok: 2_000_000,
            };
            (service_id(slot), price)
        })
        .collect();
    assert_eq!(
        full.pricing_version(),
        price_set_version(&policy, &prices).unwrap()
    );
    let only = router(&store, &services, &["reflection"]).await;
    assert_eq!(only.stage_models().len(), 2);
}

#[tokio::test]
async fn a_same_priced_replacement_changes_the_pricing_version() {
    let mut services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let before = router(&store, &services, &["reflection"]).await;
    let endpoint = services.fixtures["reflection"].endpoint.clone();
    services.registrations.insert(
        "svc-other".into(),
        registration(
            "svc-other",
            "model-reflection",
            &endpoint,
            None,
            &transport_code_digest(),
        ),
    );
    let after = StageBrokerRouter::new(
        store,
        NAMESPACE,
        &policy(&[("reflection", "svc-other".into())]),
        &services.registrations,
        account(),
    )
    .unwrap();
    assert_ne!(before.pricing_version(), after.pricing_version());
}

/// Builds the router after `change` has spoiled the registration of one slot.
async fn refused(
    slot: &str,
    change: impl FnOnce(&mut BTreeMap<String, ServiceRegistration>, &str),
) -> Error {
    let mut services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    change(&mut services.registrations, &service_id(slot));
    let result = StageBrokerRouter::new(
        store,
        NAMESPACE,
        &routes(&SLOTS),
        &services.registrations,
        account(),
    );
    assert_eq!(services.counts(), services.expected(&[]));
    result.err().unwrap()
}

#[tokio::test]
async fn one_service_that_must_not_send_refuses_the_whole_router() {
    let endpoint = "http://127.0.0.1:9/v1/chat/completions";
    for slot in ["consolidation", "development_execution"] {
        let error = refused(slot, |all, id| {
            let changed = registration(id, "model", endpoint, None, &hash(b"other build"));
            all.insert(id.into(), changed);
        })
        .await;
        assert!(
            matches!(&error, Error::Conflict(code) if code == "routing_service_code_changed"),
            "{error:?}"
        );
        let error = refused(slot, |all, id| {
            all.remove(id);
        })
        .await;
        assert!(matches!(error, Error::NotFound), "{error:?}");
        let error = refused(slot, |all, id| {
            let keyed = registration(
                id,
                "model",
                "https://provider.invalid/v1/chat/completions",
                Some("RSIA_TEST_ROUTER_ABSENT_KEY"),
                &transport_code_digest(),
            );
            all.insert(id.into(), keyed);
        })
        .await;
        assert!(matches!(error, Error::Forbidden), "{error:?}");
        // A registration filed under another service's id.
        let error = refused(slot, |all, id| {
            let other = all["svc-merge"].clone();
            all.insert(id.into(), other);
        })
        .await;
        assert!(
            matches!(&error, Error::Invalid(code) if code == "routing_service_invalid"),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn an_unrouted_entry_filed_under_another_id_refuses_the_router() {
    let error = refused("reflection", |all, _| {
        let other = all["svc-merge"].clone();
        all.insert("svc-unrouted".into(), other);
    })
    .await;
    assert!(
        matches!(&error, Error::Invalid(code) if code == "routing_service_invalid"),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_unrouted_entry_under_its_own_id_is_accepted() {
    let mut services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let spare = registration(
        "svc-unrouted",
        "model-unrouted",
        "http://127.0.0.1:9/v1/chat/completions",
        None,
        &transport_code_digest(),
    );
    services.registrations.insert("svc-unrouted".into(), spare);
    router(&store, &services, &SLOTS).await;
}

#[tokio::test]
async fn the_router_never_shows_a_credential() {
    let mut services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    // Cargo sets this variable for every test process, so no test mutates the
    // environment.
    services.registrations.insert(
        service_id("reflection"),
        registration(
            &service_id("reflection"),
            "model-reflection",
            "https://provider.invalid/v1/chat/completions",
            Some("CARGO_MANIFEST_DIR"),
            &transport_code_digest(),
        ),
    );
    let shown = format!("{:?}", router(&store, &services, &SLOTS).await);
    assert!(shown.contains("StageBrokerRouter"));
    assert!(shown.contains("svc-development-execution"));
    assert!(!shown.contains(env!("CARGO_MANIFEST_DIR")));
}

async fn register_all(store: &Store, services: &Services) {
    let mut session = store.session().await.unwrap();
    for (id, registration) in &services.registrations {
        if session.service_state(&admin(), id).await.unwrap() != ServiceState::Unregistered {
            continue;
        }
        let key = format!("register-{id}");
        session
            .insert_service_registration(
                &admin(),
                id,
                &registration.registration_json,
                &registration.registration_digest,
                &key,
                &hash(key.as_bytes()),
                1,
            )
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
}

async fn retire(store: &Store, slot: &str) {
    let id = service_id(slot);
    let key = format!("retire-{id}");
    let mut session = store.session().await.unwrap();
    session
        .retire_service_registration(&admin(), &id, &key, &hash(key.as_bytes()), 2)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

const RETIRED_REASON: &str = "broker_pre_dispatch_v1.routing_service_retired";

fn assert_retired(response: &ModelResponse, request_id: &str) {
    assert!(
        matches!(
            response,
            ModelResponse::Rejected {
                request_id: refused,
                kind: ModelRejectionKind::Unauthorized,
                reason,
                dispatch: RejectedDispatch::NotDispatched,
            } if refused == request_id && reason == RETIRED_REASON
        ),
        "{response:?}"
    );
}

#[tokio::test]
async fn a_retired_service_leaves_its_slot_retired() {
    for slot in SLOTS {
        let mut services = Services::new(None);
        let (_dir, _path, store) = seeded_store().await;
        let before = router(&store, &services, &SLOTS).await;
        services
            .registrations
            .get_mut(&service_id(slot))
            .unwrap()
            .retired = true;
        let after = router(&store, &services, &SLOTS).await;
        assert_eq!(after.pricing_version(), before.pricing_version());
        assert_eq!(after.routing_model_digest(), before.routing_model_digest());
        assert_eq!(after.stage_models(), before.stage_models());
        assert!(after.has_ranking(), "{slot}");
        match after.development_transport() {
            Err(Error::Conflict(code)) if slot == "development_execution" => {
                assert_eq!(code, "routing_service_retired");
            }
            Ok(Some(_)) if slot != "development_execution" => {}
            other => panic!("{slot}: {:?}", other.map(|transport| transport.is_some())),
        }
        authorize_root(&store, after.pricing_version()).await;
        for (stage, routed, _) in STAGES {
            if routed != slot {
                continue;
            }
            let request = model_request("gone", stage, &services.model_digest(slot));
            let response = after.dispatch(request.clone()).await.unwrap();
            assert_retired(&response, &request.request_id);
        }
        assert_eq!(services.counts(), services.expected(&[]));
        assert!(calls(&store).await.is_empty());
    }
}

#[tokio::test]
async fn a_service_the_store_does_not_hold_gets_no_request() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = StageBrokerRouter::new(
        store.clone(),
        NAMESPACE,
        &routes(&SLOTS),
        &services.registrations,
        account(),
    )
    .unwrap();
    authorize_root(&store, router.pricing_version()).await;
    let request = model_request(
        "unknown",
        ModelStage::Merge,
        &services.model_digest("merge"),
    );
    let bound = CurrentBoundModelRequest::new(
        model_request(
            "unknown-bound",
            ModelStage::Rank,
            &services.model_digest("ranking"),
        ),
        current_compiler_use(&store, 1).await,
    )
    .unwrap();
    let before = untouched(&store).await;
    let response = router.dispatch(request.clone()).await.unwrap();
    assert_wrong_model(&response, &request.request_id);
    let response = router
        .dispatch_compiler_bound(read_bound(&bound))
        .await
        .unwrap();
    assert_wrong_model(&response, "optimizer-unknown-bound");
    assert_eq!(services.counts(), services.expected(&[]));
    assert!(calls(&store).await.is_empty());
    assert_eq!(untouched(&store).await, before);
}

#[tokio::test]
async fn a_retirement_committed_first_stops_every_new_reservation() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let paid = model_request("paid", ModelStage::Merge, &services.model_digest("merge"));
    let first = router.dispatch(paid.clone()).await.unwrap();
    assert_completed(&first, &paid.request_id);
    retire(&store, "merge").await;
    retire(&store, "ranking").await;
    let before = untouched(&store).await;

    let request = model_request("late", ModelStage::Merge, &services.model_digest("merge"));
    let response = router.dispatch(request.clone()).await.unwrap();
    assert_retired(&response, &request.request_id);
    let bound = CurrentBoundModelRequest::new(
        model_request(
            "late-bound",
            ModelStage::Rank,
            &services.model_digest("ranking"),
        ),
        current_compiler_use(&store, 1).await,
    )
    .unwrap();
    let response = router
        .dispatch_compiler_bound(read_bound(&bound))
        .await
        .unwrap();
    assert_retired(&response, "optimizer-late-bound");

    // A settled call is replayed as before, and another stage still serves.
    let again = router.dispatch(paid).await.unwrap();
    assert_eq!(
        serde_json::to_value(&again).unwrap(),
        serde_json::to_value(&first).unwrap()
    );
    assert_eq!(services.counts(), services.expected(&[("merge", 1)]));
    assert_eq!(calls(&store).await.len(), 1);
    assert_eq!(untouched(&store).await.0, before.0);
    assert_eq!(untouched(&store).await.1, before.1);
    let other = model_request(
        "other",
        ModelStage::Consolidate,
        &services.model_digest("consolidation"),
    );
    let response = router.dispatch(other.clone()).await.unwrap();
    assert_completed(&response, &other.request_id);
}

#[tokio::test]
async fn a_settled_bound_call_is_replayed_after_its_service_retired() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let bound = CurrentBoundModelRequest::new(
        model_request(
            "paid-bound",
            ModelStage::Merge,
            &services.model_digest("merge"),
        ),
        current_compiler_use(&store, 1).await,
    )
    .unwrap();
    let first = router
        .dispatch_compiler_bound(read_bound(&bound))
        .await
        .unwrap();
    assert_completed(&first, "optimizer-paid-bound");
    retire(&store, "merge").await;
    let before = untouched(&store).await;
    let again = router
        .dispatch_compiler_bound(read_bound(&bound))
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&again).unwrap(),
        serde_json::to_value(&first).unwrap()
    );
    assert_eq!(services.counts(), services.expected(&[("merge", 1)]));
    assert_eq!(calls(&store).await.len(), 1);
    assert_eq!(untouched(&store).await, before);
}

#[tokio::test]
async fn a_reserved_call_of_a_retired_service_is_released_unsent() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let request = model_request(
        "resumed",
        ModelStage::Merge,
        &services.model_digest("merge"),
    );
    reserve(&store, &request).await;
    retire(&store, "merge").await;
    // The same answer again, now read from the released row.
    for _ in 0..2 {
        let response = router.dispatch(request.clone()).await.unwrap();
        assert_retired(&response, &request.request_id);
    }
    assert_eq!(services.counts(), services.expected(&[]));
    assert_released(&store, &request.request_id, "routing_service_retired", 0).await;
}

/// The registration can be gone from under a router that was built with it.
#[tokio::test]
async fn a_reserved_call_of_an_unregistered_service_is_released_unsent() {
    let services = Services::new(None);
    let (_dir, path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let plain = model_request(
        "resumed",
        ModelStage::Merge,
        &services.model_digest("merge"),
    );
    let bound = CurrentBoundModelRequest::new(
        model_request(
            "resumed-bound",
            ModelStage::Merge,
            &services.model_digest("merge"),
        ),
        current_compiler_use(&store, 1).await,
    )
    .unwrap();
    reserve(&store, &plain).await;
    reserve_bound(&store, &bound).await;
    let raw = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let gone = sqlx::query("DELETE FROM model_service_registrations WHERE service_id=?")
        .bind(service_id("merge"))
        .execute(&raw)
        .await
        .unwrap();
    assert_eq!(gone.rows_affected(), 1);
    raw.close().await;

    let response = router.dispatch(plain.clone()).await.unwrap();
    assert_wrong_model(&response, &plain.request_id);
    assert_released(&store, &plain.request_id, "configuration_mismatch", CAP).await;
    let response = router
        .dispatch_compiler_bound(read_bound(&bound))
        .await
        .unwrap();
    assert_wrong_model(&response, "optimizer-resumed-bound");
    assert_released(
        &store,
        "optimizer-resumed-bound",
        "configuration_mismatch",
        0,
    )
    .await;
    assert_eq!(services.counts(), services.expected(&[]));
}

/// A router built after the retirement has no broker for the slot.
#[tokio::test]
async fn a_router_built_after_the_retirement_releases_the_reservation() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let before = router(&store, &services, &SLOTS).await;
    authorize_root(&store, before.pricing_version()).await;
    let request = model_request(
        "resumed",
        ModelStage::Merge,
        &services.model_digest("merge"),
    );
    reserve(&store, &request).await;
    retire(&store, "merge").await;
    let mut registrations = services.registrations.clone();
    registrations.get_mut(&service_id("merge")).unwrap().retired = true;
    let after = StageBrokerRouter::new(
        store.clone(),
        NAMESPACE,
        &routes(&SLOTS),
        &registrations,
        account(),
    )
    .unwrap();
    let response = after.dispatch(request.clone()).await.unwrap();
    assert_retired(&response, &request.request_id);
    assert_eq!(services.counts(), services.expected(&[]));
    assert_released(&store, &request.request_id, "routing_service_retired", 0).await;
}

#[tokio::test]
async fn a_reserved_bound_call_is_released_when_it_must_not_be_sent() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let compiler = current_compiler_use(&store, 1).await;
    let bound = |name: &str, model: &str| {
        CurrentBoundModelRequest::new(
            model_request(name, ModelStage::Merge, &services.model_digest(model)),
            compiler.clone(),
        )
        .unwrap()
    };
    let (other, late) = (
        bound("other-model", "ranking"),
        bound("retired-late", "merge"),
    );
    reserve_bound(&store, &other).await;
    reserve_bound(&store, &late).await;

    let response = router
        .dispatch_compiler_bound(read_bound(&other))
        .await
        .unwrap();
    assert_wrong_model(&response, "optimizer-other-model");
    assert_released(
        &store,
        "optimizer-other-model",
        "configuration_mismatch",
        CAP,
    )
    .await;

    retire(&store, "merge").await;
    let response = router
        .dispatch_compiler_bound(read_bound(&late))
        .await
        .unwrap();
    assert_retired(&response, "optimizer-retired-late");
    assert_released(
        &store,
        "optimizer-retired-late",
        "routing_service_retired",
        0,
    )
    .await;
    assert_eq!(services.counts(), services.expected(&[]));
}

#[tokio::test]
async fn a_call_reserved_before_the_retirement_is_sent_and_settled() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = Arc::new(router(&store, &services, &SLOTS).await);
    authorize_root(&store, router.pricing_version()).await;
    let (arrived, release) = services.fixtures["merge"].hold_next();
    let digest = services.model_digest("merge");
    let request = model_request("in-flight", ModelStage::Merge, &digest);
    let sending = {
        let (router, request) = (router.clone(), request.clone());
        tokio::spawn(async move { router.dispatch(request).await })
    };
    tokio::task::spawn_blocking(move || arrived.recv().unwrap())
        .await
        .unwrap();
    retire(&store, "merge").await;
    release.send(()).unwrap();
    let response = sending.await.unwrap().unwrap();
    assert_completed(&response, &request.request_id);
    let next = model_request("next", ModelStage::Merge, &digest);
    let response = router.dispatch(next.clone()).await.unwrap();
    assert_retired(&response, &next.request_id);
    let calls = calls(&store).await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].state, BudgetCallState::Finalized);
    assert!(calls[0].execution_closed);
    assert_eq!(services.counts(), services.expected(&[("merge", 1)]));
}

#[tokio::test]
async fn no_provider_answer_reads_as_a_retirement() {
    // The provider's words reach neither the kind nor the reason of a refusal.
    for status in [200, 401, 503] {
        let mut services = Services::new(None);
        let (_dir, _path, store) = seeded_store().await;
        let fixture = Fixture::answering(RETIRED_REASON, status);
        services.registrations.insert(
            "svc-echo".into(),
            registration(
                "svc-echo",
                RETIRED_REASON,
                &fixture.endpoint,
                None,
                &transport_code_digest(),
            ),
        );
        let router = StageBrokerRouter::new(
            store.clone(),
            NAMESPACE,
            &policy(&[
                ("merge", "svc-echo".into()),
                ("reflection", service_id("reflection")),
            ]),
            &services.registrations,
            account(),
        )
        .unwrap();
        register_all(&store, &services).await;
        authorize_root(&store, router.pricing_version()).await;
        let digest = services.registrations["svc-echo"].model_digest.clone();
        let response = router
            .dispatch(model_request("echo", ModelStage::Merge, &digest))
            .await
            .unwrap();
        assert_eq!(fixture.count(), 1);
        match status {
            200 => assert!(
                matches!(response, ModelResponse::Completed { .. }),
                "{response:?}"
            ),
            _ => assert!(
                matches!(response, ModelResponse::Uncertain { .. }),
                "{response:?}"
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// A routed dispatch fits the stack of a worker thread, with room to spare
// ---------------------------------------------------------------------------

/// Every bound entry point of the router, sent from a thread of `kib` KiB.
async fn a_routed_dispatch_fits(kib: usize) {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let stages = [
        (ModelStage::Merge, services.model_digest("merge")),
        (ModelStage::Rank, services.model_digest("ranking")),
        (
            ModelStage::Consolidate,
            services.model_digest("consolidation"),
        ),
    ];
    let bound = bound_requests(&store, stages).await;
    let responses = small_stack::on_stack(kib, || dispatch_all(&router, bound));
    for (response, tag) in responses[1..].iter().zip(["current", "controlled"]) {
        assert_completed(response.as_ref().unwrap(), &format!("optimizer-{tag}"));
    }
    assert_eq!(
        services.counts(),
        services.expected(&[("ranking", 1), ("consolidation", 1)])
    );
    let calls = calls(&store).await;
    assert_eq!(calls.len(), 2);
    assert!(
        calls
            .iter()
            .all(|call| call.state == BudgetCallState::Finalized)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_routed_dispatch_fits_a_two_mib_stack() {
    a_routed_dispatch_fits(small_stack::WORKER_DEFAULT_KIB).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_routed_dispatch_fits_a_one_and_a_half_mib_stack() {
    a_routed_dispatch_fits(small_stack::HALF_AGAIN_UNDER_KIB).await;
}

const REMOTE_ENDPOINT: &str = "https://provider.invalid/v1/chat/completions";
// Cargo sets this variable for every test process, so no test mutates the
// environment.
const PRESENT_KEY: &str = "CARGO_MANIFEST_DIR";

/// The merge service moved to an endpoint outside this machine, and the
/// reflection service left on its fixture.
struct Mixed {
    _dir: tempfile::TempDir,
    store: Store,
    services: Services,
    router: StageBrokerRouter,
    broker: PersistentModelBroker<RoutedServiceTransport>,
    remote: ModelRequest,
}

async fn mixed() -> Mixed {
    let mut services = Services::new(None);
    let remote_id = service_id("merge");
    services.registrations.insert(
        remote_id.clone(),
        registration(
            &remote_id,
            "model-merge",
            REMOTE_ENDPOINT,
            Some(PRESENT_KEY),
            &transport_code_digest(),
        ),
    );
    let (dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &["reflection", "merge"]).await;
    authorize_root(&store, router.pricing_version()).await;
    let transport = RoutedServiceTransport::new(
        NAMESPACE,
        &services.registrations[&remote_id],
        SamplingProfile::TemperatureZeroV1,
        router.pricing_version(),
    )
    .unwrap();
    let config = BrokerConfig {
        billing_scope: SCOPE.into(),
        actor: account().actor,
        currency: "USD".into(),
        pricing_version: router.pricing_version().into(),
        max_cost_micros: CAP,
        lease_seconds: 60,
    };
    let broker = PersistentModelBroker::new(store.clone(), transport, config).unwrap();
    let remote = model_request("remote", ModelStage::Merge, &services.model_digest("merge"));
    Mixed {
        _dir: dir,
        store,
        services,
        router,
        broker,
        remote,
    }
}

#[tokio::test]
async fn the_unbound_entry_point_reaches_loopback_services_only() {
    let mixed = mixed().await;
    let before = untouched(&mixed.store).await;
    let ports: [&dyn ModelPort; 2] = [&mixed.router, &mixed.broker];
    for port in ports {
        let result = port.dispatch(mixed.remote.clone()).await;
        assert!(matches!(result, Err(Error::Forbidden)), "{result:?}");
    }
    assert!(calls(&mixed.store).await.is_empty());
    assert_eq!(untouched(&mixed.store).await, before);

    let local = model_request(
        "local",
        ModelStage::ReflectFailure,
        &mixed.services.model_digest("reflection"),
    );
    let response = mixed.router.dispatch(local.clone()).await.unwrap();
    assert_completed(&response, &local.request_id);
    assert_eq!(
        mixed.services.counts(),
        mixed.services.expected(&[("reflection", 1)])
    );
}

#[tokio::test]
async fn the_unbound_entry_point_leaves_a_reservation_of_a_remote_service_alone() {
    let mixed = mixed().await;
    reserve(&mixed.store, &mixed.remote).await;
    let row = format!("{:?}", calls(&mixed.store).await);
    let before = untouched(&mixed.store).await;
    let ports: [&dyn ModelPort; 2] = [&mixed.router, &mixed.broker];
    for port in ports {
        let result = port.dispatch(mixed.remote.clone()).await;
        assert!(matches!(result, Err(Error::Forbidden)), "{result:?}");
        assert_eq!(format!("{:?}", calls(&mixed.store).await), row);
        assert_eq!(untouched(&mixed.store).await, before);
    }
}

/// The row of `slot` naming another endpoint and credential variable, with both
/// digests recomputed, as a row stored by other rules would be.
fn stored_as(slot: &str, endpoint: &str, key: Option<&str>) -> ServiceRegistration {
    let id = service_id(slot);
    let mut row = registration(
        &id,
        &format!("model-{slot}"),
        REMOTE_ENDPOINT,
        Some(PRESENT_KEY),
        &transport_code_digest(),
    );
    let mut body: Value = serde_json::from_str(&row.registration_json).unwrap();
    body["endpoint"] = json!(endpoint);
    body["credential_environment_key"] = json!(key);
    row.model_digest = model_identity_digest(NAMESPACE, &body).unwrap();
    body["model_digest"] = json!(row.model_digest);
    row.registration_json = body.to_string();
    row.registration_digest = hash(row.registration_json.as_bytes());
    row
}

/// Building the router with such a row in one slot sends and reserves nothing.
async fn assert_stored_row_refused(endpoint: &str, key: Option<&str>) {
    for slot in ["consolidation", "development_execution"] {
        let mut services = Services::new(None);
        services
            .registrations
            .insert(service_id(slot), stored_as(slot, endpoint, key));
        let (_dir, _path, store) = seeded_store().await;
        authorize_root(&store, "price-set").await;
        let error = StageBrokerRouter::new(
            store.clone(),
            NAMESPACE,
            &routes(&SLOTS),
            &services.registrations,
            account(),
        )
        .err();
        assert!(
            matches!(&error, Some(Error::Invalid(code)) if code == "routing_service_invalid"),
            "{endpoint} {key:?}: {error:?}"
        );
        assert!(calls(&store).await.is_empty());
        assert_eq!(services.counts(), services.expected(&[]));
    }
}

#[tokio::test]
async fn a_stored_endpoint_that_no_request_can_name_refuses_the_router() {
    assert_stored_row_refused("https://999.999.999.999/v1", Some(PRESENT_KEY)).await;
}

#[tokio::test]
async fn a_stored_endpoint_that_breaks_the_credential_rule_refuses_the_router() {
    assert_stored_row_refused("http://203.0.113.7:8080/v1", Some(PRESENT_KEY)).await;
    assert_stored_row_refused(REMOTE_ENDPOINT, None).await;
    assert_stored_row_refused("http://127.0.0.1:9/v1", Some(PRESENT_KEY)).await;
}

#[tokio::test]
async fn a_stored_remote_row_within_both_rules_builds_the_router() {
    let mut services = Services::new(None);
    let slot = "consolidation";
    services.registrations.insert(
        service_id(slot),
        stored_as(slot, REMOTE_ENDPOINT, Some(PRESENT_KEY)),
    );
    let (_dir, _path, store) = seeded_store().await;
    router(&store, &services, &SLOTS).await;
}

/// Tightens one limit of the root through the real amendment.
async fn tighten(store: &Store, limit: &str, micros: i64) {
    let mut payload = json!({
        "request_key": format!("tighten-{micros}"),
        "billing_scope": SCOPE,
        "reason": "shrink",
    });
    payload[limit] = json!(micros);
    let request = parse_root_budget_amend(&payload).unwrap();
    let mut session = store.session().await.unwrap();
    session
        .amend_root_budget(&admin(), &request, 10)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn tighten_cap(store: &Store, cap: i64) {
    tighten(store, "new_per_call_cap_micros", cap).await;
}

async fn held(store: &Store, call_id: &str) -> BudgetCallRecord {
    store
        .budget_call(&admin(), SCOPE, call_id)
        .await
        .unwrap()
        .unwrap()
}

/// The two ways into a broker: the unbound request and the bound one.
#[derive(Debug, Clone, Copy)]
enum Entry {
    Plain,
    Bound,
}

const ENTRIES: [Entry; 2] = [Entry::Plain, Entry::Bound];

struct Merge {
    request: ModelRequest,
    bound: Option<ReadBoundModelRequest>,
}

impl Merge {
    async fn new(store: &Store, services: &Services, entry: Entry, tag: &str) -> Self {
        let request = model_request(tag, ModelStage::Merge, &services.model_digest("merge"));
        let bound = match entry {
            Entry::Plain => None,
            Entry::Bound => Some(read_bound(
                &CurrentBoundModelRequest::new(
                    request.clone(),
                    current_compiler_use(store, 1).await,
                )
                .unwrap(),
            )),
        };
        Self { request, bound }
    }

    async fn send(&self, router: &StageBrokerRouter) -> ModelResponse {
        match &self.bound {
            None => router.dispatch(self.request.clone()).await,
            Some(bound) => {
                router
                    .dispatch_compiler_bound(read_bound(&serde_json::to_value(bound).unwrap()))
                    .await
            }
        }
        .unwrap()
    }

    /// The reservation this entry leaves when it stops before the dispatch gate.
    async fn reserve(&self, store: &Store, micros: i64) {
        let artifact = match &self.bound {
            None => {
                BudgetArtifact::from_serializable("rsia.model_request.artifact.v1", &self.request)
            }
            Some(bound) => BudgetArtifact::from_serializable(bound.schema_version.clone(), bound),
        }
        .unwrap();
        let reservation = BudgetCallReservation {
            billing_scope: SCOPE.into(),
            call_id: self.request.request_id.clone(),
            dispatch_group_id: self.request.episode_id.clone(),
            stage: BudgetStage::Merge,
            actual_input_digest: self.request.cache_key_digest.clone(),
            request_artifact: Some(artifact),
            max_cost_micros: micros,
            lease_token: hash(b"interrupted-owner"),
            lease_until: 2,
            now: 1,
        };
        let sources: Vec<_> = RUNS.iter().map(|run| (*run).to_string()).collect();
        let mut session = store.session().await.unwrap();
        session
            .reserve_budget_call_with_sources_typed(&worker(), &reservation, &sources)
            .await
            .unwrap()
            .unwrap();
        session.commit().await.unwrap();
    }
}

fn assert_refused(response: &ModelResponse, code: &str) {
    let ModelResponse::Rejected {
        reason,
        dispatch: RejectedDispatch::NotDispatched,
        ..
    } = response
    else {
        panic!("{response:?}")
    };
    assert_eq!(reason, &format!("broker_pre_dispatch_v1.{code}"));
}

async fn routed_world() -> (
    Services,
    tempfile::TempDir,
    PathBuf,
    Store,
    StageBrokerRouter,
) {
    let services = Services::new(None);
    let (dir, path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    (services, dir, path, store, router)
}

#[tokio::test]
async fn a_new_reservation_takes_the_cap_in_force() {
    for entry in ENTRIES {
        let (services, _dir, _path, store, router) = routed_world().await;
        let before = Merge::new(&store, &services, entry, "before").await;
        assert_completed(&before.send(&router).await, "optimizer-before");
        tighten_cap(&store, CAP / 2).await;
        let after = Merge::new(&store, &services, entry, "after").await;
        assert_completed(&after.send(&router).await, "optimizer-after");
        assert_eq!(held(&store, "optimizer-before").await.reserved_micros, CAP);
        assert_eq!(
            held(&store, "optimizer-after").await.reserved_micros,
            CAP / 2,
            "{entry:?}"
        );
    }
}

#[tokio::test]
async fn a_reserved_call_is_resumed_while_the_cap_still_covers_it() {
    for entry in ENTRIES {
        let (services, _dir, _path, store, router) = routed_world().await;
        let call = Merge::new(&store, &services, entry, "resumed").await;
        call.reserve(&store, CAP - 300).await;
        tighten_cap(&store, CAP - 300).await;
        assert_completed(&call.send(&router).await, "optimizer-resumed");
        assert_eq!(
            held(&store, "optimizer-resumed").await.reserved_micros,
            CAP - 300
        );
        assert_eq!(services.counts(), services.expected(&[("merge", 1)]));
    }
}

#[tokio::test]
async fn a_reserved_call_above_the_cap_is_released_unsent() {
    for entry in ENTRIES {
        let (services, _dir, path, store, router) = routed_world().await;
        let call = Merge::new(&store, &services, entry, "over").await;
        call.reserve(&store, CAP - 300).await;
        tighten_cap(&store, CAP - 301).await;
        assert_refused(&call.send(&router).await, "configuration_mismatch");
        assert_eq!(services.counts(), services.expected(&[]));
        let released = held(&store, "optimizer-over").await;
        assert_eq!(released.state, BudgetCallState::Released, "{entry:?}");
        let root = store.root_budget(&admin(), SCOPE).await.unwrap().unwrap();
        assert_eq!((root.reserved_micros, root.spent_micros), (0, 0));
        let mut sql = sqlx::SqliteConnection::connect_with(
            &sqlx::sqlite::SqliteConnectOptions::new().filename(&path),
        )
        .await
        .unwrap();
        let events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM root_budget_events
             WHERE call_id='optimizer-over' AND event_kind='released'",
        )
        .fetch_one(&mut sql)
        .await
        .unwrap();
        assert_eq!(events, 1);
    }
}

#[tokio::test]
async fn a_call_that_left_reserved_is_replayed_after_the_cap_shrank() {
    for entry in ENTRIES {
        let (services, _dir, _path, store, router) = routed_world().await;
        let paid = Merge::new(&store, &services, entry, "paid").await;
        let first = paid.send(&router).await;
        assert_completed(&first, "optimizer-paid");
        tighten_cap(&store, 1).await;
        let before = untouched(&store).await;
        let again = paid.send(&router).await;
        assert_eq!(
            serde_json::to_value(&again).unwrap(),
            serde_json::to_value(&first).unwrap()
        );
        assert_eq!(services.counts(), services.expected(&[("merge", 1)]));
        assert_eq!(untouched(&store).await, before);
    }
    let services = Services::new(Some("ranking"));
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    let request = model_request("down", ModelStage::Rank, &services.model_digest("ranking"));
    for response_count in 0..2 {
        let response = router.dispatch(request.clone()).await.unwrap();
        assert!(
            matches!(response, ModelResponse::Uncertain { .. }),
            "{response:?}"
        );
        if response_count == 0 {
            tighten_cap(&store, 1).await;
        }
    }
    assert_eq!(services.counts(), services.expected(&[("ranking", 1)]));
}

#[tokio::test]
async fn a_balance_below_the_cap_reserves_nothing() {
    let (services, _dir, _path, store, router) = routed_world().await;
    let first = Merge::new(&store, &services, Entry::Plain, "first").await;
    first.reserve(&store, CAP).await;
    // One micro short of holding a second call at the cap.
    tighten(&store, "new_total_limit_micros", 2 * CAP - 1).await;
    let call = Merge::new(&store, &services, Entry::Plain, "short").await;
    assert_refused(&call.send(&router).await, "root_budget_exhausted");
    assert_eq!(services.counts(), services.expected(&[]));
    assert!(
        store
            .budget_call(&admin(), SCOPE, "optimizer-short")
            .await
            .unwrap()
            .is_none()
    );
}

/// A plan on the root that gives merge `merge_per_call` a call out of a total
/// above zero and consolidation nothing, and the control that attributes calls
/// to it.
async fn bind_stage_plan(
    store: &Store,
    pricing_version: &str,
    merge_per_call: &str,
) -> DevelopmentControlSelector {
    let money = |amount: &str| Money {
        currency: "USD".into(),
        pricing_version: pricing_version.into(),
        amount: amount.into(),
    };
    let mut budget = OptimizationBudgetPlan::unfunded(SCOPE, "software-fixture", "USD").unwrap();
    budget.root_total = money("0.1");
    budget.admin_authorization_receipt_digest = Some(hash(b"fixture-authorization"));
    for stage in &mut budget.stages {
        let (per_call, total) = match stage.stage {
            OptimizationStage::Merge => (merge_per_call, "0.01"),
            _ => ("0", "0"),
        };
        stage.per_call_limit = money(per_call);
        stage.experiment_total = money(total);
    }
    budget.validate().unwrap();
    store
        .bind_root_stage_plan(
            &admin(),
            &RootStagePlanBindRequest {
                billing_scope: SCOPE.into(),
                expected_seq: 0,
                plan: RootStageBudgetPlanV1::from_optimization_budget(budget),
            },
        )
        .await
        .unwrap();
    let mut session = store.session().await.unwrap();
    session
        .record_root_stage_plan_control(
            &admin(),
            SCOPE,
            "development_control",
            "control-1",
            &hash(b"stage-control"),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    DevelopmentControlSelector {
        kind: "development_control".into(),
        namespace: NAMESPACE.into(),
        id: "control-1".into(),
    }
}

async fn send_planned(
    router: &StageBrokerRouter,
    store: &Store,
    request: ModelRequest,
    selector: &DevelopmentControlSelector,
) -> ModelResponse {
    let bound =
        CurrentBoundModelRequest::new(request, current_compiler_use(store, 1).await).unwrap();
    router
        .dispatch_compiler_bound_with_development_control(
            read_bound(&bound),
            Some(selector.clone()),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn under_a_plan_the_smaller_of_the_stage_limit_and_the_cap_is_reserved() {
    let (services, _dir, _path, store, router) = routed_world().await;
    let selector = bind_stage_plan(&store, router.pricing_version(), "0.0006").await;
    let digest = services.model_digest("merge");
    for (tag, cap, reserved) in [("under-plan", CAP, 600), ("under-cap", 400, 400)] {
        if cap != CAP {
            tighten_cap(&store, cap).await;
        }
        let request = model_request(tag, ModelStage::Merge, &digest);
        let id = request.request_id.clone();
        assert_completed(
            &send_planned(&router, &store, request, &selector).await,
            &id,
        );
        assert_eq!(held(&store, &id).await.reserved_micros, reserved);
    }
}

#[tokio::test]
async fn a_stage_the_plan_leaves_out_is_refused_by_the_reservation() {
    let (services, _dir, _path, store, router) = routed_world().await;
    let selector = bind_stage_plan(&store, router.pricing_version(), "0.0006").await;
    let request = model_request(
        "left-out",
        ModelStage::Consolidate,
        &services.model_digest("consolidation"),
    );
    let response = send_planned(&router, &store, request, &selector).await;
    assert_refused(&response, "stage_plan_unallocated");
    assert_eq!(services.counts(), services.expected(&[]));
    assert!(calls(&store).await.is_empty());
}

/// The stage and reason of each stage-plan refusal the ledger holds.
async fn stage_refusals(path: &PathBuf) -> Vec<(String, String)> {
    let mut sql = sqlx::SqliteConnection::connect_with(
        &sqlx::sqlite::SqliteConnectOptions::new().filename(path),
    )
    .await
    .unwrap();
    sqlx::query_as(
        "SELECT json_extract(details, '$.stage'), json_extract(details, '$.reason')
         FROM root_budget_events WHERE event_kind='stage_plan_refused'",
    )
    .fetch_all(&mut sql)
    .await
    .unwrap()
}

/// A plan may give a stage a total and no amount for a single call. The cap in
/// force does not stand in for it: nothing is reserved or sent, and the refusal
/// is recorded once from either entry.
#[tokio::test]
async fn a_stage_with_no_amount_per_call_reserves_and_sends_nothing() {
    for entry in ENTRIES {
        let (services, _dir, path, store, router) = routed_world().await;
        let selector = bind_stage_plan(&store, router.pricing_version(), "0").await;
        let request = model_request("zero", ModelStage::Merge, &services.model_digest("merge"));
        let (response, code) = match entry {
            // The unbound request cannot name the control of a plan.
            Entry::Plain => (
                router.dispatch(request).await.unwrap(),
                "stage_plan_unknown",
            ),
            Entry::Bound => (
                send_planned(&router, &store, request, &selector).await,
                "stage_plan_per_call_exceeded",
            ),
        };
        assert_refused(&response, code);
        assert_eq!(services.counts(), services.expected(&[]));
        assert!(calls(&store).await.is_empty(), "{entry:?}");
        assert_eq!(
            stage_refusals(&path).await,
            [("merge".to_string(), code.to_string())],
            "{entry:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// A reservation covers the most its request can cost at the service
// ---------------------------------------------------------------------------

/// What the fixtures' price makes of a body of `bytes` and a full answer of 64
/// tokens, rounded up to a whole micro.
fn worst_case(bytes: usize) -> i64 {
    i64::try_from((bytes as u64 * 1_500_000 + 64 * 2_000_000).div_ceil(1_000_000)).unwrap()
}

/// The merge request of `tag` with `content`, whose characters take more bytes
/// than one each.
fn worded(services: &Services, tag: &str, content: &str) -> ModelRequest {
    let plain = model_request(tag, ModelStage::Merge, &services.model_digest("merge"));
    let mut input = plain.input.clone();
    input[0].content = content.into();
    ModelRequest::build(
        ModelRequestContext {
            request_id: plain.request_id,
            namespace: plain.namespace,
            purpose: plain.purpose,
            stage: plain.stage,
            episode_id: plain.episode_id,
            step: plain.step,
            attempt: plain.attempt,
            parent_skill_digest: plain.parent_skill_digest,
            bundle_digest: plain.bundle_digest,
            source_closure: plain.source_closure,
            model_digest: plain.model_digest,
            tools_digest: plain.tools_digest,
            rules_digest: plain.rules_digest,
            sampling_digest: plain.sampling_digest,
            revoke_watermark: plain.revoke_watermark,
            max_suggestions: plain.max_suggestions,
        },
        input,
    )
    .unwrap()
}

async fn send_worded(
    router: &StageBrokerRouter,
    store: &Store,
    entry: Entry,
    request: ModelRequest,
) -> ModelResponse {
    match entry {
        Entry::Plain => router.dispatch(request).await,
        Entry::Bound => {
            let use_ = current_compiler_use(store, 1).await;
            let bound = CurrentBoundModelRequest::new(request, use_).unwrap();
            router.dispatch_compiler_bound(read_bound(&bound)).await
        }
    }
    .unwrap()
}

/// The body length the merge fixture read in the last request it received.
fn last_body(services: &Services) -> (usize, usize) {
    let requests = services.fixtures["merge"].requests.lock().unwrap();
    let body = requests.last().unwrap().split_once("\r\n\r\n").unwrap().1;
    (body.len(), body.chars().count())
}

/// Sends `content` once under the whole cap and returns the bound of its body,
/// which every later request with the same content shares.
async fn probed_bound(
    services: &Services,
    store: &Store,
    router: &StageBrokerRouter,
    entry: Entry,
    content: &str,
) -> i64 {
    let probe = worded(services, "probe", content);
    let response = send_worded(router, store, entry, probe).await;
    assert_completed(&response, "optimizer-probe");
    let (bytes, chars) = last_body(services);
    // An odd length leaves a fraction to round up, and characters of several
    // bytes keep the two lengths apart.
    assert!(bytes % 2 == 1 && chars < bytes, "{bytes} {chars}");
    let bound = worst_case(bytes);
    assert!(bound < CAP, "{bound}");
    bound
}

const WORDS: &str = "分析开发证据";

/// The refusal in full: it names neither the body nor the price.
fn assert_uncovered(response: &ModelResponse, call_id: &str) {
    assert_eq!(
        serde_json::to_value(response).unwrap(),
        serde_json::to_value(ModelResponse::Rejected {
            request_id: call_id.into(),
            kind: ModelRejectionKind::Unauthorized,
            reason: "broker_pre_dispatch_v1.configuration_mismatch".into(),
            dispatch: RejectedDispatch::NotDispatched,
        })
        .unwrap()
    );
}

#[tokio::test]
async fn a_cap_at_the_worst_case_sends_and_one_micro_under_it_reserves_nothing() {
    for entry in ENTRIES {
        let (services, _dir, _path, store, router) = routed_world().await;
        let bound = probed_bound(&services, &store, &router, entry, WORDS).await;

        tighten_cap(&store, bound).await;
        let exact = worded(&services, "exact", WORDS);
        let response = send_worded(&router, &store, entry, exact).await;
        assert_completed(&response, "optimizer-exact");
        assert_eq!(held(&store, "optimizer-exact").await.reserved_micros, bound);

        tighten_cap(&store, bound - 1).await;
        let before = untouched(&store).await;
        let rows = calls(&store).await.len();
        let under = worded(&services, "under", WORDS);
        let response = send_worded(&router, &store, entry, under).await;
        assert_uncovered(&response, "optimizer-under");
        assert_eq!(services.counts(), services.expected(&[("merge", 2)]));
        assert_eq!(calls(&store).await.len(), rows, "{entry:?}");
        assert_eq!(untouched(&store).await, before);
    }
}

#[tokio::test]
async fn a_reserved_call_is_sent_only_if_it_holds_the_worst_case() {
    for entry in [Entry::Plain, Entry::Bound] {
        for short in [0, 1] {
            let (services, _dir, _path, store, router) = routed_world().await;
            let bound = probed_bound(&services, &store, &router, entry, WORDS).await;
            let request = worded(&services, "kept", WORDS);
            let call = Merge {
                bound: match entry {
                    Entry::Plain => None,
                    Entry::Bound => Some(read_bound(
                        &CurrentBoundModelRequest::new(
                            request.clone(),
                            current_compiler_use(&store, 1).await,
                        )
                        .unwrap(),
                    )),
                },
                request,
            };
            call.reserve(&store, bound - short).await;
            let response = call.send(&router).await;
            let row = held(&store, "optimizer-kept").await;
            assert_eq!(row.reserved_micros, bound - short);
            if short == 0 {
                assert_completed(&response, "optimizer-kept");
                assert_eq!(services.counts(), services.expected(&[("merge", 2)]));
            } else {
                assert_refused(&response, "configuration_mismatch");
                assert_eq!(row.state, BudgetCallState::Released, "{entry:?}");
                assert_eq!(services.counts(), services.expected(&[("merge", 1)]));
            }
        }
    }
}

/// The ledger's own refusals keep their names when the amount is also below the
/// worst case.
#[tokio::test]
async fn the_worst_case_does_not_rename_a_refusal_of_the_ledger() {
    let (services, _dir, _path, store, router) = routed_world().await;
    let first = Merge::new(&store, &services, Entry::Plain, "first").await;
    first.reserve(&store, CAP).await;
    tighten(&store, "new_total_limit_micros", CAP).await;
    tighten_cap(&store, 1).await;
    let short = Merge::new(&store, &services, Entry::Plain, "short").await;
    assert_refused(&short.send(&router).await, "root_budget_exhausted");

    let (services, _dir, _path, store, router) = routed_world().await;
    let selector = bind_stage_plan(&store, router.pricing_version(), "0.0006").await;
    tighten_cap(&store, 1).await;
    let request = model_request(
        "left-out",
        ModelStage::Consolidate,
        &services.model_digest("consolidation"),
    );
    let response = send_planned(&router, &store, request, &selector).await;
    assert_refused(&response, "stage_plan_unallocated");
    assert_eq!(services.counts(), services.expected(&[]));
}

#[tokio::test]
async fn a_service_priced_at_nothing_is_covered_by_the_smallest_cap() {
    let mut services = Services::new(None);
    let id = service_id("merge");
    let mut row = services.registrations[&id].clone();
    let mut body: Value = serde_json::from_str(&row.registration_json).unwrap();
    let mut payload = body.as_object().unwrap().clone();
    for key in [
        "schema",
        "model_digest",
        "pricing_version",
        "transport_code_digest",
    ] {
        payload.remove(key);
    }
    payload.insert("request_key".into(), json!("register-free"));
    payload.insert(
        "price".into(),
        json!({"currency": "USD", "input_micros_per_mtok": 0, "output_micros_per_mtok": 0}),
    );
    let ServiceRegisterRequest::Register(description) =
        parse_service_register_request(&Value::Object(payload)).unwrap()
    else {
        panic!("registration expected")
    };
    let record = registration_record(NAMESPACE, &description, &transport_code_digest()).unwrap();
    body = serde_json::from_str(&record.registration_json).unwrap();
    assert_eq!(body["price"]["input_micros_per_mtok"], json!(0));
    row.registration_json = record.registration_json;
    row.registration_digest = record.registration_digest;
    row.model_digest = record.model_digest;
    services.registrations.insert(id, row);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS).await;
    authorize_root(&store, router.pricing_version()).await;
    tighten_cap(&store, 1).await;
    let free = Merge::new(&store, &services, Entry::Plain, "free").await;
    assert_completed(&free.send(&router).await, "optimizer-free");
    assert_eq!(held(&store, "optimizer-free").await.reserved_micros, 1);
}
