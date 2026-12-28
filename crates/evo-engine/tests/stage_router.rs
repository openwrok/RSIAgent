//! The per-stage router over registered services: each slot against its own
//! loopback fixture, on one root budget. No external provider and no paid
//! dispatch. The trusted sources and compiler inputs are copied from
//! `broker_bound_recovery_close_v42.rs`.
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{HostCapabilities, SkillSnapshot};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::model_protocol::{ModelProtocolId, routed_sampling_digest_v1};
use evo_core::optimization::{
    ModelInputPart, ModelInputRole, ModelRequest, ModelRequestContext, ModelStage,
    OptimizationTrace, SkillFailureDiagnosis, SkillFailureKind, TraceOutcome,
};
use evo_core::routing::{RoutingPolicy, SamplingProfile, ServicePrice, price_set_version};
use evo_core::skill_edit::{EvidenceRef, skill_snapshot_digest};
use evo_core::{Context, Error, Role, Strategy, hash};
use evo_engine::evidence::{
    StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
};
use evo_engine::formal_authority::{
    CompilerInputRequest, resolve_compiler_inputs, resolve_current_compiler_inputs,
};
use evo_engine::model::{
    BoundModelRequest, CompilerInputUse, CurrentBoundModelRequest, CurrentCompilerInputUse,
    ModelPort, ModelRejectionKind, ModelResponse, ReadBoundModelRequest, RejectedDispatch,
};
use evo_engine::optimization::StepTerminalClass;
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_engine::stage_router::{StageBrokerAccount, StageBrokerRouter};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetArtifact, BudgetCallRecord, BudgetCallReservation, BudgetCallState, BudgetStage,
    RootBudgetAuthorization,
};
use evo_storage::routing::ServiceRegistration;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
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
}

impl Fixture {
    fn new(model: &str, status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let model = model.to_owned();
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
                    "choices": [{"message": {"content": "fixture output"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 5},
                })
                .to_string();
                let body = if status == 200 { body } else { String::new() };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self { endpoint, requests }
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
        max_cost_micros: CAP,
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

fn router(store: &Store, services: &Services, slots: &[&'static str]) -> StageBrokerRouter {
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
    let router = router(&store, &services, &SLOTS);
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
    let router = router(&store, &services, &SLOTS);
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
    let router = router(&store, &services, &["reflection", "development_execution"]);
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
    let router = router(&store, &services, &SLOTS);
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
    let router = router(&store, &services, &SLOTS);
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
    let paid = router(&store, &services, &SLOTS);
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

#[tokio::test]
async fn a_reserved_call_is_recovered_by_the_present_rules() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS);
    authorize_root(&store, router.pricing_version()).await;
    let matching = model_request(
        "resumed",
        ModelStage::Merge,
        &services.model_digest("merge"),
    );
    reserve(&store, &matching).await;
    let response = router.dispatch(matching.clone()).await.unwrap();
    assert_completed(&response, &matching.request_id);

    // A reservation already on the ledger is not judged again for its model.
    let other = model_request(
        "resumed-other",
        ModelStage::Merge,
        &services.model_digest("ranking"),
    );
    reserve(&store, &other).await;
    let response = router.dispatch(other).await.unwrap();
    assert!(
        matches!(response, ModelResponse::Uncertain { .. }),
        "{response:?}"
    );
    assert_eq!(services.counts(), services.expected(&[("merge", 1)]));
    assert_eq!(calls(&store).await.len(), 2);
}

#[tokio::test]
async fn a_failing_slot_is_neither_retried_nor_replaced() {
    let services = Services::new(Some("ranking"));
    let (_dir, _path, store) = seeded_store().await;
    let router = router(&store, &services, &SLOTS);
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
    let router = router(&store, &services, &SLOTS);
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
async fn the_development_transport_is_the_bound_service_and_stays_apart() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let with = router(&store, &services, &SLOTS);
    assert_eq!(
        with.development_transport().unwrap().model_digest(),
        services.model_digest("development_execution")
    );
    let without = router(&store, &services, &["reflection"]);
    assert!(without.development_transport().is_none());
}

#[tokio::test]
async fn the_derived_values_follow_the_policy() {
    let services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let full = router(&store, &services, &SLOTS);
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
    let only = router(&store, &services, &["reflection"]);
    assert_eq!(only.stage_models().len(), 2);
}

#[tokio::test]
async fn a_same_priced_replacement_changes_the_pricing_version() {
    let mut services = Services::new(None);
    let (_dir, _path, store) = seeded_store().await;
    let before = router(&store, &services, &["reflection"]);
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
        let error = refused(slot, |all, id| all.get_mut(id).unwrap().retired = true).await;
        assert!(
            matches!(&error, Error::Conflict(code) if code == "routing_service_retired"),
            "{error:?}"
        );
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
    router(&store, &services, &SLOTS);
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
    let shown = format!("{:?}", router(&store, &services, &SLOTS));
    assert!(shown.contains("StageBrokerRouter"));
    assert!(shown.contains("svc-development-execution"));
    assert!(!shown.contains(env!("CARGO_MANIFEST_DIR")));
}
