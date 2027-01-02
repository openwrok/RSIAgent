//! Reservation source registration, persisted step controls, unified control
//! resolution, lineage traversal, and observation gate
//! (plan2:D-123, plan2:AM-49, plan2:LC-06a).
//! Loopback fixtures only; zero external network requests or paid calls.

#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    ImproverPatch, PatchOp, Profile, ResolvedBundleV3, SkillPatch, SkillSnapshot,
};
use evo_core::evaluation::config_precedence_generator::{
    build_descriptive_catalog, generate_case, parse_case_selector,
};
use evo_core::evaluation::config_precedence_oracle::oracle_answer;
use evo_core::evaluation::{
    Money, OptimizationBudgetPlan, OptimizationStage, RootStageBudgetPlanV1,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{
    ModelInputPart, ModelInputRole, ModelRequest, ModelRequestContext, ModelStage,
    OptimizationTrace, TraceOutcome,
};
use evo_core::routing::{RoutingPolicy, SamplingProfile, ServicePrice, price_set_version};
use evo_core::skill_edit::{EvidenceRef, skill_snapshot_digest};
use evo_core::strategy::{ElasticPolicyV1, ExplorationCapsV1, SimulationContext};
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_engine::broker::{
    BrokerConfig, ModelTransport, PersistentModelBroker, StepSourceRegistration,
    TransportCompletion,
};
use evo_engine::compiler::{compile_current_in_session, persist_current_authenticated_bundle};
use evo_engine::curriculum_profiles::RegisteredPureFunctionProfileV1;
use evo_engine::development::model_projection::{
    ModelProjectionControlV1, ModelProjectionDevelopmentRunner, ModelProjectionTaskV1,
    model_projection_budget_call_id, model_projection_execution_receipt_id,
    model_projection_grader_digest, register_model_projection_control, verify_model_projection_run,
};
use evo_engine::development::projection::{
    ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
    register_config_projection_control_with_stage_plan,
};
use evo_engine::development::{
    CONTROL_KIND, DevelopmentControlV1, DevelopmentEvidenceScope, DevelopmentSide,
    DevelopmentTaskSpecV1, RegisteredTargetInputV1, register_development_control,
    registered_runner_digest, storage_id, typed_receipt_closure,
};
use evo_engine::development_evaluator::{SelectedEvaluator, select_evaluator};
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementJobState, ManagementJobV2, VersionedManagementJob,
};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::exploration::{
    ExplorationDependency, ExplorationWorldV1, RootOpportunity, WorldState,
    exploration_world_storage_id,
};
use evo_engine::formal_authority::{
    CURRENT_BINDING_SCHEMA, CompilerInputRequest, CurrentFormalCompilerInputBinding,
    FrozenCompilerProfileV2, LoadedFrozenCompilerProfile, TypedContentClosure, TypedContentRef,
    resolve_current_compiler_inputs,
};
use evo_engine::model::{
    CurrentBoundModelRequest, CurrentCompilerInputUse, ModelExecutionProvenance, ModelPort,
    ModelRejectionKind, ModelResponse, ReadBoundModelRequest, RejectedDispatch,
};
use evo_engine::optimization::{
    DevRunner, DevelopmentRunReport, DevelopmentRunRequest, ManagementOptimizationRuntime,
    OPTIMIZATION_STAGE_FACT_SCHEMA, OptimizationJournalStage, RoutedOptimizationSettings,
    StageDependency, StageFact, StageFactKind,
};
use evo_engine::release_store::{
    CurrentReleaseCandidateRecord, PersistentRelease, PersistentReleaseState,
    STORED_BINDING_SCHEMA_V2, TypedSourceRef,
};
use evo_engine::routed_transport::RoutedServiceTransport;
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_engine::step_control::{
    ControlReadMode, DevelopmentStepControlV1, MAX_STEP_CONTROL_SOURCES, ResolvedBaseControl,
    SOURCE_REVOKED_CODE, STEP_CONTROL_SCHEMA, StepControlOwner, StepOwnerKind, StepSourceParts,
    load_required_step_control_in_session, parent_source_set_l_in_session, register_step_control,
    resolve_development_control_in_session, verify_step_observation_gate_in_session,
};
use evo_engine::streaming_evaluator::{FixedGraderMethod, FixedGraderSpec};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetCallRef, BudgetCallReservation, BudgetPreDispatchRefusal, BudgetStage,
    RootBudgetAuthorization, RootStagePlanBindRequest, UsageCharge,
};
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::routing::{ServiceRegistration, parse_routing_bind_request};
use evo_storage::sqlx::{self, Connection, SqliteConnection};
use routed_world::{PaidWorld, ROUTED_CAP, ROUTED_SLOTS, RoutingTable, paid_runner, paid_world};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn admin_ctx(ns: &str) -> Context {
    Context::new(ns, "admin", Role::Admin).unwrap()
}

fn dev_selector() -> Value {
    json!({
        "template": "F",
        "layer_count": 2,
        "key_type": "B",
        "placement": "E",
        "seed": 1,
    })
}

fn expected_oracle_json() -> String {
    let case = generate_case(parse_case_selector(&dev_selector()).unwrap()).unwrap();
    format!(
        "ANSWER: {}",
        serde_json::to_string(&oracle_answer(&case).unwrap()).unwrap()
    )
}

fn make_config_control(
    id: &str,
    ns: &str,
    scope: &str,
    root_id: &str,
    env: &str,
    sources: Vec<String>,
) -> ConfigProjectionControlV1 {
    let selector = dev_selector();
    let (profile, materials) = build_descriptive_catalog().unwrap();
    let case = generate_case(parse_case_selector(&selector).unwrap()).unwrap();
    let cluster_id = profile
        .registered_cluster_id_against(&materials, case.task_id())
        .unwrap();
    ConfigProjectionControlV1::registered(
        id,
        ns,
        scope,
        root_id,
        "dev-executor",
        "dev-grader",
        "optimizer",
        format!("manifest-{id}"),
        vec![ConfigProjectionTaskV1::registered(cluster_id, selector).unwrap()],
        env.into(),
        hash(b"rules"),
        hash(b"tools"),
        sources,
        1,
    )
    .unwrap()
}

fn make_model_control(
    id: &str,
    ns: &str,
    scope: &str,
    root_id: &str,
    env: &str,
    sources: Vec<String>,
) -> ModelProjectionControlV1 {
    let selector = dev_selector();
    let (profile, materials) = build_descriptive_catalog().unwrap();
    let case = generate_case(parse_case_selector(&selector).unwrap()).unwrap();
    let cluster_id = profile
        .registered_cluster_id_against(&materials, case.task_id())
        .unwrap();
    ModelProjectionControlV1::registered(
        id,
        ns,
        scope,
        root_id,
        "dev-executor",
        "dev-grader",
        "optimizer",
        format!("manifest-{id}"),
        vec![ModelProjectionTaskV1::registered(cluster_id, selector).unwrap()],
        env.into(),
        hash(b"rules"),
        hash(b"tools"),
        sources,
        1,
    )
    .unwrap()
}

fn make_identity_control(
    id: &str,
    ns: &str,
    scope: &str,
    root_id: &str,
    env: &str,
    sources: Vec<String>,
) -> DevelopmentControlV1 {
    let profile = RegisteredPureFunctionProfileV1::clamp_i64();
    let grader = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let mut control = DevelopmentControlV1 {
        schema_version: DevelopmentControlV1::SCHEMA.into(),
        id: id.into(),
        namespace: ns.into(),
        billing_scope: scope.into(),
        root_budget_id: root_id.into(),
        executor_actor: "dev-executor".into(),
        grader_actor: "dev-grader".into(),
        proposer_actor: "optimizer".into(),
        manifest_id: format!("manifest-{id}"),
        manifest_digest: String::new(),
        tasks: vec![
            DevelopmentTaskSpecV1::registered(
                "task-a",
                "family-a",
                RegisteredTargetInputV1::ClampI64 {
                    value: 2,
                    min: -1,
                    max: 1,
                },
            )
            .unwrap(),
        ],
        environment_digest: env.into(),
        fixed_grader: grader.clone(),
        grader_digest: fingerprint(&grader).unwrap(),
        oracle_digest: profile.oracle_digest,
        target_digest: profile.target_digest,
        runner_digest: registered_runner_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        source_ids: sources,
        evidence_scope: DevelopmentEvidenceScope::RegisteredPureFunctionExecution,
        created_at_unix_seconds: 1,
    };
    control.manifest_digest = control.manifest().unwrap().digest;
    control
}

async fn authorize_root(store: &Store, admin: &Context, scope: &str, root_id: &str, pricing: &str) {
    store
        .authorize_root_budget(
            admin,
            &RootBudgetAuthorization {
                root_budget_id: root_id.into(),
                billing_scope: scope.into(),
                allowed_namespaces: vec![admin.namespace().into()],
                currency: "USD".into(),
                pricing_version: pricing.into(),
                payment_subject: "step-source-registration-test".into(),
                authorization_receipt_digest: hash(b"receipt"),
                per_call_cap_micros: 100_000,
                total_limit_micros: 1_000_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
}

async fn seed_run(store: &Store, admin: &Context, run_id: &str) {
    let host = Context::new(admin.namespace(), "host", Role::Host).unwrap();
    let trace = OptimizationTrace {
        run_id: run_id.into(),
        parent_family: format!("fam-{run_id}"),
        source_digest: hash(run_id.as_bytes()),
        purpose: Purpose::Development,
        outcome: TraceOutcome::Success,
        diagnosis: None,
        excerpt: run_id.into(),
        seed: 1,
    };
    let auth = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: run_id.into(),
            body: run_id.as_bytes().to_vec(),
            parent_family: format!("fam-{run_id}"),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace,
        excerpt_start: 0,
        excerpt_end: run_id.len(),
    };
    store_trace_authority(store, &host, &auth).await.unwrap();
}

fn make_stage_plan_bind(
    scope: &str,
    expected_seq: i64,
    reflection_total: &str,
) -> RootStagePlanBindRequest {
    let money = |amount: &str| Money {
        currency: "USD".into(),
        pricing_version: "v1".into(),
        amount: amount.into(),
    };
    let mut budget =
        OptimizationBudgetPlan::unfunded(scope, "step-source-registration-test", "USD").unwrap();
    budget.root_total = money("1");
    budget.admin_authorization_receipt_digest = Some(hash(b"receipt"));
    for stage in &mut budget.stages {
        let (per_call, total) = match stage.stage {
            OptimizationStage::Reflection => ("0.05", reflection_total),
            OptimizationStage::Ranking | OptimizationStage::DevelopmentExecution => ("0.05", "0.1"),
            _ => ("0", "0"),
        };
        stage.per_call_limit = money(per_call);
        stage.experiment_total = money(total);
    }
    budget.validate().unwrap();
    RootStagePlanBindRequest {
        billing_scope: scope.into(),
        expected_seq,
        plan: RootStageBudgetPlanV1::from_optimization_budget(budget),
    }
}

fn budget_ref_id(ns: &str, scope: &str, call_id: &str) -> String {
    let digest = fingerprint(&("rsia.budget_call_ref.v1", ns, scope, call_id)).unwrap();
    format!("budget-ref-{}", &digest[..32])
}

async fn read_budget_ref(
    store: &Store,
    admin: &Context,
    scope: &str,
    call_id: &str,
) -> BudgetCallRef {
    let id = budget_ref_id(admin.namespace(), scope, call_id);
    let mut s = store.session().await.unwrap();
    let r: BudgetCallRef = s.need(admin, "artifact", &id).await.unwrap();
    s.commit().await.unwrap();
    r
}

async fn read_object_raw(store: &Store, admin: &Context, kind: &str, id: &str) -> Option<String> {
    let mut s = store.session().await.unwrap();
    let row = s.object_row(admin, kind, id).await.unwrap();
    s.commit().await.unwrap();
    row.map(|r| r.body)
}

async fn count_budget_calls(path: &Path) -> i64 {
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    count
}

async fn budget_calls_for_scope(path: &Path, scope: &str) -> Vec<(String, String)> {
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT call_id, stage FROM root_budget_calls WHERE billing_scope=? ORDER BY rowid",
    )
    .bind(scope)
    .fetch_all(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    rows
}

struct RecordingTransport {
    requests: Arc<Mutex<Vec<String>>>,
}

impl RecordingTransport {
    fn new() -> Self {
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait::async_trait]
impl ModelTransport for RecordingTransport {
    fn provenance(&self) -> Option<ModelExecutionProvenance> {
        Some(ModelExecutionProvenance::Fixture)
    }

    async fn execute(
        &self,
        request: &ModelRequest,
        dispatch_id: &str,
    ) -> evo_core::Result<TransportCompletion> {
        let wire = serde_json::to_string(request).unwrap();
        self.requests.lock().unwrap().push(wire);
        Ok(TransportCompletion {
            response_id: format!("resp-{dispatch_id}"),
            provider_request_id: format!("prov-{dispatch_id}"),
            usage_record_id: format!("usage-{dispatch_id}"),
            actual_model_digest: request.model_digest.clone(),
            output: "[]".to_owned(),
            actual_cost_micros: 15,
            currency: "USD".into(),
            pricing_version: "v1".into(),
        })
    }
}

fn sample_model_request(ns: &str, request_id: &str, source_ids: &[&str]) -> ModelRequest {
    let closure: Vec<EvidenceRef> = source_ids
        .iter()
        .map(|id| EvidenceRef {
            id: (*id).to_owned(),
            digest: hash(id.as_bytes()),
        })
        .collect();
    ModelRequest::build(
        ModelRequestContext {
            request_id: request_id.into(),
            namespace: ns.into(),
            purpose: Purpose::Development,
            stage: ModelStage::ReflectSuccess,
            episode_id: "ep-step-reg".into(),
            step: 1,
            attempt: 1,
            parent_skill_digest: hash(b"parent-skill"),
            bundle_digest: hash(b"bundle"),
            source_closure: closure,
            model_digest: hash(b"model"),
            tools_digest: hash(b"tools"),
            rules_digest: hash(b"rules"),
            sampling_digest: hash(b"sampling"),
            revoke_watermark: 1,
            max_suggestions: 4,
        },
        vec![ModelInputPart {
            role: ModelInputRole::User,
            label: "trace".into(),
            content: "sample evidence".into(),
        }],
    )
    .unwrap()
}

struct DevAnswerServer {
    endpoint: String,
    count: Arc<Mutex<usize>>,
}

impl DevAnswerServer {
    fn spawn(answer: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let count = Arc::new(Mutex::new(0));
        let counter = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut bytes = Vec::new();
                let mut buf = [0u8; 4096];
                let req: Value = loop {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&buf[..n]);
                    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&bytes[..pos]);
                        let len = head
                            .lines()
                            .filter_map(|l| l.split_once(':'))
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if bytes.len() >= pos + 4 + len {
                            break serde_json::from_slice(&bytes[pos + 4..pos + 4 + len]).unwrap();
                        }
                    }
                };
                let n = {
                    let mut c = counter.lock().unwrap();
                    *c += 1;
                    *c
                };
                let model = req["model"].as_str().unwrap_or("m");
                let skill = req["messages"][1]["content"].as_str().unwrap_or("");
                let reply = if skill.contains("highest_layer_first") {
                    answer.as_str()
                } else {
                    "ANSWER: wrong"
                };
                let body = json!({
                    "id": format!("chatcmpl-step-dev-{n}"),
                    "model": model,
                    "choices": [{"message": {"content": reply}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                })
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self { endpoint, count }
    }

    fn hits(&self) -> usize {
        *self.count.lock().unwrap()
    }
}

async fn run_opt_job(world: &PaidWorld, table: &RoutingTable, request: Value) -> ManagementJobV2 {
    let runtime = ManagementOptimizationRuntime::routed(
        table.router(&world.store),
        paid_runner(&world.store),
        world.journal.clone(),
        RoutedOptimizationSettings {
            max_suggestions: 8,
            protected_ranges: vec![],
            allow_rank_call: true,
        },
    )
    .unwrap();
    let dispatcher = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(runtime),
    )
    .unwrap();
    let accepted = dispatcher
        .submit(&world.admin, "optimization.step", request)
        .await
        .unwrap();
    let id = accepted.identity().id.to_owned();
    let start = Instant::now();
    loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(&world.admin, &id).await.unwrap()
        else {
            panic!("expected V2 job");
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            return job;
        }
        assert!(start.elapsed() < Duration::from_secs(120), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// 1. Step control persistence: allow & all refusal rules
// ---------------------------------------------------------------------------

#[tokio::test]
async fn step_control_registration_allow_and_all_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("reg.sqlite3")).await.unwrap();
    let admin = admin_ctx("ns-reg");
    let worker = Context::new("ns-reg", "worker", Role::Worker).unwrap();
    let exec_admin = Context::new("ns-reg", "dev-executor", Role::Admin).unwrap();
    let grader_admin = Context::new("ns-reg", "dev-grader", Role::Admin).unwrap();
    authorize_root(&store, &admin, "scope-reg", "root-reg", "v1").await;
    seed_run(&store, &admin, "run-1").await;
    seed_run(&store, &admin, "run-2").await;
    seed_run(&store, &admin, "run-revoked").await;

    let env = hash(b"env");
    let base = make_config_control("base-ok", "ns-reg", "scope-reg", "root-reg", &env, vec![]);
    let (base_digest, binding_v1) = register_config_projection_control_with_stage_plan(
        &admin,
        &store,
        base.clone(),
        &make_stage_plan_bind("scope-reg", 0, "0.2"),
    )
    .await
    .unwrap();

    // Base control with non-empty source_ids cannot be wrapped by a step control.
    let base_with_sources = make_config_control(
        "base-has-src",
        "ns-reg",
        "scope-reg",
        "root-reg",
        &env,
        vec!["run-1".into()],
    );
    let base_with_src_digest =
        register_config_projection_control(&admin, &store, base_with_sources.clone())
            .await
            .unwrap();
    let step_bad_base = DevelopmentStepControlV1::build(
        "ns-reg",
        &base_with_sources.id,
        &base_with_src_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-bad-base".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-1".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let err = register_step_control(&store, &admin, &step_bad_base)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(msg) if msg.contains("control_sources")),
        "base control with sources must refuse: {err:?}"
    );
    assert!(
        read_object_raw(
            &store,
            &admin,
            "artifact",
            &storage_id(CONTROL_KIND, &step_bad_base.id).unwrap()
        )
        .await
        .is_none()
    );

    // Valid step control over base-ok.
    let step = DevelopmentStepControlV1::build(
        "ns-reg",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-ok-1".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-1".into()],
            closure_sources: vec![],
            in_use_sources: vec!["run-2".into()],
            parent_sources: vec![],
        },
    )
    .unwrap();

    // Non-admin, executor-admin, and grader-admin are all refused with zero writes.
    for actor in [&worker, &exec_admin, &grader_admin] {
        assert!(matches!(
            register_step_control(&store, actor, &step).await,
            Err(Error::Forbidden)
        ));
    }
    assert!(
        read_object_raw(
            &store,
            &admin,
            "artifact",
            &storage_id(CONTROL_KIND, &step.id).unwrap()
        )
        .await
        .is_none()
    );

    // Wrong base_control_digest is refused.
    let mut bad_digest_step = step.clone();
    bad_digest_step.base_control_digest = hash(b"wrong-base-digest");
    assert!(matches!(
        register_step_control(&store, &admin, &bad_digest_step).await,
        Err(Error::Conflict(_))
    ));

    // >256 sources fails admission limit (lineage_limit_exceeded) with zero writes.
    let too_many: Vec<String> = (0..=MAX_STEP_CONTROL_SOURCES)
        .map(|i| format!("run-limit-{i:03}"))
        .collect();
    let over_limit_step = DevelopmentStepControlV1::build(
        "ns-reg",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-over-256".into(),
        },
        &StepSourceParts {
            run_ids: too_many,
            ..Default::default()
        },
    )
    .unwrap();
    let err = register_step_control(&store, &admin, &over_limit_step)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(msg) if msg == "lineage_limit_exceeded"),
        "expected lineage_limit_exceeded, got {err:?}"
    );
    assert!(
        read_object_raw(
            &store,
            &admin,
            "artifact",
            &storage_id(CONTROL_KIND, &over_limit_step.id).unwrap()
        )
        .await
        .is_none()
    );

    // Revoked source refuses with source_revoked and zero writes.
    LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-revoked".into(),
        },
        "test-revoke",
        10,
    )
    .await
    .unwrap();
    let step_revoked = DevelopmentStepControlV1::build(
        "ns-reg",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-revoked".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-1".into(), "run-revoked".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let err = register_step_control(&store, &admin, &step_revoked)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(msg) if msg == SOURCE_REVOKED_CODE),
        "expected source_revoked, got {err:?}"
    );

    // Happy path: persists envelope, base edge, run edges, stage plan relation, and audit.
    let step_digest = register_step_control(&store, &admin, &step).await.unwrap();
    assert_eq!(step_digest, fingerprint(&step).unwrap());
    // Byte-equal replay succeeds idempotently.
    let replay_digest = register_step_control(&store, &admin, &step).await.unwrap();
    assert_eq!(replay_digest, step_digest);

    // Differing bytes under the same owner/id are refused.
    let differing = DevelopmentStepControlV1::build(
        "ns-reg",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-ok-1".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-1".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(differing.id, step.id);
    assert!(matches!(
        register_step_control(&store, &admin, &differing).await,
        Err(Error::Conflict(_))
    ));

    // Nested step control (base is another step control) is refused.
    let nested = DevelopmentStepControlV1::build(
        "ns-reg",
        &step.id,
        &step_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-nested".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-1".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(
        register_step_control(&store, &admin, &nested).await,
        Err(Error::Conflict(_))
    ));

    // Check stage plan relation and dependency edges persisted atomically.
    let mut s = store.session().await.unwrap();
    let plan_rel = s
        .root_stage_plan_control_ref(&admin, CONTROL_KIND, &step.id)
        .await
        .unwrap()
        .expect("step control must be bound to active stage plan");
    assert_eq!(plan_rel.binding_seq, binding_v1.seq);
    assert_eq!(plan_rel.plan_digest, binding_v1.plan_digest);
    assert_eq!(plan_rel.control_digest, step_digest);
    let step_sid = storage_id(CONTROL_KIND, &step.id).unwrap();
    let base_sid = storage_id(CONTROL_KIND, &base.id).unwrap();
    let edges = s
        .outgoing_edges_bounded(&admin, "artifact", &step_sid, 32)
        .await
        .unwrap();
    assert!(edges.contains(&("artifact".to_owned(), base_sid)));
    assert!(edges.contains(&("run".to_owned(), "run-1".to_owned())));
    assert!(edges.contains(&("run".to_owned(), "run-2".to_owned())));
    // Rebind active stage plan to a newer version -> stale base control must refuse.
    s.bind_root_stage_plan(
        &admin,
        &make_stage_plan_bind("scope-reg", binding_v1.seq, "0.25"),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    let step_stale_plan = DevelopmentStepControlV1::build(
        "ns-reg",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-stale-plan".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-1".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let err = register_step_control(&store, &admin, &step_stale_plan)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(msg) if msg.contains("control_stage_plan")),
        "stale stage plan base control must refuse: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 2. Unified control resolution: revoked vs corrupt vs accounting read-only
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unified_control_resolution_separates_revoked_corrupt_and_accounting_readonly() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("resolve.sqlite3"))
        .await
        .unwrap();
    let admin = admin_ctx("ns-res");
    authorize_root(&store, &admin, "scope-res", "root-res", "v1").await;
    seed_run(&store, &admin, "run-a").await;
    seed_run(&store, &admin, "run-b").await;
    let env = hash(b"env");

    let cfg_base = make_config_control("cfg-base", "ns-res", "scope-res", "root-res", &env, vec![]);
    let cfg_digest = register_config_projection_control(&admin, &store, cfg_base.clone())
        .await
        .unwrap();
    let mdl_base = make_model_control("mdl-base", "ns-res", "scope-res", "root-res", &env, vec![]);
    let mdl_digest = register_model_projection_control(&admin, &store, mdl_base.clone())
        .await
        .unwrap();
    let id_base = make_identity_control(
        "id-base",
        "ns-res",
        "scope-res",
        "root-res",
        &env,
        vec!["run-a".into()],
    );
    let _id_digest = register_development_control(&admin, &store, id_base.clone())
        .await
        .unwrap();

    let cfg_step = DevelopmentStepControlV1::build(
        "ns-res",
        &cfg_base.id,
        &cfg_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "j-cfg".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-a".into()],
            parent_sources: vec!["run-b".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let mdl_step = DevelopmentStepControlV1::build(
        "ns-res",
        &mdl_base.id,
        &mdl_digest,
        StepControlOwner {
            kind: StepOwnerKind::World,
            id: "w-mdl".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-a".into()],
            ..Default::default()
        },
    )
    .unwrap();
    register_step_control(&store, &admin, &cfg_step)
        .await
        .unwrap();
    register_step_control(&store, &admin, &mdl_step)
        .await
        .unwrap();

    // Unified evaluator selection resolves step controls AND legacy base controls.
    match select_evaluator(&store, &admin, &cfg_step.id)
        .await
        .unwrap()
    {
        SelectedEvaluator::ConfigProjection(c) => {
            assert_eq!(c.id, cfg_step.id);
            assert_eq!(c.source_ids, vec!["run-a", "run-b"]);
        }
        other => panic!("expected ConfigProjection, got {other:?}"),
    }
    match select_evaluator(&store, &admin, &mdl_step.id)
        .await
        .unwrap()
    {
        SelectedEvaluator::ModelProjection(c) => {
            assert_eq!(c.id, mdl_step.id);
            assert_eq!(c.source_ids, vec!["run-a"]);
        }
        other => panic!("expected ModelProjection, got {other:?}"),
    }
    match select_evaluator(&store, &admin, &id_base.id).await.unwrap() {
        SelectedEvaluator::IdentityOnly(c) => {
            assert_eq!(c.id, id_base.id);
            assert_eq!(c.source_ids, vec!["run-a"]);
        }
        other => panic!("expected IdentityOnly, got {other:?}"),
    }

    // Required step control refuses missing id AND base control id as Conflict (not NotFound or source_revoked).
    {
        let mut s = store.session().await.unwrap();
        let err = load_required_step_control_in_session(
            &mut s,
            &admin,
            "missing-step-ctl",
            ControlReadMode::RequireLiveSources,
        )
        .await
        .unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m != SOURCE_REVOKED_CODE));

        let err = load_required_step_control_in_session(
            &mut s,
            &admin,
            &cfg_base.id,
            ControlReadMode::RequireLiveSources,
        )
        .await
        .unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m != SOURCE_REVOKED_CODE));
        s.commit().await.unwrap();
    }

    // Corrupt step control (tampered base_control_digest) -> Conflict, NEVER source_revoked.
    let bad_digest_step = DevelopmentStepControlV1::build(
        "ns-res",
        &cfg_base.id,
        &hash(b"tampered-digest"),
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "j-tampered-digest".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-a".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let bad_sid = storage_id(CONTROL_KIND, &bad_digest_step.id).unwrap();
    {
        let mut s = store.session().await.unwrap();
        s.put(
            &admin,
            "artifact",
            &bad_sid,
            admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": bad_sid,
                "record_kind": CONTROL_KIND,
                "payload": bad_digest_step,
            }),
        )
        .await
        .unwrap();
        let err = resolve_development_control_in_session(
            &mut s,
            &admin,
            &bad_digest_step.id,
            ControlReadMode::AccountingReadOnly,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, Error::Conflict(m) if m != SOURCE_REVOKED_CODE),
            "tampered digest must be Conflict (not source_revoked): {err:?}"
        );
        s.commit().await.unwrap();
    }

    // Revoking run-b (listed in cfg_step.source_ids) + running cleanup:
    // - Cleanup retains cfg_step metadata (keep_metadata, NOT redacted).
    // - RequireLiveSources & select_evaluator fail with source_revoked.
    // - AccountingReadOnly SUCCEEDS (settlement/reconciliation/accounting).
    let revoke_status = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-b".into(),
        },
        "test-revoke-b",
        20,
    )
    .await
    .unwrap();
    let cleanup = LifecycleStore::cleanup_step(&admin, &store, &revoke_status.job_id, 64, 21)
        .await
        .unwrap();
    assert_eq!(cleanup.state, CleanupState::Complete, "{cleanup:?}");
    let kept_raw = read_object_raw(
        &store,
        &admin,
        "artifact",
        &storage_id(CONTROL_KIND, &cfg_step.id).unwrap(),
    )
    .await
    .expect("step control must be kept as metadata after revocation cleanup");
    assert!(
        kept_raw.contains(STEP_CONTROL_SCHEMA) && !kept_raw.contains("rsia.redacted.v1"),
        "step control must not be rewritten to rsia.redacted.v1: {kept_raw}"
    );
    let err = select_evaluator(&store, &admin, &cfg_step.id)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(m) if m == SOURCE_REVOKED_CODE),
        "revoked source must fail RequireLiveSources with source_revoked: {err:?}"
    );
    {
        let mut s = store.session().await.unwrap();
        let accounting = resolve_development_control_in_session(
            &mut s,
            &admin,
            &cfg_step.id,
            ControlReadMode::AccountingReadOnly,
        )
        .await
        .unwrap();
        assert_eq!(accounting.control_id, cfg_step.id);
        assert_eq!(accounting.source_ids, vec!["run-a", "run-b"]);
        assert!(matches!(
            accounting.base,
            ResolvedBaseControl::ConfigProjection(_)
        ));
        s.commit().await.unwrap();
    }

    // A step control whose stored body IS rsia.redacted.v1 returns source_revoked.
    let redacted_id = "devstepctl-00000000000000000000000000000001";
    let redacted_sid = storage_id(CONTROL_KIND, redacted_id).unwrap();
    {
        let mut s = store.session().await.unwrap();
        s.put(
            &admin,
            "artifact",
            &redacted_sid,
            admin.actor(),
            &json!({
                "schema_version": "rsia.redacted.v1",
                "id": redacted_sid,
                "state": "source_revoked",
            }),
        )
        .await
        .unwrap();
        let err = resolve_development_control_in_session(
            &mut s,
            &admin,
            redacted_id,
            ControlReadMode::RequireLiveSources,
        )
        .await
        .unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m == SOURCE_REVOKED_CODE));
        s.commit().await.unwrap();
    }
}

// ---------------------------------------------------------------------------
// 3. Broker reservation source registration: exact step.source_ids, byte-equal
//    request/digests, and refusal on rewriting same budget-ref with altered sources
// ---------------------------------------------------------------------------

#[tokio::test]
async fn broker_reservation_registers_step_sources_with_byte_identical_request_and_refuses_rewrite()
{
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let store_a = Store::open(&dir_a.path().join("a.sqlite3")).await.unwrap();
    let store_b = Store::open(&dir_b.path().join("b.sqlite3")).await.unwrap();
    let admin = admin_ctx("ns-brk");
    let worker = Context::new("ns-brk", "optimizer", Role::Worker).unwrap();
    let env = hash(b"env");

    for store in [&store_a, &store_b] {
        authorize_root(store, &admin, "scope-brk", "root-brk", "v1").await;
        for run in [
            "run-sel-1",
            "run-closure-1",
            "run-in-use-1",
            "run-parent-l-1",
        ] {
            seed_run(store, &admin, run).await;
        }
    }

    // Store B registers a step control with lineage/closure/in-use sources beyond request.source_closure.
    let base = make_config_control("base-brk", "ns-brk", "scope-brk", "root-brk", &env, vec![]);
    let base_digest = register_config_projection_control(&admin, &store_b, base.clone())
        .await
        .unwrap();
    let step = DevelopmentStepControlV1::build(
        "ns-brk",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-brk-1".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-sel-1".into()],
            closure_sources: vec!["run-closure-1".into()],
            in_use_sources: vec!["run-in-use-1".into()],
            parent_sources: vec!["run-parent-l-1".into()],
        },
    )
    .unwrap();
    register_step_control(&store_b, &admin, &step)
        .await
        .unwrap();

    // Exact same ModelRequest (only request.source_closure = ["run-sel-1"]).
    let req = sample_model_request("ns-brk", "call-byte-eq-1", &["run-sel-1"]);
    let cfg = BrokerConfig {
        billing_scope: "scope-brk".into(),
        actor: "optimizer".into(),
        currency: "USD".into(),
        pricing_version: "v1".into(),
        max_cost_micros: 1_000,
        lease_seconds: 60,
    };

    let transport_a = RecordingTransport::new();
    let captured_a = transport_a.requests.clone();
    let broker_a = PersistentModelBroker::new(store_a.clone(), transport_a, cfg.clone()).unwrap();

    let transport_b = RecordingTransport::new();
    let captured_b = transport_b.requests.clone();
    let broker_b = PersistentModelBroker::new(store_b.clone(), transport_b, cfg)
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::RequiredStepControl {
            step_control_id: step.id.clone(),
            required_parent_sources: vec!["run-parent-l-1".into()],
        });

    let resp_a = broker_a.dispatch(req.clone()).await.unwrap();
    let resp_b = broker_b.dispatch(req.clone()).await.unwrap();
    assert!(matches!(resp_a, ModelResponse::Completed { .. }));
    assert!(matches!(resp_b, ModelResponse::Completed { .. }));

    // 1. LC-06a assertion: wire request bytes, input_digest, cache_key_digest,
    //    and stored request_artifact are byte-for-byte identical with vs without step registration.
    assert_eq!(*captured_a.lock().unwrap(), *captured_b.lock().unwrap());
    let call_a = store_a
        .budget_call(&worker, "scope-brk", &req.request_id)
        .await
        .unwrap()
        .unwrap();
    let call_b = store_b
        .budget_call(&worker, "scope-brk", &req.request_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(call_a.actual_input_digest, call_b.actual_input_digest);
    assert_eq!(call_a.request_artifact, call_b.request_artifact);

    // 2. LC-06a assertion: budget-ref in Store B registers exact step.source_ids (all 4 runs).
    let ref_a = read_budget_ref(&store_a, &admin, "scope-brk", &req.request_id).await;
    let ref_b = read_budget_ref(&store_b, &admin, "scope-brk", &req.request_id).await;
    assert_eq!(ref_a.source_ids, vec!["run-sel-1"]);
    assert_eq!(ref_b.source_ids, step.source_ids);
    assert_eq!(
        ref_b.source_ids,
        vec![
            "run-closure-1",
            "run-in-use-1",
            "run-parent-l-1",
            "run-sel-1"
        ]
    );

    // 3. LC-06a assertion: rewriting the same budget-ref with different sources
    //    refuses with SourceClosureChanged and leaves original budget-ref unchanged.
    let ref_id = budget_ref_id("ns-brk", "scope-brk", &req.request_id);
    let raw_before = read_object_raw(&store_b, &admin, "artifact", &ref_id)
        .await
        .unwrap();
    let rewrite_req = BudgetCallReservation {
        billing_scope: "scope-brk".into(),
        call_id: req.request_id.clone(),
        dispatch_group_id: req.episode_id.clone(),
        stage: BudgetStage::Reflection,
        actual_input_digest: call_b.actual_input_digest.clone(),
        request_artifact: call_b.request_artifact.clone(),
        max_cost_micros: call_b.reserved_micros,
        lease_token: call_b.lease_token.clone(),
        lease_until: call_b.lease_until,
        now: 10,
    };
    let mut s = store_b.session().await.unwrap();
    let err = s
        .reserve_budget_call_with_sources_typed(&worker, &rewrite_req, &["run-sel-1".into()])
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err, BudgetPreDispatchRefusal::SourceClosureChanged);
    s.commit().await.unwrap();
    let raw_after = read_object_raw(&store_b, &admin, "artifact", &ref_id)
        .await
        .unwrap();
    assert_eq!(raw_before, raw_after);
}

// ---------------------------------------------------------------------------
// 4. Broker refusals: missing/corrupt step control, Stop decision, containment
//    mismatch, and revoked lineage source -> 0 reservations & 0 calls
// ---------------------------------------------------------------------------

#[tokio::test]
async fn broker_refuses_missing_corrupt_stop_containment_and_revoked_lineage_with_zero_calls() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("refuse.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = admin_ctx("ns-ref");
    let env = hash(b"env");
    authorize_root(&store, &admin, "scope-ref", "root-ref", "v1").await;
    for run in ["run-sel-1", "run-missing-from-step", "run-lineage-rev"] {
        seed_run(&store, &admin, run).await;
    }

    let base = make_config_control("base-ref", "ns-ref", "scope-ref", "root-ref", &env, vec![]);
    let base_digest = register_config_projection_control(&admin, &store, base.clone())
        .await
        .unwrap();
    let step = DevelopmentStepControlV1::build(
        "ns-ref",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-ref-1".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-sel-1".into()],
            parent_sources: vec!["run-lineage-rev".into()],
            ..Default::default()
        },
    )
    .unwrap();
    register_step_control(&store, &admin, &step).await.unwrap();

    // Also plant a corrupt step control with mismatched base_control_digest.
    let corrupt_step = DevelopmentStepControlV1::build(
        "ns-ref",
        &base.id,
        &hash(b"wrong-digest"),
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-ref-corrupt".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-sel-1".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let corrupt_sid = storage_id(CONTROL_KIND, &corrupt_step.id).unwrap();
    {
        let mut s = store.session().await.unwrap();
        s.put(
            &admin,
            "artifact",
            &corrupt_sid,
            admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": corrupt_sid,
                "record_kind": CONTROL_KIND,
                "payload": corrupt_step,
            }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    let cfg = BrokerConfig {
        billing_scope: "scope-ref".into(),
        actor: "optimizer".into(),
        currency: "USD".into(),
        pricing_version: "v1".into(),
        max_cost_micros: 1_000,
        lease_seconds: 60,
    };
    let req_ok = sample_model_request("ns-ref", "call-ref-1", &["run-sel-1"]);
    let req_extra = sample_model_request(
        "ns-ref",
        "call-ref-extra",
        &["run-sel-1", "run-missing-from-step"],
    );

    let conflict_cases: Vec<(&str, StepSourceRegistration, ModelRequest)> = vec![
        (
            "missing step control",
            StepSourceRegistration::RequiredStepControl {
                step_control_id: "devstepctl-00000000000000000000000000000099".into(),
                required_parent_sources: vec![],
            },
            req_ok.clone(),
        ),
        (
            "base control id instead of step control",
            StepSourceRegistration::RequiredStepControl {
                step_control_id: base.id.clone(),
                required_parent_sources: vec![],
            },
            req_ok.clone(),
        ),
        (
            "corrupt step control",
            StepSourceRegistration::RequiredStepControl {
                step_control_id: corrupt_step.id.clone(),
                required_parent_sources: vec![],
            },
            req_ok.clone(),
        ),
        (
            "Stop decision forbidden",
            StepSourceRegistration::StopDecisionForbidden,
            req_ok.clone(),
        ),
        (
            "request source_closure outside step.source_ids",
            StepSourceRegistration::RequiredStepControl {
                step_control_id: step.id.clone(),
                required_parent_sources: vec![],
            },
            req_extra,
        ),
        (
            "parent lineage L outside step.source_ids",
            StepSourceRegistration::RequiredStepControl {
                step_control_id: step.id.clone(),
                required_parent_sources: vec!["run-missing-from-step".into()],
            },
            req_ok.clone(),
        ),
    ];

    for (label, reg, req) in conflict_cases {
        let transport = RecordingTransport::new();
        let captured = transport.requests.clone();
        let broker = PersistentModelBroker::new(store.clone(), transport, cfg.clone())
            .unwrap()
            .with_step_source_registration(reg);
        let err = broker.dispatch(req).await.unwrap_err();
        assert!(
            matches!(&err, Error::Conflict(m) if m != SOURCE_REVOKED_CODE),
            "{label}: expected Conflict (not source_revoked), got {err:?}"
        );
        assert!(captured.lock().unwrap().is_empty(), "{label}: 0 calls");
        assert_eq!(count_budget_calls(&path).await, 0, "{label}: 0 rows");
    }

    // Revoking run-lineage-rev (NOT in request.source_closure, only in step.source_ids)
    // refuses with SourceRevoked, 0 reservations, 0 calls.
    LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-lineage-rev".into(),
        },
        "test-revoke-lineage",
        30,
    )
    .await
    .unwrap();
    let transport = RecordingTransport::new();
    let captured = transport.requests.clone();
    let broker = PersistentModelBroker::new(store.clone(), transport, cfg)
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::RequiredStepControl {
            step_control_id: step.id.clone(),
            required_parent_sources: vec!["run-lineage-rev".into()],
        });
    let resp = broker.dispatch(req_ok).await.unwrap();
    match resp {
        ModelResponse::Rejected {
            kind: ModelRejectionKind::Unauthorized,
            reason,
            dispatch: RejectedDispatch::NotDispatched,
            ..
        } => {
            assert!(
                reason.contains("source_revoked"),
                "expected source_revoked refusal, got {reason}"
            );
        }
        other => panic!("expected SourceRevoked rejection, got {other:?}"),
    }
    assert!(captured.lock().unwrap().is_empty());
    assert_eq!(count_budget_calls(&path).await, 0);
}

// ---------------------------------------------------------------------------
// 5. ImproverWorld reservation source registration & refusals
// ---------------------------------------------------------------------------

#[tokio::test]
async fn improver_world_reservation_registers_world_runs_and_refuses_mismatch_or_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("imp.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = admin_ctx("ns-imp");
    authorize_root(&store, &admin, "scope-imp", "root-imp", "v1").await;
    for run in ["run-w1", "run-w2", "run-w3"] {
        seed_run(&store, &admin, run).await;
    }

    let parent_skill_digest = skill_snapshot_digest(&SkillSnapshot::empty()).unwrap();
    let parent_bundle = hash(b"parent-bundle");
    let environment = hash(b"environment");
    let model = hash(b"model");
    let tools = hash(b"tools");
    let grader = hash(b"grader");
    let rules = hash(b"rules");
    let context_signature = fingerprint(&(
        &parent_skill_digest,
        &parent_bundle,
        &environment,
        &model,
        &tools,
        &grader,
        &rules,
        1u64,
    ))
    .unwrap();
    let world = ExplorationWorldV1 {
        schema_version: ExplorationWorldV1::SCHEMA.into(),
        id: "world-imp-1".into(),
        approved_parent_digest: hash(b"approved-parent"),
        context_signature,
        parent_skill_digest,
        parent_bundle_digest: parent_bundle,
        environment_digest: environment,
        model_digest: model,
        tools_digest: tools,
        grader_digest: grader,
        rules_digest: rules,
        source_watermark: 1,
        caps: ExplorationCapsV1::online(),
        policy: ElasticPolicyV1::default(),
        simulation: SimulationContext::Online { fixed_seed: 7 },
        root_opportunities: vec![RootOpportunity {
            root_slot: 1,
            branch_seq: 1,
            action_seq: 1,
            estimated_cost_upper_micros: 10,
        }],
        dependencies: vec![
            ExplorationDependency {
                kind: "run".into(),
                id: "run-w2".into(),
            },
            ExplorationDependency {
                kind: "run".into(),
                id: "run-w1".into(),
            },
        ],
        successor_cost_upper_micros: 10,
        initial_baseline_quality_micros: 500_000,
        remaining_root_micros: 1_000,
        remaining_recovery_dispatches: 2,
        state: WorldState::Collecting,
        node_ids: vec![],
        dispatch_ids: vec![],
        history_ids: vec![],
        current_branch_seq: None,
        current_branch_focus_actions: 0,
        decision_round: 0,
        waits: vec![],
    };
    let world_sid = exploration_world_storage_id(&world.id).unwrap();
    {
        let mut s = store.session().await.unwrap();
        s.put(
            &admin,
            "artifact",
            &world_sid,
            admin.actor(),
            &json!({
                "schema_version": "rsia.exploration_artifact_envelope.v1",
                "id": world_sid,
                "record_kind": "exploration_world_v1",
                "payload": world,
            }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    let cfg = BrokerConfig {
        billing_scope: "scope-imp".into(),
        actor: "optimizer".into(),
        currency: "USD".into(),
        pricing_version: "v1".into(),
        max_cost_micros: 1_000,
        lease_seconds: 60,
    };

    // Subset, superset, and missing world_id all refuse with Conflict, 0 rows, 0 calls.
    for (world_id, req) in [
        (
            "world-imp-1",
            sample_model_request("ns-imp", "call-imp-sub", &["run-w1"]),
        ),
        (
            "world-imp-1",
            sample_model_request("ns-imp", "call-imp-sup", &["run-w1", "run-w2", "run-w3"]),
        ),
        (
            "world-does-not-exist",
            sample_model_request("ns-imp", "call-imp-miss", &["run-w1", "run-w2"]),
        ),
    ] {
        let transport = RecordingTransport::new();
        let captured = transport.requests.clone();
        let broker = PersistentModelBroker::new(store.clone(), transport, cfg.clone())
            .unwrap()
            .with_step_source_registration(StepSourceRegistration::ImproverWorld {
                world_id: world_id.into(),
            });
        assert!(matches!(
            broker.dispatch(req).await,
            Err(Error::Conflict(_))
        ));
        assert!(captured.lock().unwrap().is_empty());
        assert_eq!(count_budget_calls(&path).await, 0);
    }

    // Exact match succeeds and registers world run dependencies sorted.
    let transport = RecordingTransport::new();
    let broker = PersistentModelBroker::new(store.clone(), transport, cfg.clone())
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::ImproverWorld {
            world_id: "world-imp-1".into(),
        });
    let ok_req = sample_model_request("ns-imp", "call-imp-ok", &["run-w2", "run-w1"]);
    let resp = broker.dispatch(ok_req.clone()).await.unwrap();
    assert!(matches!(resp, ModelResponse::Completed { .. }));
    let registered = read_budget_ref(&store, &admin, "scope-imp", &ok_req.request_id).await;
    assert_eq!(registered.source_ids, vec!["run-w1", "run-w2"]);

    // After revoking run-w2, a new improver-world call refuses with source_revoked and 0 extra rows.
    LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-w2".into(),
        },
        "test-revoke-w2",
        40,
    )
    .await
    .unwrap();
    let transport = RecordingTransport::new();
    let captured = transport.requests.clone();
    let broker = PersistentModelBroker::new(store.clone(), transport, cfg)
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::ImproverWorld {
            world_id: "world-imp-1".into(),
        });
    let resp = broker
        .dispatch(sample_model_request(
            "ns-imp",
            "call-imp-rev",
            &["run-w1", "run-w2"],
        ))
        .await
        .unwrap();
    assert!(matches!(
        resp,
        ModelResponse::Rejected {
            kind: ModelRejectionKind::Unauthorized,
            ref reason,
            dispatch: RejectedDispatch::NotDispatched,
            ..
        } if reason.contains("source_revoked")
    ));
    assert!(captured.lock().unwrap().is_empty());
    assert_eq!(count_budget_calls(&path).await, 1);
}

// ---------------------------------------------------------------------------
// 6. Observation gate: exact 4-part union, uses stored in_use_source_ids
//    (never re-walks post-payment run->service_run edges)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn observation_gate_requires_exact_four_part_union_and_uses_stored_in_use_sources() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("obs.sqlite3")).await.unwrap();
    let admin = admin_ctx("ns-obs");
    let env = hash(b"env");
    authorize_root(&store, &admin, "scope-obs", "root-obs", "v1").await;
    for run in [
        "run-sel-1",
        "run-cand-closure-1",
        "run-in-use-1",
        "run-parent-l-1",
        "run-post-payment-edge",
    ] {
        seed_run(&store, &admin, run).await;
    }

    let base = make_config_control("base-obs", "ns-obs", "scope-obs", "root-obs", &env, vec![]);
    let base_digest = register_config_projection_control(&admin, &store, base.clone())
        .await
        .unwrap();
    let step = DevelopmentStepControlV1::build(
        "ns-obs",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-obs-1".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-sel-1".into()],
            closure_sources: vec!["run-cand-closure-1".into()],
            in_use_sources: vec!["run-in-use-1".into()],
            parent_sources: vec!["run-parent-l-1".into()],
        },
    )
    .unwrap();
    register_step_control(&store, &admin, &step).await.unwrap();

    // Add a post-payment run -> run edge that was NOT present at admission:
    // the observation gate MUST use stored step.in_use_source_ids and NOT re-walk.
    {
        let mut s = store.session().await.unwrap();
        s.put_edge(&admin, "run", "run-sel-1", "run", "run-post-payment-edge")
            .await
            .unwrap();
        // Exact 4-part union succeeds despite the new edge.
        let verified = verify_step_observation_gate_in_session(
            &mut s,
            &admin,
            &step.id,
            &["run-sel-1".into()],
            &["run-cand-closure-1".into()],
            &["run-parent-l-1".into()],
        )
        .await
        .unwrap();
        assert_eq!(verified, step);

        // +1 extra run is refused.
        let err = verify_step_observation_gate_in_session(
            &mut s,
            &admin,
            &step.id,
            &["run-sel-1".into(), "run-post-payment-edge".into()],
            &["run-cand-closure-1".into()],
            &["run-parent-l-1".into()],
        )
        .await
        .unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m != SOURCE_REVOKED_CODE));

        // -1 missing run (dropping parent_l or candidate closure) is refused.
        let err = verify_step_observation_gate_in_session(
            &mut s,
            &admin,
            &step.id,
            &["run-sel-1".into()],
            &["run-cand-closure-1".into()],
            &[],
        )
        .await
        .unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m != SOURCE_REVOKED_CODE));

        let err = verify_step_observation_gate_in_session(
            &mut s,
            &admin,
            &step.id,
            &["run-sel-1".into()],
            &[],
            &["run-parent-l-1".into()],
        )
        .await
        .unwrap_err();
        assert!(matches!(&err, Error::Conflict(m) if m != SOURCE_REVOKED_CODE));
        s.commit().await.unwrap();
    }

    // Revoking parent lineage source makes observation gate fail with source_revoked.
    LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-parent-l-1".into(),
        },
        "test-revoke-parent",
        50,
    )
    .await
    .unwrap();
    let mut s = store.session().await.unwrap();
    let err = verify_step_observation_gate_in_session(
        &mut s,
        &admin,
        &step.id,
        &["run-sel-1".into()],
        &["run-cand-closure-1".into()],
        &["run-parent-l-1".into()],
    )
    .await
    .unwrap_err();
    assert!(matches!(&err, Error::Conflict(m) if m == SOURCE_REVOKED_CODE));
    s.commit().await.unwrap();
}

// ---------------------------------------------------------------------------
// 7. Iterative parent source set L traversal (EmptyRoot + 2-gen release chain)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn parent_source_set_l_walks_release_chain_iteratively_and_rejects_missing_links() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("lineage.sqlite3"))
        .await
        .unwrap();
    let admin = admin_ctx("ns-lin");

    let root_id = hash(b"empty-root-parent");
    let rel1_parent_id = hash(b"parent-rel-1");
    let rel2_parent_id = hash(b"parent-rel-2");

    let make_bundle = |parent_digest: &str, seed: &[u8]| ResolvedBundleV3 {
        schema_version: "rsia.resolved_bundle.v3".into(),
        compiler_version: "v3".into(),
        profile_id: "profile".into(),
        parent_digest: parent_digest.into(),
        baseline_digest: hash(b"baseline"),
        skill: SkillSnapshot::empty(),
        improver: Strategy::default(),
        origins: vec![],
        digest: hash(seed),
    };

    let make_binding = |parent_digest: &str, run_id: &str| CurrentFormalCompilerInputBinding {
        schema_version: CURRENT_BINDING_SCHEMA.into(),
        namespace: "ns-lin".into(),
        profile_registration_id: "prof-reg-1".into(),
        profile_digest: hash(b"prof"),
        parent_digest: parent_digest.into(),
        baseline_digest: hash(b"baseline"),
        parent_skill_digest: hash(b"ps"),
        parent_strategy_digest: hash(b"pst"),
        search_parent_skill_digest: hash(b"ps"),
        search_parent_strategy_digest: hash(b"pst"),
        baseline_skill_digest: hash(b"bs"),
        baseline_strategy_digest: hash(b"bst"),
        environment_digest: hash(b"env"),
        capabilities_digest: hash(b"caps"),
        purpose: Purpose::Development,
        application_order: vec![],
        watermark: Some((1, hash(b"wm"))),
        live_profile_pointer_digest: None,
        closure: TypedContentClosure {
            nodes: vec![TypedContentRef {
                kind: "run".into(),
                id: run_id.into(),
                schema_version: "rsia.optimization.source.v1".into(),
                content_digest: hash(run_id.as_bytes()),
            }],
            edges: vec![],
            digest: hash(format!("closure-{run_id}").as_bytes()),
        },
        binding_digest: hash(format!("binding-{run_id}").as_bytes()),
    };

    let b1 = make_bundle(&root_id, b"bundle-g1");
    let b2 = make_bundle(&rel1_parent_id, b"bundle-g2");
    let cand1 = CurrentReleaseCandidateRecord {
        id: "cand-g1".into(),
        schema_version: "rsia.release_candidate.v2".into(),
        bundle: b1.clone(),
        bundle_digest: b1.digest.clone(),
        environment_digest: hash(b"env"),
        profile_id: "profile".into(),
        parent_digest: root_id.clone(),
        proposer_actor: "optimizer".into(),
        sources: vec![TypedSourceRef {
            kind: "run".into(),
            id: "run-g1-src".into(),
            content_digest: hash(b"run-g1-src"),
        }],
        revoke_watermark: 1,
    };
    let cand2 = CurrentReleaseCandidateRecord {
        id: "cand-g2".into(),
        schema_version: "rsia.release_candidate.v2".into(),
        bundle: b2.clone(),
        bundle_digest: b2.digest.clone(),
        environment_digest: hash(b"env"),
        profile_id: "profile".into(),
        parent_digest: rel1_parent_id.clone(),
        proposer_actor: "optimizer".into(),
        sources: vec![TypedSourceRef {
            kind: "run".into(),
            id: "run-g2-src".into(),
            content_digest: hash(b"run-g2-src"),
        }],
        revoke_watermark: 1,
    };
    let rel1 = PersistentRelease {
        id: "rel-g1".into(),
        schema_version: "rsia.persistent_release.v1".into(),
        candidate_id: cand1.id.clone(),
        bundle_digest: cand1.bundle_digest.clone(),
        environment_digest: hash(b"env"),
        profile_id: "profile".into(),
        parent_digest: root_id.clone(),
        baseline_bundle_digest: hash(b"baseline"),
        report_id: "rep-1".into(),
        report_digest: hash(b"rep-1"),
        proposer_actor: "optimizer".into(),
        evaluator_actor: "grader".into(),
        approved_by: "admin".into(),
        expected_parent_release_id: None,
        expected_pointer_epoch: 0,
        state: PersistentReleaseState::Active,
        delivery_environment_digest: None,
    };
    let rel2 = PersistentRelease {
        id: "rel-g2".into(),
        schema_version: "rsia.persistent_release.v1".into(),
        candidate_id: cand2.id.clone(),
        bundle_digest: cand2.bundle_digest.clone(),
        environment_digest: hash(b"env"),
        profile_id: "profile".into(),
        parent_digest: rel1_parent_id.clone(),
        baseline_bundle_digest: hash(b"baseline"),
        report_id: "rep-2".into(),
        report_digest: hash(b"rep-2"),
        proposer_actor: "optimizer".into(),
        evaluator_actor: "grader".into(),
        approved_by: "admin".into(),
        expected_parent_release_id: Some("rel-g1".into()),
        expected_pointer_epoch: 1,
        state: PersistentReleaseState::Active,
        delivery_environment_digest: None,
    };
    let bind1_id = format!(
        "compiler-binding-{}",
        fingerprint(&(&cand1.id, &cand1.bundle_digest)).unwrap()
    );
    let bind2_id = format!(
        "compiler-binding-{}",
        fingerprint(&(&cand2.id, &cand2.bundle_digest)).unwrap()
    );

    let mut s = store.session().await.unwrap();
    s.put(
        &admin,
        "formal_parent",
        &root_id,
        admin.actor(),
        &json!({
            "id": root_id,
            "schema_version": "rsia.formal_parent_selection.v1",
            "authority": { "EmptyRoot": { "id": "empty-root-1" } }
        }),
    )
    .await
    .unwrap();
    s.put(
        &admin,
        "formal_parent",
        &rel1_parent_id,
        admin.actor(),
        &json!({
            "id": rel1_parent_id,
            "schema_version": "rsia.formal_parent_selection.v1",
            "authority": { "ApprovedRelease": { "release_id": "rel-g1" } }
        }),
    )
    .await
    .unwrap();
    s.put(
        &admin,
        "formal_parent",
        &rel2_parent_id,
        admin.actor(),
        &json!({
            "id": rel2_parent_id,
            "schema_version": "rsia.formal_parent_selection.v1",
            "authority": { "ApprovedRelease": { "release_id": "rel-g2" } }
        }),
    )
    .await
    .unwrap();
    s.put(&admin, "release", &rel1.id, admin.actor(), &rel1)
        .await
        .unwrap();
    s.put(&admin, "release", &rel2.id, admin.actor(), &rel2)
        .await
        .unwrap();
    s.put(&admin, "artifact", &cand1.id, admin.actor(), &cand1)
        .await
        .unwrap();
    s.put(&admin, "artifact", &cand2.id, admin.actor(), &cand2)
        .await
        .unwrap();
    s.put(
        &admin,
        "artifact",
        &bind1_id,
        admin.actor(),
        &json!({
            "id": bind1_id,
            "schema_version": STORED_BINDING_SCHEMA_V2,
            "candidate_id": cand1.id,
            "binding": make_binding(&root_id, "run-g1-bind"),
        }),
    )
    .await
    .unwrap();
    s.put(
        &admin,
        "artifact",
        &bind2_id,
        admin.actor(),
        &json!({
            "id": bind2_id,
            "schema_version": STORED_BINDING_SCHEMA_V2,
            "candidate_id": cand2.id,
            "binding": make_binding(&rel1_parent_id, "run-g2-bind"),
        }),
    )
    .await
    .unwrap();

    // EmptyRoot -> empty L.
    assert!(
        parent_source_set_l_in_session(&mut s, &admin, &root_id)
            .await
            .unwrap()
            .is_empty()
    );
    // 2-generation release chain -> exact sorted 4-run union.
    let l2 = parent_source_set_l_in_session(&mut s, &admin, &rel2_parent_id)
        .await
        .unwrap();
    assert_eq!(
        l2,
        vec!["run-g1-bind", "run-g1-src", "run-g2-bind", "run-g2-src"]
    );
    // Missing parent authorization -> Conflict (never silently empty).
    assert!(matches!(
        parent_source_set_l_in_session(&mut s, &admin, &hash(b"unknown-parent")).await,
        Err(Error::Conflict(_))
    ));
    s.commit().await.unwrap();
}

// ---------------------------------------------------------------------------
// 8. End-to-end optimization.step with step control (ConfigProjection &
//    ModelProjection), plus empty/partial/revoked/corrupt refusals before
//    first reservation (0 budget rows, 0 model requests)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn end_to_end_optimization_step_with_step_control_and_pre_reservation_refusals() {
    let table = RoutingTable::named("n", "svc", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let mut world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    world._dir.take_turn();
    {
        let mut s = world.store.session().await.unwrap();
        for (id, registration) in &table.registrations {
            s.insert_service_registration(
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
        s.commit().await.unwrap();
    }
    seed_run(&world.store, &world.admin, "run-in-use-svc").await;

    let env_digest = world.compiler.environment_digest.clone();

    // Register clean base ConfigProjectionControlV1 with empty source_ids.
    let base_cfg = make_config_control(
        "base-e2e-cfg",
        "n",
        "management-scope",
        "management-root",
        &env_digest,
        vec![],
    );
    let base_cfg_digest =
        register_config_projection_control(&world.admin, &world.store, base_cfg.clone())
            .await
            .unwrap();

    // Helper: admit a v2 job without running its worker so tests can mutate the
    // auto-persisted step control before recovery/execution to exercise every
    // runtime pre-reservation refusal gate.
    async fn admit_queued_v2(store: &Store, admin: &Context, req: Value) -> (String, String) {
        let store_c = store.clone();
        let admin_c = admin.clone();
        let accepted = tokio::task::spawn_blocking(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let job = rt.block_on(async {
                ManagementDispatcher::new(store_c, vec![admin_c.clone()])
                    .unwrap()
                    .submit(&admin_c, "optimization.step", req)
                    .await
                    .unwrap()
            });
            drop(rt);
            job
        })
        .await
        .unwrap();
        let job_id = accepted.identity().id.to_owned();
        let mut s = store.session().await.unwrap();
        let priv_val: Value = s
            .need(admin, "artifact", accepted.identity().private_input_ref)
            .await
            .unwrap();
        s.commit().await.unwrap();
        let step_id = priv_val["step_control_id"].as_str().unwrap().to_owned();
        (job_id, step_id)
    }

    async fn recover_opt_job(
        world: &PaidWorld,
        table: &RoutingTable,
        job_id: &str,
    ) -> ManagementJobV2 {
        let runtime = ManagementOptimizationRuntime::routed(
            table.router(&world.store),
            paid_runner(&world.store),
            world.journal.clone(),
            RoutedOptimizationSettings {
                max_suggestions: 8,
                protected_ranges: vec![],
                allow_rank_call: true,
            },
        )
        .unwrap();
        let dispatcher = ManagementDispatcher::with_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            Some(runtime),
        )
        .unwrap();
        dispatcher.recover_pending().await.unwrap();
        let start = Instant::now();
        loop {
            let VersionedManagementJob::V2(job) =
                dispatcher.status(&world.admin, job_id).await.unwrap()
            else {
                panic!("expected V2 job");
            };
            if !matches!(
                job.state,
                ManagementJobState::Queued
                    | ManagementJobState::Running
                    | ManagementJobState::Draining
            ) {
                return job;
            }
            assert!(start.elapsed() < Duration::from_secs(120), "{job:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    // 1. Refuse: step control with empty source_ids -> Failed/conflict, 0 rows, 0 requests.
    let mut req_empty = world.request.clone();
    req_empty["request_key"] = json!("step-e2e-empty");
    req_empty["development_control_id"] = json!(base_cfg.id);
    let (job_empty_id, step_empty_id) =
        admit_queued_v2(&world.store, &world.admin, req_empty).await;
    {
        let step_empty = DevelopmentStepControlV1::build(
            "n",
            &base_cfg.id,
            &base_cfg_digest,
            StepControlOwner {
                kind: StepOwnerKind::Job,
                id: job_empty_id.clone(),
            },
            &StepSourceParts::default(),
        )
        .unwrap();
        assert_eq!(step_empty.id, step_empty_id);
        let sid = storage_id(CONTROL_KIND, &step_empty_id).unwrap();
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &sid,
            world.admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": sid,
                "record_kind": CONTROL_KIND,
                "payload": step_empty,
            }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let job = recover_opt_job(&world, &table, &job_empty_id).await;
    assert_eq!(job.state, ManagementJobState::Failed);
    assert_eq!(job.error_code.as_deref(), Some("conflict"));
    assert_eq!(count_budget_calls(&world.path).await, 0);

    // 2. Refuse: step control with partial source_ids (missing run-success) -> Failed/conflict, 0 rows.
    let mut req_partial = world.request.clone();
    req_partial["request_key"] = json!("step-e2e-partial");
    req_partial["development_control_id"] = json!(base_cfg.id);
    let (job_partial_id, step_partial_id) =
        admit_queued_v2(&world.store, &world.admin, req_partial).await;
    {
        let step_partial = DevelopmentStepControlV1::build(
            "n",
            &base_cfg.id,
            &base_cfg_digest,
            StepControlOwner {
                kind: StepOwnerKind::Job,
                id: job_partial_id.clone(),
            },
            &StepSourceParts {
                run_ids: vec!["run-failure".into()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(step_partial.id, step_partial_id);
        let sid = storage_id(CONTROL_KIND, &step_partial_id).unwrap();
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &sid,
            world.admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": sid,
                "record_kind": CONTROL_KIND,
                "payload": step_partial,
            }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let job = recover_opt_job(&world, &table, &job_partial_id).await;
    assert_eq!(job.state, ManagementJobState::Failed);
    assert_eq!(job.error_code.as_deref(), Some("conflict"));
    assert_eq!(count_budget_calls(&world.path).await, 0);

    // 3. Refuse: base control with non-empty source_ids is rejected at v2 admission with 0 rows.
    let legacy_partial = make_config_control(
        "legacy-partial-cfg",
        "n",
        "management-scope",
        "management-root",
        &env_digest,
        vec!["run-failure".into()],
    );
    register_config_projection_control(&world.admin, &world.store, legacy_partial.clone())
        .await
        .unwrap();
    let mut req_leg_partial = world.request.clone();
    req_leg_partial["request_key"] = json!("step-e2e-legacy-partial");
    req_leg_partial["development_control_id"] = json!(legacy_partial.id);
    let disp_check =
        ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
    assert!(
        disp_check
            .execute(&world.admin, "optimization.step", req_leg_partial)
            .await
            .is_err()
    );
    assert_eq!(count_budget_calls(&world.path).await, 0);

    // 4. Refuse: corrupt step control (tampered base_control_digest) -> Failed/conflict (NOT source_revoked), 0 rows.
    let mut req_corrupt = world.request.clone();
    req_corrupt["request_key"] = json!("step-e2e-corrupt");
    req_corrupt["development_control_id"] = json!(base_cfg.id);
    let (job_corrupt_id, step_corrupt_id) =
        admit_queued_v2(&world.store, &world.admin, req_corrupt).await;
    let step_corrupt = DevelopmentStepControlV1::build(
        "n",
        &base_cfg.id,
        &hash(b"corrupt-base-digest"),
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: job_corrupt_id.clone(),
        },
        &StepSourceParts {
            run_ids: vec!["run-failure".into(), "run-success".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(step_corrupt.id, step_corrupt_id);
    let corrupt_sid = storage_id(CONTROL_KIND, &step_corrupt.id).unwrap();
    {
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &corrupt_sid,
            world.admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": corrupt_sid,
                "record_kind": CONTROL_KIND,
                "payload": step_corrupt,
            }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let job = recover_opt_job(&world, &table, &job_corrupt_id).await;
    assert_eq!(job.state, ManagementJobState::Failed);
    assert_eq!(job.error_code.as_deref(), Some("conflict"));
    assert_eq!(count_budget_calls(&world.path).await, 0);
    assert_eq!(table.services["reflection"].count(), 0);
    assert!(
        table.services["reflection"]
            .bodies
            .lock()
            .unwrap()
            .is_empty()
    );

    // 5. Allow: valid v2 step control with extra in_use_sources succeeds end-to-end,
    //    and EVERY paid call (Reflection, Ranking, DevelopmentExecution) registers exact step.source_ids!
    let mut req_ok = world.request.clone();
    req_ok["request_key"] = json!("step-e2e-ok");
    req_ok["development_control_id"] = json!(base_cfg.id);
    let (job_ok_id, step_ok_id) = admit_queued_v2(&world.store, &world.admin, req_ok).await;
    let step_ok = DevelopmentStepControlV1::build(
        "n",
        &base_cfg.id,
        &base_cfg_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: job_ok_id.clone(),
        },
        &StepSourceParts {
            run_ids: vec!["run-failure".into(), "run-success".into()],
            in_use_sources: vec!["run-in-use-svc".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(step_ok.id, step_ok_id);
    {
        let sid = storage_id(CONTROL_KIND, &step_ok.id).unwrap();
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &sid,
            world.admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": sid,
                "record_kind": CONTROL_KIND,
                "payload": step_ok,
            }),
        )
        .await
        .unwrap();
        s.put_edge(&world.admin, "artifact", &sid, "run", "run-in-use-svc")
            .await
            .unwrap();
        s.commit().await.unwrap();
    }
    let job = recover_opt_job(&world, &table, &job_ok_id).await;
    assert_eq!(job.state, ManagementJobState::Succeeded, "{job:?}");
    let calls = budget_calls_for_scope(&world.path, "management-scope").await;
    assert!(calls.iter().any(|(_, st)| st == "reflection"));
    assert!(calls.iter().any(|(_, st)| st == "development_execution"));
    for (call_id, stage) in &calls {
        let budget_ref =
            read_budget_ref(&world.store, &world.admin, "management-scope", call_id).await;
        assert_eq!(
            budget_ref.source_ids, step_ok.source_ids,
            "stage={stage} call_id={call_id} must register exact step.source_ids"
        );
    }

    // 5b. Also exercise Ranking stage (>4 suggestions via "five" model) with step control:
    //     Ranking budget-ref registers exact step.source_ids as well.
    let rank_table = RoutingTable::named("n", "svc", "five", &ROUTED_SLOTS, 200, 1_500_000);
    let rank_world = paid_world(
        &rank_table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    {
        let mut s = rank_world.store.session().await.unwrap();
        for (id, registration) in &rank_table.registrations {
            s.insert_service_registration(
                &rank_world.admin,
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
        s.commit().await.unwrap();
    }
    seed_run(&rank_world.store, &rank_world.admin, "run-in-use-rank").await;
    let rank_env = rank_world.compiler.environment_digest.clone();
    let rank_base = make_config_control(
        "base-e2e-rank",
        "n",
        "management-scope",
        "management-root",
        &rank_env,
        vec![],
    );
    let rank_base_digest =
        register_config_projection_control(&rank_world.admin, &rank_world.store, rank_base.clone())
            .await
            .unwrap();
    let mut req_rank = rank_world.request.clone();
    req_rank["request_key"] = json!("step-e2e-ranking");
    req_rank["development_control_id"] = json!(rank_base.id);
    let (job_rank_id, step_rank_id) =
        admit_queued_v2(&rank_world.store, &rank_world.admin, req_rank).await;
    let rank_step = DevelopmentStepControlV1::build(
        "n",
        &rank_base.id,
        &rank_base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: job_rank_id.clone(),
        },
        &StepSourceParts {
            run_ids: vec!["run-failure".into(), "run-success".into()],
            in_use_sources: vec!["run-in-use-rank".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rank_step.id, step_rank_id);
    {
        let sid = storage_id(CONTROL_KIND, &rank_step.id).unwrap();
        let mut s = rank_world.store.session().await.unwrap();
        s.put(
            &rank_world.admin,
            "artifact",
            &sid,
            rank_world.admin.actor(),
            &json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": sid,
                "record_kind": CONTROL_KIND,
                "payload": rank_step,
            }),
        )
        .await
        .unwrap();
        s.put_edge(
            &rank_world.admin,
            "artifact",
            &sid,
            "run",
            "run-in-use-rank",
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let _job_rank = recover_opt_job(&rank_world, &rank_table, &job_rank_id).await;
    let calls_after_rank = budget_calls_for_scope(&rank_world.path, "management-scope").await;
    assert!(
        calls_after_rank.iter().any(|(_, st)| st == "ranking"),
        "expected a ranking budget call, got {calls_after_rank:?}"
    );
    for (call_id, stage) in &calls_after_rank {
        let budget_ref = read_budget_ref(
            &rank_world.store,
            &rank_world.admin,
            "management-scope",
            call_id,
        )
        .await;
        assert_eq!(
            budget_ref.source_ids, rank_step.source_ids,
            "stage={stage} call_id={call_id} must register exact rank_step.source_ids"
        );
    }

    // 6a. Refuse: revoking run-in-use-svc fails step-control resolution with source_revoked (0 new budget rows).
    let rows_before_rev = count_budget_calls(&world.path).await;
    LifecycleStore::begin_revoke(
        &world.admin,
        &world.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-in-use-svc".into(),
        },
        "test-revoke-e2e",
        60,
    )
    .await
    .unwrap();
    let rev_eval_err = select_evaluator(&world.store, &world.admin, &step_ok.id)
        .await
        .unwrap_err();
    assert!(
        matches!(&rev_eval_err, Error::Conflict(m) if m == SOURCE_REVOKED_CODE),
        "expected source_revoked, got {rev_eval_err:?}"
    );
    assert_eq!(count_budget_calls(&world.path).await, rows_before_rev);

    // 6b. Refuse at admission & evaluator selection: a redacted control
    //     body is rejected at submit with 0 new budget rows, and select_evaluator
    //     reports source_revoked (not generic conflict).
    let redacted_step_id = "devstepctl-000000000000000000000000000000ab";
    let redacted_sid = storage_id(CONTROL_KIND, redacted_step_id).unwrap();
    {
        let mut s = world.store.session().await.unwrap();
        s.put(
            &world.admin,
            "artifact",
            &redacted_sid,
            world.admin.actor(),
            &json!({
                "schema_version": "rsia.redacted.v1",
                "id": redacted_sid,
                "state": "source_revoked",
            }),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    let dispatcher_rev =
        ManagementDispatcher::new(world.store.clone(), vec![world.admin.clone()]).unwrap();
    let mut req_redacted = world.request.clone();
    req_redacted["request_key"] = json!("step-e2e-redacted");
    req_redacted["development_control_id"] = json!(redacted_step_id);
    let submit_redacted_err = dispatcher_rev
        .execute(&world.admin, "optimization.step", req_redacted)
        .await
        .unwrap_err();
    let refusal = evo_engine::dispatch::command_refusal("optimization.step", submit_redacted_err)
        .expect("expected registered source_revoked refusal");
    assert_eq!(refusal.status, 409);
    assert_eq!(refusal.code, SOURCE_REVOKED_CODE);
    let eval_err = select_evaluator(&world.store, &world.admin, redacted_step_id)
        .await
        .unwrap_err();
    assert!(matches!(&eval_err, Error::Conflict(m) if m == SOURCE_REVOKED_CODE));
    assert_eq!(count_budget_calls(&world.path).await, rows_before_rev);
}

#[tokio::test]
async fn end_to_end_model_projection_step_control_registers_sources_and_scopes_receipts() {
    let dev_server = DevAnswerServer::spawn(expected_oracle_json());
    let mut table = RoutingTable::named(
        "n",
        "svc",
        "scoring",
        &[
            "reflection",
            "merge",
            "ranking",
            "consolidation",
            "development_execution",
        ],
        200,
        1_500_000,
    );
    // Point development_execution at our DevAnswerServer so candidate beats zero-skill parent.
    let ServiceRegisterRequest::Register(dev_desc) = parse_service_register_request(&json!({
        "request_key": "register-svc-dev-custom",
        "service_id": "svc-development-execution",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": dev_server.endpoint,
        "model": "scoring-development_execution",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "fixture-account",
        "max_output_tokens": 64,
        "timeout_ms": 5_000,
        "price": {"currency": "USD", "input_micros_per_mtok": 1_500_000,
                  "output_micros_per_mtok": 2_000_000},
        "sampling_support": ["temperature_zero_v1"],
        "declared_default_effort": null,
    }))
    .unwrap() else {
        panic!("expected register")
    };
    let dev_reg = registration_record("n", &dev_desc, &transport_code_digest()).unwrap();
    table.registrations.insert(
        "svc-development-execution".into(),
        ServiceRegistration {
            registration_json: dev_reg.registration_json,
            registration_digest: dev_reg.registration_digest,
            model_digest: dev_reg.model_digest,
            retired: false,
        },
    );

    let world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    {
        let mut s = world.store.session().await.unwrap();
        for (id, registration) in &table.registrations {
            s.insert_service_registration(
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
        s.commit().await.unwrap();
    }
    seed_run(&world.store, &world.admin, "run-in-use-mdl").await;

    let env_digest = world.compiler.environment_digest.clone();
    let base_mdl = make_model_control(
        "base-e2e-mdl",
        "n",
        "management-scope",
        "management-root",
        &env_digest,
        vec![],
    );
    let _base_mdl_digest =
        register_model_projection_control(&world.admin, &world.store, base_mdl.clone())
            .await
            .unwrap();

    let mut req = world.request.clone();
    req["request_key"] = json!("step-e2e-mdl-ok");
    req["development_control_id"] = json!(base_mdl.id);
    let job = run_opt_job(&world, &table, req).await;
    assert_eq!(job.state, ManagementJobState::Succeeded, "{job:?}");
    assert_eq!(
        job.development_control_id.as_deref(),
        Some(base_mdl.id.as_str())
    );
    assert_eq!(dev_server.hits(), 2, "parent + candidate both executed");

    let expected_step_id = evo_engine::step_control::step_control_id(
        "n",
        &base_mdl.id,
        &StepControlOwner {
            kind: StepOwnerKind::Job,
            id: job.id.clone(),
        },
    )
    .unwrap();
    let expected_sources = vec!["run-failure".to_owned(), "run-success".to_owned()];

    // Verify all paid calls (including development_execution) register exact step.source_ids.
    let calls = budget_calls_for_scope(&world.path, "management-scope").await;
    let dev_calls: Vec<_> = calls
        .iter()
        .filter(|(_, stage)| stage == "development_execution")
        .collect();
    assert_eq!(dev_calls.len(), 2);
    for (call_id, stage) in &calls {
        let budget_ref =
            read_budget_ref(&world.store, &world.admin, "management-scope", call_id).await;
        assert_eq!(
            budget_ref.source_ids, expected_sources,
            "stage={stage} call_id={call_id} must register exact auto-persisted step.source_ids"
        );
    }

    // Verify model execution receipts are keyed by (step_id, task_id, bundle_digest),
    // NOT by the base control id.
    let task_id = &base_mdl.tasks[0].task_id;
    let mut s = world.store.session().await.unwrap();
    let artifacts = s
        .artifacts_by_schema(&world.admin, "rsia.typed_artifact_envelope.v1")
        .await
        .unwrap();
    let exec_receipts: Vec<Value> = artifacts
        .into_iter()
        .filter(|(_, v)| v["record_kind"] == "development_execution_receipt_v1")
        .map(|(_, v)| v["payload"].clone())
        .collect();
    assert_eq!(exec_receipts.len(), 2);
    for receipt in exec_receipts {
        let bundle_digest = receipt["bundle_digest"].as_str().unwrap();
        let expected_id =
            model_projection_execution_receipt_id(&expected_step_id, task_id, bundle_digest)
                .unwrap();
        assert_eq!(receipt["receipt_id"].as_str().unwrap(), expected_id);
        assert_eq!(receipt["control_id"].as_str().unwrap(), expected_step_id);
        assert_ne!(receipt["control_id"].as_str().unwrap(), base_mdl.id);
    }
    s.commit().await.unwrap();
}

// ---------------------------------------------------------------------------
// 9. Same-world 2nd-step parent receipt reuse (zero new reservation),
//    cross-world isolation, and fresh call_id after failed Step 1 parent
//    (plan2:D-97, plan2:D-123)
// ---------------------------------------------------------------------------

struct ToggleFailDevServer {
    endpoint: String,
    count: Arc<Mutex<usize>>,
}

impl ToggleFailDevServer {
    fn spawn(answer: String, fail_first_n: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let count = Arc::new(Mutex::new(0));
        let counter = count.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut bytes = Vec::new();
                let mut buf = [0u8; 4096];
                let req: Value = loop {
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&buf[..n]);
                    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&bytes[..pos]);
                        let len = head
                            .lines()
                            .filter_map(|l| l.split_once(':'))
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if bytes.len() >= pos + 4 + len {
                            break serde_json::from_slice(&bytes[pos + 4..pos + 4 + len]).unwrap();
                        }
                    }
                };
                let n = {
                    let mut c = counter.lock().unwrap();
                    *c += 1;
                    *c
                };
                if n <= fail_first_n {
                    let body = r#"{"error":"transient upstream failure"}"#;
                    let _ = write!(
                        stream,
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    continue;
                }
                let model = req["model"].as_str().unwrap_or("m");
                let skill = req["messages"][1]["content"].as_str().unwrap_or("");
                let reply = if skill.contains("highest_layer_first") {
                    answer.as_str()
                } else {
                    "ANSWER: wrong"
                };
                let body = json!({
                    "id": format!("chatcmpl-world-reuse-{n}"),
                    "model": model,
                    "choices": [{"message": {"content": reply}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20},
                })
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self { endpoint, count }
    }

    fn hits(&self) -> usize {
        *self.count.lock().unwrap()
    }
}

async fn seed_prepared_dev_fact(world: &PaidWorld, request: &DevelopmentRunRequest) {
    let mut s = world.store.session().await.unwrap();
    let prepared = StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: request.namespace.clone(),
        episode_id: request.episode_id.clone(),
        step: request.step,
        attempt: request.attempt,
        stage: OptimizationJournalStage::Development,
        kind: StageFactKind::DevelopmentRequestPrepared,
        request_id: request.request_id.clone(),
        input_digest: request.manifest.digest.clone(),
        output_digest: None,
        dependencies: vec![
            StageDependency {
                kind: "bundle".into(),
                id: request.parent_bundle_digest.clone(),
            },
            StageDependency {
                kind: "bundle".into(),
                id: request.candidate_bundle_digest.clone(),
            },
            StageDependency {
                kind: "environment".into(),
                id: request.environment_digest.clone(),
            },
            StageDependency {
                kind: "grader".into(),
                id: request.grader_digest.clone(),
            },
        ],
        payload: serde_json::to_value(request).unwrap(),
    }
    .seal()
    .unwrap();
    s.put(
        &world.admin,
        "artifact",
        &prepared.artifact_id,
        world.admin.actor(),
        &prepared,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
}

async fn seed_observed_dev_fact(
    world: &PaidWorld,
    request: &DevelopmentRunRequest,
    report: &DevelopmentRunReport,
    run_ids: &[&str],
) {
    let mut deps = typed_receipt_closure(report).unwrap();
    for run_id in run_ids {
        deps.push(StageDependency {
            kind: "run".into(),
            id: (*run_id).to_owned(),
        });
    }
    let observed = StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: request.namespace.clone(),
        episode_id: request.episode_id.clone(),
        step: request.step,
        attempt: request.attempt,
        stage: OptimizationJournalStage::Development,
        kind: StageFactKind::DevelopmentObserved,
        request_id: request.request_id.clone(),
        input_digest: request.manifest.digest.clone(),
        output_digest: Some(fingerprint(report).unwrap()),
        dependencies: deps,
        payload: serde_json::to_value(report).unwrap(),
    }
    .seal()
    .unwrap();
    let mut s = world.store.session().await.unwrap();
    s.put(
        &world.admin,
        "artifact",
        &observed.artifact_id,
        world.admin.actor(),
        &observed,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
}

fn dev_only_routing_policy(ns: &str, service_id: &str) -> Value {
    let stages: serde_json::Map<String, Value> = [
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
    .map(|stage| {
        let route = if stage == "development_execution" {
            json!({"mode": "service", "service_id": service_id})
        } else {
            json!({"mode": "none"})
        };
        (stage.to_owned(), route)
    })
    .collect();
    json!({
        "schema": "rsia.model_routing_policy.v1",
        "namespace": ns,
        "sampling_profile": "temperature_zero_v1",
        "stages": stages,
    })
}

#[tokio::test]
async fn same_world_second_step_reuses_parent_model_receipt_without_new_reservation() {
    let server = ToggleFailDevServer::spawn(expected_oracle_json(), 0);
    let ServiceRegisterRequest::Register(dev_desc) = parse_service_register_request(&json!({
        "request_key": "register-svc-world-reuse",
        "service_id": "svc-world-reuse",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": server.endpoint,
        "model": "world-reuse-model",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "fixture-account",
        "max_output_tokens": 64,
        "timeout_ms": 5_000,
        "price": {"currency": "USD", "input_micros_per_mtok": 1_500_000,
                  "output_micros_per_mtok": 2_000_000},
        "sampling_support": ["temperature_zero_v1"],
        "declared_default_effort": null,
    }))
    .unwrap() else {
        panic!("expected register")
    };
    let dev_reg = registration_record("n", &dev_desc, &transport_code_digest()).unwrap();
    let policy_val = dev_only_routing_policy("n", "svc-world-reuse");
    let parsed_policy = RoutingPolicy::parse(&policy_val, "n").unwrap();
    let mut prices = std::collections::BTreeMap::new();
    prices.insert(
        "svc-world-reuse".to_owned(),
        ServicePrice {
            input_micros_per_mtok: 1_500_000,
            output_micros_per_mtok: 2_000_000,
        },
    );
    let price_version = price_set_version(&parsed_policy, &prices).unwrap();
    let world = paid_world(&price_version, ROUTED_CAP, &["run-failure", "run-success"]).await;
    {
        let mut s = world.store.session().await.unwrap();
        s.insert_service_registration(
            &world.admin,
            "svc-world-reuse",
            &dev_reg.registration_json,
            &dev_reg.registration_digest,
            "svc-world-reuse",
            &hash(b"svc-world-reuse"),
            1,
        )
        .await
        .unwrap();
        let bind = parse_routing_bind_request(&json!({
            "request_key": "bind-world-reuse",
            "expected_current_binding_seq": 0,
            "policy": policy_val,
        }))
        .unwrap();
        s.bind_routing_policy(&world.admin, &bind, &transport_code_digest(), 1)
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    let compiler = world.compiler.clone();
    let env_digest = compiler.environment_digest.clone();
    let base_mdl = make_model_control(
        "base-world-reuse",
        "n",
        "management-scope",
        "management-root",
        &env_digest,
        vec![],
    );
    let base_digest =
        register_model_projection_control(&world.admin, &world.store, base_mdl.clone())
            .await
            .unwrap();

    let step_w1 = DevelopmentStepControlV1::build(
        "n",
        &base_mdl.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::World,
            id: "world-reuse-1".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-failure".into(), "run-success".into()],
            ..Default::default()
        },
    )
    .unwrap();
    register_step_control(&world.store, &world.admin, &step_w1)
        .await
        .unwrap();

    let (parent_digest, cand1_digest, cand2_digest) = {
        let mut s = world.store.session().await.unwrap();
        let parent = compile_current_in_session(
            &mut s,
            &world.admin,
            &compiler,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        persist_current_authenticated_bundle(&mut s, &world.admin, &compiler, &parent)
            .await
            .unwrap();
        let cand1 = compile_current_in_session(
            &mut s,
            &world.admin,
            &compiler,
            &SkillPatch {
                content: PatchOp::Set {
                    value: "config_precedence.v1: highest_layer_first step-1".into(),
                },
                dependencies: PatchOp::Set {
                    value: vec!["run-failure".into()],
                },
                ..Default::default()
            },
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        persist_current_authenticated_bundle(&mut s, &world.admin, &compiler, &cand1)
            .await
            .unwrap();
        let cand2 = compile_current_in_session(
            &mut s,
            &world.admin,
            &compiler,
            &SkillPatch {
                content: PatchOp::Set {
                    value: "config_precedence.v1: highest_layer_first step-2".into(),
                },
                dependencies: PatchOp::Set {
                    value: vec!["run-success".into()],
                },
                ..Default::default()
            },
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        persist_current_authenticated_bundle(&mut s, &world.admin, &compiler, &cand2)
            .await
            .unwrap();
        s.commit().await.unwrap();
        (parent.digest, cand1.digest, cand2.digest)
    };
    assert_ne!(cand1_digest, cand2_digest);

    let dev_svc_reg = ServiceRegistration {
        registration_json: dev_reg.registration_json.clone(),
        registration_digest: dev_reg.registration_digest.clone(),
        model_digest: dev_reg.model_digest.clone(),
        retired: false,
    };
    let transport = Arc::new(
        RoutedServiceTransport::new(
            "n",
            &dev_svc_reg,
            SamplingProfile::TemperatureZeroV1,
            &price_version,
        )
        .unwrap(),
    );
    let executor = Context::new("n", "dev-executor", Role::Worker).unwrap();
    let grader = Context::new("n", "dev-grader", Role::Evaluator).unwrap();
    let runner_w1 = ModelProjectionDevelopmentRunner::new(
        world.store.clone(),
        executor.clone(),
        grader.clone(),
        &step_w1.id,
        180,
        transport.clone(),
    )
    .unwrap();
    let manifest = base_mdl.manifest().unwrap();
    let task_id = &base_mdl.tasks[0].task_id;

    // Step 1 on World 1: dispatches parent + candidate 1 (2 calls, 2 budget rows).
    let req1 = DevelopmentRunRequest {
        request_id: "world-reuse-1-step-1".into(),
        namespace: "n".into(),
        purpose: Purpose::Development,
        episode_id: "world-reuse-1".into(),
        step: 1,
        attempt: 1,
        manifest: manifest.clone(),
        parent_bundle_digest: parent_digest.clone(),
        candidate_bundle_digest: cand1_digest.clone(),
        environment_digest: env_digest.clone(),
        grader_digest: model_projection_grader_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        revoke_watermark: 1,
        idempotency_key: "world-reuse-1-step-1".into(),
    };
    seed_prepared_dev_fact(&world, &req1).await;
    let report1 = runner_w1.run(req1.clone()).await.unwrap();
    assert_eq!(server.hits(), 2);
    assert_eq!(count_budget_calls(&world.path).await, 2);
    let expected_parent_receipt =
        model_projection_execution_receipt_id(&step_w1.id, task_id, &parent_digest).unwrap();
    assert_eq!(
        report1.results[0].parent_execution_id,
        expected_parent_receipt
    );
    let expected_step1_parent_call = model_projection_budget_call_id(
        &step_w1.id,
        &req1.request_id,
        task_id,
        DevelopmentSide::Parent,
    )
    .unwrap();
    let calls_after_1 = budget_calls_for_scope(&world.path, "management-scope").await;
    assert!(
        calls_after_1
            .iter()
            .any(|(id, _)| id == &expected_step1_parent_call),
        "step 1 parent call_id must derive from (step.id, job_id, task_id, side): {calls_after_1:?}"
    );
    seed_observed_dev_fact(&world, &req1, &report1, &["run-failure", "run-success"]).await;
    verify_model_projection_run(&world.store, &world.admin, &report1.execution_receipt_id)
        .await
        .unwrap();

    // Step 2 on SAME World 1 with same parent + new candidate 2:
    // MUST reuse Step 1's parent receipt with ZERO new reservation / ZERO new budget row / ZERO extra parent HTTP hit!
    let req2 = DevelopmentRunRequest {
        request_id: "world-reuse-1-step-2".into(),
        namespace: "n".into(),
        purpose: Purpose::Development,
        episode_id: "world-reuse-1".into(),
        step: 2,
        attempt: 1,
        manifest: manifest.clone(),
        parent_bundle_digest: parent_digest.clone(),
        candidate_bundle_digest: cand2_digest.clone(),
        environment_digest: env_digest.clone(),
        grader_digest: model_projection_grader_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        revoke_watermark: 1,
        idempotency_key: "world-reuse-1-step-2".into(),
    };
    seed_prepared_dev_fact(&world, &req2).await;
    let report2 = runner_w1.run(req2.clone()).await.unwrap();
    assert_eq!(
        server.hits(),
        3,
        "Step 2 in the same world must only dispatch candidate 2 (parent reused)"
    );
    assert_eq!(
        count_budget_calls(&world.path).await,
        3,
        "Reusing parent receipt in Step 2 must create zero new budget reservation"
    );
    assert_eq!(
        report2.results[0].parent_execution_id, report1.results[0].parent_execution_id,
        "Step 2 must adopt Step 1's exact parent execution receipt"
    );
    assert_ne!(
        report2.results[0].candidate_execution_id,
        report1.results[0].candidate_execution_id
    );
    assert!(report2.results[0].candidate_passed);
    assert!(!report2.results[0].parent_passed);
    seed_observed_dev_fact(&world, &req2, &report2, &["run-failure", "run-success"]).await;
    verify_model_projection_run(&world.store, &world.admin, &report1.execution_receipt_id)
        .await
        .unwrap();
    verify_model_projection_run(&world.store, &world.admin, &report2.execution_receipt_id)
        .await
        .unwrap();
    for (call_id, _) in budget_calls_for_scope(&world.path, "management-scope").await {
        let budget_ref =
            read_budget_ref(&world.store, &world.admin, "management-scope", &call_id).await;
        assert_eq!(budget_ref.source_ids, step_w1.source_ids);
    }

    // Cross-world isolation: World 2 with SAME base control and SAME parent bundle
    // has a distinct step control id and MUST NOT reuse World 1's parent receipt.
    let step_w2 = DevelopmentStepControlV1::build(
        "n",
        &base_mdl.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::World,
            id: "world-reuse-2".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-failure".into(), "run-success".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_ne!(step_w2.id, step_w1.id);
    register_step_control(&world.store, &world.admin, &step_w2)
        .await
        .unwrap();
    let runner_w2 = ModelProjectionDevelopmentRunner::new(
        world.store.clone(),
        executor.clone(),
        grader.clone(),
        &step_w2.id,
        180,
        transport.clone(),
    )
    .unwrap();
    let req_w2 = DevelopmentRunRequest {
        request_id: "world-reuse-2-step-1".into(),
        namespace: "n".into(),
        purpose: Purpose::Development,
        episode_id: "world-reuse-2".into(),
        step: 1,
        attempt: 1,
        manifest: manifest.clone(),
        parent_bundle_digest: parent_digest.clone(),
        candidate_bundle_digest: cand1_digest.clone(),
        environment_digest: env_digest.clone(),
        grader_digest: model_projection_grader_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        revoke_watermark: 1,
        idempotency_key: "world-reuse-2-step-1".into(),
    };
    seed_prepared_dev_fact(&world, &req_w2).await;
    let report_w2 = runner_w2.run(req_w2).await.unwrap();
    assert_eq!(server.hits(), 5, "World 2 must execute both sides fresh");
    assert_eq!(count_budget_calls(&world.path).await, 5);
    assert_ne!(
        report_w2.results[0].parent_execution_id,
        report1.results[0].parent_execution_id
    );

    // Failed Step 1 parent (no receipt written) -> Step 2 on SAME World 3 dispatches
    // with an independent call_id derived from Step 2's job_id and succeeds cleanly.
    let fail_server = ToggleFailDevServer::spawn(expected_oracle_json(), 1);
    let ServiceRegisterRequest::Register(fail_desc) = parse_service_register_request(&json!({
        "request_key": "register-svc-world-fail",
        "service_id": "svc-world-fail",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": fail_server.endpoint,
        "model": "world-reuse-model",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "fixture-account",
        "max_output_tokens": 64,
        "timeout_ms": 5_000,
        "price": {"currency": "USD", "input_micros_per_mtok": 1_500_000,
                  "output_micros_per_mtok": 2_000_000},
        "sampling_support": ["temperature_zero_v1"],
        "declared_default_effort": null,
    }))
    .unwrap() else {
        panic!("expected register")
    };
    let fail_reg = registration_record("n", &fail_desc, &transport_code_digest()).unwrap();
    let fail_policy_val = dev_only_routing_policy("n", "svc-world-fail");
    let fail_parsed_policy = RoutingPolicy::parse(&fail_policy_val, "n").unwrap();
    let mut fail_prices = std::collections::BTreeMap::new();
    fail_prices.insert(
        "svc-world-fail".to_owned(),
        ServicePrice {
            input_micros_per_mtok: 1_500_000,
            output_micros_per_mtok: 2_000_000,
        },
    );
    let fail_price_version = price_set_version(&fail_parsed_policy, &fail_prices).unwrap();
    let fail_world = paid_world(
        &fail_price_version,
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    {
        let mut s = fail_world.store.session().await.unwrap();
        s.insert_service_registration(
            &fail_world.admin,
            "svc-world-fail",
            &fail_reg.registration_json,
            &fail_reg.registration_digest,
            "svc-world-fail",
            &hash(b"svc-world-fail"),
            1,
        )
        .await
        .unwrap();
        let bind2 = parse_routing_bind_request(&json!({
            "request_key": "bind-world-fail",
            "expected_current_binding_seq": 0,
            "policy": fail_policy_val,
        }))
        .unwrap();
        s.bind_routing_policy(&fail_world.admin, &bind2, &transport_code_digest(), 1)
            .await
            .unwrap();
        s.commit().await.unwrap();
    }
    let fail_compiler = fail_world.compiler.clone();
    let fail_env = fail_compiler.environment_digest.clone();
    let fail_base_mdl = make_model_control(
        "base-world-fail",
        "n",
        "management-scope",
        "management-root",
        &fail_env,
        vec![],
    );
    let fail_base_digest = register_model_projection_control(
        &fail_world.admin,
        &fail_world.store,
        fail_base_mdl.clone(),
    )
    .await
    .unwrap();
    let (fail_parent_digest, fail_cand1_digest, fail_cand2_digest) = {
        let mut s = fail_world.store.session().await.unwrap();
        let p = compile_current_in_session(
            &mut s,
            &fail_world.admin,
            &fail_compiler,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        persist_current_authenticated_bundle(&mut s, &fail_world.admin, &fail_compiler, &p)
            .await
            .unwrap();
        let c1 = compile_current_in_session(
            &mut s,
            &fail_world.admin,
            &fail_compiler,
            &SkillPatch {
                content: PatchOp::Set {
                    value: "config_precedence.v1: highest_layer_first fail-step-1".into(),
                },
                dependencies: PatchOp::Set {
                    value: vec!["run-failure".into()],
                },
                ..Default::default()
            },
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        persist_current_authenticated_bundle(&mut s, &fail_world.admin, &fail_compiler, &c1)
            .await
            .unwrap();
        let c2 = compile_current_in_session(
            &mut s,
            &fail_world.admin,
            &fail_compiler,
            &SkillPatch {
                content: PatchOp::Set {
                    value: "config_precedence.v1: highest_layer_first fail-step-2".into(),
                },
                dependencies: PatchOp::Set {
                    value: vec!["run-success".into()],
                },
                ..Default::default()
            },
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        persist_current_authenticated_bundle(&mut s, &fail_world.admin, &fail_compiler, &c2)
            .await
            .unwrap();
        s.commit().await.unwrap();
        (p.digest, c1.digest, c2.digest)
    };
    let fail_svc_reg = ServiceRegistration {
        registration_json: fail_reg.registration_json.clone(),
        registration_digest: fail_reg.registration_digest.clone(),
        model_digest: fail_reg.model_digest.clone(),
        retired: false,
    };
    let fail_transport = Arc::new(
        RoutedServiceTransport::new(
            "n",
            &fail_svc_reg,
            SamplingProfile::TemperatureZeroV1,
            &fail_price_version,
        )
        .unwrap(),
    );
    let step_w3 = DevelopmentStepControlV1::build(
        "n",
        &fail_base_mdl.id,
        &fail_base_digest,
        StepControlOwner {
            kind: StepOwnerKind::World,
            id: "world-reuse-fail".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-failure".into(), "run-success".into()],
            ..Default::default()
        },
    )
    .unwrap();
    register_step_control(&fail_world.store, &fail_world.admin, &step_w3)
        .await
        .unwrap();
    let runner_w3 = ModelProjectionDevelopmentRunner::new(
        fail_world.store.clone(),
        executor,
        grader,
        &step_w3.id,
        180,
        fail_transport,
    )
    .unwrap();
    let fail_manifest = fail_base_mdl.manifest().unwrap();
    let req_w3_step1 = DevelopmentRunRequest {
        request_id: "world-fail-step-1".into(),
        namespace: "n".into(),
        purpose: Purpose::Development,
        episode_id: "world-reuse-fail".into(),
        step: 1,
        attempt: 1,
        manifest: fail_manifest.clone(),
        parent_bundle_digest: fail_parent_digest.clone(),
        candidate_bundle_digest: fail_cand1_digest,
        environment_digest: fail_env.clone(),
        grader_digest: model_projection_grader_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        revoke_watermark: 1,
        idempotency_key: "world-fail-step-1".into(),
    };
    seed_prepared_dev_fact(&fail_world, &req_w3_step1).await;
    assert!(
        runner_w3.run(req_w3_step1.clone()).await.is_err(),
        "Step 1 must fail cleanly on HTTP 503 without writing a parent receipt"
    );
    assert_eq!(fail_server.hits(), 1);
    assert_eq!(count_budget_calls(&fail_world.path).await, 1);

    let req_w3_step2 = DevelopmentRunRequest {
        request_id: "world-fail-step-2".into(),
        namespace: "n".into(),
        purpose: Purpose::Development,
        episode_id: "world-reuse-fail".into(),
        step: 2,
        attempt: 1,
        manifest: fail_manifest,
        parent_bundle_digest: fail_parent_digest,
        candidate_bundle_digest: fail_cand2_digest,
        environment_digest: fail_env,
        grader_digest: model_projection_grader_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        revoke_watermark: 1,
        idempotency_key: "world-fail-step-2".into(),
    };
    seed_prepared_dev_fact(&fail_world, &req_w3_step2).await;

    // While Step 1's uncertain call is unreconciled, Step 2 cannot bypass the concurrency gate.
    assert!(
        matches!(
            runner_w3.run(req_w3_step2.clone()).await,
            Err(Error::Conflict(ref code)) if code == "root_budget_concurrency_limit"
        ),
        "Unreconciled uncertain Step 1 call must still hold the concurrency slot"
    );
    assert_eq!(fail_server.hits(), 1);

    // Reconcile Step 1's uncertain parent call (stays in ledger, no receipt written).
    let step1_fail_call_id = model_projection_budget_call_id(
        &step_w3.id,
        &req_w3_step1.request_id,
        &fail_base_mdl.tasks[0].task_id,
        DevelopmentSide::Parent,
    )
    .unwrap();
    fail_world
        .store
        .reconcile_budget_call_cost(
            &fail_world.admin,
            "management-scope",
            &step1_fail_call_id,
            &UsageCharge {
                amount_micros: 100,
                currency: "USD".into(),
                pricing_version: fail_price_version.clone(),
                provider_request_id: "reconciled-step1-503".into(),
                usage_record_id: "usage-reconciled-step1-503".into(),
                output_digest: None,
            },
            10,
        )
        .await
        .unwrap();

    let req_w3_step3 = DevelopmentRunRequest {
        request_id: "world-fail-step-3".into(),
        step: 3,
        idempotency_key: "world-fail-step-3".into(),
        ..req_w3_step2
    };
    seed_prepared_dev_fact(&fail_world, &req_w3_step3).await;
    let report_w3_step3 = runner_w3.run(req_w3_step3.clone()).await.unwrap();
    assert_eq!(
        fail_server.hits(),
        3,
        "Step 3 after reconciled failed Step 1 must dispatch fresh parent + candidate 2"
    );
    // 1 reconciled uncertain (step 1) + 1 released pre-dispatch (step 2) + 2 finalized (step 3) = 4
    assert_eq!(count_budget_calls(&fail_world.path).await, 4);
    seed_observed_dev_fact(
        &fail_world,
        &req_w3_step3,
        &report_w3_step3,
        &["run-failure", "run-success"],
    )
    .await;
    verify_model_projection_run(
        &fail_world.store,
        &fail_world.admin,
        &report_w3_step3.execution_receipt_id,
    )
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// 11. Broker parent-authorization lineage L union on ApprovedRelease:
//     empty required_parent_sources still requires L, registers L in
//     budget_ref.source_ids, and refuses after lineage-only source revocation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn broker_unions_parent_authorization_lineage_l_registers_and_revokes_lineage_only_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("activated.sqlite3");
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/provider_other_build/activated.sqlite3"),
        &path,
    )
    .unwrap();
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("n", "fixture-admin", Role::Admin).unwrap();
    let host = Context::new("n", "broker", Role::Host).unwrap();

    // Load the real ApprovedRelease parent and its candidate from the fixture.
    let (frozen, release, candidate, watermark) = {
        let mut s = store.session().await.unwrap();
        let mut profiles: Vec<Value> = s
            .list::<Value>(&admin, "artifact")
            .await
            .unwrap()
            .into_iter()
            .filter(|v| v["schema_version"] == "rsia.frozen_compiler_profile.v2")
            .collect();
        assert_eq!(profiles.len(), 1);
        let frozen: FrozenCompilerProfileV2 =
            serde_json::from_value(profiles.pop().unwrap()).unwrap();
        let mut releases: Vec<PersistentRelease> = s.list(&admin, "release").await.unwrap();
        assert_eq!(releases.len(), 1);
        let release = releases.pop().unwrap();
        let candidate: CurrentReleaseCandidateRecord = s
            .need(&admin, "artifact", &release.candidate_id)
            .await
            .unwrap();
        let watermark = s.watermark(&host).await.unwrap().unwrap().0 as u64;
        // Confirm the fixture release's lineage L is ["S1", "S2"] while skill.dependencies is empty.
        assert!(candidate.bundle.skill.dependencies.is_empty());
        let lineage_l = parent_source_set_l_in_session(&mut s, &admin, &release.bundle_digest)
            .await
            .unwrap();
        assert_eq!(lineage_l, vec!["S1", "S2"]);
        s.commit().await.unwrap();
        (frozen, release, candidate, watermark)
    };

    authorize_root(&store, &admin, "scope-lineage-l", "root-lineage-l", "v1").await;
    seed_run(&store, &admin, "run-direct-only").await;

    // Resolve Current compiler inputs against the real ApprovedRelease parent.
    let compiler_req = CompilerInputRequest {
        profile: Profile {
            id: frozen.profile_id.clone(),
            evolution_enabled: true,
            parent_digest: release.bundle_digest.clone(),
            baseline_digest: LoadedFrozenCompilerProfile::from(frozen.clone())
                .baseline_digest()
                .unwrap(),
        },
        search_parent: candidate.bundle.skill.clone(),
        baseline: frozen.baseline_skill.clone(),
        search_parent_strategy: candidate.bundle.improver.clone(),
        expected_parent_strategy_digest: None,
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: frozen.capabilities.clone(),
        environment_digest: frozen.environment_digest.clone(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    };
    let compiler_use = {
        let mut s = store.session().await.unwrap();
        let inputs = Box::pin(resolve_current_compiler_inputs(
            &mut s,
            &host,
            &compiler_req,
        ))
        .await
        .unwrap();
        let used = CurrentCompilerInputUse::new(compiler_req.clone(), inputs.binding().clone());
        s.commit().await.unwrap();
        used
    };

    let build_bound = |request_id: &str| {
        let req = ModelRequest::build(
            ModelRequestContext {
                request_id: request_id.into(),
                namespace: "n".into(),
                purpose: Purpose::Development,
                stage: ModelStage::ReflectSuccess,
                episode_id: "ep-lineage-l".into(),
                step: 1,
                attempt: 1,
                parent_skill_digest: skill_snapshot_digest(&candidate.bundle.skill).unwrap(),
                bundle_digest: release.bundle_digest.clone(),
                source_closure: vec![EvidenceRef {
                    id: "run-direct-only".into(),
                    digest: hash(b"run-direct-only"),
                }],
                model_digest: hash(b"model"),
                tools_digest: hash(b"tools"),
                rules_digest: hash(b"rules"),
                sampling_digest: hash(b"sampling"),
                revoke_watermark: watermark,
                max_suggestions: 4,
            },
            vec![ModelInputPart {
                role: ModelInputRole::User,
                label: "trace".into(),
                content: "lineage L test".into(),
            }],
        )
        .unwrap();
        let current = CurrentBoundModelRequest::new(req, compiler_use.clone()).unwrap();
        serde_json::from_value::<ReadBoundModelRequest>(json!(&current)).unwrap()
    };

    let base = make_config_control(
        "base-lineage-l",
        "n",
        "scope-lineage-l",
        "root-lineage-l",
        &frozen.environment_digest,
        vec![],
    );
    let base_digest = register_config_projection_control(&admin, &store, base.clone())
        .await
        .unwrap();

    // Step A omits S1/S2 (only has run-direct-only); Step B includes S1/S2 as parent_sources.
    let step_missing_l = DevelopmentStepControlV1::build(
        "n",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-missing-lineage-l".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-direct-only".into()],
            ..Default::default()
        },
    )
    .unwrap();
    register_step_control(&store, &admin, &step_missing_l)
        .await
        .unwrap();

    let step_with_l = DevelopmentStepControlV1::build(
        "n",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-with-lineage-l".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-direct-only".into()],
            parent_sources: vec!["S1".into(), "S2".into()],
            ..Default::default()
        },
    )
    .unwrap();
    register_step_control(&store, &admin, &step_with_l)
        .await
        .unwrap();

    let cfg = BrokerConfig {
        billing_scope: "scope-lineage-l".into(),
        actor: "broker".into(),
        currency: "USD".into(),
        pricing_version: "v1".into(),
        max_cost_micros: 1_000,
        lease_seconds: 60,
    };
    let calls_before = count_budget_calls(&path).await;

    // 1. Refuse: required_parent_sources is EMPTY, so ONLY broker's parent_source_set_l union
    //    forces step_missing_l to fail containment with Conflict, 0 transport hits, 0 new rows.
    let transport_refuse = RecordingTransport::new();
    let captured_refuse = transport_refuse.requests.clone();
    let broker_refuse = PersistentModelBroker::new(store.clone(), transport_refuse, cfg.clone())
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::RequiredStepControl {
            step_control_id: step_missing_l.id.clone(),
            required_parent_sources: vec![],
        });
    let err = broker_refuse
        .dispatch_compiler_bound(build_bound("call-lineage-missing"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::Conflict(msg) if msg != SOURCE_REVOKED_CODE),
        "broker must refuse step missing ApprovedRelease lineage L even when required_parent_sources is empty: {err:?}"
    );
    assert!(captured_refuse.lock().unwrap().is_empty());
    assert_eq!(count_budget_calls(&path).await, calls_before);

    // 2. Allow: step_with_l covers L, succeeds, and registers S1 & S2 in budget_ref.source_ids.
    let transport_ok = RecordingTransport::new();
    let captured_ok = transport_ok.requests.clone();
    let broker_ok = PersistentModelBroker::new(store.clone(), transport_ok, cfg.clone())
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::RequiredStepControl {
            step_control_id: step_with_l.id.clone(),
            required_parent_sources: vec![],
        });
    let resp = broker_ok
        .dispatch_compiler_bound(build_bound("call-lineage-ok"))
        .await
        .unwrap();
    assert!(matches!(resp, ModelResponse::Completed { .. }));
    assert_eq!(captured_ok.lock().unwrap().len(), 1);
    assert_eq!(count_budget_calls(&path).await, calls_before + 1);
    let budget_ref = read_budget_ref(&store, &admin, "scope-lineage-l", "call-lineage-ok").await;
    assert_eq!(budget_ref.source_ids, vec!["S1", "S2", "run-direct-only"]);

    // 3. Revoke S2 (present ONLY in parent lineage L, NOT in request.source_closure):
    //    new dispatch fails closed with 0 transport hits & 0 new rows, and evaluator/observation gates refuse.
    LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "S2".into(),
        },
        "revoke-lineage-only-s2",
        20,
    )
    .await
    .unwrap();
    let transport_after = RecordingTransport::new();
    let captured_after = transport_after.requests.clone();
    let broker_after = PersistentModelBroker::new(store.clone(), transport_after, cfg.clone())
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::RequiredStepControl {
            step_control_id: step_with_l.id.clone(),
            required_parent_sources: vec![],
        });
    // Bound dispatch with stale watermark fails closed before reservation.
    let after_bound = broker_after
        .dispatch_compiler_bound(build_bound("call-lineage-after-revoke"))
        .await;
    assert!(
        after_bound.is_err(),
        "stale bound dispatch after S2 revocation must fail closed: {after_bound:?}"
    );
    // Re-resolving Current compiler inputs at the new watermark also fails closed because S2 is revoked.
    {
        let mut s = store.session().await.unwrap();
        let new_wm = s.watermark(&host).await.unwrap().unwrap().0 as u64;
        let mut fresh_req = compiler_req.clone();
        fresh_req.revoke_watermark = new_wm;
        assert!(
            Box::pin(resolve_current_compiler_inputs(&mut s, &host, &fresh_req))
                .await
                .is_err(),
            "re-resolving ApprovedRelease compiler inputs after S2 revocation must fail closed"
        );
        s.commit().await.unwrap();
    }
    // Even an unbound dispatch carrying only live run-direct-only is refused with SourceRevoked
    // because step_with_l registered S2 from lineage L.
    let transport_unbound = RecordingTransport::new();
    let captured_unbound = transport_unbound.requests.clone();
    let broker_unbound = PersistentModelBroker::new(store.clone(), transport_unbound, cfg)
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::RequiredStepControl {
            step_control_id: step_with_l.id.clone(),
            required_parent_sources: vec![],
        });
    let after_unbound = broker_unbound
        .dispatch(sample_model_request(
            "n",
            "call-lineage-unbound-after-revoke",
            &["run-direct-only"],
        ))
        .await
        .unwrap();
    assert!(
        matches!(
            &after_unbound,
            ModelResponse::Rejected {
                kind: ModelRejectionKind::Unauthorized,
                reason,
                dispatch: RejectedDispatch::NotDispatched,
                ..
            } if reason.contains("source_revoked")
        ),
        "revoking lineage-only source S2 must refuse step dispatch with SourceRevoked: {after_unbound:?}"
    );
    assert!(captured_after.lock().unwrap().is_empty());
    assert!(captured_unbound.lock().unwrap().is_empty());
    assert_eq!(count_budget_calls(&path).await, calls_before + 1);

    assert!(matches!(
        select_evaluator(&store, &admin, &step_with_l.id).await,
        Err(Error::Conflict(ref code)) if code == SOURCE_REVOKED_CODE
    ));
    let mut s = store.session().await.unwrap();
    assert!(matches!(
        verify_step_observation_gate_in_session(
            &mut s,
            &admin,
            &step_with_l.id,
            &[
                "S1".into(),
                "S2".into(),
                "run-direct-only".into()
            ],
            &[],
            &["S1".into(), "S2".into()],
        )
        .await,
        Err(Error::Conflict(ref code)) if code == SOURCE_REVOKED_CODE
    ));
    s.commit().await.unwrap();
}

// ---------------------------------------------------------------------------
// 12. ModelProjection observation gate negative cases:
//     missing observed source, empty observed sources, extra observed source,
//     and revoked in_use source (outside candidate closure)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn model_projection_observation_gate_rejects_missing_extra_and_revoked_sources() {
    let server = DevAnswerServer::spawn(expected_oracle_json());
    let ServiceRegisterRequest::Register(dev_desc) = parse_service_register_request(&json!({
        "request_key": "register-svc-obs-gate",
        "service_id": "svc-obs-gate",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": server.endpoint,
        "model": "obs-gate-model",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "fixture-account",
        "max_output_tokens": 64,
        "timeout_ms": 5_000,
        "price": {"currency": "USD", "input_micros_per_mtok": 1_500_000,
                  "output_micros_per_mtok": 2_000_000},
        "sampling_support": ["temperature_zero_v1"],
        "declared_default_effort": null,
    }))
    .unwrap() else {
        panic!("expected register")
    };
    let dev_reg = registration_record("n", &dev_desc, &transport_code_digest()).unwrap();
    let policy_val = dev_only_routing_policy("n", "svc-obs-gate");
    let parsed_policy = RoutingPolicy::parse(&policy_val, "n").unwrap();
    let mut prices = std::collections::BTreeMap::new();
    prices.insert(
        "svc-obs-gate".to_owned(),
        ServicePrice {
            input_micros_per_mtok: 1_500_000,
            output_micros_per_mtok: 2_000_000,
        },
    );
    let price_version = price_set_version(&parsed_policy, &prices).unwrap();
    let world = paid_world(&price_version, ROUTED_CAP, &["run-failure", "run-success"]).await;
    seed_run(&world.store, &world.admin, "run-in-use-only").await;
    seed_run(&world.store, &world.admin, "run-extra-obs").await;
    {
        let mut s = world.store.session().await.unwrap();
        s.insert_service_registration(
            &world.admin,
            "svc-obs-gate",
            &dev_reg.registration_json,
            &dev_reg.registration_digest,
            "svc-obs-gate",
            &hash(b"svc-obs-gate"),
            1,
        )
        .await
        .unwrap();
        let bind = parse_routing_bind_request(&json!({
            "request_key": "bind-obs-gate",
            "expected_current_binding_seq": 0,
            "policy": policy_val,
        }))
        .unwrap();
        s.bind_routing_policy(&world.admin, &bind, &transport_code_digest(), 1)
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    let compiler = world.compiler.clone();
    let env_digest = compiler.environment_digest.clone();
    let base_mdl = make_model_control(
        "base-obs-gate",
        "n",
        "management-scope",
        "management-root",
        &env_digest,
        vec![],
    );
    let base_digest =
        register_model_projection_control(&world.admin, &world.store, base_mdl.clone())
            .await
            .unwrap();
    let step = DevelopmentStepControlV1::build(
        "n",
        &base_mdl.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-obs-gate".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-failure".into(), "run-success".into()],
            in_use_sources: vec!["run-in-use-only".into()],
            ..Default::default()
        },
    )
    .unwrap();
    register_step_control(&world.store, &world.admin, &step)
        .await
        .unwrap();

    let (parent_digest, cand_digest) = {
        let mut s = world.store.session().await.unwrap();
        let parent = compile_current_in_session(
            &mut s,
            &world.admin,
            &compiler,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        persist_current_authenticated_bundle(&mut s, &world.admin, &compiler, &parent)
            .await
            .unwrap();
        let cand = compile_current_in_session(
            &mut s,
            &world.admin,
            &compiler,
            &SkillPatch {
                content: PatchOp::Set {
                    value: "config_precedence.v1: highest_layer_first obs-gate".into(),
                },
                dependencies: PatchOp::Set {
                    value: vec!["run-failure".into()],
                },
                ..Default::default()
            },
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        persist_current_authenticated_bundle(&mut s, &world.admin, &compiler, &cand)
            .await
            .unwrap();
        s.commit().await.unwrap();
        (parent.digest, cand.digest)
    };

    let dev_svc_reg = ServiceRegistration {
        registration_json: dev_reg.registration_json.clone(),
        registration_digest: dev_reg.registration_digest.clone(),
        model_digest: dev_reg.model_digest.clone(),
        retired: false,
    };
    let transport = Arc::new(
        RoutedServiceTransport::new(
            "n",
            &dev_svc_reg,
            SamplingProfile::TemperatureZeroV1,
            &price_version,
        )
        .unwrap(),
    );
    let executor = Context::new("n", "dev-executor", Role::Worker).unwrap();
    let grader = Context::new("n", "dev-grader", Role::Evaluator).unwrap();
    let runner = ModelProjectionDevelopmentRunner::new(
        world.store.clone(),
        executor,
        grader,
        &step.id,
        180,
        transport,
    )
    .unwrap();
    let req = DevelopmentRunRequest {
        request_id: "obs-gate-step-1".into(),
        namespace: "n".into(),
        purpose: Purpose::Development,
        episode_id: "ep-obs-gate".into(),
        step: 1,
        attempt: 1,
        manifest: base_mdl.manifest().unwrap(),
        parent_bundle_digest: parent_digest,
        candidate_bundle_digest: cand_digest,
        environment_digest: env_digest,
        grader_digest: model_projection_grader_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        revoke_watermark: 1,
        idempotency_key: "obs-gate-step-1".into(),
    };
    seed_prepared_dev_fact(&world, &req).await;
    let report = runner.run(req.clone()).await.unwrap();
    assert_eq!(server.hits(), 2);

    // 1. Valid observed set passes both with explicit run-in-use-only and with only run_ids
    //    (because the 4-part observation gate unions stored step.in_use_source_ids).
    seed_observed_dev_fact(
        &world,
        &req,
        &report,
        &["run-failure", "run-in-use-only", "run-success"],
    )
    .await;
    verify_model_projection_run(&world.store, &world.admin, &report.execution_receipt_id)
        .await
        .unwrap();
    seed_observed_dev_fact(&world, &req, &report, &["run-failure", "run-success"]).await;
    verify_model_projection_run(&world.store, &world.admin, &report.execution_receipt_id)
        .await
        .unwrap();

    // 2. Missing an observed run (omitting run-success) fails with Conflict.
    seed_observed_dev_fact(&world, &req, &report, &["run-failure", "run-in-use-only"]).await;
    let err_missing =
        verify_model_projection_run(&world.store, &world.admin, &report.execution_receipt_id)
            .await
            .unwrap_err();
    assert!(
        matches!(&err_missing, Error::Conflict(m) if m != SOURCE_REVOKED_CODE),
        "missing observed source must fail with Conflict: {err_missing:?}"
    );

    // 3. Empty observed runs (matching base control's empty source_ids) MUST fail with Conflict.
    seed_observed_dev_fact(&world, &req, &report, &[]).await;
    let err_empty =
        verify_model_projection_run(&world.store, &world.admin, &report.execution_receipt_id)
            .await
            .unwrap_err();
    assert!(
        matches!(&err_empty, Error::Conflict(m) if m != SOURCE_REVOKED_CODE),
        "empty observed sources must fail with Conflict: {err_empty:?}"
    );

    // 4. Extra observed run fails with Conflict.
    seed_observed_dev_fact(
        &world,
        &req,
        &report,
        &[
            "run-failure",
            "run-in-use-only",
            "run-success",
            "run-extra-obs",
        ],
    )
    .await;
    let err_extra =
        verify_model_projection_run(&world.store, &world.admin, &report.execution_receipt_id)
            .await
            .unwrap_err();
    assert!(
        matches!(&err_extra, Error::Conflict(m) if m != SOURCE_REVOKED_CODE),
        "extra observed source must fail with Conflict: {err_extra:?}"
    );

    // 5. Restore valid observed set, verify pass, then revoke run-in-use-only (outside candidate closure):
    //    observation gate MUST refuse with source_revoked.
    seed_observed_dev_fact(
        &world,
        &req,
        &report,
        &["run-failure", "run-in-use-only", "run-success"],
    )
    .await;
    verify_model_projection_run(&world.store, &world.admin, &report.execution_receipt_id)
        .await
        .unwrap();
    LifecycleStore::begin_revoke(
        &world.admin,
        &world.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-in-use-only".into(),
        },
        "revoke-in-use-obs",
        25,
    )
    .await
    .unwrap();
    let err_revoked =
        verify_model_projection_run(&world.store, &world.admin, &report.execution_receipt_id)
            .await
            .unwrap_err();
    assert!(
        matches!(&err_revoked, Error::Conflict(code) if code == SOURCE_REVOKED_CODE),
        "revoking in_use source must fail model-projection observation gate with source_revoked: {err_revoked:?}"
    );
}

// ---------------------------------------------------------------------------
// 13. Indirect / upstream source revocation:
//     edge (run-in-use-indirect -> run-upstream), revoke run-upstream only ->
//     refuses new step registration, select_evaluator, broker dispatch
//     (even with clean request.source_closure), and observation gate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn indirect_upstream_source_revocation_refuses_registration_dispatch_and_observation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("indirect.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = admin_ctx("ns-ind");
    let env = hash(b"env");
    authorize_root(&store, &admin, "scope-ind", "root-ind", "v1").await;
    for run in ["run-clean", "run-in-use-indirect", "run-upstream"] {
        seed_run(&store, &admin, run).await;
    }
    // Dependency edge: run-in-use-indirect depends on run-upstream.
    {
        let mut s = store.session().await.unwrap();
        s.put_edge(&admin, "run", "run-in-use-indirect", "run", "run-upstream")
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    let base = make_config_control("base-ind", "ns-ind", "scope-ind", "root-ind", &env, vec![]);
    let base_digest = register_config_projection_control(&admin, &store, base.clone())
        .await
        .unwrap();
    let step = DevelopmentStepControlV1::build(
        "ns-ind",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-ind-before".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-clean".into()],
            in_use_sources: vec!["run-in-use-indirect".into()],
            ..Default::default()
        },
    )
    .unwrap();
    register_step_control(&store, &admin, &step).await.unwrap();

    let cfg = BrokerConfig {
        billing_scope: "scope-ind".into(),
        actor: "optimizer".into(),
        currency: "USD".into(),
        pricing_version: "v1".into(),
        max_cost_micros: 1_000,
        lease_seconds: 60,
    };

    // Before revocation: select_evaluator, broker dispatch, and observation gate all pass.
    assert!(matches!(
        select_evaluator(&store, &admin, &step.id).await.unwrap(),
        SelectedEvaluator::ConfigProjection(_)
    ));
    {
        let transport = RecordingTransport::new();
        let broker = PersistentModelBroker::new(store.clone(), transport, cfg.clone())
            .unwrap()
            .with_step_source_registration(StepSourceRegistration::RequiredStepControl {
                step_control_id: step.id.clone(),
                required_parent_sources: vec![],
            });
        let resp = broker
            .dispatch(sample_model_request(
                "ns-ind",
                "call-ind-before",
                &["run-clean"],
            ))
            .await
            .unwrap();
        assert!(matches!(resp, ModelResponse::Completed { .. }));
        assert_eq!(count_budget_calls(&path).await, 1);
    }
    {
        let mut s = store.session().await.unwrap();
        verify_step_observation_gate_in_session(
            &mut s,
            &admin,
            &step.id,
            &["run-clean".into(), "run-in-use-indirect".into()],
            &[],
            &[],
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    // Revoke ONLY run-upstream (NOT run-clean and NOT run-in-use-indirect directly).
    LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-upstream".into(),
        },
        "revoke-upstream-only",
        50,
    )
    .await
    .unwrap();

    // 1. Registering a new step control naming run-in-use-indirect refuses with source_revoked and 0 writes.
    let step_after = DevelopmentStepControlV1::build(
        "ns-ind",
        &base.id,
        &base_digest,
        StepControlOwner {
            kind: StepOwnerKind::Job,
            id: "job-ind-after".into(),
        },
        &StepSourceParts {
            run_ids: vec!["run-clean".into()],
            in_use_sources: vec!["run-in-use-indirect".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let reg_err = register_step_control(&store, &admin, &step_after)
        .await
        .unwrap_err();
    assert!(
        matches!(&reg_err, Error::Conflict(code) if code == SOURCE_REVOKED_CODE),
        "step registration must refuse indirectly revoked upstream source: {reg_err:?}"
    );
    assert!(
        read_object_raw(
            &store,
            &admin,
            "artifact",
            &storage_id(CONTROL_KIND, &step_after.id).unwrap()
        )
        .await
        .is_none()
    );

    // 2. select_evaluator refuses existing step with source_revoked.
    let sel_err = select_evaluator(&store, &admin, &step.id)
        .await
        .unwrap_err();
    assert!(
        matches!(&sel_err, Error::Conflict(code) if code == SOURCE_REVOKED_CODE),
        "select_evaluator must refuse indirectly revoked upstream source: {sel_err:?}"
    );

    // 3. Broker dispatch refuses with SourceRevoked even though request.source_closure is ONLY run-clean!
    let transport_after = RecordingTransport::new();
    let captured_after = transport_after.requests.clone();
    let broker_after = PersistentModelBroker::new(store.clone(), transport_after, cfg)
        .unwrap()
        .with_step_source_registration(StepSourceRegistration::RequiredStepControl {
            step_control_id: step.id.clone(),
            required_parent_sources: vec![],
        });
    let resp_after = broker_after
        .dispatch(sample_model_request(
            "ns-ind",
            "call-ind-after",
            &["run-clean"],
        ))
        .await
        .unwrap();
    assert!(
        matches!(
            &resp_after,
            ModelResponse::Rejected {
                kind: ModelRejectionKind::Unauthorized,
                reason,
                dispatch: RejectedDispatch::NotDispatched,
                ..
            } if reason.contains("source_revoked")
        ),
        "broker must refuse indirectly revoked step source with SourceRevoked: {resp_after:?}"
    );
    assert!(captured_after.lock().unwrap().is_empty());
    assert_eq!(count_budget_calls(&path).await, 1);

    // 4. Observation gate refuses existing step with source_revoked.
    let mut s = store.session().await.unwrap();
    let obs_err = verify_step_observation_gate_in_session(
        &mut s,
        &admin,
        &step.id,
        &["run-clean".into(), "run-in-use-indirect".into()],
        &[],
        &[],
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&obs_err, Error::Conflict(code) if code == SOURCE_REVOKED_CODE),
        "observation gate must refuse indirectly revoked upstream source: {obs_err:?}"
    );
    s.commit().await.unwrap();
}
