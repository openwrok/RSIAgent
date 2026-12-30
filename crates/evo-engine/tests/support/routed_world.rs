//! A world that `optimization.step` can run in, and registered loopback model
//! services for its routed stages.
use crate::trusted_compiler_inputs;
use evo_core::contract::SkillPatch;
use evo_core::contract::{HostCapabilities, ImproverPatch, SkillSnapshot};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::optimization::{
    OptimizationTrace, SkillFailureDiagnosis, SkillFailureKind, TraceOutcome,
};
use evo_core::routing::{RoutingPolicy, ServicePrice, price_set_version};
use evo_core::skill_edit::{
    EvidenceClosure, EvidenceRef, SKILL_EDIT_COMPILER_VERSION, SKILL_EDIT_SCHEMA, SkillEditBatch,
    skill_snapshot_digest,
};
use evo_core::{Context, Role, Strategy, fingerprint, hash};
use evo_engine::compiler::compile_current_in_session;
use evo_engine::curriculum_profiles::RegisteredPureFunctionProfileV1;
use evo_engine::development::projection::{
    ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
};
use evo_engine::development::{
    DevelopmentControlV1, DevelopmentEvidenceScope, DevelopmentTaskSpecV1,
    RegisteredDevelopmentRunner, RegisteredTargetInputV1, register_development_control,
    registered_runner_digest,
};
use evo_engine::dispatch::OptimizationStepManagementRequest;
use evo_engine::evidence::{
    StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
};
use evo_engine::formal_authority::CompilerInputRequest;
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_engine::stage_router::{StageBrokerAccount, StageBrokerRouter};
use evo_engine::streaming_evaluator::{FixedGraderMethod, FixedGraderSpec};
use evo_storage::Store;
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::routing::ServiceRegistration;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;

/// The config projection target allows one temporary workspace in a process,
/// so whatever reaches that evaluation takes a turn; the rest runs in parallel.
/// A test may hold several turns. One that evaluates without a turn gets the
/// workspace's own error when it meets another, not a passing result.
static WORKSPACE: (Mutex<Option<(ThreadId, usize)>>, Condvar) = (Mutex::new(None), Condvar::new());

pub struct WorkspaceTurn(ThreadId);

impl WorkspaceTurn {
    #[allow(dead_code)] // not every test crate that shares this module runs config projection
    pub fn take() -> Self {
        let (holder, free) = &WORKSPACE;
        let me = std::thread::current().id();
        let mut held = free
            .wait_while(holder.lock().unwrap_or_else(|e| e.into_inner()), |held| {
                held.is_some_and(|(owner, _)| owner != me)
            })
            .unwrap_or_else(|e| e.into_inner());
        let worlds = held.map_or(0, |(_, worlds)| worlds);
        *held = Some((me, worlds + 1));
        Self(me)
    }
}

impl Drop for WorkspaceTurn {
    fn drop(&mut self) {
        let (holder, free) = &WORKSPACE;
        let mut held = holder.lock().unwrap_or_else(|e| e.into_inner());
        *held = held
            .filter(|(owner, worlds)| *owner == self.0 && *worlds > 1)
            .map(|(owner, worlds)| (owner, worlds - 1));
        free.notify_all();
    }
}

/// The directory of a world, and its turn at the workspace if it takes one.
pub struct WorldDir {
    _dir: tempfile::TempDir,
    #[allow(dead_code)] // held when a test crate takes a workspace turn
    turn: Option<WorkspaceTurn>,
}

impl WorldDir {
    /// Held as long as the world is.
    #[allow(dead_code)] // not every test crate that shares this module runs config projection
    pub fn take_turn(&mut self) {
        self.turn.get_or_insert_with(WorkspaceTurn::take);
    }
}

pub struct PaidWorld {
    pub _dir: WorldDir,
    pub path: std::path::PathBuf,
    pub store: Store,
    pub admin: Context,
    #[allow(dead_code)]
    pub journal: Context,
    pub request: Value,
    #[allow(dead_code)]
    pub compiler: CompilerInputRequest,
    #[allow(dead_code)]
    pub v1_request: Value,
}
/// The root budget `<name>-scope` at `pricing_version` and the development
/// control `<name>-development` that charges it.
pub async fn authorize(
    store: &Store,
    admin: &Context,
    name: &str,
    pricing_version: &str,
    per_call_cap_micros: i64,
    environment_digest: &str,
) {
    store
        .authorize_root_budget(
            admin,
            &RootBudgetAuthorization {
                root_budget_id: format!("{name}-root"),
                billing_scope: format!("{name}-scope"),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: pricing_version.into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: hash(b"real-admin-software-authorization"),
                per_call_cap_micros,
                total_limit_micros: 50 * per_call_cap_micros,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let control = ConfigProjectionControlV1::registered(
        format!("{name}-development"),
        "n",
        format!("{name}-scope"),
        format!("{name}-root"),
        "dev-executor",
        "dev-grader",
        "optimizer",
        format!("{name}-manifest"),
        vec![
            ConfigProjectionTaskV1::registered(
                "family-a",
                json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1}),
            )
            .unwrap(),
        ],
        environment_digest.into(),
        hash(b"rules"),
        hash(b"tools"),
        vec![],
        1,
    )
    .unwrap();
    register_config_projection_control(admin, store, control)
        .await
        .unwrap();
}

/// The identity-only control `<id>` of the pure-function target, charging the
/// root that [`authorize`] made for `name`.
#[allow(dead_code)] // not every test crate that shares this module selects one
pub async fn register_identity_control(
    store: &Store,
    admin: &Context,
    name: &str,
    id: &str,
    environment_digest: &str,
) {
    let profile = RegisteredPureFunctionProfileV1::clamp_i64();
    let grader = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let mut control = DevelopmentControlV1 {
        schema_version: DevelopmentControlV1::SCHEMA.into(),
        id: id.into(),
        namespace: "n".into(),
        billing_scope: format!("{name}-scope"),
        root_budget_id: format!("{name}-root"),
        executor_actor: "dev-executor".into(),
        grader_actor: "dev-grader".into(),
        proposer_actor: "optimizer".into(),
        manifest_id: format!("{name}-manifest"),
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
        environment_digest: environment_digest.into(),
        fixed_grader: grader.clone(),
        grader_digest: fingerprint(&grader).unwrap(),
        oracle_digest: profile.oracle_digest,
        target_digest: profile.target_digest,
        runner_digest: registered_runner_digest().unwrap(),
        rules_digest: hash(b"rules"),
        tools_digest: hash(b"tools"),
        source_ids: vec![],
        evidence_scope: DevelopmentEvidenceScope::RegisteredPureFunctionExecution,
        created_at_unix_seconds: 1,
    };
    control.manifest_digest = control.manifest().unwrap().digest;
    register_development_control(admin, store, control)
        .await
        .unwrap();
}

/// Everything `optimization.step` needs but the model backend and the runner.
pub async fn paid_world(
    pricing_version: &str,
    per_call_cap_micros: i64,
    run_ids: &[&str],
) -> PaidWorld {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("paid.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("n", "admin", Role::Admin).unwrap();
    let host = Context::new("n", "host", Role::Host).unwrap();
    let journal = Context::new("n", "optimizer", Role::Worker).unwrap();
    let caps = HostCapabilities {
        available: BTreeSet::new(),
        granted: BTreeSet::new(),
    };
    let skill = SkillSnapshot {
        content: "old".into(),
        applicability: "applies".into(),
        counterexample: "counter".into(),
        required_capabilities: vec![],
        dependencies: vec![],
    };
    let originals = trusted_compiler_inputs::inputs(
        "n",
        "management-profile",
        skill,
        Strategy::default(),
        caps.clone(),
        &hash(b"environment"),
    );
    trusted_compiler_inputs::install(&store, &originals)
        .await
        .unwrap();
    let compiler = CompilerInputRequest {
        profile: originals.profile.clone(),
        search_parent: originals.root.skill.clone(),
        baseline: originals.frozen.baseline_skill.clone(),
        search_parent_strategy: originals.root.strategy.clone(),
        expected_parent_strategy_digest: None,
        baseline_strategy: originals.frozen.baseline_strategy.clone(),
        capabilities: caps,
        environment_digest: hash(b"environment"),
        purpose: Purpose::Development,
        revoke_watermark: 1,
    };
    for (id, family, outcome) in [
        ("run-failure", "family-a", TraceOutcome::TaskFailure),
        ("run-success", "family-b", TraceOutcome::Success),
    ] {
        let trace = OptimizationTrace {
            run_id: id.into(),
            parent_family: family.into(),
            source_digest: hash(id.as_bytes()),
            purpose: Purpose::Development,
            outcome,
            diagnosis: (outcome == TraceOutcome::TaskFailure).then(|| SkillFailureDiagnosis {
                kind: SkillFailureKind::SkillDefect,
                skill_id: "skill-a".into(),
                bundle_digest: compiler.profile.parent_digest.clone(),
                request_digest: hash(b"task-request"),
                rule_id: Some("rule-a".into()),
                support: vec![EvidenceRef {
                    id: id.into(),
                    digest: hash(id.as_bytes()),
                }],
                counterexamples: vec![],
                reason: "fixture defect".into(),
            }),
            excerpt: id.into(),
            seed: 1,
        };
        store_trace_authority(
            &store,
            &host,
            &StoredTraceAuthority {
                schema_version: "rsia.optimization.source.v1".into(),
                record: StoredRunRecord {
                    id: id.into(),
                    body: id.as_bytes().to_vec(),
                    parent_family: family.into(),
                    task_origin: TaskOrigin::TrustedRun,
                    execution_attestation: ExecutionAttestation::TrustedHost,
                    purpose: Purpose::Development,
                },
                trace,
                excerpt_start: 0,
                excerpt_end: id.len(),
            },
        )
        .await
        .unwrap();
    }
    let selection = SourceSelection {
        roots: vec![],
        run_ids: run_ids.iter().map(|id| (*id).into()).collect(),
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    store_source_selection(&store, &host, &selection)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    s.bump_watermark(&admin, &hash(b"initial-watermark"))
        .await
        .unwrap();
    let template = SkillEditBatch {
        schema_version: SKILL_EDIT_SCHEMA.into(),
        compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
        namespace: "n".into(),
        profile_id: compiler.profile.id.clone(),
        skill_id: "skill-a".into(),
        skill_version: "v1".into(),
        input_digest: skill_snapshot_digest(&compiler.search_parent).unwrap(),
        approved_parent_digest: compiler.profile.parent_digest.clone(),
        safe_baseline_digest: compiler.profile.baseline_digest.clone(),
        evidence: EvidenceClosure {
            support: vec![],
            counterexamples: vec![],
            dependencies: vec![],
        },
        edits: vec![],
    };
    let template_ref = format!("edtpl-{}", fingerprint(&template).unwrap());
    let patch_ref = format!(
        "imppatch-{}",
        fingerprint(&ImproverPatch::default()).unwrap()
    );
    let source_selection_ref = format!("optgrant-{}", fingerprint(&selection).unwrap());
    s.put(&admin, "artifact", &template_ref, admin.actor(), &template)
        .await
        .unwrap();
    s.put(
        &admin,
        "artifact",
        &patch_ref,
        admin.actor(),
        &ImproverPatch::default(),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    authorize(
        &store,
        &admin,
        "management",
        pricing_version,
        per_call_cap_micros,
        &compiler.environment_digest,
    )
    .await;
    let v1_request = serde_json::to_value(OptimizationStepManagementRequest {
        schema_version: "rsia.management.optimization_step.v1".into(),
        request_key: "paid-management".into(),
        compiler: compiler.clone(),
        source_selection_ref: source_selection_ref.clone(),
        edit_template_ref: template_ref.clone(),
        improver_patch_ref: patch_ref.clone(),
        development_control_id: "management-development".into(),
    })
    .unwrap();
    let request = json!({
        "schema_version": evo_engine::compiler_derivation::OPTIMIZATION_STEP_V2_SCHEMA,
        "request_key": "paid-management",
        "profile_id": compiler.profile.id,
        "source_selection_ref": source_selection_ref,
        "edit_template_ref": template_ref,
        "improver_patch_ref": patch_ref,
        "development_control_id": "management-development",
    });
    // Written once with the empty root; a step only reads it.
    let mut s = store.session().await.unwrap();
    compile_current_in_session(
        &mut s,
        &admin,
        &compiler,
        &SkillPatch::default(),
        &ImproverPatch::default(),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    PaidWorld {
        _dir: WorldDir {
            _dir: dir,
            turn: None,
        },
        path,
        store,
        admin,
        journal,
        request,
        compiler,
        v1_request,
    }
}
#[allow(dead_code)]
pub fn paid_runner(store: &Store) -> Arc<RegisteredDevelopmentRunner> {
    Arc::new(
        RegisteredDevelopmentRunner::new(
            store.clone(),
            Context::new("n", "dev-executor", Role::Worker).unwrap(),
            Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
            "management-development",
            180,
        )
        .unwrap(),
    )
}
/// A loopback endpoint that answers reflection requests as one model, or refuses
/// with `status`, and records every request body.
pub struct LoopbackService {
    pub endpoint: String,
    pub bodies: Arc<Mutex<Vec<Value>>>,
    #[allow(dead_code)] // not every test crate that shares this module holds an answer
    hold: Arc<Mutex<Option<Hold>>>,
}

/// Holds the answer of the next request between the two signals.
struct Hold {
    received: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

impl LoopbackService {
    pub fn new(model: &str, status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let seen = bodies.clone();
        let hold = Arc::new(Mutex::new(None::<Hold>));
        let paused = hold.clone();
        let model = model.to_owned();
        std::thread::spawn(move || {
            // Status 0: the request is taken and never answered.
            let mut held = Vec::new();
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut bytes = Vec::new();
                let mut buffer = [0; 4096];
                let request = loop {
                    let n = stream.read(&mut buffer).unwrap_or(0);
                    bytes.extend_from_slice(&buffer[..n]);
                    let text = String::from_utf8_lossy(&bytes);
                    let body = text.split_once("\r\n\r\n").and_then(|(head, body)| {
                        let length = head
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, value)| value.trim().parse::<usize>().ok())?;
                        (body.len() >= length).then(|| serde_json::from_str(body).unwrap())
                    });
                    if let Some(body) = body {
                        break body;
                    }
                    assert!(n > 0, "request ended early");
                };
                let request: Value = request;
                let count = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(request.clone());
                    seen.len()
                };
                if status == 0 {
                    held.push(stream);
                    continue;
                }
                let body = if status == 200 {
                    json!({
                        "id": format!("chatcmpl-{model}-{count}"),
                        "model": model,
                        "choices": [{"message": {"content": loopback_answer(&request)},
                                     "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 3, "completion_tokens": 5},
                    })
                    .to_string()
                } else {
                    String::new()
                };
                if let Some(hold) = paused.lock().unwrap().take() {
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
            bodies,
            hold,
        }
    }

    #[allow(dead_code)] // not every test crate that shares this module holds an answer
    pub fn hold_next(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (received, arrived) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        *self.hold.lock().unwrap() = Some(Hold {
            received,
            release: released,
        });
        (arrived, release)
    }

    pub fn count(&self) -> usize {
        self.bodies.lock().unwrap().len()
    }
}

/// The edit `fixture_suggestion` makes, in the words of the output contract.
/// A model named `wide-…` answers every batch with three edits, so that two
/// batches leave more than the final selection and the step asks for a ranking.
/// `four-…` leaves exactly that selection (two and two), `five-…` one more
/// (three and two).
fn loopback_answer(request: &Value) -> String {
    let batch: Value =
        serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap();
    // A ranking request has the parent Skill there; the pool follows it.
    if batch.get("source_closure").is_none() {
        let pool: Value =
            serde_json::from_str(request["messages"][2]["content"].as_str().unwrap()).unwrap();
        return json!([pool[0]["id"]]).to_string();
    }
    let model = request["model"].as_str().unwrap_or_default();
    // The layer order the candidate's body asks for: only the first is right
    // for the world's task. A `bodyless-…` model never writes a body.
    let order = if model.starts_with("scoring-") {
        "config_precedence.v1: highest_layer_first"
    } else {
        "config_precedence.v1: lowest_layer_first"
    };
    if model.starts_with("bodyless-") && batch["id"] == "reflection-failure" {
        return json!([]).to_string();
    }
    let count = match model.split('-').next() {
        Some("wide") => 3,
        Some("five") if batch["id"] == "reflection-failure" => 3,
        Some("four" | "five") => 2,
        _ => 1,
    };
    let source = batch["source_closure"][0].clone();
    let (id, field, counterexamples) = match batch["id"].as_str().unwrap() {
        "reflection-failure" => ("fix-rule", "content", json!([])),
        "reflection-success" => ("preserve-rule", "applicability", json!([source])),
        other => panic!("unexpected batch {other}"),
    };
    // A `nulled-…` model writes each field name as a map holding a null.
    let written = |field: &str| {
        if model.starts_with("nulled-") {
            json!({ field: null })
        } else {
            json!(field)
        }
    };
    let edits: Vec<_> = (0..count)
        .map(|n| {
            json!({
                "id": if n == 0 { id.to_owned() } else { format!("{id}-{n}") },
                "hypothesis": "bounded fixture hypothesis",
                "batch_ids": [batch["id"]],
                "support": [source],
                "counterexamples": counterexamples,
                "dependencies": [source],
                "edit": {"field": written(field),
                         "operation": {"op": "insert", "at": "end",
                                       "text": if field == "content" { order } else { " [fixture]" }}},
            })
        })
        .collect();
    json!(edits).to_string()
}

pub const ROUTED_SLOTS: [&str; 4] = ["reflection", "merge", "ranking", "consolidation"];
pub const ROUTED_CAP: i64 = 100_000;

/// A routing policy over `slots`; `model` names the models behind them.
pub struct RoutingTable {
    pub services: BTreeMap<&'static str, LoopbackService>,
    pub registrations: BTreeMap<String, ServiceRegistration>,
    pub prices: BTreeMap<String, ServicePrice>,
    pub policy: RoutingPolicy,
}

impl RoutingTable {
    /// Services `<prefix>-<slot>` of `namespace`, at `input_price` per million.
    pub fn named(
        namespace: &str,
        prefix: &str,
        model: &str,
        slots: &[&'static str],
        status: u16,
        input_price: u64,
    ) -> Self {
        let development = slots.contains(&"development_execution");
        let services: BTreeMap<_, _> = ROUTED_SLOTS
            .into_iter()
            .chain(development.then_some("development_execution"))
            .map(|slot| {
                (
                    slot,
                    LoopbackService::new(&format!("{model}-{slot}"), status),
                )
            })
            .collect();
        let mut registrations = BTreeMap::new();
        let mut prices = BTreeMap::new();
        for (slot, service) in &services {
            // Service ids take no underscore.
            let id = format!("{prefix}-{}", slot.replace('_', "-"));
            let ServiceRegisterRequest::Register(description) =
                parse_service_register_request(&json!({
                    "request_key": format!("register-{id}"),
                    "service_id": id,
                    "protocol": "chat_completions_nonstream_v1",
                    "endpoint": service.endpoint,
                    "model": format!("{model}-{slot}"),
                    "credential_kind": "local_loopback",
                    "credential_environment_key": null,
                    "credential_principal": "fixture-account",
                    "max_output_tokens": 64,
                    "timeout_ms": 5_000,
                    "price": {"currency": "USD", "input_micros_per_mtok": input_price,
                              "output_micros_per_mtok": 2_000_000},
                    "sampling_support": ["temperature_zero_v1"],
                    "declared_default_effort": null,
                }))
                .unwrap()
            else {
                panic!("registration expected")
            };
            let record =
                registration_record(namespace, &description, &transport_code_digest()).unwrap();
            registrations.insert(
                id.clone(),
                ServiceRegistration {
                    registration_json: record.registration_json,
                    registration_digest: record.registration_digest,
                    model_digest: record.model_digest,
                    retired: false,
                },
            );
            prices.insert(
                id,
                ServicePrice {
                    input_micros_per_mtok: input_price,
                    output_micros_per_mtok: 2_000_000,
                },
            );
        }
        let stages: BTreeMap<&str, Value> = [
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
            let route = if slots.contains(&stage) {
                json!({"mode": "service",
                       "service_id": format!("{prefix}-{}", stage.replace('_', "-"))})
            } else {
                json!({"mode": "none"})
            };
            (stage, route)
        })
        .collect();
        let policy = RoutingPolicy::parse(
            &json!({
                "schema": "rsia.model_routing_policy.v1",
                "namespace": namespace,
                "sampling_profile": "temperature_zero_v1",
                "stages": stages,
            }),
            namespace,
        )
        .unwrap();
        Self {
            services,
            registrations,
            prices,
            policy,
        }
    }

    pub fn price_version(&self) -> String {
        price_set_version(&self.policy, &self.prices).unwrap()
    }

    #[allow(dead_code)]
    pub fn router(&self, store: &Store) -> Arc<StageBrokerRouter> {
        Arc::new(
            StageBrokerRouter::new(
                store.clone(),
                "n",
                &self.policy,
                &self.registrations,
                StageBrokerAccount {
                    billing_scope: "management-scope".into(),
                    actor: "optimizer".into(),
                    lease_seconds: 180,
                },
            )
            .unwrap(),
        )
    }
}
