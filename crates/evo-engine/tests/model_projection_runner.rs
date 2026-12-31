//! End-to-end and unit verification of `rsia.model_projection_control.v1` and
//! `ModelProjectionDevelopmentRunner` over loopback services (plan2:D-97,
//! plan2:D-123, plan2:H2-09, plan2:H2-14). Zero external requests or paid calls.

#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{ImproverPatch, PatchOp, SkillPatch};
use evo_core::evaluation::config_precedence_generator::{
    build_descriptive_catalog, generate_case, parse_case_selector,
};
use evo_core::evaluation::config_precedence_oracle::oracle_answer;
use evo_core::evaluation::{
    Money, OptimizationBudgetPlan, OptimizationStage, RootStageBudgetPlanV1,
};
use evo_core::evidence::Purpose;
use evo_core::routing::SamplingProfile;
use evo_core::{Context, Error, Role, fingerprint, hash};
use evo_engine::compiler::{compile_current_in_session, persist_current_authenticated_bundle};
use evo_engine::development::model_projection::{
    MODEL_PROJECTION_CONTROL_SCHEMA, MODEL_PROJECTION_TARGET, ModelProjectionControlV1,
    ModelProjectionDevelopmentRunner, ModelProjectionExecutionRequestV1, ModelProjectionTaskV1,
    grade_final_line_exact_v1, load_model_projection_control, model_projection_budget_call_id,
    model_projection_execution_receipt_id, model_projection_grader_digest,
    model_projection_runner_digest, register_model_projection_control, validate_answer_file_v1,
    verify_model_projection_run,
};
use evo_engine::development::projection::{
    CONFIG_PROJECTION_CONTROL_SCHEMA, ConfigProjectionControlV1, ConfigProjectionTaskV1,
};
use evo_engine::development::{
    CONTROL_KIND, CandidateConsumption, DevelopmentControlV1, DevelopmentSide,
    EXECUTION_RECEIPT_KIND, REGISTERED_EXECUTION_REQUEST_SCHEMA, storage_id,
};
use evo_engine::development_evaluator::{
    SelectedEvaluator, evaluator_by_digest, evaluator_by_name, select_evaluator,
};
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementJobState, ManagementJobV2, ManagementResultV2,
    VersionedManagementJob,
};
use evo_engine::formal_authority::CompilerInputRequest;
use evo_engine::optimization::{
    DevRunner, DevelopmentRunRequest, ManagementOptimizationRuntime,
    OPTIMIZATION_STAGE_FACT_SCHEMA, OptimizationJournalStage, RoutedOptimizationSettings,
    StageDependency, StageFact, StageFactKind, StepTerminalClass,
};
use evo_engine::routed_transport::RoutedServiceTransport;
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_storage::ManagementPendingTerminalState;
use evo_storage::budget::{
    BudgetArtifact, BudgetCallRef, BudgetCallReservation, BudgetStage, RootBudgetAuthorization,
    RootStagePlanBindRequest, StagePlanAttribution, StagePlanControlSelector, UsageCharge,
    parse_root_budget_amend,
};
use evo_storage::routing::{ServiceRegistration, parse_routing_bind_request};
use evo_storage::{Store, sqlx};
use routed_world::{PaidWorld, ROUTED_CAP, ROUTED_SLOTS, RoutingTable, paid_runner, paid_world};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DEVELOPMENT_ROWS: &str =
    "SELECT COUNT(*) FROM root_budget_calls WHERE stage = 'development_execution'";

fn norm_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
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

fn expected_oracle_json(selector: &Value) -> String {
    let case = generate_case(parse_case_selector(selector).unwrap()).unwrap();
    serde_json::to_string(&oracle_answer(&case).unwrap()).unwrap()
}

fn sample_model_control(
    id: &str,
    ns: &str,
    billing_scope: &str,
    root_budget_id: &str,
    environment_digest: &str,
    source_ids: Vec<String>,
    created_at_unix_seconds: i64,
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
        billing_scope,
        root_budget_id,
        "dev-executor",
        "dev-grader",
        "optimizer",
        format!("{id}-manifest"),
        vec![ModelProjectionTaskV1::registered(cluster_id, selector).unwrap()],
        environment_digest.to_owned(),
        hash(b"rules"),
        hash(b"tools"),
        source_ids,
        created_at_unix_seconds,
    )
    .unwrap()
}

/// Loopback HTTP server for the `development_execution` slot that records the
/// exact raw UTF-8 request body bytes and answers according to a caller closure.
struct DevEvalLoopback {
    endpoint: String,
    raw_bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    parsed_bodies: Arc<Mutex<Vec<Value>>>,
}

impl DevEvalLoopback {
    fn spawn<F>(responder: F) -> Self
    where
        F: Fn(&Value, usize) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let raw_bodies = Arc::new(Mutex::new(Vec::new()));
        let parsed_bodies = Arc::new(Mutex::new(Vec::new()));
        let raw_seen = raw_bodies.clone();
        let parsed_seen = parsed_bodies.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut bytes = Vec::new();
                let mut buffer = [0; 4096];
                let raw_body = loop {
                    let n = stream.read(&mut buffer).unwrap_or(0);
                    bytes.extend_from_slice(&buffer[..n]);
                    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&bytes[..pos]);
                        let length = head
                            .lines()
                            .filter_map(|line| line.split_once(':'))
                            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        let body_start = pos + 4;
                        if bytes.len() >= body_start + length {
                            break bytes[body_start..body_start + length].to_vec();
                        }
                    }
                    assert!(n > 0, "development execution request ended early");
                };
                let parsed: Value = serde_json::from_slice(&raw_body).unwrap();
                let count = {
                    raw_seen.lock().unwrap().push(raw_body);
                    let mut p = parsed_seen.lock().unwrap();
                    p.push(parsed.clone());
                    p.len()
                };
                let (status, body) = responder(&parsed, count);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self {
            endpoint,
            raw_bodies,
            parsed_bodies,
        }
    }

    fn count(&self) -> usize {
        self.raw_bodies.lock().unwrap().len()
    }
}

fn chat_ok(model: &str, id: &str, content: &str) -> (u16, String) {
    (
        200,
        json!({
            "id": id,
            "model": model,
            "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20},
        })
        .to_string(),
    )
}

fn replace_dev_slot(table: &mut RoutingTable, endpoint: String, model_name: &str, retired: bool) {
    let service_id = "svc-development-execution".to_owned();
    let ServiceRegisterRequest::Register(description) = parse_service_register_request(&json!({
        "request_key": format!("register-{service_id}-custom"),
        "service_id": service_id,
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": endpoint,
        "model": model_name,
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "fixture-account",
        "max_output_tokens": 128,
        "timeout_ms": 5_000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 1_500_000,
            "output_micros_per_mtok": 2_000_000,
        },
        "sampling_support": ["temperature_zero_v1"],
        "declared_default_effort": null,
    }))
    .unwrap() else {
        panic!("registration expected")
    };
    let record = registration_record("n", &description, &transport_code_digest()).unwrap();
    table.registrations.insert(
        service_id,
        ServiceRegistration {
            registration_json: record.registration_json,
            registration_digest: record.registration_digest,
            model_digest: record.model_digest,
            retired,
        },
    );
}

async fn setup_model_world(
    model_prefix: &str,
    slots: &[&'static str],
    dev_server: Option<&DevEvalLoopback>,
    dev_retired: bool,
) -> (PaidWorld, RoutingTable) {
    let mut table = RoutingTable::named("n", "svc", model_prefix, slots, 200, 1_500_000);
    if let Some(server) = dev_server {
        replace_dev_slot(
            &mut table,
            server.endpoint.clone(),
            &format!("{model_prefix}-development_execution"),
            dev_retired,
        );
    } else if dev_retired
        && let Some(reg) = table.registrations.get_mut("svc-development-execution")
    {
        reg.retired = true;
    }
    let mut world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    let mut session = world.store.session().await.unwrap();
    for (id, registration) in &table.registrations {
        session
            .insert_service_registration(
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
        if registration.retired {
            let retire_key = format!("retire-{id}");
            session
                .retire_service_registration(
                    &world.admin,
                    id,
                    &retire_key,
                    &hash(retire_key.as_bytes()),
                    2,
                )
                .await
                .unwrap();
        }
    }
    session.commit().await.unwrap();

    let environment = world.request["compiler"]["environment_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let control = sample_model_control(
        "model-development",
        "n",
        "management-scope",
        "management-root",
        &environment,
        vec!["run-failure".into(), "run-success".into()],
        1,
    );
    register_model_projection_control(&world.admin, &world.store, control)
        .await
        .unwrap();
    world.request["development_control_id"] = json!("model-development");
    (world, table)
}

async fn run_step_job(world: &PaidWorld, table: &RoutingTable) -> ManagementJobV2 {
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
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    let id = accepted.identity().id.to_owned();
    let start = Instant::now();
    loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(&world.admin, &id).await.unwrap()
        else {
            panic!("expected a v2 job");
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        assert!(start.elapsed() < Duration::from_secs(120), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn run_step_job_draining(
    world: &PaidWorld,
    table: &RoutingTable,
) -> (ManagementDispatcher, ManagementJobV2) {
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
        .submit(&world.admin, "optimization.step", world.request.clone())
        .await
        .unwrap();
    let id = accepted.identity().id.to_owned();
    let start = Instant::now();
    let job = loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(&world.admin, &id).await.unwrap()
        else {
            panic!("expected a v2 job");
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running
        ) && (job.state != ManagementJobState::Draining || job.pending_terminal_state.is_some())
        {
            break job;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    (dispatcher, job)
}

async fn wait_job(dispatcher: &ManagementDispatcher, ctx: &Context, id: &str) -> ManagementJobV2 {
    let start = Instant::now();
    loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(ctx, id).await.unwrap() else {
            panic!("expected v2 job");
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn sql_count(world: &PaidWorld, query: &str) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_owned()))
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    count
}

#[test]
fn final_line_exact_and_answer_file_match_norm_vectors() {
    let raw = std::fs::read_to_string(norm_path(
        "docs/phase2/norms/n9-evidence-interfaces/vectors/answer-compare.json",
    ))
    .unwrap();
    let vectors: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(vectors["compare"], "final_line_exact.v1");

    for case in vectors["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let outputs: Vec<&str> = case["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let answer_file = case["answer_file_utf8"].as_str().unwrap();
        let accepted = validate_answer_file_v1(answer_file).unwrap();
        let expected = u8::try_from(case["score"].as_u64().unwrap()).unwrap();
        assert_eq!(
            grade_final_line_exact_v1(&outputs, &accepted),
            expected,
            "compare vector {name}"
        );
    }

    for case in vectors["answer_file_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let answer_file = case["answer_file_utf8"].as_str().unwrap();
        let valid = case["valid"].as_bool().unwrap();
        assert_eq!(
            validate_answer_file_v1(answer_file).is_ok(),
            valid,
            "answer_file vector {name}"
        );
    }
}

#[tokio::test]
async fn model_projection_control_registration_strict_parsing_and_task_pool_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("model-control.sqlite3"))
        .await
        .unwrap();
    let admin = Context::new("n", "admin", Role::Admin).unwrap();
    for scope in ["scope-a", "scope-b"] {
        store
            .authorize_root_budget(
                &admin,
                &evo_storage::budget::RootBudgetAuthorization {
                    root_budget_id: format!("root-{scope}"),
                    billing_scope: scope.into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: "price-v1".into(),
                    payment_subject: "fixture-only".into(),
                    authorization_receipt_digest: hash(b"auth"),
                    per_call_cap_micros: 100_000,
                    total_limit_micros: 5_000_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
    }

    // Registry lookup finds model_projection.v1 as ProjectionConsumed.
    let entry = evaluator_by_name(MODEL_PROJECTION_TARGET).unwrap();
    assert_eq!(entry.consumption, CandidateConsumption::ProjectionConsumed);
    let digest = model_projection_runner_digest().unwrap();
    assert_eq!(entry.contract_digest().unwrap(), digest);
    assert_eq!(
        evaluator_by_digest(&digest).unwrap().unwrap().name,
        Some(MODEL_PROJECTION_TARGET)
    );

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();

    // task_pool is still rejected with 400 invalid_input (details.field = "task_pool") and zero writes.
    let pool_req = json!({
        "schema_version": "rsia.management.development_control_register.v1",
        "request_key": "reg-pool-1",
        "control": {
            "evaluator": "model_projection.v1",
            "id": "ctl-pool",
            "billing_scope": "scope-a",
            "root_budget_id": "root-scope-a",
            "executor_actor": "rsia-dev-executor",
            "grader_actor": "rsia-dev-grader",
            "proposer_actor": "rsia-engine-worker",
            "manifest_id": "m-pool",
            "environment_digest": hash(b"env"),
            "rules_digest": hash(b"rules"),
            "tools_digest": hash(b"tools"),
            "task_pool": {
                "pool_id": "dev-pool-1",
                "pool_sha256": hash(b"pool"),
                "tasks": [{"cluster_id": "c1", "subtask_id": "s1"}],
            },
        },
    });
    let err = dispatcher
        .submit(&admin, "development.control.register", pool_req)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Invalid(_)),
        "expected 400 invalid_input: {err:?}"
    );
    assert!(matches!(
        load_model_projection_control(&store, &admin, "ctl-pool").await,
        Err(Error::NotFound)
    ));

    // Register two model_projection.v1 controls via development.control.register.
    let make_req = |key: &str, id: &str, scope: &str, root: &str| {
        json!({
            "schema_version": "rsia.management.development_control_register.v1",
            "request_key": key,
            "control": {
                "evaluator": "model_projection.v1",
                "id": id,
                "billing_scope": scope,
                "root_budget_id": root,
                "executor_actor": "rsia-dev-executor",
                "grader_actor": "rsia-dev-grader",
                "proposer_actor": "rsia-engine-worker",
                "manifest_id": "m-model",
                "environment_digest": hash(b"env"),
                "rules_digest": hash(b"rules"),
                "tools_digest": hash(b"tools"),
                "task_selectors": [dev_selector()],
            },
        })
    };
    let accepted_a = dispatcher
        .submit(
            &admin,
            "development.control.register",
            make_req("reg-model-a", "ctl-model-a", "scope-a", "root-scope-a"),
        )
        .await
        .unwrap();
    let job_a = wait_job(&dispatcher, &admin, accepted_a.identity().id).await;
    assert_eq!(job_a.state, ManagementJobState::Succeeded);
    assert!(matches!(
        job_a.result,
        Some(ManagementResultV2::DevelopmentControl(_))
    ));

    let accepted_b = dispatcher
        .submit(
            &admin,
            "development.control.register",
            make_req("reg-model-b", "ctl-model-b", "scope-b", "root-scope-b"),
        )
        .await
        .unwrap();
    let job_b = wait_job(&dispatcher, &admin, accepted_b.identity().id).await;
    assert_eq!(job_b.state, ManagementJobState::Succeeded);

    // Stored record contains only ids and digests (no oracle answer, no prompt, no materials),
    // empty source_ids, and equals key-for-key across controls outside the 4 exempt keys.
    let selected = select_evaluator(&store, &admin, "ctl-model-a")
        .await
        .unwrap();
    assert_eq!(selected.terminal_code(), None);
    let SelectedEvaluator::ModelProjection(ctl_a) = selected else {
        panic!("expected ModelProjection");
    };
    let ctl_b = load_model_projection_control(&store, &admin, "ctl-model-b")
        .await
        .unwrap();
    assert_eq!(ctl_a.schema_version, MODEL_PROJECTION_CONTROL_SCHEMA);
    assert!(ctl_a.source_ids.is_empty());

    let mut json_a = serde_json::to_value(&*ctl_a).unwrap();
    let mut json_b = serde_json::to_value(&ctl_b).unwrap();
    let serialized_a = serde_json::to_string(&json_a).unwrap();
    assert!(!serialized_a.contains(&expected_oracle_json(&dev_selector())));
    assert!(!serialized_a.contains("\"materials\""));
    assert!(!serialized_a.contains("\"expected\":"));
    for exempt in [
        "id",
        "billing_scope",
        "root_budget_id",
        "created_at_unix_seconds",
    ] {
        json_a.as_object_mut().unwrap().remove(exempt);
        json_b.as_object_mut().unwrap().remove(exempt);
    }
    assert_eq!(json_a, json_b);

    // Strict cross-type parsing: relabelling one control type as another fails.
    let config_body = serde_json::to_value(
        ConfigProjectionControlV1::registered(
            "cross-1",
            "n",
            "scope-a",
            "root-scope-a",
            "rsia-dev-executor",
            "rsia-dev-grader",
            "rsia-engine-worker",
            "m-model",
            vec![ConfigProjectionTaskV1::registered("family", dev_selector()).unwrap()],
            hash(b"env"),
            hash(b"rules"),
            hash(b"tools"),
            vec![],
            1,
        )
        .unwrap(),
    )
    .unwrap();
    let mut config_as_model = config_body;
    config_as_model["schema_version"] = json!(MODEL_PROJECTION_CONTROL_SCHEMA);
    let mut model_as_config = serde_json::to_value(&*ctl_a).unwrap();
    model_as_config["id"] = json!("cross-2");
    model_as_config["schema_version"] = json!(CONFIG_PROJECTION_CONTROL_SCHEMA);
    let mut model_as_identity = serde_json::to_value(&*ctl_a).unwrap();
    model_as_identity["id"] = json!("cross-3");
    model_as_identity["schema_version"] = json!(DevelopmentControlV1::SCHEMA);
    for (id, body) in [
        ("cross-1", config_as_model),
        ("cross-2", model_as_config),
        ("cross-3", model_as_identity),
    ] {
        let storage = storage_id(CONTROL_KIND, id).unwrap();
        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                &storage,
                admin.actor(),
                &json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": storage,
                    "record_kind": CONTROL_KIND,
                    "payload": body,
                }),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert!(
            select_evaluator(&store, &admin, id).await.is_err(),
            "cross-type body {id} must be refused"
        );
    }
}

#[tokio::test]
async fn model_projection_runner_executes_both_sides_byte_identical_except_projection_and_runs_zero_skill_parent()
 {
    let answer_line = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    // Case 1: zero-skill parent gets wrong answer, candidate with skill gets right answer -> accepted.
    let answer_for_accept = answer_line.clone();
    let dev_accept = DevEvalLoopback::spawn(move |req, count| {
        let skill_msg = req["messages"][1]["content"].as_str().unwrap();
        let model = req["model"].as_str().unwrap();
        let reply = if skill_msg.contains("highest_layer_first") {
            answer_for_accept.as_str()
        } else {
            "ANSWER: wrong"
        };
        chat_ok(model, &format!("dev-accept-{count}"), reply)
    });
    let slots = [
        "reflection",
        "merge",
        "ranking",
        "consolidation",
        "development_execution",
    ];
    let (world, table) = setup_model_world("scoring", &slots, Some(&dev_accept), false).await;
    let job = run_step_job(&world, &table).await;
    assert_eq!(job.state, ManagementJobState::Succeeded, "{job:?}");
    assert_eq!(job.step, "optimization_completed");
    assert_eq!(job.error_code, None);

    // Zero-skill parent and candidate MUST both be executed (2 calls to development_execution).
    assert_eq!(dev_accept.count(), 2);
    assert_eq!(sql_count(&world, DEVELOPMENT_ROWS).await, 2);

    // Every byte of parent vs candidate request is identical except messages[1].content (skill projection).
    {
        let parsed = dev_accept.parsed_bodies.lock().unwrap();
        let parent_req = &parsed[0];
        let candidate_req = &parsed[1];
        assert_ne!(
            parent_req["messages"][1]["content"],
            candidate_req["messages"][1]["content"]
        );
        let mut normalized_candidate = candidate_req.clone();
        normalized_candidate["messages"][1]["content"] =
            parent_req["messages"][1]["content"].clone();
        assert_eq!(
            serde_json::to_vec(parent_req).unwrap(),
            serde_json::to_vec(&normalized_candidate).unwrap()
        );
    }

    // Verify receipts and observed report pass content gate as ProjectionConsumed.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
        .await
        .unwrap();
    let observed_body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE kind = 'artifact' \
         AND json_extract(body, '$.kind') = 'development_observed'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let observed: StageFact = serde_json::from_str(&observed_body).unwrap();
    let run_id = observed.payload["execution_receipt_id"].as_str().unwrap();
    verify_model_projection_run(&world.store, &world.admin, run_id)
        .await
        .unwrap();

    // Check actual non-zero cost, ExternalProvider provenance, and closed calls.
    let finalized_external: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM root_budget_calls \
         WHERE stage = 'development_execution' \
           AND state = 'finalized' \
           AND execution_closed = 1 \
           AND response_usable = 1 \
           AND execution_provenance = 'external_provider' \
           AND actual_cost_micros > 0",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(finalized_external, 2);
    pool.close().await;

    // Case 2: zero-skill parent ACTUALLY passes (proving zero-skill parent is NOT shortcut to 0),
    // while candidate fails -> must keep incumbent with keep_incumbent_retention_broken.
    let answer_for_parent = answer_line;
    let dev_parent_wins = DevEvalLoopback::spawn(move |req, count| {
        let skill_msg = req["messages"][1]["content"].as_str().unwrap();
        let model = req["model"].as_str().unwrap();
        let reply = if skill_msg.contains("highest_layer_first") {
            "ANSWER: wrong"
        } else {
            answer_for_parent.as_str()
        };
        chat_ok(model, &format!("dev-parent-{count}"), reply)
    });
    let (world_p, table_p) =
        setup_model_world("scoring", &slots, Some(&dev_parent_wins), false).await;
    let job_p = run_step_job(&world_p, &table_p).await;
    assert_eq!(job_p.state, ManagementJobState::Blocked, "{job_p:?}");
    assert_eq!(
        job_p.error_code.as_deref(),
        Some("keep_incumbent_retention_broken")
    );
    assert_eq!(dev_parent_wins.count(), 2);
}

#[tokio::test]
async fn development_execution_slot_none_or_retired_blocks_or_fails_with_zero_calls() {
    // 1. development_execution = none -> Blocked / optimization_backend_unconfigured, 0 calls.
    let (world_none, table_none) = setup_model_world("scoring", &ROUTED_SLOTS, None, false).await;
    let job_none = run_step_job(&world_none, &table_none).await;
    assert_eq!(job_none.state, ManagementJobState::Blocked, "{job_none:?}");
    assert_eq!(job_none.step, "optimization_backend_unconfigured");
    assert_eq!(
        job_none.error_code.as_deref(),
        Some("optimization_backend_unconfigured")
    );
    assert_eq!(
        sql_count(&world_none, "SELECT COUNT(*) FROM root_budget_calls").await,
        0
    );
    assert_eq!(table_none.services["reflection"].count(), 0);

    // 2. development_execution service retired -> Failed / routing_service_retired, 0 calls.
    let slots = [
        "reflection",
        "merge",
        "ranking",
        "consolidation",
        "development_execution",
    ];
    let (world_ret, table_ret) = setup_model_world("scoring", &slots, None, true).await;
    let job_ret = run_step_job(&world_ret, &table_ret).await;
    assert_eq!(job_ret.state, ManagementJobState::Failed, "{job_ret:?}");
    assert_eq!(
        job_ret.error_code.as_deref(),
        Some("routing_service_retired")
    );
    assert_eq!(
        sql_count(&world_ret, "SELECT COUNT(*) FROM root_budget_calls").await,
        0
    );
    assert_eq!(table_ret.services["reflection"].count(), 0);
}

#[tokio::test]
async fn transport_failure_or_model_mismatch_writes_no_receipt_and_never_scores_zero() {
    let answer_line = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    // Parent gets 200 OK; candidate gets 503 transport failure -> no retry, no receipt for
    // candidate, budget row stays uncertain & closed, job produces no candidate (not scored 0).
    let dev_fail = DevEvalLoopback::spawn(move |req, count| {
        let model = req["model"].as_str().unwrap();
        if count == 1 {
            chat_ok(model, "dev-ok-1", &answer_line)
        } else {
            (503, String::new())
        }
    });
    let slots = [
        "reflection",
        "merge",
        "ranking",
        "consolidation",
        "development_execution",
    ];
    let (world, table) = setup_model_world("scoring", &slots, Some(&dev_fail), false).await;
    let (_dispatcher, job) = run_step_job_draining(&world, &table).await;
    assert_eq!(job.state, ManagementJobState::Draining, "{job:?}");
    assert_eq!(
        job.pending_terminal_state,
        Some(ManagementPendingTerminalState::Blocked)
    );
    assert_eq!(job.step, "optimization_partial_commit");
    assert_eq!(job.error_code.as_deref(), Some("blocked_partial_commit"));
    assert_eq!(
        dev_fail.count(),
        2,
        "must not retry failed development call"
    );

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
        .await
        .unwrap();
    let uncertain_call_id: String = sqlx::query_scalar(
        "SELECT call_id FROM root_budget_calls \
         WHERE stage = 'development_execution' AND state = 'uncertain' AND execution_closed = 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let exec_receipts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects \
         WHERE kind = 'artifact' \
           AND json_extract(body, '$.record_kind') = 'development_execution_receipt_v1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        exec_receipts, 1,
        "failed call must not write an execution receipt"
    );
    let grader_receipts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects \
         WHERE kind = 'artifact' \
           AND json_extract(body, '$.record_kind') = 'development_grader_receipt_v1'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(grader_receipts, 0, "failed side must not be graded as 0");
    let step_completed_body: String = sqlx::query_scalar(
        "SELECT body FROM objects \
         WHERE kind = 'artifact' \
           AND json_extract(body, '$.kind') = 'step_completed'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let step_completed: StageFact = serde_json::from_str(&step_completed_body).unwrap();
    assert_eq!(step_completed.payload["status"], json!("uncertain"));
    assert_eq!(
        serde_json::from_value::<StepTerminalClass>(step_completed.payload["class"].clone())
            .unwrap(),
        StepTerminalClass::DevelopmentExecutionOutcomeUnknown
    );
    pool.close().await;

    // Reconciling the uncertain call closes the draining job cleanly to Blocked.
    world
        .store
        .reconcile_budget_call_cost(
            &world.admin,
            "management-scope",
            &uncertain_call_id,
            &UsageCharge {
                amount_micros: 0,
                currency: "USD".into(),
                pricing_version: table.price_version(),
                provider_request_id: "reconciled-503".into(),
                usage_record_id: "reconciled-usage-503".into(),
                output_digest: None,
            },
            evo_core::now().unwrap(),
        )
        .await
        .unwrap();
    let recovery = ManagementDispatcher::with_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        Some(
            ManagementOptimizationRuntime::routed(
                table.router(&world.store),
                paid_runner(&world.store),
                world.journal.clone(),
                RoutedOptimizationSettings {
                    max_suggestions: 8,
                    protected_ranges: vec![],
                    allow_rank_call: true,
                },
            )
            .unwrap(),
        ),
    )
    .unwrap();
    recovery.recover_pending().await.unwrap();
    let closed = wait_job(&recovery, &world.admin, &job.id).await;
    assert_eq!(closed.state, ManagementJobState::Blocked, "{closed:?}");
    assert_eq!(closed.error_code.as_deref(), Some("blocked_partial_commit"));
    assert_eq!(
        dev_fail.count(),
        2,
        "recovery must not re-dispatch failed call"
    );

    // Also verify response actual-model mismatch is treated as uncertain (no receipt, no 0 score).
    let answer_line_m = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    let dev_wrong_model = DevEvalLoopback::spawn(move |req, count| {
        let model = req["model"].as_str().unwrap();
        if count == 1 {
            chat_ok(model, "dev-ok-m1", &answer_line_m)
        } else {
            chat_ok("different-model-name", "dev-wrong-model-2", &answer_line_m)
        }
    });
    let (world_m, table_m) =
        setup_model_world("scoring", &slots, Some(&dev_wrong_model), false).await;
    let (_dispatcher_m, job_m) = run_step_job_draining(&world_m, &table_m).await;
    assert_eq!(job_m.state, ManagementJobState::Draining, "{job_m:?}");
    assert_eq!(
        job_m.pending_terminal_state,
        Some(ManagementPendingTerminalState::Blocked)
    );
    assert_eq!(job_m.error_code.as_deref(), Some("blocked_partial_commit"));
    assert_eq!(dev_wrong_model.count(), 2);
    assert_eq!(
        sql_count(
            &world_m,
            "SELECT COUNT(*) FROM root_budget_calls \
             WHERE stage = 'development_execution' AND state = 'uncertain' AND execution_closed = 1"
        )
        .await,
        1
    );
    assert_eq!(
        sql_count(
            &world_m,
            "SELECT COUNT(*) FROM objects \
             WHERE kind = 'artifact' \
               AND json_extract(body, '$.record_kind') = 'development_execution_receipt_v1'"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn receipt_reuse_within_same_scope_and_no_cross_job_reuse() {
    let answer_line = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    let dev_server = DevEvalLoopback::spawn(move |req, count| {
        let model = req["model"].as_str().unwrap();
        chat_ok(model, &format!("dev-reuse-{count}"), &answer_line)
    });
    let slots = [
        "reflection",
        "merge",
        "ranking",
        "consolidation",
        "development_execution",
    ];
    let (mut world, table) = setup_model_world("scoring", &slots, Some(&dev_server), false).await;

    // First job: runs parent + candidate = 2 calls.
    let job1 = run_step_job(&world, &table).await;
    assert_eq!(job1.state, ManagementJobState::Blocked); // both pass => not improved
    assert_eq!(
        job1.error_code.as_deref(),
        Some("keep_incumbent_not_improved")
    );
    assert_eq!(dev_server.count(), 2);

    // Second job with a different request_key: MUST NOT reuse job1's receipts (+2 calls = 4).
    world.request["request_key"] = json!("paid-management-second");
    let job2 = run_step_job(&world, &table).await;
    assert_eq!(job2.state, ManagementJobState::Blocked);
    assert_eq!(
        job2.error_code.as_deref(),
        Some("keep_incumbent_not_improved")
    );
    assert_eq!(
        dev_server.count(),
        4,
        "different jobs must not reuse development execution receipts"
    );

    // Same-scope receipt reuse: a standalone non-job prepared request where both sides
    // share the same non-empty compiled bundle dispatches ONLY 1 HTTP call (the second side
    // adopts the verified receipt within the same scope), and re-running the exact same
    // request adopts both receipts with 0 new HTTP calls and 0 new budget rows.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
        .await
        .unwrap();
    let prepared_body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE kind = 'artifact' \
         AND json_extract(body, '$.kind') = 'development_request_prepared' \
         ORDER BY id LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    let prepared: StageFact = serde_json::from_str(&prepared_body).unwrap();
    let mut direct_req: DevelopmentRunRequest = serde_json::from_value(prepared.payload).unwrap();
    direct_req.request_id = "direct-reuse-req-1".into();
    direct_req.episode_id = "direct-reuse-episode-1".into();
    direct_req.idempotency_key = "direct-reuse-req-1".into();
    // Both sides evaluate the same non-empty candidate bundle from job1.
    direct_req.parent_bundle_digest = direct_req.candidate_bundle_digest.clone();
    let prepared_direct = StageFact {
        schema_version: evo_engine::optimization::OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: direct_req.namespace.clone(),
        episode_id: direct_req.episode_id.clone(),
        step: direct_req.step,
        attempt: direct_req.attempt,
        stage: evo_engine::optimization::OptimizationJournalStage::Development,
        kind: evo_engine::optimization::StageFactKind::DevelopmentRequestPrepared,
        request_id: direct_req.request_id.clone(),
        input_digest: direct_req.manifest.digest.clone(),
        output_digest: None,
        dependencies: vec![
            evo_engine::optimization::StageDependency {
                kind: "bundle".into(),
                id: direct_req.parent_bundle_digest.clone(),
            },
            evo_engine::optimization::StageDependency {
                kind: "bundle".into(),
                id: direct_req.candidate_bundle_digest.clone(),
            },
            evo_engine::optimization::StageDependency {
                kind: "environment".into(),
                id: direct_req.environment_digest.clone(),
            },
            evo_engine::optimization::StageDependency {
                kind: "grader".into(),
                id: direct_req.grader_digest.clone(),
            },
        ],
        payload: serde_json::to_value(&direct_req).unwrap(),
    }
    .seal()
    .unwrap();
    let mut s = world.store.session().await.unwrap();
    s.put(
        &world.admin,
        "artifact",
        &prepared_direct.artifact_id,
        world.admin.actor(),
        &prepared_direct,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    let router = table.router(&world.store);
    let transport = router.development_transport().unwrap().unwrap().clone();
    let runner = ModelProjectionDevelopmentRunner::new(
        world.store.clone(),
        Context::new("n", "dev-executor", Role::Worker).unwrap(),
        Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
        "model-development",
        180,
        transport,
    )
    .unwrap();
    let before_calls = dev_server.count();
    let before_rows = sql_count(&world, DEVELOPMENT_ROWS).await;
    let first = runner.run(direct_req.clone()).await.unwrap();
    assert_eq!(dev_server.count(), before_calls + 1);
    assert_eq!(sql_count(&world, DEVELOPMENT_ROWS).await, before_rows + 1);
    assert_eq!(
        first.results[0].parent_execution_id,
        first.results[0].candidate_execution_id
    );
    let second = runner.run(direct_req).await.unwrap();
    assert_eq!(dev_server.count(), before_calls + 1);
    assert_eq!(sql_count(&world, DEVELOPMENT_ROWS).await, before_rows + 1);
    assert_eq!(fingerprint(&first).unwrap(), fingerprint(&second).unwrap());
}

struct DirectModelConfig {
    selectors: Vec<Value>,
    source_ids: Vec<String>,
    currency: &'static str,
    per_call_cap_micros: i64,
    total_limit_micros: i64,
    timeout_ms: u64,
    same_bundle: bool,
    bind_routing: bool,
    register_dev_service: bool,
    pricing_version_override: Option<String>,
}

impl Default for DirectModelConfig {
    fn default() -> Self {
        Self {
            selectors: vec![dev_selector()],
            source_ids: vec!["run-failure".into(), "run-success".into()],
            currency: "USD",
            per_call_cap_micros: ROUTED_CAP,
            total_limit_micros: 50 * ROUTED_CAP,
            timeout_ms: 5_000,
            same_bundle: false,
            bind_routing: false,
            register_dev_service: true,
            pricing_version_override: None,
        }
    }
}

struct DirectModelFixture {
    world: PaidWorld,
    table: RoutingTable,
    control: ModelProjectionControlV1,
    request: DevelopmentRunRequest,
    transport: Arc<RoutedServiceTransport>,
    executor: Context,
    grader: Context,
}

impl DirectModelFixture {
    async fn build(dev_endpoint: String, cfg: DirectModelConfig) -> Self {
        let slots = [
            "reflection",
            "merge",
            "ranking",
            "consolidation",
            "development_execution",
        ];
        let mut table = RoutingTable::named("n", "svc", "direct", &slots, 200, 1_500_000);
        let service_id = "svc-development-execution".to_owned();
        let ServiceRegisterRequest::Register(description) =
            parse_service_register_request(&json!({
                "request_key": "register-svc-dev-direct",
                "service_id": service_id,
                "protocol": "chat_completions_nonstream_v1",
                "endpoint": dev_endpoint,
                "model": "direct-development_execution",
                "credential_kind": "local_loopback",
                "credential_environment_key": null,
                "credential_principal": "fixture-account",
                "max_output_tokens": 128,
                "timeout_ms": cfg.timeout_ms,
                "price": {
                    "currency": "USD",
                    "input_micros_per_mtok": 1_500_000,
                    "output_micros_per_mtok": 2_000_000,
                },
                "sampling_support": ["temperature_zero_v1"],
                "declared_default_effort": null,
            }))
            .unwrap()
        else {
            panic!("registration expected")
        };
        let record = registration_record("n", &description, &transport_code_digest()).unwrap();
        let dev_reg = ServiceRegistration {
            registration_json: record.registration_json,
            registration_digest: record.registration_digest,
            model_digest: record.model_digest,
            retired: false,
        };
        table
            .registrations
            .insert(service_id.clone(), dev_reg.clone());
        let pricing_version = table.price_version();

        let world = paid_world(
            &pricing_version,
            ROUTED_CAP,
            &["run-failure", "run-success"],
        )
        .await;

        // Authorize a dedicated root budget for the direct model fixture so currency,
        // per_call_cap_micros, and total_limit_micros can be configured cleanly.
        let scope = "direct-model-scope";
        let root_id = "direct-model-root";
        world
            .store
            .authorize_root_budget(
                &world.admin,
                &RootBudgetAuthorization {
                    root_budget_id: root_id.into(),
                    billing_scope: scope.into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: cfg.currency.into(),
                    pricing_version: pricing_version.clone(),
                    payment_subject: "fixture-only".into(),
                    authorization_receipt_digest: hash(b"direct-model-auth"),
                    per_call_cap_micros: cfg.per_call_cap_micros,
                    total_limit_micros: cfg.total_limit_micros,
                    created_at: 1,
                },
            )
            .await
            .unwrap();

        let mut session = world.store.session().await.unwrap();
        for (id, registration) in &table.registrations {
            if !cfg.register_dev_service && id == &service_id {
                continue;
            }
            session
                .insert_service_registration(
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
        if cfg.bind_routing {
            let bind_req = parse_routing_bind_request(&json!({
                "request_key": "direct-bind-1",
                "expected_current_binding_seq": 0,
                "policy": serde_json::to_value(&table.policy).unwrap(),
            }))
            .unwrap();
            session
                .bind_routing_policy(&world.admin, &bind_req, &transport_code_digest(), 1)
                .await
                .unwrap();
        }
        session.commit().await.unwrap();

        let compiler: CompilerInputRequest =
            serde_json::from_value(world.request["compiler"].clone()).unwrap();
        let environment = compiler.environment_digest.clone();
        let (profile, materials) = build_descriptive_catalog().unwrap();
        let tasks: Vec<ModelProjectionTaskV1> = cfg
            .selectors
            .iter()
            .map(|selector| {
                let case = generate_case(parse_case_selector(selector).unwrap()).unwrap();
                let cluster_id = profile
                    .registered_cluster_id_against(&materials, case.task_id())
                    .unwrap();
                ModelProjectionTaskV1::registered(cluster_id, selector.clone()).unwrap()
            })
            .collect();
        let control = ModelProjectionControlV1::registered(
            "direct-model-control",
            "n",
            scope,
            root_id,
            "dev-executor",
            "dev-grader",
            "optimizer",
            "direct-model-manifest",
            tasks,
            environment.clone(),
            hash(b"rules"),
            hash(b"tools"),
            cfg.source_ids,
            1,
        )
        .unwrap();
        register_model_projection_control(&world.admin, &world.store, control.clone())
            .await
            .unwrap();

        // Compile and persist real authenticated parent and candidate bundles.
        let mut s = world.store.session().await.unwrap();
        let parent_bundle = compile_current_in_session(
            &mut s,
            &world.admin,
            &compiler,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .unwrap();
        persist_current_authenticated_bundle(&mut s, &world.admin, &compiler, &parent_bundle)
            .await
            .unwrap();
        let candidate_bundle = compile_current_in_session(
            &mut s,
            &world.admin,
            &compiler,
            &SkillPatch {
                content: PatchOp::Set {
                    value: "config_precedence.v1: highest_layer_first".into(),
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
        persist_current_authenticated_bundle(&mut s, &world.admin, &compiler, &candidate_bundle)
            .await
            .unwrap();

        let parent_digest = if cfg.same_bundle {
            candidate_bundle.digest.clone()
        } else {
            parent_bundle.digest.clone()
        };
        let request = DevelopmentRunRequest {
            request_id: "direct-req-1".into(),
            namespace: "n".into(),
            purpose: Purpose::Development,
            episode_id: "direct-episode-1".into(),
            step: 1,
            attempt: 1,
            manifest: control.manifest().unwrap(),
            parent_bundle_digest: parent_digest.clone(),
            candidate_bundle_digest: candidate_bundle.digest.clone(),
            environment_digest: environment.clone(),
            grader_digest: model_projection_grader_digest().unwrap(),
            rules_digest: hash(b"rules"),
            tools_digest: hash(b"tools"),
            revoke_watermark: 1,
            idempotency_key: "direct-req-1".into(),
        };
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
            payload: serde_json::to_value(&request).unwrap(),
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

        let effective_price = cfg.pricing_version_override.unwrap_or(pricing_version);
        let transport = Arc::new(
            RoutedServiceTransport::new(
                "n",
                &dev_reg,
                SamplingProfile::TemperatureZeroV1,
                &effective_price,
            )
            .unwrap(),
        );
        Self {
            world,
            table,
            control,
            request,
            transport,
            executor: Context::new("n", "dev-executor", Role::Worker).unwrap(),
            grader: Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
        }
    }

    fn runner(&self) -> ModelProjectionDevelopmentRunner {
        self.runner_with_transport(self.transport.clone())
    }

    fn runner_with_transport(
        &self,
        transport: Arc<RoutedServiceTransport>,
    ) -> ModelProjectionDevelopmentRunner {
        ModelProjectionDevelopmentRunner::new(
            self.world.store.clone(),
            self.executor.clone(),
            self.grader.clone(),
            &self.control.id,
            180,
            transport,
        )
        .unwrap()
    }

    async fn budget_snapshot(&self) -> (i64, i64, i64) {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", self.world.path.display()))
            .await
            .unwrap();
        let calls: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls WHERE billing_scope = ?")
                .bind(&self.control.billing_scope)
                .fetch_one(&pool)
                .await
                .unwrap();
        let (spent, reserved): (i64, i64) = sqlx::query_as(
            "SELECT spent_micros, reserved_micros FROM root_budgets WHERE billing_scope = ?",
        )
        .bind(&self.control.billing_scope)
        .fetch_one(&pool)
        .await
        .unwrap();
        pool.close().await;
        (calls, spent, reserved)
    }

    async fn call_state_and_reason(&self, call_id: &str) -> (String, Option<String>) {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", self.world.path.display()))
            .await
            .unwrap();
        let row: (String, Option<String>) = sqlx::query_as(
            "SELECT state, terminal_reason FROM root_budget_calls \
             WHERE billing_scope = ? AND call_id = ?",
        )
        .bind(&self.control.billing_scope)
        .bind(call_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        pool.close().await;
        row
    }

    async fn pre_reserve_parent_call(
        &self,
        max_cost_micros: i64,
        actual_input_digest: String,
    ) -> String {
        let task = &self.control.tasks[0];
        let call_id = model_projection_budget_call_id(
            &self.request.request_id,
            &self.request.episode_id,
            &task.task_id,
            DevelopmentSide::Parent,
        )
        .unwrap();
        let reservation = BudgetCallReservation {
            billing_scope: self.control.billing_scope.clone(),
            call_id: call_id.clone(),
            dispatch_group_id: self.request.episode_id.clone(),
            stage: BudgetStage::DevelopmentExecution,
            actual_input_digest,
            request_artifact: Some(
                BudgetArtifact::from_serializable(
                    REGISTERED_EXECUTION_REQUEST_SCHEMA,
                    &json!({"pre_reserved": true, "source_ids": &self.control.source_ids}),
                )
                .unwrap(),
            ),
            max_cost_micros,
            lease_token: format!(
                "lease-{}",
                &fingerprint(&(&call_id, "model-projection-execution")).unwrap()[..32]
            ),
            lease_until: evo_core::now().unwrap() + 180,
            now: evo_core::now().unwrap(),
        };
        let attribution = StagePlanAttribution::Control(StagePlanControlSelector {
            control_kind: CONTROL_KIND.into(),
            namespace: self.executor.namespace().into(),
            control_id: self.control.id.clone(),
        });
        let mut s = self.world.store.session().await.unwrap();
        s.reserve_budget_call_with_stage_plan_typed(
            &self.executor,
            &reservation,
            &self.control.source_ids,
            &attribution,
        )
        .await
        .unwrap()
        .unwrap();
        if self.control.source_ids.is_empty() {
            let ref_id = format!(
                "budget-call-ref-{}",
                fingerprint(&(
                    self.executor.namespace(),
                    &self.control.billing_scope,
                    &call_id
                ))
                .unwrap()
            );
            s.put(
                &self.executor,
                "artifact",
                &ref_id,
                self.executor.actor(),
                &BudgetCallRef {
                    id: ref_id.clone(),
                    schema_version: "rsia.budget_call_ref.v1".into(),
                    namespace: self.executor.namespace().into(),
                    billing_scope: self.control.billing_scope.clone(),
                    call_id: call_id.clone(),
                    source_ids: vec![],
                },
            )
            .await
            .unwrap();
        }
        s.commit().await.unwrap();
        call_id
    }
}

/// Request-only solver: inspects ONLY `messages[0]["content"]` and
/// `messages[2]["content"]` (never any oracle or expected answer map). Returns a
/// non-conformant naive answer if the prompt omits any required format rule.
fn solve_purely_from_request_prompt(system_contract: &str, user_prompt: &str) -> String {
    let required_fragments = [
        "`key`, `present`, `value`, `source_layer`, `source_path`, `json_pointer`",
        "RFC 6901",
        "~0",
        "~1",
        "no whitespace after `:` or `,`",
        "`null` when `present` is `false`",
        "lexicographical",
        "preserve element order",
        "text_null_inherits",
        "nullable_text",
    ];
    let has_all_format_rules = system_contract.contains("ANSWER:")
        && required_fragments
            .iter()
            .all(|fragment| user_prompt.contains(fragment));

    let material_start = user_prompt
        .find("Task material JSON:\n")
        .expect("prompt must contain task material header")
        + "Task material JSON:\n".len();
    let material_line = user_prompt[material_start..]
        .lines()
        .next()
        .expect("prompt must contain material JSON line");
    let material: Value = serde_json::from_str(material_line).unwrap();

    let segments: Vec<&str> = material["query_segments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    let key_type = material["key_type"].as_str().unwrap();
    let files = material["files"].as_array().unwrap();

    // RFC 6901 JSON Pointer assembled strictly from `query_segments`.
    let mut pointer = String::new();
    for seg in &segments {
        pointer.push('/');
        for ch in seg.chars() {
            match ch {
                '~' => pointer.push_str("~0"),
                '/' => pointer.push_str("~1"),
                _ => pointer.push(ch),
            }
        }
    }

    // Resolve highest-precedence layer first (index 0 is highest precedence).
    let mut found: Option<(Value, &str, &str)> = None;
    for file in files {
        let doc: Value = serde_json::from_str(file["utf8"].as_str().unwrap()).unwrap();
        let mut node = &doc;
        let mut ok = true;
        for seg in &segments {
            match node.as_object().and_then(|o| o.get(*seg)) {
                Some(next) => node = next,
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        if key_type == "text_null_inherits" && node.is_null() {
            continue;
        }
        found = Some((
            node.clone(),
            file["logical_id"].as_str().unwrap(),
            file["source_path"].as_str().unwrap(),
        ));
        break;
    }

    if !has_all_format_rules {
        // Without explicit format rules in the prompt, a model cannot guess the exact
        // six-field byte layout (key order, compact spacing, null-field schema).
        let naive = match found {
            Some((v, layer, _)) => format!("{{ \"value\": {v}, \"layer\": \"{layer}\" }}"),
            None => "{ \"found\": false }".to_owned(),
        };
        return format!("ANSWER: {naive}");
    }

    fn compact_canonical_json(value: &Value) -> String {
        match value {
            Value::Null => "null".into(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::String(s) => serde_json::to_string(s).unwrap(),
            Value::Array(items) => {
                let inner: Vec<String> = items.iter().map(compact_canonical_json).collect();
                format!("[{}]", inner.join(","))
            }
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                let inner: Vec<String> = keys
                    .into_iter()
                    .map(|k| {
                        format!(
                            "{}:{}",
                            serde_json::to_string(k).unwrap(),
                            compact_canonical_json(&map[k])
                        )
                    })
                    .collect();
                format!("{{{}}}", inner.join(","))
            }
        }
    }

    let (present, value_json, layer_json, path_json, ptr_json) = match found {
        Some((v, layer, path)) => (
            "true",
            compact_canonical_json(&v),
            serde_json::to_string(layer).unwrap(),
            serde_json::to_string(path).unwrap(),
            serde_json::to_string(&pointer).unwrap(),
        ),
        None => (
            "false",
            "null".into(),
            "null".into(),
            "null".into(),
            "null".into(),
        ),
    };
    let key_json = serde_json::to_string(&pointer).unwrap();
    format!(
        "ANSWER: {{\"key\":{key_json},\"present\":{present},\"value\":{value_json},\
         \"source_layer\":{layer_json},\"source_path\":{path_json},\"json_pointer\":{ptr_json}}}"
    )
}

#[tokio::test]
async fn prompt_format_rules_enable_request_only_loopback_full_score_and_omission_fails() {
    let selectors = vec![
        json!({"template": "F", "layer_count": 2, "key_type": "B", "placement": "E", "seed": 1}),
        json!({"template": "F", "layer_count": 2, "key_type": "B", "placement": "Z", "seed": 1}),
        json!({"template": "F", "layer_count": 3, "key_type": "N0", "placement": "E", "seed": 1}),
        json!({"template": "F", "layer_count": 2, "key_type": "H", "placement": "E", "seed": 1}),
        json!({"template": "X", "layer_count": 2, "key_type": "S", "placement": "E", "seed": 1}),
    ];
    let dev_server = DevEvalLoopback::spawn(|req, count| {
        let model = req["model"].as_str().unwrap();
        let system = req["messages"][0]["content"].as_str().unwrap();
        let user = req["messages"][2]["content"].as_str().unwrap();
        let reply = solve_purely_from_request_prompt(system, user);
        chat_ok(model, &format!("req-only-{count}"), &reply)
    });
    let fixture = DirectModelFixture::build(
        dev_server.endpoint.clone(),
        DirectModelConfig {
            selectors: selectors.clone(),
            ..Default::default()
        },
    )
    .await;

    let report = fixture.runner().run(fixture.request.clone()).await.unwrap();
    assert_eq!(dev_server.count(), selectors.len() * 2);
    assert_eq!(report.results.len(), selectors.len());
    for res in &report.results {
        assert_eq!(
            res.parent_score_micros, 1_000_000,
            "task {} parent must earn full score solely from prompt format rules",
            res.task_id
        );
        assert_eq!(
            res.candidate_score_micros, 1_000_000,
            "task {} candidate must earn full score solely from prompt format rules",
            res.task_id
        );
    }

    // Verify zero answer leakage in prompts, byte-identical parent vs candidate outside
    // messages[1].content, AND that omitting format rules fails exact grading.
    let parsed = dev_server.parsed_bodies.lock().unwrap();
    assert_eq!(parsed.len(), selectors.len() * 2);
    for (idx, selector) in selectors.iter().enumerate() {
        let parent_req = &parsed[idx * 2];
        let candidate_req = &parsed[idx * 2 + 1];
        assert_ne!(
            parent_req["messages"][1]["content"],
            candidate_req["messages"][1]["content"]
        );
        let mut normalized_candidate = candidate_req.clone();
        normalized_candidate["messages"][1]["content"] =
            parent_req["messages"][1]["content"].clone();
        assert_eq!(
            serde_json::to_vec(parent_req).unwrap(),
            serde_json::to_vec(&normalized_candidate).unwrap()
        );

        let system = parent_req["messages"][0]["content"].as_str().unwrap();
        let user = parent_req["messages"][2]["content"].as_str().unwrap();
        let expected = expected_oracle_json(selector);
        assert!(
            !user.contains(&expected) && !system.contains(&expected),
            "prompt must describe format rules only and never include the task answer"
        );

        // Strip format rules (leaving only the old terse prompt) and prove the exact same
        // request-only solver scores 0.
        let material_start =
            user.find("Task material JSON:\n").unwrap() + "Task material JSON:\n".len();
        let material_line = user[material_start..].lines().next().unwrap();
        let stripped_prompt = format!(
            "Resolve the configuration precedence task below.\n\
             Task material JSON:\n{material_line}\n\
             End your response with a final line of the exact form:\n\
             ANSWER: <compact six-field JSON answer>"
        );
        let stripped_reply = solve_purely_from_request_prompt(system, &stripped_prompt);
        assert_eq!(
            grade_final_line_exact_v1(&[stripped_reply.as_str()], &[expected.as_str()]),
            0,
            "omitting format instructions from prompt must fail exact-byte grading"
        );
    }

    // Verify independent receipt id (`step_scope, task_id, bundle_digest`) vs budget call id
    // (`step_scope, job_id, task_id, side`).
    let bundle_digest = &fixture.request.candidate_bundle_digest;
    let task_id = &fixture.control.tasks[0].task_id;
    let receipt_a =
        model_projection_execution_receipt_id("scope-1", task_id, bundle_digest).unwrap();
    let receipt_b =
        model_projection_execution_receipt_id("scope-1", task_id, bundle_digest).unwrap();
    let receipt_other_scope =
        model_projection_execution_receipt_id("scope-2", task_id, bundle_digest).unwrap();
    assert_eq!(receipt_a, receipt_b);
    assert_ne!(receipt_a, receipt_other_scope);

    let call_p_job1 =
        model_projection_budget_call_id("scope-1", "job-1", task_id, DevelopmentSide::Parent)
            .unwrap();
    let call_c_job1 =
        model_projection_budget_call_id("scope-1", "job-1", task_id, DevelopmentSide::Candidate)
            .unwrap();
    let call_p_job2 =
        model_projection_budget_call_id("scope-1", "job-2", task_id, DevelopmentSide::Parent)
            .unwrap();
    assert_ne!(call_p_job1, call_c_job1);
    assert_ne!(call_p_job1, call_p_job2);
    assert_ne!(call_p_job1, receipt_a);
}

#[tokio::test]
async fn pre_spend_guard_worst_case_exceeds_cap_refuses_zero_dispatch_zero_reserve() {
    let dev_server = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture = DirectModelFixture::build(
        dev_server.endpoint.clone(),
        DirectModelConfig {
            per_call_cap_micros: 500,
            total_limit_micros: 50_000,
            ..Default::default()
        },
    )
    .await;

    let err = fixture
        .runner()
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch when worst-case exceeds cap: {err:?}"
    );
    assert_eq!(dev_server.count(), 0);
    assert_eq!(fixture.budget_snapshot().await, (0, 0, 0));
}

#[tokio::test]
async fn pre_spend_guard_pricing_version_mismatch_refuses_zero_dispatch_zero_reserve() {
    let dev_server = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture = DirectModelFixture::build(
        dev_server.endpoint.clone(),
        DirectModelConfig {
            pricing_version_override: Some("mismatched-price-v99".into()),
            ..Default::default()
        },
    )
    .await;

    let err = fixture
        .runner()
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch on pricing_version mismatch: {err:?}"
    );
    assert_eq!(dev_server.count(), 0);
    assert_eq!(fixture.budget_snapshot().await, (0, 0, 0));
}

#[tokio::test]
async fn pre_spend_guard_binding_price_set_version_mismatch_refuses_zero_reserve() {
    // Keep root_budget.pricing_version equal to transport.pricing_version() and keep
    // development_execution bound to the same service/model/sampling, changing only a
    // sibling stage service price so the active binding's price_set_version diverges.
    let dev_server = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture = DirectModelFixture::build(
        dev_server.endpoint.clone(),
        DirectModelConfig {
            bind_routing: true,
            ..Default::default()
        },
    )
    .await;

    let ServiceRegisterRequest::Register(other_desc) = parse_service_register_request(&json!({
        "request_key": "register-svc-other-price",
        "service_id": "svc-other-price",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": dev_server.endpoint,
        "model": "other-slot-model",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "fixture-account",
        "max_output_tokens": 128,
        "timeout_ms": 5_000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 9_000_000,
            "output_micros_per_mtok": 12_000_000,
        },
        "sampling_support": ["temperature_zero_v1"],
        "declared_default_effort": null,
    }))
    .unwrap() else {
        panic!("registration expected")
    };
    let other_rec = registration_record("n", &other_desc, &transport_code_digest()).unwrap();
    let mut updated_policy = serde_json::to_value(&fixture.table.policy).unwrap();
    updated_policy["stages"]["reflection"] =
        json!({"mode": "service", "service_id": "svc-other-price"});
    let bind_req = parse_routing_bind_request(&json!({
        "request_key": "rebind-sibling-slot-price",
        "expected_current_binding_seq": 1,
        "policy": updated_policy,
    }))
    .unwrap();
    let mut s = fixture.world.store.session().await.unwrap();
    s.insert_service_registration(
        &fixture.world.admin,
        "svc-other-price",
        &other_rec.registration_json,
        &other_rec.registration_digest,
        "register-svc-other-price",
        &hash(b"register-svc-other-price"),
        2,
    )
    .await
    .unwrap();
    s.bind_routing_policy(&fixture.world.admin, &bind_req, &transport_code_digest(), 3)
        .await
        .unwrap();
    s.commit().await.unwrap();

    let err = fixture
        .runner()
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch when binding price_set_version differs: {err:?}"
    );
    assert_eq!(dev_server.count(), 0);
    assert_eq!(fixture.budget_snapshot().await, (0, 0, 0));
}

#[tokio::test]
async fn pre_spend_guard_currency_mismatch_refuses_zero_dispatch_zero_reserve() {
    let dev_server = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture = DirectModelFixture::build(
        dev_server.endpoint.clone(),
        DirectModelConfig {
            currency: "EUR",
            ..Default::default()
        },
    )
    .await;

    let err = fixture
        .runner()
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch on currency mismatch: {err:?}"
    );
    assert_eq!(dev_server.count(), 0);
    assert_eq!(fixture.budget_snapshot().await, (0, 0, 0));
}

#[tokio::test]
async fn pre_spend_guard_service_state_at_reservation_retired_and_unregistered() {
    // 1. Retired before reservation -> routing_service_retired, 0 sends, 0 reservations.
    let dev_ret = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture_ret =
        DirectModelFixture::build(dev_ret.endpoint.clone(), DirectModelConfig::default()).await;
    let mut s = fixture_ret.world.store.session().await.unwrap();
    s.retire_service_registration(
        &fixture_ret.world.admin,
        "svc-development-execution",
        "retire-before-reserve",
        &hash(b"retire-before-reserve"),
        2,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    let err_ret = fixture_ret
        .runner()
        .run(fixture_ret.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err_ret, Error::Conflict(ref code) if code == "routing_service_retired"),
        "expected routing_service_retired: {err_ret:?}"
    );
    assert_eq!(dev_ret.count(), 0);
    assert_eq!(fixture_ret.budget_snapshot().await, (0, 0, 0));

    // 2. Unregistered at reservation -> configuration_mismatch, 0 sends, 0 reservations.
    let dev_unreg = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture_unreg = DirectModelFixture::build(
        dev_unreg.endpoint.clone(),
        DirectModelConfig {
            register_dev_service: false,
            ..Default::default()
        },
    )
    .await;
    let err_unreg = fixture_unreg
        .runner()
        .run(fixture_unreg.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err_unreg, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch for unregistered service: {err_unreg:?}"
    );
    assert_eq!(dev_unreg.count(), 0);
    assert_eq!(fixture_unreg.budget_snapshot().await, (0, 0, 0));
}

#[tokio::test]
async fn pre_spend_guard_source_revoked_empty_source_ids_root_mismatch_and_call_digest_conflict() {
    // 1. Source revoked before reserve -> 0 sends, 0 reservations, budget unchanged.
    let dev_rev = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture_rev =
        DirectModelFixture::build(dev_rev.endpoint.clone(), DirectModelConfig::default()).await;
    let mut s = fixture_rev.world.store.session().await.unwrap();
    s.put(
        &fixture_rev.world.admin,
        "tombstone",
        "run-failure",
        fixture_rev.world.admin.actor(),
        &json!({"revoked": true}),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    let err_rev = fixture_rev
        .runner()
        .run(fixture_rev.request.clone())
        .await
        .unwrap_err();
    assert!(matches!(err_rev, Error::Forbidden), "{err_rev:?}");
    assert_eq!(dev_rev.count(), 0);
    assert_eq!(fixture_rev.budget_snapshot().await, (0, 0, 0));

    // 2. Empty source_ids while candidate bundle closure carries a `run` node ->
    // development_projection_mismatch, 0 sends, 0 reservations, budget unchanged.
    let dev_empty = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture_empty = DirectModelFixture::build(
        dev_empty.endpoint.clone(),
        DirectModelConfig {
            source_ids: vec![],
            ..Default::default()
        },
    )
    .await;
    let err_empty = fixture_empty
        .runner()
        .run(fixture_empty.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err_empty, Error::Conflict(ref code) if code == "development_projection_mismatch"),
        "expected development_projection_mismatch when control source_ids is empty: {err_empty:?}"
    );
    assert_eq!(dev_empty.count(), 0);
    assert_eq!(fixture_empty.budget_snapshot().await, (0, 0, 0));

    // 3. Root budget id mismatch -> Error::Budget, 0 sends, 0 reservations, budget unchanged.
    let dev_root = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture_root =
        DirectModelFixture::build(dev_root.endpoint.clone(), DirectModelConfig::default()).await;
    let pool =
        sqlx::SqlitePool::connect(&format!("sqlite://{}", fixture_root.world.path.display()))
            .await
            .unwrap();
    sqlx::query("UPDATE root_budgets SET root_budget_id = 'other-root' WHERE billing_scope = ?")
        .bind(&fixture_root.control.billing_scope)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let err_root = fixture_root
        .runner()
        .run(fixture_root.request.clone())
        .await
        .unwrap_err();
    assert!(matches!(err_root, Error::Budget), "{err_root:?}");
    assert_eq!(dev_root.count(), 0);
    assert_eq!(fixture_root.budget_snapshot().await, (0, 0, 0));

    // 4. Frozen request digest differs from existing reserved call -> refused before dispatch.
    let dev_dig = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch"));
    let fixture_dig =
        DirectModelFixture::build(dev_dig.endpoint.clone(), DirectModelConfig::default()).await;
    let call_id = fixture_dig
        .pre_reserve_parent_call(ROUTED_CAP, hash(b"different-frozen-digest"))
        .await;
    let err_dig = fixture_dig
        .runner()
        .run(fixture_dig.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err_dig, Error::Conflict(ref code) if code == "call_id_reused_with_different_content"),
        "expected call_id_reused_with_different_content: {err_dig:?}"
    );
    assert_eq!(dev_dig.count(), 0);
    let (calls, spent, reserved) = fixture_dig.budget_snapshot().await;
    assert_eq!(calls, 1);
    assert_eq!(spent, 0);
    assert_eq!(reserved, ROUTED_CAP);
    assert_eq!(
        fixture_dig.call_state_and_reason(&call_id).await.0,
        "reserved"
    );
}

#[tokio::test]
async fn pre_spend_guard_control_digest_and_model_digest_mismatch() {
    let answer = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    // 1. control_digest mismatch in stored call request_artifact (with digests kept
    // self-consistent so only stored.control_digest != c.digest rejects it).
    let ans1 = answer.clone();
    let dev1 = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("ctl-{count}"),
            &ans1,
        )
    });
    let f1 = DirectModelFixture::build(
        dev1.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            ..Default::default()
        },
    )
    .await;
    let first_report = f1.runner().run(f1.request.clone()).await.unwrap();
    assert_eq!(dev1.count(), 1);

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", f1.world.path.display()))
        .await
        .unwrap();
    let (call_id, req_body): (String, String) = sqlx::query_as(
        "SELECT call_id, request_artifact_body FROM root_budget_calls WHERE billing_scope = ?",
    )
    .bind(&f1.control.billing_scope)
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut stored_req: ModelProjectionExecutionRequestV1 =
        serde_json::from_str(&req_body).unwrap();
    stored_req.control_digest = hash(b"tampered-control-digest");
    let new_body = serde_json::to_string(&stored_req).unwrap();
    let new_art_digest = hash(new_body.as_bytes());
    let new_req_digest = fingerprint(&stored_req).unwrap();
    sqlx::query(
        "UPDATE root_budget_calls \
         SET request_artifact_body = ?, request_artifact_digest = ?, actual_input_digest = ? \
         WHERE billing_scope = ? AND call_id = ?",
    )
    .bind(&new_body)
    .bind(&new_art_digest)
    .bind(&new_req_digest)
    .bind(&f1.control.billing_scope)
    .bind(&call_id)
    .execute(&pool)
    .await
    .unwrap();
    let receipt_storage_id = storage_id(
        EXECUTION_RECEIPT_KIND,
        &first_report.results[0].parent_execution_id,
    )
    .unwrap();
    let receipt_row: String =
        sqlx::query_scalar("SELECT body FROM objects WHERE kind = 'artifact' AND id = ?")
            .bind(&receipt_storage_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut receipt_env: Value = serde_json::from_str(&receipt_row).unwrap();
    receipt_env["payload"]["request_digest"] = json!(new_req_digest);
    sqlx::query("UPDATE objects SET body = ? WHERE kind = 'artifact' AND id = ?")
        .bind(serde_json::to_string(&receipt_env).unwrap())
        .bind(&receipt_storage_id)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let err_ctl = f1.runner().run(f1.request.clone()).await.unwrap_err();
    assert!(
        matches!(err_ctl, Error::Conflict(ref code) if code == "development_projection_mismatch"),
        "expected development_projection_mismatch on control_digest mismatch: {err_ctl:?}"
    );
    assert_eq!(
        dev1.count(),
        1,
        "must not dispatch or reuse on control_digest mismatch"
    );

    // 2. model_digest mismatch on settled budget call.
    let ans2 = answer;
    let dev2 = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("mdl-{count}"),
            &ans2,
        )
    });
    let f2 = DirectModelFixture::build(
        dev2.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            ..Default::default()
        },
    )
    .await;
    f2.runner().run(f2.request.clone()).await.unwrap();
    assert_eq!(dev2.count(), 1);
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", f2.world.path.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE root_budget_calls SET actual_model_digest = ? WHERE billing_scope = ?")
        .bind(hash(b"different-model-digest"))
        .bind(&f2.control.billing_scope)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let err_mdl = f2.runner().run(f2.request.clone()).await.unwrap_err();
    assert!(
        matches!(err_mdl, Error::Conflict(ref code) if code == "development_projection_mismatch"),
        "expected development_projection_mismatch on model_digest mismatch: {err_mdl:?}"
    );
    assert_eq!(
        dev2.count(),
        1,
        "must not dispatch or reuse on model_digest mismatch"
    );
}

#[tokio::test]
async fn finalized_call_recovery_never_sends_second_time() {
    let answer = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    let dev = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("rec-{count}"),
            &answer,
        )
    });
    let fixture = DirectModelFixture::build(
        dev.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            ..Default::default()
        },
    )
    .await;
    let first = fixture.runner().run(fixture.request.clone()).await.unwrap();
    assert_eq!(dev.count(), 1);
    let before = fixture.budget_snapshot().await;

    // Delete only the execution receipt artifact (simulating crash between settlement
    // and receipt write). Re-running must recover settled output without re-sending.
    let receipt_storage_id = storage_id(
        EXECUTION_RECEIPT_KIND,
        &first.results[0].parent_execution_id,
    )
    .unwrap();
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fixture.world.path.display()))
        .await
        .unwrap();
    sqlx::query("DELETE FROM objects WHERE kind = 'artifact' AND id = ?")
        .bind(&receipt_storage_id)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let recovered = fixture.runner().run(fixture.request.clone()).await.unwrap();
    assert_eq!(dev.count(), 1, "must send exactly once across recovery");
    assert_eq!(fixture.budget_snapshot().await, before);
    assert_eq!(recovered.results[0].parent_score_micros, 1_000_000);
}

#[tokio::test]
async fn development_execution_timeout_clamped_to_120s_and_live_timeout_uncertain_no_retry() {
    // 1. Verify timeout clamping: 300_000 -> 120_000, 120_000 -> 120_000, 5_000 -> 5_000.
    for (configured_ms, expected_ms) in [
        (300_000_u64, 120_000_u64),
        (120_000, 120_000),
        (5_000, 5_000),
    ] {
        let ServiceRegisterRequest::Register(description) =
            parse_service_register_request(&json!({
                "request_key": format!("reg-timeout-{configured_ms}"),
                "service_id": format!("svc-timeout-{configured_ms}"),
                "protocol": "chat_completions_nonstream_v1",
                "endpoint": "http://127.0.0.1:9/v1/chat/completions",
                "model": "timeout-model",
                "credential_kind": "local_loopback",
                "credential_environment_key": null,
                "credential_principal": "fixture-account",
                "max_output_tokens": 64,
                "timeout_ms": configured_ms,
                "price": {
                    "currency": "USD",
                    "input_micros_per_mtok": 1_500_000,
                    "output_micros_per_mtok": 2_000_000,
                },
                "sampling_support": ["temperature_zero_v1"],
                "declared_default_effort": null,
            }))
            .unwrap()
        else {
            panic!("registration expected")
        };
        let record = registration_record("n", &description, &transport_code_digest()).unwrap();
        let transport = RoutedServiceTransport::new(
            "n",
            &ServiceRegistration {
                registration_json: record.registration_json,
                registration_digest: record.registration_digest,
                model_digest: record.model_digest,
                retired: false,
            },
            SamplingProfile::TemperatureZeroV1,
            "price-v1",
        )
        .unwrap();
        assert_eq!(
            transport.development_execution_timeout_ms(),
            expected_ms,
            "configured timeout {configured_ms} ms"
        );
    }

    // 2. Live 1s timeout against a hanging loopback server -> uncertain & closed, 0 receipts,
    // 0 grader receipts, 1 attempt (no retry).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    let hits = Arc::new(Mutex::new(0usize));
    let hits_srv = hits.clone();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            *hits_srv.lock().unwrap() += 1;
            held.push(stream);
        }
    });
    let fixture = DirectModelFixture::build(
        endpoint,
        DirectModelConfig {
            timeout_ms: 1_000,
            ..Default::default()
        },
    )
    .await;
    let err = fixture
        .runner()
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref code) if code == "development_execution_transport_failed"),
        "expected transport failure on timeout: {err:?}"
    );
    assert_eq!(
        *hits.lock().unwrap(),
        1,
        "timed out call must never be retried"
    );

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fixture.world.path.display()))
        .await
        .unwrap();
    let uncertain: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM root_budget_calls \
         WHERE billing_scope = ? AND state = 'uncertain' AND execution_closed = 1",
    )
    .bind(&fixture.control.billing_scope)
    .fetch_one(&pool)
    .await
    .unwrap();
    let receipts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects WHERE kind = 'artifact' \
         AND json_extract(body, '$.record_kind') IN \
             ('development_execution_receipt_v1', 'development_grader_receipt_v1')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    assert_eq!(uncertain, 1);
    assert_eq!(receipts, 0);
}

#[tokio::test]
async fn content_filter_finish_reason_refused_uncertain_no_receipt_never_scored_zero() {
    let answer = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    let dev = DevEvalLoopback::spawn(move |req, count| {
        let model = req["model"].as_str().unwrap();
        (
            200,
            json!({
                "id": format!("filtered-{count}"),
                "model": model,
                "choices": [{"message": {"content": &answer}, "finish_reason": "content_filter"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 20},
            })
            .to_string(),
        )
    });
    let fixture =
        DirectModelFixture::build(dev.endpoint.clone(), DirectModelConfig::default()).await;
    let err = fixture
        .runner()
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(ref code) if code == "development_execution_transport_failed"),
        "expected content_filter to fail transport: {err:?}"
    );
    assert_eq!(dev.count(), 1, "content_filter must never be retried");

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fixture.world.path.display()))
        .await
        .unwrap();
    let uncertain: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM root_budget_calls \
         WHERE billing_scope = ? AND state = 'uncertain' AND execution_closed = 1",
    )
    .bind(&fixture.control.billing_scope)
    .fetch_one(&pool)
    .await
    .unwrap();
    let receipts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects WHERE kind = 'artifact' \
         AND json_extract(body, '$.record_kind') IN \
             ('development_execution_receipt_v1', 'development_grader_receipt_v1')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    assert_eq!(uncertain, 1);
    assert_eq!(receipts, 0);
}

#[tokio::test]
async fn adopt_side_refuses_when_service_retired_or_unregistered() {
    let answer = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    // 1. Service retired after receipt issued -> adopt_side refuses, never reuses old score.
    let ans1 = answer.clone();
    let dev1 = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("adopt-ret-{count}"),
            &ans1,
        )
    });
    let f1 = DirectModelFixture::build(
        dev1.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            ..Default::default()
        },
    )
    .await;
    let ok = f1.runner().run(f1.request.clone()).await.unwrap();
    assert_eq!(ok.results[0].parent_score_micros, 1_000_000);
    assert_eq!(dev1.count(), 1);
    let before1 = f1.budget_snapshot().await;

    let mut s = f1.world.store.session().await.unwrap();
    s.retire_service_registration(
        &f1.world.admin,
        "svc-development-execution",
        "retire-before-reuse",
        &hash(b"retire-before-reuse"),
        2,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    let err1 = f1.runner().run(f1.request.clone()).await.unwrap_err();
    assert!(
        matches!(err1, Error::Conflict(ref code) if code == "routing_service_retired"),
        "expected routing_service_retired on adopt_side: {err1:?}"
    );
    assert_eq!(dev1.count(), 1);
    assert_eq!(f1.budget_snapshot().await, before1);

    // 2. Service unregistered before reuse -> configuration_mismatch, no dispatch, no reuse.
    let ans2 = answer;
    let dev2 = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("adopt-unreg-{count}"),
            &ans2,
        )
    });
    let f2 = DirectModelFixture::build(
        dev2.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            ..Default::default()
        },
    )
    .await;
    f2.runner().run(f2.request.clone()).await.unwrap();
    assert_eq!(dev2.count(), 1);
    let before2 = f2.budget_snapshot().await;

    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", f2.world.path.display()))
        .await
        .unwrap();
    sqlx::query(
        "DELETE FROM model_service_registrations WHERE namespace = 'n' AND service_id = 'svc-development-execution'",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let err2 = f2.runner().run(f2.request.clone()).await.unwrap_err();
    assert!(
        matches!(err2, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch when service unregistered before reuse: {err2:?}"
    );
    assert_eq!(dev2.count(), 1);
    assert_eq!(f2.budget_snapshot().await, before2);
}

#[tokio::test]
async fn adopt_side_refuses_when_active_routing_binding_or_model_changed() {
    let answer = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    let dev = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("adopt-bind-{count}"),
            &answer,
        )
    });
    let fixture = DirectModelFixture::build(
        dev.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            bind_routing: true,
            ..Default::default()
        },
    )
    .await;
    let first = fixture.runner().run(fixture.request.clone()).await.unwrap();
    assert_eq!(first.results[0].parent_score_micros, 1_000_000);
    assert_eq!(dev.count(), 1);
    let before = fixture.budget_snapshot().await;

    // 1. Active DB routing binding changes development_execution to none -> adopt_side refuses.
    let mut policy_none = serde_json::to_value(&fixture.table.policy).unwrap();
    policy_none["stages"]["development_execution"] = json!({"mode": "none"});
    let bind_none = parse_routing_bind_request(&json!({
        "request_key": "direct-bind-none",
        "expected_current_binding_seq": 1,
        "policy": policy_none,
    }))
    .unwrap();
    let mut s = fixture.world.store.session().await.unwrap();
    s.bind_routing_policy(
        &fixture.world.admin,
        &bind_none,
        &transport_code_digest(),
        2,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    let err_bind = fixture
        .runner()
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err_bind, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch when active binding changed: {err_bind:?}"
    );
    assert_eq!(dev.count(), 1);
    assert_eq!(fixture.budget_snapshot().await, before);

    // 2. Active DB routing binding switches to a different active service/model, and
    // runner uses that new transport -> old receipt's service/model differs -> adopt_side refuses.
    let dev_alt = DevEvalLoopback::spawn(|_, _| panic!("must not dispatch on refused reuse"));
    let ServiceRegisterRequest::Register(alt_desc) = parse_service_register_request(&json!({
        "request_key": "register-svc-dev-alt",
        "service_id": "svc-dev-alt",
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": dev_alt.endpoint,
        "model": "alt-development-model",
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "fixture-account",
        "max_output_tokens": 128,
        "timeout_ms": 5_000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 1_500_000,
            "output_micros_per_mtok": 2_000_000,
        },
        "sampling_support": ["temperature_zero_v1"],
        "declared_default_effort": null,
    }))
    .unwrap() else {
        panic!("registration expected")
    };
    let alt_rec = registration_record("n", &alt_desc, &transport_code_digest()).unwrap();
    let alt_reg = ServiceRegistration {
        registration_json: alt_rec.registration_json.clone(),
        registration_digest: alt_rec.registration_digest.clone(),
        model_digest: alt_rec.model_digest.clone(),
        retired: false,
    };
    let mut policy_alt = serde_json::to_value(&fixture.table.policy).unwrap();
    policy_alt["stages"]["development_execution"] =
        json!({"mode": "service", "service_id": "svc-dev-alt"});
    let bind_alt = parse_routing_bind_request(&json!({
        "request_key": "direct-bind-alt",
        "expected_current_binding_seq": 2,
        "policy": policy_alt,
    }))
    .unwrap();
    let mut s = fixture.world.store.session().await.unwrap();
    s.insert_service_registration(
        &fixture.world.admin,
        "svc-dev-alt",
        &alt_rec.registration_json,
        &alt_rec.registration_digest,
        "register-svc-dev-alt",
        &hash(b"register-svc-dev-alt"),
        3,
    )
    .await
    .unwrap();
    let alt_resp = s
        .bind_routing_policy(&fixture.world.admin, &bind_alt, &transport_code_digest(), 3)
        .await
        .unwrap();
    s.commit().await.unwrap();
    // Align root budget pricing_version with the new binding so only the receipt's stored
    // service/model mismatch rejects reuse.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fixture.world.path.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE root_budgets SET pricing_version = ? WHERE billing_scope = ?")
        .bind(&alt_resp.pricing_version)
        .bind(&fixture.control.billing_scope)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let alt_transport = Arc::new(
        RoutedServiceTransport::new(
            "n",
            &alt_reg,
            SamplingProfile::TemperatureZeroV1,
            &alt_resp.pricing_version,
        )
        .unwrap(),
    );
    let err_model = fixture
        .runner_with_transport(alt_transport)
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err_model, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch when model/service differs from receipt: {err_model:?}"
    );
    assert_eq!(dev.count(), 1);
    assert_eq!(dev_alt.count(), 0);
    assert_eq!(fixture.budget_snapshot().await, before);

    // 3. Same service_id and same pricing_version (no routing binding), but a transport serving
    // a different model_digest -> only the stored receipt model/service comparison rejects reuse.
    let ans3 = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    let dev3 = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("adopt-mdl-{count}"),
            &ans3,
        )
    });
    let f3 = DirectModelFixture::build(
        dev3.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            bind_routing: false,
            ..Default::default()
        },
    )
    .await;
    f3.runner().run(f3.request.clone()).await.unwrap();
    assert_eq!(dev3.count(), 1);
    let before3 = f3.budget_snapshot().await;
    let ServiceRegisterRequest::Register(other_model_desc) =
        parse_service_register_request(&json!({
            "request_key": "register-same-id-other-model",
            "service_id": "svc-development-execution",
            "protocol": "chat_completions_nonstream_v1",
            "endpoint": dev3.endpoint,
            "model": "different-model-same-service-id",
            "credential_kind": "local_loopback",
            "credential_environment_key": null,
            "credential_principal": "fixture-account",
            "max_output_tokens": 128,
            "timeout_ms": 5_000,
            "price": {
                "currency": "USD",
                "input_micros_per_mtok": 1_500_000,
                "output_micros_per_mtok": 2_000_000,
            },
            "sampling_support": ["temperature_zero_v1"],
            "declared_default_effort": null,
        }))
        .unwrap()
    else {
        panic!("registration expected")
    };
    let other_model_rec =
        registration_record("n", &other_model_desc, &transport_code_digest()).unwrap();
    let other_model_transport = Arc::new(
        RoutedServiceTransport::new(
            "n",
            &ServiceRegistration {
                registration_json: other_model_rec.registration_json,
                registration_digest: other_model_rec.registration_digest,
                model_digest: other_model_rec.model_digest,
                retired: false,
            },
            SamplingProfile::TemperatureZeroV1,
            &f3.table.price_version(),
        )
        .unwrap(),
    );
    let err_same_price_other_model = f3
        .runner_with_transport(other_model_transport)
        .run(f3.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err_same_price_other_model, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch when model_digest differs under same pricing: {err_same_price_other_model:?}"
    );
    assert_eq!(dev3.count(), 1);
    assert_eq!(f3.budget_snapshot().await, before3);
}

#[tokio::test]
async fn adopt_side_refuses_when_pricing_changed() {
    let answer = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    let dev = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("adopt-price-{count}"),
            &answer,
        )
    });
    let fixture = DirectModelFixture::build(
        dev.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            ..Default::default()
        },
    )
    .await;
    fixture.runner().run(fixture.request.clone()).await.unwrap();
    assert_eq!(dev.count(), 1);
    let before = fixture.budget_snapshot().await;

    // 1. Live root budget pricing_version changed -> adopt_side refuses.
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", fixture.world.path.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE root_budgets SET pricing_version = 'price-v2' WHERE billing_scope = ?")
        .bind(&fixture.control.billing_scope)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let err_live = fixture
        .runner()
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err_live, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch when root pricing_version changed: {err_live:?}"
    );
    assert_eq!(dev.count(), 1);
    assert_eq!(fixture.budget_snapshot().await, before);

    // 2. Even with a transport rebuilt for 'price-v2' matching live root, the stored
    // receipt's settled cost_state pricing_version still mismatches -> adopt_side refuses.
    let dev_reg = fixture
        .table
        .registrations
        .get("svc-development-execution")
        .unwrap();
    let v2_transport = Arc::new(
        RoutedServiceTransport::new("n", dev_reg, SamplingProfile::TemperatureZeroV1, "price-v2")
            .unwrap(),
    );
    let err_receipt = fixture
        .runner_with_transport(v2_transport)
        .run(fixture.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err_receipt, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch when receipt pricing_version differs: {err_receipt:?}"
    );
    assert_eq!(dev.count(), 1);
    assert_eq!(fixture.budget_snapshot().await, before);
}

#[tokio::test]
async fn adopt_side_refuses_when_limits_violated() {
    let answer = format!("ANSWER: {}", expected_oracle_json(&dev_selector()));
    // 1. per_call_cap_micros amended below wire worst-case -> adopt_side refuses.
    let ans1 = answer.clone();
    let dev1 = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("adopt-cap-{count}"),
            &ans1,
        )
    });
    let f1 = DirectModelFixture::build(
        dev1.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            ..Default::default()
        },
    )
    .await;
    f1.runner().run(f1.request.clone()).await.unwrap();
    assert_eq!(dev1.count(), 1);
    let before1 = f1.budget_snapshot().await;

    let shrink_cap = parse_root_budget_amend(&json!({
        "request_key": "shrink-cap-adopt",
        "billing_scope": &f1.control.billing_scope,
        "reason": "tighten-cap",
        "new_per_call_cap_micros": 500,
    }))
    .unwrap();
    let mut s = f1.world.store.session().await.unwrap();
    s.amend_root_budget(&f1.world.admin, &shrink_cap, 2)
        .await
        .unwrap();
    s.commit().await.unwrap();

    let err1 = f1.runner().run(f1.request.clone()).await.unwrap_err();
    assert!(
        matches!(err1, Error::Conflict(ref code) if code == "configuration_mismatch"),
        "expected configuration_mismatch when per_call_cap shrunk below worst-case: {err1:?}"
    );
    assert_eq!(dev1.count(), 1);
    assert_eq!(f1.budget_snapshot().await, before1);

    // 2. total_limit_micros amended so remaining balance < live per_call_cap ->
    // receipt reuse does not require fresh balance and returns the byte-identical report
    // with zero sends and zero budget changes.
    let ans2 = answer.clone();
    let dev2 = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("adopt-tot-{count}"),
            &ans2,
        )
    });
    let f2 = DirectModelFixture::build(
        dev2.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            ..Default::default()
        },
    )
    .await;
    let first2 = f2.runner().run(f2.request.clone()).await.unwrap();
    assert_eq!(dev2.count(), 1);
    let before2 = f2.budget_snapshot().await;

    let shrink_total = parse_root_budget_amend(&json!({
        "request_key": "shrink-total-adopt",
        "billing_scope": &f2.control.billing_scope,
        "reason": "tighten-total",
        "new_total_limit_micros": ROUTED_CAP,
    }))
    .unwrap();
    let mut s = f2.world.store.session().await.unwrap();
    s.amend_root_budget(&f2.world.admin, &shrink_total, 2)
        .await
        .unwrap();
    s.commit().await.unwrap();

    let second2 = f2.runner().run(f2.request.clone()).await.unwrap();
    assert_eq!(
        serde_json::to_vec(&second2).unwrap(),
        serde_json::to_vec(&first2).unwrap(),
        "reused report under remaining balance < per_call_cap must be byte-identical"
    );
    assert_eq!(dev2.count(), 1);
    assert_eq!(f2.budget_snapshot().await, before2);

    // 3. Root budget stopped -> adopt_side refuses with Error::Cancelled.
    let dev3 = DevEvalLoopback::spawn(move |req, count| {
        chat_ok(
            req["model"].as_str().unwrap(),
            &format!("adopt-stop-{count}"),
            &answer,
        )
    });
    let f3 = DirectModelFixture::build(
        dev3.endpoint.clone(),
        DirectModelConfig {
            same_bundle: true,
            ..Default::default()
        },
    )
    .await;
    f3.runner().run(f3.request.clone()).await.unwrap();
    assert_eq!(dev3.count(), 1);
    let before3 = f3.budget_snapshot().await;

    let mut s = f3.world.store.session().await.unwrap();
    s.stop_root_budget(&f3.world.admin, &f3.control.billing_scope, "stopped", 2)
        .await
        .unwrap();
    s.commit().await.unwrap();

    let err3 = f3.runner().run(f3.request.clone()).await.unwrap_err();
    assert!(
        matches!(err3, Error::Cancelled),
        "expected Error::Cancelled when root stopped on adopt_side: {err3:?}"
    );
    assert_eq!(dev3.count(), 1);
    assert_eq!(f3.budget_snapshot().await, before3);
}

#[tokio::test]
async fn upfront_balance_check_refuses_before_first_dispatch_when_below_two_times_tasks_times_reserve()
 {
    let selectors = vec![
        json!({"template": "F", "layer_count": 2, "key_type": "B", "placement": "E", "seed": 1}),
        json!({"template": "F", "layer_count": 2, "key_type": "H", "placement": "E", "seed": 1}),
    ];
    // 2 tasks * 2 sides * 100_000 = 400_000 required. With 399_999, zero calls must fire.
    let dev_short = DevEvalLoopback::spawn(|_, _| panic!("must never dispatch when balance short"));
    let f_short = DirectModelFixture::build(
        dev_short.endpoint.clone(),
        DirectModelConfig {
            selectors: selectors.clone(),
            per_call_cap_micros: ROUTED_CAP,
            total_limit_micros: 4 * ROUTED_CAP - 1,
            ..Default::default()
        },
    )
    .await;
    let err = f_short
        .runner()
        .run(f_short.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Budget),
        "expected Error::Budget: {err:?}"
    );
    assert_eq!(dev_short.count(), 0);
    assert_eq!(f_short.budget_snapshot().await, (0, 0, 0));

    // Exact minimum balance (4 * ROUTED_CAP) succeeds and dispatches all 4 calls.
    let dev_exact = DevEvalLoopback::spawn(|req, count| {
        let model = req["model"].as_str().unwrap();
        let system = req["messages"][0]["content"].as_str().unwrap();
        let user = req["messages"][2]["content"].as_str().unwrap();
        let reply = solve_purely_from_request_prompt(system, user);
        chat_ok(model, &format!("exact-{count}"), &reply)
    });
    let f_exact = DirectModelFixture::build(
        dev_exact.endpoint.clone(),
        DirectModelConfig {
            selectors,
            per_call_cap_micros: ROUTED_CAP,
            total_limit_micros: 4 * ROUTED_CAP,
            ..Default::default()
        },
    )
    .await;
    let report = f_exact.runner().run(f_exact.request.clone()).await.unwrap();
    assert_eq!(dev_exact.count(), 4);
    assert_eq!(report.results.len(), 2);
    assert!(
        report
            .results
            .iter()
            .all(|r| r.candidate_score_micros == 1_000_000)
    );
}

async fn bind_dev_stage_plan_for_fixture(
    f: &DirectModelFixture,
    root_total_usd: &str,
    dev_per_call_usd: &str,
    dev_total_usd: &str,
) {
    let pricing_version = f.table.price_version();
    let mut budget =
        OptimizationBudgetPlan::unfunded(&f.control.billing_scope, "fixture-only", "USD").unwrap();
    budget.root_total = Money {
        currency: "USD".into(),
        pricing_version: pricing_version.clone(),
        amount: root_total_usd.into(),
    };
    budget.admin_authorization_receipt_digest = Some(hash(b"direct-model-auth"));
    for stage in &mut budget.stages {
        stage.per_call_limit = Money {
            currency: "USD".into(),
            pricing_version: pricing_version.clone(),
            amount: "0".into(),
        };
        stage.experiment_total = Money {
            currency: "USD".into(),
            pricing_version: pricing_version.clone(),
            amount: "0".into(),
        };
    }
    let dev_stage = budget
        .stages
        .iter_mut()
        .find(|entry| entry.stage == OptimizationStage::DevelopmentExecution)
        .unwrap();
    dev_stage.per_call_limit.amount = dev_per_call_usd.into();
    dev_stage.experiment_total.amount = dev_total_usd.into();
    budget.validate().unwrap();
    let plan = RootStageBudgetPlanV1::from_optimization_budget(budget);
    let mut s = f.world.store.session().await.unwrap();
    s.bind_root_stage_plan(
        &f.world.admin,
        &RootStagePlanBindRequest {
            billing_scope: f.control.billing_scope.clone(),
            expected_seq: 0,
            plan,
        },
    )
    .await
    .unwrap();
    let control_digest = fingerprint(&f.control).unwrap();
    s.record_root_stage_plan_control(
        &f.world.admin,
        &f.control.billing_scope,
        CONTROL_KIND,
        &f.control.id,
        &control_digest,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
}

async fn seed_dev_stage_usage(
    f: &DirectModelFixture,
    call_id: &str,
    reserved_micros: i64,
    finalize_actual_micros: Option<i64>,
) {
    let pricing_version = f.table.price_version();
    let control_sel = StagePlanAttribution::Control(StagePlanControlSelector {
        namespace: "n".into(),
        control_kind: CONTROL_KIND.into(),
        control_id: f.control.id.clone(),
    });
    let mut s = f.world.store.session().await.unwrap();
    let res = s
        .reserve_budget_call_with_stage_plan_typed(
            &f.executor,
            &BudgetCallReservation {
                billing_scope: f.control.billing_scope.clone(),
                call_id: call_id.into(),
                dispatch_group_id: "prior-dev-group".into(),
                stage: BudgetStage::DevelopmentExecution,
                actual_input_digest: hash(call_id.as_bytes()),
                request_artifact: None,
                max_cost_micros: reserved_micros,
                lease_token: format!("lease-{call_id}"),
                lease_until: 1_000_000,
                now: 10,
            },
            &[],
            &control_sel,
        )
        .await
        .unwrap()
        .unwrap();
    s.commit().await.unwrap();
    if let Some(actual_micros) = finalize_actual_micros {
        let fence = evo_storage::budget::BudgetCallFence {
            billing_scope: f.control.billing_scope.clone(),
            call_id: call_id.into(),
            actual_input_digest: res.actual_input_digest.clone(),
            lease_token: res.lease_token.clone(),
            lease_epoch: res.lease_epoch,
            now: 11,
        };
        let dispatch = f
            .world
            .store
            .begin_budget_dispatch_typed(&f.executor, &fence)
            .await
            .unwrap()
            .unwrap();
        f.world
            .store
            .finalize_budget_call(
                &f.executor,
                &fence,
                &UsageCharge {
                    amount_micros: actual_micros,
                    currency: "USD".into(),
                    pricing_version,
                    provider_request_id: format!("prov-{call_id}"),
                    usage_record_id: format!("usage-{call_id}"),
                    output_digest: Some(hash(b"prior-resp")),
                },
            )
            .await
            .unwrap();
        f.world
            .store
            .close_budget_call_execution(
                &f.executor,
                &f.control.billing_scope,
                call_id,
                dispatch.call.dispatch_id.as_deref().unwrap(),
                "completed",
                12,
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn upfront_balance_check_enforces_development_execution_stage_total() {
    let selectors = vec![
        json!({"template": "F", "layer_count": 2, "key_type": "B", "placement": "E", "seed": 1}),
        json!({"template": "F", "layer_count": 2, "key_type": "H", "placement": "E", "seed": 1}),
    ];

    // Case 1: Root balance is ample (10 USD = 10_000_000 micros), stage per_call
    // is 0.1 USD (100_000 micros), and stage experiment_total is 0.35 USD
    // (350_000 micros) — enough for 1..3 calls, NOT enough for 2*2 = 4 calls
    // (400_000 micros). Must refuse upfront with 0 upstream requests and 0 rows.
    let dev_short =
        DevEvalLoopback::spawn(|_, _| panic!("must never dispatch when stage total short"));
    let f_short = DirectModelFixture::build(
        dev_short.endpoint.clone(),
        DirectModelConfig {
            selectors: selectors.clone(),
            per_call_cap_micros: ROUTED_CAP,
            total_limit_micros: 10_000_000,
            ..Default::default()
        },
    )
    .await;
    bind_dev_stage_plan_for_fixture(&f_short, "10", "0.1", "0.35").await;
    let err1 = f_short
        .runner()
        .run(f_short.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err1, Error::Budget),
        "expected Error::Budget when stage total < 2N * per_call: {err1:?}"
    );
    assert_eq!(dev_short.count(), 0);
    assert_eq!(f_short.budget_snapshot().await, (0, 0, 0));

    // Case 2: Stage experiment_total is 0.45 USD (450_000 >= 400_000), but prior
    // known_actual (30_000) + held_reservation (30_000) = 60_000 leaves 390_000
    // < 400_000. Must refuse upfront with 0 requests and unchanged budget rows.
    let dev_used = DevEvalLoopback::spawn(|_, _| {
        panic!("must never dispatch when remaining stage total short")
    });
    let f_used = DirectModelFixture::build(
        dev_used.endpoint.clone(),
        DirectModelConfig {
            selectors: selectors.clone(),
            per_call_cap_micros: ROUTED_CAP,
            total_limit_micros: 10_000_000,
            ..Default::default()
        },
    )
    .await;
    bind_dev_stage_plan_for_fixture(&f_used, "10", "0.1", "0.45").await;
    seed_dev_stage_usage(&f_used, "prior-finalized", 50_000, Some(30_000)).await;
    seed_dev_stage_usage(&f_used, "prior-reserved", 30_000, None).await;
    let before_used = f_used.budget_snapshot().await;
    assert_eq!(before_used, (2, 30_000, 30_000));
    let err2 = f_used
        .runner()
        .run(f_used.request.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(err2, Error::Budget),
        "expected Error::Budget when stage_total - (known_actual + held_reservation) < required: {err2:?}"
    );
    assert_eq!(dev_used.count(), 0);
    assert_eq!(f_used.budget_snapshot().await, before_used);

    // Case 3: Exact remaining stage total (450_000 - 50_000 = 400_000 == 4 * 100_000)
    // passes the upfront check and dispatches all 4 calls.
    let dev_exact = DevEvalLoopback::spawn(|req, count| {
        let model = req["model"].as_str().unwrap();
        let system = req["messages"][0]["content"].as_str().unwrap();
        let user = req["messages"][2]["content"].as_str().unwrap();
        let reply = solve_purely_from_request_prompt(system, user);
        chat_ok(model, &format!("stage-exact-{count}"), &reply)
    });
    let f_exact = DirectModelFixture::build(
        dev_exact.endpoint.clone(),
        DirectModelConfig {
            selectors,
            per_call_cap_micros: ROUTED_CAP,
            total_limit_micros: 10_000_000,
            ..Default::default()
        },
    )
    .await;
    bind_dev_stage_plan_for_fixture(&f_exact, "10", "0.1", "0.45").await;
    seed_dev_stage_usage(&f_exact, "prior-exact-spend", 50_000, Some(50_000)).await;
    let report = f_exact.runner().run(f_exact.request.clone()).await.unwrap();
    assert_eq!(dev_exact.count(), 4);
    assert_eq!(report.results.len(), 2);
    assert!(
        report
            .results
            .iter()
            .all(|r| r.candidate_score_micros == 1_000_000)
    );
}
