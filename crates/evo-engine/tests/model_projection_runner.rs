//! End-to-end and unit verification of `rsia.model_projection_control.v1` and
//! `ModelProjectionDevelopmentRunner` over loopback services (plan2:D-97,
//! plan2:D-123, plan2:H2-09, plan2:H2-14). Zero external requests or paid calls.

#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::evaluation::config_precedence_generator::{
    build_descriptive_catalog, generate_case, parse_case_selector,
};
use evo_core::evaluation::config_precedence_oracle::oracle_answer;
use evo_core::{Context, Error, Role, fingerprint, hash};
use evo_engine::development::model_projection::{
    MODEL_PROJECTION_CONTROL_SCHEMA, MODEL_PROJECTION_TARGET, ModelProjectionControlV1,
    ModelProjectionDevelopmentRunner, ModelProjectionTaskV1, grade_final_line_exact_v1,
    load_model_projection_control, model_projection_runner_digest,
    register_model_projection_control, validate_answer_file_v1, verify_model_projection_run,
};
use evo_engine::development::projection::{
    CONFIG_PROJECTION_CONTROL_SCHEMA, ConfigProjectionControlV1, ConfigProjectionTaskV1,
};
use evo_engine::development::{
    CONTROL_KIND, CandidateConsumption, DevelopmentControlV1, storage_id,
};
use evo_engine::development_evaluator::{
    SelectedEvaluator, evaluator_by_digest, evaluator_by_name, select_evaluator,
};
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementJobState, ManagementJobV2, ManagementResultV2,
    VersionedManagementJob,
};
use evo_engine::optimization::{
    DevRunner, DevelopmentRunRequest, ManagementOptimizationRuntime, RoutedOptimizationSettings,
    StageFact, StepTerminalClass,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_storage::ManagementPendingTerminalState;
use evo_storage::budget::UsageCharge;
use evo_storage::routing::ServiceRegistration;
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
