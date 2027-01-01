//! Integration tests for `rsia serve` routed optimization runtime assembly,
//! dynamic binding without restart, absent-control v2 admission refusal,
//! runtime `optimization_backend_unconfigured` cases, and stopped-root refusal
//! (plan2:D-97, plan2:H2-09, plan2:H2-11).
//! Loopback fixtures only; zero external network requests or paid calls.

#[path = "support/routed_world.rs"]
mod routed_world;
#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::evaluation::config_precedence_generator::{
    build_descriptive_catalog, generate_case, parse_case_selector,
};
use evo_core::evaluation::config_precedence_oracle::oracle_answer;
use evo_core::{Context, Role, fingerprint, hash};
use evo_engine::development::model_projection::{
    ModelProjectionControlV1, ModelProjectionTaskV1, register_model_projection_control,
};
use evo_engine::development::projection::{
    ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
};
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementJobState, ManagementJobV2, VersionedManagementJob,
};
use evo_engine::formal_authority::{
    HOST_SCHEMA_V2, PRINCIPALS_SCHEMA, RegisteredFormalHostV2, RegisteredPrincipal,
    RegisteredPrincipalSet, content_digest,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::routing::{ServiceRegistration, parse_routing_bind_request};
use evo_storage::{Store, sqlx};
use routed_world::{
    PaidWorld, ROUTED_CAP, ROUTED_SLOTS, RoutingTable, paid_world, register_identity_control,
};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DEV_PROPOSER: &str = "rsia-engine-worker";
const DEV_EXECUTOR: &str = "rsia-dev-executor";
const DEV_GRADER: &str = "rsia-dev-grader";
const FORMAL_EXECUTOR: &str = "rsia-engine-dev-executor";
const FORMAL_GRADER: &str = "rsia-engine-dev-grader";
const FORMAL_WORKER: &str = "formal-worker-actor";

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
    serde_json::to_string(&oracle_answer(&case).unwrap()).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn config_control(
    id: &str,
    scope: &str,
    root_id: &str,
    env: &str,
    proposer: &str,
    executor: &str,
    grader: &str,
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
        "n",
        scope,
        root_id,
        executor,
        grader,
        proposer,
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

#[allow(clippy::too_many_arguments)]
fn model_control(
    id: &str,
    scope: &str,
    root_id: &str,
    env: &str,
    proposer: &str,
    executor: &str,
    grader: &str,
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
        "n",
        scope,
        root_id,
        executor,
        grader,
        proposer,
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
                    "id": format!("chatcmpl-dev-{n}"),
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

fn replace_dev_slot(table: &mut RoutingTable, endpoint: String, model_name: &str) {
    let service_id = table
        .registrations
        .keys()
        .find(|k| k.ends_with("development-execution"))
        .cloned()
        .expect("development-execution slot");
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
            retired: false,
        },
    );
}

fn registration_with_build(
    table: &RoutingTable,
    namespace: &str,
    service_id: &str,
    build: &str,
) -> (String, String) {
    let stored: Value =
        serde_json::from_str(&table.registrations[service_id].registration_json).unwrap();
    let mut request = stored.as_object().unwrap().clone();
    for key in [
        "schema",
        "model_digest",
        "pricing_version",
        "transport_code_digest",
    ] {
        request.remove(key);
    }
    request.insert(
        "request_key".into(),
        json!(format!("reg-stale-{service_id}")),
    );
    let ServiceRegisterRequest::Register(description) =
        parse_service_register_request(&Value::Object(request)).unwrap()
    else {
        panic!("registration expected")
    };
    let record = registration_record(namespace, &description, build).unwrap();
    (record.registration_json, record.registration_digest)
}

async fn install_and_bind(
    store: &Store,
    admin: &Context,
    table: &RoutingTable,
    build: Option<&str>,
) {
    let mut session = store.session().await.unwrap();
    for (id, registration) in &table.registrations {
        let (body, digest) = match build {
            None => (
                registration.registration_json.clone(),
                registration.registration_digest.clone(),
            ),
            Some(build) => registration_with_build(table, admin.namespace(), id, build),
        };
        session
            .insert_service_registration(admin, id, &body, &digest, id, &hash(id.as_bytes()), 1)
            .await
            .unwrap();
    }
    let next = session
        .current_routing_binding(admin)
        .await
        .unwrap()
        .map_or(0, |binding| binding.binding_seq);
    let request = parse_routing_bind_request(&json!({
        "request_key": format!("bind-{next}"),
        "expected_current_binding_seq": next,
        "policy": serde_json::to_value(&table.policy).unwrap(),
    }))
    .unwrap();
    let bind_build = build.unwrap_or(&transport_code_digest()).to_owned();
    session
        .bind_routing_policy(admin, &request, &bind_build, 10)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn seed_formal_host(store: &Store, admin: &Context, worker_actor: &str) -> String {
    let ns = admin.namespace();
    let grader = Context::new(ns, "formal-grader-actor", Role::Evaluator).unwrap();
    let mut host_json = json!({
        "id": "",
        "schema_version": HOST_SCHEMA_V2,
        "namespace": ns,
        "host_id": "formal-fixture-host",
        "host_version": "1.0.0",
        "code_digest": "a".repeat(64),
        "grader_code_digest": "b".repeat(64),
        "host_uid": 20001,
        "grader_uid": 20002,
        "administrator_uid": 20003,
        "host_workspace": "/tmp/formal-host-ws",
        "grader_workspace": "/tmp/formal-grader-ws",
        "grader_credential_environment_key": "RSIA_FIXTURE_GRADER_KEY",
        "host_principal": hash(b"host-principal-id"),
        "grader_principal": hash(b"grader-principal-id"),
        "administrator_principal": hash(b"admin-principal-id"),
        "worker_principal": hash(b"worker-principal-id"),
        "credential_binding_digest": "0".repeat(64),
        "isolated_workspace_digest": hash(b"/tmp/formal-host-ws"),
        "grader_workspace_digest": hash(b"/tmp/formal-grader-ws"),
        "snapshot": {
            "schema_version": "rsia.system_snapshot.v3",
            "profile_id": "default",
            "host_id": "formal-fixture-host",
            "host_version": "1.0.0",
            "model_id": "disabled",
            "mandatory_context_digest": "c".repeat(64),
            "tools": [],
            "tool_source": evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
        },
        "capabilities": { "available": [], "granted": [] },
        "host_surface_digest": "d".repeat(64),
        "adapter_digest": "e".repeat(64),
        "authorized_by": admin.actor(),
    });
    let mut host: RegisteredFormalHostV2 = serde_json::from_value(host_json.take()).unwrap();
    let mut set = RegisteredPrincipalSet {
        id: String::new(),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: ns.into(),
        host_registration_id: String::new(),
        version: 1,
        host: RegisteredPrincipal {
            uid: host.host_uid,
            actor: "host-principal-actor".into(),
            principal: host.host_principal.clone(),
            credential_digest: hash(b"host-fixture-secret-32-bytes-min!!"),
        },
        grader: RegisteredPrincipal {
            uid: host.grader_uid,
            actor: grader.actor().into(),
            principal: host.grader_principal.clone(),
            credential_digest: hash(b"grader-fixture-secret-32-bytes-m!!"),
        },
        administrator: RegisteredPrincipal {
            uid: host.administrator_uid,
            actor: admin.actor().into(),
            principal: host.administrator_principal.clone(),
            credential_digest: hash(b"admin-fixture-secret-32-bytes-mi!!"),
        },
        worker: RegisteredPrincipal {
            uid: 20004,
            actor: worker_actor.into(),
            principal: host.worker_principal.clone(),
            credential_digest: hash(b"worker-fixture-secret-32-bytes-m!!"),
        },
    };
    host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
    host.id = host.recompute_id().unwrap();
    set.host_registration_id = host.id.clone();
    set.id = format!("formal-principals-{}", host.id);
    set.validate_complete_host(&host).unwrap();
    let obs = json!({
        "id": set.id,
        "schema_version": "rsia.formal_principal_set_observation.v1",
        "namespace": ns,
        "host_digest": fingerprint(&host).unwrap(),
        "principals": set,
        "grader_pid": 42,
        "grader_uid": host.grader_uid,
        "grader_executable_digest": host.grader_code_digest,
        "grader_workspace": host.grader_workspace,
    });
    let mut s = store.session().await.unwrap();
    s.put(admin, "artifact", &host.id, admin.actor(), &host)
        .await
        .unwrap();
    let host_op = format!(
        "formal.admin.content.v1.{}",
        fingerprint(&(ns, "artifact", host.id.as_str())).unwrap()
    );
    let host_ent = fingerprint(&(
        ns,
        "artifact",
        host.id.as_str(),
        content_digest(&host).unwrap(),
    ))
    .unwrap();
    s.audit(admin, &host_op, &host_ent).await.unwrap();
    s.put(admin, "artifact", &set.id, admin.actor(), &obs)
        .await
        .unwrap();
    let obs_fp = fingerprint(&(ns, "artifact", set.id.as_str())).unwrap();
    let obs_ent = fingerprint(&(
        ns,
        "artifact",
        set.id.as_str(),
        content_digest(&obs).unwrap(),
    ))
    .unwrap();
    s.audit(
        admin,
        &format!("formal.admin.content.v1.{obs_fp}"),
        &obs_ent,
    )
    .await
    .unwrap();
    s.audit(
        &grader,
        &format!("formal.evaluator.content.v1.{obs_fp}"),
        &obs_ent,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    host.id
}

async fn run_job(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    request: Value,
) -> ManagementJobV2 {
    let accepted = dispatcher
        .submit(admin, "optimization.step", request)
        .await
        .unwrap();
    let id = accepted.identity().id.to_owned();
    let start = Instant::now();
    loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(admin, &id).await.unwrap() else {
            panic!("expected v2 job");
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            return job;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn total_budget_rows_at(path: &std::path::Path) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    count
}

async fn admission_table_counts_at(path: &std::path::Path) -> (i64, i64, i64, i64) {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let jobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE kind = 'job'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let idempotency: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM idempotency")
        .fetch_one(&pool)
        .await
        .unwrap();
    let audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
        .fetch_one(&pool)
        .await
        .unwrap();
    let budget_calls: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    (jobs, idempotency, audit, budget_calls)
}

async fn formal_world(table: &RoutingTable) -> PaidWorld {
    let mut world = paid_world(
        &table.price_version(),
        ROUTED_CAP,
        &["run-failure", "run-success"],
    )
    .await;
    world._dir.take_turn();
    seed_formal_host(&world.store, &world.admin, FORMAL_WORKER).await;
    world
}

#[tokio::test]
async fn five_unconfigured_cases_block_with_zero_requests_and_zero_budget_rows() {
    let eval_ctx = Context::new("n", "evaluator-http-user", Role::Evaluator).unwrap();

    // Case 1: no routing binding at job creation -> Blocked/optimization_backend_unconfigured.
    {
        let table = RoutingTable::named("n", "svc1", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let mut world = formal_world(&table).await;
        let env = world.compiler.environment_digest.clone();
        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "ctl-case-1",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        world.request["development_control_id"] = json!("ctl-case-1");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone(), eval_ctx.clone()],
            false,
        )
        .unwrap();
        let job = run_job(&dispatcher, &world.admin, world.request.clone()).await;
        assert_eq!(job.state, ManagementJobState::Blocked, "{job:?}");
        assert_eq!(
            job.error_code.as_deref(),
            Some("optimization_backend_unconfigured")
        );
        assert_eq!(total_budget_rows_at(&world.path).await, 0);
        assert_eq!(table.services["reflection"].count(), 0);
    }

    // Case 2: reflection = none -> Blocked/optimization_backend_unconfigured.
    {
        let table = RoutingTable::named("n", "svc2", "scoring", &["merge"], 200, 1_500_000);
        let mut world = formal_world(&table).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let env = world.compiler.environment_digest.clone();
        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "ctl-case-2",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        world.request["development_control_id"] = json!("ctl-case-2");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone(), eval_ctx.clone()],
            false,
        )
        .unwrap();
        let job = run_job(&dispatcher, &world.admin, world.request.clone()).await;
        assert_eq!(job.state, ManagementJobState::Blocked, "{job:?}");
        assert_eq!(
            job.error_code.as_deref(),
            Some("optimization_backend_unconfigured")
        );
        assert_eq!(total_budget_rows_at(&world.path).await, 0);
        assert_eq!(table.services["merge"].count(), 0);
    }

    // Case 3: true dev instance (0 formal hosts across all namespaces),
    // dev_bootstrap_enabled = false, dev-actor control registered ->
    // Blocked/optimization_backend_unconfigured even with an HTTP Evaluator context.
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dev-no-eval.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let table = RoutingTable::named("n", "svc3", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "dev-root-3".into(),
                    billing_scope: "dev-scope-3".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: table.price_version(),
                    payment_subject: "dev-fixture".into(),
                    authorization_receipt_digest: hash(b"dev-receipt-3"),
                    per_call_cap_micros: ROUTED_CAP,
                    total_limit_micros: ROUTED_CAP * 20,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        install_and_bind(&store, &admin, &table, None).await;
        // Borrow a structurally valid optimization.step request template from a separate world.
        let template_world = paid_world(&table.price_version(), ROUTED_CAP, &["run-failure"]).await;
        let env = template_world.compiler.environment_digest.clone();
        register_config_projection_control(
            &admin,
            &store,
            config_control(
                "dev-ctl-3",
                "dev-scope-3",
                "dev-root-3",
                &env,
                DEV_PROPOSER,
                DEV_EXECUTOR,
                DEV_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        // Verify formal host count is strictly 0 across the entire instance.
        let mut s = store.session().await.unwrap();
        assert_eq!(
            s.count_formal_host_registrations_instance().await.unwrap(),
            0
        );
        s.commit().await.unwrap();

        let mut req = template_world.request.clone();
        req["development_control_id"] = json!("dev-ctl-3");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            store.clone(),
            vec![admin.clone(), eval_ctx.clone()],
            false,
        )
        .unwrap();
        // Before dev-profile/dev-root records and dev derivation vectors land,
        // every dev-instance v2 optimization.step submission fails closed at
        // admission with zero writes and zero spend regardless of
        // dev_bootstrap_enabled (an equivalent pre-admission refusal).
        let err = dispatcher
            .execute(&admin, "optimization.step", req.clone())
            .await
            .unwrap_err();
        let refusal = evo_engine::dispatch::command_refusal("optimization.step", err).unwrap();
        assert_eq!(refusal.status, 409);
        assert_eq!(refusal.code, "zero_skill_bundle_missing");
        assert_eq!(total_budget_rows_at(&path).await, 0);
        assert_eq!(table.services["reflection"].count(), 0);

        let mut req_enabled = req;
        req_enabled["request_key"] = json!("dev-bootstrap-enabled-check");
        let enabled_dispatcher =
            ManagementDispatcher::with_serve_optimization_runtime(store, vec![admin.clone()], true)
                .unwrap();
        let err_enabled = enabled_dispatcher
            .execute(&admin, "optimization.step", req_enabled)
            .await
            .unwrap_err();
        let refusal_enabled =
            evo_engine::dispatch::command_refusal("optimization.step", err_enabled).unwrap();
        assert_eq!(refusal_enabled.status, 409);
        assert_eq!(refusal_enabled.code, "zero_skill_bundle_missing");
        assert_eq!(total_budget_rows_at(&path).await, 0);
        assert_eq!(table.services["reflection"].count(), 0);

        // Live end-to-end reachability of `verify_serve_actor_policy_in_session`
        // (zero raw SQLite mutations): on a formal-host store, controls naming
        // built-in dev actors or an unregistered proposer pass v2 admission and
        // are blocked by the serve actor policy before any reservation or call.
        let formal_table =
            RoutingTable::named("n", "svc3b", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let formal = formal_world(&formal_table).await;
        install_and_bind(&formal.store, &formal.admin, &formal_table, None).await;
        let formal_env = formal.compiler.environment_digest.clone();
        register_config_projection_control(
            &formal.admin,
            &formal.store,
            config_control(
                "dev-actors-on-formal",
                "management-scope",
                "management-root",
                &formal_env,
                DEV_PROPOSER,
                DEV_EXECUTOR,
                DEV_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        register_config_projection_control(
            &formal.admin,
            &formal.store,
            config_control(
                "unregistered-proposer-on-formal",
                "management-scope",
                "management-root",
                &formal_env,
                "unregistered-proposer",
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        register_config_projection_control(
            &formal.admin,
            &formal.store,
            config_control(
                "wrong-executor-on-formal",
                "management-scope",
                "management-root",
                &formal_env,
                FORMAL_WORKER,
                DEV_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        register_config_projection_control(
            &formal.admin,
            &formal.store,
            config_control(
                "wrong-grader-on-formal",
                "management-scope",
                "management-root",
                &formal_env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                DEV_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        let formal_dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            formal.store.clone(),
            vec![formal.admin.clone(), eval_ctx.clone()],
            false,
        )
        .unwrap();
        for (req_key, ctl_id) in [
            ("case-3b-dev-actors-on-formal", "dev-actors-on-formal"),
            (
                "case-3c-unregistered-proposer",
                "unregistered-proposer-on-formal",
            ),
            ("case-3d-wrong-executor", "wrong-executor-on-formal"),
            ("case-3e-wrong-grader", "wrong-grader-on-formal"),
        ] {
            let mut actor_req = formal.request.clone();
            actor_req["request_key"] = json!(req_key);
            actor_req["development_control_id"] = json!(ctl_id);
            let job = run_job(&formal_dispatcher, &formal.admin, actor_req).await;
            assert_eq!(job.state, ManagementJobState::Blocked, "{ctl_id}: {job:?}");
            assert_eq!(
                job.error_code.as_deref(),
                Some("optimization_backend_unconfigured"),
                "{ctl_id}: {job:?}"
            );
            assert_eq!(total_budget_rows_at(&formal.path).await, 0);
            assert_eq!(formal_table.services["reflection"].count(), 0);
        }
    }

    // Case 4: development_control_id does not exist -> refused at v2 admission with
    // 409 step_inputs_mismatch {"field":"control_sources","reason":"not_found"} and
    // zero writes (0 jobs, 0 idempotency rows, 0 audit rows, 0 budget calls, 0 fixture calls);
    // registering the control afterward and resubmitting with the exact same request_key
    // is accepted as a new request and succeeds.
    // Note: in production, `select_evaluator -> Err(Error::NotFound)` inside
    // `resolve_serve_optimization_runtime` is unreachable without raw SQLite deletion
    // because v2 admission validates base control existence before writing any job,
    // new v1 submissions without an existing job fail with 400 invalid_input, and
    // stored control records are append-only (revocation redacts rather than deleting).
    // That runtime defense-in-depth arm is covered directly by unit tests in dispatch.rs.
    {
        let table = RoutingTable::named("n", "svc4", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let mut world = formal_world(&table).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let env = world.compiler.environment_digest.clone();
        world.request["request_key"] = json!("case-4-absent-ctl-same-key");
        world.request["development_control_id"] = json!("absent-control-id");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();

        let counts_before = admission_table_counts_at(&world.path).await;
        let err = dispatcher
            .execute(&world.admin, "optimization.step", world.request.clone())
            .await
            .expect_err("absent development_control_id must be refused at v2 admission");
        let refusal = evo_engine::dispatch::command_refusal("optimization.step", err).unwrap();
        assert_eq!(refusal.status, 409);
        assert_eq!(refusal.code, "step_inputs_mismatch");
        let details = refusal.details.expect("step_inputs_mismatch details");
        assert_eq!(details.get("field"), Some(&json!("control_sources")));
        assert_eq!(details.get("reason"), Some(&json!("not_found")));
        let counts_after = admission_table_counts_at(&world.path).await;
        assert_eq!(
            counts_after, counts_before,
            "absent control refusal must write 0 jobs, 0 idempotency, 0 audit, and 0 budget rows"
        );
        assert_eq!(counts_after.3, 0);
        assert_eq!(table.services["reflection"].count(), 0);

        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "absent-control-id",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        let job = run_job(&dispatcher, &world.admin, world.request.clone()).await;
        assert_eq!(job.state, ManagementJobState::Succeeded, "{job:?}");
        assert_eq!(job.request_key, "case-4-absent-ctl-same-key");
        assert!(table.services["reflection"].count() >= 1);
    }

    // Case 5: model-backed control with development_execution = none ->
    // Blocked/optimization_backend_unconfigured.
    {
        let table = RoutingTable::named("n", "svc5", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let mut world = formal_world(&table).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let env = world.compiler.environment_digest.clone();
        register_model_projection_control(
            &world.admin,
            &world.store,
            model_control(
                "model-ctl-5",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        world.request["development_control_id"] = json!("model-ctl-5");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();
        let job = run_job(&dispatcher, &world.admin, world.request.clone()).await;
        assert_eq!(job.state, ManagementJobState::Blocked, "{job:?}");
        assert_eq!(
            job.error_code.as_deref(),
            Some("optimization_backend_unconfigured")
        );
        assert_eq!(total_budget_rows_at(&world.path).await, 0);
        assert_eq!(table.services["reflection"].count(), 0);
    }
}

#[tokio::test]
async fn dynamic_binding_without_restart_and_stopped_root_refuses_zero_dispatch() {
    let table_a = RoutingTable::named(
        "n",
        "svca",
        "scoring",
        &["reflection", "merge", "consolidation"],
        200,
        1_500_000,
    );
    let mut world = formal_world(&table_a).await;
    let env = world.compiler.environment_digest.clone();
    register_config_projection_control(
        &world.admin,
        &world.store,
        config_control(
            "formal-ctl-a",
            "management-scope",
            "management-root",
            &env,
            FORMAL_WORKER,
            FORMAL_EXECUTOR,
            FORMAL_GRADER,
            vec![],
        ),
    )
    .await
    .unwrap();
    world.request["development_control_id"] = json!("formal-ctl-a");

    // One dispatcher instance across all transitions, zero restarts.
    let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        false,
    )
    .unwrap();

    // Step 1: before any binding -> Blocked/optimization_backend_unconfigured.
    let mut req1 = world.request.clone();
    req1["request_key"] = json!("serve-dyn-1");
    let job1 = run_job(&dispatcher, &world.admin, req1).await;
    assert_eq!(job1.state, ManagementJobState::Blocked, "{job1:?}");
    assert_eq!(
        job1.error_code.as_deref(),
        Some("optimization_backend_unconfigured")
    );
    assert_eq!(total_budget_rows_at(&world.path).await, 0);

    // Step 2: bind Policy A (ranking = none -> allow_rank_call = false) without restart -> succeeds.
    install_and_bind(&world.store, &world.admin, &table_a, None).await;
    let mut req2 = world.request.clone();
    req2["request_key"] = json!("serve-dyn-2");
    let job2 = run_job(&dispatcher, &world.admin, req2).await;
    assert_eq!(job2.state, ManagementJobState::Succeeded, "{job2:?}");
    assert_eq!(job2.step, "optimization_completed");
    assert_eq!(
        job2.routing_policy_digest.as_deref(),
        Some(table_a.policy.digest().unwrap().as_str())
    );
    assert!(table_a.services["reflection"].count() >= 1);
    let rows_after_a = total_budget_rows_at(&world.path).await;
    let refl_after_a = table_a.services["reflection"].count();

    // Step 3 (H2-09(6)): stop root budget -> RootStopped pre-dispatch, 0 new calls & 0 new rows.
    world
        .store
        .stop_root_budget(
            &world.admin,
            "management-scope",
            "operator_stop_h2_09_6",
            evo_core::now().unwrap(),
        )
        .await
        .unwrap();
    let mut req3 = world.request.clone();
    req3["request_key"] = json!("serve-dyn-stopped");
    let job3 = run_job(&dispatcher, &world.admin, req3).await;
    assert_eq!(job3.state, ManagementJobState::Blocked, "{job3:?}");
    assert_eq!(
        job3.error_code.as_deref(),
        Some("model_rejected_cancelled_before_dispatch")
    );
    assert_eq!(table_a.services["reflection"].count(), refl_after_a);
    assert_eq!(total_budget_rows_at(&world.path).await, rows_after_a);
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
        .await
        .unwrap();
    let observed_payloads: Vec<String> = sqlx::query_scalar(
        "SELECT body FROM objects WHERE kind = 'artifact' \
         AND json_extract(body, '$.kind') = 'dispatch_observed'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    assert!(
        observed_payloads.iter().any(|b| {
            let v: Value = serde_json::from_str(b).unwrap();
            v["payload"]["status"] == "rejected"
                && v["payload"]["kind"] == "cancelled_before_dispatch"
                && v["payload"]["dispatch"]["state"] == "not_dispatched"
        }),
        "expected not-dispatched cancelled_before_dispatch observation: {observed_payloads:?}"
    );

    // Step 4: authorize a fresh billing scope + bind Policy B with development_execution
    // without restarting dispatcher -> model_projection.v1 runs end-to-end on Policy B.
    let expected_json = expected_oracle_json();
    let dev_server = DevAnswerServer::spawn(format!("ANSWER: {expected_json}"));
    let mut table_b = RoutingTable::named(
        "n",
        "svcb",
        "scoring-b",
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
    replace_dev_slot(&mut table_b, dev_server.endpoint.clone(), "scoring-dev-b");
    world
        .store
        .authorize_root_budget(
            &world.admin,
            &RootBudgetAuthorization {
                root_budget_id: "management-root-b".into(),
                billing_scope: "management-scope-b".into(),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: table_b.price_version(),
                payment_subject: "test-subject-b".into(),
                authorization_receipt_digest: hash(b"receipt-b"),
                per_call_cap_micros: ROUTED_CAP,
                total_limit_micros: ROUTED_CAP * 100,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    install_and_bind(&world.store, &world.admin, &table_b, None).await;
    register_model_projection_control(
        &world.admin,
        &world.store,
        model_control(
            "model-ctl-b",
            "management-scope-b",
            "management-root-b",
            &env,
            FORMAL_WORKER,
            FORMAL_EXECUTOR,
            FORMAL_GRADER,
            vec![],
        ),
    )
    .await
    .unwrap();
    let mut req4 = world.request.clone();
    req4["request_key"] = json!("serve-dyn-4");
    req4["development_control_id"] = json!("model-ctl-b");
    let job4 = run_job(&dispatcher, &world.admin, req4).await;
    assert_eq!(job4.state, ManagementJobState::Succeeded, "{job4:?}");
    assert_eq!(
        job4.routing_policy_digest.as_deref(),
        Some(table_b.policy.digest().unwrap().as_str())
    );
    assert!(table_b.services["reflection"].count() >= 1);
    assert_eq!(dev_server.hits(), 2);
}

#[tokio::test]
async fn formal_instance_preserves_identity_only_actor_mismatch_retired_and_code_changed() {
    let table = RoutingTable::named("n", "svcf", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let world = formal_world(&table).await;
    install_and_bind(&world.store, &world.admin, &table, None).await;
    let env = world.compiler.environment_digest.clone();

    register_config_projection_control(
        &world.admin,
        &world.store,
        config_control(
            "dev-named-on-formal",
            "management-scope",
            "management-root",
            &env,
            DEV_PROPOSER,
            DEV_EXECUTOR,
            DEV_GRADER,
            vec![],
        ),
    )
    .await
    .unwrap();
    register_config_projection_control(
        &world.admin,
        &world.store,
        config_control(
            "formal-ctl",
            "management-scope",
            "management-root",
            &env,
            FORMAL_WORKER,
            FORMAL_EXECUTOR,
            FORMAL_GRADER,
            vec![],
        ),
    )
    .await
    .unwrap();

    let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        false,
    )
    .unwrap();

    // 1. Dev-named control on formal instance -> Blocked/optimization_backend_unconfigured.
    let mut r1 = world.request.clone();
    r1["request_key"] = json!("formal-1");
    r1["development_control_id"] = json!("dev-named-on-formal");
    let j1 = run_job(&dispatcher, &world.admin, r1).await;
    assert_eq!(j1.state, ManagementJobState::Blocked, "{j1:?}");
    assert_eq!(
        j1.error_code.as_deref(),
        Some("optimization_backend_unconfigured")
    );
    assert_eq!(total_budget_rows_at(&world.path).await, 0);

    // 2. Identity-only control -> Blocked/development_runner_identity_only.
    register_identity_control(
        &world.store,
        &world.admin,
        "management",
        "identity-only-ctl",
        &env,
    )
    .await;
    let mut r2 = world.request.clone();
    r2["request_key"] = json!("formal-2");
    r2["development_control_id"] = json!("identity-only-ctl");
    let j2 = run_job(&dispatcher, &world.admin, r2).await;
    assert_eq!(j2.state, ManagementJobState::Blocked, "{j2:?}");
    assert_eq!(
        j2.error_code.as_deref(),
        Some("development_runner_identity_only")
    );
    assert_eq!(total_budget_rows_at(&world.path).await, 0);

    // 3. Formal-named control -> Succeeded.
    let mut r3 = world.request.clone();
    r3["request_key"] = json!("formal-3");
    r3["development_control_id"] = json!("formal-ctl");
    let j3 = run_job(&dispatcher, &world.admin, r3).await;
    assert_eq!(j3.state, ManagementJobState::Succeeded, "{j3:?}");
    assert!(table.services["reflection"].count() >= 1);
    let refl_before = table.services["reflection"].count();
    let rows_before = total_budget_rows_at(&world.path).await;

    // 4. Retire reflection service -> Failed/routing_service_retired, 0 new calls.
    let refl_id = table
        .registrations
        .keys()
        .find(|k| k.ends_with("reflection"))
        .cloned()
        .unwrap();
    let mut s = world.store.session().await.unwrap();
    s.retire_service_registration(
        &world.admin,
        &refl_id,
        "retire-refl-formal",
        &hash(b"retire-refl-formal"),
        20,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    let mut r4 = world.request.clone();
    r4["request_key"] = json!("formal-4-retired");
    r4["development_control_id"] = json!("formal-ctl");
    let j4 = run_job(&dispatcher, &world.admin, r4).await;
    assert_eq!(j4.state, ManagementJobState::Failed, "{j4:?}");
    assert_eq!(j4.error_code.as_deref(), Some("routing_service_retired"));
    assert_eq!(table.services["reflection"].count(), refl_before);
    assert_eq!(total_budget_rows_at(&world.path).await, rows_before);

    // 5. Stale transport_code_digest -> Failed/routing_service_code_changed, 0 new calls.
    let stale_table = RoutingTable::named("n", "svcs", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let stale_build = "0".repeat(64);
    install_and_bind(&world.store, &world.admin, &stale_table, Some(&stale_build)).await;
    let mut r5 = world.request.clone();
    r5["request_key"] = json!("formal-5-code-changed");
    r5["development_control_id"] = json!("formal-ctl");
    let j5 = run_job(&dispatcher, &world.admin, r5).await;
    assert_eq!(j5.state, ManagementJobState::Failed, "{j5:?}");
    assert_eq!(
        j5.error_code.as_deref(),
        Some("routing_service_code_changed")
    );
    assert_eq!(stale_table.services["reflection"].count(), 0);
    assert_eq!(total_budget_rows_at(&world.path).await, rows_before);

    // 6. Restart recovery of a Running job bound to a stale-build policy transitions
    // cleanly to Failed/routing_service_code_changed with 0 new calls.
    let mut running = j5.clone();
    running.state = ManagementJobState::Running;
    running.step = "claimed".into();
    running.error_code = None;
    running.finished_at = None;
    running.lease_token = Some("old-lease-token".into());
    running.lease_until = evo_core::now().unwrap() + 60;
    running.generation = 1;
    let mut s = world.store.session().await.unwrap();
    s.put(
        &world.admin,
        "job",
        &running.id,
        world.admin.actor(),
        &running,
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
    let recovered = ManagementDispatcher::with_serve_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        false,
    )
    .unwrap();
    assert_eq!(recovered.recover_pending().await.unwrap(), 1);
    let start = Instant::now();
    let done = loop {
        let VersionedManagementJob::V2(job) =
            recovered.status(&world.admin, &running.id).await.unwrap()
        else {
            panic!("expected v2 job");
        };
        if !matches!(
            job.state,
            ManagementJobState::Queued | ManagementJobState::Running | ManagementJobState::Draining
        ) {
            break job;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "{job:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(done.state, ManagementJobState::Failed, "{done:?}");
    assert_eq!(
        done.error_code.as_deref(),
        Some("routing_service_code_changed")
    );
    assert_eq!(stale_table.services["reflection"].count(), 0);
}

#[tokio::test]
async fn formal_instance_refuses_unregistered_proposer_worker_with_zero_calls() {
    let table = RoutingTable::named("n", "svcp", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
    let world = formal_world(&table).await;
    install_and_bind(&world.store, &world.admin, &table, None).await;
    let env = world.compiler.environment_digest.clone();

    // Executor and grader match the formal built-ins, but proposer is NOT a
    // registered formal Worker actor -> must Block with 0 requests and 0 budget rows.
    register_config_projection_control(
        &world.admin,
        &world.store,
        config_control(
            "formal-unregistered-proposer",
            "management-scope",
            "management-root",
            &env,
            "unregistered-formal-proposer",
            FORMAL_EXECUTOR,
            FORMAL_GRADER,
            vec![],
        ),
    )
    .await
    .unwrap();
    register_config_projection_control(
        &world.admin,
        &world.store,
        config_control(
            "formal-registered-proposer",
            "management-scope",
            "management-root",
            &env,
            FORMAL_WORKER,
            FORMAL_EXECUTOR,
            FORMAL_GRADER,
            vec![],
        ),
    )
    .await
    .unwrap();

    let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
        world.store.clone(),
        vec![world.admin.clone()],
        false,
    )
    .unwrap();

    let mut req_bad = world.request.clone();
    req_bad["request_key"] = json!("formal-unregistered-proposer-req");
    req_bad["development_control_id"] = json!("formal-unregistered-proposer");
    let job_bad = run_job(&dispatcher, &world.admin, req_bad).await;
    assert_eq!(job_bad.state, ManagementJobState::Blocked, "{job_bad:?}");
    assert_eq!(
        job_bad.error_code.as_deref(),
        Some("optimization_backend_unconfigured")
    );
    assert_eq!(table.services["reflection"].count(), 0);
    assert_eq!(total_budget_rows_at(&world.path).await, 0);

    // Positive contrast: registered formal Worker actor proceeds and succeeds.
    let mut req_ok = world.request.clone();
    req_ok["request_key"] = json!("formal-registered-proposer-req");
    req_ok["development_control_id"] = json!("formal-registered-proposer");
    let job_ok = run_job(&dispatcher, &world.admin, req_ok).await;
    assert_eq!(job_ok.state, ManagementJobState::Succeeded, "{job_ok:?}");
    assert!(table.services["reflection"].count() >= 1);
}

async fn wait_job_terminal(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    id: &str,
) -> ManagementJobV2 {
    let start = Instant::now();
    loop {
        let VersionedManagementJob::V2(job) = dispatcher.status(admin, id).await.unwrap() else {
            panic!("expected v2 job");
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

async fn revoke_formal_principals(store: &Store, admin: &Context, host_id: &str) {
    let obs_id = format!("formal-principals-{host_id}");
    let mut s = store.session().await.unwrap();
    s.put(
        admin,
        "artifact",
        &obs_id,
        admin.actor(),
        &json!({
            "schema_version": "rsia.redacted.v1",
            "id": obs_id,
            "state": "source_revoked",
        }),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();
}

#[tokio::test]
async fn mid_job_formal_worker_revocation_blocks_next_paid_call_with_zero_requests() {
    // Part A: Pause Reflection call #1 via LoopbackService::hold_next(), revoke the formal
    // host principal observation mid-job, and release call #1 -> the next broker-dispatched
    // paid call (Reflection call #2) MUST be refused before reservation (0 new requests,
    // 0 new budget rows, Blocked/model_rejected_configuration_mismatch).
    {
        let table = RoutingTable::named("n", "svmr", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let mut world = paid_world(
            &table.price_version(),
            ROUTED_CAP,
            &["run-failure", "run-success"],
        )
        .await;
        world._dir.take_turn();
        let host_id = seed_formal_host(&world.store, &world.admin, FORMAL_WORKER).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let env = world.compiler.environment_digest.clone();
        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "mid-job-broker-ctl",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        let mut req = world.request.clone();
        req["request_key"] = json!("mid-job-revoke-before-second-broker-call");
        req["development_control_id"] = json!("mid-job-broker-ctl");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();

        let (arrived, release) = table.services["reflection"].hold_next();
        let accepted = dispatcher
            .submit(&world.admin, "optimization.step", req)
            .await
            .unwrap();
        let job_id = accepted.identity().id.to_owned();
        if tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(15)))
            .await
            .unwrap()
            .is_err()
        {
            let st = dispatcher.status(&world.admin, &job_id).await.unwrap();
            panic!("Part A timed out waiting for reflection #1: {st:?}");
        }
        revoke_formal_principals(&world.store, &world.admin, &host_id).await;
        release.send(()).unwrap();

        let job = wait_job_terminal(&dispatcher, &world.admin, &job_id).await;
        assert_eq!(
            table.services["reflection"].count(),
            1,
            "Only Reflection call #1 may be sent; call #2 must be refused with 0 requests"
        );
        assert_eq!(
            total_budget_rows_at(&world.path).await,
            1,
            "Only Reflection call #1's budget row may exist; call #2 must refuse before reservation"
        );
        assert_eq!(job.state, ManagementJobState::Blocked, "{job:?}");
        assert_eq!(
            job.error_code.as_deref(),
            Some("model_rejected_unauthorized"),
            "{job:?}"
        );
    }

    // Part B: With model="five", both Reflection calls produce 5 suggestions so Ranking runs
    // next. Pause Ranking via hold_next(), revoke the formal host principal observation
    // mid-job, and release Ranking -> ModelProjectionDevelopmentRunner MUST refuse
    // development_execution before reservation (0 dev requests, 0 new budget rows,
    // Failed/conflict).
    {
        let expected_json = expected_oracle_json();
        let dev_server = DevAnswerServer::spawn(format!("ANSWER: {expected_json}"));
        let mut table = RoutingTable::named(
            "n",
            "svmd",
            "five",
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
        replace_dev_slot(&mut table, dev_server.endpoint.clone(), "five-dev");
        let mut world = paid_world(
            &table.price_version(),
            ROUTED_CAP,
            &["run-failure", "run-success"],
        )
        .await;
        world._dir.take_turn();
        let host_id = seed_formal_host(&world.store, &world.admin, FORMAL_WORKER).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let env = world.compiler.environment_digest.clone();
        register_model_projection_control(
            &world.admin,
            &world.store,
            model_control(
                "mid-job-dev-ctl",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        let mut req = world.request.clone();
        req["request_key"] = json!("mid-job-revoke-before-dev");
        req["development_control_id"] = json!("mid-job-dev-ctl");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();

        let (arrived, release) = table.services["ranking"].hold_next();
        let accepted = dispatcher
            .submit(&world.admin, "optimization.step", req)
            .await
            .unwrap();
        let job_id = accepted.identity().id.to_owned();
        if tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(15)))
            .await
            .unwrap()
            .is_err()
        {
            let st = dispatcher.status(&world.admin, &job_id).await.unwrap();
            panic!("Part B timed out waiting for ranking: {st:?}");
        }
        revoke_formal_principals(&world.store, &world.admin, &host_id).await;
        release.send(()).unwrap();

        let job = wait_job_terminal(&dispatcher, &world.admin, &job_id).await;
        assert_eq!(
            table.services["reflection"].count(),
            2,
            "Both Reflection calls must complete before Ranking"
        );
        assert_eq!(
            table.services["ranking"].count(),
            1,
            "Ranking must complete before entering development_execution"
        );
        assert_eq!(
            dev_server.hits(),
            0,
            "ModelProjection development_execution must receive 0 requests after mid-job formal worker revocation"
        );
        assert_eq!(
            total_budget_rows_at(&world.path).await,
            3,
            "Only 2 Reflection + 1 Ranking budget rows may exist; development_execution must refuse before reservation"
        );
        assert_eq!(job.state, ManagementJobState::Blocked, "{job:?}");
        assert_eq!(
            job.error_code.as_deref(),
            Some("blocked_partial_commit"),
            "{job:?}"
        );
    }
}

#[tokio::test]
async fn missing_credential_unknown_price_and_unauthorized_non_loopback_refuse_zero_requests() {
    // 1. Missing API key env var -> Failed/forbidden, 0 requests, 0 budget rows.
    {
        let mut table = RoutingTable::named("n", "svmk", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let refl_id = table
            .registrations
            .keys()
            .find(|k| k.ends_with("reflection"))
            .cloned()
            .unwrap();
        let missing_env_key = "TEST_W428_DEFINITELY_UNSET_CREDENTIAL_KEY";
        assert!(std::env::var(missing_env_key).is_err());
        let ServiceRegisterRequest::Register(desc) = parse_service_register_request(&json!({
            "request_key": "register-missing-key-svc",
            "service_id": refl_id,
            "protocol": "chat_completions_nonstream_v1",
            "endpoint": "https://api.example.test/v1/chat/completions",
            "model": "scoring-reflection",
            "credential_kind": "console_api_key",
            "credential_environment_key": missing_env_key,
            "credential_principal": "fixture-account",
            "parent_billing_scope": "management-scope",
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
        let rec = registration_record("n", &desc, &transport_code_digest()).unwrap();
        table.registrations.insert(
            refl_id,
            ServiceRegistration {
                registration_json: rec.registration_json,
                registration_digest: rec.registration_digest,
                model_digest: rec.model_digest,
                retired: false,
            },
        );
        let world = formal_world(&table).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let env = world.compiler.environment_digest.clone();
        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "ctl-missing-key",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        let mut req = world.request.clone();
        req["request_key"] = json!("req-missing-key");
        req["development_control_id"] = json!("ctl-missing-key");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();
        let job = run_job(&dispatcher, &world.admin, req).await;
        assert_eq!(job.state, ManagementJobState::Failed, "{job:?}");
        assert_eq!(job.error_code.as_deref(), Some("forbidden"));
        assert_eq!(total_budget_rows_at(&world.path).await, 0);
        assert_eq!(table.services["reflection"].count(), 0);
    }

    // 2a. Unknown / malformed price in stored service row:
    //     - direct submit after corruption refuses with zero writes/requests/rows;
    //     - already-queued job whose stored row becomes malformed fails cleanly
    //       at runtime construction with Failed, 0 requests, 0 budget rows.
    {
        let table = RoutingTable::named("n", "svup", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let world = formal_world(&table).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let refl_id = table
            .registrations
            .keys()
            .find(|k| k.ends_with("reflection"))
            .cloned()
            .unwrap();
        let env = world.compiler.environment_digest.clone();
        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "ctl-unknown-price",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        let mut req_queued = world.request.clone();
        req_queued["request_key"] = json!("req-unknown-price-queued");
        req_queued["development_control_id"] = json!("ctl-unknown-price");
        let store_c = world.store.clone();
        let admin_c = world.admin.clone();
        let queued_id = tokio::task::spawn_blocking(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let job = rt.block_on(async {
                ManagementDispatcher::new(store_c, vec![admin_c.clone()])
                    .unwrap()
                    .submit(&admin_c, "optimization.step", req_queued)
                    .await
                    .unwrap()
            });
            drop(rt);
            job.identity().id.to_owned()
        })
        .await
        .unwrap();

        let mut bad_body: Value =
            serde_json::from_str(&table.registrations[&refl_id].registration_json).unwrap();
        bad_body["price"] = json!({});
        let bad_json = serde_json::to_string(&bad_body).unwrap();
        let bad_digest = hash(bad_json.as_bytes());
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
            .await
            .unwrap();
        sqlx::query(
            "UPDATE model_service_registrations \
             SET registration_json = ?, registration_digest = ? \
             WHERE namespace = 'n' AND service_id = ? AND revision = 1",
        )
        .bind(&bad_json)
        .bind(&bad_digest)
        .bind(&refl_id)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();
        let mut req_new = world.request.clone();
        req_new["request_key"] = json!("req-unknown-price-new");
        req_new["development_control_id"] = json!("ctl-unknown-price");
        assert!(
            dispatcher
                .submit(&world.admin, "optimization.step", req_new)
                .await
                .is_err(),
            "submitting with corrupt/unknown service price must fail closed"
        );
        dispatcher.recover_pending().await.unwrap();
        let start = Instant::now();
        let job = loop {
            let VersionedManagementJob::V2(job) =
                dispatcher.status(&world.admin, &queued_id).await.unwrap()
            else {
                panic!("expected v2 job");
            };
            if !matches!(
                job.state,
                ManagementJobState::Queued
                    | ManagementJobState::Running
                    | ManagementJobState::Draining
            ) {
                break job;
            }
            assert!(start.elapsed() < Duration::from_secs(30), "{job:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(job.state, ManagementJobState::Failed, "{job:?}");
        assert_eq!(total_budget_rows_at(&world.path).await, 0);
        assert_eq!(table.services["reflection"].count(), 0);
    }

    // 2b. Root budget authorized for an unknown/different pricing_version ->
    // pre-dispatch refusal (Blocked/model_rejected_unauthorized), 0 HTTP requests.
    {
        let table = RoutingTable::named("n", "svpm", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let mut world = paid_world(
            "unknown-pricing-version-v999",
            ROUTED_CAP,
            &["run-failure", "run-success"],
        )
        .await;
        world._dir.take_turn();
        seed_formal_host(&world.store, &world.admin, FORMAL_WORKER).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let env = world.compiler.environment_digest.clone();
        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "ctl-unknown-pricing-ver",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        let mut req = world.request.clone();
        req["request_key"] = json!("req-unknown-pricing-ver");
        req["development_control_id"] = json!("ctl-unknown-pricing-ver");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();
        let job = run_job(&dispatcher, &world.admin, req).await;
        assert_eq!(job.state, ManagementJobState::Blocked, "{job:?}");
        assert_eq!(
            job.error_code.as_deref(),
            Some("model_rejected_unauthorized")
        );
        assert_eq!(table.services["reflection"].count(), 0);
    }

    // 3. Unauthorized non-loopback endpoint (stored row pairs non-loopback URL with
    // local_loopback credential_kind):
    //    - direct submit fails closed;
    //    - already-queued job fails at runtime construction with Failed, 0 requests, 0 budget rows.
    {
        let table = RoutingTable::named("n", "svnl", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let world = formal_world(&table).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let refl_id = table
            .registrations
            .keys()
            .find(|k| k.ends_with("reflection"))
            .cloned()
            .unwrap();
        let env = world.compiler.environment_digest.clone();
        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "ctl-unauth-nonloopback",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        let mut req_queued = world.request.clone();
        req_queued["request_key"] = json!("req-unauth-nonloopback-queued");
        req_queued["development_control_id"] = json!("ctl-unauth-nonloopback");
        let store_c = world.store.clone();
        let admin_c = world.admin.clone();
        let queued_id = tokio::task::spawn_blocking(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let job = rt.block_on(async {
                ManagementDispatcher::new(store_c, vec![admin_c.clone()])
                    .unwrap()
                    .submit(&admin_c, "optimization.step", req_queued)
                    .await
                    .unwrap()
            });
            drop(rt);
            job.identity().id.to_owned()
        })
        .await
        .unwrap();

        let mut bad_body: Value =
            serde_json::from_str(&table.registrations[&refl_id].registration_json).unwrap();
        bad_body["endpoint"] = json!("https://api.example.test/v1/chat/completions");
        bad_body["credential_kind"] = json!("local_loopback");
        bad_body["credential_environment_key"] = Value::Null;
        let bad_json = serde_json::to_string(&bad_body).unwrap();
        let bad_digest = hash(bad_json.as_bytes());
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", world.path.display()))
            .await
            .unwrap();
        sqlx::query(
            "UPDATE model_service_registrations \
             SET registration_json = ?, registration_digest = ? \
             WHERE namespace = 'n' AND service_id = ? AND revision = 1",
        )
        .bind(&bad_json)
        .bind(&bad_digest)
        .bind(&refl_id)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();
        let mut req_new = world.request.clone();
        req_new["request_key"] = json!("req-unauth-nonloopback-new");
        req_new["development_control_id"] = json!("ctl-unauth-nonloopback");
        assert!(
            dispatcher
                .submit(&world.admin, "optimization.step", req_new)
                .await
                .is_err(),
            "submitting with unauthorized non-loopback row must fail closed"
        );
        dispatcher.recover_pending().await.unwrap();
        let start = Instant::now();
        let job = loop {
            let VersionedManagementJob::V2(job) =
                dispatcher.status(&world.admin, &queued_id).await.unwrap()
            else {
                panic!("expected v2 job");
            };
            if !matches!(
                job.state,
                ManagementJobState::Queued
                    | ManagementJobState::Running
                    | ManagementJobState::Draining
            ) {
                break job;
            }
            assert!(start.elapsed() < Duration::from_secs(30), "{job:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(job.state, ManagementJobState::Failed, "{job:?}");
        assert_eq!(total_budget_rows_at(&world.path).await, 0);
        assert_eq!(table.services["reflection"].count(), 0);
    }
}

#[tokio::test]
async fn revoking_only_formal_host_keeps_observation_intact_and_blocks_zero_requests() {
    async fn tombstone_only_formal_host(store: &Store, admin: &Context, host_id: &str) {
        let mut s = store.session().await.unwrap();
        s.put(
            admin,
            "tombstone",
            host_id,
            admin.actor(),
            &json!({
                "id": host_id,
                "schema_version": evo_storage::lifecycle::REVOKE_TOMBSTONE_SCHEMA,
                "source_kind": "artifact",
                "reason": "formal host registration revoked",
                "watermark_seq": 2,
                "watermark_digest": hash(b"formal-host-revoked"),
                "created_at": 2,
            }),
        )
        .await
        .unwrap();
        // Verify both the host artifact body and principal observation record stay intact.
        let obs_id = format!("formal-principals-{host_id}");
        assert!(
            s.get::<Value>(admin, "artifact", host_id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            s.get::<Value>(admin, "artifact", &obs_id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            s.get::<Value>(admin, "tombstone", &obs_id)
                .await
                .unwrap()
                .is_none()
        );
        s.commit().await.unwrap();
    }

    // Part A: Tombstone ONLY the formal host registration before job execution (leaving
    // the principal observation intact and unrevoked) -> Blocked with 0 requests, 0 budget rows.
    {
        let table = RoutingTable::named("n", "hostrev1", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let mut world = paid_world(
            &table.price_version(),
            ROUTED_CAP,
            &["run-failure", "run-success"],
        )
        .await;
        world._dir.take_turn();
        let host_id = seed_formal_host(&world.store, &world.admin, FORMAL_WORKER).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let env = world.compiler.environment_digest.clone();
        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "host-only-revoke-ctl-a",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        tombstone_only_formal_host(&world.store, &world.admin, &host_id).await;

        let mut req = world.request.clone();
        req["request_key"] = json!("host-only-revoke-before-start");
        req["development_control_id"] = json!("host-only-revoke-ctl-a");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();
        let job = run_job(&dispatcher, &world.admin, req).await;
        assert_eq!(job.state, ManagementJobState::Blocked, "{job:?}");
        assert_eq!(
            job.error_code.as_deref(),
            Some("optimization_backend_unconfigured")
        );
        assert_eq!(table.services["reflection"].count(), 0);
        assert_eq!(total_budget_rows_at(&world.path).await, 0);
    }

    // Part B: Mid-job revocation of ONLY the formal host registration (while observation
    // remains untouched) blocks the next paid call with 0 additional requests and 0 new rows.
    {
        let table = RoutingTable::named("n", "hostrev2", "scoring", &ROUTED_SLOTS, 200, 1_500_000);
        let mut world = paid_world(
            &table.price_version(),
            ROUTED_CAP,
            &["run-failure", "run-success"],
        )
        .await;
        world._dir.take_turn();
        let host_id = seed_formal_host(&world.store, &world.admin, FORMAL_WORKER).await;
        install_and_bind(&world.store, &world.admin, &table, None).await;
        let env = world.compiler.environment_digest.clone();
        register_config_projection_control(
            &world.admin,
            &world.store,
            config_control(
                "host-only-revoke-ctl-b",
                "management-scope",
                "management-root",
                &env,
                FORMAL_WORKER,
                FORMAL_EXECUTOR,
                FORMAL_GRADER,
                vec![],
            ),
        )
        .await
        .unwrap();
        let mut req = world.request.clone();
        req["request_key"] = json!("host-only-revoke-mid-job");
        req["development_control_id"] = json!("host-only-revoke-ctl-b");
        let dispatcher = ManagementDispatcher::with_serve_optimization_runtime(
            world.store.clone(),
            vec![world.admin.clone()],
            false,
        )
        .unwrap();

        let (arrived, release) = table.services["reflection"].hold_next();
        let accepted = dispatcher
            .submit(&world.admin, "optimization.step", req)
            .await
            .unwrap();
        let job_id = accepted.identity().id.to_owned();
        if tokio::task::spawn_blocking(move || arrived.recv_timeout(Duration::from_secs(15)))
            .await
            .unwrap()
            .is_err()
        {
            let st = dispatcher.status(&world.admin, &job_id).await.unwrap();
            panic!("host-only mid-job test timed out waiting for reflection #1: {st:?}");
        }
        tombstone_only_formal_host(&world.store, &world.admin, &host_id).await;
        release.send(()).unwrap();

        let job = wait_job_terminal(&dispatcher, &world.admin, &job_id).await;
        assert_eq!(table.services["reflection"].count(), 1);
        assert_eq!(total_budget_rows_at(&world.path).await, 1);
        assert_eq!(job.state, ManagementJobState::Blocked, "{job:?}");
        assert_eq!(
            job.error_code.as_deref(),
            Some("model_rejected_unauthorized")
        );
    }
}
