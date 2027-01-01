//! End-to-end HTTP cold-start internal smoke test over native `POST /v1/host/trace`,
//! all four cold-start Dispatch producers, `service.register`, `service.routing.bind`,
//! `ManagementDispatcher::with_serve_optimization_runtime`, `optimization.step` v2,
//! atomic `TerminalCandidate` staging, `view.candidates.pending`, pre-report `Approve`
//! refusal, reservation source registration equality/immutability/digest invariance,
//! `OUTPUT_CONTRACT_V1` wire projection invariance, and non-improving
//! `keep_incumbent_not_improved` zero-row enforcement
//! (plan2:D-97, plan2:D-122, plan2:D-123, plan2:H2-09, plan2:H2-11, plan2:H2-13,
//! plan2:H2-14).
//!
//! Covers the native `POST /v1/host/trace` internal smoke chain only; full
//! cold-start development capture and v3/V4 release closure remain deferred.
//! Loopback model fixture only (`127.0.0.1`); zero external network requests or paid calls.
//! Must be run as a non-root user (formal host UID isolation checks reject UID 0).

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode},
};
use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ImproverPatch, Profile, ReviewedHostSourceEnvelopeV1, SkillPatch, SkillSnapshot,
    SurfaceCoverage, SystemSnapshot,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::model_protocol::{
    ModelProtocolId, RoutedChatProjectionInput, project_routed_chat_v1,
};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::routing::{
    RoutingPolicy, RoutingStage, SamplingProfile, ServicePrice, price_set_version,
};
use evo_core::{Context, Role, Strategy, fingerprint, hash};
use evo_engine::candidate_id::{derive_candidate_id, is_step_candidate_id_shape};
use evo_engine::compiler::compile_current_in_session;
use evo_engine::compiler_derivation::OPTIMIZATION_STEP_V2_SCHEMA;
use evo_engine::dispatch::ManagementDispatcher;
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority};
use evo_engine::formal_authority::{
    CompilerInputRequest, EmptyRootAuthorization, FormalRegistry, FrozenCompilerProfile,
    HOST_SCHEMA, HOST_SCHEMA_V2, PRINCIPALS_SCHEMA, PROFILE_SCHEMA, PROVIDER_SCHEMA, ROOT_SCHEMA,
    RegisteredExternalProvider, RegisteredFormalHost, RegisteredFormalHostV2, RegisteredPrincipal,
    RegisteredPrincipalSet, content_digest, empty_root_strategy,
};
use evo_engine::model::{CURRENT_BOUND_MODEL_SCHEMA, CurrentBoundModelRequest};
use evo_engine::optimization::{OUTPUT_CONTRACT_V1, StageFact, StageFactKind};
use evo_engine::release_store::{CurrentReleaseCandidateRecord, ReleaseStore};
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_engine::step_control::{
    ControlReadMode, StepControlOwner, StepOwnerKind, load_required_step_control_in_session,
    step_control_id,
};
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router, typed_route_tool_source};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetCallRef, BudgetCallReservation, BudgetPreDispatchRefusal, RootBudgetAuthorization,
};
use evo_storage::projection::candidate_edit_manifest_digest;
use evo_storage::sqlx;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower::ServiceExt;

const NS: &str = "smoke-ns";
const PROFILE_ID: &str = "smoke-profile";
const ADMIN_ACTOR: &str = "smoke-admin";
const AGENT_ACTOR: &str = "smoke-agent";
const HOST_ACTOR: &str = "smoke-host";
const OBSERVER_ACTOR: &str = "smoke-observer";
const FORMAL_WORKER_ACTOR: &str = "smoke-formal-worker";
const FORMAL_EXECUTOR_ACTOR: &str = "rsia-engine-dev-executor";
const FORMAL_GRADER_ACTOR: &str = "rsia-engine-dev-grader";

const ADMIN_TOKEN: &str = "smoke-admin-token-0123456789abcdef";
const AGENT_TOKEN: &str = "smoke-agent-token-0123456789abcdef";
const HOST_TOKEN: &str = "smoke-host-token-0123456789abcdef0";
const OBSERVER_TOKEN: &str = "smoke-observer-token-0123456789abc";

const BILLING_SCOPE: &str = "smoke-scope";
const ROOT_BUDGET_ID: &str = "smoke-root";
const SERVICE_ID: &str = "smoke-loopback-svc";
const ROUTED_STAGES: [&str; 4] = ["reflection", "merge", "ranking", "consolidation"];

struct CapturedRequest {
    raw_body: Vec<u8>,
}

struct LoopbackSmokeModelServer {
    endpoint: String,
    improving: Arc<AtomicBool>,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    _handle: std::thread::JoinHandle<()>,
}

impl LoopbackSmokeModelServer {
    fn start(model: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let improving = Arc::new(AtomicBool::new(true));
        let improving_ref = Arc::clone(&improving);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_ref = Arc::clone(&captured);
        let model_name = model.to_owned();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_len = 0usize;
                let mut header_end = None;
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_len
                    {
                        break;
                    }
                }
                let Some(end) = header_end else { continue };
                let raw_body = buf[end..end + content_len].to_vec();
                captured_ref.lock().unwrap().push(CapturedRequest {
                    raw_body: raw_body.clone(),
                });
                let body: Value = serde_json::from_slice(&raw_body).unwrap_or(Value::Null);
                let user_content = body["messages"][1]["content"].as_str().unwrap();
                let batch: Value = serde_json::from_str(user_content).unwrap();
                let source = batch["source_closure"][0].clone();
                let improve = improving_ref.load(Ordering::SeqCst);
                let content_json = match batch["id"].as_str().unwrap() {
                    "reflection-success" => {
                        let content_text = if improve {
                            "config_precedence.v1: highest_layer_first"
                        } else {
                            "config_precedence.v1: lowest_layer_first"
                        };
                        json!([
                            {
                                "id": "set-precedence",
                                "hypothesis": "define precedence rule from zero-skill baseline",
                                "batch_ids": [batch["id"]],
                                "support": [source],
                                "counterexamples": [],
                                "dependencies": [source],
                                "edit": {
                                    "field": "content",
                                    "operation": {
                                        "op": "insert",
                                        "at": "end",
                                        "text": content_text
                                    }
                                }
                            },
                            {
                                "id": "set-applicability",
                                "hypothesis": "scope rule to configuration precedence tasks",
                                "batch_ids": [batch["id"]],
                                "support": [source],
                                "counterexamples": [source],
                                "dependencies": [source],
                                "edit": {
                                    "field": "applicability",
                                    "operation": {
                                        "op": "insert",
                                        "at": "end",
                                        "text": if improve { "config precedence tasks [smoke]" } else { "config precedence tasks [flat]" }
                                    }
                                }
                            },
                            {
                                "id": "set-counterexample",
                                "hypothesis": "state explicit boundary counterexample",
                                "batch_ids": [batch["id"]],
                                "support": [source],
                                "counterexamples": [source],
                                "dependencies": [source],
                                "edit": {
                                    "field": "counterexample",
                                    "operation": {
                                        "op": "insert",
                                        "at": "end",
                                        "text": "non-config tasks"
                                    }
                                }
                            }
                        ])
                        .to_string()
                    }
                    other => panic!("unexpected reflection batch id: {other}"),
                };
                let resp_body = serde_json::to_vec(&json!({
                    "id": format!("smoke-resp-{}", hash(content_json.as_bytes())),
                    "model": model_name,
                    "choices": [{
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": content_json
                        }
                    }],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 48}
                }))
                .unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_body);
                let _ = stream.flush();
            }
        });
        Self {
            endpoint,
            improving,
            captured,
            _handle: handle,
        }
    }

    fn set_improving(&self, improving: bool) {
        self.improving.store(improving, Ordering::SeqCst);
    }

    fn captured_bodies(&self) -> Vec<Vec<u8>> {
        self.captured
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.raw_body.clone())
            .collect()
    }
}

fn management_job_id(namespace: &str, actor: &str, operation: &str, request_key: &str) -> String {
    let mut preimage = Vec::new();
    for (index, part) in [namespace, actor, operation, request_key]
        .iter()
        .enumerate()
    {
        if index > 0 {
            preimage.push(0);
        }
        preimage.extend_from_slice(part.as_bytes());
    }
    format!("management-job-{}", &hash(&preimage)[..24])
}

fn management_episode_id(namespace: &str, actor: &str, job_id: &str) -> String {
    let identity = fingerprint(&(namespace, actor, job_id)).unwrap();
    format!("management-episode-{identity}")
}

fn budget_ref_id(namespace: &str, billing_scope: &str, call_id: &str) -> String {
    let digest =
        fingerprint(&("rsia.budget_call_ref.v1", namespace, billing_scope, call_id)).unwrap();
    format!("budget-ref-{}", &digest[..32])
}

async fn send_http(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let payload = body
        .map(|value| serde_json::to_string(&value).unwrap())
        .unwrap_or_default();
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(payload))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        1,
    )));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn poll_job_http(app: &axum::Router, token: &str, job_id: &str) -> Value {
    let uri = format!("/v1/manage/jobs/{job_id}");
    let start = Instant::now();
    loop {
        let (status, body) = send_http(app, Method::GET, &uri, token, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if matches!(
            body["state"].as_str(),
            Some("succeeded" | "failed" | "blocked" | "cancelled")
        ) {
            return body;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "job {job_id} did not settle within 120s: {body}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn routing_policy_json() -> Value {
    let mut stages = serde_json::Map::new();
    for stage in RoutingStage::ALL {
        let name = stage.as_str();
        let entry = if ROUTED_STAGES.contains(&name) {
            json!({"mode": "service", "service_id": SERVICE_ID})
        } else {
            json!({"mode": "none"})
        };
        stages.insert(name.into(), entry);
    }
    json!({
        "schema": "rsia.model_routing_policy.v1",
        "namespace": NS,
        "sampling_profile": "temperature_zero_v1",
        "stages": stages,
    })
}

async fn seed_formal_v2_host_and_principals(store: &Store, admin: &Context, worker_actor: &str) {
    let grader = Context::new(NS, "smoke-formal-grader", Role::Evaluator).unwrap();
    let mut host_json = json!({
        "id": "",
        "schema_version": HOST_SCHEMA_V2,
        "namespace": NS,
        "host_id": "formal-smoke-host",
        "host_version": "1.0.0",
        "code_digest": "a".repeat(64),
        "grader_code_digest": "b".repeat(64),
        "host_uid": 20001,
        "grader_uid": 20002,
        "administrator_uid": 20003,
        "host_workspace": "/unavailable/smoke-host",
        "grader_workspace": "/unavailable/smoke-grader",
        "grader_credential_environment_key": "RSIA_SMOKE_UNAVAILABLE_GRADER_KEY",
        "host_principal": hash(b"smoke-host-principal"),
        "grader_principal": hash(b"smoke-grader-principal"),
        "administrator_principal": hash(b"smoke-admin-principal"),
        "worker_principal": hash(b"smoke-worker-principal"),
        "credential_binding_digest": "0".repeat(64),
        "isolated_workspace_digest": hash(b"/unavailable/smoke-host"),
        "grader_workspace_digest": hash(b"/unavailable/smoke-grader"),
        "snapshot": {
            "schema_version": "rsia.system_snapshot.v3",
            "profile_id": PROFILE_ID,
            "host_id": "formal-smoke-host",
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
        namespace: NS.into(),
        host_registration_id: String::new(),
        version: 1,
        host: RegisteredPrincipal {
            uid: host.host_uid,
            actor: HOST_ACTOR.into(),
            principal: host.host_principal.clone(),
            credential_digest: hash(b"smoke-host-secret-32-bytes-min!!"),
        },
        grader: RegisteredPrincipal {
            uid: host.grader_uid,
            actor: grader.actor().into(),
            principal: host.grader_principal.clone(),
            credential_digest: hash(b"smoke-grader-secret-32-bytes-m!!"),
        },
        administrator: RegisteredPrincipal {
            uid: host.administrator_uid,
            actor: admin.actor().into(),
            principal: host.administrator_principal.clone(),
            credential_digest: hash(b"smoke-admin-secret-32-bytes-mi!!"),
        },
        worker: RegisteredPrincipal {
            uid: 20004,
            actor: worker_actor.into(),
            principal: host.worker_principal.clone(),
            credential_digest: hash(b"smoke-worker-secret-32-bytes-m!!"),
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
        "namespace": NS,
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
        fingerprint(&(NS, "artifact", host.id.as_str())).unwrap()
    );
    let host_ent = fingerprint(&(
        NS,
        "artifact",
        host.id.as_str(),
        content_digest(&host).unwrap(),
    ))
    .unwrap();
    s.audit(admin, &host_op, &host_ent).await.unwrap();
    s.put(admin, "artifact", &set.id, admin.actor(), &obs)
        .await
        .unwrap();
    let obs_fp = fingerprint(&(NS, "artifact", set.id.as_str())).unwrap();
    let obs_ent = fingerprint(&(
        NS,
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
}

async fn seed_formal_empty_root(
    store: &Store,
    admin: &Context,
    environment_digest: &str,
) -> (EmptyRootAuthorization, FrozenCompilerProfile, Profile) {
    let caps = HostCapabilities {
        available: BTreeSet::new(),
        granted: BTreeSet::new(),
    };
    let baseline = SkillSnapshot {
        content: "baseline".into(),
        applicability: "always".into(),
        counterexample: "none".into(),
        required_capabilities: vec![],
        dependencies: vec![],
    };
    let baseline_strategy = Strategy::default();
    let scope = fingerprint(&(
        NS,
        PROFILE_ID,
        &baseline,
        &baseline_strategy,
        &caps,
        environment_digest,
    ))
    .unwrap();
    let snapshot = SystemSnapshot {
        schema_version: "rsia.system_snapshot.v1".into(),
        profile_id: PROFILE_ID.into(),
        host_id: format!("smoke-host-{}", &scope[..16]),
        host_version: "1.0.0".into(),
        model_id: "disabled".into(),
        tools: vec![],
        mandatory_context_digest: hash(b"smoke-mandatory-context"),
    };
    let host = RegisteredFormalHost {
        id: format!("fixture-host-registration-{scope}"),
        schema_version: HOST_SCHEMA.into(),
        namespace: NS.into(),
        host_id: snapshot.host_id.clone(),
        host_version: snapshot.host_version.clone(),
        code_digest: hash(b"smoke-program-code"),
        grader_code_digest: hash(b"smoke-grader-code"),
        host_uid: 10001,
        grader_uid: 10002,
        administrator_uid: 10003,
        host_workspace: "/unavailable/smoke-host".into(),
        grader_workspace: "/unavailable/smoke-grader".into(),
        grader_credential_environment_key: "RSIA_SMOKE_UNAVAILABLE_GRADER_KEY".into(),
        host_principal: hash(b"smoke-v1-host-principal"),
        grader_principal: hash(b"smoke-v1-grader-principal"),
        administrator_principal: hash(b"smoke-v1-admin-principal"),
        worker_principal: hash(b"smoke-v1-worker-principal"),
        credential_binding_digest: hash(b"smoke-config-only"),
        isolated_workspace_digest: hash(b"smoke-host-workspace"),
        grader_workspace_digest: hash(b"smoke-grader-workspace"),
        snapshot,
        capabilities: caps.clone(),
        host_surface_digest: hash(b"smoke-surface"),
        adapter_digest: hash(b"smoke-adapter"),
        authorized_by: admin.actor().into(),
    };
    let provider = RegisteredExternalProvider {
        id: format!("fixture-provider-{scope}"),
        schema_version: PROVIDER_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: host.id.clone(),
        endpoint: "https://fixture.invalid/v1/chat/completions".into(),
        provider_model: "fixture-model".into(),
        model_digest: hash(b"fixture-model"),
        transport_code_digest: host.code_digest.clone(),
        credential_environment_key: "RSIA_SMOKE_UNAVAILABLE_PROVIDER_KEY".into(),
        credential_principal: host.host_principal.clone(),
        currency: "USD".into(),
        pricing_version: "smoke-formal-pricing".into(),
        input_micros_per_million_tokens: 1,
        output_micros_per_million_tokens: 1,
        max_output_tokens: 256,
        authorized_by: admin.actor().into(),
    };
    let frozen = FrozenCompilerProfile {
        id: format!("fixture-profile-{scope}"),
        schema_version: PROFILE_SCHEMA.into(),
        namespace: NS.into(),
        profile_id: PROFILE_ID.into(),
        version: 1,
        host_registration_id: host.id.clone(),
        provider_registration_id: provider.id.clone(),
        resource_instrumentation_id: None,
        system_snapshot: host.snapshot.clone(),
        capabilities: caps.clone(),
        environment_digest: environment_digest.into(),
        baseline_skill: baseline,
        baseline_strategy,
        dependencies: vec![],
        purpose: Purpose::Development,
        application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
        authorized_by: admin.actor().into(),
    };
    let root = EmptyRootAuthorization {
        id: format!("fixture-root-{scope}"),
        schema_version: ROOT_SCHEMA.into(),
        namespace: NS.into(),
        profile_registration_id: frozen.id.clone(),
        profile_digest: fingerprint(&frozen).unwrap(),
        host_registration_id: host.id.clone(),
        skill: SkillSnapshot::empty(),
        strategy: empty_root_strategy(),
        authorized_by: admin.actor().into(),
    };
    let profile = Profile {
        id: PROFILE_ID.into(),
        evolution_enabled: true,
        parent_digest: root.digest().unwrap(),
        baseline_digest: frozen.baseline_digest().unwrap(),
    };

    FormalRegistry::register_host(admin, store, host)
        .await
        .unwrap();
    FormalRegistry::register_provider(admin, store, provider)
        .await
        .unwrap();
    FormalRegistry::freeze_profile(admin, store, frozen.clone())
        .await
        .unwrap();
    FormalRegistry::authorize_empty_root(admin, store, root.clone())
        .await
        .unwrap();

    // Persist the zero-skill baseline bundle credential for this empty root.
    let mut s = store.session().await.unwrap();
    let compiler = CompilerInputRequest {
        profile: profile.clone(),
        search_parent: root.skill.clone(),
        baseline: frozen.baseline_skill.clone(),
        search_parent_strategy: root.strategy.clone(),
        expected_parent_strategy_digest: None,
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: caps,
        environment_digest: environment_digest.into(),
        purpose: Purpose::Development,
        revoke_watermark: 0,
    };
    compile_current_in_session(
        &mut s,
        admin,
        &compiler,
        &SkillPatch::default(),
        &ImproverPatch::default(),
    )
    .await
    .unwrap();
    s.commit().await.unwrap();

    (root, frozen, profile)
}

async fn count_releases(path: &Path) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE kind = 'release'")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    count
}

async fn count_runs(path: &Path) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE kind = 'run'")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    count
}

async fn count_formal_reports(path: &Path) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects WHERE kind = 'artifact' AND id LIKE 'formal_evaluation_v2%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    count
}

async fn list_budget_calls_for_group(path: &Path, group_id: &str) -> Vec<(String, String, String)> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT call_id, stage, actual_input_digest
         FROM root_budget_calls
         WHERE namespace = ?1 AND dispatch_group_id = ?2
         ORDER BY call_id",
    )
    .bind(NS)
    .bind(group_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    rows
}

#[tokio::test]
async fn phase1_native_trace_cold_start_smoke_chain_over_http() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("cold-start-smoke.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new(NS, ADMIN_ACTOR, Role::Admin).unwrap();
    let host_ctx = Context::new(NS, HOST_ACTOR, Role::Host).unwrap();
    let worker_ctx = Context::new(NS, FORMAL_WORKER_ACTOR, Role::Worker).unwrap();
    let environment_digest = hash(b"smoke-environment-v1");

    // Bootstrap formal empty-root + formal serve V2 host & principal identities.
    let (root, frozen, profile) = seed_formal_empty_root(&store, &admin, &environment_digest).await;
    seed_formal_v2_host_and_principals(&store, &admin, FORMAL_WORKER_ACTOR).await;

    // Start local 127.0.0.1 loopback model server (zero external network / paid calls).
    let model_server = LoopbackSmokeModelServer::start("smoke-loopback-model");

    // Compute exact routing price_set_version and authorize root budget for the loopback policy.
    let policy_json = routing_policy_json();
    let parsed_policy = RoutingPolicy::parse(&policy_json, NS).unwrap();
    let mut prices = BTreeMap::new();
    prices.insert(
        SERVICE_ID.to_owned(),
        ServicePrice {
            input_micros_per_mtok: 1_000_000,
            output_micros_per_mtok: 2_000_000,
        },
    );
    let pricing_version = price_set_version(&parsed_policy, &prices).unwrap();
    let per_call_cap = 200_000;
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: ROOT_BUDGET_ID.into(),
                billing_scope: BILLING_SCOPE.into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: pricing_version.clone(),
                payment_subject: "smoke-local-fixture".into(),
                authorization_receipt_digest: hash(b"smoke-budget-receipt"),
                per_call_cap_micros: per_call_cap,
                total_limit_micros: 50 * per_call_cap,
                created_at: 1,
            },
        )
        .await
        .unwrap();

    // Build production HTTP router backed by `ManagementDispatcher::with_serve_optimization_runtime`.
    let auth = AuthRegistry::from_plaintext(vec![
        (
            ADMIN_TOKEN.into(),
            AuthIdentity::new(NS, ADMIN_ACTOR, Role::Admin).unwrap(),
        ),
        (
            AGENT_TOKEN.into(),
            AuthIdentity::new(NS, AGENT_ACTOR, Role::Agent).unwrap(),
        ),
        (
            HOST_TOKEN.into(),
            AuthIdentity::new(NS, HOST_ACTOR, Role::Host).unwrap(),
        ),
        (
            OBSERVER_TOKEN.into(),
            AuthIdentity::observer(NS, OBSERVER_ACTOR).unwrap(),
        ),
    ])
    .unwrap();
    let prepare = HostPrepareConfig {
        profile_id: PROFILE_ID.into(),
        system_snapshot: SystemSnapshot {
            schema_version: "rsia.system_snapshot.v2".into(),
            profile_id: PROFILE_ID.into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            mandatory_context_digest: hash(b"smoke-mandatory"),
            tools: vec![],
        },
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    };
    let management = ManagementDispatcher::with_serve_optimization_runtime(
        store.clone(),
        auth.management_contexts().unwrap(),
        false,
    )
    .unwrap();
    let state = HttpState {
        service: HostService::new(store.clone(), host_ctx).unwrap(),
        prepare_config: CompleteHostPrepareConfig::from_producer(
            &prepare,
            typed_route_tool_source().unwrap(),
        )
        .unwrap(),
        management,
        auth,
    };
    let app = router(state);

    // -------------------------------------------------------------------------
    // Step 0: Register the reviewed host surface over HTTP (host_surface.register).
    // -------------------------------------------------------------------------
    let host_source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": "reference-host",
            "host_version": "1.0.0",
            "declarations": [{
                "name": "model",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "value", "value": "disabled"}
            }]
        })
        .to_string(),
    };
    let host_reg = HostSurfaceRegistrationV2 {
        adapter_version: "1.0.0".into(),
        retired: vec![],
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "ToolOnly protocol fixture has no native model slot".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
    };
    let (status, hs_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/host_surface.register",
        ADMIN_TOKEN,
        Some(json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": "smoke-host-surface-1",
            "surface_id": "reference-surface",
            "source": host_source,
            "registration": host_reg,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hs_resp}");
    let hs_done = poll_job_http(&app, ADMIN_TOKEN, hs_resp["id"].as_str().unwrap()).await;
    assert_eq!(hs_done["state"], "succeeded", "{hs_done}");

    // -------------------------------------------------------------------------
    // Step 1: Cold-start prepare returns zero-skill baseline limitation.
    // -------------------------------------------------------------------------
    let (status, prep_body) = send_http(
        &app,
        Method::POST,
        "/v1/tools/prepare",
        AGENT_TOKEN,
        Some(json!({
            "request_key": "smoke-prepare-1",
            "goal": "resolve configuration precedence",
            "capabilities": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{prep_body}");
    assert_eq!(prep_body["skills"], json!([]));
    let limitations = prep_body["limitations"].as_array().unwrap();
    assert!(
        limitations
            .iter()
            .any(|v| v.as_str() == Some("no_active_release_zero_skill_baseline")),
        "expected no_active_release_zero_skill_baseline limitation, got {prep_body}"
    );

    // -------------------------------------------------------------------------
    // Step 2: Wrong-role callers are refused by POST /v1/host/trace with zero writes,
    // then Host records two real execution traces over native POST /v1/host/trace.
    // -------------------------------------------------------------------------
    let wrong_role_bytes = b"native http unauthorized trace payload".to_vec();
    let wrong_role_authority = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: "run-smoke-wrong-role".into(),
            body: wrong_role_bytes.clone(),
            parent_family: "family-smoke-wrong-role".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: "run-smoke-wrong-role".into(),
            parent_family: "family-smoke-wrong-role".into(),
            source_digest: hash(&wrong_role_bytes),
            purpose: Purpose::Development,
            outcome: TraceOutcome::TaskFailure,
            diagnosis: None,
            excerpt: String::from_utf8(wrong_role_bytes.clone()).unwrap(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: wrong_role_bytes.len(),
    };
    for (role_label, token) in [
        ("agent", AGENT_TOKEN),
        ("admin", ADMIN_TOKEN),
        ("observer", OBSERVER_TOKEN),
    ] {
        let (status, resp) = send_http(
            &app,
            Method::POST,
            "/v1/host/trace",
            token,
            Some(serde_json::to_value(&wrong_role_authority).unwrap()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "wrong-role {role_label} call to POST /v1/host/trace must be 403 Forbidden: {resp}"
        );
        assert_eq!(
            resp,
            json!({"error": {"code": "forbidden"}}),
            "wrong-role {role_label} call must return forbidden error code"
        );
    }
    assert_eq!(
        count_runs(&db_path).await,
        0,
        "wrong-role POST /v1/host/trace calls must persist zero run records"
    );

    for (run_id, family, outcome) in [
        (
            "run-smoke-failure",
            "family-smoke-a",
            TraceOutcome::TaskFailure,
        ),
        ("run-smoke-success", "family-smoke-b", TraceOutcome::Success),
    ] {
        let trace_bytes = format!("native http execution trace {run_id}").into_bytes();
        let authority = StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: run_id.into(),
                body: trace_bytes.clone(),
                parent_family: family.into(),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace: OptimizationTrace {
                run_id: run_id.into(),
                parent_family: family.into(),
                source_digest: hash(&trace_bytes),
                purpose: Purpose::Development,
                outcome,
                diagnosis: None,
                excerpt: String::from_utf8(trace_bytes.clone()).unwrap(),
                seed: 1,
            },
            excerpt_start: 0,
            excerpt_end: trace_bytes.len(),
        };
        let (status, trace_resp) = send_http(
            &app,
            Method::POST,
            "/v1/host/trace",
            HOST_TOKEN,
            Some(serde_json::to_value(&authority).unwrap()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "trace {run_id}: {trace_resp}");
    }

    // -------------------------------------------------------------------------
    // Step 3: Admin registers loopback service, binds routing policy, and invokes
    // all four cold-start Dispatch producer endpoints over HTTP.
    // -------------------------------------------------------------------------
    let (status, svc_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/service.register",
        ADMIN_TOKEN,
        Some(json!({
            "request_key": "smoke-svc-reg-1",
            "service_id": SERVICE_ID,
            "protocol": "chat_completions_nonstream_v1",
            "endpoint": model_server.endpoint,
            "model": "smoke-loopback-model",
            "credential_kind": "local_loopback",
            "credential_environment_key": null,
            "credential_principal": "smoke-loopback-account",
            "max_output_tokens": 64,
            "timeout_ms": 5_000,
            "price": {
                "currency": "USD",
                "input_micros_per_mtok": 1_000_000,
                "output_micros_per_mtok": 2_000_000
            },
            "sampling_support": ["temperature_zero_v1"],
            "declared_default_effort": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{svc_resp}");
    let svc_job_id = svc_resp["id"].as_str().unwrap();
    let svc_done = poll_job_http(&app, ADMIN_TOKEN, svc_job_id).await;
    assert_eq!(svc_done["state"], "succeeded", "{svc_done}");

    let (status, bind_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/service.routing.bind",
        ADMIN_TOKEN,
        Some(json!({
            "request_key": "smoke-bind-1",
            "expected_current_binding_seq": 0,
            "policy": policy_json
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bind_resp}");

    let control_id = "smoke-base-control";
    let (status, ctl_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/development.control.register",
        ADMIN_TOKEN,
        Some(json!({
            "schema_version": "rsia.management.development_control_register.v1",
            "request_key": "smoke-ctl-reg-1",
            "control": {
                "evaluator": "config_precedence.v1",
                "id": control_id,
                "billing_scope": BILLING_SCOPE,
                "root_budget_id": ROOT_BUDGET_ID,
                "executor_actor": FORMAL_EXECUTOR_ACTOR,
                "grader_actor": FORMAL_GRADER_ACTOR,
                "proposer_actor": FORMAL_WORKER_ACTOR,
                "manifest_id": "smoke-manifest-v1",
                "task_selectors": [{
                    "template": "F",
                    "layer_count": 2,
                    "key_type": "B",
                    "placement": "E",
                    "seed": 1
                }],
                "environment_digest": frozen.environment_digest,
                "rules_digest": hash(b"smoke-rules"),
                "tools_digest": hash(b"smoke-tools")
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctl_resp}");
    let ctl_done = poll_job_http(&app, ADMIN_TOKEN, ctl_resp["id"].as_str().unwrap()).await;
    assert_eq!(ctl_done["state"], "succeeded", "{ctl_done}");

    let (status, tpl_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/development.edit_template.register",
        ADMIN_TOKEN,
        Some(json!({
            "request_key": "smoke-tpl-bind-1",
            "bind": {
                "profile_id": PROFILE_ID,
                "skill_id": "skill-smoke",
                "skill_version": "v1",
                "parent": {
                    "kind": "empty_root",
                    "id": root.id
                }
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tpl_resp}");
    let edit_template_ref = tpl_resp["edit_template_ref"].as_str().unwrap().to_owned();

    let (status, patch_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/development.improver_patch.register",
        ADMIN_TOKEN,
        Some(json!({
            "request_key": "smoke-patch-1",
            "patch": {}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{patch_resp}");
    let improver_patch_ref = patch_resp["improver_patch_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    let selection = SourceSelection {
        roots: vec![],
        run_ids: vec!["run-smoke-failure".into(), "run-smoke-success".into()],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    let (status, grant_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/optimization.source_selection.grant",
        ADMIN_TOKEN,
        Some(json!({
            "request_key": "smoke-grant-1",
            "selection": selection
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant_resp}");
    let source_selection_ref = grant_resp["source_selection_ref"]
        .as_str()
        .unwrap()
        .to_owned();

    // -------------------------------------------------------------------------
    // Step 4: Admin submits optimization.step v2 (no compiler field), waits for
    // TerminalCandidate, verifies score > zero-skill baseline (0), inspects
    // view.candidates.pending as Observer, and asserts all smoke refusals.
    // -------------------------------------------------------------------------
    let improving_key = "smoke-step-improving-1";
    let (status, step_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/optimization.step",
        ADMIN_TOKEN,
        Some(json!({
            "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
            "request_key": improving_key,
            "profile_id": PROFILE_ID,
            "parent": {
                "kind": "empty_root",
                "id": root.id
            },
            "source_selection_ref": source_selection_ref,
            "edit_template_ref": edit_template_ref,
            "improver_patch_ref": improver_patch_ref,
            "development_control_id": control_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{step_resp}");
    let job_id = step_resp["id"].as_str().unwrap().to_owned();
    assert_eq!(
        job_id,
        management_job_id(NS, ADMIN_ACTOR, "optimization.step", improving_key)
    );

    let step_done = poll_job_http(&app, ADMIN_TOKEN, &job_id).await;
    assert_eq!(step_done["state"], "succeeded", "{step_done}");
    let captured_bodies = model_server.captured_bodies();
    assert!(
        !captured_bodies.is_empty(),
        "loopback model server must receive the reflection batch"
    );
    let wire_json: Value = serde_json::from_slice(&captured_bodies[0])
        .expect("captured loopback wire request must be valid JSON");
    let wire_messages = wire_json["messages"]
        .as_array()
        .expect("wire request must contain messages array");
    assert_eq!(
        wire_messages.len(),
        5,
        "reflection wire request must carry the 5-message OUTPUT_CONTRACT_V1 layout: {wire_json}"
    );
    assert_eq!(
        wire_messages[4]["role"], "system",
        "trailing output contract message must have system role: {wire_json}"
    );
    assert_eq!(
        wire_messages[4]["content"].as_str(),
        Some(OUTPUT_CONTRACT_V1),
        "trailing system message must equal frozen OUTPUT_CONTRACT_V1"
    );
    let combined_wire = captured_bodies
        .iter()
        .map(|b| String::from_utf8_lossy(b))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        combined_wire.contains("native http execution trace run-smoke-success"),
        "wire request must carry the native /v1/host/trace excerpt"
    );

    let episode_id = management_episode_id(NS, ADMIN_ACTOR, &job_id);
    let (bundle_digest, expected_candidate_id, staged, step_control) = {
        let mut s = store.session().await.unwrap();
        let artifacts: Vec<Value> = s.list(&admin, "artifact").await.unwrap();
        let terminal = artifacts
            .iter()
            .filter_map(|v| serde_json::from_value::<StageFact>(v.clone()).ok())
            .find(|f| f.kind == StageFactKind::TerminalCandidate && f.episode_id == episode_id)
            .expect("TerminalCandidate StageFact must be stored");
        assert_eq!(
            terminal.payload["selection"]["decision"], "accept_candidate",
            "{}",
            terminal.payload
        );
        let parent_score = terminal.payload["selection"]["parent_total_micros"]
            .as_u64()
            .unwrap();
        let candidate_score = terminal.payload["selection"]["candidate_total_micros"]
            .as_u64()
            .unwrap();
        assert_eq!(
            parent_score, 0,
            "zero-skill parent baseline must score 0 micros"
        );
        assert!(
            candidate_score > parent_score,
            "candidate development score ({candidate_score}) must strictly exceed zero-skill baseline ({parent_score})"
        );
        let bundle_digest = terminal.payload["bundle"]["digest"]
            .as_str()
            .unwrap()
            .to_owned();
        let expected_candidate_id =
            derive_candidate_id(NS, &episode_id, 0, &bundle_digest).unwrap();
        assert!(is_step_candidate_id_shape(&expected_candidate_id));
        let staged: CurrentReleaseCandidateRecord = s
            .need(&admin, "artifact", &expected_candidate_id)
            .await
            .unwrap();
        let step_ctl_id = step_control_id(
            NS,
            control_id,
            &StepControlOwner {
                kind: StepOwnerKind::Job,
                id: job_id.clone(),
            },
        )
        .unwrap();
        let step_control = load_required_step_control_in_session(
            &mut s,
            &admin,
            &step_ctl_id,
            ControlReadMode::RequireLiveSources,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
        (bundle_digest, expected_candidate_id, staged, step_control)
    };
    assert_eq!(
        step_control.source_ids,
        vec!["run-smoke-failure", "run-smoke-success"]
    );
    assert_eq!(staged.parent_digest, profile.parent_digest);
    assert_eq!(staged.proposer_actor, FORMAL_WORKER_ACTOR);

    // Observer inspects view.candidates.pending over HTTP: bundle_digest &
    // edit_manifest_digest non-null; report_id & report_digest strictly null.
    let (status, pending_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/view.candidates.pending",
        OBSERVER_TOKEN,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pending_resp}");
    let items = pending_resp["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{pending_resp}");
    let item = &items[0];
    assert_eq!(item["candidate_id"], expected_candidate_id);
    assert_eq!(item["parent_digest"], profile.parent_digest);
    assert_eq!(item["profile_id"], PROFILE_ID);
    assert_eq!(item["proposer_actor"], FORMAL_WORKER_ACTOR);
    assert_eq!(item["bundle_digest"], bundle_digest);
    let expected_manifest_digest = candidate_edit_manifest_digest(
        &staged.bundle.schema_version,
        &staged.bundle.parent_digest,
        &staged.bundle.origins,
        &staged.bundle.skill,
        &staged.bundle.improver,
        None,
    )
    .unwrap();
    assert_eq!(item["edit_manifest_digest"], expected_manifest_digest);
    assert!(
        item["report_id"].is_null(),
        "report_id must be null before formal evaluation: {item}"
    );
    assert!(
        item["report_digest"].is_null(),
        "report_digest must be null before formal evaluation: {item}"
    );

    let (status, list_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/view.candidates.list",
        OBSERVER_TOKEN,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list_resp}");
    let list_items = list_resp["items"].as_array().unwrap();
    assert_eq!(list_items.len(), 1, "{list_resp}");
    assert_eq!(list_items[0]["candidate_id"], expected_candidate_id);
    assert_eq!(list_items[0]["state"], "pending");

    // Refusal #1: Approving the real pending candidate before any formal evaluation
    // report exists must fail specifically with NotFound on the missing report (not a
    // generic error), after loading the real staged candidate.
    assert_eq!(
        count_formal_reports(&db_path).await,
        0,
        "cold-start smoke must have zero formal evaluation reports before Approve refusal"
    );
    let proposer_admin = Context::new(NS, FORMAL_WORKER_ACTOR, Role::Admin).unwrap();
    let missing_candidate_err = ReleaseStore::approve_verified(
        &proposer_admin,
        &store,
        "nonexistent-candidate",
        "missing-report",
    )
    .await;
    assert!(
        matches!(missing_candidate_err, Err(evo_core::Error::NotFound)),
        "expected Err(Error::NotFound) for nonexistent candidate control check, got {missing_candidate_err:?}"
    );
    let self_approve_err = ReleaseStore::approve_verified(
        &proposer_admin,
        &store,
        &expected_candidate_id,
        "missing-report",
    )
    .await;
    assert!(
        matches!(self_approve_err, Err(evo_core::Error::Forbidden)),
        "expected Err(Error::Forbidden) for self-approval on real candidate {expected_candidate_id}, got {self_approve_err:?}"
    );
    let missing_report_err =
        ReleaseStore::approve_verified(&admin, &store, &expected_candidate_id, "missing-report")
            .await;
    assert!(
        matches!(missing_report_err, Err(evo_core::Error::NotFound)),
        "expected Err(Error::NotFound) when approving real candidate {expected_candidate_id} before formal report exists, got {missing_report_err:?}"
    );
    assert_eq!(
        count_releases(&db_path).await,
        0,
        "refused Approve must write zero release records"
    );

    // Refusal #2: every paid budget call registered exact step_control.source_ids,
    // preserves persisted ModelRequest input/cache digests and projected wire bytes,
    // and refuses rewriting the same budget-ref with altered sources while leaving
    // the original budget-ref byte-identical.
    let calls = list_budget_calls_for_group(&db_path, &episode_id).await;
    assert!(
        !calls.is_empty(),
        "expected >= 1 paid call for improving optimization step, got {calls:?}"
    );
    let mut projected_wires = Vec::new();
    for (call_id, _stage, actual_input_digest) in &calls {
        let ref_id = budget_ref_id(NS, BILLING_SCOPE, call_id);
        let mut s = store.session().await.unwrap();
        let stored_ref: BudgetCallRef = s.need(&admin, "artifact", &ref_id).await.unwrap();
        let raw_before: Value = s.need(&admin, "artifact", &ref_id).await.unwrap();
        s.commit().await.unwrap();

        assert_eq!(
            stored_ref.source_ids, step_control.source_ids,
            "budget call {call_id} must register exact step_control.source_ids"
        );
        assert!(
            !actual_input_digest.is_empty() && actual_input_digest.len() == 64,
            "actual_input_digest must be 64-hex digest"
        );

        let call_row = store
            .budget_call(&worker_ctx, BILLING_SCOPE, call_id)
            .await
            .unwrap()
            .unwrap();
        if let Some(req_artifact) = &call_row.request_artifact
            && req_artifact.schema_version == CURRENT_BOUND_MODEL_SCHEMA
        {
            assert_eq!(
                req_artifact.digest,
                hash(req_artifact.body.as_bytes()),
                "request artifact digest must match stored body bytes for call {call_id}"
            );
            let bound: CurrentBoundModelRequest = serde_json::from_str(&req_artifact.body).expect(
                "persisted model request artifact must deserialize as CurrentBoundModelRequest",
            );
            bound.validate().expect(
                "persisted CurrentBoundModelRequest must satisfy input_digest and cache_key_digest invariants",
            );
            let model_req = &bound.request;
            assert_eq!(
                call_row.actual_input_digest, model_req.cache_key_digest,
                "budget call actual_input_digest must equal ModelRequest.cache_key_digest"
            );
            assert_eq!(
                actual_input_digest, &model_req.cache_key_digest,
                "SQL row actual_input_digest must match ModelRequest.cache_key_digest"
            );
            let projected = project_routed_chat_v1(
                model_req,
                &RoutedChatProjectionInput {
                    model_digest: model_req.model_digest.clone(),
                    provider_model: "smoke-loopback-model".into(),
                    max_output_tokens: 64,
                    protocol_id: ModelProtocolId::ChatCompletionsNonstreamV1,
                    sampling_profile: SamplingProfile::TemperatureZeroV1,
                },
            )
            .expect("persisted ModelRequest must project deterministically to routed chat wire");
            projected_wires.push(projected.wire_utf8().to_vec());
        }
        let rewrite_req = BudgetCallReservation {
            billing_scope: BILLING_SCOPE.into(),
            call_id: call_id.clone(),
            dispatch_group_id: episode_id.clone(),
            stage: call_row.stage,
            actual_input_digest: call_row.actual_input_digest.clone(),
            request_artifact: call_row.request_artifact.clone(),
            max_cost_micros: call_row.reserved_micros,
            lease_token: call_row.lease_token.clone(),
            lease_until: call_row.lease_until,
            now: 10,
        };
        let mut s = store.session().await.unwrap();
        let refusal = s
            .reserve_budget_call_with_sources_typed(
                &worker_ctx,
                &rewrite_req,
                &["run-smoke-success".into()],
            )
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refusal,
            BudgetPreDispatchRefusal::SourceClosureChanged,
            "rewriting same budget-ref with altered sources must be refused"
        );
        let raw_after: Value = s.need(&admin, "artifact", &ref_id).await.unwrap();
        s.commit().await.unwrap();
        assert_eq!(
            raw_before, raw_after,
            "original budget-ref must remain unchanged after refused rewrite"
        );
    }
    assert!(
        !projected_wires.is_empty(),
        "expected >= 1 persisted {CURRENT_BOUND_MODEL_SCHEMA} call for improving step"
    );
    assert_eq!(
        projected_wires.len(),
        captured_bodies.len(),
        "persisted routed model calls must match captured loopback wire request count"
    );
    for expected_wire in &projected_wires {
        assert!(
            captured_bodies
                .iter()
                .any(|actual| actual.as_slice() == expected_wire.as_slice()),
            "projected ModelRequest wire bytes must exactly match the loopback HTTP request body"
        );
    }

    // Refusal #3: Non-improving candidate terminates keep_incumbent_not_improved
    // and adds zero new candidates to view.candidates.pending.
    model_server.set_improving(false);
    let (status, flat_resp) = send_http(
        &app,
        Method::POST,
        "/v1/manage/optimization.step",
        ADMIN_TOKEN,
        Some(json!({
            "schema_version": OPTIMIZATION_STEP_V2_SCHEMA,
            "request_key": "smoke-step-non-improving-1",
            "profile_id": PROFILE_ID,
            "parent": {
                "kind": "empty_root",
                "id": root.id
            },
            "source_selection_ref": source_selection_ref,
            "edit_template_ref": edit_template_ref,
            "improver_patch_ref": improver_patch_ref,
            "development_control_id": control_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{flat_resp}");
    let flat_done = poll_job_http(&app, ADMIN_TOKEN, flat_resp["id"].as_str().unwrap()).await;
    assert_eq!(flat_done["state"], "blocked", "{flat_done}");
    assert_eq!(flat_done["error_code"], "keep_incumbent_not_improved");

    let (status, pending_after) = send_http(
        &app,
        Method::POST,
        "/v1/manage/view.candidates.pending",
        OBSERVER_TOKEN,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pending_after}");
    assert_eq!(
        pending_after["items"].as_array().unwrap().len(),
        1,
        "non-improving step must add zero rows to view.candidates.pending"
    );

    store.close().await;
}
