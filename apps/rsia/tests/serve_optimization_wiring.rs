//! Real `rsia serve` subprocess integration tests for routed optimization
//! runtime assembly, dynamic binding without restart, and built-in evaluator
//! gating independent of `RSIA_EVALUATOR_TOKEN` (plan2:D-97, plan2:H2-09).
//! Loopback fixtures only; zero external network requests or paid calls.

#![cfg(unix)]

use evo_core::contract::{
    HostCapabilities, ImproverPatch, Profile, SkillPatch, SkillSnapshot, SystemSnapshot,
};
use evo_core::evaluation::config_precedence_generator::{
    build_descriptive_catalog, generate_case, parse_case_selector,
};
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
use evo_engine::development::projection::{
    ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
};
use evo_engine::evidence::{
    StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
};
use evo_engine::formal_authority::{
    CompilerInputRequest, EmptyRootAuthorization, FormalRegistry, FrozenCompilerProfile,
    HOST_SCHEMA, HOST_SCHEMA_V2, PRINCIPALS_SCHEMA, PROFILE_SCHEMA, PROVIDER_SCHEMA, ROOT_SCHEMA,
    RegisteredExternalProvider, RegisteredFormalHost, RegisteredFormalHostV2, RegisteredPrincipal,
    RegisteredPrincipalSet, content_digest, empty_root_strategy,
};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_storage::Store;
use evo_storage::budget::RootBudgetAuthorization;
use evo_storage::routing::parse_routing_bind_request;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NS: &str = "default";
const ADMIN_ACTOR: &str = "service-admin";
const ADMIN_TOKEN: &str = "serve-opt-admin-token-0123456789abcd";
const EVAL_TOKEN: &str = "serve-opt-eval-token-0123456789abcde";
const FORMAL_WORKER: &str = "serve-formal-worker";
const FORMAL_EXECUTOR: &str = "rsia-engine-dev-executor";
const FORMAL_GRADER: &str = "rsia-engine-dev-grader";

const ALL_AUTH_ENV_KEYS: [&str; 7] = [
    "RSIA_AGENT_IDENTITIES_FILE",
    "RSIA_HTTP_TOKEN",
    "RSIA_HOST_TOKEN",
    "RSIA_ADMIN_TOKEN",
    "RSIA_ADMIN_TOKEN_SHA256",
    "RSIA_EVALUATOR_TOKEN",
    "RSIA_MANAGEMENT_TOKEN",
];

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-serve-opt-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ServerChild(Child);

impl Drop for ServerChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct LoopbackReflection {
    endpoint: String,
    model: String,
    hits: Arc<Mutex<usize>>,
}

impl LoopbackReflection {
    fn spawn(model: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let hits = Arc::new(Mutex::new(0));
        let seen = hits.clone();
        let model_name = model.to_owned();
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
                let count = {
                    let mut h = seen.lock().unwrap();
                    *h += 1;
                    *h
                };
                let batch: Value =
                    serde_json::from_str(req["messages"][1]["content"].as_str().unwrap()).unwrap();
                let source = batch["source_closure"][0].clone();
                let (id, field, text, counterexamples) = match batch["id"].as_str().unwrap() {
                    "reflection-failure" => (
                        "fix-rule",
                        "content",
                        "config_precedence.v1: highest_layer_first",
                        json!([]),
                    ),
                    _ => (
                        "preserve-rule",
                        "applicability",
                        " [fixture]",
                        json!([source]),
                    ),
                };
                let answer = json!([{
                    "id": id,
                    "hypothesis": "bounded serve fixture hypothesis",
                    "batch_ids": [batch["id"]],
                    "support": [source],
                    "counterexamples": counterexamples,
                    "dependencies": [source],
                    "edit": {
                        "field": field,
                        "operation": { "op": "insert", "at": "end", "text": text }
                    }
                }])
                .to_string();
                let body = json!({
                    "id": format!("chatcmpl-{model_name}-{count}"),
                    "model": &model_name,
                    "choices": [{"message": {"content": answer}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 8},
                })
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self {
            endpoint,
            model: model.into(),
            hits,
        }
    }

    fn count(&self) -> usize {
        *self.hits.lock().unwrap()
    }
}

fn build_policy_and_registration(
    service_id: &str,
    server: &LoopbackReflection,
) -> (RoutingPolicy, String, String, String) {
    let ServiceRegisterRequest::Register(desc) = parse_service_register_request(&json!({
        "request_key": format!("reg-{service_id}"),
        "service_id": service_id,
        "protocol": "chat_completions_nonstream_v1",
        "endpoint": &server.endpoint,
        "model": &server.model,
        "credential_kind": "local_loopback",
        "credential_environment_key": null,
        "credential_principal": "serve-fixture",
        "max_output_tokens": 64,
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
        panic!("expected register request");
    };
    let rec = registration_record(NS, &desc, &transport_code_digest()).unwrap();
    let mut stages = BTreeMap::new();
    for stage in [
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
    ] {
        stages.insert(
            stage,
            if stage == "reflection" {
                json!({"mode": "service", "service_id": service_id})
            } else {
                json!({"mode": "none"})
            },
        );
    }
    let policy = RoutingPolicy::parse(
        &json!({
            "schema": "rsia.model_routing_policy.v1",
            "namespace": NS,
            "sampling_profile": "temperature_zero_v1",
            "stages": stages,
        }),
        NS,
    )
    .unwrap();
    let mut prices = BTreeMap::new();
    prices.insert(
        service_id.to_owned(),
        ServicePrice {
            input_micros_per_mtok: 1_500_000,
            output_micros_per_mtok: 2_000_000,
        },
    );
    let pricing_version = price_set_version(&policy, &prices).unwrap();
    (
        policy,
        rec.registration_json,
        rec.registration_digest,
        pricing_version,
    )
}

async fn bind_policy(
    store: &Store,
    admin: &Context,
    service_id: &str,
    reg_json: &str,
    reg_digest: &str,
    policy: &RoutingPolicy,
) {
    let mut s = store.session().await.unwrap();
    s.insert_service_registration(
        admin,
        service_id,
        reg_json,
        reg_digest,
        service_id,
        &hash(service_id.as_bytes()),
        1,
    )
    .await
    .unwrap();
    let next = s
        .current_routing_binding(admin)
        .await
        .unwrap()
        .map_or(0, |b| b.binding_seq);
    let bind_req = parse_routing_bind_request(&json!({
        "request_key": format!("serve-bind-{next}"),
        "expected_current_binding_seq": next,
        "policy": serde_json::to_value(policy).unwrap(),
    }))
    .unwrap();
    s.bind_routing_policy(admin, &bind_req, &transport_code_digest(), 10)
        .await
        .unwrap();
    s.commit().await.unwrap();
}

fn harden_data_dir(dir: &Path) {
    fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            harden_data_dir(&path);
        } else if path.is_file() {
            fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        }
    }
}

async fn spawn_serve(
    cwd: &Path,
    db_path: &Path,
    stderr_path: &Path,
    with_eval_token: bool,
) -> (ServerChild, String) {
    harden_data_dir(db_path.parent().unwrap());
    let stderr_file = File::create(stderr_path).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));
    for key in ALL_AUTH_ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd.env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN);
    if with_eval_token {
        cmd.env("RSIA_EVALUATOR_TOKEN", EVAL_TOKEN);
    }
    cmd.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--data",
        db_path.to_str().unwrap(),
        "--namespace",
        NS,
    ]);
    let mut child = ServerChild(cmd.spawn().unwrap());
    for _ in 0..600 {
        let raw = fs::read_to_string(stderr_path).unwrap_or_default();
        if let Some(addr) = raw
            .lines()
            .find_map(|line| line.strip_prefix("rsia http listening on "))
        {
            return (child, format!("http://{addr}"));
        }
        if let Some(status) = child.0.try_wait().unwrap() {
            panic!("rsia serve exited early ({status:?}): {raw}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("rsia serve did not bind in time");
}

async fn post_manage(client: &reqwest::Client, base_url: &str, op: &str, body: Value) -> Value {
    let resp = client
        .post(format!("{base_url}/v1/manage/{op}"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    resp.json().await.unwrap()
}

async fn poll_job(client: &reqwest::Client, base_url: &str, job_id: &str) -> Value {
    for _ in 0..500 {
        let resp = client
            .get(format!("{base_url}/v1/manage/jobs/{job_id}"))
            .bearer_auth(ADMIN_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let view: Value = resp.json().await.unwrap();
        if !matches!(
            view["state"].as_str(),
            Some("queued" | "running" | "draining")
        ) {
            return view;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("job {job_id} did not reach terminal state");
}

async fn seed_formal_step_world(store: &Store, pricing_version: &str) -> (Value, String) {
    let admin = Context::new(NS, ADMIN_ACTOR, Role::Admin).unwrap();
    let grader = Context::new(NS, "serve-formal-grader", Role::Evaluator).unwrap();
    let host_ctx = Context::new(NS, "serve-host", Role::Host).unwrap();
    let caps = HostCapabilities {
        available: BTreeSet::new(),
        granted: BTreeSet::new(),
    };
    let env_digest = hash(b"serve-formal-env");
    let mut host_json = json!({
        "id": "",
        "schema_version": HOST_SCHEMA_V2,
        "namespace": NS,
        "host_id": "serve-formal-host",
        "host_version": "1.0.0",
        "code_digest": "a".repeat(64),
        "grader_code_digest": "b".repeat(64),
        "host_uid": 21001,
        "grader_uid": 21002,
        "administrator_uid": 21003,
        "host_workspace": "/tmp/serve-formal-host",
        "grader_workspace": "/tmp/serve-formal-grader",
        "grader_credential_environment_key": "RSIA_FIXTURE_GRADER_KEY",
        "host_principal": hash(b"serve-host-principal"),
        "grader_principal": hash(b"serve-grader-principal"),
        "administrator_principal": hash(b"serve-admin-principal"),
        "worker_principal": hash(b"serve-worker-principal"),
        "credential_binding_digest": "0".repeat(64),
        "isolated_workspace_digest": hash(b"/tmp/serve-formal-host"),
        "grader_workspace_digest": hash(b"/tmp/serve-formal-grader"),
        "snapshot": {
            "schema_version": "rsia.system_snapshot.v3",
            "profile_id": "default",
            "host_id": "serve-formal-host",
            "host_version": "1.0.0",
            "model_id": "disabled",
            "mandatory_context_digest": "c".repeat(64),
            "tools": [],
            "tool_source": evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
        },
        "capabilities": { "available": [], "granted": [] },
        "host_surface_digest": "d".repeat(64),
        "adapter_digest": "e".repeat(64),
        "authorized_by": ADMIN_ACTOR,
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
            actor: "serve-host-principal".into(),
            principal: host.host_principal.clone(),
            credential_digest: hash(b"host-secret-01234567890123456789!"),
        },
        grader: RegisteredPrincipal {
            uid: host.grader_uid,
            actor: grader.actor().into(),
            principal: host.grader_principal.clone(),
            credential_digest: hash(b"grader-secret-012345678901234567!"),
        },
        administrator: RegisteredPrincipal {
            uid: host.administrator_uid,
            actor: ADMIN_ACTOR.into(),
            principal: host.administrator_principal.clone(),
            credential_digest: hash(b"admin-secret-0123456789012345678!"),
        },
        worker: RegisteredPrincipal {
            uid: 21004,
            actor: FORMAL_WORKER.into(),
            principal: host.worker_principal.clone(),
            credential_digest: hash(b"worker-secret-012345678901234567!"),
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

    let v1_snapshot = SystemSnapshot {
        schema_version: "rsia.system_snapshot.v1".into(),
        profile_id: "default".into(),
        host_id: "serve-formal-host".into(),
        host_version: "1.0.0".into(),
        model_id: "disabled".into(),
        tools: vec![],
        mandatory_context_digest: "c".repeat(64),
    };
    let v1_host = RegisteredFormalHost {
        id: "serve-fixture-host-v1".into(),
        schema_version: HOST_SCHEMA.into(),
        namespace: NS.into(),
        host_id: v1_snapshot.host_id.clone(),
        host_version: v1_snapshot.host_version.clone(),
        code_digest: "a".repeat(64),
        grader_code_digest: "b".repeat(64),
        host_uid: 21001,
        grader_uid: 21002,
        administrator_uid: 21003,
        host_workspace: "/tmp/serve-formal-host".into(),
        grader_workspace: "/tmp/serve-formal-grader".into(),
        grader_credential_environment_key: "RSIA_FIXTURE_GRADER_KEY".into(),
        host_principal: hash(b"serve-host-principal"),
        grader_principal: hash(b"serve-grader-principal"),
        administrator_principal: hash(b"serve-admin-principal"),
        worker_principal: hash(b"serve-worker-principal"),
        credential_binding_digest: hash(b"serve-config-only"),
        isolated_workspace_digest: hash(b"/tmp/serve-formal-host"),
        grader_workspace_digest: hash(b"/tmp/serve-formal-grader"),
        snapshot: v1_snapshot.clone(),
        capabilities: caps.clone(),
        host_surface_digest: "d".repeat(64),
        adapter_digest: "e".repeat(64),
        authorized_by: ADMIN_ACTOR.into(),
    };
    let provider = RegisteredExternalProvider {
        id: "serve-fixture-provider".into(),
        schema_version: PROVIDER_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: v1_host.id.clone(),
        endpoint: "https://fixture.invalid/v1/chat/completions".into(),
        provider_model: "fixture-model".into(),
        model_digest: hash(b"fixture-model"),
        transport_code_digest: v1_host.code_digest.clone(),
        credential_environment_key: "RSIA_FIXTURE_PROVIDER_KEY".into(),
        credential_principal: v1_host.host_principal.clone(),
        currency: "USD".into(),
        pricing_version: "fixture-pricing".into(),
        input_micros_per_million_tokens: 1,
        output_micros_per_million_tokens: 1,
        max_output_tokens: 256,
        authorized_by: ADMIN_ACTOR.into(),
    };
    let empty_skill = SkillSnapshot::empty();
    let frozen = FrozenCompilerProfile {
        id: "serve-fixture-profile".into(),
        schema_version: PROFILE_SCHEMA.into(),
        namespace: NS.into(),
        profile_id: "default".into(),
        version: 1,
        host_registration_id: v1_host.id.clone(),
        provider_registration_id: provider.id.clone(),
        resource_instrumentation_id: None,
        system_snapshot: v1_snapshot,
        capabilities: caps.clone(),
        environment_digest: env_digest.clone(),
        baseline_skill: empty_skill.clone(),
        baseline_strategy: Strategy::default(),
        dependencies: vec![],
        purpose: Purpose::Development,
        application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
        authorized_by: ADMIN_ACTOR.into(),
    };
    let root = EmptyRootAuthorization {
        id: "serve-fixture-root".into(),
        schema_version: ROOT_SCHEMA.into(),
        namespace: NS.into(),
        profile_registration_id: frozen.id.clone(),
        profile_digest: fingerprint(&frozen).unwrap(),
        host_registration_id: v1_host.id.clone(),
        skill: empty_skill.clone(),
        strategy: empty_root_strategy(),
        authorized_by: ADMIN_ACTOR.into(),
    };
    let profile = Profile {
        id: "default".into(),
        evolution_enabled: true,
        parent_digest: root.digest().unwrap(),
        baseline_digest: frozen.baseline_digest().unwrap(),
    };

    let mut s = store.session().await.unwrap();
    s.put(&admin, "artifact", &host.id, admin.actor(), &host)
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
    s.audit(&admin, &host_op, &host_ent).await.unwrap();
    s.put(&admin, "artifact", &set.id, admin.actor(), &obs)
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
        &admin,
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
    FormalRegistry::register_host(&admin, store, v1_host)
        .await
        .unwrap();
    FormalRegistry::register_provider(&admin, store, provider)
        .await
        .unwrap();
    FormalRegistry::freeze_profile(&admin, store, frozen.clone())
        .await
        .unwrap();
    FormalRegistry::authorize_empty_root(&admin, store, root.clone())
        .await
        .unwrap();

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
                bundle_digest: profile.parent_digest.clone(),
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
            store,
            &host_ctx,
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
        run_ids: vec!["run-failure".into(), "run-success".into()],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    store_source_selection(store, &host_ctx, &selection)
        .await
        .unwrap();

    let mut s = store.session().await.unwrap();
    s.bump_watermark(&admin, &hash(b"serve-initial-wm"))
        .await
        .unwrap();
    let template = SkillEditBatch {
        schema_version: SKILL_EDIT_SCHEMA.into(),
        compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
        namespace: NS.into(),
        profile_id: "default".into(),
        skill_id: "skill-a".into(),
        skill_version: "v1".into(),
        input_digest: skill_snapshot_digest(&empty_skill).unwrap(),
        approved_parent_digest: profile.parent_digest.clone(),
        safe_baseline_digest: profile.baseline_digest.clone(),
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

    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "serve-root-budget".into(),
                billing_scope: "serve-scope".into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: pricing_version.into(),
                payment_subject: "serve-fixture".into(),
                authorization_receipt_digest: hash(b"serve-budget-receipt"),
                per_call_cap_micros: 100_000,
                total_limit_micros: 2_000_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();

    let selector = json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1});
    let (catalog_profile, materials) = build_descriptive_catalog().unwrap();
    let case = generate_case(parse_case_selector(&selector).unwrap()).unwrap();
    let cluster_id = catalog_profile
        .registered_cluster_id_against(&materials, case.task_id())
        .unwrap();
    let control = ConfigProjectionControlV1::registered(
        "serve-formal-ctl",
        NS,
        "serve-scope",
        "serve-root-budget",
        FORMAL_EXECUTOR,
        FORMAL_GRADER,
        FORMAL_WORKER,
        "serve-formal-manifest",
        vec![ConfigProjectionTaskV1::registered(cluster_id, selector).unwrap()],
        env_digest.clone(),
        hash(b"rules"),
        hash(b"tools"),
        vec![],
        1,
    )
    .unwrap();
    register_config_projection_control(&admin, store, control)
        .await
        .unwrap();

    let compiler = CompilerInputRequest {
        profile,
        search_parent: empty_skill.clone(),
        baseline: empty_skill,
        search_parent_strategy: root.strategy.clone(),
        expected_parent_strategy_digest: None,
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: caps,
        environment_digest: env_digest.clone(),
        purpose: Purpose::Development,
        revoke_watermark: 1,
    };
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

    let request = json!({
        "schema_version": evo_engine::compiler_derivation::OPTIMIZATION_STEP_V2_SCHEMA,
        "request_key": "serve-step-1",
        "profile_id": compiler.profile.id,
        "source_selection_ref": source_selection_ref,
        "edit_template_ref": template_ref,
        "improver_patch_ref": patch_ref,
        "development_control_id": "serve-formal-ctl",
    });
    (request, env_digest)
}

#[tokio::test]
async fn rsia_serve_dynamically_uses_routing_binding_without_restart_and_gates_dev_evaluator() {
    let scratch = Scratch::new("dynamic");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let server = LoopbackReflection::spawn("scoring-serve-refl");
    let (policy, reg_json, reg_digest, pricing_version) =
        build_policy_and_registration("serve-refl-svc", &server);

    let store = Store::open(&db_path).await.unwrap();
    let (step_req, env_digest) = seed_formal_step_world(&store, &pricing_version).await;
    store.close().await;

    let stderr_path = scratch.0.join("serve.stderr");
    let (_child, base_url) = spawn_serve(&scratch.0, &db_path, &stderr_path, true).await;
    let client = reqwest::Client::new();

    // 1. Before any routing binding -> Blocked/optimization_backend_unconfigured, 0 requests.
    let accepted1 = post_manage(&client, &base_url, "optimization.step", step_req.clone()).await;
    let job1 = poll_job(&client, &base_url, accepted1["id"].as_str().unwrap()).await;
    assert_eq!(job1["state"], json!("blocked"), "{job1}");
    assert_eq!(
        job1["error_code"],
        json!("optimization_backend_unconfigured")
    );
    assert_eq!(server.count(), 0);

    // 2. Bind the routing policy while `rsia serve` is still running (NO restart).
    let live_store = Store::open(&db_path).await.unwrap();
    let admin = Context::new(NS, ADMIN_ACTOR, Role::Admin).unwrap();
    bind_policy(
        &live_store,
        &admin,
        "serve-refl-svc",
        &reg_json,
        &reg_digest,
        &policy,
    )
    .await;
    live_store.close().await;

    let mut step_req2 = step_req.clone();
    step_req2["request_key"] = json!("serve-step-2-live-bound");
    let accepted2 = post_manage(&client, &base_url, "optimization.step", step_req2).await;
    let job2_id = accepted2["id"].as_str().unwrap();
    let job2 = poll_job(&client, &base_url, job2_id).await;
    assert_eq!(job2["state"], json!("succeeded"), "{job2}");
    assert_eq!(job2["step"], json!("optimization_completed"));
    assert!(server.count() >= 1);
    let verify_store = Store::open(&db_path).await.unwrap();
    let mut s = verify_store.session().await.unwrap();
    let stored_job2: evo_engine::dispatch::ManagementJobV2 =
        s.need(&admin, "job", job2_id).await.unwrap();
    s.commit().await.unwrap();
    verify_store.close().await;
    assert_eq!(
        stored_job2.routing_policy_digest.as_deref(),
        Some(policy.digest().unwrap().as_str())
    );

    // 3. Separate zero-formal-host `rsia serve` instance with RSIA_EVALUATOR_TOKEN set
    // (no --dev-bootstrap-profile) blocks a dev-actor control with
    // optimization_backend_unconfigured and 0 loopback calls.
    let dev_scratch = Scratch::new("dev-no-eval");
    let dev_data = dev_scratch.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&dev_data).unwrap();
    let dev_db = dev_data.join("rsia.sqlite3");
    let dev_refl = LoopbackReflection::spawn("scoring-dev-noeval");
    let (dev_policy, dev_reg_json, dev_reg_digest, dev_pricing) =
        build_policy_and_registration("dev-refl-svc", &dev_refl);
    let dev_store = Store::open(&dev_db).await.unwrap();
    dev_store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "dev-root".into(),
                billing_scope: "dev-scope".into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: dev_pricing,
                payment_subject: "dev-fixture".into(),
                authorization_receipt_digest: hash(b"dev-receipt"),
                per_call_cap_micros: 100_000,
                total_limit_micros: 2_000_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    bind_policy(
        &dev_store,
        &admin,
        "dev-refl-svc",
        &dev_reg_json,
        &dev_reg_digest,
        &dev_policy,
    )
    .await;
    dev_store.close().await;

    let dev_stderr = dev_scratch.0.join("dev-serve.stderr");
    let (_dev_child, dev_url) = spawn_serve(&dev_scratch.0, &dev_db, &dev_stderr, true).await;

    // Register a dev-actor control over HTTP via `development.control.register`.
    let ctl_accepted = post_manage(
        &client,
        &dev_url,
        "development.control.register",
        json!({
            "schema_version": "rsia.management.development_control_register.v1",
            "request_key": "dev-ctl-reg-1",
            "control": {
                "evaluator": "config_precedence.v1",
                "id": "dev-serve-ctl",
                "billing_scope": "dev-scope",
                "root_budget_id": "dev-root",
                "executor_actor": "rsia-dev-executor",
                "grader_actor": "rsia-dev-grader",
                "proposer_actor": "rsia-engine-worker",
                "manifest_id": "dev-serve-manifest",
                "task_selectors": [{
                    "template": "F",
                    "layer_count": 2,
                    "key_type": "B",
                    "placement": "E",
                    "seed": 1
                }],
                "environment_digest": env_digest,
                "rules_digest": hash(b"rules"),
                "tools_digest": hash(b"tools")
            }
        }),
    )
    .await;
    let ctl_job = poll_job(&client, &dev_url, ctl_accepted["id"].as_str().unwrap()).await;
    assert_eq!(ctl_job["state"], json!("succeeded"), "{ctl_job}");

    // Submit v2 optimization.step on a dev instance (0 formal hosts, before dev
    // profile/root records and dev derivation vectors land): must be refused at
    // admission with HTTP 409 zero_skill_bundle_missing, zero writes, zero calls.
    let mut dev_step = step_req;
    dev_step["request_key"] = json!("dev-no-eval-step");
    dev_step["development_control_id"] = json!("dev-serve-ctl");
    let dev_resp = client
        .post(format!("{dev_url}/v1/manage/optimization.step"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&dev_step)
        .send()
        .await
        .unwrap();
    assert_eq!(dev_resp.status(), reqwest::StatusCode::CONFLICT);
    let dev_err: Value = dev_resp.json().await.unwrap();
    assert_eq!(
        dev_err["error"]["code"],
        json!("zero_skill_bundle_missing"),
        "{dev_err}"
    );
    assert_eq!(dev_refl.count(), 0);
    let dev_verify_store = Store::open(&dev_db).await.unwrap();
    let mut s = dev_verify_store.session().await.unwrap();
    let dev_jobs = s.object_rows_page(&admin, "job", None).await.unwrap();
    let opt_jobs = dev_jobs
        .iter()
        .filter(|row| row.body.contains("\"optimization.step\""))
        .count();
    s.commit().await.unwrap();
    dev_verify_store.close().await;
    assert_eq!(opt_jobs, 0, "dev instance v2 refusal must write 0 jobs");
}

#[tokio::test]
async fn rsia_serve_blocks_queued_dev_actor_v2_job_on_zero_formal_host_startup_recovery() {
    let scratch = Scratch::new("dev-queued-recovery");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    let server = LoopbackReflection::spawn("scoring-dev-rec");
    let (policy, reg_json, reg_digest, pricing_version) =
        build_policy_and_registration("dev-rec-svc", &server);

    let store = Store::open(&db_path).await.unwrap();
    let (mut step_req, env_digest) = seed_formal_step_world(&store, &pricing_version).await;
    let admin = Context::new(NS, ADMIN_ACTOR, Role::Admin).unwrap();
    bind_policy(
        &store,
        &admin,
        "dev-rec-svc",
        &reg_json,
        &reg_digest,
        &policy,
    )
    .await;

    let selector = json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1});
    let (catalog_profile, materials) = build_descriptive_catalog().unwrap();
    let case = generate_case(parse_case_selector(&selector).unwrap()).unwrap();
    let cluster_id = catalog_profile
        .registered_cluster_id_against(&materials, case.task_id())
        .unwrap();
    let dev_ctl = ConfigProjectionControlV1::registered(
        "serve-dev-actor-ctl",
        NS,
        "serve-scope",
        "serve-root-budget",
        "rsia-dev-executor",
        "rsia-dev-grader",
        "rsia-engine-worker",
        "serve-dev-actor-manifest",
        vec![ConfigProjectionTaskV1::registered(cluster_id, selector).unwrap()],
        env_digest,
        hash(b"rules"),
        hash(b"tools"),
        vec![],
        1,
    )
    .unwrap();
    register_config_projection_control(&admin, &store, dev_ctl)
        .await
        .unwrap();

    step_req["request_key"] = json!("dev-queued-v2-recovery");
    step_req["development_control_id"] = json!("serve-dev-actor-ctl");
    let submit_store = store.clone();
    let submit_admin = admin.clone();
    let accepted = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let accepted = runtime.block_on(async {
            evo_engine::dispatch::ManagementDispatcher::new(
                submit_store,
                vec![submit_admin.clone()],
            )
            .unwrap()
            .submit(&submit_admin, "optimization.step", step_req)
            .await
            .unwrap()
        });
        drop(runtime);
        accepted
    })
    .await
    .unwrap();
    assert_eq!(
        accepted.identity().state,
        evo_engine::dispatch::ManagementJobState::Queued
    );
    assert_eq!(accepted.generation(), 0);
    let queued_job_id = accepted.identity().id.to_owned();
    store.close().await;

    // Remove only the formal-host registration artifacts so startup recovery
    // runs on a zero-formal-host instance (`formal_host_count == 0`) while the
    // queued v2 job targets built-in dev serve actors (plan2:H2-09).
    {
        let pool =
            evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
                .await
                .unwrap();
        evo_storage::sqlx::query(
            "DELETE FROM dependencies WHERE dst_kind = 'artifact' AND dst_id IN (
                SELECT id FROM objects WHERE json_valid(body) AND json_extract(body, '$.schema_version') IN (
                    'rsia.registered_formal_host.v1',
                    'rsia.registered_formal_host.v2',
                    'rsia.registered_formal_host.v3'
                )
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        evo_storage::sqlx::query(
            "DELETE FROM objects WHERE json_valid(body) AND json_extract(body, '$.schema_version') IN (
                'rsia.registered_formal_host.v1',
                'rsia.registered_formal_host.v2',
                'rsia.registered_formal_host.v3'
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
    }
    let check_store = Store::open(&db_path).await.unwrap();
    let mut s = check_store.session().await.unwrap();
    assert_eq!(
        s.count_formal_host_registrations_instance().await.unwrap(),
        0
    );
    s.commit().await.unwrap();
    check_store.close().await;

    let stderr_path = scratch.0.join("dev-rec-serve.stderr");
    let (_child, base_url) = spawn_serve(&scratch.0, &db_path, &stderr_path, true).await;
    let client = reqwest::Client::new();
    let recovered_job = poll_job(&client, &base_url, &queued_job_id).await;
    assert_eq!(recovered_job["state"], json!("blocked"), "{recovered_job}");
    assert_eq!(
        recovered_job["error_code"],
        json!("optimization_backend_unconfigured"),
        "{recovered_job}"
    );
    assert_eq!(
        recovered_job["step"],
        json!("optimization_backend_unconfigured"),
        "{recovered_job}"
    );
    assert_eq!(server.count(), 0);
    let budget_pool =
        evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();
    let budget_calls: i64 =
        evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
            .fetch_one(&budget_pool)
            .await
            .unwrap();
    budget_pool.close().await;
    assert_eq!(budget_calls, 0);
}
