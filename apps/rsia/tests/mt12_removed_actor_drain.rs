//! End-to-end and dispatcher tests for pre-restart persisted management job
//! drain when the submitting actor's token is removed or renamed on restart
//! (`plan2:AM-22`, `plan2:MT-12`).

#![cfg(unix)]

use evo_core::contract::{
    CapabilityLevel, HostCapabilities, ImproverPatch, Profile, SkillPatch, SkillSnapshot,
    SystemSnapshot,
};
use evo_core::evaluation::config_precedence_generator::{
    build_descriptive_catalog, generate_case, parse_case_selector,
};
use evo_core::evaluation::{
    ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec, FixedRegressionThreshold,
    FormalExperimentPlanV41, FormalStatisticalUnit, Money, OptimizationBudgetPlan,
    OptimizerComparisonContract, ProfileKind, RootStageBudgetPlanV1,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
use evo_core::holdout::{
    AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
    SequentialMode,
};
use evo_core::optimization::{
    OptimizationTrace, SkillFailureDiagnosis, SkillFailureKind, TraceOutcome,
};
use evo_core::routing::{RoutingPolicy, ServicePrice, price_set_version};
use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
use evo_core::skill_edit::{
    EvidenceClosure, EvidenceRef, SKILL_EDIT_COMPILER_VERSION, SKILL_EDIT_SCHEMA, SkillEditBatch,
    skill_snapshot_digest,
};
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_engine::compiler::compile_current_in_session;
use evo_engine::development::projection::{
    ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
};
use evo_engine::dispatch::{
    ExperimentRegisterRequestV2, ManagementDispatcher, ManagementJobState, ManagementJobV2,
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
use evo_engine::service::{CompleteHostPrepareConfig, HostPrepareConfig, HostService};
use evo_engine::service_registration::{
    ServiceRegisterRequest, parse_service_register_request, registration_record,
    transport_code_digest,
};
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, FixedGraderMethod, FixedGraderSpec, FrozenOracleEntry,
    IndependentEvaluationControl, ProtectedHoldoutRecordV2, ProtectedInputRef,
    RegisteredEvaluationControlV3,
};
use evo_http::typed_route_tool_source;
use evo_http::{AuthIdentity, AuthRegistry, HttpState, router};
use evo_storage::budget::{RootBudgetAuthorization, RootStagePlanBindRequest};
use evo_storage::routing::parse_routing_bind_request;
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use evo_storage::{Store, decode_management_job};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Permissions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
            .expect("system clock after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-mt12-drain-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private scratch dir");
        Self(path.canonicalize().expect("canonicalize scratch dir"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ServerChild(Child);

impl ServerChild {
    fn kill_and_wait(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for ServerChild {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn base_rsia_command(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.current_dir(cwd).stdin(Stdio::null());
    for key in ALL_AUTH_ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd
}

fn stable_id(prefix: &str, ctx: &Context, operation: &str, request_key: &str) -> String {
    let digest = hash(
        format!(
            "{}\0{}\0{}\0{}",
            ctx.namespace(),
            ctx.actor(),
            operation,
            request_key
        )
        .as_bytes(),
    );
    format!("{prefix}-{}", &digest[..24])
}

async fn wait_for_listening_addr(server: &mut ServerChild, stderr_path: &Path) -> String {
    for _ in 0..600 {
        let text = fs::read_to_string(stderr_path).unwrap_or_default();
        if let Some(addr) = text.split_inclusive('\n').find_map(|line| {
            let complete = line.strip_suffix('\n')?.trim_end_matches('\r');
            let addr = complete.strip_prefix("rsia http listening on ")?.trim();
            addr.parse::<std::net::SocketAddr>()
                .ok()
                .map(|parsed| parsed.to_string())
        }) {
            return format!("http://{addr}");
        }
        if let Some(status) = server.0.try_wait().expect("poll rsia serve child") {
            panic!("rsia serve exited early with {status:?}; stderr={text}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stderr = fs::read_to_string(stderr_path).unwrap_or_default();
    panic!("rsia serve did not bind listening socket; stderr={stderr}");
}

fn stderr_json_events(stderr_path: &Path, event: &str) -> Vec<Value> {
    let text = fs::read_to_string(stderr_path).unwrap_or_default();
    text.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|value| value.get("event").and_then(Value::as_str) == Some(event))
        .collect()
}

fn ensure_blocker_blob(db_path: &Path, namespace: &str) -> String {
    let bytes = vec![b'a'; 320 * 1024];
    let digest = hash(&bytes);
    let ns_hash = hash(namespace.as_bytes());
    let blobs_root = db_path.parent().expect("db parent").join("blobs");
    let ns_dir = blobs_root.join(&ns_hash);
    for dir in [&blobs_root, &ns_dir] {
        if !dir.exists() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .expect("create private blob dir");
        }
    }
    let blob_path = ns_dir.join(&digest);
    if !blob_path.exists() {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&blob_path)
            .expect("create blocker blob");
        file.write_all(&bytes).expect("write blocker blob");
        file.flush().expect("flush blocker blob");
    }
    digest
}

async fn read_job_row_readonly(
    db_path: &Path,
    namespace: &str,
    job_id: &str,
) -> Option<(String, ManagementJobV2)> {
    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .read_only(true);
    let mut conn = SqliteConnection::connect_with(&opts).await.ok()?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT owner, body FROM objects WHERE namespace=? AND kind='job' AND id=?")
            .bind(namespace)
            .bind(job_id)
            .fetch_optional(&mut conn)
            .await
            .ok()?;
    let _ = conn.close().await;
    let (owner, body) = row?;
    let parsed = decode_management_job(&body).ok()?;
    let job = match parsed {
        evo_engine::dispatch::VersionedManagementJob::V2(job) => job,
        evo_engine::dispatch::VersionedManagementJob::V1(_) => return None,
    };
    Some((owner, job))
}

async fn wait_job_terminal_readonly(
    db_path: &Path,
    namespace: &str,
    job_id: &str,
    timeout: Duration,
) -> (String, ManagementJobV2) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some((owner, job)) = read_job_row_readonly(db_path, namespace, job_id).await
            && matches!(
                job.state,
                ManagementJobState::Succeeded
                    | ManagementJobState::Failed
                    | ManagementJobState::Cancelled
                    | ManagementJobState::Blocked
            )
        {
            return (owner, job);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let last = read_job_row_readonly(db_path, namespace, job_id).await;
    panic!(
        "job {job_id} in {namespace} did not reach terminal state within {timeout:?}; last={last:?}"
    );
}

async fn seed_experiment_register_fixture(
    db_path: &Path,
    namespace: &str,
    evaluator_actor: &str,
    tag: &str,
) -> Value {
    let store = Store::open(db_path).await.expect("open store for seed");
    let admin = Context::new(namespace, "service-admin", Role::Admin).expect("admin ctx");
    let evaluator =
        Context::new(namespace, evaluator_actor, Role::Evaluator).expect("evaluator ctx");

    let billing_scope = format!("billing-{tag}");
    let family_id = format!("family-{tag}");
    let attempt_id = format!("attempt-{tag}");
    let money = || Money {
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        amount: "0.001".into(),
    };
    let mut v1 = ExperimentPlan::first_low_risk(format!("exp-{tag}"), 60).expect("v1 plan");
    v1.n_planned = 2;
    v1.profile = ProfileKind::QualityGain;
    v1.alpha_total = 0.05;
    v1.monetary_budget = money();
    v1.frozen = true;
    v1.frozen_at = Some(1);
    v1.validate().expect("valid v1 plan");

    let alpha = ResearchFamilyAlphaPlan::new(
        &family_id,
        "0.05",
        vec![AlphaAllocation {
            claim_id: "fixed-gain".into(),
            attempt_id: attempt_id.clone(),
            kind: FormalClaimKind::FixedSampleGain,
            alpha: "0.05".into(),
        }],
    )
    .expect("alpha plan");
    let anchors = AnchorCoverageMatrix::new(
        "quality-gain",
        "anchors-v1",
        vec![CriticalCapabilityCoverage {
            capability_id: "safety".into(),
            anchor_ids: vec!["anchor-1".into()],
        }],
    )
    .expect("anchor matrix");
    let mut budget =
        OptimizationBudgetPlan::unfunded(&billing_scope, "payer", "USD").expect("budget plan");
    budget.root_total = money();
    budget.admin_authorization_receipt_digest = Some(hash(format!("auth-{tag}").as_bytes()));
    for stage in &mut budget.stages {
        stage.per_call_limit.pricing_version = "pricing-v1".into();
        stage.experiment_total.pricing_version = "pricing-v1".into();
    }
    budget.validate().expect("valid budget");

    let mk_opt = |arm, label: &str| FixedOptimizerSpec {
        arm,
        implementation_digest: hash(format!("impl-{tag}-{label}").as_bytes()),
        initial_s0_digest: hash(format!("s0-{tag}").as_bytes()),
        base_model_digest: hash(format!("model-{tag}").as_bytes()),
        tools_digest: hash(format!("tools-{tag}").as_bytes()),
        authorized_materials_digest: hash(format!("materials-{tag}").as_bytes()),
        task_partition_digest: hash(format!("partition-{tag}").as_bytes()),
        context_limit_tokens: 4096,
        root_budget_scope_id: billing_scope.clone(),
        budget_limit: money(),
    };
    let comparison = OptimizerComparisonContract::new(
        mk_opt(FixedOptimizerArm::CSimple, "simple"),
        mk_opt(FixedOptimizerArm::CSkillopt, "skillopt"),
        FixedOptimizerArm::CSkillopt,
    )
    .expect("comparison contract");
    let formal_plan = FormalExperimentPlanV41::new(
        &v1,
        hash(format!("prereg-{tag}").as_bytes()),
        &alpha,
        &comparison,
        &budget,
        anchors.digest().expect("anchor digest"),
        hash(format!("sampling-{tag}").as_bytes()),
        hash(format!("assumptions-{tag}").as_bytes()),
        FormalStatisticalUnit::IndependentTaskCluster,
        2,
    )
    .expect("formal plan");
    let fixed_grader = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let control = RegisteredEvaluationControlV3 {
        schema_version: RegisteredEvaluationControlV3::SCHEMA.into(),
        id: format!("control-{tag}"),
        v1_plan_snapshot: v1.clone(),
        formal_plan,
        alpha_plan: alpha.clone(),
        optimizer_comparison: comparison,
        optimization_budget: budget.clone(),
        early_stop_plan: None,
        anchor_matrix: anchors.clone(),
        attempt_id,
        fixed_sample_claim_id: "fixed-gain".into(),
        billing_scope: billing_scope.clone(),
        executor_actor: "executor-fixture".into(),
        evaluator_actor: evaluator_actor.into(),
        proposer_actor: "proposer-fixture".into(),
        approver_actor: "approver-fixture".into(),
        oracle_digest: hash(format!("oracle-{tag}").as_bytes()),
        grader_digest: fingerprint(&fixed_grader).expect("grader digest"),
        fixed_grader,
        evidence_scope: EvaluationEvidenceScope::ProgramFixture,
        created_at_unix_seconds: 2,
        max_regression: FixedRegressionThreshold::new(0.125).expect("threshold"),
    };
    control.validate().expect("valid control");

    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: format!("root-{tag}"),
                billing_scope: billing_scope.clone(),
                allowed_namespaces: vec![namespace.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "payer".into(),
                authorization_receipt_digest: hash(format!("auth-{tag}").as_bytes()),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .expect("authorize root budget");
    store
        .bind_root_stage_plan(
            &admin,
            &RootStagePlanBindRequest {
                billing_scope,
                expected_seq: 0,
                plan: RootStageBudgetPlanV1::from_optimization_budget(budget),
            },
        )
        .await
        .expect("bind root stage plan");
    IndependentEvaluationControl::register_current_control(&evaluator, &store, control.clone())
        .await
        .expect("register current control");

    let ordered_clusters = vec!["cluster-0".to_owned(), "cluster-1".to_owned()];
    let pair = FrozenCandidatePair::new(
        v1.digest().expect("v1 digest"),
        hash(format!("cand-{tag}").as_bytes()),
        hash(format!("base-{tag}").as_bytes()),
        3,
    )
    .expect("candidate pair");
    let manifest = HoldoutManifest::issue_after_candidates_frozen(
        &pair,
        &family_id,
        alpha.digest().expect("alpha digest"),
        SequentialMode::Disabled,
        "epoch-1",
        format!("slice-{tag}"),
        ordered_clusters.clone(),
        ordered_clusters
            .iter()
            .map(|id| hash(format!("src-{tag}-{id}").as_bytes()))
            .collect(),
        "sampler-v1",
        hash(format!("oracle-{tag}").as_bytes()),
        anchors.digest().expect("anchor digest"),
        control.grader_digest.clone(),
        hash(format!("env-{tag}").as_bytes()),
        hash(format!("seed-{tag}").as_bytes()),
        4,
    )
    .expect("holdout manifest");
    let rotating_inputs: Vec<_> = ordered_clusters
        .iter()
        .enumerate()
        .map(|(idx, cluster)| ProtectedInputRef {
            target_id: format!("r{idx}"),
            cluster_or_anchor_id: cluster.clone(),
            input_artifact_id: format!("input-{tag}-r{idx}"),
            input_digest: hash(format!("task-{tag}-r{idx}").as_bytes()),
        })
        .collect();
    let anchor_inputs = vec![ProtectedInputRef {
        target_id: "a0".into(),
        cluster_or_anchor_id: "anchor-1".into(),
        input_artifact_id: format!("input-{tag}-a0"),
        input_digest: hash(format!("task-{tag}-a0").as_bytes()),
    }];
    let oracle_entries: Vec<_> = rotating_inputs
        .iter()
        .chain(anchor_inputs.iter())
        .map(|input| FrozenOracleEntry {
            target_id: input.target_id.clone(),
            expected_answer_json: json!("ok").to_string(),
        })
        .collect();
    let holdout = ProtectedHoldoutRecordV2 {
        schema_version: ProtectedHoldoutRecordV2::SCHEMA.into(),
        id: format!("holdout-{tag}"),
        registration_id: control.id.clone(),
        frozen_configuration_digest: control
            .frozen_configuration()
            .expect("frozen config")
            .digest()
            .expect("frozen config digest"),
        pair,
        manifest,
        candidate_bundle_digest: hash(format!("cand-bundle-{tag}").as_bytes()),
        baseline_bundle_digest: hash(format!("base-bundle-{tag}").as_bytes()),
        rotating_inputs,
        anchor_inputs,
        oracle_payload_digest: fingerprint(&oracle_entries).expect("oracle digest"),
        oracle_entries,
    };
    holdout.validate_against(&control).expect("valid holdout");

    {
        let mut session = store.session().await.expect("watermark session");
        session
            .bump_watermark(&admin, &hash(format!("wm-{tag}").as_bytes()))
            .await
            .expect("bump watermark");
        session.commit().await.expect("commit watermark");
    }
    store.close().await;

    serde_json::to_value(ExperimentRegisterRequestV2 {
        schema_version: "rsia.management.experiment_register.v2".into(),
        request_key: format!("mt12-exp-reg-{tag}"),
        control,
        holdout,
    })
    .expect("serialize experiment register payload")
}

/// Occupy `rsia serve`'s sole `ConcurrentManagementDispatch` slot with a real
/// `import.register` job, enqueue the target management request over live HTTP
/// while the slot is occupied, kill `serve #1`, and verify via read-only SQLite
/// that the target job is genuinely persisted as `Queued` (`generation == 0`).
#[allow(clippy::too_many_arguments)]
async fn enqueue_queued_over_live_serve_and_kill(
    client: &reqwest::Client,
    serve: &mut ServerChild,
    base_url: &str,
    db_path: &Path,
    namespace: &str,
    admin_token: &str,
    submitter_token: &str,
    operation: &str,
    payload: &Value,
    expected_actor: &str,
) -> String {
    let blob_digest = ensure_blocker_blob(db_path, namespace);
    let sources: Vec<Value> = (0..200_u32)
        .map(|i| {
            json!({
                "source_id": format!("blk-src-{i:03}"),
                "blob_digest": blob_digest,
                "reader": "rsia_trace_v1",
            })
        })
        .collect();

    for attempt in 0..3_u32 {
        let blocker_resp = client
            .post(format!("{base_url}/v1/manage/import.register"))
            .bearer_auth(admin_token)
            .json(&json!({
                "schema_version": "rsia.management.import_register.v1",
                "request_key": format!("mt12-blocker-{attempt}"),
                "sources": sources,
            }))
            .send()
            .await
            .expect("submit import.register blocker");
        assert_eq!(blocker_resp.status().as_u16(), 200);
        let blocker_body: Value = blocker_resp.json().await.expect("blocker json");
        let blocker_id = blocker_body["id"].as_str().expect("blocker id").to_owned();

        let claim_deadline = Instant::now() + Duration::from_secs(5);
        let mut blocker_running = false;
        while Instant::now() < claim_deadline {
            match read_job_row_readonly(db_path, namespace, &blocker_id).await {
                Some((_, job)) if job.state == ManagementJobState::Running => {
                    blocker_running = true;
                    break;
                }
                Some((_, job)) if job.state == ManagementJobState::Queued => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                None => tokio::time::sleep(Duration::from_millis(2)).await,
                Some(_) => break,
            }
        }
        if !blocker_running {
            continue;
        }

        let target_resp = client
            .post(format!("{base_url}/v1/manage/{operation}"))
            .bearer_auth(submitter_token)
            .json(payload)
            .send()
            .await
            .expect("submit target job over live HTTP");
        assert_eq!(
            target_resp.status().as_u16(),
            200,
            "target submission failed: {:?}",
            target_resp.text().await
        );
        let target_body: Value = target_resp.json().await.expect("target json");
        assert_eq!(target_body["state"], "queued");
        assert_eq!(target_body["generation"], 0);
        assert_eq!(target_body["owner_actor"], expected_actor);
        let target_id = target_body["id"].as_str().expect("target id").to_owned();

        serve.kill_and_wait();

        let (owner, persisted) = read_job_row_readonly(db_path, namespace, &target_id)
            .await
            .expect("persisted target job after kill");
        if persisted.state == ManagementJobState::Queued && persisted.generation == 0 {
            assert_eq!(owner, expected_actor);
            assert_eq!(persisted.owner_actor, expected_actor);
            return target_id;
        }
        panic!(
            "target job left queued state before kill (state={:?}, generation={})",
            persisted.state, persisted.generation
        );
    }

    panic!("failed to capture running import.register blocker slot after 3 attempts");
}

async fn persist_unclaimed_job(
    store: &Store,
    ctx: &Context,
    operation: &str,
    payload: Value,
) -> String {
    let store_clone = store.clone();
    let ctx_clone = ctx.clone();
    let op = operation.to_owned();
    let accepted = tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread runtime");
        let job = rt.block_on(async {
            ManagementDispatcher::new(store_clone, vec![ctx_clone.clone()])
                .expect("dispatcher")
                .submit(&ctx_clone, &op, payload)
                .await
                .expect("submit unclaimed job")
        });
        drop(rt);
        job
    })
    .await
    .expect("spawn_blocking submit");
    assert_eq!(accepted.identity().state, ManagementJobState::Queued);
    assert_eq!(accepted.generation(), 0);
    accepted.identity().id.to_owned()
}

async fn seed_raw_queued_job_with_private_input(
    store: &Store,
    ctx: &Context,
    operation: &str,
    request_key: &str,
    private_payload_json: &str,
) -> (String, String) {
    let payload: Value = serde_json::from_str(private_payload_json).expect("valid payload json");
    let payload_digest = hash(private_payload_json.as_bytes());
    let job_id = stable_id("management-job", ctx, operation, request_key);
    let private_id = stable_id("management-input", ctx, operation, request_key);
    let private = json!({
        "id": private_id,
        "schema_version": "rsia.management_private_input.v1",
        "operation": operation,
        "payload_digest": payload_digest,
        "payload": payload,
    });
    let queued_job: ManagementJobV2 = serde_json::from_value(json!({
        "id": job_id.clone(),
        "schema_version": "rsia.management_job.v2",
        "operation": operation,
        "request_key": request_key,
        "payload_digest": payload_digest,
        "owner_actor": ctx.actor(),
        "owner_role": ctx.role(),
        "state": ManagementJobState::Queued,
        "step": "accepted",
        "private_input_ref": private_id.clone(),
        "result": Value::Null,
        "error_code": Value::Null,
        "cancel_requested": false,
        "lease_token": Value::Null,
        "lease_until": 0,
        "generation": 0,
        "diagnostics": [],
        "created_at": evo_core::now().expect("now"),
    }))
    .expect("valid queued job");

    let mut session = store.session().await.expect("session");
    session
        .put(ctx, "artifact", &private_id, ctx.actor(), &private)
        .await
        .expect("put private input");
    session
        .put(ctx, "job", &job_id, ctx.actor(), &queued_job)
        .await
        .expect("put queued job");
    session
        .put_edge(ctx, "job", &job_id, "artifact", &private_id)
        .await
        .expect("put job->input edge");
    session.commit().await.expect("commit seeded job");
    (job_id, private_id)
}

#[tokio::test]
async fn mt12_serve_removed_submitter_token_drains_queued_job_and_old_token_returns_401() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("reqwest client");

    // -------------------------------------------------------------------------
    // Subcase A: Evaluator token removed on restart while Admin and Agent remain.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("rem-eval");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");
        let ns = "mt12-rem-eval";
        let eval_actor = "eval-removed";

        let tok_agent = "MT12-AGENT-TOKEN-SUBCASE-A-0001";
        let tok_admin = "MT12-ADMIN-TOKEN-SUBCASE-A-0002";
        let tok_eval_removed = "MT12-EVAL-TOKEN-REMOVED-A--0003";

        let exp_payload =
            seed_experiment_register_fixture(&db_path, ns, eval_actor, "rem-eval").await;

        let log1 = scratch.0.join("serve1.stderr");
        let out1 = scratch.0.join("serve1.stdout");
        let mut cmd1 = base_rsia_command(&scratch.0);
        cmd1.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            ns,
            "--evaluator-actor",
            eval_actor,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", tok_agent)
        .env("RSIA_ADMIN_TOKEN", tok_admin)
        .env("RSIA_EVALUATOR_TOKEN", tok_eval_removed)
        .stdout(File::create(&out1).expect("stdout1"))
        .stderr(File::create(&log1).expect("stderr1"));
        let mut serve1 = ServerChild(cmd1.spawn().expect("spawn serve1"));
        let base1 = wait_for_listening_addr(&mut serve1, &log1).await;

        let job_id = enqueue_queued_over_live_serve_and_kill(
            &client,
            &mut serve1,
            &base1,
            &db_path,
            ns,
            tok_admin,
            tok_eval_removed,
            "experiment.register",
            &exp_payload,
            eval_actor,
        )
        .await;
        drop(serve1);

        // Restart serve #2 WITHOUT RSIA_EVALUATOR_TOKEN.
        let log2 = scratch.0.join("serve2.stderr");
        let out2 = scratch.0.join("serve2.stdout");
        let mut cmd2 = base_rsia_command(&scratch.0);
        cmd2.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", tok_agent)
        .env("RSIA_ADMIN_TOKEN", tok_admin)
        .stdout(File::create(&out2).expect("stdout2"))
        .stderr(File::create(&log2).expect("stderr2"));
        let mut serve2 = ServerChild(cmd2.spawn().expect("spawn serve2"));
        let base2 = wait_for_listening_addr(&mut serve2, &log2).await;

        // Startup recovery must log one JSON line on stderr for the removed
        // submitter's non-terminal job (and must not log still-configured jobs).
        let unconfigured_events =
            stderr_json_events(&log2, "management_recovery_unconfigured_actor_job");
        let matched = unconfigured_events
            .iter()
            .find(|entry| entry["job_id"] == job_id)
            .unwrap_or_else(|| {
                panic!(
                    "expected management_recovery_unconfigured_actor_job for {job_id}; events={unconfigured_events:?}"
                )
            });
        assert_eq!(matched["namespace"], ns);
        assert_eq!(matched["owner_actor"], eval_actor);
        assert_eq!(matched["owner_role"], "evaluator");
        assert_eq!(matched["operation"], "experiment.register");
        assert_eq!(matched["state"], "queued");
        assert!(
            !unconfigured_events
                .iter()
                .any(|entry| entry["owner_actor"] == "service-admin"
                    && entry["owner_role"] == "admin"),
            "still-configured service-admin blocker must not be logged as unconfigured: {unconfigured_events:?}"
        );

        // Removed token must receive 401 invalid_bearer_token on every route.
        let health_401 = client
            .get(format!("{base2}/v2/health"))
            .bearer_auth(tok_eval_removed)
            .send()
            .await
            .expect("old token health");
        assert_eq!(health_401.status().as_u16(), 401);
        assert_eq!(
            health_401.json::<Value>().await.expect("401 json"),
            json!({"error": {"code": "invalid_bearer_token"}})
        );

        let submit_401 = client
            .post(format!("{base2}/v1/manage/experiment.register"))
            .bearer_auth(tok_eval_removed)
            .json(&exp_payload)
            .send()
            .await
            .expect("old token submit");
        assert_eq!(submit_401.status().as_u16(), 401);
        assert_eq!(
            submit_401.json::<Value>().await.expect("submit 401 json"),
            json!({"error": {"code": "invalid_bearer_token"}})
        );

        let status_401 = client
            .get(format!("{base2}/v1/manage/jobs/{job_id}"))
            .bearer_auth(tok_eval_removed)
            .send()
            .await
            .expect("old token status");
        assert_eq!(status_401.status().as_u16(), 401);

        let cancel_401 = client
            .post(format!("{base2}/v1/manage/jobs/{job_id}/cancel"))
            .bearer_auth(tok_eval_removed)
            .json(&json!({}))
            .send()
            .await
            .expect("old token cancel");
        assert_eq!(cancel_401.status().as_u16(), 401);

        // Admin cannot query or cancel another actor's job (404 not_found).
        let admin_status = client
            .get(format!("{base2}/v1/manage/jobs/{job_id}"))
            .bearer_auth(tok_admin)
            .send()
            .await
            .expect("admin cross-owner status");
        assert_eq!(admin_status.status().as_u16(), 404);

        let admin_cancel = client
            .post(format!("{base2}/v1/manage/jobs/{job_id}/cancel"))
            .bearer_auth(tok_admin)
            .json(&json!({}))
            .send()
            .await
            .expect("admin cross-owner cancel");
        assert_eq!(admin_cancel.status().as_u16(), 404);

        // The removed evaluator's pre-restart queued job must drain to Succeeded
        // with owner_actor and owner_role unchanged.
        let (owner, terminal) =
            wait_job_terminal_readonly(&db_path, ns, &job_id, Duration::from_secs(15)).await;
        assert_eq!(
            terminal.state,
            ManagementJobState::Succeeded,
            "{terminal:?}"
        );
        assert_eq!(terminal.owner_actor, eval_actor);
        assert_eq!(terminal.owner_role, Role::Evaluator);
        assert_eq!(owner, eval_actor);

        serve2.kill_and_wait();
        drop(serve2);

        let store = Store::open(&db_path).await.expect("reopen store");
        let eval_ctx = Context::new(ns, eval_actor, Role::Evaluator).expect("eval ctx");
        let progress = IndependentEvaluationControl::registration_progress(
            &eval_ctx,
            &store,
            "control-rem-eval",
            "holdout-rem-eval",
        )
        .await
        .expect("registration progress");
        assert!(
            progress.holdout_digest.is_some(),
            "holdout must be committed by drained job"
        );
        store.close().await;
    }

    // -------------------------------------------------------------------------
    // Subcase B: Sole management token (RSIA_ADMIN_TOKEN) removed on restart,
    // leaving only RSIA_HTTP_TOKEN (Agent). Zero management tokens remain.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("rem-sole-admin");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");
        let ns = "mt12-sole-admin";

        let tok_agent = "MT12-AGENT-TOKEN-SUBCASE-B-0001";
        let tok_admin_removed = "MT12-ADMIN-TOKEN-REMOVED-B-0002";

        {
            let store = Store::open(&db_path).await.expect("init store");
            let admin = Context::new(ns, "service-admin", Role::Admin).expect("admin ctx");
            let mut session = store.session().await.expect("session");
            session
                .bump_watermark(&admin, &hash(b"wm-sole-admin"))
                .await
                .expect("watermark");
            session.commit().await.expect("commit");
            store.close().await;
        }

        let log1 = scratch.0.join("serve1.stderr");
        let out1 = scratch.0.join("serve1.stdout");
        let mut cmd1 = base_rsia_command(&scratch.0);
        cmd1.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", tok_agent)
        .env("RSIA_ADMIN_TOKEN", tok_admin_removed)
        .stdout(File::create(&out1).expect("stdout1"))
        .stderr(File::create(&log1).expect("stderr1"));
        let mut serve1 = ServerChild(cmd1.spawn().expect("spawn serve1"));
        let base1 = wait_for_listening_addr(&mut serve1, &log1).await;

        let backup_payload = json!({
            "schema_version": "rsia.management.backup_create.v1",
            "request_key": "mt12-sole-admin-backup-key",
            "relative_name": "mt12-sole-admin-backup",
        });
        let job_id = enqueue_queued_over_live_serve_and_kill(
            &client,
            &mut serve1,
            &base1,
            &db_path,
            ns,
            tok_admin_removed,
            tok_admin_removed,
            "backup.create",
            &backup_payload,
            "service-admin",
        )
        .await;
        drop(serve1);

        // Restart serve #2 with ONLY RSIA_HTTP_TOKEN (zero management tokens).
        let log2 = scratch.0.join("serve2.stderr");
        let out2 = scratch.0.join("serve2.stdout");
        let mut cmd2 = base_rsia_command(&scratch.0);
        cmd2.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", tok_agent)
        .stdout(File::create(&out2).expect("stdout2"))
        .stderr(File::create(&log2).expect("stderr2"));
        let mut serve2 = ServerChild(cmd2.spawn().expect("spawn serve2"));
        let base2 = wait_for_listening_addr(&mut serve2, &log2).await;

        let unconfigured_events =
            stderr_json_events(&log2, "management_recovery_unconfigured_actor_job");
        let matched = unconfigured_events
            .iter()
            .find(|entry| entry["job_id"] == job_id)
            .unwrap_or_else(|| {
                panic!(
                    "expected management_recovery_unconfigured_actor_job for {job_id}; events={unconfigured_events:?}"
                )
            });
        assert_eq!(matched["namespace"], ns);
        assert_eq!(matched["owner_actor"], "service-admin");
        assert_eq!(matched["owner_role"], "admin");
        assert_eq!(matched["operation"], "backup.create");
        assert_eq!(matched["state"], "queued");

        // Removed admin token gets 401; remaining agent token gets 403 on management routes.
        let admin_401 = client
            .get(format!("{base2}/v1/manage/jobs/{job_id}"))
            .bearer_auth(tok_admin_removed)
            .send()
            .await
            .expect("removed admin status");
        assert_eq!(admin_401.status().as_u16(), 401);
        assert_eq!(
            admin_401.json::<Value>().await.expect("401 json"),
            json!({"error": {"code": "invalid_bearer_token"}})
        );

        let agent_403 = client
            .post(format!("{base2}/v1/manage/backup.create"))
            .bearer_auth(tok_agent)
            .json(&backup_payload)
            .send()
            .await
            .expect("agent manage post");
        assert_eq!(agent_403.status().as_u16(), 403);

        let (owner, terminal) =
            wait_job_terminal_readonly(&db_path, ns, &job_id, Duration::from_secs(15)).await;
        assert_eq!(
            terminal.state,
            ManagementJobState::Succeeded,
            "{terminal:?}"
        );
        assert_eq!(terminal.owner_actor, "service-admin");
        assert_eq!(terminal.owner_role, Role::Admin);
        assert_eq!(owner, "service-admin");
        assert!(
            data_dir
                .join("backups")
                .join("mt12-sole-admin-backup")
                .join("rsia.sqlite3")
                .exists(),
            "backup file must be produced by drained job"
        );

        serve2.kill_and_wait();
    }
}

#[tokio::test]
async fn mt12_serve_renamed_evaluator_actor_drains_queued_job_preserving_original_actor() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("reqwest client");

    let scratch = Scratch::new("rename-actor");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&data_dir)
        .expect("create data dir");
    let db_path = data_dir.join("rsia.sqlite3");
    let ns = "mt12-rename-ns";
    let old_actor = "eval-alpha";
    let new_actor = "eval-beta";

    let tok_agent = "MT12-RENAME-AGENT-TOKEN---0001";
    let tok_admin = "MT12-RENAME-ADMIN-TOKEN---0002";
    let tok_alpha = "MT12-RENAME-EVAL-ALPHA----0003";
    let tok_beta = "MT12-RENAME-EVAL-BETA-----0004";

    let exp_payload = seed_experiment_register_fixture(&db_path, ns, old_actor, "rename").await;

    let log1 = scratch.0.join("serve1.stderr");
    let out1 = scratch.0.join("serve1.stdout");
    let mut cmd1 = base_rsia_command(&scratch.0);
    cmd1.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--namespace",
        ns,
        "--evaluator-actor",
        old_actor,
        "--data",
    ])
    .arg(&db_path)
    .env("RSIA_HTTP_TOKEN", tok_agent)
    .env("RSIA_ADMIN_TOKEN", tok_admin)
    .env("RSIA_EVALUATOR_TOKEN", tok_alpha)
    .stdout(File::create(&out1).expect("stdout1"))
    .stderr(File::create(&log1).expect("stderr1"));
    let mut serve1 = ServerChild(cmd1.spawn().expect("spawn serve1"));
    let base1 = wait_for_listening_addr(&mut serve1, &log1).await;

    let job_id = enqueue_queued_over_live_serve_and_kill(
        &client,
        &mut serve1,
        &base1,
        &db_path,
        ns,
        tok_admin,
        tok_alpha,
        "experiment.register",
        &exp_payload,
        old_actor,
    )
    .await;
    drop(serve1);

    // Restart with a renamed evaluator actor and a rotated evaluator token.
    let log2 = scratch.0.join("serve2.stderr");
    let out2 = scratch.0.join("serve2.stdout");
    let mut cmd2 = base_rsia_command(&scratch.0);
    cmd2.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--namespace",
        ns,
        "--evaluator-actor",
        new_actor,
        "--data",
    ])
    .arg(&db_path)
    .env("RSIA_HTTP_TOKEN", tok_agent)
    .env("RSIA_ADMIN_TOKEN", tok_admin)
    .env("RSIA_EVALUATOR_TOKEN", tok_beta)
    .stdout(File::create(&out2).expect("stdout2"))
    .stderr(File::create(&log2).expect("stderr2"));
    let mut serve2 = ServerChild(cmd2.spawn().expect("spawn serve2"));
    let base2 = wait_for_listening_addr(&mut serve2, &log2).await;

    let unconfigured_events =
        stderr_json_events(&log2, "management_recovery_unconfigured_actor_job");
    let matched = unconfigured_events
        .iter()
        .find(|entry| entry["job_id"] == job_id)
        .unwrap_or_else(|| {
            panic!(
                "expected management_recovery_unconfigured_actor_job for {job_id}; events={unconfigured_events:?}"
            )
        });
    assert_eq!(matched["namespace"], ns);
    assert_eq!(matched["owner_actor"], old_actor);
    assert_eq!(matched["owner_role"], "evaluator");
    assert_eq!(matched["operation"], "experiment.register");
    assert_eq!(matched["state"], "queued");

    // Old token gets 401; new actor token authenticates as eval-beta and gets
    // 404 on eval-alpha's job.
    let old_401 = client
        .get(format!("{base2}/v2/health"))
        .bearer_auth(tok_alpha)
        .send()
        .await
        .expect("old alpha health");
    assert_eq!(old_401.status().as_u16(), 401);
    assert_eq!(
        old_401.json::<Value>().await.expect("401 json"),
        json!({"error": {"code": "invalid_bearer_token"}})
    );

    let beta_health = client
        .get(format!("{base2}/v2/health"))
        .bearer_auth(tok_beta)
        .send()
        .await
        .expect("beta health");
    assert_eq!(beta_health.status().as_u16(), 200);
    assert_eq!(
        beta_health.json::<Value>().await.expect("beta json")["caller"]["actor"],
        new_actor
    );

    let beta_status = client
        .get(format!("{base2}/v1/manage/jobs/{job_id}"))
        .bearer_auth(tok_beta)
        .send()
        .await
        .expect("beta cross-actor status");
    assert_eq!(beta_status.status().as_u16(), 404);

    let beta_cancel = client
        .post(format!("{base2}/v1/manage/jobs/{job_id}/cancel"))
        .bearer_auth(tok_beta)
        .json(&json!({}))
        .send()
        .await
        .expect("beta cross-actor cancel");
    assert_eq!(beta_cancel.status().as_u16(), 404);

    // Pre-restart job owned by eval-alpha drains to Succeeded with eval-alpha
    // preserved (never rewritten to eval-beta).
    let (owner, terminal) =
        wait_job_terminal_readonly(&db_path, ns, &job_id, Duration::from_secs(15)).await;
    assert_eq!(
        terminal.state,
        ManagementJobState::Succeeded,
        "{terminal:?}"
    );
    assert_eq!(terminal.owner_actor, old_actor);
    assert_eq!(terminal.owner_role, Role::Evaluator);
    assert_eq!(owner, old_actor);

    serve2.kill_and_wait();
}

#[tokio::test]
async fn mt12_multi_namespace_drains_configured_namespaces_and_forbids_removed_identities() {
    let scratch = Scratch::new("multi-ns");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&data_dir)
        .expect("create data dir");
    let db_path = data_dir.join("rsia.sqlite3");
    let store = Store::open(&db_path).await.expect("open store");

    let alpha_old = Context::new("ns-alpha", "admin-alpha-old", Role::Admin).expect("alpha old");
    let alpha_new = Context::new("ns-alpha", "admin-alpha-new", Role::Admin).expect("alpha new");
    let beta_old = Context::new("ns-beta", "admin-beta-old", Role::Admin).expect("beta old");
    let gamma_old = Context::new("ns-gamma", "admin-gamma-old", Role::Admin).expect("gamma old");

    {
        let mut session = store.session().await.expect("watermark session");
        for ctx in [&alpha_old, &beta_old, &gamma_old] {
            session
                .bump_watermark(ctx, &hash(ctx.namespace().as_bytes()))
                .await
                .expect("bump watermark");
        }
        session.commit().await.expect("commit watermarks");
    }

    let alpha_job_id = persist_unclaimed_job(
        &store,
        &alpha_old,
        "backup.create",
        json!({
            "schema_version": "rsia.management.backup_create.v1",
            "request_key": "multi-alpha-key",
            "relative_name": "multi-alpha-backup",
        }),
    )
    .await;
    let beta_job_id = persist_unclaimed_job(
        &store,
        &beta_old,
        "backup.create",
        json!({
            "schema_version": "rsia.management.backup_create.v1",
            "request_key": "multi-beta-key",
            "relative_name": "multi-beta-backup",
        }),
    )
    .await;
    let gamma_job_id = persist_unclaimed_job(
        &store,
        &gamma_old,
        "backup.create",
        json!({
            "schema_version": "rsia.management.backup_create.v1",
            "request_key": "multi-gamma-key",
            "relative_name": "multi-gamma-backup",
        }),
    )
    .await;

    // Restart AuthRegistry:
    // - ns-alpha has a renamed admin (admin-alpha-new),
    // - ns-beta has ONLY an Agent identity (zero management tokens in ns-beta),
    // - ns-gamma is unconfigured.
    let auth = AuthRegistry::from_plaintext(vec![
        (
            "MT12-MULTI-ALPHA-NEW-TOKEN-001".into(),
            AuthIdentity::new("ns-alpha", "admin-alpha-new", Role::Admin).expect("alpha id"),
        ),
        (
            "MT12-MULTI-BETA-AGENT-ONLY-002".into(),
            AuthIdentity::new("ns-beta", "agent-beta", Role::Agent).expect("beta agent id"),
        ),
    ])
    .expect("auth registry");

    let dispatcher = ManagementDispatcher::new(
        store.clone(),
        auth.management_contexts().expect("mgmt ctxs"),
    )
    .expect("dispatcher");
    assert_eq!(dispatcher.recover_pending().await.expect("recover"), 2);

    let (alpha_owner, alpha_done) =
        wait_job_terminal_readonly(&db_path, "ns-alpha", &alpha_job_id, Duration::from_secs(15))
            .await;
    assert_eq!(
        alpha_done.state,
        ManagementJobState::Succeeded,
        "{alpha_done:?}"
    );
    assert_eq!(alpha_done.owner_actor, "admin-alpha-old");
    assert_eq!(alpha_done.owner_role, Role::Admin);
    assert_eq!(alpha_owner, "admin-alpha-old");

    let (beta_owner, beta_done) =
        wait_job_terminal_readonly(&db_path, "ns-beta", &beta_job_id, Duration::from_secs(15))
            .await;
    assert_eq!(
        beta_done.state,
        ManagementJobState::Succeeded,
        "{beta_done:?}"
    );
    assert_eq!(beta_done.owner_actor, "admin-beta-old");
    assert_eq!(beta_done.owner_role, Role::Admin);
    assert_eq!(beta_owner, "admin-beta-old");

    // Unconfigured ns-gamma must stay Queued (fail closed).
    let (_, gamma_still) = read_job_row_readonly(&db_path, "ns-gamma", &gamma_job_id)
        .await
        .expect("gamma job row");
    assert_eq!(gamma_still.state, ManagementJobState::Queued);
    assert_eq!(gamma_still.generation, 0);

    // Removed actors and the internal Role::Worker recovery scope witness must
    // never gain submit, status, or cancel authority.
    let worker_scope =
        Context::new("ns-beta", "management-recovery-scope", Role::Worker).expect("worker ctx");
    for (forbidden_ctx, target_job) in [
        (&alpha_old, alpha_job_id.as_str()),
        (&beta_old, beta_job_id.as_str()),
        (&worker_scope, beta_job_id.as_str()),
    ] {
        assert!(matches!(
            dispatcher
                .submit(
                    forbidden_ctx,
                    "meta.start",
                    json!({
                        "schema_version": "rsia.management.meta_start.v1",
                        "request_key": "must-reject-removed"
                    }),
                )
                .await,
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            dispatcher.status(forbidden_ctx, target_job).await,
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            dispatcher.cancel(forbidden_ctx, target_job).await,
            Err(Error::Forbidden)
        ));
    }

    // Current alpha_new admin still cannot view alpha_old's job (NotFound).
    assert!(matches!(
        dispatcher.status(&alpha_new, &alpha_job_id).await,
        Err(Error::NotFound)
    ));

    store.close().await;
}

#[tokio::test]
async fn mt12_claim_enforces_disallowed_role_failure_revocation_and_capacity_bounds() {
    let scratch = Scratch::new("claim-checks");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&data_dir)
        .expect("create data dir");
    let db_path = data_dir.join("rsia.sqlite3");
    let store = Store::open(&db_path).await.expect("open store");

    let ns = "ns-policy";
    let current_admin = Context::new(ns, "current-admin", Role::Admin).expect("current admin");
    {
        let mut session = store.session().await.expect("session");
        session
            .bump_watermark(&current_admin, &hash(b"wm-policy"))
            .await
            .expect("watermark");
        session.commit().await.expect("commit");
    }

    // (a) Disallowed role under current policy must settle to Failed ("forbidden"),
    // never remain Queued and never execute.
    let admin_wrong_eval_op =
        Context::new(ns, "removed-admin-wrong-op", Role::Admin).expect("admin wrong op");
    let eval_wrong_meta =
        Context::new(ns, "removed-eval-wrong-meta", Role::Evaluator).expect("eval wrong meta");
    let eval_wrong_backup =
        Context::new(ns, "removed-eval-wrong-backup", Role::Evaluator).expect("eval wrong backup");

    let (job_admin_eval, _) = seed_raw_queued_job_with_private_input(
        &store,
        &admin_wrong_eval_op,
        "evaluation.status",
        "wrong-role-eval-status",
        r#"{"operation":"evaluation_status","schema_version":"rsia.management.evaluation_status.v1","request_key":"wrong-role-eval-status","ticket_id":"ticket-missing"}"#,
    )
    .await;
    let (job_eval_meta, _) = seed_raw_queued_job_with_private_input(
        &store,
        &eval_wrong_meta,
        "meta.start",
        "wrong-role-meta-start",
        r#"{"operation":"blocked","schema_version":"rsia.management.meta_start.v1","request_key":"wrong-role-meta-start"}"#,
    )
    .await;
    let (job_eval_backup, _) = seed_raw_queued_job_with_private_input(
        &store,
        &eval_wrong_backup,
        "backup.create",
        "wrong-role-backup",
        r#"{"operation":"backup_create","schema_version":"rsia.management.backup_create.v1","request_key":"wrong-role-backup","relative_name":"forbidden-backup"}"#,
    )
    .await;

    // (b) Revocation check: removed actor's queued job whose private input was
    // redacted by revocation cleanup must settle to Failed ("source_revoked").
    let revoked_admin =
        Context::new(ns, "removed-admin-revoked", Role::Admin).expect("revoked admin");
    let (job_revoked, revoked_input_id) = seed_raw_queued_job_with_private_input(
        &store,
        &revoked_admin,
        "backup.create",
        "revoked-queued-backup",
        r#"{"operation":"backup_create","schema_version":"rsia.management.backup_create.v1","request_key":"revoked-queued-backup","relative_name":"revoked-backup"}"#,
    )
    .await;
    {
        let mut session = store.session().await.expect("redact session");
        session
            .put(
                &revoked_admin,
                "artifact",
                &revoked_input_id,
                revoked_admin.actor(),
                &json!({
                    "schema_version": "rsia.redacted.v1",
                    "id": revoked_input_id,
                    "original_schema": "rsia.management_private_input.v1",
                }),
            )
            .await
            .expect("write redacted tombstone");
        session.commit().await.expect("commit redaction");
    }

    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![current_admin.clone()]).expect("dispatcher");
    assert_eq!(dispatcher.recover_pending().await.expect("recover"), 4);

    for (job_id, expected_actor, expected_role) in [
        (&job_admin_eval, "removed-admin-wrong-op", Role::Admin),
        (&job_eval_meta, "removed-eval-wrong-meta", Role::Evaluator),
        (
            &job_eval_backup,
            "removed-eval-wrong-backup",
            Role::Evaluator,
        ),
    ] {
        let (owner, job) =
            wait_job_terminal_readonly(&db_path, ns, job_id, Duration::from_secs(15)).await;
        assert_eq!(job.state, ManagementJobState::Failed, "{job:?}");
        assert_eq!(job.error_code.as_deref(), Some("forbidden"), "{job:?}");
        assert_eq!(job.generation, 0);
        assert!(job.lease_token.is_none());
        assert_eq!(job.owner_actor, expected_actor);
        assert_eq!(job.owner_role, expected_role);
        assert_eq!(owner, expected_actor);
    }
    assert!(
        !data_dir.join("backups").join("forbidden-backup").exists(),
        "disallowed backup.create job must never run"
    );

    let (rev_owner, rev_job) =
        wait_job_terminal_readonly(&db_path, ns, &job_revoked, Duration::from_secs(15)).await;
    assert_eq!(rev_job.state, ManagementJobState::Failed, "{rev_job:?}");
    assert_eq!(
        rev_job.error_code.as_deref(),
        Some("source_revoked"),
        "{rev_job:?}"
    );
    assert_eq!(rev_job.step, "private_input_redacted");
    assert_eq!(rev_job.owner_actor, "removed-admin-revoked");
    assert_eq!(rev_owner, "removed-admin-revoked");
    assert!(
        !data_dir.join("backups").join("revoked-backup").exists(),
        "revoked backup.create job must never run"
    );

    // (c) Capacity bound (ConcurrentManagementDispatch = 1) still enforced:
    // place a live Running job in an unconfigured namespace to occupy the sole
    // instance-wide dispatch slot, recover a removed actor's Queued job in a
    // configured namespace, confirm it stays Queued while occupied, then close
    // the blocker and confirm the retry loop finishes the removed actor's job.
    let holder_ctx = Context::new("ns-cap-holder", "holder-admin", Role::Admin).expect("holder");
    let target_old = Context::new("ns-cap-target", "removed-cap-admin", Role::Admin)
        .expect("target removed admin");
    let target_cur = Context::new("ns-cap-target", "current-cap-admin", Role::Admin)
        .expect("target current admin");
    {
        let mut session = store.session().await.expect("cap watermark session");
        session
            .bump_watermark(&holder_ctx, &hash(b"wm-cap-holder"))
            .await
            .expect("holder wm");
        session
            .bump_watermark(&target_old, &hash(b"wm-cap-target"))
            .await
            .expect("target wm");
        session.commit().await.expect("commit cap watermarks");
    }

    let now_secs = evo_core::now().expect("now");
    let holder_job_id = stable_id("management-job", &holder_ctx, "meta.start", "cap-holder");
    let holder_input_id = stable_id("management-input", &holder_ctx, "meta.start", "cap-holder");
    let holder_running: ManagementJobV2 = serde_json::from_value(json!({
        "id": holder_job_id.clone(),
        "schema_version": "rsia.management_job.v2",
        "operation": "meta.start",
        "request_key": "cap-holder",
        "payload_digest": hash(b"cap-holder"),
        "owner_actor": holder_ctx.actor(),
        "owner_role": holder_ctx.role(),
        "state": ManagementJobState::Running,
        "step": "claimed",
        "private_input_ref": holder_input_id,
        "result": Value::Null,
        "error_code": Value::Null,
        "cancel_requested": false,
        "lease_token": hash(b"holder-lease"),
        "lease_until": now_secs + 60,
        "generation": 1,
        "diagnostics": [],
        "created_at": now_secs,
    }))
    .expect("holder running job");
    {
        let mut session = store.session().await.expect("put holder");
        session
            .put(
                &holder_ctx,
                "job",
                &holder_job_id,
                holder_ctx.actor(),
                &holder_running,
            )
            .await
            .expect("put running holder");
        session.commit().await.expect("commit running holder");
    }

    let cap_target_job_id = persist_unclaimed_job(
        &store,
        &target_old,
        "backup.create",
        json!({
            "schema_version": "rsia.management.backup_create.v1",
            "request_key": "mt12-cap-target-key",
            "relative_name": "mt12-cap-target-backup",
        }),
    )
    .await;

    let cap_dispatcher =
        ManagementDispatcher::new(store.clone(), vec![target_cur]).expect("cap dispatcher");
    assert_eq!(
        cap_dispatcher.recover_pending().await.expect("recover cap"),
        1
    );

    // Wait past one retry interval (200ms) and confirm the job stays Queued
    // while the instance-wide dispatch slot is occupied.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let (_, still_queued) = read_job_row_readonly(&db_path, "ns-cap-target", &cap_target_job_id)
        .await
        .expect("cap target row");
    assert_eq!(
        still_queued.state,
        ManagementJobState::Queued,
        "removed actor job must defer under occupied ConcurrentManagementDispatch capacity"
    );
    assert_eq!(still_queued.generation, 0);

    // Release the occupied slot and verify the retry loop drains the job.
    let mut holder_closed = holder_running;
    holder_closed.state = ManagementJobState::Succeeded;
    holder_closed.step = "finished".into();
    holder_closed.lease_token = None;
    holder_closed.lease_until = 0;
    holder_closed.finished_at = Some(evo_core::now().expect("now"));
    {
        let mut session = store.session().await.expect("close holder");
        session
            .put(
                &holder_ctx,
                "job",
                &holder_job_id,
                holder_ctx.actor(),
                &holder_closed,
            )
            .await
            .expect("put closed holder");
        session.commit().await.expect("commit closed holder");
    }

    let (cap_owner, cap_done) = wait_job_terminal_readonly(
        &db_path,
        "ns-cap-target",
        &cap_target_job_id,
        Duration::from_secs(15),
    )
    .await;
    assert_eq!(
        cap_done.state,
        ManagementJobState::Succeeded,
        "{cap_done:?}"
    );
    assert_eq!(cap_done.owner_actor, "removed-cap-admin");
    assert_eq!(cap_done.owner_role, Role::Admin);
    assert_eq!(cap_owner, "removed-cap-admin");

    store.close().await;
}

fn harden_data_dir(dir: &Path) {
    fs::set_permissions(dir, Permissions::from_mode(0o700)).expect("chmod dir");
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            harden_data_dir(&path);
        } else if path.is_file() {
            fs::set_permissions(&path, Permissions::from_mode(0o600)).expect("chmod file");
        }
    }
}

async fn persist_terminal_succeeded_job(
    store: &Store,
    ctx: &Context,
    operation: &str,
    request_key: &str,
) -> String {
    let job_id = stable_id("management-job", ctx, operation, request_key);
    let private_id = stable_id("management-input", ctx, operation, request_key);
    let now_secs = evo_core::now().expect("now");
    let finished: ManagementJobV2 = serde_json::from_value(json!({
        "id": job_id.clone(),
        "schema_version": "rsia.management_job.v2",
        "operation": operation,
        "request_key": request_key,
        "payload_digest": hash(request_key.as_bytes()),
        "owner_actor": ctx.actor(),
        "owner_role": ctx.role(),
        "state": ManagementJobState::Succeeded,
        "step": "finished",
        "private_input_ref": private_id,
        "result": Value::Null,
        "error_code": Value::Null,
        "cancel_requested": false,
        "lease_token": Value::Null,
        "lease_until": 0,
        "generation": 1,
        "diagnostics": [],
        "created_at": now_secs,
        "finished_at": now_secs,
    }))
    .expect("terminal job");
    let mut session = store.session().await.expect("session");
    session
        .put(ctx, "job", &job_id, ctx.actor(), &finished)
        .await
        .expect("put terminal job");
    session.commit().await.expect("commit terminal job");
    job_id
}

async fn tamper_job_physical_owner(db_path: &Path, namespace: &str, job_id: &str, new_owner: &str) {
    let mut conn = SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(db_path)
            .read_only(false),
    )
    .await
    .expect("connect rw sqlite");
    let updated =
        sqlx::query("UPDATE objects SET owner = ? WHERE namespace = ? AND kind = 'job' AND id = ?")
            .bind(new_owner)
            .bind(namespace)
            .bind(job_id)
            .execute(&mut conn)
            .await
            .expect("tamper objects.owner")
            .rows_affected();
    assert_eq!(updated, 1, "expected exactly 1 tampered job row");
    conn.close().await.expect("close rw sqlite");
}

#[tokio::test]
async fn mt12_recovery_skips_terminal_binding_mismatch_and_refuses_non_terminal_with_job_id() {
    // -------------------------------------------------------------------------
    // Part A1: Terminal row with tampered physical objects.owner is skipped,
    // counted, and logged at startup without blocking recovery/reconciliation
    // of remaining pre-crash Running jobs.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("term-mismatch-owner");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");
        let ns = "mt12-term-mismatch";
        let old_admin = Context::new(ns, "removed-term-admin", Role::Admin).expect("old admin");

        let (bad_term_id, ok_term_id, running_id) = {
            let store = Store::open(&db_path).await.expect("open store");
            {
                let mut session = store.session().await.expect("wm session");
                session
                    .bump_watermark(&old_admin, &hash(b"wm-term-mismatch"))
                    .await
                    .expect("bump watermark");
                session.commit().await.expect("commit wm");
            }
            let bad_term =
                persist_terminal_succeeded_job(&store, &old_admin, "backup.create", "term-bad-1")
                    .await;
            let ok_term =
                persist_terminal_succeeded_job(&store, &old_admin, "backup.create", "term-ok-1")
                    .await;
            let now_secs = evo_core::now().expect("now");
            let run_key = "term-mismatch-live-running";
            let run_id = stable_id("management-job", &old_admin, "backup.create", run_key);
            let run_input_id = stable_id("management-input", &old_admin, "backup.create", run_key);
            let running_job: ManagementJobV2 = serde_json::from_value(json!({
                "id": run_id.clone(),
                "schema_version": "rsia.management_job.v2",
                "operation": "backup.create",
                "request_key": run_key,
                "payload_digest": hash(run_key.as_bytes()),
                "owner_actor": old_admin.actor(),
                "owner_role": old_admin.role(),
                "state": ManagementJobState::Running,
                "step": "claimed",
                "private_input_ref": run_input_id,
                "result": Value::Null,
                "error_code": Value::Null,
                "cancel_requested": false,
                "lease_token": hash(b"term-mismatch-run-lease"),
                "lease_until": now_secs + 60,
                "generation": 1,
                "diagnostics": [],
                "created_at": now_secs,
            }))
            .expect("running job");
            {
                let mut session = store.session().await.expect("run job session");
                session
                    .put(&old_admin, "job", &run_id, old_admin.actor(), &running_job)
                    .await
                    .expect("put running job");
                session.commit().await.expect("commit running job");
            }
            store.close().await;
            (bad_term, ok_term, run_id)
        };
        assert_ne!(bad_term_id, ok_term_id);
        tamper_job_physical_owner(&db_path, ns, &bad_term_id, "corrupt-terminal-owner").await;
        harden_data_dir(&data_dir);

        let log = scratch.0.join("serve.stderr");
        let out = scratch.0.join("serve.stdout");
        let mut cmd = base_rsia_command(&scratch.0);
        cmd.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", "MT12-TERM-MISMATCH-AGENT-0001")
        .stdout(File::create(&out).expect("stdout"))
        .stderr(File::create(&log).expect("stderr"));
        let mut serve = ServerChild(cmd.spawn().expect("spawn serve"));
        let _base = wait_for_listening_addr(&mut serve, &log).await;

        let skipped_events = stderr_json_events(
            &log,
            "management_recovery_skipped_terminal_binding_mismatches",
        );
        assert_eq!(
            skipped_events.len(),
            1,
            "expected one skipped terminal mismatch summary line; got {skipped_events:?}"
        );
        assert_eq!(skipped_events[0]["skipped_count"], 1);
        assert_eq!(skipped_events[0]["by_namespace"][ns], 1);

        let unconfigured_events =
            stderr_json_events(&log, "management_recovery_unconfigured_actor_job");
        assert!(
            unconfigured_events.iter().any(|entry| {
                entry["job_id"] == running_id
                    && entry["namespace"] == ns
                    && entry["owner_actor"] == "removed-term-admin"
                    && entry["owner_role"] == "admin"
                    && entry["operation"] == "backup.create"
                    && entry["state"] == "running"
            }),
            "expected removed-actor startup log for {running_id}; got {unconfigured_events:?}"
        );

        let (owner, done) =
            wait_job_terminal_readonly(&db_path, ns, &running_id, Duration::from_secs(15)).await;
        assert_eq!(done.state, ManagementJobState::Blocked, "{done:?}");
        assert_eq!(
            done.error_code.as_deref(),
            Some("backup_publication_unverified"),
            "{done:?}"
        );
        assert_eq!(owner, "removed-term-admin");
        assert_eq!(done.owner_actor, "removed-term-admin");
        assert_eq!(done.owner_role, Role::Admin);
        serve.kill_and_wait();
    }

    // -------------------------------------------------------------------------
    // Part A2: Terminal row with invalid actor identifier (rejected by
    // reconstruct_persisted_job_context while keeping physical owner equal to
    // body.owner_actor) is skipped, counted, and logged at startup while a
    // remaining pre-crash Queued job claims and drains to Succeeded.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("term-mismatch-queued");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");
        let ns = "mt12-term-mismatch-q";
        let old_admin = Context::new(ns, "removed-term-admin", Role::Admin).expect("old admin");

        let (ok_term_id, queued_id) = {
            let store = Store::open(&db_path).await.expect("open store");
            {
                let mut session = store.session().await.expect("wm session");
                session
                    .bump_watermark(&old_admin, &hash(b"wm-term-mismatch-q"))
                    .await
                    .expect("bump watermark");
                session.commit().await.expect("commit wm");
            }
            let ok_term =
                persist_terminal_succeeded_job(&store, &old_admin, "backup.create", "term-ok-2")
                    .await;
            let queued = persist_unclaimed_job(
                &store,
                &old_admin,
                "backup.create",
                json!({
                    "schema_version": "rsia.management.backup_create.v1",
                    "request_key": "term-mismatch-live-backup",
                    "relative_name": "term-mismatch-live-backup",
                }),
            )
            .await;
            store.close().await;
            (ok_term, queued)
        };
        assert_ne!(ok_term_id, queued_id);

        {
            let now_secs = evo_core::now().expect("now");
            let bad_id = "management-job-badterm00000000000000001";
            let bad_body = json!({
                "id": bad_id,
                "schema_version": "rsia.management_job.v2",
                "operation": "backup.create",
                "request_key": "bad-term-invalid-actor",
                "payload_digest": hash(b"bad-term-invalid-actor"),
                "owner_actor": "invalid actor",
                "owner_role": Role::Admin,
                "state": ManagementJobState::Succeeded,
                "step": "finished",
                "private_input_ref": "management-input-badterm00000000000000001",
                "result": Value::Null,
                "error_code": Value::Null,
                "cancel_requested": false,
                "lease_token": Value::Null,
                "lease_until": 0,
                "generation": 1,
                "diagnostics": [],
                "created_at": now_secs,
                "finished_at": now_secs,
            })
            .to_string();
            let mut conn = SqliteConnection::connect_with(
                &SqliteConnectOptions::new()
                    .filename(&db_path)
                    .read_only(false),
            )
            .await
            .expect("connect rw sqlite");
            sqlx::query("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,?,?,?)")
                .bind(ns)
                .bind("job")
                .bind(bad_id)
                .bind("invalid actor")
                .bind(bad_body)
                .execute(&mut conn)
                .await
                .expect("insert terminal row with invalid actor identifier");
            conn.close().await.expect("close rw sqlite");
        }
        harden_data_dir(&data_dir);

        let log = scratch.0.join("serve.stderr");
        let out = scratch.0.join("serve.stdout");
        let mut cmd = base_rsia_command(&scratch.0);
        cmd.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", "MT12-TERM-MISMATCH-AGENT-0002")
        .stdout(File::create(&out).expect("stdout"))
        .stderr(File::create(&log).expect("stderr"));
        let mut serve = ServerChild(cmd.spawn().expect("spawn serve"));
        let _base = wait_for_listening_addr(&mut serve, &log).await;

        let skipped_events = stderr_json_events(
            &log,
            "management_recovery_skipped_terminal_binding_mismatches",
        );
        assert_eq!(
            skipped_events.len(),
            1,
            "expected one skipped terminal mismatch summary line; got {skipped_events:?}"
        );
        assert_eq!(skipped_events[0]["skipped_count"], 1);
        assert_eq!(skipped_events[0]["by_namespace"][ns], 1);

        let unconfigured_events =
            stderr_json_events(&log, "management_recovery_unconfigured_actor_job");
        assert!(
            unconfigured_events.iter().any(|entry| {
                entry["job_id"] == queued_id
                    && entry["namespace"] == ns
                    && entry["owner_actor"] == "removed-term-admin"
                    && entry["owner_role"] == "admin"
                    && entry["operation"] == "backup.create"
                    && entry["state"] == "queued"
            }),
            "expected removed-actor startup log for {queued_id}; got {unconfigured_events:?}"
        );

        let (owner, done) =
            wait_job_terminal_readonly(&db_path, ns, &queued_id, Duration::from_secs(15)).await;
        assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
        assert_eq!(owner, "removed-term-admin");
        assert_eq!(done.owner_actor, "removed-term-admin");
        assert_eq!(done.owner_role, Role::Admin);
        assert!(
            data_dir
                .join("backups")
                .join("term-mismatch-live-backup")
                .join("rsia.sqlite3")
                .exists(),
            "queued backup.create job must finish Succeeded after skipping bad terminal row"
        );
        serve.kill_and_wait();
    }

    // -------------------------------------------------------------------------
    // Part B: Non-terminal row with mismatched physical binding still refuses
    // startup and includes both namespace and job_id in the refusal diagnostic.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("nonterm-mismatch");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");
        let ns = "ns-bad-bind";
        let admin = Context::new(ns, "service-admin", Role::Admin).expect("admin");

        let bad_live_id = {
            let store = Store::open(&db_path).await.expect("open store");
            {
                let mut session = store.session().await.expect("wm session");
                session
                    .bump_watermark(&admin, &hash(b"wm-bad-bind"))
                    .await
                    .expect("bump watermark");
                session.commit().await.expect("commit wm");
            }
            let live_id = persist_unclaimed_job(
                &store,
                &admin,
                "backup.create",
                json!({
                    "schema_version": "rsia.management.backup_create.v1",
                    "request_key": "bad-bind-live-backup",
                    "relative_name": "bad-bind-live-backup",
                }),
            )
            .await;
            store.close().await;
            live_id
        };
        tamper_job_physical_owner(&db_path, ns, &bad_live_id, "corrupt-live-owner").await;

        // Direct dispatcher check.
        {
            let store = Store::open(&db_path).await.expect("reopen store");
            let dispatcher =
                ManagementDispatcher::new(store.clone(), vec![admin.clone()]).expect("dispatcher");
            let err = dispatcher
                .recover_pending()
                .await
                .expect_err("non-terminal binding mismatch must refuse recovery");
            match err {
                Error::Conflict(reason) => {
                    assert!(
                        reason.contains("management job physical binding differs"),
                        "unexpected conflict reason: {reason}"
                    );
                    assert!(
                        reason.contains(ns),
                        "conflict reason must include namespace {ns}: {reason}"
                    );
                    assert!(
                        reason.contains(&bad_live_id),
                        "conflict reason must include job_id {bad_live_id}: {reason}"
                    );
                }
                other => panic!("expected Conflict, got {other:?}"),
            }
            store.close().await;
        }

        // Live rsia serve startup check: must exit non-zero without listening,
        // naming both namespace and job_id on stderr.
        harden_data_dir(&data_dir);
        let output = base_rsia_command(&scratch.0)
            .args([
                "serve",
                "--bind",
                "127.0.0.1:0",
                "--namespace",
                ns,
                "--data",
            ])
            .arg(&db_path)
            .env("RSIA_HTTP_TOKEN", "MT12-BAD-BIND-AGENT-0001")
            .output()
            .expect("run rsia serve");
        assert!(
            !output.status.success(),
            "rsia serve must refuse startup on non-terminal binding mismatch"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("rsia http listening on "),
            "server must not bind HTTP on refusal: {stderr}"
        );
        assert!(
            stderr.contains(ns) && stderr.contains(&bad_live_id),
            "startup refusal stderr must include namespace {ns} and job_id {bad_live_id}: {stderr}"
        );
    }
}

struct GatedLoopbackState {
    hold: bool,
    released_calls: usize,
    total_arrived: usize,
    fail_shape_calls: BTreeSet<usize>,
}

struct GatedLoopbackReflection {
    endpoint: String,
    model: String,
    state: Arc<(Mutex<GatedLoopbackState>, Condvar)>,
    arrived: Arc<AtomicUsize>,
}

impl GatedLoopbackReflection {
    fn spawn(model: &str, fail_shape_calls: impl IntoIterator<Item = usize>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().expect("local addr")
        );
        let state = Arc::new((
            Mutex::new(GatedLoopbackState {
                hold: true,
                released_calls: 0,
                total_arrived: 0,
                fail_shape_calls: fail_shape_calls.into_iter().collect(),
            }),
            Condvar::new(),
        ));
        let arrived = Arc::new(AtomicUsize::new(0));
        let state_bg = Arc::clone(&state);
        let arrived_bg = Arc::clone(&arrived);
        let model_name = model.to_owned();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let state_conn = Arc::clone(&state_bg);
                let arrived_conn = Arc::clone(&arrived_bg);
                let model_conn = model_name.clone();
                std::thread::spawn(move || {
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
                                break serde_json::from_slice(&bytes[pos + 4..pos + 4 + len])
                                    .expect("request json");
                            }
                        }
                    };
                    let call_index = {
                        let (lock, cvar) = &*state_conn;
                        let mut guard = lock.lock().expect("lock");
                        guard.total_arrived += 1;
                        let idx = guard.total_arrived;
                        arrived_conn.store(idx, Ordering::SeqCst);
                        cvar.notify_all();
                        while guard.hold && guard.released_calls < idx {
                            guard = cvar.wait(guard).expect("wait");
                        }
                        idx
                    };
                    let fail_shape = {
                        let (lock, _) = &*state_conn;
                        lock.lock()
                            .expect("lock")
                            .fail_shape_calls
                            .contains(&call_index)
                    };
                    let answer = if fail_shape {
                        "not-json".to_owned()
                    } else {
                        let batch: Value = serde_json::from_str(
                            req["messages"][1]["content"].as_str().expect("batch text"),
                        )
                        .expect("batch json");
                        let source = batch["source_closure"][0].clone();
                        let (id, field, text, counterexamples) =
                            match batch["id"].as_str().expect("batch id") {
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
                        json!([{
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
                        .to_string()
                    };
                    let body = json!({
                        "id": format!("chatcmpl-{model_conn}-{call_index}"),
                        "model": &model_conn,
                        "choices": [{"message": {"content": answer}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 8},
                    })
                    .to_string();
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        Self {
            endpoint,
            model: model.into(),
            state,
            arrived,
        }
    }

    fn count(&self) -> usize {
        self.arrived.load(Ordering::SeqCst)
    }

    async fn wait_for_arrived(&self, target: usize, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.count() >= target {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "timed out waiting for loopback model request #{target}; current={}",
            self.count()
        );
    }

    fn release_up_to(&self, call_index: usize) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock.lock().expect("lock");
        if guard.released_calls < call_index {
            guard.released_calls = call_index;
        }
        cvar.notify_all();
    }
}

async fn seed_formal_step_world_for_cancel(
    store: &Store,
    ns: &str,
    server: &GatedLoopbackReflection,
) -> (Value, String) {
    let admin = Context::new(ns, "service-admin", Role::Admin).expect("admin");
    let grader = Context::new(ns, "serve-formal-grader", Role::Evaluator).expect("grader");
    let host_ctx = Context::new(ns, "serve-host", Role::Host).expect("host");
    let formal_worker = "serve-formal-worker";
    let formal_executor = "rsia-engine-dev-executor";
    let formal_grader = "rsia-engine-dev-grader";

    let service_id = "mt12-readd-refl-svc";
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
        "timeout_ms": 30_000,
        "price": {
            "currency": "USD",
            "input_micros_per_mtok": 1_500_000,
            "output_micros_per_mtok": 2_000_000,
        },
        "sampling_support": ["temperature_zero_v1"],
        "declared_default_effort": null,
    }))
    .expect("parse register") else {
        panic!("expected register request");
    };
    let rec = registration_record(ns, &desc, &transport_code_digest()).expect("reg record");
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
            "namespace": ns,
            "sampling_profile": "temperature_zero_v1",
            "stages": stages,
        }),
        ns,
    )
    .expect("policy");
    let mut prices = BTreeMap::new();
    prices.insert(
        service_id.to_owned(),
        ServicePrice {
            input_micros_per_mtok: 1_500_000,
            output_micros_per_mtok: 2_000_000,
        },
    );
    let pricing_version = price_set_version(&policy, &prices).expect("pricing version");

    {
        let mut s = store.session().await.expect("session");
        s.insert_service_registration(
            &admin,
            service_id,
            &rec.registration_json,
            &rec.registration_digest,
            service_id,
            &hash(service_id.as_bytes()),
            1,
        )
        .await
        .expect("insert service");
        let bind_req = parse_routing_bind_request(&json!({
            "request_key": "mt12-readd-bind-0",
            "expected_current_binding_seq": 0,
            "policy": serde_json::to_value(&policy).expect("policy json"),
        }))
        .expect("parse bind");
        s.bind_routing_policy(&admin, &bind_req, &transport_code_digest(), 10)
            .await
            .expect("bind policy");
        s.commit().await.expect("commit routing");
    }

    let caps = HostCapabilities {
        available: BTreeSet::new(),
        granted: BTreeSet::new(),
    };
    let env_digest = hash(b"mt12-readd-env");
    let mut host_json = json!({
        "id": "",
        "schema_version": HOST_SCHEMA_V2,
        "namespace": ns,
        "host_id": "mt12-readd-host",
        "host_version": "1.0.0",
        "code_digest": "a".repeat(64),
        "grader_code_digest": "b".repeat(64),
        "host_uid": 22001,
        "grader_uid": 22002,
        "administrator_uid": 22003,
        "host_workspace": "/tmp/mt12-readd-host",
        "grader_workspace": "/tmp/mt12-readd-grader",
        "grader_credential_environment_key": "RSIA_FIXTURE_GRADER_KEY",
        "host_principal": hash(b"mt12-readd-host-principal"),
        "grader_principal": hash(b"mt12-readd-grader-principal"),
        "administrator_principal": hash(b"mt12-readd-admin-principal"),
        "worker_principal": hash(b"mt12-readd-worker-principal"),
        "credential_binding_digest": "0".repeat(64),
        "isolated_workspace_digest": hash(b"/tmp/mt12-readd-host"),
        "grader_workspace_digest": hash(b"/tmp/mt12-readd-grader"),
        "snapshot": {
            "schema_version": "rsia.system_snapshot.v3",
            "profile_id": "default",
            "host_id": "mt12-readd-host",
            "host_version": "1.0.0",
            "model_id": "disabled",
            "mandatory_context_digest": "c".repeat(64),
            "tools": [],
            "tool_source": evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
        },
        "capabilities": { "available": [], "granted": [] },
        "host_surface_digest": "d".repeat(64),
        "adapter_digest": "e".repeat(64),
        "authorized_by": "service-admin",
    });
    let mut host: RegisteredFormalHostV2 =
        serde_json::from_value(host_json.take()).expect("host v2");
    let mut set = RegisteredPrincipalSet {
        id: String::new(),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: ns.into(),
        host_registration_id: String::new(),
        version: 1,
        host: RegisteredPrincipal {
            uid: host.host_uid,
            actor: "mt12-readd-host-actor".into(),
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
            actor: "service-admin".into(),
            principal: host.administrator_principal.clone(),
            credential_digest: hash(b"admin-secret-0123456789012345678!"),
        },
        worker: RegisteredPrincipal {
            uid: 22004,
            actor: formal_worker.into(),
            principal: host.worker_principal.clone(),
            credential_digest: hash(b"worker-secret-012345678901234567!"),
        },
    };
    host.credential_binding_digest = set.credential_binding_digest_v2().expect("cred digest");
    host.id = host.recompute_id().expect("host id");
    set.host_registration_id = host.id.clone();
    set.id = format!("formal-principals-{}", host.id);
    set.validate_complete_host(&host).expect("validate host");
    let obs = json!({
        "id": set.id,
        "schema_version": "rsia.formal_principal_set_observation.v1",
        "namespace": ns,
        "host_digest": fingerprint(&host).expect("host fp"),
        "principals": set,
        "grader_pid": 42,
        "grader_uid": host.grader_uid,
        "grader_executable_digest": host.grader_code_digest,
        "grader_workspace": host.grader_workspace,
    });

    let v1_snapshot = SystemSnapshot {
        schema_version: "rsia.system_snapshot.v1".into(),
        profile_id: "default".into(),
        host_id: "mt12-readd-host".into(),
        host_version: "1.0.0".into(),
        model_id: "disabled".into(),
        tools: vec![],
        mandatory_context_digest: "c".repeat(64),
    };
    let v1_host = RegisteredFormalHost {
        id: "mt12-readd-host-v1".into(),
        schema_version: HOST_SCHEMA.into(),
        namespace: ns.into(),
        host_id: v1_snapshot.host_id.clone(),
        host_version: v1_snapshot.host_version.clone(),
        code_digest: "a".repeat(64),
        grader_code_digest: "b".repeat(64),
        host_uid: 22001,
        grader_uid: 22002,
        administrator_uid: 22003,
        host_workspace: "/tmp/mt12-readd-host".into(),
        grader_workspace: "/tmp/mt12-readd-grader".into(),
        grader_credential_environment_key: "RSIA_FIXTURE_GRADER_KEY".into(),
        host_principal: hash(b"mt12-readd-host-principal"),
        grader_principal: hash(b"mt12-readd-grader-principal"),
        administrator_principal: hash(b"mt12-readd-admin-principal"),
        worker_principal: hash(b"mt12-readd-worker-principal"),
        credential_binding_digest: hash(b"mt12-readd-config-only"),
        isolated_workspace_digest: hash(b"/tmp/mt12-readd-host"),
        grader_workspace_digest: hash(b"/tmp/mt12-readd-grader"),
        snapshot: v1_snapshot.clone(),
        capabilities: caps.clone(),
        host_surface_digest: "d".repeat(64),
        adapter_digest: "e".repeat(64),
        authorized_by: "service-admin".into(),
    };
    let provider = RegisteredExternalProvider {
        id: "mt12-readd-provider".into(),
        schema_version: PROVIDER_SCHEMA.into(),
        namespace: ns.into(),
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
        authorized_by: "service-admin".into(),
    };
    let empty_skill = SkillSnapshot::empty();
    let frozen = FrozenCompilerProfile {
        id: "mt12-readd-profile".into(),
        schema_version: PROFILE_SCHEMA.into(),
        namespace: ns.into(),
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
        authorized_by: "service-admin".into(),
    };
    let root = EmptyRootAuthorization {
        id: "mt12-readd-root".into(),
        schema_version: ROOT_SCHEMA.into(),
        namespace: ns.into(),
        profile_registration_id: frozen.id.clone(),
        profile_digest: fingerprint(&frozen).expect("frozen fp"),
        host_registration_id: v1_host.id.clone(),
        skill: empty_skill.clone(),
        strategy: empty_root_strategy(),
        authorized_by: "service-admin".into(),
    };
    let profile = Profile {
        id: "default".into(),
        evolution_enabled: true,
        parent_digest: root.digest().expect("root digest"),
        baseline_digest: frozen.baseline_digest().expect("baseline digest"),
    };

    {
        let mut s = store.session().await.expect("session");
        s.put(&admin, "artifact", &host.id, admin.actor(), &host)
            .await
            .expect("put host");
        let host_op = format!(
            "formal.admin.content.v1.{}",
            fingerprint(&(ns, "artifact", host.id.as_str())).expect("host fp")
        );
        let host_ent = fingerprint(&(
            ns,
            "artifact",
            host.id.as_str(),
            content_digest(&host).expect("host digest"),
        ))
        .expect("host ent");
        s.audit(&admin, &host_op, &host_ent)
            .await
            .expect("audit host");
        s.put(&admin, "artifact", &set.id, admin.actor(), &obs)
            .await
            .expect("put obs");
        let obs_fp = fingerprint(&(ns, "artifact", set.id.as_str())).expect("obs fp");
        let obs_ent = fingerprint(&(
            ns,
            "artifact",
            set.id.as_str(),
            content_digest(&obs).expect("obs digest"),
        ))
        .expect("obs ent");
        s.audit(
            &admin,
            &format!("formal.admin.content.v1.{obs_fp}"),
            &obs_ent,
        )
        .await
        .expect("audit obs admin");
        s.audit(
            &grader,
            &format!("formal.evaluator.content.v1.{obs_fp}"),
            &obs_ent,
        )
        .await
        .expect("audit obs grader");
        s.commit().await.expect("commit host");
    }
    FormalRegistry::register_host(&admin, store, v1_host)
        .await
        .expect("register v1 host");
    FormalRegistry::register_provider(&admin, store, provider)
        .await
        .expect("register provider");
    FormalRegistry::freeze_profile(&admin, store, frozen.clone())
        .await
        .expect("freeze profile");
    FormalRegistry::authorize_empty_root(&admin, store, root.clone())
        .await
        .expect("authorize empty root");

    for (id, family, outcome) in [
        ("run-readd-failure", "family-a", TraceOutcome::TaskFailure),
        ("run-readd-success", "family-b", TraceOutcome::Success),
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
        .expect("store trace");
    }
    let selection = SourceSelection {
        roots: vec![],
        run_ids: vec!["run-readd-failure".into(), "run-readd-success".into()],
        purpose: Purpose::Development,
        allow_model_excerpts: true,
    };
    store_source_selection(store, &host_ctx, &selection)
        .await
        .expect("store selection");

    let template = SkillEditBatch {
        schema_version: SKILL_EDIT_SCHEMA.into(),
        compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
        namespace: ns.into(),
        profile_id: "default".into(),
        skill_id: "skill-a".into(),
        skill_version: "v1".into(),
        input_digest: skill_snapshot_digest(&empty_skill).expect("empty digest"),
        approved_parent_digest: profile.parent_digest.clone(),
        safe_baseline_digest: profile.baseline_digest.clone(),
        evidence: EvidenceClosure {
            support: vec![],
            counterexamples: vec![],
            dependencies: vec![],
        },
        edits: vec![],
    };
    let template_ref = format!("edtpl-{}", fingerprint(&template).expect("tpl fp"));
    let patch_ref = format!(
        "imppatch-{}",
        fingerprint(&ImproverPatch::default()).expect("patch fp")
    );
    let source_selection_ref = format!("optgrant-{}", fingerprint(&selection).expect("sel fp"));
    {
        let mut s = store.session().await.expect("session");
        s.bump_watermark(&admin, &hash(b"mt12-readd-wm"))
            .await
            .expect("watermark");
        s.put(&admin, "artifact", &template_ref, admin.actor(), &template)
            .await
            .expect("put tpl");
        s.put(
            &admin,
            "artifact",
            &patch_ref,
            admin.actor(),
            &ImproverPatch::default(),
        )
        .await
        .expect("put patch");
        s.commit().await.expect("commit refs");
    }

    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "mt12-readd-root-budget".into(),
                billing_scope: "mt12-readd-scope".into(),
                allowed_namespaces: vec![ns.into()],
                currency: "USD".into(),
                pricing_version: pricing_version.clone(),
                payment_subject: "mt12-readd-fixture".into(),
                authorization_receipt_digest: hash(b"mt12-readd-receipt"),
                per_call_cap_micros: 100_000,
                total_limit_micros: 2_000_000,
                created_at: 1,
            },
        )
        .await
        .expect("authorize budget");

    let selector = json!({"template":"F","layer_count":2,"key_type":"B","placement":"E","seed":1});
    let (catalog_profile, materials) = build_descriptive_catalog().expect("catalog");
    let case = generate_case(parse_case_selector(&selector).expect("sel")).expect("case");
    let cluster_id = catalog_profile
        .registered_cluster_id_against(&materials, case.task_id())
        .expect("cluster");
    for control_id in ["mt12-readd-ctl", "mt12-readd-holder-ctl"] {
        let control = ConfigProjectionControlV1::registered(
            control_id,
            ns,
            "mt12-readd-scope",
            "mt12-readd-root-budget",
            formal_executor,
            formal_grader,
            formal_worker,
            "mt12-readd-manifest",
            vec![
                ConfigProjectionTaskV1::registered(cluster_id.clone(), selector.clone())
                    .expect("task"),
            ],
            env_digest.clone(),
            hash(b"rules"),
            hash(b"tools"),
            vec![],
            1,
        )
        .expect("control");
        register_config_projection_control(&admin, store, control)
            .await
            .expect("register control");
    }

    let compiler = CompilerInputRequest {
        profile,
        search_parent: empty_skill.clone(),
        baseline: empty_skill,
        search_parent_strategy: root.strategy.clone(),
        expected_parent_strategy_digest: None,
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: caps,
        environment_digest: env_digest,
        purpose: Purpose::Development,
        revoke_watermark: 1,
    };
    {
        let mut s = store.session().await.expect("session");
        compile_current_in_session(
            &mut s,
            &admin,
            &compiler,
            &SkillPatch::default(),
            &ImproverPatch::default(),
        )
        .await
        .expect("compile zero skill");
        s.commit().await.expect("commit zero skill");
    }

    let base_req = json!({
        "schema_version": evo_engine::compiler_derivation::OPTIMIZATION_STEP_V2_SCHEMA,
        "profile_id": compiler.profile.id,
        "source_selection_ref": source_selection_ref,
        "edit_template_ref": template_ref,
        "improver_patch_ref": patch_ref,
        "development_control_id": "mt12-readd-ctl",
    });
    (base_req, pricing_version)
}

async fn wait_job_state_readonly(
    db_path: &Path,
    namespace: &str,
    job_id: &str,
    expected_state: ManagementJobState,
    require_optimization_call: bool,
    require_pending_terminal: bool,
    timeout: Duration,
) -> ManagementJobV2 {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some((_, job)) = read_job_row_readonly(db_path, namespace, job_id).await
            && job.state == expected_state
            && (!require_optimization_call
                || job
                    .optimization
                    .as_ref()
                    .is_some_and(|opt| !opt.calls.is_empty()))
            && (!require_pending_terminal || job.pending_terminal_state.is_some())
        {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let last = read_job_row_readonly(db_path, namespace, job_id).await;
    panic!(
        "job {job_id} in {namespace} did not reach state {expected_state:?} (require_pending_terminal={require_pending_terminal}) within {timeout:?}; last={last:?}"
    );
}

/// Verifies that a removed admin token can be re-added under the exact same
/// `(namespace, actor, role)` with a fresh token to inspect and cancel both a
/// running and a queued `optimization.step` job without any further model
/// dispatches, together with an uncanceled positive control proving batch #2
/// is otherwise dispatched.
///
/// Precondition: `ConfigProjection` `optimization.step` runs inside
/// `OwnedConfigWorkspace`, which requires a non-root effective UID (`euid != 0`;
/// running as root refuses execution with `optimization_backend_unconfigured`)
/// and a `0700` data directory (`0600` files).
#[tokio::test]
async fn mt12_removed_token_readded_same_actor_role_cancels_with_zero_new_dispatches() {
    use std::os::unix::fs::MetadataExt;

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("reqwest client");

    let scratch = Scratch::new("readd-cancel");
    let effective_uid = fs::metadata(&scratch.0).expect("scratch metadata").uid();
    assert_ne!(
        effective_uid, 0,
        "optimization.step with ConfigProjection requires a non-root UID (uid 0 yields optimization_backend_unconfigured) and a 0700 data directory; run this test as a non-root user"
    );

    // -------------------------------------------------------------------------
    // Positive control: in the exact same seeded optimization.step world without
    // cancellation, releasing reflection batch #1 deterministically triggers
    // reflection batch #2 (call #2 arrives at GatedLoopbackReflection).
    // -------------------------------------------------------------------------
    {
        let ctrl_data_dir = scratch.0.join("ctrl-data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&ctrl_data_dir)
            .expect("create ctrl data dir");
        let ctrl_db = ctrl_data_dir.join("rsia.sqlite3");
        let ctrl_ns = "mt12-readd-ctrl-ns";
        let ctrl_agent = "MT12-CTRL-AGENT-TOKEN-----0001";
        let ctrl_admin = "MT12-CTRL-ADMIN-TOKEN-----0002";

        let ctrl_server = GatedLoopbackReflection::spawn("mt12-readd-ctrl-refl", []);
        let (ctrl_base_req, _) = {
            let store = Store::open(&ctrl_db).await.expect("open ctrl store");
            let seeded = seed_formal_step_world_for_cancel(&store, ctrl_ns, &ctrl_server).await;
            store.close().await;
            seeded
        };
        harden_data_dir(&ctrl_data_dir);

        let ctrl_log = scratch.0.join("ctrl-serve.stderr");
        let ctrl_out = scratch.0.join("ctrl-serve.stdout");
        let mut ctrl_cmd = base_rsia_command(&scratch.0);
        ctrl_cmd
            .args([
                "serve",
                "--bind",
                "127.0.0.1:0",
                "--namespace",
                ctrl_ns,
                "--data",
            ])
            .arg(&ctrl_db)
            .env("RSIA_HTTP_TOKEN", ctrl_agent)
            .env("RSIA_ADMIN_TOKEN", ctrl_admin)
            .stdout(File::create(&ctrl_out).expect("ctrl stdout"))
            .stderr(File::create(&ctrl_log).expect("ctrl stderr"));
        let mut ctrl_serve = ServerChild(ctrl_cmd.spawn().expect("spawn ctrl serve"));
        let ctrl_base = wait_for_listening_addr(&mut ctrl_serve, &ctrl_log).await;

        let mut req = ctrl_base_req;
        req["request_key"] = json!("readd-positive-control-step");
        let resp = client
            .post(format!("{ctrl_base}/v1/manage/optimization.step"))
            .bearer_auth(ctrl_admin)
            .json(&req)
            .send()
            .await
            .expect("submit positive control step");
        assert_eq!(resp.status().as_u16(), 200);
        let ctrl_job_id = resp.json::<Value>().await.expect("ctrl job json")["id"]
            .as_str()
            .expect("ctrl job id")
            .to_owned();

        // Batch #1 arrives and blocks on the loopback gate; releasing call #1
        // without cancellation must dispatch batch #2 (call #2).
        ctrl_server
            .wait_for_arrived(1, Duration::from_secs(15))
            .await;
        ctrl_server.release_up_to(1);
        ctrl_server
            .wait_for_arrived(2, Duration::from_secs(15))
            .await;
        ctrl_server.release_up_to(16);

        let (_, ctrl_done) =
            wait_job_terminal_readonly(&ctrl_db, ctrl_ns, &ctrl_job_id, Duration::from_secs(30))
                .await;
        assert_eq!(
            ctrl_done.state,
            ManagementJobState::Succeeded,
            "uncanceled positive control must succeed (check non-root UID & 0700 data dir): {ctrl_done:?}"
        );
        assert!(
            ctrl_server.count() >= 2,
            "uncanceled optimization.step must dispatch batch #2; count={}",
            ctrl_server.count()
        );
        ctrl_serve.kill_and_wait();
    }

    // -------------------------------------------------------------------------
    // Main scenario: deterministic gate via GatedLoopbackReflection + SQLite
    // Draining concurrency slot invariant (zero timing/size assumptions).
    // -------------------------------------------------------------------------
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&data_dir)
        .expect("create data dir");
    let db_path = data_dir.join("rsia.sqlite3");
    let ns = "mt12-readd-ns";

    let tok_agent = "MT12-READD-AGENT-TOKEN----0001";
    let tok_admin_old = "MT12-READD-ADMIN-OLD-TOK--0002";
    let tok_admin_new = "MT12-READD-ADMIN-NEW-TOK--0003";

    let server = GatedLoopbackReflection::spawn("mt12-readd-refl", []);

    let (base_req, pricing_version) = {
        let store = Store::open(&db_path).await.expect("open store");
        let seeded = seed_formal_step_world_for_cancel(&store, ns, &server).await;
        store.close().await;
        seeded
    };
    harden_data_dir(&data_dir);

    let step_req = |key: &str, control_id: &str| {
        let mut body = base_req.clone();
        body["request_key"] = json!(key);
        body["development_control_id"] = json!(control_id);
        body
    };

    let submit_step = |base_url: &str, token: &str, key: &str, control_id: &str| {
        let client = client.clone();
        let url = format!("{base_url}/v1/manage/optimization.step");
        let body = step_req(key, control_id);
        let token = token.to_owned();
        async move {
            let resp = client
                .post(url)
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
                .expect("submit optimization.step");
            assert_eq!(resp.status().as_u16(), 200);
            let json: Value = resp.json().await.expect("step json");
            assert_eq!(json["state"], "queued");
            json["id"].as_str().expect("job id").to_owned()
        }
    };

    // -------------------------------------------------------------------------
    // serve #1: original admin submits slot_holder and waits deterministically
    // for call #1 to arrive and block on GatedLoopbackReflection (holding the
    // sole 1/1 ConcurrentManagementDispatch slot). While slot_holder is parked
    // at call #1, admin submits target_a and target_b; both are guaranteed to
    // remain Queued (generation == 0) across serve #1 kill.
    // -------------------------------------------------------------------------
    let log1 = scratch.0.join("serve1.stderr");
    let out1 = scratch.0.join("serve1.stdout");
    let mut cmd1 = base_rsia_command(&scratch.0);
    cmd1.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--namespace",
        ns,
        "--data",
    ])
    .arg(&db_path)
    .env("RSIA_HTTP_TOKEN", tok_agent)
    .env("RSIA_ADMIN_TOKEN", tok_admin_old)
    .stdout(File::create(&out1).expect("stdout1"))
    .stderr(File::create(&log1).expect("stderr1"));
    let mut serve1 = ServerChild(cmd1.spawn().expect("spawn serve1"));
    let base1 = wait_for_listening_addr(&mut serve1, &log1).await;

    let slot_holder_id = submit_step(
        &base1,
        tok_admin_old,
        "readd-slot-holder",
        "mt12-readd-holder-ctl",
    )
    .await;
    server.wait_for_arrived(1, Duration::from_secs(15)).await;

    let target_a_id = submit_step(&base1, tok_admin_old, "readd-tgt-a", "mt12-readd-ctl").await;
    let target_b_id = submit_step(&base1, tok_admin_old, "readd-tgt-b", "mt12-readd-ctl").await;

    // Cancel slot_holder while parked at call #1, then release call #1 while
    // serve #1 is still alive (without reconciling call #1 yet). slot_holder
    // writes its closing step_completed fact and parks in Draining with its
    // unreconciled call #1, keeping the 1/1 ConcurrentManagementDispatch slot
    // locked across serve #2 while ensuring ConcurrentOptimizationJob closes
    // cleanly as soon as call #1 is reconciled on serve #3.
    let holder_cancel = client
        .post(format!("{base1}/v1/manage/jobs/{slot_holder_id}/cancel"))
        .bearer_auth(tok_admin_old)
        .json(&json!({}))
        .send()
        .await
        .expect("cancel slot_holder on serve1");
    assert_eq!(holder_cancel.status().as_u16(), 200);
    let _ = wait_job_state_readonly(
        &db_path,
        ns,
        &slot_holder_id,
        ManagementJobState::Draining,
        true,
        false,
        Duration::from_secs(15),
    )
    .await;
    server.release_up_to(1);
    let draining_holder = wait_job_state_readonly(
        &db_path,
        ns,
        &slot_holder_id,
        ManagementJobState::Draining,
        true,
        true,
        Duration::from_secs(15),
    )
    .await;
    let holder_open_call_id = draining_holder
        .optimization
        .as_ref()
        .expect("holder optimization progress")
        .calls[0]
        .call_id
        .clone();
    assert_eq!(
        server.count(),
        1,
        "canceled slot_holder must not dispatch batch #2"
    );

    serve1.kill_and_wait();
    drop(serve1);

    let (_, persisted_holder) = read_job_row_readonly(&db_path, ns, &slot_holder_id)
        .await
        .expect("persisted slot_holder");
    assert_eq!(persisted_holder.state, ManagementJobState::Draining);
    assert!(persisted_holder.pending_terminal_state.is_some());
    for (label, id) in [("target_a", &target_a_id), ("target_b", &target_b_id)] {
        let (_, persisted) = read_job_row_readonly(&db_path, ns, id)
            .await
            .unwrap_or_else(|| panic!("missing persisted {label} job {id}"));
        assert_eq!(
            persisted.state,
            ManagementJobState::Queued,
            "{label} must stay Queued while slot_holder is gated at call #1 and Draining"
        );
        assert_eq!(persisted.generation, 0);
    }

    // -------------------------------------------------------------------------
    // serve #2: remove RSIA_ADMIN_TOKEN (only Agent remains). Startup logs all
    // three unconfigured-actor jobs; slot_holder stays Draining (unreconciled
    // call #1), keeping the sole 1/1 ConcurrentManagementDispatch slot locked
    // in SQLite so neither target_a nor target_b can be claimed regardless of
    // host speed; old token gets 401.
    // -------------------------------------------------------------------------
    let log2 = scratch.0.join("serve2.stderr");
    let out2 = scratch.0.join("serve2.stdout");
    let mut cmd2 = base_rsia_command(&scratch.0);
    cmd2.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--namespace",
        ns,
        "--data",
    ])
    .arg(&db_path)
    .env("RSIA_HTTP_TOKEN", tok_agent)
    .stdout(File::create(&out2).expect("stdout2"))
    .stderr(File::create(&log2).expect("stderr2"));
    let mut serve2 = ServerChild(cmd2.spawn().expect("spawn serve2"));
    let base2 = wait_for_listening_addr(&mut serve2, &log2).await;

    let logged_events = stderr_json_events(&log2, "management_recovery_unconfigured_actor_job");
    for (job_id, expected_state) in [
        (&slot_holder_id, "draining"),
        (&target_a_id, "queued"),
        (&target_b_id, "queued"),
    ] {
        let entry = logged_events
            .iter()
            .find(|entry| entry["job_id"] == job_id.as_str())
            .unwrap_or_else(|| panic!("missing {job_id} in serve2 stderr log: {logged_events:?}"));
        assert_eq!(entry["namespace"], ns);
        assert_eq!(entry["owner_actor"], "service-admin");
        assert_eq!(entry["owner_role"], "admin");
        assert_eq!(entry["operation"], "optimization.step");
        assert_eq!(entry["state"], expected_state);
    }

    let old_status_401 = client
        .get(format!("{base2}/v1/manage/jobs/{target_a_id}"))
        .bearer_auth(tok_admin_old)
        .send()
        .await
        .expect("old token status on serve2");
    assert_eq!(old_status_401.status().as_u16(), 401);

    serve2.kill_and_wait();
    drop(serve2);

    assert_eq!(
        server.count(),
        1,
        "Draining slot_holder must keep serve #2 at zero new model dispatches"
    );
    for (label, id) in [("target_a", &target_a_id), ("target_b", &target_b_id)] {
        let (_, persisted) = read_job_row_readonly(&db_path, ns, id)
            .await
            .unwrap_or_else(|| panic!("missing persisted {label} job {id} after serve #2"));
        assert_eq!(
            persisted.state,
            ManagementJobState::Queued,
            "{label} must remain Queued while slot_holder is Draining"
        );
        assert_eq!(persisted.generation, 0);
    }

    // -------------------------------------------------------------------------
    // serve #3a: re-add (namespace, service-admin, Admin) with fresh token
    // tok_admin_new and reconcile slot_holder's open budget call, then restart
    // into serve #3 so startup recovery immediately closes slot_holder
    // (Draining -> Blocked) without waiting on the 20s reconciliation timer.
    // -------------------------------------------------------------------------
    let log3a = scratch.0.join("serve3a.stderr");
    let out3a = scratch.0.join("serve3a.stdout");
    let mut cmd3a = base_rsia_command(&scratch.0);
    cmd3a
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", tok_agent)
        .env("RSIA_ADMIN_TOKEN", tok_admin_new)
        .stdout(File::create(&out3a).expect("stdout3a"))
        .stderr(File::create(&log3a).expect("stderr3a"));
    let mut serve3a = ServerChild(cmd3a.spawn().expect("spawn serve3a"));
    let base3a = wait_for_listening_addr(&mut serve3a, &log3a).await;

    assert!(
        stderr_json_events(&log3a, "management_recovery_unconfigured_actor_job").is_empty(),
        "restored identity must not emit unconfigured_actor_job events"
    );

    let holder_rec_resp = client
        .post(format!("{base3a}/v1/manage/budget.call.reconcile"))
        .bearer_auth(tok_admin_new)
        .json(&json!({
            "schema_version": "rsia.management.budget_call_reconcile.v1",
            "request_key": "mt12-readd-reconcile-holder-1",
            "billing_scope": "mt12-readd-scope",
            "call_id": holder_open_call_id,
            "provider_request_id": "mt12-readd-holder-prov-1",
            "usage_record_id": "mt12-readd-holder-usage-1",
            "output_digest": Value::Null,
            "amount_micros": 0,
            "currency": "USD",
            "pricing_version": pricing_version,
        }))
        .send()
        .await
        .expect("reconcile holder open call");
    assert_eq!(holder_rec_resp.status().as_u16(), 200);
    let holder_rec_job_id = holder_rec_resp
        .json::<Value>()
        .await
        .expect("holder rec json")["id"]
        .as_str()
        .expect("holder rec id")
        .to_owned();
    let (_, holder_rec_done) =
        wait_job_terminal_readonly(&db_path, ns, &holder_rec_job_id, Duration::from_secs(10)).await;
    assert_eq!(
        holder_rec_done.state,
        ManagementJobState::Succeeded,
        "{holder_rec_done:?}"
    );
    serve3a.kill_and_wait();
    drop(serve3a);

    // -------------------------------------------------------------------------
    // serve #3: slot_holder closes immediately to Blocked, releasing the 1/1
    // slot. Exactly one of {target_a, target_b} claims the slot and blocks at
    // call #2 (reflection batch #1) while the other remains Queued. Query and
    // cancel both with tok_admin_new; releasing call #2 ends both in terminal
    // states with zero additional dispatches (batch #2 and queued target never
    // fire).
    // -------------------------------------------------------------------------
    let log3 = scratch.0.join("serve3.stderr");
    let out3 = scratch.0.join("serve3.stdout");
    let mut cmd3 = base_rsia_command(&scratch.0);
    cmd3.args([
        "serve",
        "--bind",
        "127.0.0.1:0",
        "--namespace",
        ns,
        "--data",
    ])
    .arg(&db_path)
    .env("RSIA_HTTP_TOKEN", tok_agent)
    .env("RSIA_ADMIN_TOKEN", tok_admin_new)
    .stdout(File::create(&out3).expect("stdout3"))
    .stderr(File::create(&log3).expect("stderr3"));
    let mut serve3 = ServerChild(cmd3.spawn().expect("spawn serve3"));
    let base3 = wait_for_listening_addr(&mut serve3, &log3).await;

    assert!(
        stderr_json_events(&log3, "management_recovery_unconfigured_actor_job").is_empty(),
        "restored identity must not emit unconfigured_actor_job events on serve3"
    );

    let (_, holder_terminal) =
        wait_job_terminal_readonly(&db_path, ns, &slot_holder_id, Duration::from_secs(15)).await;
    assert_eq!(
        holder_terminal.state,
        ManagementJobState::Blocked,
        "{holder_terminal:?}"
    );

    // Wait deterministically for one target to claim the freed slot and block
    // at reflection batch #1 (call #2 on the shared loopback server).
    server.wait_for_arrived(2, Duration::from_secs(15)).await;

    // Inspect both targets via the restored admin token and identify whichever
    // one claimed the slot (Running) and whichever stayed Queued.
    let mut logged_running_id = None;
    let mut logged_queued_id = None;
    for candidate_id in [&target_a_id, &target_b_id] {
        let status = client
            .get(format!("{base3}/v1/manage/jobs/{candidate_id}"))
            .bearer_auth(tok_admin_new)
            .send()
            .await
            .expect("new token status target");
        assert_eq!(status.status().as_u16(), 200);
        let view: Value = status.json().await.expect("target view json");
        assert_eq!(view["owner_actor"], "service-admin");
        assert_eq!(view["owner_role"], "admin");
        match view["state"].as_str() {
            Some("running") => {
                assert!(
                    logged_running_id.replace(candidate_id.clone()).is_none(),
                    "at most one optimization.step may be running at call #2"
                );
            }
            Some("queued") => {
                assert!(
                    logged_queued_id.replace(candidate_id.clone()).is_none(),
                    "at most one target may remain queued at call #2"
                );
            }
            other => panic!("unexpected state for {candidate_id} at call #2: {other:?} ({view})"),
        }
    }
    let logged_running_id = logged_running_id.expect("one target must be Running at call #2");
    let logged_queued_id = logged_queued_id.expect("one target must stay Queued at call #2");

    // Old token remains rejected (401).
    let old_401 = client
        .get(format!("{base3}/v1/manage/jobs/{logged_queued_id}"))
        .bearer_auth(tok_admin_old)
        .send()
        .await
        .expect("old token on serve3");
    assert_eq!(old_401.status().as_u16(), 401);

    // Cancel the Queued target first and wait deterministically for Cancelled.
    let q_cancel = client
        .post(format!("{base3}/v1/manage/jobs/{logged_queued_id}/cancel"))
        .bearer_auth(tok_admin_new)
        .json(&json!({}))
        .send()
        .await
        .expect("new token cancel queued");
    assert_eq!(q_cancel.status().as_u16(), 200);
    let q_cancel_view: Value = q_cancel.json().await.expect("cancel queued json");
    assert_eq!(q_cancel_view["cancel_requested"], true);
    let (_, q_terminal) =
        wait_job_terminal_readonly(&db_path, ns, &logged_queued_id, Duration::from_secs(15)).await;
    assert_eq!(
        q_terminal.state,
        ManagementJobState::Cancelled,
        "{q_terminal:?}"
    );
    assert!(q_terminal.cancel_requested);

    // Cancel the Running target (parked at call #2), wait deterministically for
    // Draining with its open budget call recorded, reconcile that call, then
    // release call #2 so the live worker settles to Blocked without issuing
    // reflection batch #2.
    let r_cancel = client
        .post(format!("{base3}/v1/manage/jobs/{logged_running_id}/cancel"))
        .bearer_auth(tok_admin_new)
        .json(&json!({}))
        .send()
        .await
        .expect("new token cancel running");
    assert_eq!(r_cancel.status().as_u16(), 200);
    let r_cancel_view: Value = r_cancel.json().await.expect("cancel running json");
    assert_eq!(r_cancel_view["cancel_requested"], true);

    let dispatches_at_cancel = server.count();
    assert_eq!(dispatches_at_cancel, 2);

    let draining_job = wait_job_state_readonly(
        &db_path,
        ns,
        &logged_running_id,
        ManagementJobState::Draining,
        true,
        false,
        Duration::from_secs(15),
    )
    .await;
    let uncertain_call_id = draining_job
        .optimization
        .as_ref()
        .expect("optimization progress")
        .calls[0]
        .call_id
        .clone();
    let rec_resp = client
        .post(format!("{base3}/v1/manage/budget.call.reconcile"))
        .bearer_auth(tok_admin_new)
        .json(&json!({
            "schema_version": "rsia.management.budget_call_reconcile.v1",
            "request_key": "mt12-readd-reconcile-call-2",
            "billing_scope": "mt12-readd-scope",
            "call_id": uncertain_call_id,
            "provider_request_id": "mt12-readd-reconciled-prov-2",
            "usage_record_id": "mt12-readd-reconciled-usage-2",
            "output_digest": Value::Null,
            "amount_micros": 0,
            "currency": "USD",
            "pricing_version": pricing_version,
        }))
        .send()
        .await
        .expect("submit budget.call.reconcile");
    assert_eq!(rec_resp.status().as_u16(), 200);
    let rec_job_id = rec_resp.json::<Value>().await.expect("reconcile json")["id"]
        .as_str()
        .expect("reconcile job id")
        .to_owned();
    let (_, rec_done) =
        wait_job_terminal_readonly(&db_path, ns, &rec_job_id, Duration::from_secs(10)).await;
    assert_eq!(
        rec_done.state,
        ManagementJobState::Succeeded,
        "{rec_done:?}"
    );

    server.release_up_to(2);
    let (_, r_terminal) =
        wait_job_terminal_readonly(&db_path, ns, &logged_running_id, Duration::from_secs(30)).await;
    assert_eq!(
        r_terminal.state,
        ManagementJobState::Blocked,
        "{r_terminal:?}"
    );
    assert!(r_terminal.cancel_requested);

    for (job_id, expected_state) in [
        (&logged_running_id, "blocked"),
        (&logged_queued_id, "cancelled"),
    ] {
        let final_http = client
            .get(format!("{base3}/v1/manage/jobs/{job_id}"))
            .bearer_auth(tok_admin_new)
            .send()
            .await
            .expect("final terminal status");
        assert_eq!(final_http.status().as_u16(), 200);
        let final_json: Value = final_http.json().await.expect("final json");
        assert_eq!(final_json["state"], expected_state, "{final_json}");
        assert_eq!(final_json["cancel_requested"], true, "{final_json}");
    }

    assert_eq!(
        server.count(),
        dispatches_at_cancel,
        "no new model dispatches may occur after cancel"
    );

    serve3.kill_and_wait();
}

#[tokio::test]
async fn mt12_demoted_same_actor_admin_to_evaluator_drains_as_admin_and_returns_404() {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("reqwest client");

    // -------------------------------------------------------------------------
    // Subcase A: Real rsia serve subprocess. "service-admin" submits an Admin-only
    // backup.create job, then restarts demoted to Role::Evaluator via
    // --evaluator-actor service-admin (with RSIA_ADMIN_TOKEN removed).
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("demote-serve");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");
        let ns = "mt12-demote-ns";

        let tok_agent = "MT12-DEMOTE-AGENT-TOKEN---0001";
        let tok_admin = "MT12-DEMOTE-ADMIN-TOKEN---0002";
        let tok_eval_demoted = "MT12-DEMOTE-EVAL-TOKEN----0003";

        {
            let store = Store::open(&db_path).await.expect("init store");
            let admin = Context::new(ns, "service-admin", Role::Admin).expect("admin");
            let mut session = store.session().await.expect("session");
            session
                .bump_watermark(&admin, &hash(b"wm-demote"))
                .await
                .expect("watermark");
            session.commit().await.expect("commit");
            store.close().await;
        }

        let log1 = scratch.0.join("serve1.stderr");
        let out1 = scratch.0.join("serve1.stdout");
        let mut cmd1 = base_rsia_command(&scratch.0);
        cmd1.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", tok_agent)
        .env("RSIA_ADMIN_TOKEN", tok_admin)
        .stdout(File::create(&out1).expect("stdout1"))
        .stderr(File::create(&log1).expect("stderr1"));
        let mut serve1 = ServerChild(cmd1.spawn().expect("spawn serve1"));
        let base1 = wait_for_listening_addr(&mut serve1, &log1).await;

        let backup_payload = json!({
            "schema_version": "rsia.management.backup_create.v1",
            "request_key": "mt12-demote-admin-backup-key",
            "relative_name": "mt12-demote-admin-backup",
        });
        let job_id = enqueue_queued_over_live_serve_and_kill(
            &client,
            &mut serve1,
            &base1,
            &db_path,
            ns,
            tok_admin,
            tok_admin,
            "backup.create",
            &backup_payload,
            "service-admin",
        )
        .await;
        drop(serve1);

        // Restart with "service-admin" demoted from Admin to Evaluator.
        let log2 = scratch.0.join("serve2.stderr");
        let out2 = scratch.0.join("serve2.stdout");
        let mut cmd2 = base_rsia_command(&scratch.0);
        cmd2.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            ns,
            "--evaluator-actor",
            "service-admin",
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", tok_agent)
        .env("RSIA_EVALUATOR_TOKEN", tok_eval_demoted)
        .stdout(File::create(&out2).expect("stdout2"))
        .stderr(File::create(&log2).expect("stderr2"));
        let mut serve2 = ServerChild(cmd2.spawn().expect("spawn serve2"));
        let base2 = wait_for_listening_addr(&mut serve2, &log2).await;

        // Startup stderr must report (ns, service-admin, admin) as unconfigured.
        let events = stderr_json_events(&log2, "management_recovery_unconfigured_actor_job");
        let matched = events
            .iter()
            .find(|entry| entry["job_id"] == job_id)
            .unwrap_or_else(|| {
                panic!("expected unconfigured actor log for demoted admin job {job_id}: {events:?}")
            });
        assert_eq!(matched["namespace"], ns);
        assert_eq!(matched["owner_actor"], "service-admin");
        assert_eq!(matched["owner_role"], "admin");
        assert_eq!(matched["operation"], "backup.create");
        assert_eq!(matched["state"], "queued");

        // Confirm demoted token authenticates as ("service-admin", "evaluator").
        let health = client
            .get(format!("{base2}/v2/health"))
            .bearer_auth(tok_eval_demoted)
            .send()
            .await
            .expect("demoted health");
        assert_eq!(health.status().as_u16(), 200);
        let health_json: Value = health.json().await.expect("health json");
        assert_eq!(health_json["caller"]["actor"], "service-admin");
        assert_eq!(health_json["caller"]["role"], "evaluator");

        // Demoted same-actor Evaluator receives 404 on both status and cancel.
        let demoted_status_before = client
            .get(format!("{base2}/v1/manage/jobs/{job_id}"))
            .bearer_auth(tok_eval_demoted)
            .send()
            .await
            .expect("demoted status");
        assert_eq!(demoted_status_before.status().as_u16(), 404);
        assert_eq!(
            demoted_status_before
                .json::<Value>()
                .await
                .expect("404 json"),
            json!({"error": {"code": "not_found"}})
        );

        let demoted_cancel_before = client
            .post(format!("{base2}/v1/manage/jobs/{job_id}/cancel"))
            .bearer_auth(tok_eval_demoted)
            .json(&json!({}))
            .send()
            .await
            .expect("demoted cancel");
        assert_eq!(demoted_cancel_before.status().as_u16(), 404);
        assert_eq!(
            demoted_cancel_before
                .json::<Value>()
                .await
                .expect("404 json"),
            json!({"error": {"code": "not_found"}})
        );

        // Pre-restart Admin-only job must finish Succeeded under persisted Admin role,
        // leaving owner_actor and owner_role unchanged.
        let (owner, terminal) =
            wait_job_terminal_readonly(&db_path, ns, &job_id, Duration::from_secs(15)).await;
        assert_eq!(
            terminal.state,
            ManagementJobState::Succeeded,
            "{terminal:?}"
        );
        assert_eq!(terminal.owner_actor, "service-admin");
        assert_eq!(terminal.owner_role, Role::Admin);
        assert_eq!(owner, "service-admin");
        assert!(
            data_dir
                .join("backups")
                .join("mt12-demote-admin-backup")
                .join("rsia.sqlite3")
                .exists(),
            "backup created under persisted Admin role must exist"
        );

        // After completion, demoted same-actor Evaluator still gets 404 on both.
        let demoted_status_after = client
            .get(format!("{base2}/v1/manage/jobs/{job_id}"))
            .bearer_auth(tok_eval_demoted)
            .send()
            .await
            .expect("demoted status after");
        assert_eq!(demoted_status_after.status().as_u16(), 404);

        let demoted_cancel_after = client
            .post(format!("{base2}/v1/manage/jobs/{job_id}/cancel"))
            .bearer_auth(tok_eval_demoted)
            .json(&json!({}))
            .send()
            .await
            .expect("demoted cancel after");
        assert_eq!(demoted_cancel_after.status().as_u16(), 404);

        serve2.kill_and_wait();
    }

    // -------------------------------------------------------------------------
    // Subcase B: Arbitrary named actor ("ops-lead") demoted Admin -> Evaluator
    // over live HTTP router.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("demote-custom");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");
        let ns = "mt12-demote-custom";
        let store = Store::open(&db_path).await.expect("open store");
        let ops_admin = Context::new(ns, "ops-lead", Role::Admin).expect("ops admin");
        {
            let mut session = store.session().await.expect("session");
            session
                .bump_watermark(&ops_admin, &hash(b"wm-demote-custom"))
                .await
                .expect("wm");
            session.commit().await.expect("commit");
        }
        let job_id = persist_unclaimed_job(
            &store,
            &ops_admin,
            "backup.create",
            json!({
                "schema_version": "rsia.management.backup_create.v1",
                "request_key": "ops-lead-admin-backup-key",
                "relative_name": "ops-lead-admin-backup",
            }),
        )
        .await;

        let tok_ops_eval = "MT12-OPS-LEAD-EVAL-TOKEN--0001";
        let auth = AuthRegistry::from_plaintext(vec![(
            tok_ops_eval.into(),
            AuthIdentity::new(ns, "ops-lead", Role::Evaluator).expect("ops eval"),
        )])
        .expect("auth");
        let management = ManagementDispatcher::new(
            store.clone(),
            auth.management_contexts().expect("mgmt ctxs"),
        )
        .expect("dispatcher");
        let host_ctx = Context::new(ns, "reference-host-gateway", Role::Host).expect("host");
        let prepare_config = CompleteHostPrepareConfig::from_producer(
            &HostPrepareConfig {
                profile_id: "default".into(),
                system_snapshot: SystemSnapshot {
                    schema_version: "rsia.system_snapshot.v2".into(),
                    profile_id: "default".into(),
                    host_id: "reference-host".into(),
                    host_version: "1.0.0".into(),
                    model_id: "disabled".into(),
                    tools: vec![],
                    mandatory_context_digest: hash(b"mandatory"),
                },
                host_surface_id: "reference-surface".into(),
                host_capabilities: HostCapabilities {
                    available: BTreeSet::new(),
                    granted: BTreeSet::new(),
                },
                evolution_enabled: true,
                capability_level: CapabilityLevel::ToolOnly,
            },
            typed_route_tool_source().expect("tool source"),
        )
        .expect("prepare config");
        let app = router(HttpState {
            service: HostService::new(store.clone(), host_ctx).expect("host service"),
            prepare_config,
            auth,
            management: management.clone(),
        });
        assert_eq!(management.recover_pending().await.expect("recover"), 1);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (owner, done) =
            wait_job_terminal_readonly(&db_path, ns, &job_id, Duration::from_secs(15)).await;
        assert_eq!(done.state, ManagementJobState::Succeeded, "{done:?}");
        assert_eq!(done.owner_actor, "ops-lead");
        assert_eq!(done.owner_role, Role::Admin);
        assert_eq!(owner, "ops-lead");

        let status_404 = client
            .get(format!("http://{addr}/v1/manage/jobs/{job_id}"))
            .bearer_auth(tok_ops_eval)
            .send()
            .await
            .expect("ops eval status");
        assert_eq!(status_404.status().as_u16(), 404);

        let cancel_404 = client
            .post(format!("http://{addr}/v1/manage/jobs/{job_id}/cancel"))
            .bearer_auth(tok_ops_eval)
            .json(&json!({}))
            .send()
            .await
            .expect("ops eval cancel");
        assert_eq!(cancel_404.status().as_u16(), 404);

        server_task.abort();
        store.close().await;
    }
}

#[tokio::test]
async fn mt12_unconfigured_namespaces_reported_in_single_stderr_json_line_without_blocking_startup()
{
    // -------------------------------------------------------------------------
    // Case 1: Unconfigured namespace with queued jobs + terminal job, plus a
    // terminal-only unconfigured namespace; configured namespace still starts
    // and drains normally while one stderr JSON line reports counts.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("unconf-ns-queued");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");

        let cfg_ns = "ns-configured-ok";
        let orphan_q_ns = "ns-orphan-queued";
        let orphan_term_ns = "ns-orphan-term-only";

        let cfg_admin = Context::new(cfg_ns, "old-cfg-admin", Role::Admin).expect("cfg admin");
        let orphan_admin =
            Context::new(orphan_q_ns, "orphan-admin", Role::Admin).expect("orphan admin");
        let term_admin =
            Context::new(orphan_term_ns, "term-admin", Role::Admin).expect("term admin");

        let (cfg_job_id, orphan_q1, orphan_q2) = {
            let store = Store::open(&db_path).await.expect("open store");
            {
                let mut session = store.session().await.expect("wm session");
                for ctx in [&cfg_admin, &orphan_admin, &term_admin] {
                    session
                        .bump_watermark(ctx, &hash(ctx.namespace().as_bytes()))
                        .await
                        .expect("bump wm");
                }
                session.commit().await.expect("commit wm");
            }
            let cfg_job = persist_unclaimed_job(
                &store,
                &cfg_admin,
                "backup.create",
                json!({
                    "schema_version": "rsia.management.backup_create.v1",
                    "request_key": "unconf-cfg-backup",
                    "relative_name": "unconf-cfg-backup",
                }),
            )
            .await;
            let oq1 = persist_unclaimed_job(
                &store,
                &orphan_admin,
                "backup.create",
                json!({
                    "schema_version": "rsia.management.backup_create.v1",
                    "request_key": "orphan-q-1",
                    "relative_name": "orphan-q-1",
                }),
            )
            .await;
            let oq2 = persist_unclaimed_job(
                &store,
                &orphan_admin,
                "backup.create",
                json!({
                    "schema_version": "rsia.management.backup_create.v1",
                    "request_key": "orphan-q-2",
                    "relative_name": "orphan-q-2",
                }),
            )
            .await;
            persist_terminal_succeeded_job(&store, &orphan_admin, "backup.create", "orphan-done")
                .await;
            persist_terminal_succeeded_job(&store, &term_admin, "backup.create", "term-only-done")
                .await;
            store.close().await;
            (cfg_job, oq1, oq2)
        };
        harden_data_dir(&data_dir);

        let log = scratch.0.join("serve.stderr");
        let out = scratch.0.join("serve.stdout");
        let mut cmd = base_rsia_command(&scratch.0);
        cmd.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            cfg_ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", "MT12-UNCONF-NS-AGENT-0001")
        .stdout(File::create(&out).expect("stdout"))
        .stderr(File::create(&log).expect("stderr"));
        let mut serve = ServerChild(cmd.spawn().expect("spawn serve"));
        let _base = wait_for_listening_addr(&mut serve, &log).await;

        let summary_events =
            stderr_json_events(&log, "management_recovery_unconfigured_namespace_jobs");
        assert_eq!(
            summary_events.len(),
            1,
            "expected exactly one unconfigured-namespace summary line: {summary_events:?}"
        );
        assert_eq!(summary_events[0]["total_non_terminal"], 2);
        assert_eq!(
            summary_events[0]["namespaces"],
            json!({
                orphan_q_ns: { "queued": 2 }
            })
        );
        assert_eq!(summary_events[0]["truncated"], false);
        assert_eq!(summary_events[0]["read_errors"], 0);
        assert_eq!(summary_events[0]["decode_errors"], 0);

        let (_, cfg_done) =
            wait_job_terminal_readonly(&db_path, cfg_ns, &cfg_job_id, Duration::from_secs(15))
                .await;
        assert_eq!(
            cfg_done.state,
            ManagementJobState::Succeeded,
            "{cfg_done:?}"
        );

        // Orphan jobs stay Queued and unexecuted.
        for orphan_id in [&orphan_q1, &orphan_q2] {
            let (_, orphan_row) = read_job_row_readonly(&db_path, orphan_q_ns, orphan_id)
                .await
                .expect("orphan row");
            assert_eq!(orphan_row.state, ManagementJobState::Queued);
            assert_eq!(orphan_row.generation, 0);
        }
        serve.kill_and_wait();
    }

    // -------------------------------------------------------------------------
    // Case 2: Unconfigured namespace with mixed queued/running/draining jobs
    // reports every non-terminal state count in one JSON line without refusing
    // startup.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("unconf-ns-mixed");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");

        let cfg_ns = "ns-cfg-mix";
        let orphan_mix_ns = "ns-orphan-mix";
        let cfg_admin = Context::new(cfg_ns, "service-admin", Role::Admin).expect("cfg admin");
        let mix_admin = Context::new(orphan_mix_ns, "mix-admin", Role::Admin).expect("mix admin");

        {
            let store = Store::open(&db_path).await.expect("open store");
            {
                let mut session = store.session().await.expect("wm session");
                for ctx in [&cfg_admin, &mix_admin] {
                    session
                        .bump_watermark(ctx, &hash(ctx.namespace().as_bytes()))
                        .await
                        .expect("bump wm");
                }
                session.commit().await.expect("commit wm");
            }
            persist_unclaimed_job(
                &store,
                &mix_admin,
                "backup.create",
                json!({
                    "schema_version": "rsia.management.backup_create.v1",
                    "request_key": "mix-queued-1",
                    "relative_name": "mix-queued-1",
                }),
            )
            .await;

            let now_secs = evo_core::now().expect("now");
            for (req_key, state, lease) in [
                (
                    "mix-running-1",
                    ManagementJobState::Running,
                    Some(hash(b"run-lease")),
                ),
                ("mix-draining-1", ManagementJobState::Draining, None),
            ] {
                let job_id = stable_id("management-job", &mix_admin, "backup.create", req_key);
                let input_id = stable_id("management-input", &mix_admin, "backup.create", req_key);
                let job: ManagementJobV2 = serde_json::from_value(json!({
                    "id": job_id.clone(),
                    "schema_version": "rsia.management_job.v2",
                    "operation": "backup.create",
                    "request_key": req_key,
                    "payload_digest": hash(req_key.as_bytes()),
                    "owner_actor": mix_admin.actor(),
                    "owner_role": mix_admin.role(),
                    "state": state,
                    "step": "claimed",
                    "private_input_ref": input_id,
                    "result": Value::Null,
                    "error_code": Value::Null,
                    "cancel_requested": false,
                    "lease_token": lease,
                    "lease_until": now_secs + 60,
                    "generation": 1,
                    "diagnostics": [],
                    "created_at": now_secs,
                }))
                .expect("job json");
                let mut session = store.session().await.expect("session");
                session
                    .put(&mix_admin, "job", &job_id, mix_admin.actor(), &job)
                    .await
                    .expect("put mix job");
                session.commit().await.expect("commit mix job");
            }
            persist_terminal_succeeded_job(&store, &mix_admin, "backup.create", "mix-done").await;
            store.close().await;
        }
        // Insert a corrupt-shape management-job JSON row (with a valid
        // created_at occurrence timestamp so Store::open passes its clock floor
        // check while decode_management_job_for_recovery rejects the shape) in
        // the unconfigured namespace to prove the diagnostic scan skips it and
        // never refuses startup.
        {
            let corrupt_body = json!({
                "schema_version": "rsia.management_job.v2",
                "created_at": evo_core::now().expect("now"),
                "corrupt": true,
            })
            .to_string();
            let mut conn = SqliteConnection::connect_with(
                &SqliteConnectOptions::new()
                    .filename(&db_path)
                    .read_only(false),
            )
            .await
            .expect("connect rw");
            sqlx::query("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,?,?,?)")
                .bind(orphan_mix_ns)
                .bind("job")
                .bind("management-job-corrupt0000000000000001")
                .bind("corrupt-owner")
                .bind(corrupt_body)
                .execute(&mut conn)
                .await
                .expect("insert corrupt orphan job");
            // Also insert a non-terminal management job whose physical
            // objects.owner differs from body.owner_actor: it must be counted
            // in decode_errors and excluded from total_non_terminal / namespaces.
            let mismatched_job_id = stable_id(
                "management-job",
                &mix_admin,
                "backup.create",
                "mix-mismatch",
            );
            let mismatched_input_id = stable_id(
                "management-input",
                &mix_admin,
                "backup.create",
                "mix-mismatch",
            );
            let mismatched_body = json!({
                "id": mismatched_job_id,
                "schema_version": "rsia.management_job.v2",
                "operation": "backup.create",
                "request_key": "mix-mismatch",
                "payload_digest": hash(b"mix-mismatch"),
                "owner_actor": mix_admin.actor(),
                "owner_role": mix_admin.role(),
                "state": "queued",
                "step": "queued",
                "private_input_ref": mismatched_input_id,
                "result": Value::Null,
                "error_code": Value::Null,
                "cancel_requested": false,
                "lease_token": Value::Null,
                "lease_until": 0,
                "generation": 0,
                "diagnostics": [],
                "created_at": evo_core::now().expect("now"),
            })
            .to_string();
            sqlx::query("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,?,?,?)")
                .bind(orphan_mix_ns)
                .bind("job")
                .bind(&mismatched_job_id)
                .bind("mismatched-physical-owner")
                .bind(mismatched_body)
                .execute(&mut conn)
                .await
                .expect("insert binding-mismatched orphan job");
            conn.close().await.expect("close rw");
        }
        harden_data_dir(&data_dir);

        let log = scratch.0.join("serve.stderr");
        let out = scratch.0.join("serve.stdout");
        let mut cmd = base_rsia_command(&scratch.0);
        cmd.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            cfg_ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", "MT12-UNCONF-MIX-AGENT-0001")
        .stdout(File::create(&out).expect("stdout"))
        .stderr(File::create(&log).expect("stderr"));
        let mut serve = ServerChild(cmd.spawn().expect("spawn serve"));
        let _base = wait_for_listening_addr(&mut serve, &log).await;

        let summary_events =
            stderr_json_events(&log, "management_recovery_unconfigured_namespace_jobs");
        assert_eq!(
            summary_events.len(),
            1,
            "expected one unconfigured-namespace summary line: {summary_events:?}"
        );
        assert_eq!(summary_events[0]["total_non_terminal"], 3);
        assert_eq!(
            summary_events[0]["namespaces"],
            json!({
                orphan_mix_ns: {
                    "draining": 1,
                    "queued": 1,
                    "running": 1,
                }
            })
        );
        assert_eq!(summary_events[0]["truncated"], false);
        assert_eq!(summary_events[0]["read_errors"], 0);
        assert_eq!(summary_events[0]["decode_errors"], 2);
        serve.kill_and_wait();
    }

    // Helper for fast transactional seeding of unconfigured-namespace job rows.
    async fn insert_bulk_unconfigured_jobs(
        db_path: &Path,
        ns: &str,
        owner: &str,
        specs: &[(String, &str, u64)],
    ) {
        let now_secs = evo_core::now().expect("now");
        let payload_digest = hash(b"bulk-unconf-payload");
        let mut conn = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(db_path)
                .read_only(false),
        )
        .await
        .expect("connect rw");
        let mut tx = conn.begin().await.expect("begin tx");
        for (req_key, state, generation) in specs {
            let job_id = format!(
                "management-job-{}",
                &hash(format!("{ns}\0{req_key}").as_bytes())[..24]
            );
            let input_id = format!(
                "management-input-{}",
                &hash(format!("{ns}\0{req_key}").as_bytes())[..24]
            );
            let lease_token = if *state == "running" {
                Value::String(hash(format!("lease-{req_key}").as_bytes()))
            } else {
                Value::Null
            };
            let body = json!({
                "id": job_id,
                "schema_version": "rsia.management_job.v2",
                "operation": "backup.create",
                "request_key": req_key,
                "payload_digest": payload_digest,
                "owner_actor": owner,
                "owner_role": "admin",
                "state": state,
                "step": if *state == "succeeded" { "succeeded" } else { "claimed" },
                "private_input_ref": input_id,
                "result": Value::Null,
                "error_code": Value::Null,
                "cancel_requested": false,
                "lease_token": lease_token,
                "lease_until": now_secs + 60,
                "generation": generation,
                "diagnostics": [],
                "created_at": now_secs,
            })
            .to_string();
            sqlx::query("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,?,?,?)")
                .bind(ns)
                .bind("job")
                .bind(&job_id)
                .bind(owner)
                .bind(body)
                .execute(&mut *tx)
                .await
                .expect("insert bulk job");
        }
        tx.commit().await.expect("commit bulk tx");
        conn.close().await.expect("close rw");
    }

    // -------------------------------------------------------------------------
    // Case 3: Single-query streaming scan over 150 interleaved terminal and
    // non-terminal rows delivers all 150 rows without duplicates or skips in
    // strict `(priority ASC, rowid DESC)` order, and `rsia serve` reports the
    // exact non-terminal state totals.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("unconf-ns-stream-order");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");

        let cfg_ns = "ns-cfg-page";
        let orphan_page_ns = "ns-orphan-page";
        {
            let store = Store::open(&db_path).await.expect("open store");
            let mut session = store.session().await.expect("wm session");
            for ns_name in [cfg_ns, orphan_page_ns] {
                let ctx = Context::new(ns_name, "wm-admin", Role::Admin).expect("wm ctx");
                session
                    .bump_watermark(&ctx, &hash(ns_name.as_bytes()))
                    .await
                    .expect("bump wm");
            }
            session.commit().await.expect("commit wm");
            store.close().await;
        }
        let mut specs = Vec::with_capacity(150);
        for i in 0..30 {
            specs.push((format!("stream-term-{i:04}"), "succeeded", 1));
            specs.push((format!("stream-q-{i:04}"), "queued", 0));
            specs.push((format!("stream-r-{i:04}"), "running", 1));
            specs.push((format!("stream-d-{i:04}"), "draining", 1));
        }
        for i in 30..50 {
            specs.push((format!("stream-q-{i:04}"), "queued", 0));
        }
        for i in 30..40 {
            specs.push((format!("stream-r-{i:04}"), "running", 1));
        }
        assert_eq!(specs.len(), 150);
        insert_bulk_unconfigured_jobs(&db_path, orphan_page_ns, "page-admin", &specs).await;

        {
            let store = Store::open(&db_path)
                .await
                .expect("open store for order check");
            let mut session = store.session().await.expect("session");
            let mut visited: Vec<(i64, i64, String)> = Vec::new();
            let truncated = session
                .scan_unconfigured_job_rows_by_namespace(orphan_page_ns, 10_000, |priority, row| {
                    visited.push((priority, row.rowid, row.id));
                    Ok(())
                })
                .await
                .expect("stream 150 rows");
            session.commit().await.expect("commit");
            store.close().await;

            assert!(!truncated, "150 rows must not truncate at 10,000 limit");
            assert_eq!(visited.len(), 150, "all 150 rows must arrive");
            let unique_ids: BTreeSet<&str> = visited.iter().map(|(_, _, id)| id.as_str()).collect();
            assert_eq!(unique_ids.len(), 150, "no duplicate rows permitted");
            for pair in visited.windows(2) {
                let (p0, r0, _) = &pair[0];
                let (p1, r1, _) = &pair[1];
                assert!(
                    p0 < p1 || (p0 == p1 && r0 > r1),
                    "expected strict (priority ASC, rowid DESC) ordering, got {pair:?}"
                );
            }
            let priority_zero_count = visited.iter().filter(|(p, _, _)| *p == 0).count();
            let priority_one_count = visited.iter().filter(|(p, _, _)| *p == 1).count();
            assert_eq!(priority_zero_count, 120, "120 non-terminal rows first");
            assert_eq!(
                priority_one_count, 30,
                "30 terminal rows after non-terminal"
            );
            assert!(
                visited[..120].iter().all(|(p, _, _)| *p == 0)
                    && visited[120..].iter().all(|(p, _, _)| *p == 1),
                "every priority=0 row must precede every priority=1 row"
            );
        }
        harden_data_dir(&data_dir);

        let log = scratch.0.join("serve.stderr");
        let out = scratch.0.join("serve.stdout");
        let mut cmd = base_rsia_command(&scratch.0);
        cmd.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            cfg_ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", "MT12-UNCONF-PAGE-AGENT-001")
        .stdout(File::create(&out).expect("stdout"))
        .stderr(File::create(&log).expect("stderr"));
        let mut serve = ServerChild(cmd.spawn().expect("spawn serve"));
        let _base = wait_for_listening_addr(&mut serve, &log).await;

        let summary_events =
            stderr_json_events(&log, "management_recovery_unconfigured_namespace_jobs");
        assert_eq!(summary_events.len(), 1, "{summary_events:?}");
        assert_eq!(summary_events[0]["total_non_terminal"], 120);
        assert_eq!(
            summary_events[0]["namespaces"],
            json!({
                orphan_page_ns: {
                    "draining": 30,
                    "queued": 50,
                    "running": 40,
                }
            })
        );
        assert_eq!(summary_events[0]["truncated"], false);
        assert_eq!(summary_events[0]["read_errors"], 0);
        assert_eq!(summary_events[0]["decode_errors"], 0);
        serve.kill_and_wait();
    }

    // -------------------------------------------------------------------------
    // Case 4: Truncation (> 10,000 rows) + non-terminal priority + timing guard
    // (<= 2s in debug build): 10,060 older terminal rows precede 5 newest
    // non-terminal rows. The single-query stream prioritizes non-terminal rows
    // first so all 5 newest non-terminal jobs are reported, sets truncated: true,
    // and completes the 10k scan well within 2 seconds.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("unconf-ns-truncated");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");

        let cfg_ns = "ns-cfg-trunc";
        let orphan_trunc_ns = "ns-orphan-trunc";
        {
            let store = Store::open(&db_path).await.expect("open store");
            let mut session = store.session().await.expect("wm session");
            for ns_name in [cfg_ns, orphan_trunc_ns] {
                let ctx = Context::new(ns_name, "wm-admin", Role::Admin).expect("wm ctx");
                session
                    .bump_watermark(&ctx, &hash(ns_name.as_bytes()))
                    .await
                    .expect("bump wm");
            }
            session.commit().await.expect("commit wm");
            store.close().await;
        }
        let mut specs = Vec::with_capacity(10_065);
        for i in 0..10_060 {
            specs.push((format!("old-term-{i:05}"), "succeeded", 1));
        }
        for i in 0..3 {
            specs.push((format!("new-queued-{i:02}"), "queued", 0));
        }
        for i in 0..2 {
            specs.push((format!("new-running-{i:02}"), "running", 1));
        }
        insert_bulk_unconfigured_jobs(&db_path, orphan_trunc_ns, "trunc-admin", &specs).await;

        {
            let store = Store::open(&db_path)
                .await
                .expect("open store for 10k timing");
            let mut session = store.session().await.expect("session");
            let mut visited_count = 0_usize;
            let mut priority_zero_rows: Vec<i64> = Vec::new();
            let scan_start = Instant::now();
            let truncated = session
                .scan_unconfigured_job_rows_by_namespace(
                    orphan_trunc_ns,
                    10_000,
                    |priority, row| {
                        if priority == 0 {
                            assert_eq!(
                                visited_count,
                                priority_zero_rows.len(),
                                "all priority=0 rows must arrive before any terminal row"
                            );
                            priority_zero_rows.push(row.rowid);
                        }
                        visited_count += 1;
                        Ok(())
                    },
                )
                .await
                .expect("stream 10k rows");
            let scan_elapsed = scan_start.elapsed();
            session.commit().await.expect("commit");
            store.close().await;

            assert!(
                truncated,
                "10,065 rows must report truncated=true at 10,000 limit"
            );
            assert_eq!(
                visited_count, 10_000,
                "scan must cap visited rows at 10,000"
            );
            assert_eq!(
                priority_zero_rows.len(),
                5,
                "all 5 non-terminal rows must arrive first"
            );
            assert!(
                priority_zero_rows.windows(2).all(|w| w[0] > w[1]),
                "priority=0 rows must arrive in strictly descending rowid order: {priority_zero_rows:?}"
            );
            assert!(
                scan_elapsed <= Duration::from_secs(2),
                "10k unconfigured-namespace single-query scan took {scan_elapsed:?}, exceeding 2s debug budget"
            );
        }
        harden_data_dir(&data_dir);

        let log = scratch.0.join("serve.stderr");
        let out = scratch.0.join("serve.stdout");
        let mut cmd = base_rsia_command(&scratch.0);
        cmd.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            cfg_ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", "MT12-UNCONF-TRUNC-AGENT-01")
        .stdout(File::create(&out).expect("stdout"))
        .stderr(File::create(&log).expect("stderr"));
        let mut serve = ServerChild(cmd.spawn().expect("spawn serve"));
        let _base = wait_for_listening_addr(&mut serve, &log).await;

        let summary_events =
            stderr_json_events(&log, "management_recovery_unconfigured_namespace_jobs");
        assert_eq!(summary_events.len(), 1, "{summary_events:?}");
        assert_eq!(summary_events[0]["total_non_terminal"], 5);
        assert_eq!(
            summary_events[0]["namespaces"],
            json!({
                orphan_trunc_ns: {
                    "queued": 3,
                    "running": 2,
                }
            })
        );
        assert_eq!(summary_events[0]["truncated"], true);
        assert_eq!(summary_events[0]["read_errors"], 0);
        assert_eq!(summary_events[0]["decode_errors"], 0);
        serve.kill_and_wait();
    }

    // -------------------------------------------------------------------------
    // Case 5: Corrupt-only unconfigured namespace (0 valid non-terminal jobs,
    // 2 corrupt management-job rows) still emits the single summary JSON line
    // reporting decode_errors == 2 instead of silently swallowing the failures.
    // -------------------------------------------------------------------------
    {
        let scratch = Scratch::new("unconf-ns-corrupt-only");
        let data_dir = scratch.0.join("data");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_dir)
            .expect("create data dir");
        let db_path = data_dir.join("rsia.sqlite3");

        let cfg_ns = "ns-cfg-corrupt";
        let orphan_corrupt_ns = "ns-orphan-corrupt-only";
        {
            let store = Store::open(&db_path).await.expect("open store");
            let mut session = store.session().await.expect("wm session");
            for ns_name in [cfg_ns, orphan_corrupt_ns] {
                let ctx = Context::new(ns_name, "wm-admin", Role::Admin).expect("wm ctx");
                session
                    .bump_watermark(&ctx, &hash(ns_name.as_bytes()))
                    .await
                    .expect("bump wm");
            }
            session.commit().await.expect("commit wm");
            store.close().await;
        }
        {
            let now_secs = evo_core::now().expect("now");
            let mut conn = SqliteConnection::connect_with(
                &SqliteConnectOptions::new()
                    .filename(&db_path)
                    .read_only(false),
            )
            .await
            .expect("connect rw");
            for idx in 1..=2 {
                let body = json!({
                    "schema_version": "rsia.management_job.v2",
                    "created_at": now_secs,
                    "corrupt": idx,
                })
                .to_string();
                sqlx::query("INSERT INTO objects(namespace,kind,id,owner,body) VALUES(?,?,?,?,?)")
                    .bind(orphan_corrupt_ns)
                    .bind("job")
                    .bind(format!("management-job-corruptonly000000000{idx}"))
                    .bind("corrupt-owner")
                    .bind(body)
                    .execute(&mut conn)
                    .await
                    .expect("insert corrupt row");
            }
            conn.close().await.expect("close rw");
        }
        harden_data_dir(&data_dir);

        let log = scratch.0.join("serve.stderr");
        let out = scratch.0.join("serve.stdout");
        let mut cmd = base_rsia_command(&scratch.0);
        cmd.args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--namespace",
            cfg_ns,
            "--data",
        ])
        .arg(&db_path)
        .env("RSIA_HTTP_TOKEN", "MT12-UNCONF-CORRUPT-AGT-01")
        .stdout(File::create(&out).expect("stdout"))
        .stderr(File::create(&log).expect("stderr"));
        let mut serve = ServerChild(cmd.spawn().expect("spawn serve"));
        let _base = wait_for_listening_addr(&mut serve, &log).await;

        let summary_events =
            stderr_json_events(&log, "management_recovery_unconfigured_namespace_jobs");
        assert_eq!(summary_events.len(), 1, "{summary_events:?}");
        assert_eq!(summary_events[0]["total_non_terminal"], 0);
        assert_eq!(summary_events[0]["namespaces"], json!({}));
        assert_eq!(summary_events[0]["truncated"], false);
        assert_eq!(summary_events[0]["read_errors"], 0);
        assert_eq!(summary_events[0]["decode_errors"], 2);
        serve.kill_and_wait();
    }
}
