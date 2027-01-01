//! End-to-end and dispatcher tests for pre-restart persisted management job
//! drain when the submitting actor's token is removed or renamed on restart
//! (`plan2:AM-22`, `plan2:MT-12`).

#![cfg(unix)]

use evo_core::evaluation::{
    ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec, FixedRegressionThreshold,
    FormalExperimentPlanV41, FormalStatisticalUnit, Money, OptimizationBudgetPlan,
    OptimizerComparisonContract, ProfileKind, RootStageBudgetPlanV1,
};
use evo_core::holdout::{
    AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
    SequentialMode,
};
use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
use evo_core::{Context, Error, Role, fingerprint, hash};
use evo_engine::dispatch::{
    ExperimentRegisterRequestV2, ManagementDispatcher, ManagementJobState, ManagementJobV2,
};
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, FixedGraderMethod, FixedGraderSpec, FrozenOracleEntry,
    IndependentEvaluationControl, ProtectedHoldoutRecordV2, ProtectedInputRef,
    RegisteredEvaluationControlV3,
};
use evo_http::{AuthIdentity, AuthRegistry};
use evo_storage::budget::{RootBudgetAuthorization, RootStagePlanBindRequest};
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use evo_storage::{Store, decode_management_job};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
        if let Some(addr) = text
            .lines()
            .find_map(|line| line.strip_prefix("rsia http listening on "))
        {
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
