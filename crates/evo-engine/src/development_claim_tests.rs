//! Both registered development evaluators, driven under a real job claim.
use super::*;
use crate::development::{
    DevelopmentControlV1, DevelopmentEvidenceScope, DevelopmentTaskSpecV1,
    RegisteredDevelopmentRunner, RegisteredPureFunctionProfileV1, RegisteredTargetInputV1,
    register_development_control, registered_runner_digest, verify_management_budget_call,
};
use crate::dispatch::claim_fixture::{ClaimedJob, claimed_job, root_bundle};
use crate::dispatch::{CandidateLedger, OptimizationStepManagementRequest};
use crate::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use crate::optimization::{OptimizationJournal, StageDependency, StoreOptimizationJournal};
use crate::streaming_evaluator::{FixedGraderMethod, FixedGraderSpec};
use evo_core::evidence::{ExecutionAttestation, TaskOrigin};
use evo_core::optimization::{ModelRequestContext, ModelStage, OptimizationTrace, TraceOutcome};
use evo_storage::budget::RootBudgetAuthorization;
use std::sync::atomic::{AtomicI64, Ordering};

const NS: &str = "n";
const SCOPE: &str = "claim-scope";
const HIGH: &str = "config_precedence.v1: highest_layer_first";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Evaluator {
    ConfigProjection,
    Registered,
}
const EVALUATORS: [Evaluator; 2] = [Evaluator::ConfigProjection, Evaluator::Registered];

/// The config projection runner allows one temporary workspace per process, and
/// the other tests that take it serialize on a lock private to a source file
/// whose bytes are a frozen contract. A test that may run the runner therefore
/// gets a process of its own. Returns whether this is that process.
fn in_own_process(test: &str) -> bool {
    const CHILD: &str = "RSIA_CLAIM_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let (_, module) = module_path!().split_once("::").unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([&format!("{module}::{test}"), "--exact", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && report.contains("1 passed"),
        "{report}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    false
}

struct World {
    _directory: tempfile::TempDir,
    store: Store,
    admin: Context,
    executor: Context,
    grader: Context,
    evaluator: Evaluator,
    request: DevelopmentRunRequest,
    job: ClaimedJob,
}

#[cfg(test)]
impl World {
    async fn new(evaluator: Evaluator) -> Self {
        Self::in_group(evaluator, "claim-episode").await
    }

    async fn in_group(evaluator: Evaluator, episode: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(&directory.path().join("claim.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new(NS, "admin", Role::Admin).unwrap();
        let executor = Context::new(NS, "executor", Role::Worker).unwrap();
        let grader = Context::new(NS, "grader", Role::Evaluator).unwrap();
        let body = b"claim source".to_vec();
        store_trace_authority(
            &store,
            &Context::new(NS, "host", Role::Host).unwrap(),
            &StoredTraceAuthority {
                schema_version: "rsia.optimization.source.v1".into(),
                record: StoredRunRecord {
                    id: "claim-source".into(),
                    body: body.clone(),
                    parent_family: "claim-family".into(),
                    task_origin: TaskOrigin::TrustedRun,
                    execution_attestation: ExecutionAttestation::TrustedHost,
                    purpose: Purpose::Development,
                },
                trace: OptimizationTrace {
                    run_id: "claim-source".into(),
                    parent_family: "claim-family".into(),
                    source_digest: hash(&body),
                    purpose: Purpose::Development,
                    outcome: TraceOutcome::Success,
                    diagnosis: None,
                    excerpt: String::from_utf8(body.clone()).unwrap(),
                    seed: 1,
                },
                excerpt_start: 0,
                excerpt_end: body.len(),
            },
        )
        .await
        .unwrap();
        let mut session = store.session().await.unwrap();
        session
            .bump_watermark(&admin, "claim-initial")
            .await
            .unwrap();
        session.commit().await.unwrap();
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "claim-root".into(),
                    billing_scope: SCOPE.into(),
                    allowed_namespaces: vec![NS.into()],
                    currency: "USD".into(),
                    pricing_version: "local-zero-v1".into(),
                    payment_subject: "software-fixture".into(),
                    authorization_receipt_digest: hash(b"claim-budget"),
                    per_call_cap_micros: 10,
                    total_limit_micros: 1000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        let environment = hash(b"claim-environment");
        let (manifest, grader_digest, rules_digest, tools_digest) = match evaluator {
            Evaluator::ConfigProjection => {
                let control = ConfigProjectionControlV1::registered(
                    "claim-control",
                    NS,
                    SCOPE,
                    "claim-root",
                    "executor",
                    "grader",
                    "optimizer",
                    "claim-manifest",
                    vec![
                        ConfigProjectionTaskV1::registered(
                            "claim-family",
                            serde_json::json!({"template":"F","layer_count":2,"key_type":"B",
                                "placement":"E","seed":1}),
                        )
                        .unwrap(),
                    ],
                    environment.clone(),
                    hash(b"rules"),
                    hash(b"tools"),
                    vec!["claim-source".into()],
                    1,
                )
                .unwrap();
                register_config_projection_control(&admin, &store, control.clone())
                    .await
                    .unwrap();
                (
                    control.manifest().unwrap(),
                    control.grader_digest,
                    control.rules_digest,
                    control.tools_digest,
                )
            }
            Evaluator::Registered => {
                let profile = RegisteredPureFunctionProfileV1::clamp_i64();
                let fixed_grader = FixedGraderSpec {
                    schema_version: FixedGraderSpec::SCHEMA.into(),
                    version: "exact-json-v1".into(),
                    method: FixedGraderMethod::ExactJsonAnswerV1,
                };
                let mut control = DevelopmentControlV1 {
                    schema_version: DevelopmentControlV1::SCHEMA.into(),
                    id: "claim-control".into(),
                    namespace: NS.into(),
                    billing_scope: SCOPE.into(),
                    root_budget_id: "claim-root".into(),
                    executor_actor: "executor".into(),
                    grader_actor: "grader".into(),
                    proposer_actor: "optimizer".into(),
                    manifest_id: "claim-manifest".into(),
                    manifest_digest: String::new(),
                    tasks: vec![
                        DevelopmentTaskSpecV1::registered(
                            "task-a",
                            "claim-family",
                            RegisteredTargetInputV1::ClampI64 {
                                value: 2,
                                min: -1,
                                max: 1,
                            },
                        )
                        .unwrap(),
                    ],
                    environment_digest: environment.clone(),
                    grader_digest: fingerprint(&fixed_grader).unwrap(),
                    fixed_grader,
                    oracle_digest: profile.oracle_digest,
                    target_digest: profile.target_digest,
                    runner_digest: registered_runner_digest().unwrap(),
                    rules_digest: hash(b"rules"),
                    tools_digest: hash(b"tools"),
                    source_ids: vec!["claim-source".into()],
                    evidence_scope: DevelopmentEvidenceScope::RegisteredPureFunctionExecution,
                    created_at_unix_seconds: 1,
                };
                control.manifest_digest = control.manifest().unwrap().digest;
                register_development_control(&admin, &store, control.clone())
                    .await
                    .unwrap();
                (
                    control.manifest().unwrap(),
                    control.grader_digest,
                    control.rules_digest,
                    control.tools_digest,
                )
            }
        };
        let parent = root_bundle(&store, &executor, &environment, "", 1).await;
        let candidate = root_bundle(&store, &executor, &environment, HIGH, 1).await;
        let request = DevelopmentRunRequest {
            request_id: "claim-request".into(),
            namespace: NS.into(),
            purpose: Purpose::Development,
            episode_id: episode.into(),
            step: 0,
            attempt: 0,
            manifest,
            parent_bundle_digest: parent,
            candidate_bundle_digest: candidate,
            environment_digest: environment.clone(),
            grader_digest,
            rules_digest,
            tools_digest,
            revoke_watermark: 1,
            idempotency_key: "claim-key".into(),
        };
        let mut session = store.session().await.unwrap();
        let record = crate::compiler::verify_current_bundle_in_session(
            &mut session,
            &executor,
            &request.candidate_bundle_digest,
            &environment,
            1,
        )
        .await
        .unwrap();
        session.commit().await.unwrap();
        let job = claimed_job(
            &store,
            &admin,
            &OptimizationStepManagementRequest {
                schema_version: "rsia.management.optimization_step.v1".into(),
                request_key: "claim-step".into(),
                compiler: record.input.clone(),
                source_selection_ref: "claim-selection".into(),
                edit_template_ref: "claim-template".into(),
                improver_patch_ref: "claim-improver".into(),
                development_control_id: "claim-control".into(),
            },
            ModelRequestContext {
                request_id: "claim-model".into(),
                namespace: NS.into(),
                purpose: Purpose::Development,
                stage: ModelStage::Merge,
                episode_id: request.episode_id.clone(),
                step: request.step,
                attempt: request.attempt,
                parent_skill_digest: hash(b"parent-skill"),
                bundle_digest: request.parent_bundle_digest.clone(),
                source_closure: vec![],
                model_digest: hash(b"model"),
                tools_digest: request.tools_digest.clone(),
                rules_digest: request.rules_digest.clone(),
                sampling_digest: hash(b"sampling"),
                revoke_watermark: 1,
                max_suggestions: 1,
            },
            SCOPE,
            "claim-root",
        )
        .await;
        // The two facts an optimization step writes before it calls the runner.
        let inputs = crate::model::CurrentCompilerInputUse::new(
            record.input.clone(),
            record.binding.clone(),
        );
        let journal =
            StoreOptimizationJournal::new(store.clone(), executor.clone(), "executor").unwrap();
        for (kind, input_digest) in [
            (
                StageFactKind::DevelopmentRequestPrepared,
                request.manifest.digest.clone(),
            ),
            (
                StageFactKind::DispatchPrepared,
                fingerprint(&request).unwrap(),
            ),
        ] {
            // Only the request fact names the frozen inputs.
            let mut named = vec![("run", "claim-source"), ("revoke_watermark", "1")];
            if kind == StageFactKind::DevelopmentRequestPrepared {
                named.extend([
                    ("bundle", request.parent_bundle_digest.as_str()),
                    ("bundle", request.candidate_bundle_digest.as_str()),
                    ("environment", request.environment_digest.as_str()),
                    ("grader", request.grader_digest.as_str()),
                ]);
            }
            let dependencies = named
                .into_iter()
                .map(|(kind, id)| StageDependency {
                    kind: kind.into(),
                    id: id.into(),
                })
                .collect();
            let fact = StageFact {
                schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
                artifact_id: String::new(),
                namespace: NS.into(),
                episode_id: request.episode_id.clone(),
                step: request.step,
                attempt: request.attempt,
                stage: OptimizationJournalStage::Development,
                kind,
                request_id: request.request_id.clone(),
                input_digest,
                output_digest: None,
                dependencies,
                payload: serde_json::to_value(&request).unwrap(),
            }
            .seal()
            .unwrap();
            let id = fact.artifact_id.clone();
            journal.commit_source_bound(fact, &inputs).await.unwrap();
            job.own_stage(&store, &id).await;
        }
        Self {
            _directory: directory,
            store,
            admin,
            executor,
            grader,
            evaluator,
            request,
            job,
        }
    }

    fn runner(&self, claimed: bool) -> Box<dyn DevRunner> {
        self.runner_at(claimed, Arc::new(|| 100))
    }

    fn runner_at(
        &self,
        claimed: bool,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Box<dyn DevRunner> {
        let claim = self.job.claim.clone();
        match self.evaluator {
            Evaluator::ConfigProjection => {
                let runner = ConfigProjectionDevelopmentRunner::with_clock(
                    self.store.clone(),
                    self.executor.clone(),
                    self.grader.clone(),
                    "claim-control",
                    600,
                    clock,
                )
                .unwrap();
                if claimed {
                    Box::new(runner.for_management(claim))
                } else {
                    Box::new(runner)
                }
            }
            Evaluator::Registered => {
                let runner = RegisteredDevelopmentRunner::with_clock(
                    self.store.clone(),
                    self.executor.clone(),
                    self.grader.clone(),
                    "claim-control",
                    600,
                    clock,
                )
                .unwrap();
                if claimed {
                    Box::new(runner.for_management(claim))
                } else {
                    Box::new(runner)
                }
            }
        }
    }

    async fn rows(&self) -> Vec<BudgetCallRecord> {
        let mut session = self.store.session().await.unwrap();
        let rows = session
            .budget_calls_for_group(&self.executor, SCOPE, &self.request.episode_id)
            .await
            .unwrap();
        session.commit().await.unwrap();
        rows
    }

    /// Runs the claimed evaluator, stops it after its first reservation commits,
    /// lets `meanwhile` act, and returns how the run ended.
    async fn interrupted<F: std::future::Future<Output = ()>>(
        &self,
        meanwhile: F,
    ) -> Result<DevelopmentRunReport> {
        let pause = self.job.pause();
        let run = self.runner(true);
        let run = run.run(self.request.clone());
        tokio::pin!(run);
        tokio::select! {
            result = &mut run => return result,
            () = pause.reached.notified() => {}
        }
        meanwhile.await;
        pause.resume.notify_one();
        run.await
    }

    /// Runs the claimed evaluator until its first reservation commits and
    /// drops it there, leaving the row Reserved in the job's account.
    async fn abandoned_after_reserving(&self) {
        let pause = self.job.pause();
        let runner = self.runner(true);
        let run = runner.run(self.request.clone());
        tokio::pin!(run);
        tokio::select! {
            result = &mut run => panic!("ran past its reservation: {result:?}"),
            () = pause.reached.notified() => {}
        }
    }

    async fn release_reserved(&self) {
        let row = self.rows().await.pop().unwrap();
        let mut session = self.store.session().await.unwrap();
        session
            .release_undispatched_budget_call(
                &self.executor,
                &BudgetCallFence {
                    billing_scope: row.billing_scope,
                    call_id: row.call_id,
                    actual_input_digest: row.actual_input_digest,
                    lease_token: row.lease_token,
                    lease_epoch: row.lease_epoch,
                    now: 100,
                },
                "test.closed_elsewhere",
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    /// Reserves, outside the job, the very row the claimed run would reserve first.
    async fn reserve_outside_the_job(&self) {
        let parent = DevelopmentSide::Parent;
        let mut session = self.store.session().await.unwrap();
        let (task_id, digest_of_request, artifact, sources) = match self.evaluator {
            Evaluator::ConfigProjection => {
                let c = need_config_control(&mut session, &self.executor, "claim-control")
                    .await
                    .unwrap();
                let bundles = load_bundles(&mut session, &self.executor, &c, &self.request)
                    .await
                    .unwrap();
                let task = &c.record.tasks[0];
                let frozen =
                    freeze_request(&c, &self.request, &bundles, task, &c.cases[0], parent).unwrap();
                (
                    task.task_id.clone(),
                    fingerprint(&frozen).unwrap(),
                    BudgetArtifact::from_serializable(CONFIG_PROJECTION_REQUEST_SCHEMA, &frozen)
                        .unwrap(),
                    c.record.source_ids.clone(),
                )
            }
            Evaluator::Registered => {
                let control =
                    super::super::need_control(&mut session, &self.executor, "claim-control")
                        .await
                        .unwrap();
                let task = &control.tasks[0];
                let digest =
                    super::super::execution_request_digest(&control, &self.request, task, parent)
                        .unwrap();
                let stored = super::super::RegisteredExecutionRequestV1 {
                    schema_version: super::super::REGISTERED_EXECUTION_REQUEST_SCHEMA.into(),
                    control_id: control.id.clone(),
                    request_id: self.request.request_id.clone(),
                    episode_id: self.request.episode_id.clone(),
                    task_id: task.task_id.clone(),
                    side: parent,
                    input: task.input,
                    input_digest: task.input_digest.clone(),
                    bundle_digest: self.request.parent_bundle_digest.clone(),
                    environment_digest: self.request.environment_digest.clone(),
                    request_digest: digest.clone(),
                    target_id: task.target_id.clone(),
                    target_digest: control.target_digest.clone(),
                    runner_digest: control.runner_digest.clone(),
                    source_ids: control.source_ids.clone(),
                };
                (
                    task.task_id.clone(),
                    digest,
                    BudgetArtifact::from_serializable(
                        super::super::REGISTERED_EXECUTION_REQUEST_SCHEMA,
                        &stored,
                    )
                    .unwrap(),
                    control.source_ids.clone(),
                )
            }
        };
        let call_id = execution_budget_call_id(&self.request.request_id, &task_id, parent).unwrap();
        session
            .reserve_budget_call_with_stage_plan_typed(
                &self.executor,
                &BudgetCallReservation {
                    billing_scope: SCOPE.into(),
                    call_id,
                    dispatch_group_id: self.request.episode_id.clone(),
                    stage: BudgetStage::DevelopmentExecution,
                    actual_input_digest: digest_of_request,
                    request_artifact: Some(artifact),
                    max_cost_micros: 1,
                    lease_token: "lease-outside-the-job".into(),
                    lease_until: 700,
                    now: 100,
                },
                &sources,
                &StagePlanAttribution::Control(StagePlanControlSelector {
                    control_kind: CONTROL_KIND.into(),
                    namespace: NS.into(),
                    control_id: "claim-control".into(),
                }),
            )
            .await
            .unwrap()
            .unwrap();
        session.commit().await.unwrap();
    }
}

fn conflict(result: Result<DevelopmentRunReport>, expected: &str) {
    match result {
        Err(Error::Conflict(code)) => assert_eq!(code, expected),
        other => panic!("expected {expected}, got {other:?}"),
    }
}

async fn account_equals_the_ledger(evaluator: Evaluator) {
    let world = World::new(evaluator).await;
    world.runner(true).run(world.request.clone()).await.unwrap();
    let rows = world.rows().await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        world.job.account(&world.store).await,
        rows.iter()
            .map(|row| (row.billing_scope.clone(), row.call_id.clone()))
            .collect()
    );
    let mut session = world.store.session().await.unwrap();
    for row in &rows {
        verify_management_budget_call(&mut session, &world.admin, row, &world.request)
            .await
            .unwrap();
        let mut other = world.request.clone();
        other.request_id = "another-request".into();
        assert!(matches!(
            verify_management_budget_call(&mut session, &world.admin, row, &other).await,
            Err(Error::Conflict(_))
        ));
    }
    session.commit().await.unwrap();
    // A second pass adopts its own receipts and adds no row.
    world.runner(true).run(world.request.clone()).await.unwrap();
    assert_eq!(world.rows().await.len(), 2);
}

#[tokio::test]
async fn every_development_call_enters_the_job_account() {
    if !in_own_process("every_development_call_enters_the_job_account") {
        return;
    }
    for evaluator in EVALUATORS {
        account_equals_the_ledger(evaluator).await;
    }
}

#[tokio::test]
async fn an_expired_lease_releases_the_reserved_row_and_dispatches_nothing() {
    if !in_own_process("an_expired_lease_releases_the_reserved_row_and_dispatches_nothing") {
        return;
    }
    for evaluator in EVALUATORS {
        let world = World::new(evaluator).await;
        let result = world
            .interrupted(world.job.expire_lease(&world.store))
            .await;
        conflict(result, "management job lease fence changed");
        let rows = world.rows().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, BudgetCallState::Released);
        assert!(rows[0].dispatch_id.is_none());
    }
}

#[tokio::test]
async fn a_row_closed_before_dispatch_is_a_typed_refusal() {
    if !in_own_process("a_row_closed_before_dispatch_is_a_typed_refusal") {
        return;
    }
    for evaluator in EVALUATORS {
        let world = World::new(evaluator).await;
        let result = world.interrupted(world.release_reserved()).await;
        assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
        let rows = world.rows().await;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].dispatch_id.is_none());
    }
}

#[tokio::test]
async fn an_identical_reserved_row_written_outside_the_job_is_not_adopted() {
    if !in_own_process("an_identical_reserved_row_written_outside_the_job_is_not_adopted") {
        return;
    }
    for evaluator in EVALUATORS {
        let world = World::new(evaluator).await;
        world.reserve_outside_the_job().await;
        let result = world.runner(true).run(world.request.clone()).await;
        conflict(result, "management_optimization_origin_unknown");
        let rows = world.rows().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, BudgetCallState::Reserved);
        assert!(world.job.account(&world.store).await.is_empty());
    }
}

#[tokio::test]
async fn receipts_issued_outside_the_job_are_not_adopted() {
    if !in_own_process("receipts_issued_outside_the_job_are_not_adopted") {
        return;
    }
    for evaluator in EVALUATORS {
        let world = World::new(evaluator).await;
        world
            .runner(false)
            .run(world.request.clone())
            .await
            .unwrap();
        let result = world.runner(true).run(world.request.clone()).await;
        conflict(result, "management_optimization_origin_unknown");
        assert_eq!(world.rows().await.len(), 2);
        assert!(world.job.account(&world.store).await.is_empty());
    }
}

#[tokio::test]
async fn an_evaluator_without_a_claim_refuses_a_job_group() {
    if !in_own_process("an_evaluator_without_a_claim_refuses_a_job_group") {
        return;
    }
    let identity = "0".repeat(64);
    for evaluator in EVALUATORS {
        let world = World::in_group(evaluator, &format!("management-episode-{identity}")).await;
        conflict(
            world.runner(false).run(world.request.clone()).await,
            "management_job_group_requires_claim",
        );
        assert!(world.rows().await.is_empty());

        // One digit short of a job identity: an ordinary group.
        let near = format!("management-episode-{}", &identity[1..]);
        let world = World::in_group(evaluator, &near).await;
        world
            .runner(false)
            .run(world.request.clone())
            .await
            .unwrap();
        assert_eq!(world.rows().await.len(), 2);
    }
}

#[tokio::test]
async fn a_candidate_is_withheld_from_a_ledger_that_is_not_the_jobs() {
    let world = World::new(Evaluator::Registered).await;
    let withheld = |world: &World| {
        let path = world._directory.path().join("claim.sqlite3");
        async move {
            let pool =
                evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
                    .await
                    .unwrap();
            evo_storage::sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM audit WHERE json_extract(payload,'$.operation')=
                 'management.optimization.candidate_ledger_unequal'",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    // Facts the journal of another actor wrote: the account cannot be read,
    // which stages nothing either.
    let mut session = world.store.session().await.unwrap();
    assert_eq!(
        world
            .job
            .claim
            .check_candidate_ledger(&mut session)
            .await
            .unwrap(),
        CandidateLedger::DoNotStage
    );
    drop(session);
    // A job that has registered nothing, over an empty group: equal.
    world.job.forget_progress(&world.store).await;
    let mut session = world.store.session().await.unwrap();
    assert_eq!(
        world
            .job
            .claim
            .check_candidate_ledger(&mut session)
            .await
            .unwrap(),
        CandidateLedger::Equal
    );
    session.commit().await.unwrap();
    assert_eq!(withheld(&world).await, 0);

    world
        .store
        .reserve_budget_call(
            &world.executor,
            &BudgetCallReservation {
                billing_scope: SCOPE.into(),
                call_id: "not-the-jobs".into(),
                dispatch_group_id: world.job.episode(),
                stage: BudgetStage::Reflection,
                actual_input_digest: hash(b"foreign"),
                request_artifact: None,
                max_cost_micros: 1,
                lease_token: "foreign-lease".into(),
                lease_until: 700,
                now: 100,
            },
        )
        .await
        .unwrap();
    let mut session = world.store.session().await.unwrap();
    assert_eq!(
        world
            .job
            .claim
            .check_candidate_ledger(&mut session)
            .await
            .unwrap(),
        CandidateLedger::DoNotStage
    );
    session.commit().await.unwrap();
    assert_eq!(withheld(&world).await, 1);
}

#[tokio::test]
async fn a_retry_under_a_lost_claim_releases_the_jobs_reserved_row() {
    if !in_own_process("a_retry_under_a_lost_claim_releases_the_jobs_reserved_row") {
        return;
    }
    for evaluator in EVALUATORS {
        let world = World::new(evaluator).await;
        world.abandoned_after_reserving().await;
        assert_eq!(world.rows().await[0].state, BudgetCallState::Reserved);
        assert_eq!(world.job.account(&world.store).await.len(), 1);
        world.job.expire_lease(&world.store).await;
        conflict(
            world.runner(true).run(world.request.clone()).await,
            "management job lease fence changed",
        );
        let rows = world.rows().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, BudgetCallState::Released);
        assert_eq!(
            rows[0].terminal_reason.as_deref(),
            Some("management_pre_dispatch_v1.job_stopped")
        );
        assert!(rows[0].dispatch_id.is_none());
    }
}

/// The call lease is judged when the dispatch is written, not at the earlier
/// samples of the same run.
#[tokio::test]
async fn a_call_lease_that_runs_out_before_the_dispatch_releases_the_row() {
    if !in_own_process("a_call_lease_that_runs_out_before_the_dispatch_releases_the_row") {
        return;
    }
    for evaluator in EVALUATORS {
        let world = World::new(evaluator).await;
        // How many more samples read the reservation's time.
        let early = Arc::new(AtomicI64::new(i64::MAX));
        let clock = {
            let early = early.clone();
            Arc::new(move || {
                if early.fetch_sub(1, Ordering::SeqCst) > 0 {
                    100
                } else {
                    701
                }
            })
        };
        let pause = world.job.pause();
        let runner = world.runner_at(true, clock);
        let run = runner.run(world.request.clone());
        tokio::pin!(run);
        tokio::select! {
            result = &mut run => panic!("ran past its reservation: {result:?}"),
            () = pause.reached.notified() => {}
        }
        assert_eq!(world.rows().await[0].lease_until, 700);
        // The registered evaluator samples once more before it opens the
        // dispatch transaction; that sample still reads the earlier time.
        early.store(
            i64::from(evaluator == Evaluator::Registered),
            Ordering::SeqCst,
        );
        pause.resume.notify_one();
        let result = run.await;
        assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
        let rows = world.rows().await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, BudgetCallState::Released);
        assert!(rows[0].dispatch_id.is_none());
    }
}

/// Only an authorized empty root makes an empty parent the zero-skill baseline;
/// any other parent authority leaves the projection refused.
#[tokio::test]
async fn an_empty_parent_is_the_baseline_only_under_an_empty_root() {
    let world = World::new(Evaluator::Registered).await;
    let mut session = world.store.session().await.unwrap();
    let mut records = Vec::new();
    for digest in [
        &world.request.parent_bundle_digest,
        &world.request.candidate_bundle_digest,
    ] {
        records.push(
            crate::compiler::verify_current_bundle_in_session(
                &mut session,
                &world.executor,
                digest,
                &world.request.environment_digest,
                1,
            )
            .await
            .unwrap(),
        );
    }
    session.commit().await.unwrap();
    assert!(records[0].bundle.skill.content.is_empty());
    assert!(is_zero_skill_baseline(&records[0], &records[1]));
    let mut wire = serde_json::to_value(&records[0]).unwrap();
    wire["original_parent"] = serde_json::json!({
        "authority": "approved_release",
        "release_id": "claim-release",
        "bundle": wire["bundle"],
    });
    let released = serde_json::from_value(wire).unwrap();
    assert!(!is_zero_skill_baseline(&released, &records[1]));
}

/// The journal is where a candidate reaches the ledger check, in the
/// transaction that writes its terminal fact.
#[tokio::test]
async fn a_terminal_candidate_written_by_the_journal_is_checked_against_the_ledger() {
    let world = World::new(Evaluator::Registered).await;
    let proposer = Context::new(NS, "optimizer", Role::Worker).unwrap();
    let journal =
        StoreOptimizationJournal::new(world.store.clone(), proposer, "optimizer").unwrap();
    let fact = |kind: StageFactKind| {
        StageFact {
            schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
            artifact_id: String::new(),
            namespace: NS.into(),
            episode_id: world.request.episode_id.clone(),
            step: world.request.step,
            attempt: world.request.attempt,
            stage: OptimizationJournalStage::Development,
            kind,
            request_id: "claim-model".into(),
            input_digest: hash(b"claim-step-input"),
            output_digest: None,
            dependencies: vec![],
            payload: serde_json::json!({}),
        }
        .seal()
        .unwrap()
    };
    let prepared = fact(StageFactKind::StepPrepared);
    let prepared_id = prepared.artifact_id.clone();
    journal.commit(prepared).await.unwrap();
    world.job.own_stage(&world.store, &prepared_id).await;
    let mut session = world.store.session().await.unwrap();
    session
        .reserve_budget_call_with_stage_plan_typed(
            &world.executor,
            &BudgetCallReservation {
                billing_scope: SCOPE.into(),
                call_id: "not-the-jobs".into(),
                dispatch_group_id: world.job.episode(),
                stage: BudgetStage::Reflection,
                actual_input_digest: hash(b"foreign"),
                request_artifact: None,
                max_cost_micros: 1,
                lease_token: "foreign-lease".into(),
                lease_until: 700,
                now: 100,
            },
            &[],
            &StagePlanAttribution::Control(StagePlanControlSelector {
                control_kind: CONTROL_KIND.into(),
                namespace: NS.into(),
                control_id: "claim-control".into(),
            }),
        )
        .await
        .unwrap()
        .unwrap();
    session.commit().await.unwrap();
    let candidate = fact(StageFactKind::TerminalCandidate);
    let candidate_id = candidate.artifact_id.clone();
    journal
        .for_management(world.job.claim.clone())
        .commit(candidate)
        .await
        .unwrap();
    let rows = written(&world).await;
    let unequal = rows
        .iter()
        .filter(|row| row.contains("management.optimization.candidate_ledger_unequal"))
        .count();
    assert_eq!(unequal, 1);
    assert!(rows.iter().any(|row| row.contains(&candidate_id)));
}

/// Every row of the database, to show that a refusal wrote nothing.
async fn written(world: &World) -> Vec<String> {
    let path = world._directory.path().join("claim.sqlite3");
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let mut rows = Vec::new();
    for query in [
        "SELECT payload FROM audit ORDER BY seq",
        "SELECT namespace||kind||id||body FROM objects ORDER BY namespace,kind,id",
        "SELECT call_id||state||execution_closed FROM root_budget_calls ORDER BY call_id",
        "SELECT call_id||event_kind FROM root_budget_events ORDER BY seq",
    ] {
        rows.extend(
            evo_storage::sqlx::query_scalar::<_, String>(query)
                .fetch_all(&pool)
                .await
                .unwrap(),
        );
    }
    rows
}

#[tokio::test]
async fn receipts_are_not_adopted_under_an_expired_lease() {
    if !in_own_process("receipts_are_not_adopted_under_an_expired_lease") {
        return;
    }
    for evaluator in EVALUATORS {
        let world = World::new(evaluator).await;
        world.runner(true).run(world.request.clone()).await.unwrap();
        world.job.expire_lease(&world.store).await;
        let before = written(&world).await;
        conflict(
            world.runner(true).run(world.request.clone()).await,
            "management job lease fence changed",
        );
        assert_eq!(written(&world).await, before);
    }
}

#[tokio::test]
async fn receipts_are_not_adopted_once_the_job_is_cancelled() {
    if !in_own_process("receipts_are_not_adopted_once_the_job_is_cancelled") {
        return;
    }
    for evaluator in EVALUATORS {
        let world = World::new(evaluator).await;
        world.runner(true).run(world.request.clone()).await.unwrap();
        world.job.cancel(&world.store).await;
        let before = written(&world).await;
        // The cancel moves the job out of Running, which the claim check reads.
        conflict(
            world.runner(true).run(world.request.clone()).await,
            "management job lease fence changed",
        );
        assert_eq!(written(&world).await, before);
    }
}

/// The claimed path is the deepest one; a worker thread has 2 MiB.
#[test]
fn a_claimed_evaluation_fits_a_two_mebibyte_stack() {
    if !in_own_process("a_claimed_evaluation_fits_a_two_mebibyte_stack") {
        return;
    }
    for evaluator in EVALUATORS {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let world = World::new(evaluator).await;
                        world.runner(true).run(world.request.clone()).await.unwrap();
                    });
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

/// Fault injected after `stage_step_candidate_in_session` inside the
/// `TerminalCandidate` transaction must roll back BOTH the stage fact AND the
/// candidate record, compiler binding, `view_candidate_index` row, and
/// `job -> candidate` edge. Without the fault, all artifacts land atomically
/// with no formal principal binding (plan2:D-122, plan2:RV-32).
#[tokio::test]
async fn terminal_candidate_staging_fault_rolls_back_atomically_and_clean_commit_stages_all_artifacts()
 {
    // Compute the exact job_id / episode_id / step_request expected by
    // `optimization_live_accounting_in_session` for request_key = "claim-step".
    let mut job_preimage = Vec::new();
    for (index, part) in [NS, "admin", "optimization.step", "claim-step"]
        .iter()
        .enumerate()
    {
        if index > 0 {
            job_preimage.push(0);
        }
        job_preimage.extend_from_slice(part.as_bytes());
    }
    let expected_job_id = format!("management-job-{}", &hash(&job_preimage)[..24]);
    let producer = fingerprint(&(NS, "admin", &expected_job_id)).unwrap();
    let expected_episode = crate::optimization::management_episode_id(&producer);
    let step_request = format!("management-opt-{producer}");

    let world = World::in_group(Evaluator::Registered, &expected_episode).await;
    assert_eq!(world.job.claim.job_id(), expected_job_id);
    let proposer = Context::new(NS, "optimizer", Role::Worker).unwrap();
    let base_journal =
        StoreOptimizationJournal::new(world.store.clone(), proposer.clone(), "optimizer").unwrap();
    let step_prepared = StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: NS.into(),
        episode_id: expected_episode.clone(),
        step: world.request.step,
        attempt: world.request.attempt,
        stage: OptimizationJournalStage::Development,
        kind: StageFactKind::StepPrepared,
        request_id: step_request.clone(),
        input_digest: hash(b"claim-step-input"),
        output_digest: None,
        dependencies: vec![],
        payload: serde_json::json!({}),
    }
    .seal()
    .unwrap();
    world.job.forget_progress(&world.store).await;
    let managed_journal = base_journal.clone().for_management(world.job.claim.clone());
    managed_journal.commit(step_prepared).await.unwrap();

    // Commit DevelopmentRequestPrepared + DispatchPrepared under the real
    // management claim and execute one RegisteredDevelopmentRunner call so the
    // job ledger holds a balanced, non-empty set of registered calls.
    let mut session = world.store.session().await.unwrap();
    let compiled = crate::compiler::verify_current_bundle_in_session(
        &mut session,
        &proposer,
        &world.request.candidate_bundle_digest,
        &world.request.environment_digest,
        1,
    )
    .await
    .unwrap();
    session.commit().await.unwrap();
    let compiler_use = crate::model::CurrentCompilerInputUse::new(
        compiled.input.clone(),
        compiled.binding.clone(),
    );
    let mut dev_req = world.request.clone();
    dev_req.request_id = "claim-atomic-dev".into();
    dev_req.idempotency_key = "claim-atomic-dev-key".into();
    for (kind, input_digest) in [
        (
            StageFactKind::DevelopmentRequestPrepared,
            dev_req.manifest.digest.clone(),
        ),
        (
            StageFactKind::DispatchPrepared,
            fingerprint(&dev_req).unwrap(),
        ),
    ] {
        let mut named = vec![("run", "claim-source"), ("revoke_watermark", "1")];
        if kind == StageFactKind::DevelopmentRequestPrepared {
            named.extend([
                ("bundle", dev_req.parent_bundle_digest.as_str()),
                ("bundle", dev_req.candidate_bundle_digest.as_str()),
                ("environment", dev_req.environment_digest.as_str()),
                ("grader", dev_req.grader_digest.as_str()),
            ]);
        }
        let dependencies = named
            .into_iter()
            .map(|(k, id)| StageDependency {
                kind: k.into(),
                id: id.into(),
            })
            .collect();
        let prep_fact = StageFact {
            schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
            artifact_id: String::new(),
            namespace: NS.into(),
            episode_id: expected_episode.clone(),
            step: dev_req.step,
            attempt: dev_req.attempt,
            stage: OptimizationJournalStage::Development,
            kind,
            request_id: dev_req.request_id.clone(),
            input_digest,
            output_digest: None,
            dependencies,
            payload: serde_json::to_value(&dev_req).unwrap(),
        }
        .seal()
        .unwrap();
        managed_journal
            .commit_source_bound(prep_fact, &compiler_use)
            .await
            .unwrap();
    }
    world.runner(true).run(dev_req).await.unwrap();
    let bundle_digest = compiled.bundle.digest.clone();
    let expected_candidate_id = crate::candidate_id::derive_candidate_id(
        NS,
        &world.request.episode_id,
        u64::from(world.request.step),
        &bundle_digest,
    )
    .unwrap();
    let expected_binding_id = format!(
        "compiler-binding-{}",
        fingerprint(&(&expected_candidate_id, &bundle_digest)).unwrap()
    );
    let skill_digest = evo_core::skill_edit::skill_snapshot_digest(&compiled.bundle.skill).unwrap();
    let candidate_fact = StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: NS.into(),
        episode_id: world.request.episode_id.clone(),
        step: world.request.step,
        attempt: world.request.attempt,
        stage: OptimizationJournalStage::Development,
        kind: StageFactKind::TerminalCandidate,
        request_id: "claim-model".into(),
        input_digest: hash(b"claim-step-input"),
        output_digest: None,
        dependencies: vec![],
        payload: serde_json::json!({
            "status": "candidate",
            "output": compiled.bundle.skill,
            "patch": evo_core::contract::SkillPatch::default(),
            "report": evo_core::skill_edit::EditApplyReport {
                schema_version: evo_core::skill_edit::SKILL_EDIT_SCHEMA.into(),
                compiler_version: evo_core::skill_edit::SKILL_EDIT_COMPILER_VERSION.into(),
                namespace: NS.into(),
                profile_id: compiled.bundle.profile_id.clone(),
                skill_id: "skill-a".into(),
                skill_version: "v1".into(),
                status: evo_core::skill_edit::EditApplyStatus::Applied,
                input_digest: skill_digest.clone(),
                output_digest: skill_digest,
                approved_parent_digest: compiled.bundle.parent_digest.clone(),
                safe_baseline_digest: compiled.bundle.baseline_digest.clone(),
                evidence: evo_core::skill_edit::EvidenceClosure {
                    support: vec![],
                    counterexamples: vec![],
                    dependencies: vec![],
                },
                changed_bytes: 0,
                edits: vec![],
            },
            "bundle": compiled.bundle,
            "selection": crate::optimization::DevelopmentSelection {
                request_id: world.request.request_id.clone(),
                manifest_digest: world.request.manifest.digest.clone(),
                parent_bundle_digest: world.request.parent_bundle_digest.clone(),
                candidate_bundle_digest: bundle_digest.clone(),
                decision: crate::optimization::DevelopmentSelectionDecision::AcceptCandidate,
                parent_total_micros: 0,
                candidate_total_micros: 1_000_000,
                reason: "improved".into(),
            },
        }),
    }
    .seal()
    .unwrap();
    let staging = crate::optimization::TerminalCandidateStaging {
        job_id: world.job.claim.job_id().to_owned(),
        environment_digest: world.request.environment_digest.clone(),
        revoke_watermark: world.request.revoke_watermark,
        source_run_ids: vec!["claim-source".into()],
    };

    let before = written(&world).await;
    let fault_journal = base_journal
        .clone()
        .for_management_with_staging(world.job.claim.clone(), staging.clone())
        .with_fail_after_terminal_stage();
    let fault_res = fault_journal.commit(candidate_fact.clone()).await;
    assert!(
        matches!(fault_res, Err(Error::Internal)),
        "expected injected Err(Error::Internal), got {fault_res:?}"
    );
    // Every single table (StageFact, candidate, binding, view_candidate_index,
    // job -> candidate edge, audit) rolled back to before.
    assert_eq!(written(&world).await, before);
    let path = world._directory.path().join("claim.sqlite3");
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let proj_after_fault: i64 =
        evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM view_candidate_index")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(proj_after_fault, 0);
    let job_edge_after_fault: i64 = evo_storage::sqlx::query_scalar(
        "SELECT COUNT(*) FROM dependencies WHERE src_kind='job' AND dst_kind='artifact' AND dst_id=?",
    )
    .bind(&expected_candidate_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(job_edge_after_fault, 0);

    // Without the fault, StageFact + candidate + binding + projection + job edge commit atomically.
    let clean_journal = base_journal.for_management_with_staging(world.job.claim.clone(), staging);
    clean_journal.commit(candidate_fact.clone()).await.unwrap();
    let mut s = world.store.session().await.unwrap();
    assert!(
        s.get::<crate::optimization::StageFact>(&proposer, "artifact", &candidate_fact.artifact_id)
            .await
            .unwrap()
            .is_some()
    );
    let stored_cand: crate::release_store::CurrentReleaseCandidateRecord = s
        .need(&proposer, "artifact", &expected_candidate_id)
        .await
        .unwrap();
    assert_eq!(stored_cand.id, expected_candidate_id);
    assert_eq!(stored_cand.bundle_digest, bundle_digest);
    assert!(
        s.get::<serde_json::Value>(&proposer, "artifact", &expected_binding_id)
            .await
            .unwrap()
            .is_some()
    );
    let dependents = s
        .dependents(&proposer, "artifact", &expected_candidate_id)
        .await
        .unwrap();
    assert!(dependents.contains(&("job".into(), world.job.claim.job_id().to_owned())));
    // Principal binding was intentionally skipped on step terminal staging.
    let principal_id = format!(
        "principal-action-{}",
        fingerprint(&("artifact", &expected_candidate_id, "worker")).unwrap()
    );
    assert!(
        s.get::<serde_json::Value>(&proposer, "artifact", &principal_id)
            .await
            .unwrap()
            .is_none()
    );
    s.commit().await.unwrap();
    let row: (String, Option<String>, Option<String>, String) = evo_storage::sqlx::query_as(
        "SELECT state, report_id, report_digest, bundle_digest
         FROM view_candidate_index WHERE namespace=? AND candidate_id=?",
    )
    .bind(NS)
    .bind(&expected_candidate_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.0, "pending");
    assert_eq!(row.1, None);
    assert_eq!(row.2, None);
    assert_eq!(row.3, bundle_digest);
    pool.close().await;
}

/// Helper building a real management job, balanced ledger, compiled bundle,
/// `TerminalCandidate` stage fact, and `TerminalCandidateStaging` context.
struct TerminalStageFixture {
    world: World,
    proposer: Context,
    base_journal: StoreOptimizationJournal,
    compiled_bundle: evo_core::contract::ResolvedBundleV3,
    expected_candidate_id: String,
    candidate_fact: StageFact,
    staging: crate::optimization::TerminalCandidateStaging,
}

async fn setup_terminal_stage_fixture() -> TerminalStageFixture {
    let mut job_preimage = Vec::new();
    for (index, part) in [NS, "admin", "optimization.step", "claim-step"]
        .iter()
        .enumerate()
    {
        if index > 0 {
            job_preimage.push(0);
        }
        job_preimage.extend_from_slice(part.as_bytes());
    }
    let expected_job_id = format!("management-job-{}", &hash(&job_preimage)[..24]);
    let producer = fingerprint(&(NS, "admin", &expected_job_id)).unwrap();
    let expected_episode = crate::optimization::management_episode_id(&producer);
    let step_request = format!("management-opt-{producer}");

    let world = World::in_group(Evaluator::Registered, &expected_episode).await;
    assert_eq!(world.job.claim.job_id(), expected_job_id);
    let proposer = Context::new(NS, "optimizer", Role::Worker).unwrap();
    let base_journal =
        StoreOptimizationJournal::new(world.store.clone(), proposer.clone(), "optimizer").unwrap();
    let step_prepared = StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: NS.into(),
        episode_id: expected_episode.clone(),
        step: world.request.step,
        attempt: world.request.attempt,
        stage: OptimizationJournalStage::Development,
        kind: StageFactKind::StepPrepared,
        request_id: step_request,
        input_digest: hash(b"claim-step-input"),
        output_digest: None,
        dependencies: vec![],
        payload: serde_json::json!({}),
    }
    .seal()
    .unwrap();
    world.job.forget_progress(&world.store).await;
    let managed_journal = base_journal.clone().for_management(world.job.claim.clone());
    managed_journal.commit(step_prepared).await.unwrap();

    let mut session = world.store.session().await.unwrap();
    let compiled = crate::compiler::verify_current_bundle_in_session(
        &mut session,
        &proposer,
        &world.request.candidate_bundle_digest,
        &world.request.environment_digest,
        1,
    )
    .await
    .unwrap();
    session.commit().await.unwrap();
    let compiler_use = crate::model::CurrentCompilerInputUse::new(
        compiled.input.clone(),
        compiled.binding.clone(),
    );
    let mut dev_req = world.request.clone();
    dev_req.request_id = "claim-atomic-dev".into();
    dev_req.idempotency_key = "claim-atomic-dev-key".into();
    for (kind, input_digest) in [
        (
            StageFactKind::DevelopmentRequestPrepared,
            dev_req.manifest.digest.clone(),
        ),
        (
            StageFactKind::DispatchPrepared,
            fingerprint(&dev_req).unwrap(),
        ),
    ] {
        let mut named = vec![("run", "claim-source"), ("revoke_watermark", "1")];
        if kind == StageFactKind::DevelopmentRequestPrepared {
            named.extend([
                ("bundle", dev_req.parent_bundle_digest.as_str()),
                ("bundle", dev_req.candidate_bundle_digest.as_str()),
                ("environment", dev_req.environment_digest.as_str()),
                ("grader", dev_req.grader_digest.as_str()),
            ]);
        }
        let dependencies = named
            .into_iter()
            .map(|(k, id)| StageDependency {
                kind: k.into(),
                id: id.into(),
            })
            .collect();
        let prep_fact = StageFact {
            schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
            artifact_id: String::new(),
            namespace: NS.into(),
            episode_id: expected_episode.clone(),
            step: dev_req.step,
            attempt: dev_req.attempt,
            stage: OptimizationJournalStage::Development,
            kind,
            request_id: dev_req.request_id.clone(),
            input_digest,
            output_digest: None,
            dependencies,
            payload: serde_json::to_value(&dev_req).unwrap(),
        }
        .seal()
        .unwrap();
        managed_journal
            .commit_source_bound(prep_fact, &compiler_use)
            .await
            .unwrap();
    }
    world.runner(true).run(dev_req).await.unwrap();
    let bundle_digest = compiled.bundle.digest.clone();
    let expected_candidate_id = crate::candidate_id::derive_candidate_id(
        NS,
        &world.request.episode_id,
        u64::from(world.request.step),
        &bundle_digest,
    )
    .unwrap();
    let skill_digest = evo_core::skill_edit::skill_snapshot_digest(&compiled.bundle.skill).unwrap();
    let candidate_fact = StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: NS.into(),
        episode_id: world.request.episode_id.clone(),
        step: world.request.step,
        attempt: world.request.attempt,
        stage: OptimizationJournalStage::Development,
        kind: StageFactKind::TerminalCandidate,
        request_id: "claim-model".into(),
        input_digest: hash(b"claim-step-input"),
        output_digest: None,
        dependencies: vec![],
        payload: serde_json::json!({
            "status": "candidate",
            "output": compiled.bundle.skill,
            "patch": evo_core::contract::SkillPatch::default(),
            "report": evo_core::skill_edit::EditApplyReport {
                schema_version: evo_core::skill_edit::SKILL_EDIT_SCHEMA.into(),
                compiler_version: evo_core::skill_edit::SKILL_EDIT_COMPILER_VERSION.into(),
                namespace: NS.into(),
                profile_id: compiled.bundle.profile_id.clone(),
                skill_id: "skill-a".into(),
                skill_version: "v1".into(),
                status: evo_core::skill_edit::EditApplyStatus::Applied,
                input_digest: skill_digest.clone(),
                output_digest: skill_digest,
                approved_parent_digest: compiled.bundle.parent_digest.clone(),
                safe_baseline_digest: compiled.bundle.baseline_digest.clone(),
                evidence: evo_core::skill_edit::EvidenceClosure {
                    support: vec![],
                    counterexamples: vec![],
                    dependencies: vec![],
                },
                changed_bytes: 0,
                edits: vec![],
            },
            "bundle": compiled.bundle,
            "selection": crate::optimization::DevelopmentSelection {
                request_id: world.request.request_id.clone(),
                manifest_digest: world.request.manifest.digest.clone(),
                parent_bundle_digest: world.request.parent_bundle_digest.clone(),
                candidate_bundle_digest: bundle_digest,
                decision: crate::optimization::DevelopmentSelectionDecision::AcceptCandidate,
                parent_total_micros: 0,
                candidate_total_micros: 1_000_000,
                reason: "improved".into(),
            },
        }),
    }
    .seal()
    .unwrap();
    let staging = crate::optimization::TerminalCandidateStaging {
        job_id: world.job.claim.job_id().to_owned(),
        environment_digest: world.request.environment_digest.clone(),
        revoke_watermark: world.request.revoke_watermark,
        source_run_ids: vec!["claim-source".into()],
    };
    TerminalStageFixture {
        world,
        proposer,
        base_journal,
        compiled_bundle: compiled.bundle.clone(),
        expected_candidate_id,
        candidate_fact,
        staging,
    }
}

/// An error returned by `stage_terminal_candidate_in_session` itself (here real
/// `CapacityItem::Skill` exhaustion inside `stage_step_candidate_in_session`)
/// MUST propagate from `commit`, rolling back the `TerminalCandidate` stage fact,
/// candidate record, `view_candidate_index` row, and `job -> candidate` edge
/// while leaving all budget ledger rows unchanged (plan2:D-122, plan2:H2-11).
#[tokio::test]
async fn terminal_candidate_staging_error_is_never_swallowed_and_rolls_back_all_writes() {
    let f = setup_terminal_stage_fixture().await;
    // Exhaust CapacityItem::Skill (1000/1000) so `stage_step_candidate_in_session`
    // fails inside `stage_terminal_candidate_in_session` with `Error::Capacity`.
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    let mut s = f.world.store.session().await.unwrap();
    for i in 0..evo_core::capacity::CapacityItem::Skill.limit() {
        s.put(
            &admin,
            "candidate",
            &format!("fill-skill-slot-{i}"),
            "admin",
            &serde_json::json!({ "proposal": { "kind": "skill" } }),
        )
        .await
        .unwrap();
    }
    s.commit().await.unwrap();

    let before = written(&f.world).await;
    let journal = f
        .base_journal
        .clone()
        .for_management_with_staging(f.world.job.claim.clone(), f.staging.clone());
    let err = journal.commit(f.candidate_fact.clone()).await.expect_err(
        "staging error inside stage_terminal_candidate_in_session must not be swallowed",
    );
    assert!(
        matches!(err, Error::Capacity(_)),
        "expected Error::Capacity from stage_step_candidate_in_session, got {err:?}"
    );

    // Zero writes: audit, objects (no StageFact, no candidate), root_budget_calls,
    // and root_budget_events are byte-identical to before.
    assert_eq!(written(&f.world).await, before);
    let mut s = f.world.store.session().await.unwrap();
    assert!(
        s.get::<crate::optimization::StageFact>(
            &f.proposer,
            "artifact",
            &f.candidate_fact.artifact_id
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        s.get::<serde_json::Value>(&f.proposer, "artifact", &f.expected_candidate_id)
            .await
            .unwrap()
            .is_none()
    );
    s.commit().await.unwrap();

    let path = f.world._directory.path().join("claim.sqlite3");
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let proj_rows: i64 =
        evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM view_candidate_index")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(proj_rows, 0);
    let job_edges: i64 = evo_storage::sqlx::query_scalar(
        "SELECT COUNT(*) FROM dependencies WHERE src_kind='job' AND dst_kind='artifact' AND dst_id=?",
    )
    .bind(&f.expected_candidate_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(job_edges, 0);
    pool.close().await;
}

/// Direct step-terminal staging (`stage_step_candidate_in_session`) MUST enforce
/// `validate_current_candidate_sources` for both tampered source content digests
/// and revoked runs, leaving zero writes on refusal (plan2:D-122, plan2:H2-11).
#[tokio::test]
async fn step_terminal_staging_enforces_validate_current_candidate_sources_zero_writes() {
    let f = setup_terminal_stage_fixture().await;
    let path = f.world._directory.path().join("claim.sqlite3");
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();

    // Case A: live source run ("claim-source") with mismatched content_digest.
    // `resolve_current_bundle_in_session` passes (bundle depends only on empty
    // root / host surface); `validate_current_candidate_sources` MUST catch it.
    let before_tampered = written(&f.world).await;
    let req_tampered = crate::release_store::CurrentStageBundleRequest {
        candidate_id: f.expected_candidate_id.clone(),
        bundle: f.compiled_bundle.clone(),
        environment_digest: f.world.request.environment_digest.clone(),
        proposer_actor: f.proposer.actor().into(),
        sources: vec![crate::release_store::TypedSourceRef {
            kind: "run".into(),
            id: "claim-source".into(),
            content_digest: hash(b"tampered-source-digest"),
        }],
        revoke_watermark: f.world.request.revoke_watermark,
    };
    {
        let mut s = f.world.store.session().await.unwrap();
        let err = crate::release_store::ReleaseStore::stage_step_candidate_in_session(
            &f.proposer,
            &mut s,
            f.world.job.claim.job_id(),
            req_tampered,
        )
        .await
        .expect_err("step terminal staging must refuse tampered source content_digest");
        assert!(
            matches!(&err, Error::Conflict(m) if m == "source content digest changed"),
            "expected Conflict(\"source content digest changed\"), got {err:?}"
        );
    }
    assert_eq!(written(&f.world).await, before_tampered);
    let proj_a: i64 = evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM view_candidate_index")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(proj_a, 0);
    let edge_a: i64 = evo_storage::sqlx::query_scalar(
        "SELECT COUNT(*) FROM dependencies WHERE src_kind='job' AND dst_kind='artifact' AND dst_id=?",
    )
    .bind(&f.expected_candidate_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(edge_a, 0);

    // Case B: revoked run listed in `sources` at the post-revocation watermark.
    // `resolve_current_bundle_in_session` passes at the updated watermark because
    // the bundle itself does not depend on this extra run; only
    // `validate_current_candidate_sources` catches the revoked source run.
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    let extra_body = b"extra-step-source-to-revoke".to_vec();
    let extra_digest = hash(&extra_body);
    let extra_authority = StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: "step-stage-revoked-run".into(),
            body: extra_body,
            parent_family: "claim-family".into(),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: evo_core::evidence::Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: "step-stage-revoked-run".into(),
            parent_family: "claim-family".into(),
            source_digest: extra_digest.clone(),
            purpose: evo_core::evidence::Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: "extra-step-source-to-revoke".into(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: "extra-step-source-to-revoke".len(),
    };
    let host = Context::new(NS, "host", Role::Host).unwrap();
    store_trace_authority(&f.world.store, &host, &extra_authority)
        .await
        .unwrap();
    let revoke_res = evo_storage::lifecycle::LifecycleStore::begin_revoke(
        &admin,
        &f.world.store,
        evo_storage::lifecycle::TypedObjectRef {
            kind: "run".into(),
            id: "step-stage-revoked-run".into(),
        },
        "revoke-step-terminal-source",
        evo_core::now().unwrap(),
    )
    .await
    .unwrap();
    let wm_after = revoke_res.watermark_seq;

    let before_revoked = written(&f.world).await;
    let req_revoked = crate::release_store::CurrentStageBundleRequest {
        candidate_id: f.expected_candidate_id.clone(),
        bundle: f.compiled_bundle.clone(),
        environment_digest: f.world.request.environment_digest.clone(),
        proposer_actor: f.proposer.actor().into(),
        sources: vec![crate::release_store::TypedSourceRef {
            kind: "run".into(),
            id: "step-stage-revoked-run".into(),
            content_digest: extra_digest,
        }],
        revoke_watermark: wm_after,
    };
    {
        let mut s = f.world.store.session().await.unwrap();
        let err = crate::release_store::ReleaseStore::stage_step_candidate_in_session(
            &f.proposer,
            &mut s,
            f.world.job.claim.job_id(),
            req_revoked,
        )
        .await
        .expect_err("step terminal staging must refuse revoked run in candidate sources");
        assert!(
            matches!(&err, Error::Conflict(_) | Error::Forbidden),
            "expected Conflict/Forbidden for revoked candidate source, got {err:?}"
        );
    }
    assert_eq!(written(&f.world).await, before_revoked);
    let proj_b: i64 = evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM view_candidate_index")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(proj_b, 0);
    let edge_b: i64 = evo_storage::sqlx::query_scalar(
        "SELECT COUNT(*) FROM dependencies WHERE src_kind='job' AND dst_kind='artifact' AND dst_id=?",
    )
    .bind(&f.expected_candidate_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(edge_b, 0);
    pool.close().await;
}

/// Step-terminal staging via `StoreOptimizationJournal::commit(TerminalCandidate)`
/// MUST verify that `staging.job_id` refers to an existing `optimization.step` or
/// `exploration.step` job record; absent job ids and non-step jobs must fail with
/// `Error::Conflict` and leave zero writes (plan2:D-122, plan2:H2-11).
#[tokio::test]
async fn step_terminal_staging_verifies_producing_step_job_record() {
    let f = setup_terminal_stage_fixture().await;
    let path = f.world._directory.path().join("claim.sqlite3");
    let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();

    // Case A: staging.job_id does not exist in objects (`kind = 'job'`).
    let mut absent_staging = f.staging.clone();
    absent_staging.job_id = "management-job-absent-producer".into();
    let before_absent = written(&f.world).await;
    let journal_absent = f
        .base_journal
        .clone()
        .for_management_with_staging(f.world.job.claim.clone(), absent_staging);
    let err_absent = journal_absent
        .commit(f.candidate_fact.clone())
        .await
        .expect_err("step terminal staging with absent job_id must be refused");
    assert!(
        matches!(err_absent, Error::Conflict(_)),
        "expected Conflict for absent producing job, got {err_absent:?}"
    );
    assert_eq!(written(&f.world).await, before_absent);

    // Case B: staging.job_id points to a valid ManagementJobV2 whose operation is NOT
    // `optimization.step` / `exploration.step` (e.g. `development.control.register`).
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    let real_job_id = f.world.job.claim.job_id().to_owned();
    let non_step_job_id = "management-job-non-step-producer".to_owned();
    {
        let mut s = f.world.store.session().await.unwrap();
        let mut job: crate::dispatch::ManagementJobV2 =
            s.need(&admin, "job", &real_job_id).await.unwrap();
        job.id = non_step_job_id.clone();
        job.operation = "development.control.register".into();
        job.request_key = "non-step-producer".into();
        job.optimization = None;
        s.put(&admin, "job", &non_step_job_id, admin.actor(), &job)
            .await
            .unwrap();
        s.commit().await.unwrap();
    }
    let mut non_step_staging = f.staging.clone();
    non_step_staging.job_id = non_step_job_id;
    let before_non_step = written(&f.world).await;
    let journal_non_step = f
        .base_journal
        .clone()
        .for_management_with_staging(f.world.job.claim.clone(), non_step_staging);
    let err_non_step = journal_non_step
        .commit(f.candidate_fact.clone())
        .await
        .expect_err("step terminal staging with non-step job_id must be refused");
    assert!(
        matches!(err_non_step, Error::Conflict(_)),
        "expected Conflict for non-step producing job, got {err_non_step:?}"
    );
    assert_eq!(written(&f.world).await, before_non_step);

    let proj_count: i64 =
        evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM view_candidate_index")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(proj_count, 0);
    pool.close().await;
}
