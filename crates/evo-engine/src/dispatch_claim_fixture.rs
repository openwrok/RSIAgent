//! A real claimed `optimization.step` job for tests that drive an evaluator
//! directly under its claim.
use super::*;
use tokio::sync::Notify;

/// Holds an evaluator between its committed reservation and the dispatch.
#[derive(Clone)]
pub(crate) struct DispatchPause {
    pub(crate) reached: Arc<Notify>,
    pub(crate) resume: Arc<Notify>,
}

pub(crate) struct ClaimedJob {
    pub(crate) claim: Arc<ManagementOptimizationClaim>,
    admin: Context,
    job_id: String,
}

impl ManagementOptimizationClaim {
    pub(crate) async fn pause_before_dispatch(&self) {
        let pause = self.control.dispatch_pause.lock().unwrap().take();
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }
}

pub(crate) async fn claimed_job(
    store: &Store,
    admin: &Context,
    request: &OptimizationStepManagementRequest,
    model_context: evo_core::optimization::ModelRequestContext,
    billing_scope: &str,
    root_budget_id: &str,
) -> ClaimedJob {
    let payload = serde_json::to_value(request).unwrap();
    let queued = persist_management(admin, store, "optimization.step", payload)
        .await
        .unwrap();
    let job_id = queued.identity().id.to_owned();
    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let job = dispatcher.claim(&job_id).await.unwrap().1.unwrap();
    ClaimedJob {
        claim: Arc::new(ManagementOptimizationClaim {
            routing_policy_digest: None,
            routing_model_digest: None,
            caller: admin.clone(),
            job,
            model_context,
            billing_scope: billing_scope.into(),
            root_budget_id: root_budget_id.into(),
            control: WorkerControl::new(),
        }),
        admin: admin.clone(),
        job_id,
    }
}

impl ClaimedJob {
    pub(crate) fn pause(&self) -> DispatchPause {
        let pause = DispatchPause {
            reached: Arc::new(Notify::new()),
            resume: Arc::new(Notify::new()),
        };
        *self.claim.control.dispatch_pause.lock().unwrap() = Some(pause.clone());
        pause
    }

    /// The dispatch group only this job's claim may write under.
    pub(crate) fn episode(&self) -> String {
        let identity =
            fingerprint(&(self.admin.namespace(), self.admin.actor(), &self.job_id)).unwrap();
        crate::optimization::management_episode_id(&identity)
    }

    async fn job(&self, session: &mut Session) -> ManagementJobV2 {
        load_job_record_in_session(&self.admin, session, &self.job_id)
            .await
            .unwrap()
            .into_unfinished_v2()
            .unwrap()
    }

    async fn put(&self, mut session: Session, job: &ManagementJobV2) {
        session
            .put(&self.admin, "job", &job.id, self.admin.actor(), job)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    /// Lists a committed stage fact as the job's own, as its journal would.
    pub(crate) async fn own_stage(&self, store: &Store, artifact_id: &str) {
        let mut session = store.session().await.unwrap();
        let mut job = self.job(&mut session).await;
        let fact: crate::optimization::StageFact = session
            .need(&self.admin, "artifact", artifact_id)
            .await
            .unwrap();
        let progress = job
            .optimization
            .get_or_insert_with(|| ManagementOptimizationProgressV2 {
                private_input_digest: "0".repeat(64),
                journal_actor: "optimizer".into(),
                stages: Vec::new(),
                calls: Vec::new(),
            });
        progress.stages.push(ManagementOptimizationStageRef {
            artifact_id: fact.artifact_id.clone(),
            kind: optimization_stage_kind(fact.kind).unwrap(),
            request_id: fact.request_id.clone(),
            record_digest: optimization_stage_record_digest(&fact).unwrap(),
            dispatch_not_performed: optimization_stage_not_dispatched(&fact),
            input_digest: fact.input_digest.clone(),
            generation: self.claim.job.generation,
        });
        self.put(session, &job).await;
    }

    /// The lease runs out; nobody cancels the job.
    pub(crate) async fn expire_lease(&self, store: &Store) {
        let mut session = store.session().await.unwrap();
        let mut job = self.job(&mut session).await;
        job.lease_until = 1;
        self.put(session, &job).await;
    }

    /// An Admin cancels the job while its claim is still live.
    pub(crate) async fn cancel(&self, store: &Store) {
        ManagementDispatcher::new(store.clone(), vec![self.admin.clone()])
            .unwrap()
            .cancel(&self.admin, &self.job_id)
            .await
            .unwrap();
    }

    /// Drops what the job has registered, leaving it as claimed.
    pub(crate) async fn forget_progress(&self, store: &Store) {
        let mut session = store.session().await.unwrap();
        let mut job = self.job(&mut session).await;
        job.optimization = None;
        self.put(session, &job).await;
    }

    /// The `(billing_scope, call_id)` pairs in the job's account.
    pub(crate) async fn account(&self, store: &Store) -> BTreeSet<(String, String)> {
        let mut session = store.session().await.unwrap();
        let job = self.job(&mut session).await;
        session.commit().await.unwrap();
        job.optimization
            .iter()
            .flat_map(|progress| &progress.calls)
            .map(|call| (call.billing_scope.clone(), call.call_id.clone()))
            .collect()
    }
}

/// A bundle compiled from the authorized empty root; no content leaves every
/// skill field empty.
pub(crate) async fn root_bundle(
    store: &Store,
    proposer: &Context,
    environment: &str,
    content: &str,
    watermark: u64,
) -> String {
    use super::late_cancel_tests::compiler_fixture;
    let fixture = compiler_fixture::inputs(
        proposer.namespace(),
        "claim-fixture",
        evo_core::contract::SkillSnapshot::empty(),
        evo_core::Strategy::default(),
        evo_core::contract::HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        environment,
    );
    compiler_fixture::install(store, &fixture).await.unwrap();
    let input = crate::formal_authority::CompilerInputRequest {
        profile: fixture.profile.clone(),
        search_parent: fixture.root.skill.clone(),
        baseline: fixture.frozen.baseline_skill.clone(),
        search_parent_strategy: fixture.root.strategy.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&fixture.root.strategy).unwrap()),
        baseline_strategy: fixture.frozen.baseline_strategy.clone(),
        capabilities: fixture.frozen.capabilities.clone(),
        environment_digest: environment.into(),
        purpose: evo_core::evidence::Purpose::Development,
        revoke_watermark: watermark,
    };
    let mut patch = evo_core::contract::SkillPatch::default();
    if !content.is_empty() {
        patch.content = evo_core::contract::PatchOp::Set {
            value: content.into(),
        };
    }
    let mut session = store.session().await.unwrap();
    let bundle = crate::compiler::compile_current_in_session(
        &mut session,
        proposer,
        &input,
        &patch,
        &Default::default(),
    )
    .await
    .unwrap();
    session.commit().await.unwrap();
    bundle.digest
}
