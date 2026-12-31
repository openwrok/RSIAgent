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
    let source_ref = if request.source_selection_ref.starts_with("optgrant-")
        && request.source_selection_ref.len() == 73
    {
        request.source_selection_ref.clone()
    } else {
        format!("optgrant-{}", hash(request.source_selection_ref.as_bytes()))
    };
    let template_ref = if request.edit_template_ref.starts_with("edtpl-")
        && request.edit_template_ref.len() == 70
    {
        request.edit_template_ref.clone()
    } else {
        format!("edtpl-{}", hash(request.edit_template_ref.as_bytes()))
    };
    let patch_ref = if request.improver_patch_ref.starts_with("imppatch-")
        && request.improver_patch_ref.len() == 73
    {
        request.improver_patch_ref.clone()
    } else {
        format!("imppatch-{}", hash(request.improver_patch_ref.as_bytes()))
    };
    let mut compiler = request.compiler.clone();
    compiler.expected_parent_strategy_digest = None;

    let step_v2 = crate::compiler_derivation::OptimizationStepManagementRequestV2 {
        schema_version: crate::compiler_derivation::OPTIMIZATION_STEP_V2_SCHEMA.into(),
        request_key: request.request_key.clone(),
        profile_id: compiler.profile.id.clone(),
        parent: None,
        source_selection_ref: source_ref,
        edit_template_ref: template_ref,
        improver_patch_ref: patch_ref,
        development_control_id: request.development_control_id.clone(),
    };
    let parsed = ParsedRequest::OptimizationStepV2(Box::new(step_v2.clone()));
    let payload_digest = fingerprint(&parsed).unwrap();
    let job_id = stable_id(
        "management-job",
        admin,
        "optimization.step",
        &step_v2.request_key,
    );
    let private_id = stable_id(
        "management-input",
        admin,
        "optimization.step",
        &step_v2.request_key,
    );
    let mut session = store.session().await.unwrap();
    let base_resolved = crate::step_control::resolve_development_control_in_session(
        &mut session,
        admin,
        &step_v2.development_control_id,
        crate::step_control::ControlReadMode::AccountingReadOnly,
    )
    .await
    .unwrap();
    let step_ctl = crate::step_control::DevelopmentStepControlV1::build(
        admin.namespace(),
        &step_v2.development_control_id,
        &base_resolved.base_control_digest,
        crate::step_control::StepControlOwner {
            kind: crate::step_control::StepOwnerKind::Job,
            id: job_id.clone(),
        },
        &crate::step_control::StepSourceParts {
            run_ids: base_resolved.source_ids.clone(),
            ..Default::default()
        },
    )
    .unwrap();
    let step_sid =
        crate::development::storage_id(crate::development::CONTROL_KIND, &step_ctl.id).unwrap();
    session
        .put(
            admin,
            "artifact",
            &step_sid,
            admin.actor(),
            &serde_json::json!({
                "schema_version": "rsia.typed_artifact_envelope.v1",
                "id": step_sid,
                "record_kind": crate::development::CONTROL_KIND,
                "payload": step_ctl,
            }),
        )
        .await
        .unwrap();
    let parent_sel: Value = session
        .need(admin, "formal_parent", &compiler.profile.parent_digest)
        .await
        .unwrap();
    let root_id = parent_sel["authority"]["EmptyRoot"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let private = PrivateManagementInputV2 {
        id: private_id.clone(),
        schema_version: INPUT_SCHEMA_V2.into(),
        operation: "optimization.step".into(),
        payload_digest: payload_digest.clone(),
        payload: serde_json::to_value(&parsed).unwrap(),
        step_control_id: Some(step_ctl.id.clone()),
        derived: serde_json::to_value(&crate::compiler_derivation::OptimizationStepDerivedV2 {
            parent: crate::compiler_derivation::StepParentRef::EmptyRoot { id: root_id },
            compiler,
        })
        .unwrap(),
    };
    let job = ManagementJobV2 {
        id: job_id.clone(),
        schema_version: JOB_SCHEMA.into(),
        operation: "optimization.step".into(),
        request_key: step_v2.request_key.clone(),
        payload_digest,
        owner_actor: admin.actor().into(),
        owner_role: admin.role(),
        state: ManagementJobState::Queued,
        step: "accepted".into(),
        private_input_ref: private_id.clone(),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: None,
        lease_until: 0,
        generation: 0,
        diagnostics: Vec::new(),
        created_at: now().unwrap(),
        finished_at: None,
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest: None,
        routing_model_digest: None,
        development_control_id: Some(step_v2.development_control_id.clone()),
    };
    session
        .put(admin, "artifact", &private_id, admin.actor(), &private)
        .await
        .unwrap();
    session
        .put(admin, "job", &job_id, admin.actor(), &job)
        .await
        .unwrap();
    session
        .put_edge(admin, "job", &job_id, "artifact", &private_id)
        .await
        .unwrap();
    session.commit().await.unwrap();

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
