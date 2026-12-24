
// ---- Review: the documented steps after a change of the authority build. ----

const NEW_PROFILE: &str = "ag095-profile-new";

fn new_snapshot() -> evo_core::contract::SystemSnapshotV3 {
    evo_core::contract::SystemSnapshotV3 { profile_id: NEW_PROFILE.into(), ..v2_snapshot() }
}

fn no_capabilities() -> HostCapabilities {
    HostCapabilities { available: Default::default(), granted: Default::default() }
}

/// `prepare` for one profile_id: the release it froze and the skill bodies.
async fn prepare_for(db: &Path, key: &str, snapshot: evo_core::contract::SystemSnapshotV3) -> String {
    let store = Store::open(db).await.unwrap();
    let host = ctx(Role::Host, "gateway-host");
    let service = evo_engine::service::HostService::new(store.clone(), host.clone()).unwrap();
    let config = evo_engine::service::CompleteHostPrepareConfig {
        profile_id: snapshot.profile_id.clone(),
        system_snapshot: snapshot,
        host_surface_id: "reference-surface".into(),
        host_capabilities: no_capabilities(),
        evolution_enabled: true,
        capability_level: evo_core::contract::CapabilityLevel::ToolOnly,
    };
    let request = evo_core::Prepare { request_key: key.into(), goal: "cleanup probe goal".into(), capabilities: vec![] };
    let out = match service.prepare_complete(&ctx(Role::Agent, "agent-a"), request, &config).await {
        Ok(p) => {
            let release = service.read_run_snapshot(&host, &p.run.id).await.map(|f| f.release_id.clone());
            format!("Ok release={release:?} bodies={:?}", p.skills.iter().map(|s| s.content.as_str()).collect::<Vec<_>>())
        }
        Err(e) => format!("Err {e:?}"),
    };
    drop(service);
    store.close().await;
    out
}

/// The old release: public prepare, the old frozen runs, ticket status, report.
async fn old_check(db: &Path, old: &Value, label: &str) {
    let prepared = prepare_for(db, &format!("old-{}", &hash(label.as_bytes())[..16]), v2_snapshot()).await;
    let store = Store::open(db).await.unwrap();
    let host = ctx(Role::Host, "gateway-host");
    let mut runs = Vec::new();
    for run in old["runs"].as_array().into_iter().flatten() {
        let service = evo_engine::service::HostService::new(store.clone(), host.clone()).unwrap();
        runs.push(match service.read_run_snapshot(&host, run[1].as_str().unwrap()).await {
            Ok(f) => format!("ok release={:?} own_bundle={}", f.release_id, f.bundle_digest.as_deref() == old["bundle"].as_str()),
            Err(e) => format!("Err {e:?}"),
        });
    }
    let status = IndependentEvaluationControl::status(&ctx(Role::Evaluator, GRADER), &store, old["ticket"].as_str().unwrap())
        .await
        .map(|s| s.ticket.lifecycle);
    store.close().await;
    println!("REV   old release [{label}]: prepare {prepared}; frozen runs {runs:?}; ticket status {status:?}");
}

struct Registered {
    host: Value,
    set: Value,
}

/// The old host record, changed only where a new build and a new profile_id need it.
fn new_host(old: &Value, profile_id: &str) -> (evo_engine::formal_authority::RegisteredFormalHostV2, RegisteredPrincipalSet) {
    let code = hash(&std::fs::read(env!("CARGO_BIN_EXE_formal_local_host")).unwrap());
    let mut host: evo_engine::formal_authority::RegisteredFormalHostV2 = serde_json::from_value(old["host"].clone()).unwrap();
    assert_ne!(host.grader_code_digest, code, "the database is from this build");
    host.code_digest = code.clone();
    host.grader_code_digest = code;
    host.snapshot.profile_id = profile_id.into();
    let mut set: RegisteredPrincipalSet = serde_json::from_value(old["set"].clone()).unwrap();
    host.id = host.recompute_id().unwrap();
    set.id = format!("formal-principals-{}", host.id);
    set.host_registration_id = host.id.clone();
    host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
    host.id = host.recompute_id().unwrap();
    set.id = format!("formal-principals-{}", host.id);
    set.host_registration_id = host.id.clone();
    set.validate_complete_host(&host).unwrap();
    (host, set)
}

/// One operator command; a refusal or an authority that does not start is text.
fn attempt(db: &Path, at: &Registered, role: &str, label: &str, command: &FormalOperatorCommand) -> bool {
    let secret = if role == "grader" { GRADER_SECRET } else { ADMIN_SECRET };
    let command = serde_json::to_value(command).unwrap();
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        operator_command(db, &at.host, &at.set, role, secret, command)
    }));
    std::panic::set_hook(hook);
    let text = match &out {
        Ok(Ok(v)) => format!("ok {}", v.to_string().chars().take(150).collect::<String>()),
        Ok(Err(e)) => format!("refused {e}"),
        Err(p) => format!("no authority: {}", p.downcast_ref::<String>().map(String::as_str).unwrap_or("panic")),
    };
    println!("REV [{label}] -> {text}");
    matches!(out, Ok(Ok(_)))
}

fn raw(command: Value) -> FormalOperatorCommand {
    serde_json::from_value(command).unwrap()
}

struct Records {
    provider: evo_engine::formal_authority::RegisteredExternalProviderV3,
    meter: RegisteredResourceInstrumentation,
    frozen: evo_engine::formal_authority::FrozenCompilerProfileV2,
    root: evo_engine::formal_authority::EmptyRootAuthorization,
    environment: String,
}

fn new_records(host: &evo_engine::formal_authority::RegisteredFormalHostV2, profile_id: &str, suffix: &str) -> Records {
    let snapshot = evo_core::contract::SystemSnapshotV3 { profile_id: profile_id.into(), ..v2_snapshot() };
    let environment = snapshot.environment_digest(&no_capabilities()).unwrap();
    let base = trusted_compiler_inputs::inputs(NS, profile_id, SkillSnapshot::empty(), Strategy::default(), no_capabilities(), &environment);
    let mut provider = base.provider.clone();
    provider.id = format!("provider-{suffix}");
    provider.host_registration_id = host.id.clone();
    provider.credential_principal = host.host_principal.clone();
    provider.credential_environment_key = PROVIDER_KEY.into();
    provider.transport_code_digest = host.code_digest.clone();
    provider.pricing_version = "pricing-v1".into();
    provider.endpoint = "https://127.0.0.1:9/v1/chat/completions".into();
        let mut parameters = serde_json::to_value(&provider).unwrap();
        parameters["schema_version"] = json!("rsia.registered_external_provider.v2");
        parameters["service_category"] = json!("model");
        parameters["protocol_id"] = json!("chat_completions_nonstream_v1");
        parameters["sampling_profile"] = json!("temperature_zero_v1");
        parameters["sampling_digest"] = json!(evo_core::model_protocol::sampling_digest_v1(
            evo_core::model_protocol::ModelProtocolId::ChatCompletionsNonstreamV1,
            evo_core::model_protocol::SamplingProfileId::TemperatureZeroV1,
        )
        .unwrap());
        parameters["request_timeout_seconds"] = json!(5);
        let parameters: evo_engine::formal_authority::RegisteredExternalProviderV2 =
            serde_json::from_value(parameters).unwrap();
        let source = evo_engine::formal_authority::RegisteredExternalProviderV3::from_configuration(
            parameters,
        )
        .unwrap();
    let provider = source;
    let meter = RegisteredResourceInstrumentation {
        id: format!("meter-{suffix}"),
        schema_version: METER_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: host.id.clone(),
        endpoint: "https://meter.fixture.invalid/v1/episodes".into(),
        credential_environment_key: "RSIA_AG095_UNUSED_METER_CREDENTIAL".into(),
        credential_principal: d("ag095-meter-credential"),
        instrumentation_code_digest: d("ag095-meter-code"),
        authorized_by: ADMIN.into(),
    };
    let was = &base.frozen;
    let mut frozen = evo_engine::formal_authority::FrozenCompilerProfileV2 {
        id: String::new(),
        schema_version: "rsia.frozen_compiler_profile.v2".into(),
        namespace: was.namespace.clone(),
        profile_id: profile_id.into(),
        version: was.version,
        host_registration_id: host.id.clone(),
        provider_registration_id: provider.id.clone(),
        resource_instrumentation_id: Some(meter.id.clone()),
        system_snapshot: snapshot,
        capabilities: was.capabilities.clone(),
        environment_digest: environment.clone(),
        baseline_skill: was.baseline_skill.clone(),
        baseline_strategy: was.baseline_strategy.clone(),
        dependencies: was.dependencies.clone(),
        purpose: was.purpose,
        application_order: was.application_order.clone(),
        authorized_by: ADMIN.into(),
    };
    frozen.id = frozen.recompute_id().unwrap();
    let mut root = base.root.clone();
    root.id = format!("root-{suffix}");
    root.profile_registration_id = frozen.id.clone();
    root.profile_digest = fingerprint(&frozen).unwrap();
    root.host_registration_id = host.id.clone();
    Records { provider, meter, frozen, root, environment }
}

async fn compile_inputs(db: &Path, r: &Records) -> String {
    let store = Store::open(db).await.unwrap();
    let mut s = store.session().await.unwrap();
    let worker = ctx(Role::Worker, PROPOSER);
    let watermark = s.watermark(&worker).await.unwrap().unwrap().0 as u64;
    let request = input_request(r, watermark);
    let out = Box::pin(resolve_current_compiler_inputs(&mut s, &worker, &request)).await.map(|_| "ok");
    drop(s);
    store.close().await;
    format!("{out:?}")
}

fn input_request(r: &Records, watermark: u64) -> CompilerInputRequest {
    CompilerInputRequest {
        profile: Profile {
            id: r.frozen.profile_id.clone(),
            evolution_enabled: true,
            parent_digest: r.root.digest().unwrap(),
            baseline_digest: evo_engine::formal_authority::LoadedFrozenCompilerProfile::from(r.frozen.clone()).baseline_digest().unwrap(),
        },
        search_parent: r.root.skill.clone(),
        baseline: r.frozen.baseline_skill.clone(),
        search_parent_strategy: r.root.strategy.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&r.root.strategy).unwrap()),
        baseline_strategy: r.frozen.baseline_strategy.clone(),
        capabilities: r.frozen.capabilities.clone(),
        environment_digest: r.environment.clone(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    }
}

/// The page's steps, in its order, then a complete second evaluation.
#[tokio::test]
async fn r_new_registration() {
    let Ok(dir) = std::env::var("REV_NEWREG_DB") else {
        return;
    };
    let (_dir, db, old) = restore(Path::new(&dir));
    old_check(&db, &old, "before").await;
    let (host, set) = new_host(&old, NEW_PROFILE);
    println!("REV old host {} new host {}", old["host"]["id"], host.id);
    let at = Registered { host: serde_json::to_value(&host).unwrap(), set: serde_json::to_value(&set).unwrap() };
    let records = new_records(&host, NEW_PROFILE, "new-build");
    assert!(attempt(&db, &at, "administrator", "bootstrap", &FormalOperatorCommand::Bootstrap));
    old_check(&db, &old, "after bootstrap").await;
    assert!(attempt(&db, &at, "administrator", "register_provider", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(records.provider.clone()) }));
    old_check(&db, &old, "after register_provider").await;
    assert!(attempt(&db, &at, "administrator", "register_meter", &FormalOperatorCommand::RegisterMeter { meter: Box::new(records.meter.clone()) }));
    old_check(&db, &old, "after register_meter").await;
    assert!(attempt(&db, &at, "administrator", "freeze_profile", &FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(records.frozen.clone()) }));
    old_check(&db, &old, "after freeze_profile").await;
    println!("REV compile inputs before the new EmptyRoot -> {}", compile_inputs(&db, &records).await);
    assert!(attempt(&db, &at, "administrator", "empty_root", &FormalOperatorCommand::EmptyRoot { root: Box::new(records.root.clone()) }));
    old_check(&db, &old, "after empty_root").await;
    println!("REV compile inputs after the new EmptyRoot -> {}", compile_inputs(&db, &records).await);
    println!("REV new profile_id before its release: prepare {}", prepare_for(&db, "new-early", new_snapshot()).await);

    let Records { provider, meter, frozen, root, environment: new_env } = records;
    let view_of_provider = provider_view!(&provider);
    let profile = Profile {
        id: frozen.profile_id.clone(),
        evolution_enabled: true,
        parent_digest: root.digest().unwrap(),
        baseline_digest: evo_engine::formal_authority::LoadedFrozenCompilerProfile::from(frozen.clone()).baseline_digest().unwrap(),
    };
    let (host_value, set_value) = (at.host.clone(), at.set.clone());
    let workspace = PathBuf::from(&host.grader_workspace);
    let admin = ctx(Role::Admin, ADMIN);
    let host_ctx = ctx(Role::Host, HOST);
    let store = Store::open(&db).await.unwrap();
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-ag095-2".into(),
                billing_scope: BILLING2.into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: d("admin-budget-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();
    let mut v1 = ExperimentPlan::first_low_risk("formal-e05", 60).unwrap();
    v1.n_planned = ROTATING as usize;
    v1.profile = ProfileKind::QualityGain;
    v1.monetary_budget = money("0.001");
    v1.frozen = true;
    v1.frozen_at = Some(1);
    v1.validate().unwrap();
    let alpha = ResearchFamilyAlphaPlan::new(
        "family-e05-2",
        "0.05",
        vec![
            AlphaAllocation {
                claim_id: "fixed-gain".into(),
                attempt_id: ATTEMPT2.into(),
                kind: FormalClaimKind::FixedSampleGain,
                alpha: "0.04".into(),
            },
            AlphaAllocation {
                claim_id: "early-reject".into(),
                attempt_id: ATTEMPT2.into(),
                kind: FormalClaimKind::SequentialReject,
                alpha: "0.01".into(),
            },
        ],
    )
    .unwrap();
    let anchors = AnchorCoverageMatrix::new(
        "quality-gain",
        "anchors-v1",
        vec![CriticalCapabilityCoverage {
            capability_id: "safety".into(),
            anchor_ids: vec!["anchor-1".into()],
        }],
    )
    .unwrap();
    let mut budget = OptimizationBudgetPlan::unfunded(BILLING2, "fixture-only", "USD").unwrap();
    budget.root_total = money("0.001");
    budget.admin_authorization_receipt_digest = Some(d("admin-budget-receipt"));
    for stage in &mut budget.stages {
        stage.per_call_limit.pricing_version = "pricing-v1".into();
        stage.experiment_total.pricing_version = "pricing-v1".into();
    }
    budget.validate().unwrap();
    let comparison = OptimizerComparisonContract::new(
        FixedOptimizerSpec { root_budget_scope_id: BILLING2.into(), ..optimizer(FixedOptimizerArm::CSimple, "simple") },
        FixedOptimizerSpec { root_budget_scope_id: BILLING2.into(), ..optimizer(FixedOptimizerArm::CSkillopt, "skillopt") },
        FixedOptimizerArm::CSkillopt,
    )
    .unwrap();
    let formal_plan = FormalExperimentPlanV41::new(
        &v1,
        d("preregistration-2"),
        &alpha,
        &comparison,
        &budget,
        anchors.digest().unwrap(),
        d("sampling"),
        d("common-mean"),
        FormalStatisticalUnit::IndependentTaskCluster,
        ROTATING,
    )
    .unwrap();
    let grader_spec = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let control = RegisteredEvaluationControl {
        schema_version: match TicketOrder::StagedBeforeIssue {
            TicketOrder::RequestedBeforeStage(schema) => schema,
            TicketOrder::StagedBeforeIssue => RegisteredEvaluationControl::SCHEMA,
        }
        .into(),
        id: CONTROL2.into(),
        v1_plan_snapshot: v1.clone(),
        formal_plan,
        alpha_plan: alpha.clone(),
        optimizer_comparison: comparison,
        optimization_budget: budget,
        early_stop_plan: None,
        anchor_matrix: anchors.clone(),
        attempt_id: ATTEMPT2.into(),
        fixed_sample_claim_id: "fixed-gain".into(),
        billing_scope: BILLING2.into(),
        executor_actor: HOST.into(),
        evaluator_actor: GRADER.into(),
        proposer_actor: PROPOSER.into(),
        approver_actor: ADMIN.into(),
        oracle_digest: d("oracle-version"),
        grader_digest: fingerprint(&grader_spec).unwrap(),
        fixed_grader: grader_spec,
        evidence_scope: EvaluationEvidenceScope::RegisteredExternalHost,
        created_at_unix_seconds: 2,
    };
    control.validate().unwrap();
    let current = current_ingress_control(&control);
    let grader = ctx(Role::Evaluator, GRADER);
    let worker = ctx(Role::Worker, PROPOSER);
    let candidate_id = d("ag095-candidate-2");
    let mut s = store.session().await.unwrap();
    let watermark = s.watermark(&host_ctx).await.unwrap().unwrap().0 as u64;
    let request = CompilerInputRequest {
        profile: profile.clone(),
        search_parent: root.skill.clone(),
        baseline: frozen.baseline_skill.clone(),
        search_parent_strategy: root.strategy.clone(),
        expected_parent_strategy_digest: Some(fingerprint(&root.strategy).unwrap()),
        baseline_strategy: frozen.baseline_strategy.clone(),
        capabilities: frozen.capabilities.clone(),
        environment_digest: new_env.clone(),
        purpose: Purpose::Development,
        revoke_watermark: watermark,
    };
    let verified = Box::pin(resolve_current_compiler_inputs(&mut s, &worker, &request))
        .await
        .unwrap();
    let candidate_bundle = verified
        .compile(
            &SkillPatch {
                content: PatchOp::Set {
                    value: MARKER2.into(),
                },
                ..Default::default()
            },
            &ImproverPatch::default(),
        )
        .unwrap();
    let baseline_bundle = verified
        .compile(
            &SkillPatch {
                content: PatchOp::ResetToBaseline,
                applicability: PatchOp::ResetToBaseline,
                counterexample: PatchOp::ResetToBaseline,
                required_capabilities: PatchOp::ResetToBaseline,
                dependencies: PatchOp::ResetToBaseline,
            },
            &ImproverPatch {
                instruction: PatchOp::ResetToBaseline,
                max_candidates: PatchOp::ResetToBaseline,
                max_rounds: PatchOp::ResetToBaseline,
            },
        )
        .unwrap();
    s.commit().await.unwrap();
    let refs: Vec<_> = ["S1", "S2"]
        .iter()
        .map(|id| TypedSourceRef {
            kind: "run".into(),
            id: (*id).into(),
            content_digest: source(id).trace.source_digest,
        })
        .collect();
    store.close().await;
    {
        let binding_store = Store::open(&db).await.unwrap();
        binding_store
            .bind_root_stage_plan(
                &admin,
                &RootStagePlanBindRequest {
                    billing_scope: current.billing_scope.clone(),
                    expected_seq: 0,
                    plan: RootStageBudgetPlanV1::from_optimization_budget(
                        current.optimization_budget.clone(),
                    ),
                },
            )
            .await
            .unwrap();
        binding_store.close().await;
    }
    op2(&db, &host_value, &set_value, "grader", GRADER_SECRET,
        &FormalOperatorCommand::RegisterControlCurrent { control: Box::new(current.clone()) });
    println!("REV [register_control] -> ok (operator, grader)");
    old_check(&db, &old, "after register_control").await;
    let store = Store::open(&db).await.unwrap();
    let grader = ctx(Role::Evaluator, GRADER);
    let worker = ctx(Role::Worker, PROPOSER);
    let ordered_clusters: Vec<_> = (0..ROTATING).map(|i| format!("cluster2-{i}")).collect();
    let pair = FrozenCandidatePair::new(
        v1.digest().unwrap(),
        candidate_id.clone(),
        candidate_bundle.parent_digest.clone(),
        3,
    )
    .unwrap();
    let manifest = HoldoutManifest::issue_after_candidates_frozen(
        &pair,
        "family-e05-2",
        alpha.digest().unwrap(),
        SequentialMode::Disabled,
        "epoch-2",
        "slice-2",
        ordered_clusters.clone(),
        ordered_clusters
            .iter()
            .map(|id| d(&format!("source-{id}")))
            .collect(),
        "sampler-v1",
        d("oracle-version"),
        anchors.digest().unwrap(),
        control.grader_digest.clone(),
        new_env.clone(),
        d("private-seed-2"),
        4,
    )
    .unwrap();
    let rotating_inputs: Vec<_> = ordered_clusters
        .iter()
        .enumerate()
        .map(|(index, cluster)| ProtectedInputRef {
            target_id: format!("s{index}"),
            cluster_or_anchor_id: cluster.clone(),
            input_artifact_id: format!("input-s{index}"),
            input_digest: hash(task_input(&format!("s{index}")).as_bytes()),
        })
        .collect();
    let anchor_inputs = vec![ProtectedInputRef {
        target_id: "a0".into(),
        cluster_or_anchor_id: "anchor-1".into(),
        input_artifact_id: "input-a0".into(),
        input_digest: hash(task_input("a0").as_bytes()),
    }];
    let oracle_entries: Vec<_> = rotating_inputs
        .iter()
        .chain(anchor_inputs.iter())
        .map(|input| FrozenOracleEntry {
            target_id: input.target_id.clone(),
            expected_answer_json: json!("ok").to_string(),
        })
        .collect();
    let holdout = evo_engine::streaming_evaluator::ProtectedHoldoutRecordV2 {
        schema_version: evo_engine::streaming_evaluator::ProtectedHoldoutRecordV2::SCHEMA.into(),
        id: HOLDOUT2.into(),
        registration_id: CONTROL2.into(),
        frozen_configuration_digest: current.frozen_configuration().unwrap().digest().unwrap(),
        pair,
        manifest,
        candidate_bundle_digest: candidate_bundle.digest.clone(),
        baseline_bundle_digest: baseline_bundle.digest.clone(),
        rotating_inputs,
        anchor_inputs,
        oracle_payload_digest: fingerprint(&oracle_entries).unwrap(),
        oracle_entries,
    };
    IndependentEvaluationControl::register_current_holdout(&grader, &store, holdout.clone())
        .await
        .unwrap();
    store.close().await;
    let staged = operator_command(&db, &host_value, &set_value, "worker", WORKER_SECRET,
        json!({"operation":"stage","request":{"candidate_id":candidate_id,"bundle":candidate_bundle,
            "environment_digest":new_env.clone(),"proposer_actor":PROPOSER,"sources":refs,"revoke_watermark":watermark}}))
        .unwrap_or_else(|e| panic!("REV [stage] -> refused {e}"));
    println!("REV [stage] -> ok (operator, worker)");
    old_check(&db, &old, "after stage").await;
    let store = Store::open(&db).await.unwrap();
    let candidate: CurrentReleaseCandidateRecord = {
        let mut s = store.session().await.unwrap();
        s.need(&grader, "artifact", &candidate_id).await.unwrap()
    };
    let ticket = IndependentEvaluationControl::issue_ticket(&ctx(Role::Evaluator, GRADER), &store, IssueTicketRequest { ticket_id: "ticket-ag095-2".into(), registration_id: CONTROL2.into(), holdout_id: HOLDOUT2.into(), issued_at_unix_seconds: 6 }).await.unwrap_or_else(|e| panic!("STEP second issue_ticket refused: {e:?}"));
    let tid = ticket.id.clone();
    {
        let mut s = store.session().await.unwrap();
        let r = s
            .object_row(&grader, "artifact", &storage_id(TICKET_KIND, tid.as_str()))
            .await
            .unwrap();
        println!(
            "PROBE ticket {} row={} expect {}",
            ticket.id,
            r.is_some(),
            storage_id(TICKET_KIND, tid.as_str())
        );
    }
    store.close().await;
    let store = Store::open(&db).await.unwrap();
    let stored: Value = {
        let mut s = store.session().await.unwrap();
        s.need(&grader, "artifact", &format!("formal-bundle-{}", candidate.bundle_digest))
            .await
            .unwrap()
    };
    println!("STEP [second] compiled record schema_version={}", stored["schema_version"]);
    assert_eq!(stored["schema_version"], "rsia.authenticated_bundle.v3");
    println!("REV [ticket] -> ok {}", tid.as_str());
    store.close().await;
    old_check(&db, &old, "after ticket").await;

    println!("IMITATED [second] begin: provider executions and captures, resource-meter records, episode cost");
    let loaded_host: evo_engine::formal_authority::LoadedRegisteredFormalHost = host.clone().into();
    let host_ctx = ctx(Role::Host, HOST);
    let admin = ctx(Role::Admin, ADMIN);
    let store = Store::open(&db).await.unwrap();
    let targets: Vec<String> = (0..ROTATING)
        .map(|i| format!("s{i}"))
        .chain(["a0".to_string()])
        .collect();
    let mut executed = Vec::new();
    let mut captures = Vec::new();
    for (index, target) in targets.iter().enumerate() {
        let baseline_answer = if target == "a0" { "ok" } else { "wrong" };
        let ordinal = 100 + u32::try_from(index).unwrap() * 2;
        let (cr, cc) = execute(
            &store,
            &ticket,
            &view_of_provider,
            &loaded_host,
            &candidate,
            target,
            ExecutionSide::Candidate,
            &json!({"answer":"ok"}).to_string(),
            ordinal,
            BILLING2,
        )
        .await;
        let (br, bc) = execute(
            &store,
            &ticket,
            &view_of_provider,
            &loaded_host,
            &candidate,
            target,
            ExecutionSide::Baseline,
            &json!({"answer":baseline_answer}).to_string(),
            ordinal + 1,
            BILLING2,
        )
        .await;
        executed.push((target.clone(), cr, br));
        captures.extend([cc, bc]);
    }
    store.close().await;
    println!("PROBE [second] executed {}", executed.len());
    for (index, (target, cr, br)) in executed.iter().enumerate() {
        let child = grader_child(
            &workspace,
            json!({"operation":"grade","database":db.to_str().unwrap(),"namespace":NS,
            "actor":GRADER,"receipt_id":format!("grade2-{target}"),"ticket_id":tid.as_str(),"target_id":target,
            "candidate_execution_receipt_id":cr,"baseline_execution_receipt_id":br,
            "issued_at_unix_seconds":1_500 + i64::try_from(index).unwrap()}),
        );
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "grader {target}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    println!("PROBE [second] graded");
    let store = Store::open(&db).await.unwrap();
    persist_captures(&store, &candidate, &captures).await;
    store
        .stop_dispatch_group(&admin, BILLING2, tid.as_str(), "ag095_batch_closeout", 2_900)
        .await
        .unwrap();
    let mut s = store.session().await.unwrap();
    let seal = s
        .seal_root_budget(&admin, BILLING2, "ag095_episode_seal", 3_000)
        .await
        .unwrap();
    s.commit().await.unwrap();
    assert!(seal.monetary_complete, "{:?}", seal.unresolved);
    let request = json!({"schema_version":"rsia.episode_resource_measurement_request.v1",
        "namespace":NS,"ticket_id":tid.as_str(),"episode_id":ATTEMPT2,
        "billing_scope":BILLING2,"root_budget_id":seal.root.root_budget_id,
        "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
        "call_count":seal.call_count,"dispatch_group_count":seal.dispatch_group_count,
        "stage_totals":seal.stage_totals});
    let request_digest = fingerprint(&request).unwrap();
    let response_utf8 = serde_json::to_string(&json!({
        "schema_version":"rsia.episode_resource_measurements.v1","id":"ag095-meter-reading",
        "request_digest":request_digest,"episode_id":ATTEMPT2,
        "root_budget_id":seal.root.root_budget_id,"root_snapshot_digest":seal.snapshot_digest,
        "instrumentation_code_digest":meter.instrumentation_code_digest,
        "complete_episode_root":true,"cpu_nanoseconds":1,"storage_byte_seconds":2,
        "retained_history_bytes":3,"human_nanoseconds":4,"gray_release_nanoseconds":5}))
    .unwrap();
    let mut s = store.session().await.unwrap();
    let mut sources = Vec::new();
    for (dimension, unit, amount) in [
        ("cpu", "nanoseconds", 1),
        ("storage", "byte_seconds", 2),
        ("history", "bytes", 3),
        ("human", "nanoseconds", 4),
        ("gray_release", "nanoseconds", 5),
    ] {
        let id = format!("formal-meter-{tid}-{dimension}");
        let record = json!({"id":id,"schema_version":"rsia.trusted_resource_meter.v1",
            "episode_id":ATTEMPT2,"ticket_id":tid.as_str(),"billing_scope":BILLING2,
            "root_snapshot_digest":seal.snapshot_digest,"host_registration_id":host.id,
            "meter_registration_id":meter.id,"meter_registration_digest":fingerprint(&meter).unwrap(),
            "observed_pid":std::process::id(),"observed_uid":host.host_uid,
            "dimension":dimension,"unit":unit,"amount":amount,
            "response_utf8":response_utf8,"response_digest":hash(response_utf8.as_bytes()),
            "request_digest":request_digest});
        put_witnessed(&mut s, Role::Host, HOST, "artifact", &id, &record).await;
        for to in [meter.id.as_str(), host.id.as_str()] {
            s.put_edge(&host_ctx, "artifact", &id, "artifact", to)
                .await
                .unwrap();
        }
        sources.push(TypedContentRef {
            kind: "artifact".into(),
            id,
            schema_version: "rsia.trusted_resource_meter.v1".into(),
            content_digest: content_digest(&record).unwrap(),
        });
    }
    let cost = EpisodeCostRecord {
        id: format!("formal-cost-{tid}"),
        schema_version: "rsia.complete_episode_cost.v1".into(),
        ticket_id: tid.as_str().into(),
        profile_registration_id: frozen.id.clone(),
        measurements: CompleteEpisodeCostMeasurements {
            episode_id: ATTEMPT2.into(),
            cpu_nanoseconds: Some(1),
            storage_byte_seconds: Some(2),
            retained_history_bytes: Some(3),
            human_nanoseconds: Some(4),
            gray_release_nanoseconds: Some(5),
            measurement_sources: sources.iter().map(|r| r.id.clone()).collect(),
        },
        measurement_sources: sources,
        observed_by: HOST.into(),
        observed_pid: std::process::id(),
        observed_uid: host.host_uid,
    };
    put_witnessed(&mut s, Role::Host, HOST, "artifact", &cost.id, &cost).await;
    for source in &cost.measurement_sources {
        s.put_edge(&host_ctx, "artifact", &cost.id, &source.kind, &source.id)
            .await
            .unwrap();
    }
    s.commit().await.unwrap();
    store.close().await;
    let store = Store::open(&db).await.unwrap();
    store.close().await;
    println!("IMITATED [second] end");
    let out = grader_child(&workspace, json!({"operation":"finalize","database":db.to_str().unwrap(),"namespace":NS,"actor":GRADER,"ticket_id":tid}))
        .wait_with_output()
        .unwrap();
    println!("STEP [second] finalize (binary, grader) status={:?} stderr={}", out.status.code(), String::from_utf8_lossy(&out.stderr).trim());
    assert!(out.status.success());

    let meta2 = json!({"host":host,"set":set,"candidate":candidate.id,"ticket":tid,"bundle":candidate.bundle_digest});
    let admin_value = |command: Value| {
        op(&db, &meta2, "administrator", command)
            .unwrap_or_else(|e| panic!("STEP [second] refused: {e}"))["value"]
            .clone()
    };
    let release = admin_value(json!({"operation":"approve","candidate_id":meta2["candidate"],"report_id":meta2["ticket"]}));
    let r2_id = release["id"].as_str().unwrap().to_owned();
    println!("REV [approve] -> ok release={r2_id}");
    old_check(&db, &old, "after approve").await;
    admin_value(json!({"operation":"canary","release_id":r2_id}));
    println!("REV [canary] -> ok");
    old_check(&db, &old, "after canary").await;
    let epoch = 0;
    admin_value(json!({"operation":"activate","release_id":r2_id,"expected_pointer_epoch":epoch}));
    println!("REV [activate] -> ok expected_pointer_epoch={epoch}");
    old_check(&db, &old, "after activate of the new release").await;
    println!("REV new profile_id: prepare {}", prepare_for(&db, "new-active", new_snapshot()).await);
    old_check(&db, &old, "at the end").await;
}

/// What the page does not say: wrong orders, the old profile_id in the new host
/// record, the old host record with the new program, old releases with the new.
#[tokio::test]
async fn r_new_registration_variants() {
    let Ok(dir) = std::env::var("REV_NEWREG_DB") else {
        return;
    };
    let admin = "administrator";
    let release_of = |db: PathBuf| async move {
        let store = Store::open(&db).await.unwrap();
        let mut s = store.session().await.unwrap();
        let p: Value = s.need(&ctx(Role::Admin, ADMIN), "pointer", "profile-pointer-ag095-profile").await.unwrap();
        drop(s);
        store.close().await;
        p
    };

    println!("REV == V1: the new program with the old host record");
    {
        let (_dir, db, old) = restore(Path::new(&dir));
        let was = Registered { host: old["host"].clone(), set: old["set"].clone() };
        attempt(&db, &was, admin, "old host record, bootstrap", &FormalOperatorCommand::Bootstrap);
        old_check(&db, &old, "V1").await;
    }

    println!("REV == V2: wrong orders, new profile_id");
    {
        let (_dir, db, old) = restore(Path::new(&dir));
        let (host, set) = new_host(&old, NEW_PROFILE);
        let at = Registered { host: serde_json::to_value(&host).unwrap(), set: serde_json::to_value(&set).unwrap() };
        let r = new_records(&host, NEW_PROFILE, "new-build");
        let provider = FormalOperatorCommand::RegisterProviderSource { provider: Box::new(r.provider.clone()) };
        let meter = FormalOperatorCommand::RegisterMeter { meter: Box::new(r.meter.clone()) };
        let freeze = FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(r.frozen.clone()) };
        let root = FormalOperatorCommand::EmptyRoot { root: Box::new(r.root.clone()) };
        attempt(&db, &at, admin, "provider before bootstrap", &provider);
        attempt(&db, &at, admin, "bootstrap", &FormalOperatorCommand::Bootstrap);
        attempt(&db, &at, admin, "bootstrap again, authority restarted", &FormalOperatorCommand::Bootstrap);
        attempt(&db, &at, admin, "meter before provider", &meter);
        attempt(&db, &at, admin, "freeze before provider", &freeze);
        attempt(&db, &at, admin, "empty_root before freeze", &root);
        attempt(&db, &at, admin, "provider", &provider);
        // The old meter names the old host.
        let mut with_old_meter = r.frozen.clone();
        with_old_meter.resource_instrumentation_id = Some("ag095-meter".into());
        with_old_meter.id = String::new();
        with_old_meter.id = with_old_meter.recompute_id().unwrap();
        attempt(&db, &at, admin, "freeze with the old meter", &FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(with_old_meter) });
        old_check(&db, &old, "V2 before the freeze").await;
        attempt(&db, &at, admin, "freeze", &freeze);
        attempt(&db, &at, admin, "empty_root", &root);
        println!("REV compile inputs -> {}", compile_inputs(&db, &r).await);
        old_check(&db, &old, "V2 at the end").await;

        println!("REV == V3: the new authority on the old release");
        let pointer = release_of(db.clone()).await;
        println!("REV old pointer {pointer}");
        let id = pointer["release_id"].as_str().or(pointer["active_release_id"].as_str()).unwrap_or("").to_owned();
        let epoch = pointer["epoch"].as_u64().unwrap();
        attempt(&db, &at, admin, "activate the old release", &raw(json!({"operation":"activate","release_id":id,"expected_pointer_epoch":epoch})));
        attempt(&db, &at, admin, "rollback to the old release", &raw(json!({"operation":"rollback","profile_id":"ag095-profile","target_release_id":id,"expected_pointer_epoch":epoch,"environment_digest":v2_env_digest()})));
        old_check(&db, &old, "V3").await;
    }

    println!("REV == V4: a new host record that still carries the old profile_id");
    {
        let (_dir, db, old) = restore(Path::new(&dir));
        let (host, set) = new_host(&old, "ag095-profile");
        let at = Registered { host: serde_json::to_value(&host).unwrap(), set: serde_json::to_value(&set).unwrap() };
        let fresh = new_records(&host, NEW_PROFILE, "v4-new");
        let same = new_records(&host, "ag095-profile", "v4-same");
        attempt(&db, &at, admin, "bootstrap", &FormalOperatorCommand::Bootstrap);
        attempt(&db, &at, admin, "provider", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(fresh.provider.clone()) });
        attempt(&db, &at, admin, "meter", &FormalOperatorCommand::RegisterMeter { meter: Box::new(fresh.meter.clone()) });
        attempt(&db, &at, admin, "freeze the new profile_id", &FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(fresh.frozen.clone()) });
        old_check(&db, &old, "V4 before the old profile_id is frozen again").await;
        attempt(&db, &at, admin, "provider (same)", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(same.provider.clone()) });
        attempt(&db, &at, admin, "meter (same)", &FormalOperatorCommand::RegisterMeter { meter: Box::new(same.meter.clone()) });
        attempt(&db, &at, admin, "freeze the old profile_id", &FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(same.frozen.clone()) });
        old_check(&db, &old, "V4 after the old profile_id is frozen again").await;
    }
}

/// The service holds the data directory; the old release as a parent under the
/// new profile_id; the old release in a host environment that changed.
#[tokio::test]
async fn r_new_registration_extra() {
    let Ok(dir) = std::env::var("REV_NEWREG_DB") else {
        return;
    };
    let admin = "administrator";
    let (_dir, db, old) = restore(Path::new(&dir));
    let (host, set) = new_host(&old, NEW_PROFILE);
    let at = Registered { host: serde_json::to_value(&host).unwrap(), set: serde_json::to_value(&set).unwrap() };
    let r = new_records(&host, NEW_PROFILE, "new-build");
    {
        // The lock `rsia serve` holds while it runs.
        let _held = evo_engine::data_directory_lock::DataDirectoryLock::acquire(&db).unwrap();
        attempt(&db, &at, admin, "bootstrap while the service holds the data directory", &FormalOperatorCommand::Bootstrap);
    }
    attempt(&db, &at, admin, "bootstrap", &FormalOperatorCommand::Bootstrap);
    attempt(&db, &at, admin, "provider", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(r.provider.clone()) });
    attempt(&db, &at, admin, "meter", &FormalOperatorCommand::RegisterMeter { meter: Box::new(r.meter.clone()) });
    attempt(&db, &at, admin, "freeze", &FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(r.frozen.clone()) });
    attempt(&db, &at, admin, "empty_root", &FormalOperatorCommand::EmptyRoot { root: Box::new(r.root.clone()) });
    {
        let store = Store::open(&db).await.unwrap();
        let mut s = store.session().await.unwrap();
        let bundle: Value = s.need(&ctx(Role::Admin, ADMIN), "artifact", &format!("formal-bundle-{}", old["bundle"].as_str().unwrap())).await.unwrap();
        let parent: evo_core::contract::ResolvedBundleV3 = serde_json::from_value(bundle["bundle"].clone()).unwrap();
        let worker = ctx(Role::Worker, PROPOSER);
        let watermark = s.watermark(&worker).await.unwrap().unwrap().0 as u64;
        let mut request = input_request(&r, watermark);
        request.profile.parent_digest = parent.digest.clone();
        request.search_parent = parent.skill.clone();
        request.search_parent_strategy = parent.improver.clone();
        request.expected_parent_strategy_digest = None;
        let out = Box::pin(resolve_current_compiler_inputs(&mut s, &worker, &request)).await.map(|_| "ok");
        println!("REV compile under the new profile_id with the old release as parent -> {out:?}");
        drop(s);
        store.close().await;
    }
    let mut changed = v2_snapshot();
    changed.host_version = "1.0.1".into();
    println!("REV old profile_id, host_version changed: prepare {}", prepare_for(&db, "env-1", changed).await);
    let mut changed = v2_snapshot();
    changed.model_id = "other-model".into();
    println!("REV old profile_id, model_id changed: prepare {}", prepare_for(&db, "env-2", changed).await);
    old_check(&db, &old, "extra, unchanged environment").await;
}
