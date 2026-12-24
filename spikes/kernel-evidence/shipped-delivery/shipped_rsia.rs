
// ---- Review: can the shipped `rsia` deliver a formally approved release? ----

/// What the real `rsia mcp` / `rsia serve` stored for their own prepares.
fn rsia_sends(which: &str) -> (evo_core::contract::SystemSnapshotV3, HostCapabilities, String) {
    let all: Value = serde_json::from_slice(&std::fs::read(std::env::var("REV_RSIA_SENDS").unwrap()).unwrap()).unwrap();
    let v = &all[which];
    (
        serde_json::from_value(v["snapshot"].clone()).unwrap(),
        serde_json::from_value(v["capabilities"].clone()).unwrap(),
        v["environment"].as_str().unwrap().into(),
    )
}

fn sealed(
    mut host: evo_engine::formal_authority::RegisteredFormalHostV2,
    mut set: RegisteredPrincipalSet,
) -> (evo_engine::formal_authority::RegisteredFormalHostV2, RegisteredPrincipalSet) {
    host.host_id = host.snapshot.host_id.clone();
    host.host_version = host.snapshot.host_version.clone();
    host.id = host.recompute_id().unwrap();
    set.id = format!("formal-principals-{}", host.id);
    set.host_registration_id = host.id.clone();
    (host, set)
}

/// The older record formats (host v1, profile v1), which the operator socket
/// still takes. `environment` is written into the profile as it is given.
fn legacy_records(
    host: &evo_engine::formal_authority::RegisteredFormalHostV2,
    set: &RegisteredPrincipalSet,
    environment: &str,
) -> (
    evo_engine::formal_authority::RegisteredFormalHost,
    RegisteredPrincipalSet,
    evo_engine::formal_authority::RegisteredExternalProviderV3,
    RegisteredResourceInstrumentation,
    evo_engine::formal_authority::FrozenCompilerProfile,
    evo_engine::formal_authority::EmptyRootAuthorization,
) {
    let snapshot = json!({"schema_version":"rsia.system_snapshot.v2","profile_id":"default","host_id":host.host_id,
        "host_version":host.host_version,"model_id":host.snapshot.model_id,"tools":[],
        "mandatory_context_digest":host.snapshot.mandatory_context_digest});
    let mut set = set.clone();
    set.id = "formal-principals-formal-host-v1-default".into();
    set.host_registration_id = "formal-host-v1-default".into();
    let mut old = serde_json::to_value(host).unwrap();
    old["schema_version"] = json!("rsia.registered_formal_host.v1");
    old["id"] = json!("formal-host-v1-default");
    old["snapshot"] = snapshot.clone();
    old["credential_binding_digest"] = json!(set.binding_digest().unwrap());
    let old: evo_engine::formal_authority::RegisteredFormalHost = serde_json::from_value(old).unwrap();
    set.validate(&old).unwrap();
    let mut named = host.clone();
    named.id = old.id.clone();
    let r = new_records(&named, "default", "legacy");
    let mut frozen = serde_json::to_value(&r.frozen).unwrap();
    frozen["schema_version"] = json!("rsia.frozen_compiler_profile.v1");
    frozen["id"] = json!("profile-v1-default");
    frozen["system_snapshot"] = snapshot;
    frozen["environment_digest"] = json!(environment);
    let frozen: evo_engine::formal_authority::FrozenCompilerProfile = serde_json::from_value(frozen).unwrap();
    let mut root = r.root;
    root.profile_registration_id = frozen.id.clone();
    root.profile_digest = fingerprint(&frozen).unwrap();
    (old, set, r.provider, r.meter, frozen, root)
}

/// Registers profile_id "default", runs an evaluation to `activate`, asks for
/// it like a custom host does, and leaves the database for the real `rsia`.
/// REV_RECORDS=current: host v2 and profile v2. legacy-http / legacy-mcp: host
/// v1 and profile v1 whose environment_digest is the one `rsia` sends.
#[tokio::test]
async fn r_default() {
    let Ok(save_to) = std::env::var("REV_DEFAULT_OUT") else {
        return;
    };
    let kind = std::env::var("REV_RECORDS").unwrap();
    let (_dir, db, old) = restore(Path::new(&std::env::var("REV_NEWREG_DB").unwrap()));
    let (host2, set2) = new_host(&old, "default");
    let admin_role = "administrator";
    let host: evo_engine::formal_authority::LoadedRegisteredFormalHost;
    let at: Registered;
    struct Any {
        provider: evo_engine::formal_authority::RegisteredExternalProviderV3,
        meter: RegisteredResourceInstrumentation,
        frozen: evo_engine::formal_authority::LoadedFrozenCompilerProfile,
        root: evo_engine::formal_authority::EmptyRootAuthorization,
        environment: String,
    }
    type Records = Any;
    let (records, freeze) = if kind == "current" {
        let r = new_records(&host2, "default", "default");
        at = Registered { host: serde_json::to_value(&host2).unwrap(), set: serde_json::to_value(&set2).unwrap() };
        host = host2.clone().into();
        let freeze = FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(r.frozen.clone()) };
        (Any { provider: r.provider, meter: r.meter, frozen: r.frozen.into(), root: r.root, environment: r.environment }, freeze)
    } else {
        let (_, _, environment) = rsia_sends(kind.strip_prefix("legacy-").unwrap());
        let (old_host, set, provider, meter, frozen, root) = legacy_records(&host2, &set2, &environment);
        at = Registered { host: serde_json::to_value(&old_host).unwrap(), set: serde_json::to_value(&set).unwrap() };
        host = old_host.into();
        let freeze = FormalOperatorCommand::FreezeProfile { profile: Box::new(frozen.clone()) };
        (Any { provider, meter, frozen: frozen.into(), root, environment }, freeze)
    };
    println!("REV records {kind}, profile environment_digest {}", records.environment);
    assert!(attempt(&db, &at, admin_role, "bootstrap", &FormalOperatorCommand::Bootstrap));
    assert!(attempt(&db, &at, admin_role, "register_provider", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(records.provider.clone()) }));
    assert!(attempt(&db, &at, admin_role, "register_meter", &FormalOperatorCommand::RegisterMeter { meter: Box::new(records.meter.clone()) }));
    assert!(attempt(&db, &at, admin_role, "freeze_profile", &freeze));
    assert!(attempt(&db, &at, admin_role, "empty_root", &FormalOperatorCommand::EmptyRoot { root: Box::new(records.root.clone()) }));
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
    
    println!("REV [ticket] -> ok {}", tid.as_str());
    store.close().await;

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

    let meta2 = json!({"host":host,"set":at.set,"candidate":candidate.id,"ticket":tid,"bundle":candidate.bundle_digest});
    let admin_value = |command: Value| {
        op(&db, &meta2, "administrator", command)
            .unwrap_or_else(|e| panic!("STEP [second] refused: {e}"))["value"]
            .clone()
    };
    let release = admin_value(json!({"operation":"approve","candidate_id":meta2["candidate"],"report_id":meta2["ticket"]}));
    let r2_id = release["id"].as_str().unwrap().to_owned();
    println!("REV [approve] -> ok release={r2_id}");
    admin_value(json!({"operation":"canary","release_id":r2_id}));
    println!("REV [canary] -> ok");
    let epoch = 0;
    admin_value(json!({"operation":"activate","release_id":r2_id,"expected_pointer_epoch":epoch}));
    println!("REV [activate] -> ok expected_pointer_epoch={epoch}");

    let own = evo_core::contract::SystemSnapshotV3 { profile_id: "default".into(), ..v2_snapshot() };
    println!("REV control, custom host under \"default\": prepare {}", prepare_for(&db, "default-control", own).await);
    std::fs::create_dir_all(&save_to).unwrap();
    for entry in std::fs::read_dir(db.parent().unwrap()).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("ag095.sqlite3") {
            std::fs::copy(entry.path(), Path::new(&save_to).join(&name)).unwrap();
        }
    }
    std::fs::write(Path::new(&save_to).join("meta.json"), serde_json::to_vec(&meta2).unwrap()).unwrap();
    println!("REV saved");
}

/// Same database after `rsia` ran on it: the custom-host call once more.
#[tokio::test]
async fn r_default_control() {
    let Ok(db) = std::env::var("REV_CONTROL_DB") else {
        return;
    };
    let own = evo_core::contract::SystemSnapshotV3 { profile_id: "default".into(), ..v2_snapshot() };
    println!("REV control after rsia: prepare {}", prepare_for(Path::new(&db), "default-control-2", own).await);
}

/// The error text behind the public code `conflict`: the library call with the
/// exact configuration the real `rsia` used on this database.
#[tokio::test]
async fn r_text() {
    let Ok(db) = std::env::var("REV_TEXT_DB") else {
        return;
    };
    for which in ["http", "mcp"] {
        let (snapshot, caps, _) = rsia_sends(which);
        let store = Store::open(Path::new(&db)).await.unwrap();
        let service = evo_engine::service::HostService::new(store.clone(), ctx(Role::Host, "gateway-host")).unwrap();
        let config = evo_engine::service::CompleteHostPrepareConfig {
            profile_id: "default".into(),
            host_surface_id: format!("rsia-{which}-structural-surface-v3"),
            system_snapshot: snapshot,
            host_capabilities: caps,
            evolution_enabled: true,
            capability_level: evo_core::contract::CapabilityLevel::ToolOnly,
        };
        let request = evo_core::Prepare { request_key: format!("text-{which}"), goal: "cleanup probe goal".into(), capabilities: vec![] };
        let out = service.prepare_complete(&ctx(Role::Agent, "agent-a"), request, &config).await;
        println!("REV text, rsia's own {which} configuration: {:?}", out.map(|p| p.skills.iter().map(|s| s.content.clone()).collect::<Vec<_>>()));
        drop(service);
        store.close().await;
    }
}

/// Which registrations `bootstrap` and `freeze_profile` take, compared with
/// what `rsia` sends.
#[tokio::test]
async fn r_match() {
    let Ok(dir) = std::env::var("REV_MATCH_DB") else {
        return;
    };
    let admin = "administrator";
    let wire = evo_core::model_protocol::registered_chat_wire_v1_tool_source();
    for which in ["http", "mcp"] {
        let (sent, caps, environment) = rsia_sends(which);
        assert_eq!(sent.environment_digest(&caps).unwrap(), environment);
        println!("REV == {which}: rsia sends environment_digest {environment}");
        let (_dir, db, old) = restore(Path::new(&dir));
        let (base, set) = new_host(&old, "default");

        // 1. A complete host with exactly the snapshot rsia sends.
        let mut exact = base.clone();
        exact.snapshot = sent.clone();
        exact.capabilities = caps.clone();
        let (exact, exact_set) = sealed(exact, set.clone());
        println!("REV validate_content -> {:?}", exact.validate_content());
        let at = Registered { host: serde_json::to_value(&exact).unwrap(), set: serde_json::to_value(&exact_set).unwrap() };
        attempt(&db, &at, admin, "bootstrap, host v2 with rsia's exact snapshot", &FormalOperatorCommand::Bootstrap);

        // 2. The nearest complete host: only the tool source (and its names) differ.
        let mut near = exact.clone();
        near.snapshot.tool_source = wire.clone();
        near.snapshot.tools = vec![];
        let (near, near_set) = sealed(near, set.clone());
        println!("REV nearest host v2: environment_digest {}", near.snapshot.environment_digest(&caps).unwrap());
        let at = Registered { host: serde_json::to_value(&near).unwrap(), set: serde_json::to_value(&near_set).unwrap() };
        if attempt(&db, &at, admin, "bootstrap, nearest host v2", &FormalOperatorCommand::Bootstrap) {
            let mut r = new_records(&near, "default", which);
            attempt(&db, &at, admin, "provider", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(r.provider.clone()) });
            attempt(&db, &at, admin, "meter", &FormalOperatorCommand::RegisterMeter { meter: Box::new(r.meter.clone()) });
            r.frozen.capabilities = caps.clone();
            for (label, snapshot, digest) in [
                ("freeze profile v2 with rsia's snapshot", sent.clone(), environment.clone()),
                ("freeze profile v2 with the host's snapshot but rsia's digest", near.snapshot.clone(), environment.clone()),
                ("freeze profile v2, all from the host", near.snapshot.clone(), near.snapshot.environment_digest(&caps).unwrap()),
            ] {
                let mut p = r.frozen.clone();
                p.system_snapshot = snapshot;
                p.environment_digest = digest;
                p.id = String::new();
                p.id = p.recompute_id().unwrap();
                attempt(&db, &at, admin, label, &FormalOperatorCommand::FreezeProfileComplete { profile: Box::new(p) });
            }
        }

        // 3. The older record formats.
        let (_dir, db, _) = restore(Path::new(&dir));
        let (old_host, old_set, provider, meter, frozen, root) = legacy_records(&base, &set, &environment);
        let at = Registered { host: serde_json::to_value(&old_host).unwrap(), set: serde_json::to_value(&old_set).unwrap() };
        attempt(&db, &at, admin, "bootstrap, host v1", &FormalOperatorCommand::Bootstrap);
        attempt(&db, &at, admin, "provider", &FormalOperatorCommand::RegisterProviderSource { provider: Box::new(provider) });
        attempt(&db, &at, admin, "meter", &FormalOperatorCommand::RegisterMeter { meter: Box::new(meter) });
        attempt(&db, &at, admin, "freeze profile v1 with rsia's digest", &FormalOperatorCommand::FreezeProfile { profile: Box::new(frozen) });
        attempt(&db, &at, admin, "empty_root", &FormalOperatorCommand::EmptyRoot { root: Box::new(root) });
    }
}
