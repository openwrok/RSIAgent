//! End-to-end Phase-1 real-flow upgrade scan test (`plan2:AM-59`, `plan2:D-119`,
//! `plan2:A1-21`). Exercises real Phase-1 write paths — host prepare, applied
//! receipt, feedback, ordinary skill proposal, management jobs, revocation and
//! cleanup to completion, formal evaluation with ticket issue receipt and
//! judgment recompute, and an active release + profile pointer — and asserts
//! that `scan_upgrade_directory_at` reports zero hard blockers.
#![cfg(any(target_os = "macos", target_os = "linux"))]

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    CapabilityLevel, HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2,
    ReviewedHostSourceEnvelopeV1, SurfaceCoverage, SystemSnapshotV3, ToolSourceV1,
};
use evo_core::evaluation::{
    ControlCondition, ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec,
    FormalExperimentPlanV41, FormalStatisticalUnit, Money, OptimizationBudgetPlan,
    OptimizerComparisonContract, RootStageBudgetPlanV1,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::holdout::{
    AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
    SequentialMode,
};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
use evo_core::{
    ArtifactKind, Context, FailureClass, Feedback, Outcome, Prepare, Proposal, Role, hash,
};
use evo_engine::dispatch::{
    ManagementDispatcher, ManagementResultV2, ManagementRevocationResultV2,
};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::release_store::{
    CurrentStageBundleRequest, PERSISTENT_RELEASE_SCHEMA, PROFILE_POINTER_SCHEMA,
    PersistentProfilePointer, PersistentRelease, PersistentReleaseState, ReleaseStore,
    TrustedHostExecutionEvidence, TypedSourceRef,
};
use evo_engine::service::{CompleteHostPrepareConfig, HostService};
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, ExecutionReceiptRequest, ExecutionSide, FixedGraderMethod,
    FixedGraderSpec, FrozenOracleEntry, GraderReceiptRequest, IndependentEvaluationControl,
    IssueTicketRequest, ProtectedHoldoutRecordV2, ProtectedInputRef, RegisteredEvaluationControlV3,
    StartExecutionRequest,
};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetCallFence, BudgetCallReservation, BudgetStage, E05TicketWitness, RootBudgetAuthorization,
    RootStagePlanBindRequest, StagePlanAttribution, UsageCharge,
};
use evo_storage::lifecycle::CleanupState;
use evo_storage::upgrade_scan::{UpgradeConfirmationItem, scan_upgrade_directory_at};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

const NS: &str = "real-flow-tenant";

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn ctx(actor: &str, role: Role) -> Context {
    Context::new(NS, actor, role).unwrap()
}

fn money(amount: &str) -> Money {
    Money {
        currency: "USD".into(),
        pricing_version: "pricing-v1".into(),
        amount: amount.into(),
    }
}

fn optimizer(arm: FixedOptimizerArm, implementation: &str) -> FixedOptimizerSpec {
    FixedOptimizerSpec {
        arm,
        implementation_digest: d(implementation),
        initial_s0_digest: d("s0"),
        base_model_digest: d("model"),
        tools_digest: d("tools"),
        authorized_materials_digest: d("materials"),
        task_partition_digest: d("partition"),
        context_limit_tokens: 4096,
        root_budget_scope_id: "rf-billing".into(),
        budget_limit: money("0.001"),
    }
}

fn trace_source(id: &str, body: &str) -> StoredTraceAuthority {
    StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: id.into(),
            body: body.as_bytes().to_vec(),
            parent_family: format!("family-{id}"),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: id.into(),
            parent_family: format!("family-{id}"),
            source_digest: hash(body.as_bytes()),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: body.into(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: body.len(),
    }
}

fn host_prepare_config() -> CompleteHostPrepareConfig {
    let source = ToolSourceV1 {
        schema_version: evo_core::contract::TOOL_SOURCE_SCHEMA.into(),
        domain: "mcp_protocol".into(),
        producer_id: "rmcp.ToolRouter.list_all".into(),
        producer_version: "rmcp-3.3.0".into(),
        definitions: serde_json::from_str(include_str!(
            "fixtures/ag168-actual-mcp-descriptors.json"
        ))
        .unwrap(),
    };
    CompleteHostPrepareConfig {
        profile_id: "profile-service".into(),
        system_snapshot: SystemSnapshotV3 {
            schema_version: "rsia.system_snapshot.v3".into(),
            profile_id: "profile-service".into(),
            host_id: "reference-host".into(),
            host_version: "1.0.0".into(),
            model_id: "disabled".into(),
            tools: source.names().unwrap(),
            tool_source: source,
            mandatory_context_digest: d("mandatory"),
        },
        host_surface_id: "reference-surface".into(),
        host_capabilities: HostCapabilities {
            available: ["fs_read".into()].into(),
            granted: ["fs_read".into()].into(),
        },
        evolution_enabled: true,
        capability_level: CapabilityLevel::ToolOnly,
    }
}

async fn run_management_job(
    dispatcher: &ManagementDispatcher,
    admin: &Context,
    operation: &str,
    payload: Value,
) -> Value {
    let queued = dispatcher.submit(admin, operation, payload).await.unwrap();
    let job_id = queued.identity().id.to_owned();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            let status =
                serde_json::to_value(dispatcher.status_view(admin, &job_id).await.unwrap())
                    .unwrap();
            if matches!(
                status["state"].as_str(),
                Some("succeeded" | "failed" | "cancelled" | "blocked")
            ) {
                return status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("management job reaches terminal state")
}

fn dir_snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            out.insert(name, fs::read(entry.path()).unwrap());
        }
    }
    out
}

#[tokio::test]
async fn real_phase1_service_release_and_revocation_flow_scans_with_zero_hard_blockers() {
    let root = tempfile::tempdir().unwrap();
    let data_dir = root.path().canonicalize().unwrap().join("private-data");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");
    drop(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db_path)
            .unwrap(),
    );

    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin", Role::Admin);
    let host = ctx("gateway-host", Role::Host);
    let agent = ctx("agent-a", Role::Agent);
    let proposer = ctx("proposer", Role::Worker);
    let executor = ctx("executor", Role::Worker);
    let evaluator = ctx("evaluator", Role::Evaluator);

    // 1. Register host surface and execute real HostService prepare, applied
    //    receipt, feedback, and ordinary skill proposal (writes kind='candidate'
    //    with `proposal` object and no `schema_version`).
    let surface_source = ReviewedHostSourceEnvelopeV1 {
        schema_version: "rsia.host_source_envelope.v1".into(),
        source_kind: "reviewed_fixture".into(),
        source_schema: "rsia.host_reviewed_declarations.v1".into(),
        extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
        original_utf8: concat!(
            "{\"schema_version\":\"rsia.host_reviewed_declarations.v1\",",
            "\"host\":\"reference-host\",\"host_version\":\"1.0.0\",\"declarations\":[",
            "{\"name\":\"model\",\"value_type\":\"string\",\"enum_values\":[],",
            "\"default\":{\"kind\":\"none\"}}]}"
        )
        .into(),
    };
    let surface_reg = HostSurfaceRegistrationV2 {
        adapter_version: "1.0.0".into(),
        classifications: vec![HostSurfaceClassificationV2 {
            name: "model".into(),
            coverage: SurfaceCoverage::RuntimeOwned,
            mapped_field: None,
            consumer: None,
            reason: "model identity remains host-owned in this ToolOnly fixture".into(),
            renamed_from: None,
            test_ref: None,
            capability: None,
        }],
        retired: vec![],
    };
    ReleaseStore::register_host_surface_from_source(
        &admin,
        &store,
        "reference-surface",
        surface_source,
        surface_reg,
        None,
    )
    .await
    .unwrap();

    let service = HostService::new(store.clone(), host.clone()).unwrap();
    let prepare_cfg = host_prepare_config();
    let prepared = service
        .prepare_complete(
            &agent,
            Prepare {
                request_key: "rf-prepare-1".into(),
                goal: "check config precedence".into(),
                capabilities: vec!["fs_read".into()],
            },
            &prepare_cfg,
        )
        .await
        .unwrap();

    let snapshot = ReleaseStore::read_run_snapshot(&host, &store, &prepared.run.id)
        .await
        .unwrap();
    ReleaseStore::record_applied_request(
        &host,
        &store,
        &prepared.run.id,
        TrustedHostExecutionEvidence {
            actual_request_material: snapshot.request_material.clone(),
            environment_digest: snapshot.environment_digest.clone(),
            host_surface_digest: snapshot.host_surface_digest.clone(),
            host_capabilities_digest: snapshot.host_capabilities_digest.clone(),
            offered: vec![],
            attached: vec![],
            used: vec![],
            execution_receipt_id: None,
            truncated: false,
        },
    )
    .await
    .unwrap();

    let feedback = service
        .feedback(
            &agent,
            Feedback {
                request_key: "rf-feedback-1".into(),
                run_id: prepared.run.id.clone(),
                outcome: Outcome::Failure,
                details: "needed higher priority config first".into(),
                failure_class: FailureClass::Reasoning,
            },
        )
        .await
        .unwrap();
    assert_eq!(feedback.verification, "self_reported_unverified");

    let skill_proposal = service
        .propose(
            &agent,
            Proposal {
                request_key: "rf-proposal-1".into(),
                run_id: prepared.run.id.clone(),
                kind: ArtifactKind::Skill,
                parent_snapshot: prepared.run.snapshot_id.clone(),
                hypothesis: "check workspace overrides before defaults".into(),
                applicability: "reference host".into(),
                counterexample: "unrelated hosts".into(),
                content: "inspect workspace config before default config".into(),
                required_capabilities: vec!["fs_read".into()],
                evidence_refs: vec![feedback.id.clone()],
                dependencies: vec![],
            },
        )
        .await
        .unwrap();

    // 2. Real management jobs + revocation cleanup to Complete:
    //    store a trusted source run + dependent stage_fact artifact, revoke via
    //    `source.revoke`, and drive `cleanup.continue` to `CleanupState::Complete`.
    let revoked_source = trace_source("rf-revoked-source", "revoked development trace");
    store_trace_authority(&store, &host, &revoked_source)
        .await
        .unwrap();
    {
        let mut session = store.session().await.unwrap();
        let dependent = json!({
            "id": "rf-revoked-dependent",
            "schema_version": "rsia.optimization.stage_fact.v1",
            "kind": "terminal_rejected",
            "payload": "derived from revoked source"
        });
        session
            .put(
                &admin,
                "artifact",
                "rf-revoked-dependent",
                admin.actor(),
                &dependent,
            )
            .await
            .unwrap();
        session
            .put_edge(
                &admin,
                "artifact",
                "rf-revoked-dependent",
                "run",
                &revoked_source.record.id,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let revoke_status = run_management_job(
        &dispatcher,
        &admin,
        "source.revoke",
        json!({
            "schema_version": "rsia.management.source_revoke.v1",
            "request_key": "rf-revoke-1",
            "source_kind": "run",
            "source_id": revoked_source.record.id,
        }),
    )
    .await;
    assert_eq!(
        revoke_status["state"],
        json!("succeeded"),
        "{revoke_status}"
    );
    let Some(ManagementResultV2::Revocation(ManagementRevocationResultV2::SourceRevoked {
        cleanup_job_id,
        watermark_seq,
        ..
    })) = serde_json::from_value(revoke_status["result"].clone()).unwrap()
    else {
        panic!("expected source_revoked result: {revoke_status}");
    };

    let mut page = 0usize;
    loop {
        page += 1;
        assert!(page < 20, "cleanup failed to reach Complete");
        let cont = run_management_job(
            &dispatcher,
            &admin,
            "cleanup.continue",
            json!({
                "schema_version": "rsia.management.cleanup_continue.v1",
                "request_key": format!("rf-cleanup-page-{page}"),
                "cleanup_job_id": cleanup_job_id,
                "edge_page_limit": 100,
            }),
        )
        .await;
        assert_eq!(cont["state"], json!("succeeded"), "{cont}");
        let Some(ManagementResultV2::Revocation(ManagementRevocationResultV2::CleanupContinued {
            cleanup_state,
            ..
        })) = serde_json::from_value(cont["result"].clone()).unwrap()
        else {
            panic!("expected cleanup_continued result: {cont}");
        };
        if cleanup_state == CleanupState::Complete {
            break;
        }
    }
    drop(dispatcher);

    // 3. Real formal evaluation pipeline (budget auth, stage plan, control,
    //    holdout, live trusted run source, staged release_candidate.v2, issued
    //    ticket + ticket issue receipt, executions, grader receipts,
    //    finalize_complete -> rsia.formal_evaluation.v3, recompute_judgment ->
    //    rsia.formal_judgment.v1) plus an active release & profile pointer.
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "rf-root-budget".into(),
                billing_scope: "rf-billing".into(),
                allowed_namespaces: vec![NS.into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: d("rf-budget-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 1_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();

    let n = 2u32;
    let mut v1 = ExperimentPlan::first_low_risk("formal-e05", 60).unwrap();
    v1.n_planned = n as usize;
    v1.monetary_budget = money("0.001");
    v1.frozen = true;
    v1.frozen_at = Some(1);
    v1.validate().unwrap();
    assert!(v1.conditions.contains(&ControlCondition::FixedImproverC));

    let alpha = ResearchFamilyAlphaPlan::new(
        "family-e05",
        "0.05",
        vec![
            AlphaAllocation {
                claim_id: "fixed-gain".into(),
                attempt_id: "attempt-1".into(),
                kind: FormalClaimKind::FixedSampleGain,
                alpha: "0.04".into(),
            },
            AlphaAllocation {
                claim_id: "early-reject".into(),
                attempt_id: "attempt-1".into(),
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
    let mut budget = OptimizationBudgetPlan::unfunded("rf-billing", "fixture-only", "USD").unwrap();
    budget.root_total = money("0.001");
    budget.admin_authorization_receipt_digest = Some(d("rf-budget-receipt"));
    for stage in &mut budget.stages {
        stage.per_call_limit.pricing_version = "pricing-v1".into();
        stage.experiment_total.pricing_version = "pricing-v1".into();
    }
    budget.validate().unwrap();
    let comparison = OptimizerComparisonContract::new(
        optimizer(FixedOptimizerArm::CSimple, "simple"),
        optimizer(FixedOptimizerArm::CSkillopt, "skillopt"),
        FixedOptimizerArm::CSkillopt,
    )
    .unwrap();
    let formal = FormalExperimentPlanV41::new(
        &v1,
        d("rf-preregistration"),
        &alpha,
        &comparison,
        &budget,
        anchors.digest().unwrap(),
        d("rf-sampling"),
        d("rf-common-mean"),
        FormalStatisticalUnit::IndependentTaskCluster,
        n,
    )
    .unwrap();
    let grader = FixedGraderSpec {
        schema_version: FixedGraderSpec::SCHEMA.into(),
        version: "exact-json-v1".into(),
        method: FixedGraderMethod::ExactJsonAnswerV1,
    };
    let control = RegisteredEvaluationControlV3 {
        schema_version: RegisteredEvaluationControlV3::SCHEMA.into(),
        id: "rf-control-1".into(),
        v1_plan_snapshot: v1.clone(),
        max_regression: evo_core::evaluation::FixedRegressionThreshold::new(0.125).unwrap(),
        formal_plan: formal,
        alpha_plan: alpha.clone(),
        optimizer_comparison: comparison,
        optimization_budget: budget,
        early_stop_plan: None,
        anchor_matrix: anchors.clone(),
        attempt_id: "attempt-1".into(),
        fixed_sample_claim_id: "fixed-gain".into(),
        billing_scope: "rf-billing".into(),
        executor_actor: "executor".into(),
        evaluator_actor: "evaluator".into(),
        proposer_actor: "proposer".into(),
        approver_actor: "admin".into(),
        oracle_digest: d("rf-oracle-version"),
        grader_digest: evo_core::fingerprint(&grader).unwrap(),
        fixed_grader: grader,
        evidence_scope: EvaluationEvidenceScope::ProgramFixture,
        created_at_unix_seconds: 2,
    };
    store
        .bind_root_stage_plan(
            &admin,
            &RootStagePlanBindRequest {
                billing_scope: "rf-billing".into(),
                expected_seq: 0,
                plan: RootStageBudgetPlanV1::from_optimization_budget(
                    control.optimization_budget.clone(),
                ),
            },
        )
        .await
        .unwrap();
    IndependentEvaluationControl::register_current_control(&evaluator, &store, control.clone())
        .await
        .unwrap();

    let live_source = trace_source("rf-live-source", "live development trace");
    store_trace_authority(&store, &host, &live_source)
        .await
        .unwrap();
    let env_digest = d("rf-environment");
    let bundle = trusted_compiler_inputs::software_candidate_current(
        &store,
        &proposer,
        &env_digest,
        "rf-candidate-bundle",
        watermark_seq,
    )
    .await
    .unwrap();
    let ordered_clusters: Vec<_> = (0..n).map(|i| format!("cluster-{i}")).collect();
    let pair = FrozenCandidatePair::new(
        v1.digest().unwrap(),
        d("rf-release-candidate"),
        bundle.parent_digest.clone(),
        3,
    )
    .unwrap();
    let manifest = HoldoutManifest::issue_after_candidates_frozen(
        &pair,
        "family-e05",
        alpha.digest().unwrap(),
        SequentialMode::Disabled,
        "epoch-1",
        "slice-1",
        ordered_clusters.clone(),
        ordered_clusters
            .iter()
            .map(|id| d(&format!("rf-source-{id}")))
            .collect(),
        "sampler-v1",
        d("rf-oracle-version"),
        anchors.digest().unwrap(),
        control.grader_digest.clone(),
        env_digest.clone(),
        d("rf-private-seed"),
        4,
    )
    .unwrap();
    let rotating_inputs: Vec<_> = ordered_clusters
        .iter()
        .enumerate()
        .map(|(idx, cluster)| ProtectedInputRef {
            target_id: format!("r{idx}"),
            cluster_or_anchor_id: cluster.clone(),
            input_artifact_id: format!("input-r{idx}"),
            input_digest: d(&format!("input-r{idx}")),
        })
        .collect();
    let anchor_inputs = vec![ProtectedInputRef {
        target_id: "a0".into(),
        cluster_or_anchor_id: "anchor-1".into(),
        input_artifact_id: "input-a0".into(),
        input_digest: d("input-a0"),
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
        id: "rf-holdout-1".into(),
        registration_id: control.id.clone(),
        frozen_configuration_digest: control.frozen_configuration().unwrap().digest().unwrap(),
        pair,
        manifest,
        candidate_bundle_digest: bundle.digest.clone(),
        baseline_bundle_digest: d("rf-baseline-bundle"),
        rotating_inputs,
        anchor_inputs,
        oracle_payload_digest: evo_core::fingerprint(&oracle_entries).unwrap(),
        oracle_entries,
    };
    IndependentEvaluationControl::register_current_holdout(&evaluator, &store, holdout.clone())
        .await
        .unwrap();
    trusted_compiler_inputs::persist_bundle_current(
        &store,
        &proposer,
        &bundle,
        &env_digest,
        watermark_seq,
    )
    .await
    .unwrap();
    let staged = ReleaseStore::stage_current_bundle(
        &proposer,
        &store,
        CurrentStageBundleRequest {
            candidate_id: holdout.pair.candidate_digest.clone(),
            bundle: bundle.clone(),
            environment_digest: env_digest.clone(),
            proposer_actor: proposer.actor().into(),
            sources: vec![TypedSourceRef {
                kind: "run".into(),
                id: live_source.record.id.clone(),
                content_digest: live_source.trace.source_digest.clone(),
            }],
            revoke_watermark: watermark_seq,
        },
    )
    .await
    .unwrap();

    let ticket = IndependentEvaluationControl::issue_ticket(
        &evaluator,
        &store,
        IssueTicketRequest {
            ticket_id: "rf-ticket-1".into(),
            registration_id: control.id.clone(),
            holdout_id: holdout.id.clone(),
            issued_at_unix_seconds: 5,
        },
    )
    .await
    .unwrap();

    let ticket_storage_id = format!(
        "e05-{}",
        evo_core::fingerprint(&("evaluation_ticket_v2", &ticket.id)).unwrap()
    );
    for (member, target_id) in ["r0", "r1", "a0"].into_iter().enumerate() {
        let mut receipts = Vec::new();
        for (side, answer) in [
            (ExecutionSide::Candidate, "ok"),
            (
                ExecutionSide::Baseline,
                if target_id == "a0" { "ok" } else { "wrong" },
            ),
        ] {
            let ordinal = member * 2 + receipts.len();
            let task = IndependentEvaluationControl::broker_task(
                &executor, &store, &ticket.id, target_id, side,
            )
            .await
            .unwrap();
            let call_id = format!("rf-call-{ordinal}");
            let ts = 10 + ordinal as i64 * 5;
            let fence = BudgetCallFence {
                billing_scope: "rf-billing".into(),
                call_id: call_id.clone(),
                actual_input_digest: task.request_digest.clone(),
                lease_token: format!("rf-lease-{ordinal}"),
                lease_epoch: 1,
                now: ts + 1,
            };
            {
                let mut session = store.session().await.unwrap();
                let stored = session
                    .object_row(&executor, "artifact", &ticket_storage_id)
                    .await
                    .unwrap()
                    .expect("persisted ticket row");
                let ticket_body: Value = serde_json::from_str(&stored.body).unwrap();
                let witness = StagePlanAttribution::E05Ticket(E05TicketWitness {
                    ticket_kind: "evaluation_ticket_v2".into(),
                    ticket_id: ticket.id.clone(),
                    ticket_storage_id: ticket_storage_id.clone(),
                    ticket_digest: evo_core::canonical_fingerprint(&ticket_body).unwrap(),
                });
                let reservation = BudgetCallReservation {
                    billing_scope: "rf-billing".into(),
                    call_id: call_id.clone(),
                    dispatch_group_id: ticket.id.clone(),
                    stage: BudgetStage::TaskExecution,
                    actual_input_digest: task.request_digest.clone(),
                    request_artifact: None,
                    max_cost_micros: 100,
                    lease_token: fence.lease_token.clone(),
                    lease_until: ts + 1_000,
                    now: ts,
                };
                session
                    .reserve_budget_call_with_stage_plan_typed(
                        &executor,
                        &reservation,
                        &[],
                        &witness,
                    )
                    .await
                    .unwrap()
                    .unwrap();
                session.commit().await.unwrap();
            }
            let dispatched = IndependentEvaluationControl::start_execution(
                &executor,
                &store,
                StartExecutionRequest {
                    ticket_id: ticket.id.clone(),
                    target_id: target_id.into(),
                    side,
                    fence: fence.clone(),
                },
            )
            .await
            .unwrap();
            let receipt_id = format!("rf-exec-receipt-{ordinal}");
            let receipt = IndependentEvaluationControl::record_execution_receipt(
                &executor,
                &store,
                ExecutionReceiptRequest {
                    receipt_id: receipt_id.clone(),
                    ticket_id: ticket.id.clone(),
                    target_id: target_id.into(),
                    side,
                    request_digest: task.request_digest,
                    output_artifact_id: format!("rf-output-{ordinal}"),
                    output_utf8: json!({"answer": answer}).to_string(),
                    budget_call_id: call_id.clone(),
                    latency_micros: 100,
                    issued_at_unix_seconds: ts + 2,
                },
            )
            .await
            .unwrap();
            let mut settled = fence;
            settled.now = ts + 3;
            store
                .finalize_budget_call(
                    &executor,
                    &settled,
                    &UsageCharge {
                        amount_micros: 10,
                        currency: "USD".into(),
                        pricing_version: "pricing-v1".into(),
                        provider_request_id: format!("rf-provider-{ordinal}"),
                        usage_record_id: format!("rf-usage-{ordinal}"),
                        output_digest: Some(receipt.output_digest),
                    },
                )
                .await
                .unwrap();
            store
                .close_budget_call_execution(
                    &executor,
                    "rf-billing",
                    &call_id,
                    dispatched.call.dispatch_id.as_deref().unwrap(),
                    "fixture_complete",
                    ts + 4,
                )
                .await
                .unwrap();
            receipts.push(receipt_id);
        }
        IndependentEvaluationControl::record_grader_receipt(
            &evaluator,
            &store,
            GraderReceiptRequest {
                receipt_id: format!("rf-grade-{member}"),
                ticket_id: ticket.id.clone(),
                target_id: target_id.into(),
                candidate_execution_receipt_id: receipts[0].clone(),
                baseline_execution_receipt_id: receipts[1].clone(),
                issued_at_unix_seconds: 100 + member as i64,
            },
        )
        .await
        .unwrap();
    }

    let complete =
        IndependentEvaluationControl::finalize_complete(&evaluator, &store, &ticket.id, 1_000)
            .await
            .unwrap();
    assert_eq!(
        serde_json::to_value(complete).unwrap()["variant"],
        json!("complete_batch")
    );
    let derived_report_id =
        IndependentEvaluationControl::recompute_judgment(&evaluator, &store, &ticket.id)
            .await
            .unwrap();

    // Persist typed PersistentRelease (Active) + PersistentProfilePointer using
    // the real production struct types linked to the staged candidate and report.
    let release_id = "rf-release-active-1".to_owned();
    let pointer_id = format!("profile-pointer-{}", staged.profile_id);
    let release = PersistentRelease {
        id: release_id.clone(),
        schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
        candidate_id: staged.id.clone(),
        bundle_digest: staged.bundle_digest.clone(),
        environment_digest: staged.environment_digest.clone(),
        profile_id: staged.profile_id.clone(),
        parent_digest: staged.parent_digest.clone(),
        baseline_bundle_digest: holdout.baseline_bundle_digest.clone(),
        report_id: derived_report_id,
        report_digest: d("rf-report-digest"),
        proposer_actor: proposer.actor().into(),
        evaluator_actor: evaluator.actor().into(),
        approved_by: admin.actor().into(),
        expected_parent_release_id: None,
        expected_pointer_epoch: 0,
        state: PersistentReleaseState::Active,
        delivery_environment_digest: None,
    };
    let pointer = PersistentProfilePointer {
        id: pointer_id.clone(),
        schema_version: PROFILE_POINTER_SCHEMA.into(),
        profile_id: staged.profile_id.clone(),
        active_release_id: Some(release_id.clone()),
        active_bundle_digest: Some(staged.bundle_digest.clone()),
        epoch: 1,
    };
    {
        let mut session = store.session().await.unwrap();
        session
            .put(&admin, "release", &release.id, admin.actor(), &release)
            .await
            .unwrap();
        session
            .put_edge(&admin, "release", &release.id, "artifact", &staged.id)
            .await
            .unwrap();
        session
            .put(&admin, "pointer", &pointer.id, admin.actor(), &pointer)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    store.close().await;

    // Trim only post-Phase-1 migration ledger entries (version > 8) added by
    // Store::open on this Phase-2 branch, checkpoint WAL cleanly, and assert
    // all expected real Phase-1 object kinds are persisted before scanning.
    let status = Command::new("python3")
        .args([
            "-B",
            "-c",
            r#"
import json, sqlite3, sys
con = sqlite3.connect(sys.argv[1], timeout=30)
kinds = {row[0] for row in con.execute("SELECT DISTINCT kind FROM objects")}
expected = {"artifact", "candidate", "feedback", "job", "pointer", "receipt", "release", "run", "tombstone"}
missing = sorted(expected - kinds)
assert not missing, f"missing real object kinds: {missing} (present: {sorted(kinds)})"
redacted = con.execute(
    "SELECT COUNT(*) FROM objects WHERE json_extract(body, '$.schema_version') = 'rsia.redacted.v1'"
).fetchone()[0]
assert redacted >= 1, "expected at least one redacted artifact from revocation cleanup"
ticket_receipt = con.execute(
    "SELECT COUNT(*) FROM objects WHERE kind='artifact' AND json_extract(body, '$.record_kind') = 'evaluation_ticket_issue_receipt_v1'"
).fetchone()[0]
assert ticket_receipt >= 1, "expected evaluation_ticket_issue_receipt_v1 from issue_ticket"
con.execute("DELETE FROM _sqlx_migrations WHERE version > 8")
con.commit()
con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
con.close()
"#,
        ])
        .arg(&db_path)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "phase-1 prep failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    for sidecar in ["rsia.sqlite3-wal", "rsia.sqlite3-shm"] {
        let path = data_dir.join(sidecar);
        if path.exists() {
            fs::remove_file(path).unwrap();
        }
    }
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();

    let before = dir_snapshot(&data_dir);
    let now_ms = evo_core::clock::Clock::process().millis().unwrap() + 60_000;
    let report = scan_upgrade_directory_at(&data_dir, now_ms).await;
    let after = dir_snapshot(&data_dir);

    assert_eq!(before, after, "upgrade scan must remain strictly read-only");
    assert!(
        report.hard_blockers.is_empty(),
        "real Phase-1 workflow DB must produce zero hard blockers, got: {:#?}",
        report.hard_blockers
    );

    // Active formal release + pointer must appear in confirmation_list.
    assert!(
        report.confirmation_list.iter().any(|item| matches!(
            item,
            UpgradeConfirmationItem::ActiveFormalRelease {
                namespace,
                release_id: rid,
                pointer_id: Some(pid),
                ..
            } if namespace == NS && rid == &release_id && pid == &pointer_id
        )),
        "expected ActiveFormalRelease for real active release: {:#?}",
        report.confirmation_list
    );

    // Ordinary skill proposal (`kind='candidate'` without `schema_version`)
    // must be skipped cleanly — never in confirmation_list or hard_blockers.
    let confirmation_json = serde_json::to_string(&report.confirmation_list).unwrap();
    assert!(
        !confirmation_json.contains(&skill_proposal.id),
        "ordinary skill proposal must not appear in confirmation_list: {confirmation_json}"
    );
}
