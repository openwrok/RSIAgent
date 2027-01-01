//! Tests for post-`host_surface.register` refresh failure gating: any failure
//! before or after the DB write marks the live delivery digest table
//! unavailable so every subsequent `evaluation.start` returns
//! `delivery_surface_changed` (zero tickets, zero budget calls, unchanged DB)
//! until a later refresh succeeds or the process restarts (plan2:MT-10).

#[cfg(test)]
mod tests {
    use super::super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use evo_core::contract::{
        HostCapabilities, HostSurfaceClassificationV2, HostSurfaceRegistrationV2, ImproverPatch,
        PatchOp, Profile, ReviewedHostSourceEnvelopeV1, SkillPatch, SkillSnapshot, SurfaceCoverage,
        SystemSnapshot,
    };
    use evo_core::evaluation::{
        ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec, FixedRegressionThreshold,
        FormalExperimentPlanV41, FormalStatisticalUnit, Money, OptimizationBudgetPlan,
        OptimizerComparisonContract, ProfileKind, RootStageBudgetPlanV1,
    };
    use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
    use evo_core::holdout::{
        AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
        SequentialMode,
    };
    use evo_core::optimization::{OptimizationTrace, TraceOutcome};
    use evo_core::sequential::{AlphaAllocation, FormalClaimKind, ResearchFamilyAlphaPlan};
    use evo_core::{Strategy, fingerprint, hash};
    use evo_engine::delivery_surface::{
        DELIVERY_SURFACE_CHANGED_CODE, DELIVERY_SURFACE_SCHEMA, LiveDeliveryDigests,
        compute_delivery_mismatches, delivery_surface_record_id,
        load_selected_delivery_surface_digest_in_session, sync_delivery_surfaces_for_configs,
    };
    use evo_engine::dispatch::ManagementDispatcher;
    use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
    use evo_engine::formal_authority::{
        CompilerInputRequest, EmptyRootAuthorization, FormalRegistry, FrozenCompilerProfile,
        HOST_SCHEMA, PROFILE_SCHEMA, PROVIDER_SCHEMA, RegisteredExternalProvider,
        RegisteredFormalHost, TypedContentRef, empty_root_strategy,
    };
    use evo_engine::hosts::{
        HTTP_GATEWAY_HOST_ID, HTTP_GATEWAY_SURFACE_ID, MCP_GATEWAY_HOST_ID, MCP_GATEWAY_SURFACE_ID,
        register_reviewed_host_surface_json,
    };
    use evo_engine::release_store::{
        CurrentStageBundleRequest, PERSISTENT_RELEASE_SCHEMA, PersistentProfilePointer,
        PersistentRelease, PersistentReleaseState, ReleaseStore, TypedSourceRef,
    };
    use evo_engine::service::HostService;
    use evo_engine::streaming_evaluator::{
        EvaluationEvidenceScope, FixedGraderMethod, FixedGraderSpec, FrozenOracleEntry,
        IndependentEvaluationControl, ProtectedHoldoutRecordV2, ProtectedInputRef,
        RegisteredEvaluationControlV3,
    };
    use evo_storage::Store;
    use evo_storage::budget::{RootBudgetAuthorization, RootStagePlanBindRequest};
    use serde_json::{Value, json};
    use std::collections::BTreeSet;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;
    use std::time::Duration;
    use tempfile::TempDir;
    use tower::ServiceExt;

    const NS: &str = "n";
    const BASE_PROFILE: &str = "default";
    const ADMIN_ACTOR: &str = "service-admin";
    const GRADER_ACTOR: &str = "evaluator";
    const HOST_ACTOR: &str = "eval-host";
    const WORKER_ACTOR: &str = "worker";
    const ADMIN_TOKEN: &str = "rf-admin-token-0123456789abcdef";
    const EVAL_TOKEN: &str = "rf-eval-token-0123456789abcdef0";
    const AGENT_A_TOKEN: &str = "rf-agent-a-tok-0123456789abcdef";
    const ROTATING: u32 = 20;

    fn d(label: &str) -> String {
        hash(label.as_bytes())
    }

    fn ctx(role: Role, actor: &str) -> Context {
        Context::new(NS, actor, role).unwrap()
    }

    async fn register_surface(
        admin: &Context,
        store: &Store,
        id: &str,
        host: &str,
        version: &str,
        default_value: &str,
    ) {
        let original = json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": host,
            "host_version": version,
            "declarations": [{
                "name": "model",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "value", "value": default_value}
            }]
        });
        let source = ReviewedHostSourceEnvelopeV1 {
            schema_version: "rsia.host_source_envelope.v1".into(),
            source_kind: "reviewed_fixture".into(),
            source_schema: "rsia.host_reviewed_declarations.v1".into(),
            extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
            original_utf8: serde_json::to_string(&original).unwrap(),
        };
        register_reviewed_host_surface_json(
            admin,
            store,
            id,
            &serde_json::to_string(&source).unwrap(),
            HostSurfaceRegistrationV2 {
                adapter_version: "1.0.0".into(),
                classifications: vec![HostSurfaceClassificationV2 {
                    name: "model".into(),
                    coverage: SurfaceCoverage::RuntimeOwned,
                    mapped_field: None,
                    consumer: None,
                    reason: "runtime owned".into(),
                    renamed_from: None,
                    test_ref: None,
                    capability: None,
                }],
                retired: vec![],
            },
            None,
        )
        .await
        .unwrap();
    }

    struct FormalCandidateSetup {
        control_id: String,
        holdout_id: String,
    }

    /// Registers a complete `Current` formal host/provider/profile/candidate/control/holdout
    /// pinned to `delivery_surface_digest` so `POST /v1/manage/evaluation.start` reaches the
    /// delivery-surface gate and succeeds whenever the gate allows it.
    async fn setup_formal_candidate_pinned_to_surface(
        store: &Store,
        profile_id: &str,
        delivery_surface_digest: &str,
        suffix: &str,
    ) -> FormalCandidateSetup {
        let admin = ctx(Role::Admin, ADMIN_ACTOR);
        let evaluator = ctx(Role::Evaluator, GRADER_ACTOR);
        let host_c = ctx(Role::Host, HOST_ACTOR);
        let worker = ctx(Role::Worker, WORKER_ACTOR);

        let rec_id = delivery_surface_record_id(delivery_surface_digest);
        let delivery_ref = {
            let mut s = store.session().await.unwrap();
            let body: Value = s.need(&admin, "artifact", &rec_id).await.unwrap();
            s.commit().await.unwrap();
            TypedContentRef {
                kind: "artifact".into(),
                id: rec_id,
                schema_version: DELIVERY_SURFACE_SCHEMA.into(),
                content_digest: fingerprint(&body).unwrap(),
            }
        };

        let snapshot = SystemSnapshot {
            schema_version: "rsia.system_snapshot.v1".into(),
            profile_id: profile_id.into(),
            host_id: format!("rf-eval-host-{suffix}"),
            host_version: "1.0.0".into(),
            model_id: "rf-eval-model".into(),
            tools: vec![],
            mandatory_context_digest: d(&format!("rf-mc-{suffix}")),
        };
        let caps = HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        };
        let eval_env_digest = snapshot.digest().unwrap();

        let host = RegisteredFormalHost {
            id: format!("rf-host-{suffix}"),
            schema_version: HOST_SCHEMA.into(),
            namespace: NS.into(),
            host_id: snapshot.host_id.clone(),
            host_version: snapshot.host_version.clone(),
            code_digest: d(&format!("rf-code-{suffix}")),
            grader_code_digest: d(&format!("rf-grader-code-{suffix}")),
            host_uid: 41_001,
            grader_uid: 41_002,
            administrator_uid: 41_003,
            host_workspace: "/rf/host".into(),
            grader_workspace: "/rf/grader".into(),
            grader_credential_environment_key: "RSIA_RF_GRADER_KEY".into(),
            host_principal: d(&format!("rf-host-p-{suffix}")),
            grader_principal: d(&format!("rf-grader-p-{suffix}")),
            administrator_principal: d(&format!("rf-admin-p-{suffix}")),
            worker_principal: d(&format!("rf-worker-p-{suffix}")),
            credential_binding_digest: d(&format!("rf-cred-bind-{suffix}")),
            isolated_workspace_digest: d(&format!("rf-host-ws-{suffix}")),
            grader_workspace_digest: d(&format!("rf-grader-ws-{suffix}")),
            snapshot: snapshot.clone(),
            capabilities: caps.clone(),
            host_surface_digest: d(&format!("rf-surface-{suffix}")),
            adapter_digest: d(&format!("rf-adapter-{suffix}")),
            authorized_by: ADMIN_ACTOR.into(),
        };

        let pricing_version = format!("rf-pricing-{suffix}");
        let provider = RegisteredExternalProvider {
            id: format!("rf-provider-{suffix}"),
            schema_version: PROVIDER_SCHEMA.into(),
            namespace: NS.into(),
            host_registration_id: host.id.clone(),
            endpoint: "https://provider.fixture.invalid/v1/chat/completions".into(),
            provider_model: "rf-eval-model".into(),
            model_digest: hash(b"rf-eval-model"),
            transport_code_digest: host.code_digest.clone(),
            credential_environment_key: "RSIA_RF_UNUSED_CRED".into(),
            credential_principal: host.host_principal.clone(),
            currency: "USD".into(),
            pricing_version: pricing_version.clone(),
            input_micros_per_million_tokens: 1_000_000,
            output_micros_per_million_tokens: 1_000_000,
            max_output_tokens: 64,
            authorized_by: ADMIN_ACTOR.into(),
        };

        FormalRegistry::register_host(&admin, store, host.clone())
            .await
            .unwrap();
        FormalRegistry::register_provider(&admin, store, provider.clone())
            .await
            .unwrap();

        let frozen = FrozenCompilerProfile {
            id: format!("rf-profile-{suffix}"),
            schema_version: PROFILE_SCHEMA.into(),
            namespace: NS.into(),
            profile_id: profile_id.into(),
            version: 1,
            host_registration_id: host.id.clone(),
            provider_registration_id: provider.id.clone(),
            resource_instrumentation_id: None,
            system_snapshot: snapshot,
            capabilities: caps.clone(),
            environment_digest: eval_env_digest.clone(),
            baseline_skill: SkillSnapshot::empty(),
            baseline_strategy: Strategy::default(),
            dependencies: vec![delivery_ref],
            purpose: Purpose::Development,
            application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
            authorized_by: ADMIN_ACTOR.into(),
        };
        FormalRegistry::freeze_profile(&admin, store, frozen.clone())
            .await
            .unwrap();

        let root = EmptyRootAuthorization {
            id: format!("rf-root-{suffix}"),
            schema_version: evo_engine::formal_authority::ROOT_SCHEMA.into(),
            namespace: NS.into(),
            host_registration_id: host.id.clone(),
            profile_registration_id: frozen.id.clone(),
            profile_digest: fingerprint(&frozen).unwrap(),
            skill: SkillSnapshot::empty(),
            strategy: empty_root_strategy(),
            authorized_by: ADMIN_ACTOR.into(),
        };
        let parent_digest = FormalRegistry::authorize_empty_root(&admin, store, root.clone())
            .await
            .unwrap();

        let billing_scope = format!("rf-billing-{suffix}");
        let attempt_id = format!("rf-attempt-{suffix}");
        let control_id = format!("rf-control-{suffix}");
        let holdout_id = format!("rf-holdout-{suffix}");

        let body = format!("trusted rf trace {suffix}");
        let body_len = body.len();
        let source = StoredTraceAuthority {
            schema_version: "rsia.optimization.source.v1".into(),
            record: StoredRunRecord {
                id: format!("rf-src-{suffix}"),
                body: body.as_bytes().to_vec(),
                parent_family: format!("rf-family-{suffix}"),
                task_origin: TaskOrigin::TrustedRun,
                execution_attestation: ExecutionAttestation::TrustedHost,
                purpose: Purpose::Development,
            },
            trace: OptimizationTrace {
                run_id: format!("rf-src-{suffix}"),
                parent_family: format!("rf-family-{suffix}"),
                source_digest: hash(body.as_bytes()),
                purpose: Purpose::Development,
                outcome: TraceOutcome::Success,
                diagnosis: None,
                excerpt: body,
                seed: 1,
            },
            excerpt_start: 0,
            excerpt_end: body_len,
        };
        store_trace_authority(store, &host_c, &source)
            .await
            .unwrap();
        let watermark = {
            let mut s = store.session().await.unwrap();
            let wm = match s.watermark(&host_c).await.unwrap() {
                Some((seq, _)) => seq as u64,
                None => s
                    .bump_watermark(&host_c, &d(&format!("rf-wm-{suffix}")))
                    .await
                    .unwrap() as u64,
            };
            s.commit().await.unwrap();
            wm
        };

        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: format!("rf-root-budget-{suffix}"),
                    billing_scope: billing_scope.clone(),
                    allowed_namespaces: vec![NS.into()],
                    currency: "USD".into(),
                    pricing_version: pricing_version.clone(),
                    payment_subject: "fixture-only".into(),
                    authorization_receipt_digest: d(&format!("rf-rcpt-{suffix}")),
                    per_call_cap_micros: 100,
                    total_limit_micros: 10_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();

        let profile = Profile {
            id: profile_id.into(),
            evolution_enabled: true,
            parent_digest,
            baseline_digest: frozen.baseline_digest().unwrap(),
        };
        let compiler_input = CompilerInputRequest {
            profile,
            search_parent: root.skill,
            baseline: frozen.baseline_skill.clone(),
            search_parent_strategy: root.strategy,
            expected_parent_strategy_digest: None,
            baseline_strategy: frozen.baseline_strategy.clone(),
            capabilities: frozen.capabilities.clone(),
            environment_digest: eval_env_digest.clone(),
            purpose: Purpose::Development,
            revoke_watermark: watermark,
        };
        let (candidate_bundle, baseline_bundle) = {
            let mut s = store.session().await.unwrap();
            let cand_b = evo_engine::compiler::compile_current_in_session(
                &mut s,
                &worker,
                &compiler_input,
                &SkillPatch {
                    content: PatchOp::Set {
                        value: format!("rf skill {suffix}"),
                    },
                    ..Default::default()
                },
                &ImproverPatch::default(),
            )
            .await
            .unwrap();
            let base_b = evo_engine::compiler::compile_current_in_session(
                &mut s,
                &worker,
                &compiler_input,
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
            .await
            .unwrap();
            s.commit().await.unwrap();
            (cand_b, base_b)
        };
        let candidate_id = d(&format!("rf-cand-{suffix}"));
        ReleaseStore::stage_current_bundle(
            &worker,
            store,
            CurrentStageBundleRequest {
                candidate_id: candidate_id.clone(),
                bundle: candidate_bundle.clone(),
                environment_digest: eval_env_digest.clone(),
                proposer_actor: WORKER_ACTOR.into(),
                sources: vec![TypedSourceRef {
                    kind: "run".into(),
                    id: source.record.id,
                    content_digest: source.trace.source_digest,
                }],
                revoke_watermark: watermark,
            },
        )
        .await
        .unwrap();

        let money = |amount: &str| Money {
            currency: "USD".into(),
            pricing_version: pricing_version.clone(),
            amount: amount.into(),
        };
        let mut v1 = ExperimentPlan::first_low_risk(format!("rf-plan-{suffix}"), 60).unwrap();
        v1.n_planned = ROTATING as usize;
        v1.profile = ProfileKind::QualityGain;
        v1.monetary_budget = money("0.01");
        v1.frozen = true;
        v1.frozen_at = Some(1);
        v1.validate().unwrap();
        let alpha = ResearchFamilyAlphaPlan::new(
            format!("rf-family-{suffix}"),
            "0.05",
            vec![
                AlphaAllocation {
                    claim_id: "fixed-gain".into(),
                    attempt_id: attempt_id.clone(),
                    kind: FormalClaimKind::FixedSampleGain,
                    alpha: "0.04".into(),
                },
                AlphaAllocation {
                    claim_id: "early-reject".into(),
                    attempt_id: attempt_id.clone(),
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
        let mut budget =
            OptimizationBudgetPlan::unfunded(&billing_scope, "fixture-only", "USD").unwrap();
        budget.root_total = money("0.01");
        budget.admin_authorization_receipt_digest = Some(d(&format!("rf-rcpt-{suffix}")));
        for stage in &mut budget.stages {
            stage.per_call_limit.pricing_version = pricing_version.clone();
            stage.experiment_total.pricing_version = pricing_version.clone();
        }
        budget.validate().unwrap();
        let make_opt = |arm, impl_name: &str| FixedOptimizerSpec {
            arm,
            implementation_digest: d(impl_name),
            initial_s0_digest: d("s0"),
            base_model_digest: provider.model_digest.clone(),
            tools_digest: d("tools"),
            authorized_materials_digest: d("materials"),
            task_partition_digest: d("partition"),
            context_limit_tokens: 4096,
            root_budget_scope_id: billing_scope.clone(),
            budget_limit: money("0.01"),
        };
        let comparison = OptimizerComparisonContract::new(
            make_opt(FixedOptimizerArm::CSimple, "simple"),
            make_opt(FixedOptimizerArm::CSkillopt, "skillopt"),
            FixedOptimizerArm::CSkillopt,
        )
        .unwrap();
        let formal_plan = FormalExperimentPlanV41::new(
            &v1,
            d(&format!("rf-prereg-{suffix}")),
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
        let current_control = RegisteredEvaluationControlV3 {
            schema_version: RegisteredEvaluationControlV3::SCHEMA.into(),
            id: control_id.clone(),
            v1_plan_snapshot: v1.clone(),
            max_regression: FixedRegressionThreshold::new(0.125).unwrap(),
            formal_plan,
            alpha_plan: alpha.clone(),
            optimizer_comparison: comparison,
            optimization_budget: budget.clone(),
            early_stop_plan: None,
            anchor_matrix: anchors.clone(),
            attempt_id,
            fixed_sample_claim_id: "fixed-gain".into(),
            billing_scope: billing_scope.clone(),
            executor_actor: HOST_ACTOR.into(),
            evaluator_actor: GRADER_ACTOR.into(),
            proposer_actor: WORKER_ACTOR.into(),
            approver_actor: ADMIN_ACTOR.into(),
            oracle_digest: d("oracle-v1"),
            grader_digest: fingerprint(&grader_spec).unwrap(),
            fixed_grader: grader_spec,
            evidence_scope: EvaluationEvidenceScope::ProgramFixture,
            created_at_unix_seconds: 2,
        };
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
            .unwrap();
        IndependentEvaluationControl::register_current_control(
            &evaluator,
            store,
            current_control.clone(),
        )
        .await
        .unwrap();

        let ordered_clusters: Vec<_> = (0..ROTATING).map(|i| format!("cluster-{i}")).collect();
        let pair = FrozenCandidatePair::new(
            v1.digest().unwrap(),
            candidate_id,
            candidate_bundle.parent_digest.clone(),
            3,
        )
        .unwrap();
        let manifest = HoldoutManifest::issue_after_candidates_frozen(
            &pair,
            format!("rf-family-{suffix}"),
            alpha.digest().unwrap(),
            SequentialMode::Disabled,
            "epoch-1",
            "slice-1",
            ordered_clusters.clone(),
            ordered_clusters
                .iter()
                .map(|id| d(&format!("src-{id}")))
                .collect(),
            "sampler-v1",
            d("oracle-v1"),
            anchors.digest().unwrap(),
            current_control.grader_digest.clone(),
            eval_env_digest,
            d("private-seed"),
            4,
        )
        .unwrap();
        let rotating_inputs: Vec<_> = ordered_clusters
            .iter()
            .enumerate()
            .map(|(index, cluster)| ProtectedInputRef {
                target_id: format!("r{index}"),
                cluster_or_anchor_id: cluster.clone(),
                input_artifact_id: format!("input-r{index}"),
                input_digest: hash(format!("input-r{index}").as_bytes()),
            })
            .collect();
        let anchor_inputs = vec![ProtectedInputRef {
            target_id: "a0".into(),
            cluster_or_anchor_id: "anchor-1".into(),
            input_artifact_id: "input-a0".into(),
            input_digest: hash(b"input-a0"),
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
            id: holdout_id.clone(),
            registration_id: control_id.clone(),
            frozen_configuration_digest: current_control
                .frozen_configuration()
                .unwrap()
                .digest()
                .unwrap(),
            pair,
            manifest,
            candidate_bundle_digest: candidate_bundle.digest,
            baseline_bundle_digest: baseline_bundle.digest,
            rotating_inputs,
            anchor_inputs,
            oracle_payload_digest: fingerprint(&oracle_entries).unwrap(),
            oracle_entries,
        };
        IndependentEvaluationControl::register_current_holdout(&evaluator, store, holdout)
            .await
            .unwrap();

        FormalCandidateSetup {
            control_id,
            holdout_id,
        }
    }

    fn sqlite_eval_invariants(db_path: &Path) -> (u64, u64, String) {
        let script = r#"
import os, shutil, sqlite3, sys, tempfile
src = sys.argv[1]
with tempfile.TemporaryDirectory() as td:
    dst = os.path.join(td, "snap.sqlite3")
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        if os.path.exists(src + suf):
            shutil.copy2(src + suf, dst + suf)
    con = sqlite3.connect(dst)
    tickets = con.execute(
        "SELECT COUNT(*) FROM objects WHERE kind='artifact' AND json_valid(body) "
        "AND json_extract(body, '$.schema_version') = 'rsia.typed_artifact_envelope.v1' "
        "AND json_extract(body, '$.record_kind') = 'evaluation_ticket_v2'"
    ).fetchone()[0]
    calls = con.execute("SELECT COUNT(*) FROM root_budget_calls").fetchone()[0]
    lines = []
    for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
        if t in ("idempotency", "sqlite_sequence"):
            continue
        if t == "objects":
            rows = con.execute(
                "SELECT namespace, kind, id, owner, body FROM objects "
                "WHERE kind != 'job' "
                "AND NOT (kind = 'artifact' AND json_extract(body, '$.schema_version') = 'rsia.management_private_input.v1') "
                "ORDER BY namespace, kind, id"
            ).fetchall()
        elif t == "dependencies":
            rows = con.execute(
                "SELECT namespace, src_kind, src_id, dst_kind, dst_id FROM dependencies "
                "WHERE src_kind != 'job' "
                "AND NOT (src_kind = 'artifact' AND src_id IN ("
                "  SELECT id FROM objects WHERE kind = 'artifact' "
                "  AND json_extract(body, '$.schema_version') = 'rsia.management_private_input.v1'"
                ")) "
                "ORDER BY namespace, src_kind, src_id, dst_kind, dst_id"
            ).fetchall()
        elif t == "audit":
            rows = con.execute(
                "SELECT namespace, payload FROM audit "
                "WHERE COALESCE(json_extract(payload, '$.operation'), '') NOT LIKE 'management.%' "
                "ORDER BY seq"
            ).fetchall()
        else:
            rows = sorted(con.execute(f'SELECT * FROM "{t}"').fetchall(), key=repr)
        lines.append(f"{t}:{rows!r}")
    con.close()
    print(tickets)
    print(calls)
    print("\n".join(lines))
"#;
        let out = Command::new("python3")
            .args(["-B", "-c", script, db_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sqlite snapshot failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        let mut parts = text.splitn(3, '\n');
        let tickets: u64 = parts.next().unwrap().trim().parse().unwrap();
        let calls: u64 = parts.next().unwrap().trim().parse().unwrap();
        let dump = parts.next().unwrap().to_string();
        (tickets, calls, dump)
    }

    async fn submit_hsr_and_wait(
        app: &axum::Router,
        request_key: &str,
        surface_id: &str,
        host_version: &str,
        default_value: &str,
    ) {
        let original = json!({
            "schema_version": "rsia.host_reviewed_declarations.v1",
            "host": "hc-a",
            "host_version": host_version,
            "declarations": [{
                "name": "model",
                "value_type": "string",
                "enum_values": [],
                "default": {"kind": "value", "value": default_value}
            }]
        });
        let payload = json!({
            "schema": "rsia.host_surface_register.v1",
            "request_key": request_key,
            "surface_id": surface_id,
            "source": ReviewedHostSourceEnvelopeV1 {
                schema_version: "rsia.host_source_envelope.v1".into(),
                source_kind: "reviewed_fixture".into(),
                source_schema: "rsia.host_reviewed_declarations.v1".into(),
                extractor_version: "rsia.host_reviewed_declarations.extractor.v1".into(),
                original_utf8: serde_json::to_string(&original).unwrap(),
            },
            "registration": HostSurfaceRegistrationV2 {
                adapter_version: "1.0.0".into(),
                classifications: vec![HostSurfaceClassificationV2 {
                    name: "model".into(),
                    coverage: SurfaceCoverage::RuntimeOwned,
                    mapped_field: None,
                    consumer: None,
                    reason: "runtime owned".into(),
                    renamed_from: None,
                    test_ref: None,
                    capability: None,
                }],
                retired: vec![],
            },
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/manage/host_surface.register")
                    .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let job_id = body["id"].as_str().unwrap().to_string();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let poll = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri(format!("/v1/manage/jobs/{job_id}"))
                            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(poll.status(), StatusCode::OK);
                let st: Value = serde_json::from_slice(
                    &axum::body::to_bytes(poll.into_body(), 1024 * 1024)
                        .await
                        .unwrap(),
                )
                .unwrap();
                if st["state"].as_str() == Some("succeeded") {
                    break;
                }
                assert_ne!(st["state"].as_str(), Some("failed"), "hsr job failed: {st}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("host_surface.register must reach succeeded");
    }

    async fn submit_eval_start_and_wait(
        app: &axum::Router,
        request_key: &str,
        ticket_id: &str,
        setup: &FormalCandidateSetup,
        issued_at: i64,
    ) -> Value {
        let payload = json!({
            "schema_version": "rsia.management.evaluation_start.v1",
            "request_key": request_key,
            "ticket": {
                "ticket_id": ticket_id,
                "registration_id": setup.control_id,
                "holdout_id": setup.holdout_id,
                "issued_at_unix_seconds": issued_at,
            }
        });
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/manage/evaluation.start")
                    .header("authorization", format!("Bearer {EVAL_TOKEN}"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let job_id = body["id"].as_str().unwrap().to_string();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let poll = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("GET")
                            .uri(format!("/v1/manage/jobs/{job_id}"))
                            .header("authorization", format!("Bearer {EVAL_TOKEN}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(poll.status(), StatusCode::OK);
                let st: Value = serde_json::from_slice(
                    &axum::body::to_bytes(poll.into_body(), 1024 * 1024)
                        .await
                        .unwrap(),
                )
                .unwrap();
                if matches!(
                    st["state"].as_str(),
                    Some("failed" | "succeeded" | "blocked" | "cancelled")
                ) {
                    break st;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("evaluation.start must reach terminal state")
    }

    /// Injecting a refresh failure both BEFORE the DB write and AFTER the DB write
    /// must mark the live delivery digest table unavailable so subsequent
    /// `evaluation.start` calls fail with `delivery_surface_changed` (0 tickets,
    /// 0 budget calls, unchanged non-job DB export), until a subsequent clean
    /// refresh re-opens the gate (plan2:MT-10).
    #[tokio::test]
    async fn refresh_failure_before_and_after_db_write_closes_eval_start_gate_until_recovery() {
        let dir = TempDir::new().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db_path = root.join("refresh-gate.sqlite3");
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);

        register_surface(
            &admin,
            &store,
            HTTP_GATEWAY_SURFACE_ID,
            HTTP_GATEWAY_HOST_ID,
            "1.0.0",
            "disabled",
        )
        .await;
        register_surface(
            &admin,
            &store,
            MCP_GATEWAY_SURFACE_ID,
            MCP_GATEWAY_HOST_ID,
            "1.0.0",
            "disabled",
        )
        .await;
        register_surface(&admin, &store, "hc-a-rf-v1", "hc-a", "1.0.0", "disabled").await;

        let tok_a = root.join("tok-a");
        std::fs::write(&tok_a, format!("{AGENT_A_TOKEN}\n")).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&tok_a, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ids_path = root.join("identities.json");
        std::fs::write(
        &ids_path,
        serde_json::to_string(&json!({
            "schema": IDENTITIES_SCHEMA_V1,
            "namespace": NS,
            "identities": [
                {"actor": "agent-a", "role": "agent", "host_class": "hc-a", "ingress": "http", "token_file": tok_a.to_str().unwrap()}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&ids_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let auth = load_serve_auth_registry(
            &ServeAuthEnv {
                identities_file: Some(ids_path.into_os_string()),
                admin_token: Some(ADMIN_TOKEN.into()),
                evaluator_token: Some(EVAL_TOKEN.into()),
                ..ServeAuthEnv::default()
            },
            NS,
            "agent",
            GRADER_ACTOR,
        )
        .unwrap();

        let pairs = auth.agent_host_ingress_pairs();
        let table = PrepareConfigTable::build_from_store(&admin, &store, BASE_PROFILE, &pairs)
            .await
            .unwrap();
        let initial_configs: Vec<_> = table.entries_snapshot().into_values().collect();
        let sync = sync_delivery_surfaces_for_configs(&admin, &store, &initial_configs)
            .await
            .unwrap();
        let profile_a = format!("{BASE_PROFILE}:hc-a:http");
        let digest_v1 = sync.current_digests[&profile_a].clone();
        let mismatches = compute_delivery_mismatches(&admin, &store, &sync.current_digests)
            .await
            .unwrap();
        let health = HealthControl::new();
        health.set_delivery_mismatches(mismatches);

        let service =
            HostService::new(store.clone(), ctx(Role::Host, "reference-host-gateway")).unwrap();
        let management = ManagementDispatcher::with_optimization_runtime(
            store.clone(),
            auth.management_contexts().unwrap(),
            None,
        )
        .unwrap();
        management.set_live_delivery_digests(sync.current_digests);

        let mut base_cfg = table.get("hc-a", "http").unwrap();
        base_cfg.profile_id = BASE_PROFILE.into();
        let http_state = HttpState {
            service,
            prepare_config: base_cfg,
            auth,
            management: management.clone(),
        };
        let fault = Arc::new(std::sync::Mutex::new(None));
        let sync_hook = HostSurfaceDeliverySync::with_failure_hook(
            http_state.clone(),
            health.clone(),
            Some(table.clone()),
            Arc::clone(&fault),
        );
        let app = build_router_with_sync(http_state, health, Some(table), sync_hook);

        // Candidate 1 pinned to d1 (matches BOTH initial DB and live map).
        let cand_v1 =
            setup_formal_candidate_pinned_to_surface(&store, &profile_a, &digest_v1, "v1").await;

        // 1. Inject failure BEFORE DB write on host_surface.register (changing hc-a to v2).
        //    Because DB write did not run, DB selection STILL equals d1; ONLY closing the gate
        //    blocks cand_v1's evaluation.start!
        *fault.lock().unwrap() = Some(RefreshDbWriteFault::ErrorBefore);
        submit_hsr_and_wait(
            &app,
            "rf-hsr-before-db",
            "hc-a-rf-v2-pre",
            "1.0.0",
            "changed-v2",
        )
        .await;
        assert_eq!(
            management.live_delivery_digests_snapshot(),
            LiveDeliveryDigests::Unavailable,
            "BeforeDbWrite refresh failure must close live delivery digest gate"
        );
        {
            let mut s = store.session().await.unwrap();
            let db_sel =
                load_selected_delivery_surface_digest_in_session(&mut s, &admin, &profile_a)
                    .await
                    .unwrap();
            assert_eq!(
                db_sel.as_deref(),
                Some(digest_v1.as_str()),
                "BeforeDbWrite failure must leave DB selection at d1"
            );
            s.commit().await.unwrap();
        }

        let (tickets_b1, calls_b1, dump_b1) = sqlite_eval_invariants(&db_path);
        let term_before = submit_eval_start_and_wait(
            &app,
            "rf-eval-before-db",
            "rf-ticket-before",
            &cand_v1,
            100,
        )
        .await;
        assert_eq!(term_before["state"], "failed", "got {term_before}");
        assert_eq!(
            term_before["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
            "BeforeDbWrite gate closure must fail evaluation.start with delivery_surface_changed: {term_before}"
        );
        let (tickets_a1, calls_a1, dump_a1) = sqlite_eval_invariants(&db_path);
        assert_eq!(
            tickets_a1, tickets_b1,
            "refused evaluation.start must issue 0 tickets"
        );
        assert_eq!(
            calls_a1, calls_b1,
            "refused evaluation.start must record 0 ledger calls"
        );
        assert_eq!(
            dump_a1, dump_b1,
            "refused evaluation.start must leave non-job DB unchanged"
        );

        // 2. Clean host_surface.register (patch version 1.0.1 with same changed-v2 content) succeeds
        //    and re-opens the gate with digest d2.
        submit_hsr_and_wait(
            &app,
            "rf-hsr-clean-v2",
            "hc-a-rf-v2-clean",
            "1.0.1",
            "changed-v2",
        )
        .await;
        let digest_v2 = match management.live_delivery_digests_snapshot() {
            LiveDeliveryDigests::Available(map) => map[&profile_a].clone(),
            other => panic!("expected clean refresh to re-open gate, got {other:?}"),
        };
        assert_ne!(digest_v2, digest_v1);

        // Register a second candidate pinned to a dedicated profile or wait — register on a clean
        // profile? Wait: profile_a already has an unversioned selection in FormalRegistry, so
        // verify AfterDbWrite on cand_v1 AFTER restoring hc-a back to v1 ("disabled", digest d1)!
        // Wait: restoring hc-a to "disabled" (version 1.0.2) gives digest_v1 again, which matches
        // cand_v1 in BOTH DB AND live map right before AfterDbWrite trips!
        *fault.lock().unwrap() = Some(RefreshDbWriteFault::ErrorAfter);
        submit_hsr_and_wait(
            &app,
            "rf-hsr-after-db",
            "hc-a-rf-v1-after",
            "1.0.2",
            "disabled",
        )
        .await;
        assert_eq!(
            management.live_delivery_digests_snapshot(),
            LiveDeliveryDigests::Unavailable,
            "AfterDbWrite refresh failure must close live delivery digest gate"
        );
        // Confirm DB write DID succeed (selection is back to d1, matching cand_v1!), proving
        // ONLY the closed gate blocks cand_v1!
        {
            let mut s = store.session().await.unwrap();
            let db_sel =
                load_selected_delivery_surface_digest_in_session(&mut s, &admin, &profile_a)
                    .await
                    .unwrap();
            assert_eq!(
                db_sel.as_deref(),
                Some(digest_v1.as_str()),
                "AfterDbWrite failure must occur after DB selection updated back to d1"
            );
            s.commit().await.unwrap();
        }

        let (tickets_b2, calls_b2, dump_b2) = sqlite_eval_invariants(&db_path);
        let term_after =
            submit_eval_start_and_wait(&app, "rf-eval-after-db", "rf-ticket-after", &cand_v1, 101)
                .await;
        assert_eq!(term_after["state"], "failed", "got {term_after}");
        assert_eq!(
            term_after["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
            "AfterDbWrite gate closure must fail evaluation.start with delivery_surface_changed: {term_after}"
        );
        let (tickets_a2, calls_a2, dump_a2) = sqlite_eval_invariants(&db_path);
        assert_eq!(
            tickets_a2, tickets_b2,
            "refused evaluation.start must issue 0 tickets"
        );
        assert_eq!(
            calls_a2, calls_b2,
            "refused evaluation.start must record 0 ledger calls"
        );
        assert_eq!(
            dump_a2, dump_b2,
            "refused evaluation.start must leave non-job DB unchanged"
        );

        // 3. Subsequent clean host_surface.register (1.0.3, same "disabled" -> d1) re-opens the gate
        //    so cand_v1's evaluation.start now issues a real ticket!
        submit_hsr_and_wait(
            &app,
            "rf-hsr-recover",
            "hc-a-rf-v1-recover",
            "1.0.3",
            "disabled",
        )
        .await;
        assert!(
            matches!(
                management.live_delivery_digests_snapshot(),
                LiveDeliveryDigests::Available(_)
            ),
            "clean refresh must re-open live delivery digest gate"
        );
        let term_recovered = submit_eval_start_and_wait(
            &app,
            "rf-eval-recovered",
            "rf-ticket-recovered",
            &cand_v1,
            102,
        )
        .await;
        assert_eq!(
            term_recovered["state"], "blocked",
            "recovered gate must allow matching evaluation.start to issue ticket: {term_recovered}"
        );
        assert_eq!(
            term_recovered["error_code"], "execution_provider_unconfigured",
            "got {term_recovered}"
        );
        assert!(
            term_recovered["result"]["ticket_id"].as_str().is_some(),
            "expected issued ticket_id after gate recovery: {term_recovered}"
        );
        let (tickets_after_ok, _, _) = sqlite_eval_invariants(&db_path);
        assert_eq!(tickets_after_ok, tickets_b2 + 1);

        store.close().await;
    }

    struct RefreshTestEnv {
        _dir: TempDir,
        db_path: std::path::PathBuf,
        store: Store,
        admin: Context,
        profile_a: String,
        digest_v1: String,
        management: ManagementDispatcher,
        fault: Arc<std::sync::Mutex<Option<RefreshDbWriteFault>>>,
        sync_hook: HostSurfaceDeliverySync,
        app: axum::Router,
        cand_v1: FormalCandidateSetup,
    }

    async fn build_refresh_test_env(tag: &str) -> RefreshTestEnv {
        let dir = TempDir::new().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db_path = root.join(format!("refresh-{tag}.sqlite3"));
        let store = Store::open(&db_path).await.unwrap();
        let admin = ctx(Role::Admin, ADMIN_ACTOR);

        register_surface(
            &admin,
            &store,
            HTTP_GATEWAY_SURFACE_ID,
            HTTP_GATEWAY_HOST_ID,
            "1.0.0",
            "disabled",
        )
        .await;
        register_surface(
            &admin,
            &store,
            MCP_GATEWAY_SURFACE_ID,
            MCP_GATEWAY_HOST_ID,
            "1.0.0",
            "disabled",
        )
        .await;
        register_surface(
            &admin,
            &store,
            &format!("hc-a-{tag}-v1"),
            "hc-a",
            "1.0.0",
            "disabled",
        )
        .await;

        let tok_a = root.join("tok-a");
        std::fs::write(&tok_a, format!("{AGENT_A_TOKEN}\n")).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&tok_a, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ids_path = root.join("identities.json");
        std::fs::write(
            &ids_path,
            serde_json::to_string(&json!({
                "schema": IDENTITIES_SCHEMA_V1,
                "namespace": NS,
                "identities": [
                    {"actor": "agent-a", "role": "agent", "host_class": "hc-a", "ingress": "http", "token_file": tok_a.to_str().unwrap()}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&ids_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let auth = load_serve_auth_registry(
            &ServeAuthEnv {
                identities_file: Some(ids_path.into_os_string()),
                admin_token: Some(ADMIN_TOKEN.into()),
                evaluator_token: Some(EVAL_TOKEN.into()),
                ..ServeAuthEnv::default()
            },
            NS,
            "agent",
            GRADER_ACTOR,
        )
        .unwrap();

        let pairs = auth.agent_host_ingress_pairs();
        let table = PrepareConfigTable::build_from_store(&admin, &store, BASE_PROFILE, &pairs)
            .await
            .unwrap();
        let initial_configs: Vec<_> = table.entries_snapshot().into_values().collect();
        let sync = sync_delivery_surfaces_for_configs(&admin, &store, &initial_configs)
            .await
            .unwrap();
        let profile_a = format!("{BASE_PROFILE}:hc-a:http");
        let digest_v1 = sync.current_digests[&profile_a].clone();
        let mismatches = compute_delivery_mismatches(&admin, &store, &sync.current_digests)
            .await
            .unwrap();
        let health = HealthControl::new();
        health.set_delivery_mismatches(mismatches);

        let service =
            HostService::new(store.clone(), ctx(Role::Host, "reference-host-gateway")).unwrap();
        let management = ManagementDispatcher::with_optimization_runtime(
            store.clone(),
            auth.management_contexts().unwrap(),
            None,
        )
        .unwrap();
        management.set_live_delivery_digests(sync.current_digests);

        let mut base_cfg = table.get("hc-a", "http").unwrap();
        base_cfg.profile_id = BASE_PROFILE.into();
        let http_state = HttpState {
            service,
            prepare_config: base_cfg,
            auth,
            management: management.clone(),
        };
        let fault = Arc::new(std::sync::Mutex::new(None));
        let sync_hook = HostSurfaceDeliverySync::with_failure_hook(
            http_state.clone(),
            health.clone(),
            Some(table.clone()),
            Arc::clone(&fault),
        );
        let app = build_router_with_sync(http_state, health, Some(table), sync_hook.clone());
        let cand_v1 =
            setup_formal_candidate_pinned_to_surface(&store, &profile_a, &digest_v1, tag).await;
        RefreshTestEnv {
            _dir: dir,
            db_path,
            store,
            admin,
            profile_a,
            digest_v1,
            management,
            fault,
            sync_hook,
            app,
            cand_v1,
        }
    }

    /// `evaluation.start` must sample the live in-memory delivery table at the
    /// exact moment of ticket verification rather than using a snapshot taken
    /// when the job started (plan2:MT-10).
    #[tokio::test]
    async fn evaluation_start_reads_live_delivery_table_at_check_time_not_job_start() {
        let env = build_refresh_test_env("live-read").await;
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
        env.management.set_before_ticket_issue_hook(move |_job_id| {
            let entered_tx = Arc::clone(&entered_tx);
            let release_rx = Arc::clone(&release_rx);
            async move {
                let tx = entered_tx.lock().unwrap().take();
                if let Some(tx) = tx {
                    let _ = tx.send(());
                }
                let rx = release_rx.lock().await.take();
                if let Some(rx) = rx {
                    let _ = rx.await;
                }
            }
        });

        let (tickets_before, calls_before, dump_before) = sqlite_eval_invariants(&env.db_path);
        let app_for_eval = env.app.clone();
        let setup_for_eval = FormalCandidateSetup {
            control_id: env.cand_v1.control_id.clone(),
            holdout_id: env.cand_v1.holdout_id.clone(),
        };
        let eval_task = tokio::spawn(async move {
            submit_eval_start_and_wait(
                &app_for_eval,
                "live-read-eval-1",
                "live-read-ticket-1",
                &setup_for_eval,
                100,
            )
            .await
        });

        // Wait until `evaluation.start` has already passed `run_job` startup
        // while the live table was `Available({profile_a: d1})`.
        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("evaluation.start must reach before_ticket_issue")
            .unwrap();

        // While paused (strictly after `dispatch.rs:1593` and strictly before
        // `issue_ticket_with_live_delivery_digests`), simulate an in-flight
        // post-commit `host_surface.register` refresh failing BEFORE DB write:
        // DB selection stays `d1` (matching `cand_v1`), and ONLY the live table
        // closes to `Unavailable`. A stale job-start snapshot would wrongly
        // issue a ticket.
        *env.fault.lock().unwrap() = Some(RefreshDbWriteFault::ErrorBefore);
        env.sync_hook
            .refresh_after_register(&env.admin, "concurrent-post-commit-hsr")
            .await;
        assert_eq!(
            env.management.live_delivery_digests_snapshot(),
            LiveDeliveryDigests::Unavailable
        );
        {
            let mut s = env.store.session().await.unwrap();
            let db_sel = load_selected_delivery_surface_digest_in_session(
                &mut s,
                &env.admin,
                &env.profile_a,
            )
            .await
            .unwrap();
            assert_eq!(db_sel.as_deref(), Some(env.digest_v1.as_str()));
            s.commit().await.unwrap();
        }
        let (_, _, dump_after_refresh) = sqlite_eval_invariants(&env.db_path);

        env.management.clear_before_ticket_issue_hook();
        release_tx.send(()).unwrap();
        let term = eval_task.await.unwrap();
        assert_eq!(term["state"], "failed", "got {term}");
        assert_eq!(
            term["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
            "evaluation.start must observe live gate closure at check time: {term}"
        );
        let (tickets_after, calls_after, dump_after) = sqlite_eval_invariants(&env.db_path);
        assert_eq!(tickets_after, tickets_before);
        assert_eq!(calls_after, calls_before);
        assert_eq!(dump_after, dump_after_refresh);
        assert_eq!(dump_after_refresh, dump_before);

        env.store.close().await;
    }

    async fn write_active_release_for_health(
        admin: &Context,
        store: &Store,
        profile_id: &str,
        release_id: &str,
        delivery_digest: String,
    ) {
        let release = PersistentRelease {
            id: release_id.into(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: format!("cand-{release_id}"),
            bundle_digest: hash(format!("bundle-{release_id}").as_bytes()),
            environment_digest: hash(format!("env-{release_id}").as_bytes()),
            profile_id: profile_id.into(),
            parent_digest: hash(format!("parent-{release_id}").as_bytes()),
            baseline_bundle_digest: hash(b"baseline"),
            report_id: format!("report-{release_id}"),
            report_digest: hash(format!("report-{release_id}").as_bytes()),
            proposer_actor: "proposer".into(),
            evaluator_actor: GRADER_ACTOR.into(),
            approved_by: admin.actor().into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Active,
            delivery_environment_digest: Some(delivery_digest),
        };
        let pointer = PersistentProfilePointer {
            id: format!("profile-pointer-{profile_id}"),
            schema_version: "rsia.profile_pointer.v1".into(),
            profile_id: profile_id.into(),
            active_release_id: Some(release.id.clone()),
            active_bundle_digest: Some(release.bundle_digest.clone()),
            epoch: 1,
        };
        let mut session = store.session().await.unwrap();
        session
            .put(admin, "release", &release.id, admin.actor(), &release)
            .await
            .unwrap();
        session
            .put(admin, "pointer", &pointer.id, admin.actor(), &pointer)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    async fn fetch_v2_health(app: &axum::Router) -> Value {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v2/health")
                    .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// When two `host_surface.register` refreshes interleave — the older refresh
    /// reads v1 config and pauses before writing the DB while a newer refresh
    /// commits v2 — serializing the entire refresh flow under a single
    /// `tokio::sync::Mutex` prevents the older refresh from overwriting DB
    /// `delivery-current-<profile_id>`, in-memory digests, or `/v2/health` back
    /// to v1: all three end up at v2 (plan2:MT-10).
    #[tokio::test]
    async fn interleaved_refreshes_serialize_so_db_memory_and_health_all_keep_newest_surface() {
        let env = build_refresh_test_env("interleave-mutex").await;
        let release_id = "rel-interleave-active";
        write_active_release_for_health(
            &env.admin,
            &env.store,
            &env.profile_a,
            release_id,
            env.digest_v1.clone(),
        )
        .await;

        let (paused_r1_tx, paused_r1_rx) = tokio::sync::oneshot::channel::<String>();
        let (release_r1_tx, release_r1_rx) = tokio::sync::oneshot::channel::<()>();
        let paused_r1_tx = Arc::new(std::sync::Mutex::new(Some(paused_r1_tx)));
        let release_r1_rx = Arc::new(tokio::sync::Mutex::new(Some(release_r1_rx)));
        env.sync_hook.set_after_read_config_hook(move |job_id| {
            let paused_r1_tx = Arc::clone(&paused_r1_tx);
            let release_r1_rx = Arc::clone(&release_r1_rx);
            async move {
                let tx = paused_r1_tx.lock().unwrap().take();
                if let Some(tx) = tx {
                    let _ = tx.send(job_id);
                    let rx = release_r1_rx.lock().await.take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                }
            }
        });

        let enter_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (entered_r2_tx, entered_r2_rx) = tokio::sync::oneshot::channel::<String>();
        let entered_r2_tx = Arc::new(std::sync::Mutex::new(Some(entered_r2_tx)));
        env.sync_hook.set_before_lock_hook(move |job_id| {
            let enter_count = Arc::clone(&enter_count);
            let entered_r2_tx = Arc::clone(&entered_r2_tx);
            async move {
                let n = enter_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 1
                    && let Some(tx) = entered_r2_tx.lock().unwrap().take()
                {
                    let _ = tx.send(job_id);
                }
            }
        });

        // 1. Start older refresh #1 (`surface-v1`) and pause it right after it
        //    has read `configs` (v1) and before DB write.
        let app_for_r1 = env.app.clone();
        let r1_task = tokio::spawn(async move {
            submit_hsr_and_wait(
                &app_for_r1,
                "interleave-hsr-v1",
                "hc-a-interleave-s1",
                "1.0.1",
                "surface-v1",
            )
            .await;
        });
        let _r1_job_id = tokio::time::timeout(Duration::from_secs(5), paused_r1_rx)
            .await
            .expect("older refresh must pause after reading config and before DB write")
            .unwrap();

        // While refresh #1 holds the mutex mid-refresh, the live gate MUST
        // already be closed (`Unavailable`).
        assert_eq!(
            env.management.live_delivery_digests_snapshot(),
            LiveDeliveryDigests::Unavailable,
            "live delivery gate must be Unavailable while a refresh holds the mutex"
        );

        // 2. While refresh #1 is paused, commit newer `host_surface.register` #2
        //    (`surface-v2`). Job #2 commits `surface-v2` to SQLite and reaches
        //    `refresh_after_register`, where the mutex serializes it behind #1.
        let app_for_r2 = env.app.clone();
        let mut r2_task = tokio::spawn(async move {
            submit_hsr_and_wait(
                &app_for_r2,
                "interleave-hsr-v2",
                "hc-a-interleave-s2",
                "1.0.2",
                "surface-v2",
            )
            .await;
        });
        let _r2_job_id = tokio::time::timeout(Duration::from_secs(5), entered_r2_rx)
            .await
            .expect("newer refresh must reach refresh_after_register while older is paused")
            .unwrap();

        // Give an unserialized buggy implementation time to finish #2 ahead of #1;
        // with the mutex in place, #2 must remain queued until #1 releases the lock.
        let r2_finished_early = tokio::time::timeout(Duration::from_millis(50), &mut r2_task).await;
        assert!(
            r2_finished_early.is_err(),
            "newer refresh must serialize behind older refresh on refresh_lock"
        );

        // 3. Release #1 and await both refreshes.
        release_r1_tx.send(()).unwrap();
        r1_task.await.unwrap();
        r2_task.await.unwrap();

        // Compute the expected digest for `surface-v2` directly from a fresh
        // table build (which reflects latest SQLite state `hc-a-interleave-s2`).
        let expected_v2_digest = {
            let pairs = BTreeSet::from([("hc-a".to_owned(), "http".to_owned())]);
            let fresh_table =
                PrepareConfigTable::build_from_store(&env.admin, &env.store, BASE_PROFILE, &pairs)
                    .await
                    .unwrap();
            let cfg_v2 = fresh_table.get("hc-a", "http").unwrap();
            assert_eq!(cfg_v2.host_surface_id, "hc-a-interleave-s2");
            let sync_check = sync_delivery_surfaces_for_configs(&env.admin, &env.store, &[cfg_v2])
                .await
                .unwrap();
            let d2 = sync_check.current_digests[&env.profile_a].clone();
            assert_ne!(d2, env.digest_v1);
            d2
        };

        // 4. Assert ALL THREE state locations hold the newest `surface-v2`
        //    digest (no v1 writeback in DB, memory, or `/v2/health`).
        {
            let mut s = env.store.session().await.unwrap();
            let db_sel = load_selected_delivery_surface_digest_in_session(
                &mut s,
                &env.admin,
                &env.profile_a,
            )
            .await
            .unwrap();
            assert_eq!(
                db_sel.as_deref(),
                Some(expected_v2_digest.as_str()),
                "DB delivery-current selection must hold newest v2 digest, not stale v1"
            );
            s.commit().await.unwrap();
        }
        assert!(
            matches!(
                env.management.live_delivery_digests_snapshot(),
                LiveDeliveryDigests::Available(ref map)
                    if map.get(&env.profile_a) == Some(&expected_v2_digest)
            ),
            "in-memory live digest table must hold newest v2 digest, got {:?}",
            env.management.live_delivery_digests_snapshot()
        );
        let health = fetch_v2_health(&env.app).await;
        assert_eq!(
            health["delivery_mismatch"],
            json!([{
                "profile_id": env.profile_a,
                "release_id": release_id,
                "release_delivery_environment_digest": env.digest_v1,
                "current_delivery_environment_digest": expected_v2_digest,
            }]),
            "/v2/health delivery_mismatch must reflect newest v2 digest: {health}"
        );

        env.store.close().await;
    }

    /// If a post-`host_surface.register` refresh panics mid-flight (either
    /// before OR after writing the DB), the live delivery gate opened only on
    /// full success remains `Unavailable`, refusing subsequent
    /// `evaluation.start` calls with `delivery_surface_changed` (0 tickets,
    /// 0 budget calls, unchanged DB), while `tokio::sync::Mutex` remains
    /// unpoisoned for later recovery (plan2:MT-10).
    #[tokio::test]
    async fn mid_refresh_panic_leaves_live_gate_closed_and_refuses_ticket_issuance() {
        let env = build_refresh_test_env("panic-gate").await;

        // 1. Panic BEFORE DB write: DB selection stays at `digest_v1` (matching
        //    `cand_v1`), yet marking the gate Unavailable on lock entry keeps
        //    the gate closed after unwind and refuses `evaluation.start`.
        *env.fault.lock().unwrap() = Some(RefreshDbWriteFault::PanicBefore);
        submit_hsr_and_wait(
            &env.app,
            "panic-before-hsr",
            "hc-a-panic-before",
            "1.0.1",
            "panic-v2",
        )
        .await;
        assert_eq!(
            env.management.live_delivery_digests_snapshot(),
            LiveDeliveryDigests::Unavailable,
            "panic before DB write must leave live delivery gate Unavailable"
        );
        {
            let mut s = env.store.session().await.unwrap();
            let db_sel = load_selected_delivery_surface_digest_in_session(
                &mut s,
                &env.admin,
                &env.profile_a,
            )
            .await
            .unwrap();
            assert_eq!(
                db_sel.as_deref(),
                Some(env.digest_v1.as_str()),
                "panic before DB write must leave DB selection at d1"
            );
            s.commit().await.unwrap();
        }
        let (t0, c0, dump0) = sqlite_eval_invariants(&env.db_path);
        let term_before = submit_eval_start_and_wait(
            &env.app,
            "panic-before-eval",
            "panic-before-ticket",
            &env.cand_v1,
            100,
        )
        .await;
        assert_eq!(term_before["state"], "failed", "got {term_before}");
        assert_eq!(
            term_before["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
            "panic before DB write must refuse ticket issuance: {term_before}"
        );
        assert_eq!(sqlite_eval_invariants(&env.db_path), (t0, c0, dump0));

        // 2. Clean refresh succeeds (proving `tokio::sync::Mutex` is not
        //    poisoned after panic) and moves surface to `panic-v2`.
        submit_hsr_and_wait(
            &env.app,
            "panic-clean-v2",
            "hc-a-panic-v2-clean",
            "1.0.2",
            "panic-v2",
        )
        .await;
        assert!(matches!(
            env.management.live_delivery_digests_snapshot(),
            LiveDeliveryDigests::Available(ref map)
                if map.get(&env.profile_a).map(String::as_str) != Some(env.digest_v1.as_str())
        ));

        // 3. Panic AFTER DB write while restoring `"disabled"` (`digest_v1`):
        //    DB selection IS updated back to `digest_v1` (matching `cand_v1`!),
        //    yet because the gate opens only after full success, the panic
        //    leaves the gate Unavailable and refuses `evaluation.start`.
        *env.fault.lock().unwrap() = Some(RefreshDbWriteFault::PanicAfter);
        submit_hsr_and_wait(
            &env.app,
            "panic-after-hsr",
            "hc-a-panic-after",
            "1.0.3",
            "disabled",
        )
        .await;
        assert_eq!(
            env.management.live_delivery_digests_snapshot(),
            LiveDeliveryDigests::Unavailable,
            "panic after DB write must leave live delivery gate Unavailable"
        );
        {
            let mut s = env.store.session().await.unwrap();
            let db_sel = load_selected_delivery_surface_digest_in_session(
                &mut s,
                &env.admin,
                &env.profile_a,
            )
            .await
            .unwrap();
            assert_eq!(
                db_sel.as_deref(),
                Some(env.digest_v1.as_str()),
                "panic after DB write must happen after DB selection updated back to d1"
            );
            s.commit().await.unwrap();
        }
        let (t1, c1, dump1) = sqlite_eval_invariants(&env.db_path);
        let term_after = submit_eval_start_and_wait(
            &env.app,
            "panic-after-eval",
            "panic-after-ticket",
            &env.cand_v1,
            101,
        )
        .await;
        assert_eq!(term_after["state"], "failed", "got {term_after}");
        assert_eq!(
            term_after["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
            "panic after DB write must refuse ticket issuance: {term_after}"
        );
        assert_eq!(sqlite_eval_invariants(&env.db_path), (t1, c1, dump1));

        // 4. Subsequent clean refresh re-acquires the mutex, re-opens the gate,
        //    and allows matching `evaluation.start` to issue a ticket.
        submit_hsr_and_wait(
            &env.app,
            "panic-recover-hsr",
            "hc-a-panic-recover",
            "1.0.4",
            "disabled",
        )
        .await;
        assert!(matches!(
            env.management.live_delivery_digests_snapshot(),
            LiveDeliveryDigests::Available(ref map) if map.get(&env.profile_a) == Some(&env.digest_v1)
        ));
        let term_ok = submit_eval_start_and_wait(
            &env.app,
            "panic-recover-eval",
            "panic-recover-ticket",
            &env.cand_v1,
            102,
        )
        .await;
        assert_eq!(term_ok["state"], "blocked", "got {term_ok}");
        assert_eq!(term_ok["error_code"], "execution_provider_unconfigured");
        assert!(term_ok["result"]["ticket_id"].as_str().is_some());

        env.store.close().await;
    }

    /// Ticket issuance must fail with `delivery_surface_changed` (zero tickets,
    /// zero budget calls, unchanged non-job DB) when persisted
    /// `delivery-current-<profile_id>` is missing from the DB even if the live
    /// in-memory table still holds the matching digest (plan2:MT-10).
    #[tokio::test]
    async fn eval_start_refuses_when_db_selection_absent_even_if_live_table_matches() {
        let env = build_refresh_test_env("db-sel-missing").await;
        assert!(matches!(
            env.management.live_delivery_digests_snapshot(),
            LiveDeliveryDigests::Available(ref m) if m.get(&env.profile_a) == Some(&env.digest_v1)
        ));

        let sel_id = evo_engine::delivery_surface::delivery_surface_selection_id(&env.profile_a);
        let out = Command::new("python3")
            .args([
                "-B",
                "-c",
                "import sqlite3, sys; con = sqlite3.connect(sys.argv[1]); \
                 cur = con.execute(\"DELETE FROM objects WHERE kind='artifact' AND id=?\", (sys.argv[2],)); \
                 assert cur.rowcount == 1, cur.rowcount; con.commit(); con.close()",
                env.db_path.to_str().unwrap(),
                &sel_id,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "delete selection failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let (tickets_before, calls_before, dump_before) = sqlite_eval_invariants(&env.db_path);
        let term = submit_eval_start_and_wait(
            &env.app,
            "db-sel-missing-eval",
            "db-sel-missing-ticket",
            &env.cand_v1,
            100,
        )
        .await;
        assert_eq!(term["state"], "failed", "got {term}");
        assert_eq!(
            term["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
            "missing DB delivery-current selection must refuse evaluation.start: {term}"
        );
        let (tickets_after, calls_after, dump_after) = sqlite_eval_invariants(&env.db_path);
        assert_eq!(tickets_after, tickets_before);
        assert_eq!(calls_after, calls_before);
        assert_eq!(dump_after, dump_before);

        env.store.close().await;
    }

    /// Ticket issuance must fail with `delivery_surface_changed` (zero tickets,
    /// zero budget calls, unchanged non-job DB) when the live in-memory table
    /// is `Available` but omits the candidate's `profile_id`, even if persisted
    /// `delivery-current-<profile_id>` matches (plan2:MT-10).
    #[tokio::test]
    async fn eval_start_refuses_when_live_table_lacks_pointer_even_if_db_selection_matches() {
        let env = build_refresh_test_env("live-ptr-missing").await;
        // Replace live table with an Available map lacking `profile_a` while DB
        // selection still equals `digest_v1`.
        let mut other_map = std::collections::BTreeMap::new();
        other_map.insert("default:other-host:http".to_owned(), env.digest_v1.clone());
        env.management.set_live_delivery_digests(other_map);

        let (tickets_before, calls_before, dump_before) = sqlite_eval_invariants(&env.db_path);
        let term = submit_eval_start_and_wait(
            &env.app,
            "live-ptr-missing-eval",
            "live-ptr-missing-ticket",
            &env.cand_v1,
            100,
        )
        .await;
        assert_eq!(term["state"], "failed", "got {term}");
        assert_eq!(
            term["error_code"], DELIVERY_SURFACE_CHANGED_CODE,
            "missing pointer in live delivery table must refuse evaluation.start: {term}"
        );
        let (tickets_after, calls_after, dump_after) = sqlite_eval_invariants(&env.db_path);
        assert_eq!(tickets_after, tickets_before);
        assert_eq!(calls_after, calls_before);
        assert_eq!(dump_after, dump_before);

        env.store.close().await;
    }
}
