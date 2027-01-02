//! Formal evaluation source-revocation cleanup tests (`plan2:D-124`,
//! `plan2:A0A-19`, `plan2:AM-58`, `plan2:LC-07`).
//!
//! Covers all five formal cleanup items plus budget-call reference traversal:
//! 1. Recognition of the four formal record formats (`rsia.actual_formal_provider_capture.v1`
//!    redacted; `rsia.independent_grade_capture.v1`, `rsia.issued_formal_authority.v3`,
//!    `rsia.formal_parent_selection.v1` preserved with zero-free-text assertions).
//! 2. All three execution-output cleanup paths (normal, early-stop/draining late
//!    receipts, and `Invalid` ticket paginated scan without relying on `audit`),
//!    cleaning both candidate and baseline outputs and resuming across restart.
//! 3. Post-stop execution output write guard persisting `rsia.redacted.v1`
//!    directly with zero raw output bytes written to SQLite.
//! 4. Formal-side complete source-closure registration on `start_execution` and
//!    refusal of incomplete pre-registered `rsia.budget_call_ref.v1`.
//! 5. Post-cleanup explicit read refusals matching pre-cleanup refusals (never
//!    `Error::Internal`).
//! 6. Indirect `rsia.budget_call_ref.v1` traversal redacting `root_budget_calls`
//!    and failing closed on unverifiable or missing call bindings, plus
//!    `CLEANUP_RULES_VERSION == 3`.

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{CompileParts, HostCapabilities, Profile, SkillSnapshot};
use evo_core::evaluation::{
    ControlCondition, ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec,
    FixedRegressionThreshold, FormalExperimentPlanV41, FormalStatisticalUnit, Money,
    OptimizationBudgetPlan, OptimizerComparisonContract, ProfileKind, RootStageBudgetPlanV1,
};
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::holdout::{
    AnchorCoverageMatrix, CriticalCapabilityCoverage, FrozenCandidatePair, HoldoutManifest,
    SequentialMode,
};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::sequential::{
    AlphaAllocation, EarlyStopPlan, FormalClaimKind, ResearchFamilyAlphaPlan,
};
use evo_core::{
    Context, Error, Role, Strategy, canonical_fingerprint, fingerprint, hash, identifier,
};
use evo_engine::compiler::verify_current_bundle_in_session;
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::lifecycle::LifecycleCoordinator;
use evo_engine::release_store::{
    CurrentReleaseCandidateRecord, CurrentStageBundleRequest, ReleaseStore, TypedSourceRef,
};
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, ExecutionReceiptRequest, ExecutionSide, FixedGraderMethod,
    FixedGraderSpec, FrozenOracleEntry, GraderReceiptRequest, IndependentEvaluationControl,
    IssueTicketRequest, ProtectedHoldoutRecordV2, ProtectedInputRef, RegisteredEvaluationControlV3,
    StartExecutionRequest, TicketLifecycle,
};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetArtifact, BudgetCallFence, BudgetCallReservation, BudgetCallState,
    BudgetExecutionProvenance, BudgetStage, E05TicketWitness, ModelCallSettlementEvidence,
    RootBudgetAuthorization, RootStagePlanBindRequest, StagePlanAttribution, UsageCharge,
};
use evo_storage::lifecycle::{
    CLEANUP_RULES_VERSION, CleanupState, CleanupStatus, LifecycleStore, TypedObjectRef,
};
use evo_storage::sqlx::{self, ConnectOptions, Connection, Row};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn ctx(namespace: &str, actor: &str, role: Role) -> Context {
    Context::new(namespace, actor, role).unwrap()
}

fn sid(record_kind: &str, id: &str) -> String {
    format!("e05-{}", fingerprint(&(record_kind, id)).unwrap())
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
        root_budget_scope_id: "billing-rev".into(),
        budget_limit: money("0.05"),
    }
}

fn trace_authority(run_id: &str, text: &str) -> StoredTraceAuthority {
    StoredTraceAuthority {
        schema_version: "rsia.optimization.source.v1".into(),
        record: StoredRunRecord {
            id: run_id.into(),
            body: text.as_bytes().to_vec(),
            parent_family: format!("family-{run_id}"),
            task_origin: TaskOrigin::TrustedRun,
            execution_attestation: ExecutionAttestation::TrustedHost,
            purpose: Purpose::Development,
        },
        trace: OptimizationTrace {
            run_id: run_id.into(),
            parent_family: format!("family-{run_id}"),
            source_digest: hash(text.as_bytes()),
            purpose: Purpose::Development,
            outcome: TraceOutcome::Success,
            diagnosis: None,
            excerpt: text.into(),
            seed: 1,
        },
        excerpt_start: 0,
        excerpt_end: text.len(),
    }
}

async fn open_ro(path: &Path) -> sqlx::SqliteConnection {
    sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .disable_statement_logging()
        .connect()
        .await
        .unwrap()
}

async fn open_rw(path: &Path) -> sqlx::SqliteConnection {
    sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        .disable_statement_logging()
        .connect()
        .await
        .unwrap()
}

/// Scans every row and every column of every user/shadow table in SQLite and
/// returns `(table, column, row_preview)` hits containing `needle`.
async fn find_needle_across_all_tables(path: &Path, needle: &str) -> Vec<(String, String, String)> {
    assert!(!needle.is_empty(), "sentinel needle must be non-empty");
    let mut conn = open_ro(path).await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master
         WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'
         ORDER BY name",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    let mut hits = Vec::new();
    for table in tables {
        let cols: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{table}') ORDER BY cid"
        )))
        .fetch_all(&mut conn)
        .await
        .unwrap();
        let expr = cols
            .iter()
            .map(|c| format!("quote(\"{c}\")"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT {expr} FROM \"{table}\"");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_all(&mut conn)
            .await
            .unwrap();
        for row in rows {
            for (idx, col) in cols.iter().enumerate() {
                let cell: String = row.try_get(idx).unwrap();
                if cell.contains(needle) {
                    let preview: String = cell.chars().take(120).collect();
                    hits.push((table.clone(), col.clone(), preview));
                }
            }
        }
    }
    conn.close().await.unwrap();
    hits
}

async fn assert_zero_sentinels(path: &Path, needles: &[&str]) {
    for needle in needles {
        let hits = find_needle_across_all_tables(path, needle).await;
        assert!(
            hits.is_empty(),
            "sentinel {needle:?} survived in SQLite: {hits:?}"
        );
    }
}

async fn dump_all_tables(path: &Path) -> BTreeMap<String, Vec<Vec<String>>> {
    let mut conn = open_ro(path).await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master
         WHERE type='table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'
         ORDER BY name",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    let mut dump = BTreeMap::new();
    for table in tables {
        let cols: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT name FROM pragma_table_info('{table}') ORDER BY cid"
        )))
        .fetch_all(&mut conn)
        .await
        .unwrap();
        let expr = cols
            .iter()
            .map(|c| format!("quote(\"{c}\")"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT {expr} FROM \"{table}\"");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_all(&mut conn)
            .await
            .unwrap();
        let mut table_rows = Vec::with_capacity(rows.len());
        for row in rows {
            let mut vals = Vec::with_capacity(cols.len());
            for idx in 0..cols.len() {
                let cell: String = row.try_get(idx).unwrap();
                vals.push(cell);
            }
            table_rows.push(vals);
        }
        table_rows.sort();
        dump.insert(table, table_rows);
    }
    conn.close().await.unwrap();
    dump
}

async fn drive_cleanup(
    store: &Store,
    admin: &Context,
    job_id: &str,
    limit: usize,
    start_now: i64,
) -> CleanupStatus {
    let mut now = start_now;
    let mut status = LifecycleStore::cleanup_status(admin, store, job_id)
        .await
        .unwrap();
    for _ in 0..400 {
        if matches!(status.state, CleanupState::Complete | CleanupState::Failed) {
            return status;
        }
        now += 1;
        status = LifecycleStore::cleanup_step(admin, store, job_id, limit, now)
            .await
            .unwrap();
    }
    panic!("cleanup job {job_id} did not terminate: {status:?}");
}

fn error_signature(err: &Error) -> String {
    match err {
        Error::Forbidden => "Forbidden".into(),
        Error::NotFound => "NotFound".into(),
        Error::Cancelled => "Cancelled".into(),
        Error::Budget => "Budget".into(),
        Error::ClockRegressed => "ClockRegressed".into(),
        Error::Internal => "Internal".into(),
        Error::Invalid(m) => format!("Invalid({m})"),
        Error::Conflict(m) => format!("Conflict({m})"),
        Error::Capacity(c) => format!("Capacity({c:?})"),
        Error::OccurrenceTimeColumnInvalid => "OccurrenceTimeColumnInvalid".into(),
    }
}

fn is_sha256_hex(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

struct FormalHarness {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    host: Context,
    proposer: Context,
    evaluator: Context,
    worker: Context,
    watermark: u64,
    ordinal: u32,
}

impl FormalHarness {
    async fn new(name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{name}.sqlite3"));
        let store = Store::open(&path).await.unwrap();
        let admin = ctx("n", "admin", Role::Admin);
        let host = ctx("n", "host", Role::Host);
        let proposer = ctx("n", "proposer", Role::Worker);
        let evaluator = ctx("n", "evaluator", Role::Evaluator);
        let worker = ctx("n", "executor", Role::Worker);

        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "root-rev".into(),
                    billing_scope: "billing-rev".into(),
                    allowed_namespaces: vec!["n".into(), "ns-other".into()],
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "fixture-only".into(),
                    authorization_receipt_digest: d("rev-budget-receipt"),
                    per_call_cap_micros: 100,
                    total_limit_micros: 50_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();

        let mut budget =
            OptimizationBudgetPlan::unfunded("billing-rev", "fixture-only", "USD").unwrap();
        budget.root_total = money("0.05");
        budget.admin_authorization_receipt_digest = Some(d("rev-budget-receipt"));
        for stage in &mut budget.stages {
            stage.per_call_limit.pricing_version = "pricing-v1".into();
            stage.experiment_total.pricing_version = "pricing-v1".into();
        }
        budget.validate().unwrap();
        store
            .bind_root_stage_plan(
                &admin,
                &RootStagePlanBindRequest {
                    billing_scope: "billing-rev".into(),
                    expected_seq: 0,
                    plan: RootStageBudgetPlanV1::from_optimization_budget(budget),
                },
            )
            .await
            .unwrap();

        let mut session = store.session().await.unwrap();
        let watermark = session
            .bump_watermark(&host, &d("rev-initial-watermark"))
            .await
            .unwrap() as u64;
        session.commit().await.unwrap();

        Self {
            _dir: dir,
            path,
            store,
            admin,
            host,
            proposer,
            evaluator,
            worker,
            watermark,
            ordinal: 1,
        }
    }

    async fn stage_candidate(
        &self,
        candidate_id: &str,
        source_run_id: &str,
        skill_text: &str,
    ) -> CurrentReleaseCandidateRecord {
        let resolved = trusted_compiler_inputs::software_candidate_content_current(
            "n",
            &d("environment"),
            skill_text,
        );
        trusted_compiler_inputs::install_bundle_current_sources(&self.store, &resolved)
            .await
            .unwrap();
        let src = trace_authority(source_run_id, &format!("source body for {source_run_id}"));
        store_trace_authority(&self.store, &self.host, &src)
            .await
            .unwrap();
        ReleaseStore::stage_current_bundle(
            &self.proposer,
            &self.store,
            CurrentStageBundleRequest {
                candidate_id: candidate_id.into(),
                bundle: resolved,
                environment_digest: d("environment"),
                proposer_actor: self.proposer.actor().into(),
                sources: vec![TypedSourceRef {
                    kind: "run".into(),
                    id: src.record.id,
                    content_digest: src.trace.source_digest,
                }],
                revoke_watermark: self.watermark,
            },
        )
        .await
        .unwrap()
    }

    async fn stage_candidate_with_baseline_dep(
        &self,
        candidate_id: &str,
        baseline_dep_run_id: &str,
        source_run_id: &str,
        skill_text: &str,
    ) -> CurrentReleaseCandidateRecord {
        let dep_src = trace_authority(
            baseline_dep_run_id,
            &format!("baseline dep source body for {baseline_dep_run_id}"),
        );
        store_trace_authority(&self.store, &self.host, &dep_src)
            .await
            .unwrap();
        let mut baseline_skill = SkillSnapshot::empty();
        baseline_skill.dependencies = vec![baseline_dep_run_id.into()];
        let mut desired_skill = baseline_skill.clone();
        desired_skill.content = skill_text.into();
        let profile = Profile {
            id: format!("profile-with-dep-{baseline_dep_run_id}"),
            evolution_enabled: true,
            parent_digest: d("unused-parent"),
            baseline_digest: d("unused-baseline"),
        };
        let resolved = trusted_compiler_inputs::bundle_content_current(
            CompileParts {
                profile: &profile,
                parent: &desired_skill,
                baseline: &baseline_skill,
                parent_strategy: &Strategy::default(),
                baseline_strategy: &Strategy::default(),
                skill_patch: &Default::default(),
                improver_patch: &Default::default(),
                caps: &HostCapabilities {
                    available: Default::default(),
                    granted: Default::default(),
                },
                revoked: &Default::default(),
            },
            "n",
            &d("environment"),
        )
        .unwrap();
        trusted_compiler_inputs::install_bundle_current_sources(&self.store, &resolved)
            .await
            .unwrap();
        let src = trace_authority(source_run_id, &format!("source body for {source_run_id}"));
        store_trace_authority(&self.store, &self.host, &src)
            .await
            .unwrap();
        ReleaseStore::stage_current_bundle(
            &self.proposer,
            &self.store,
            CurrentStageBundleRequest {
                candidate_id: candidate_id.into(),
                bundle: resolved,
                environment_digest: d("environment"),
                proposer_actor: self.proposer.actor().into(),
                sources: vec![TypedSourceRef {
                    kind: "run".into(),
                    id: src.record.id,
                    content_digest: src.trace.source_digest,
                }],
                revoke_watermark: self.watermark,
            },
        )
        .await
        .unwrap()
    }

    async fn issue_ticket(
        &self,
        tag: &str,
        candidate: &CurrentReleaseCandidateRecord,
        sequential: bool,
    ) -> String {
        Box::pin(self.issue_ticket_inner(tag, candidate, sequential)).await
    }

    async fn issue_ticket_inner(
        &self,
        tag: &str,
        candidate: &CurrentReleaseCandidateRecord,
        sequential: bool,
    ) -> String {
        let n = 2_u32;
        let mut v1 = ExperimentPlan::first_low_risk(format!("plan-{tag}"), 60).unwrap();
        v1.n_planned = n as usize;
        v1.monetary_budget = money("0.05");
        v1.frozen = true;
        v1.frozen_at = Some(1);
        v1.validate().unwrap();

        let alpha = ResearchFamilyAlphaPlan::new(
            format!("family-{tag}"),
            "0.05",
            vec![
                AlphaAllocation {
                    claim_id: "fixed-gain".into(),
                    attempt_id: format!("attempt-{tag}"),
                    kind: FormalClaimKind::FixedSampleGain,
                    alpha: "0.04".into(),
                },
                AlphaAllocation {
                    claim_id: "early-reject".into(),
                    attempt_id: format!("attempt-{tag}"),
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
            OptimizationBudgetPlan::unfunded("billing-rev", "fixture-only", "USD").unwrap();
        budget.root_total = money("0.05");
        budget.admin_authorization_receipt_digest = Some(d("rev-budget-receipt"));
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
        assert!(v1.conditions.contains(&ControlCondition::FixedImproverC));
        let formal = FormalExperimentPlanV41::new(
            &v1,
            d(&format!("prereg-{tag}")),
            &alpha,
            &comparison,
            &budget,
            anchors.digest().unwrap(),
            d("sampling"),
            d("common-mean"),
            FormalStatisticalUnit::IndependentTaskCluster,
            n,
        )
        .unwrap();
        let ordered_clusters: Vec<_> = (0..n).map(|i| format!("cluster-{tag}-{i}")).collect();
        let early = sequential.then(|| {
            EarlyStopPlan::new(
                v1.digest().unwrap(),
                &alpha,
                "early-reject",
                format!("attempt-{tag}"),
                ProfileKind::QualityGain,
                n,
                ordered_clusters.clone(),
                d("common-mean"),
                d("sampling"),
                anchors.digest().unwrap(),
                20_000,
                10_000,
                10_000,
            )
            .unwrap()
        });
        let grader = FixedGraderSpec {
            schema_version: FixedGraderSpec::SCHEMA.into(),
            version: "exact-json-v1".into(),
            method: FixedGraderMethod::ExactJsonAnswerV1,
        };
        let control_id = format!("control-{tag}");
        let control = RegisteredEvaluationControlV3 {
            schema_version: RegisteredEvaluationControlV3::SCHEMA.into(),
            id: control_id.clone(),
            v1_plan_snapshot: v1.clone(),
            max_regression: FixedRegressionThreshold::new(if sequential { 0.01 } else { 0.125 })
                .unwrap(),
            formal_plan: formal,
            alpha_plan: alpha.clone(),
            optimizer_comparison: comparison,
            optimization_budget: budget,
            early_stop_plan: early.clone(),
            anchor_matrix: anchors.clone(),
            attempt_id: format!("attempt-{tag}"),
            fixed_sample_claim_id: "fixed-gain".into(),
            billing_scope: "billing-rev".into(),
            executor_actor: "executor".into(),
            evaluator_actor: "evaluator".into(),
            proposer_actor: "proposer".into(),
            approver_actor: "approver".into(),
            oracle_digest: d("oracle-version"),
            grader_digest: fingerprint(&grader).unwrap(),
            fixed_grader: grader,
            evidence_scope: EvaluationEvidenceScope::ProgramFixture,
            created_at_unix_seconds: 2,
        };
        IndependentEvaluationControl::register_current_control(
            &self.evaluator,
            &self.store,
            control.clone(),
        )
        .await
        .unwrap();

        let pair = FrozenCandidatePair::new(
            v1.digest().unwrap(),
            candidate.id.clone(),
            candidate.parent_digest.clone(),
            3,
        )
        .unwrap();
        let sequential_mode = match &early {
            Some(plan) => SequentialMode::RejectOnly {
                early_stop_plan_digest: plan.digest().unwrap(),
            },
            None => SequentialMode::Disabled,
        };
        let manifest = HoldoutManifest::issue_after_candidates_frozen(
            &pair,
            format!("family-{tag}"),
            alpha.digest().unwrap(),
            sequential_mode,
            "epoch-1",
            format!("slice-{tag}"),
            ordered_clusters.clone(),
            ordered_clusters
                .iter()
                .map(|id| d(&format!("source-{id}")))
                .collect(),
            "sampler-v1",
            d("oracle-version"),
            anchors.digest().unwrap(),
            control.grader_digest.clone(),
            d("environment"),
            d(&format!("private-seed-{tag}")),
            4,
        )
        .unwrap();
        let rotating_inputs: Vec<_> = ordered_clusters
            .iter()
            .enumerate()
            .map(|(i, cluster)| ProtectedInputRef {
                target_id: format!("r{i}"),
                cluster_or_anchor_id: cluster.clone(),
                input_artifact_id: format!("input-{tag}-r{i}"),
                input_digest: d(&format!("input-{tag}-r{i}")),
            })
            .collect();
        let anchor_inputs = vec![ProtectedInputRef {
            target_id: "a0".into(),
            cluster_or_anchor_id: "anchor-1".into(),
            input_artifact_id: format!("input-{tag}-a0"),
            input_digest: d(&format!("input-{tag}-a0")),
        }];
        let oracle_entries: Vec<_> = rotating_inputs
            .iter()
            .chain(anchor_inputs.iter())
            .map(|input| FrozenOracleEntry {
                target_id: input.target_id.clone(),
                expected_answer_json: json!("ok").to_string(),
            })
            .collect();
        let holdout_id = format!("holdout-{tag}");
        let holdout = ProtectedHoldoutRecordV2 {
            schema_version: ProtectedHoldoutRecordV2::SCHEMA.into(),
            id: holdout_id.clone(),
            registration_id: control_id.clone(),
            frozen_configuration_digest: control.frozen_configuration().unwrap().digest().unwrap(),
            pair,
            manifest,
            candidate_bundle_digest: candidate.bundle_digest.clone(),
            baseline_bundle_digest: d("baseline-bundle"),
            rotating_inputs,
            anchor_inputs,
            oracle_payload_digest: fingerprint(&oracle_entries).unwrap(),
            oracle_entries,
        };
        IndependentEvaluationControl::register_current_holdout(
            &self.evaluator,
            &self.store,
            holdout,
        )
        .await
        .unwrap();
        let ticket_id = format!("ticket-{tag}");
        let ticket = IndependentEvaluationControl::issue_ticket(
            &self.evaluator,
            &self.store,
            IssueTicketRequest {
                ticket_id: ticket_id.clone(),
                registration_id: control_id,
                holdout_id,
                issued_at_unix_seconds: 5,
            },
        )
        .await
        .unwrap();
        ticket.id
    }

    async fn reserve_and_start_slot(
        &mut self,
        ticket_id: &str,
        target_id: &str,
        side: ExecutionSide,
        pre_sources: &[String],
    ) -> Result<(String, String, BudgetCallFence, String), Error> {
        self.reserve_and_start_slot_with_request(ticket_id, target_id, side, pre_sources, None)
            .await
    }

    async fn reserve_and_start_slot_with_request(
        &mut self,
        ticket_id: &str,
        target_id: &str,
        side: ExecutionSide,
        pre_sources: &[String],
        request_artifact: Option<BudgetArtifact>,
    ) -> Result<(String, String, BudgetCallFence, String), Error> {
        let ordinal = self.ordinal;
        self.ordinal += 1;
        let view = IndependentEvaluationControl::broker_task(
            &self.worker,
            &self.store,
            ticket_id,
            target_id,
            side,
        )
        .await?;
        let call_id = format!("call-{ticket_id}-{target_id}-{side:?}-{ordinal}").to_lowercase();
        let lease = format!("lease-{ordinal}");
        let now = 10 + i64::from(ordinal) * 5;
        let ticket_storage_id = sid("evaluation_ticket_v2", ticket_id);
        {
            let mut session = self.store.session().await.unwrap();
            let stored = session
                .object_row(&self.worker, "artifact", &ticket_storage_id)
                .await
                .unwrap()
                .unwrap();
            let ticket_body: Value = serde_json::from_str(&stored.body).unwrap();
            let witness = StagePlanAttribution::E05Ticket(E05TicketWitness {
                ticket_kind: "evaluation_ticket_v2".into(),
                ticket_id: ticket_id.into(),
                ticket_storage_id,
                ticket_digest: canonical_fingerprint(&ticket_body).unwrap(),
            });
            let res = session
                .reserve_budget_call_with_stage_plan_typed(
                    &self.worker,
                    &BudgetCallReservation {
                        billing_scope: "billing-rev".into(),
                        call_id: call_id.clone(),
                        dispatch_group_id: ticket_id.into(),
                        stage: BudgetStage::TaskExecution,
                        actual_input_digest: view.request_digest.clone(),
                        request_artifact,
                        max_cost_micros: 100,
                        lease_token: lease.clone(),
                        lease_until: now + 10_000,
                        now,
                    },
                    pre_sources,
                    &witness,
                )
                .await
                .unwrap();
            assert!(res.is_ok(), "reservation failed: {res:?}");
            session.commit().await.unwrap();
        }
        let fence = BudgetCallFence {
            billing_scope: "billing-rev".into(),
            call_id: call_id.clone(),
            actual_input_digest: view.request_digest.clone(),
            lease_token: lease,
            lease_epoch: 1,
            now: now + 1,
        };
        let decision = IndependentEvaluationControl::start_execution(
            &self.worker,
            &self.store,
            StartExecutionRequest {
                ticket_id: ticket_id.into(),
                target_id: target_id.into(),
                side,
                fence: fence.clone(),
            },
        )
        .await?;
        let dispatch_id = decision.call.dispatch_id.unwrap();
        Ok((call_id, view.request_digest, fence, dispatch_id))
    }

    async fn execute_and_close_slot(
        &mut self,
        ticket_id: &str,
        target_id: &str,
        side: ExecutionSide,
        answer_utf8: &str,
    ) -> (String, String, String) {
        let ordinal = self.ordinal;
        let (call_id, req_digest, mut fence, dispatch_id) = self
            .reserve_and_start_slot(ticket_id, target_id, side, &[])
            .await
            .unwrap();
        let receipt_id =
            format!("receipt-{ticket_id}-{target_id}-{side:?}-{ordinal}").to_lowercase();
        let output_id = format!("output-{ticket_id}-{target_id}-{side:?}-{ordinal}").to_lowercase();
        let receipt = IndependentEvaluationControl::record_execution_receipt(
            &self.worker,
            &self.store,
            ExecutionReceiptRequest {
                receipt_id: receipt_id.clone(),
                ticket_id: ticket_id.into(),
                target_id: target_id.into(),
                side,
                request_digest: req_digest,
                output_artifact_id: output_id.clone(),
                output_utf8: answer_utf8.into(),
                budget_call_id: call_id.clone(),
                latency_micros: 120 + u64::from(ordinal),
                issued_at_unix_seconds: fence.now + 1,
            },
        )
        .await
        .unwrap();
        fence.now += 2;
        self.store
            .finalize_budget_call(
                &self.worker,
                &fence,
                &UsageCharge {
                    amount_micros: 11,
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    provider_request_id: format!("prov-{ordinal}"),
                    usage_record_id: format!("usage-{ordinal}"),
                    output_digest: Some(receipt.output_digest),
                },
            )
            .await
            .unwrap();
        self.store
            .close_budget_call_execution(
                &self.worker,
                "billing-rev",
                &call_id,
                &dispatch_id,
                "fixture_complete",
                fence.now + 1,
            )
            .await
            .unwrap();
        (receipt_id, output_id, call_id)
    }
}

// ---------------------------------------------------------------------------
// Test 1: Real complete-host multi-UID formal database E2E revocation cleanup
//         + full-DB 0-sentinel scan + cross-namespace/unrevoked isolation
//         + pre-cleanup vs post-cleanup identical read refusals (never Internal)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn real_complete_host_formal_database_revokes_and_cleans_to_zero_sentinels_with_identical_refusals()
 {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("activated.sqlite3");
    let src_fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/provider_other_build/activated.sqlite3");
    std::fs::copy(&src_fixture, &db_path).unwrap();

    let meta: Value =
        serde_json::from_str(include_str!("fixtures/provider_other_build/meta.json")).unwrap();
    let ticket_id = meta["ticket_id"].as_str().unwrap().to_owned();
    let run_id = meta["run_id"].as_str().unwrap().to_owned();

    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("n", "fixture-admin", Role::Admin);
    let evaluator = ctx("n", "grader", Role::Evaluator);
    let host = ctx("n", "gateway-host", Role::Host);
    let other_admin = ctx("ns-other", "other-admin", Role::Admin);

    // Seed a second namespace and an unrevoked source + artifact in namespace `n`.
    {
        let mut s = store.session().await.unwrap();
        s.put(
            &other_admin,
            "run",
            "other-run-1",
            other_admin.actor(),
            &json!({"id":"other-run-1","schema_version":"rsia.optimization.source.v1","body":"OTHER_NS_SENTINEL_KEEP"}),
        )
        .await
        .unwrap();
        s.put(
            &other_admin,
            "artifact",
            "other-fact-1",
            other_admin.actor(),
            &json!({"id":"other-fact-1","schema_version":"rsia.optimization.stage_fact.v1","kind":"terminal_rejected","state":"failed","payload":"OTHER_NS_FACT_KEEP"}),
        )
        .await
        .unwrap();
        s.put_edge(
            &other_admin,
            "artifact",
            "other-fact-1",
            "run",
            "other-run-1",
        )
        .await
        .unwrap();
        s.put(
            &host,
            "run",
            "S-unrevoked",
            host.actor(),
            &json!({"id":"S-unrevoked","schema_version":"rsia.optimization.source.v1","body":"SAME_NS_UNREVOKED_RUN_KEEP"}),
        )
        .await
        .unwrap();
        s.put(
            &host,
            "artifact",
            "unrevoked-fact-1",
            host.actor(),
            &json!({"id":"unrevoked-fact-1","schema_version":"rsia.optimization.stage_fact.v1","kind":"terminal_rejected","state":"failed","payload":"SAME_NS_UNREVOKED_FACT_KEEP"}),
        )
        .await
        .unwrap();
        s.put_edge(&host, "artifact", "unrevoked-fact-1", "run", "S-unrevoked")
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    // Collect pre-revocation facts, real secret strings, billing, and preserved records.
    let mut candidate_id = String::new();
    let mut bundle_digest = String::new();
    let mut env_digest = String::new();
    let mut cand_watermark = 0_u64;
    let mut skill_content = String::new();
    let mut provider_capture_ids = Vec::<String>::new();
    let mut output_ids = Vec::<String>::new();
    let mut cand_output_count = 0usize;
    let mut base_output_count = 0usize;
    let mut provider_response_snippets = BTreeSet::<String>::new();
    let mut preserved_before = BTreeMap::<(String, String), String>::new();
    let mut untouched_before = BTreeMap::<(String, String, String), String>::new();

    {
        let mut conn = open_ro(&db_path).await;
        let rows = sqlx::query(
            "SELECT namespace, kind, id, body FROM objects ORDER BY namespace, kind, id",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        for row in rows {
            let ns: String = row.try_get("namespace").unwrap();
            let kind: String = row.try_get("kind").unwrap();
            let id: String = row.try_get("id").unwrap();
            let body: String = row.try_get("body").unwrap();
            if ns == "ns-other" || id == "S-unrevoked" || id == "unrevoked-fact-1" {
                untouched_before.insert((ns, kind, id), body);
                continue;
            }
            let val: Value = serde_json::from_str(&body).unwrap();
            let sv = val["schema_version"].as_str().unwrap_or("");
            let rk = val["record_kind"].as_str().unwrap_or("");
            match (kind.as_str(), sv, rk) {
                ("artifact", "rsia.release_candidate.v2", _) => {
                    candidate_id = id.clone();
                    bundle_digest = val["bundle_digest"].as_str().unwrap().into();
                    env_digest = val["environment_digest"].as_str().unwrap().into();
                    cand_watermark = val["revoke_watermark"].as_u64().unwrap();
                    skill_content = val["bundle"]["skill"]["content"].as_str().unwrap().into();
                }
                ("artifact", "rsia.actual_formal_provider_capture.v1", _) => {
                    provider_capture_ids.push(id.clone());
                    let resp = val["provider_response_utf8"].as_str().unwrap();
                    assert!(!resp.is_empty());
                    provider_response_snippets.insert(resp.to_owned());
                }
                (
                    "artifact",
                    "rsia.typed_artifact_envelope.v1",
                    "evaluation_execution_output_v1",
                ) => {
                    output_ids.push(id.clone());
                    match val["payload"]["side"].as_str() {
                        Some("candidate") => cand_output_count += 1,
                        Some("baseline") => base_output_count += 1,
                        other => panic!("unexpected side {other:?}"),
                    }
                }
                ("artifact", "rsia.independent_grade_capture.v1", _)
                | ("artifact", "rsia.issued_formal_authority.v3", _)
                | ("formal_parent", "rsia.formal_parent_selection.v1", _)
                | ("artifact", "rsia.budget_call_ref.v1", _)
                | ("release", "rsia.persistent_release.v1", _)
                | (
                    "artifact",
                    "rsia.typed_artifact_envelope.v1",
                    "execution_receipt_v2"
                    | "independent_grader_receipt_v2"
                    | "formal_evaluation_v2",
                ) => {
                    preserved_before.insert((kind, id), body);
                }
                _ => {}
            }
        }
        conn.close().await.unwrap();
    }

    assert_eq!(provider_capture_ids.len(), 42);
    assert_eq!(output_ids.len(), 42);
    assert_eq!(cand_output_count, 21);
    assert_eq!(base_output_count, 21);
    assert!(!skill_content.is_empty());
    assert!(!provider_response_snippets.is_empty());

    // Snapshot billing accounting totals before revocation.
    let budget_before: Vec<(String, i64, i64)> = {
        let mut conn = open_ro(&db_path).await;
        let rows = sqlx::query(
            "SELECT billing_scope, spent_micros, reserved_micros FROM root_budgets ORDER BY billing_scope",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        let out = rows
            .into_iter()
            .map(|r| {
                (
                    r.try_get("billing_scope").unwrap(),
                    r.try_get("spent_micros").unwrap(),
                    r.try_get("reserved_micros").unwrap(),
                )
            })
            .collect();
        conn.close().await.unwrap();
        out
    };
    assert!(!budget_before.is_empty());

    // Begin revocation of S2 (logical revocation, before cleanup runs).
    let revoke_status = LifecycleCoordinator::revoke_source(
        &admin,
        &store,
        "S2",
        "formal_revocation_e2e_test",
        evo_core::now().unwrap(),
    )
    .await
    .unwrap();

    // Capture exact pre-cleanup explicit refusal signatures across every read path.
    let read_refusals = |store: Store,
                         admin: Context,
                         evaluator: Context,
                         host: Context,
                         ticket_id: String,
                         candidate_id: String,
                         run_id: String,
                         bundle_digest: String,
                         env_digest: String,
                         cand_watermark: u64| async move {
        let status_err = IndependentEvaluationControl::status(&evaluator, &store, &ticket_id)
            .await
            .unwrap_err();
        let task_err = IndependentEvaluationControl::broker_task(
            &host,
            &store,
            &ticket_id,
            "a0",
            ExecutionSide::Candidate,
        )
        .await
        .unwrap_err();
        let report_err =
            IndependentEvaluationControl::verified_report_view(&admin, &store, &ticket_id)
                .await
                .unwrap_err();
        let approve_err = ReleaseStore::approve_verified(&admin, &store, &candidate_id, &ticket_id)
            .await
            .unwrap_err();
        let run_snap_err = ReleaseStore::read_run_snapshot(&host, &store, &run_id)
            .await
            .unwrap_err();
        let bundle_err = {
            let mut s = store.session().await.unwrap();
            let err = verify_current_bundle_in_session(
                &mut s,
                &admin,
                &bundle_digest,
                &env_digest,
                cand_watermark,
            )
            .await
            .unwrap_err();
            drop(s);
            err
        };
        let list = vec![
            ("ticket_status", error_signature(&status_err)),
            ("broker_task", error_signature(&task_err)),
            ("verified_report_view", error_signature(&report_err)),
            ("approve_verified", error_signature(&approve_err)),
            ("read_run_snapshot", error_signature(&run_snap_err)),
            ("verify_current_bundle", error_signature(&bundle_err)),
        ];
        for (name, sig) in &list {
            assert_ne!(sig, "Internal", "{name} must never return Error::Internal");
        }
        list
    };

    let pre_cleanup_refusals = read_refusals(
        store.clone(),
        admin.clone(),
        evaluator.clone(),
        host.clone(),
        ticket_id.clone(),
        candidate_id.clone(),
        run_id.clone(),
        bundle_digest.clone(),
        env_digest.clone(),
        cand_watermark,
    )
    .await;

    // Drive cleanup to Complete (previously failed on rsia.actual_formal_provider_capture.v1).
    let done = drive_cleanup(
        &store,
        &admin,
        &revoke_status.job_id,
        16,
        evo_core::now().unwrap() + 1,
    )
    .await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_eq!(done.last_error, None);
    assert_eq!(done.pending_nodes, 0);

    // 1) Every provider capture, execution output (candidate + baseline), candidate,
    //    bundle, run snapshot, and root_budget_calls body in S2's closure is redacted.
    {
        let mut conn = open_ro(&db_path).await;
        for cap_id in &provider_capture_ids {
            let body: String = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(cap_id)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["schema_version"], "rsia.redacted.v1", "{cap_id}");
            assert_eq!(
                v["original_schema"],
                "rsia.actual_formal_provider_capture.v1"
            );
            assert!(v.get("provider_response_utf8").is_none(), "{cap_id}");
            assert!(!body.contains("\"choices\""), "{cap_id}");
        }
        for out_id in &output_ids {
            let body: String = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(out_id)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["schema_version"], "rsia.redacted.v1", "{out_id}");
            assert_eq!(
                v["metadata"]["record_kind"],
                "evaluation_execution_output_v1"
            );
        }
        let budget_rows = sqlx::query(
            "SELECT call_id, request_artifact_schema, transport_artifact_schema, response_artifact_schema, response_usable
             FROM root_budget_calls WHERE namespace='n'",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(budget_rows.len(), 42);
        for row in budget_rows {
            let req_s: Option<String> = row.try_get("request_artifact_schema").unwrap();
            let tr_s: Option<String> = row.try_get("transport_artifact_schema").unwrap();
            let resp_s: Option<String> = row.try_get("response_artifact_schema").unwrap();
            let usable: Option<i64> = row.try_get("response_usable").unwrap();
            assert_eq!(req_s.as_deref(), Some("rsia.redacted.v1"));
            assert_eq!(tr_s.as_deref(), Some("rsia.redacted.v1"));
            assert_eq!(resp_s.as_deref(), Some("rsia.redacted.v1"));
            assert_eq!(usable, Some(0));
        }
        // Preserved records are byte-identical.
        for ((kind, id), expected_body) in &preserved_before {
            let actual: String = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace='n' AND kind=? AND id=?",
            )
            .bind(kind)
            .bind(id)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            assert_eq!(&actual, expected_body, "preserved {kind}:{id} mutated");
        }
        // Second namespace and unrevoked source in same namespace are byte-identical.
        for ((ns, kind, id), expected_body) in &untouched_before {
            let actual: String = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace=? AND kind=? AND id=?",
            )
            .bind(ns)
            .bind(kind)
            .bind(id)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            assert_eq!(&actual, expected_body, "untouched {ns}:{kind}:{id} mutated");
        }
        // Billing totals unchanged.
        let budget_after: Vec<(String, i64, i64)> = sqlx::query(
            "SELECT billing_scope, spent_micros, reserved_micros FROM root_budgets ORDER BY billing_scope",
        )
        .fetch_all(&mut conn)
        .await
        .unwrap()
        .into_iter()
        .map(|r| {
            (
                r.try_get("billing_scope").unwrap(),
                r.try_get("spent_micros").unwrap(),
                r.try_get("reserved_micros").unwrap(),
            )
        })
        .collect();
        assert_eq!(budget_after, budget_before);
        conn.close().await.unwrap();
    }

    // 2) Full-DB every-table/every-column 0-sentinel scan.
    let mut needles: Vec<&str> = vec![skill_content.as_str(), "\"choices\":"];
    for s in &provider_response_snippets {
        needles.push(s.as_str());
    }
    assert_zero_sentinels(&db_path, &needles).await;

    // 3) Post-cleanup reads return the exact same explicit refusal as pre-cleanup
    //    across all 6 read paths (never Error::Internal).
    let post_cleanup_refusals = read_refusals(
        store.clone(),
        admin.clone(),
        evaluator.clone(),
        host.clone(),
        ticket_id,
        candidate_id,
        run_id,
        bundle_digest,
        env_digest,
        cand_watermark,
    )
    .await;
    assert_eq!(
        post_cleanup_refusals, pre_cleanup_refusals,
        "post-cleanup refusals drifted from pre-cleanup refusals"
    );

    store.close().await;
}

// ---------------------------------------------------------------------------
// Test 2: All 3 execution-output cleanup paths (Normal, Draining/EarlyStopped
//         late_execution_receipt_ids, Invalid paginated scan without audit)
//         cleaning BOTH candidate & baseline outputs + mid-pagination resume
// ---------------------------------------------------------------------------
#[tokio::test]
async fn all_three_execution_output_paths_clean_candidate_and_baseline_and_resume_mid_pagination() {
    let mut h = FormalHarness::new("three-paths").await;
    let cand_id = d("cand-three-paths");
    let cand = h
        .stage_candidate(&cand_id, "src-three", "SENTINEL_THREE_SKILL_CONTENT")
        .await;

    // Path 2a: Normal Running ticket (candidate + baseline).
    let t_norm = h.issue_ticket("norm", &cand, false).await;
    let (_, norm_cand_out, _) = h
        .execute_and_close_slot(
            &t_norm,
            "a0",
            ExecutionSide::Candidate,
            r#"{"answer":"ok","tag":"SENTINEL_NORM_CAND_001"}"#,
        )
        .await;
    let (_, norm_base_out, _) = h
        .execute_and_close_slot(
            &t_norm,
            "a0",
            ExecutionSide::Baseline,
            r#"{"answer":"ok","tag":"SENTINEL_NORM_BASE_001"}"#,
        )
        .await;

    // Path 2b: Draining + EarlyStopped late_execution_receipt_ids (candidate + baseline).
    let t_drain = h.issue_ticket("drain", &cand, true).await;
    let (a0_c, _, _) = h
        .execute_and_close_slot(
            &t_drain,
            "a0",
            ExecutionSide::Candidate,
            r#"{"answer":"SENTINEL_DRAIN_A0_CAND"}"#,
        )
        .await;
    let (a0_b, _, _) = h
        .execute_and_close_slot(
            &t_drain,
            "a0",
            ExecutionSide::Baseline,
            r#"{"answer":"ok"}"#,
        )
        .await;
    // Start r0 candidate & baseline in-flight before grading a0 so ticket enters Draining.
    // Finalize and close r0 candidate's budget call first to free the single-slot
    // root_budget concurrency limit, leaving r0 baseline open while grading a0.
    let (drain_c_call, drain_c_req, mut drain_c_fence, drain_c_disp) = h
        .reserve_and_start_slot(&t_drain, "r0", ExecutionSide::Candidate, &[])
        .await
        .unwrap();
    drain_c_fence.now = 489;
    h.store
        .finalize_budget_call(
            &h.worker,
            &drain_c_fence,
            &UsageCharge {
                amount_micros: 10,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-dc-pre".into(),
                usage_record_id: "usage-dc-pre".into(),
                output_digest: Some(hash(
                    r#"{"answer":"ok","tag":"SENTINEL_LATE_DRAIN_CAND_002"}"#.as_bytes(),
                )),
            },
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.worker,
            "billing-rev",
            &drain_c_call,
            &drain_c_disp,
            "slot_returned_before_receipt",
            490,
        )
        .await
        .unwrap();
    let (drain_b_call, drain_b_req, mut drain_b_fence, drain_b_disp) = h
        .reserve_and_start_slot(&t_drain, "r0", ExecutionSide::Baseline, &[])
        .await
        .unwrap();
    IndependentEvaluationControl::record_grader_receipt(
        &h.evaluator,
        &h.store,
        GraderReceiptRequest {
            receipt_id: "grade-drain-a0".into(),
            ticket_id: t_drain.clone(),
            target_id: "a0".into(),
            candidate_execution_receipt_id: a0_c,
            baseline_execution_receipt_id: a0_b,
            issued_at_unix_seconds: 500,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        IndependentEvaluationControl::status(&h.evaluator, &h.store, &t_drain)
            .await
            .unwrap()
            .ticket
            .lifecycle,
        TicketLifecycle::Draining
    );
    // Record late candidate & baseline receipts while source is still live (raw sentinels written).
    let _late_drain_c = IndependentEvaluationControl::record_execution_receipt(
        &h.worker,
        &h.store,
        ExecutionReceiptRequest {
            receipt_id: "late-drain-cand".into(),
            ticket_id: t_drain.clone(),
            target_id: "r0".into(),
            side: ExecutionSide::Candidate,
            request_digest: drain_c_req,
            output_artifact_id: "out-late-drain-cand".into(),
            output_utf8: r#"{"answer":"ok","tag":"SENTINEL_LATE_DRAIN_CAND_002"}"#.into(),
            budget_call_id: drain_c_call.clone(),
            latency_micros: 150,
            issued_at_unix_seconds: 510,
        },
    )
    .await
    .unwrap();
    let late_drain_b = IndependentEvaluationControl::record_execution_receipt(
        &h.worker,
        &h.store,
        ExecutionReceiptRequest {
            receipt_id: "late-drain-base".into(),
            ticket_id: t_drain.clone(),
            target_id: "r0".into(),
            side: ExecutionSide::Baseline,
            request_digest: drain_b_req,
            output_artifact_id: "out-late-drain-base".into(),
            output_utf8: r#"{"answer":"ok","tag":"SENTINEL_LATE_DRAIN_BASE_002"}"#.into(),
            budget_call_id: drain_b_call.clone(),
            latency_micros: 151,
            issued_at_unix_seconds: 511,
        },
    )
    .await
    .unwrap();
    drain_b_fence.now = 520;
    h.store
        .finalize_budget_call(
            &h.worker,
            &drain_b_fence,
            &UsageCharge {
                amount_micros: 10,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-db".into(),
                usage_record_id: "usage-db".into(),
                output_digest: Some(late_drain_b.output_digest),
            },
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.worker,
            "billing-rev",
            &drain_b_call,
            &drain_b_disp,
            "drained",
            521,
        )
        .await
        .unwrap();
    let settled_early =
        IndependentEvaluationControl::settle_after_stop(&h.evaluator, &h.store, &t_drain, 530)
            .await
            .unwrap();
    assert_eq!(
        settled_early.ticket.lifecycle,
        TicketLifecycle::EarlyStopped
    );
    assert_eq!(settled_early.ticket.late_execution_receipt_ids.len(), 2);

    // Path 2c: Invalid ticket with multiple late receipts (candidate + baseline across r0 & r1),
    //          then DELETE all `audit` rows so cleanup cannot rely on `audit`!
    let t_inv = h.issue_ticket("inv", &cand, false).await;
    let mut inv_slots = Vec::new();
    for (idx, (target, side, sentinel)) in [
        ("r0", ExecutionSide::Candidate, "SENTINEL_INV_R0_CAND_003"),
        ("r0", ExecutionSide::Baseline, "SENTINEL_INV_R0_BASE_003"),
        ("r1", ExecutionSide::Candidate, "SENTINEL_INV_R1_CAND_003"),
        ("r1", ExecutionSide::Baseline, "SENTINEL_INV_R1_BASE_003"),
    ]
    .into_iter()
    .enumerate()
    {
        let (call_id, req_digest, mut inv_fence, disp_id) = h
            .reserve_and_start_slot(&t_inv, target, side, &[])
            .await
            .unwrap();
        inv_fence.now = 545 + idx as i64;
        h.store
            .finalize_budget_call(
                &h.worker,
                &inv_fence,
                &UsageCharge {
                    amount_micros: 10,
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    provider_request_id: format!("prov-inv-slot-{idx}"),
                    usage_record_id: format!("usage-inv-slot-{idx}"),
                    output_digest: Some(hash(
                        json!({"answer":"ok","tag":sentinel}).to_string().as_bytes(),
                    )),
                },
            )
            .await
            .unwrap();
        h.store
            .close_budget_call_execution(
                &h.worker,
                "billing-rev",
                &call_id,
                &disp_id,
                "returned_without_receipt",
                550 + idx as i64,
            )
            .await
            .unwrap();
        inv_slots.push((target, side, sentinel, call_id, req_digest));
    }
    IndependentEvaluationControl::invalidate(&h.evaluator, &h.store, &t_inv, "env_drift", 600)
        .await
        .unwrap();
    let mut inv_out_ids = Vec::new();
    for (idx, (target, side, sentinel, call_id, req_digest)) in inv_slots.into_iter().enumerate() {
        let out_id = format!("out-inv-{idx}");
        IndependentEvaluationControl::record_execution_receipt(
            &h.worker,
            &h.store,
            ExecutionReceiptRequest {
                receipt_id: format!("rcpt-inv-{idx}"),
                ticket_id: t_inv.clone(),
                target_id: target.into(),
                side,
                request_digest: req_digest,
                output_artifact_id: out_id.clone(),
                output_utf8: json!({"answer":"ok","tag":sentinel}).to_string(),
                budget_call_id: call_id,
                latency_micros: 200 + idx as u64,
                issued_at_unix_seconds: 610 + idx as i64,
            },
        )
        .await
        .unwrap();
        inv_out_ids.push(out_id);
    }

    // Delete every late_execution_receipt_after_formal row from `audit` to prove
    // Item 2c discovers receipts strictly via paginated `__ticket_receipt_scan`.
    {
        let mut conn = open_rw(&h.path).await;
        let deleted = sqlx::query(
            "DELETE FROM audit WHERE namespace='n' AND payload LIKE '%late_execution_receipt_after_formal%'",
        )
        .execute(&mut conn)
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(deleted, 4, "expected 4 audit rows before deletion");
        conn.close().await.unwrap();
    }

    let all_sentinels = [
        "SENTINEL_THREE_SKILL_CONTENT",
        "SENTINEL_NORM_CAND_001",
        "SENTINEL_NORM_BASE_001",
        "SENTINEL_DRAIN_A0_CAND",
        "SENTINEL_LATE_DRAIN_CAND_002",
        "SENTINEL_LATE_DRAIN_BASE_002",
        "SENTINEL_INV_R0_CAND_003",
        "SENTINEL_INV_R0_BASE_003",
        "SENTINEL_INV_R1_CAND_003",
        "SENTINEL_INV_R1_BASE_003",
    ];
    for needle in all_sentinels {
        assert!(
            !find_needle_across_all_tables(&h.path, needle)
                .await
                .is_empty(),
            "sentinel {needle} should exist before revocation"
        );
    }

    // Revoke `src-three` and verify current-build verify_current_bundle pre==post parity!
    let job = LifecycleStore::begin_revoke(
        &h.admin,
        &h.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "src-three".into(),
        },
        "three_paths_cleanup",
        700,
    )
    .await
    .unwrap();
    let pre_bundle_err = {
        let mut s = h.store.session().await.unwrap();
        let err = verify_current_bundle_in_session(
            &mut s,
            &h.admin,
            &cand.bundle_digest,
            &cand.environment_digest,
            cand.revoke_watermark,
        )
        .await
        .unwrap_err();
        drop(s);
        error_signature(&err)
    };
    assert_ne!(pre_bundle_err, "Internal");
    let mut now = 701;
    let mut paused_mid_scan = false;
    let mut observed_drain_late_queued = false;
    let mut observed_mid_scan_inv_artifact_queued = false;
    let drain_ticket_sid = sid("evaluation_ticket_v2", &t_drain);
    let drain_late_sids = [
        sid("execution_receipt_v2", "late-drain-cand"),
        sid("execution_receipt_v2", "late-drain-base"),
    ];
    let inv_artifact_sids: BTreeSet<String> = (0..4)
        .flat_map(|i| {
            [
                sid("execution_receipt_v2", &format!("rcpt-inv-{i}")),
                sid("evaluation_execution_output_v1", &format!("out-inv-{i}")),
            ]
        })
        .collect();
    for _ in 0..400 {
        now += 1;
        let step = LifecycleStore::cleanup_step(&h.admin, &h.store, &job.job_id, 1, now)
            .await
            .unwrap();
        assert_ne!(step.state, CleanupState::Failed, "{step:?}");
        if step.state == CleanupState::Complete {
            break;
        }
        let mut conn = open_ro(&h.path).await;
        if !observed_drain_late_queued {
            let drain_expanded: Option<i64> = sqlx::query_scalar(
                "SELECT expanded FROM revoke_cleanup_frontier
                 WHERE namespace='n' AND job_id=? AND node_kind='artifact' AND node_id=?",
            )
            .bind(&job.job_id)
            .bind(&drain_ticket_sid)
            .fetch_optional(&mut conn)
            .await
            .unwrap();
            if drain_expanded == Some(1) {
                let queued_drain: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM revoke_cleanup_frontier
                     WHERE namespace='n' AND job_id=? AND node_kind='artifact'
                       AND node_id IN (?, ?)",
                )
                .bind(&job.job_id)
                .bind(&drain_late_sids[0])
                .bind(&drain_late_sids[1])
                .fetch_one(&mut conn)
                .await
                .unwrap();
                assert_eq!(
                    queued_drain, 2,
                    "expanding EarlyStopped ticket must immediately queue both late receipts before fixpoint"
                );
                observed_drain_late_queued = true;
            }
        }
        let mid: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT node_id, cursor_src_id FROM revoke_cleanup_frontier
             WHERE namespace='n' AND job_id=? AND node_kind='__ticket_receipt_scan'
               AND expanded=0 AND cursor_src_id IS NOT NULL
             LIMIT 1",
        )
        .bind(&job.job_id)
        .fetch_optional(&mut conn)
        .await
        .unwrap();
        if let Some((scan_tid, _)) = &mid
            && scan_tid == &t_inv
        {
            paused_mid_scan = true;
            // Direct pre-fixpoint check: while `__ticket_receipt_scan` for `t_inv` is still
            // `expanded=0` (so `queue_late_formal_ticket_outputs` cannot fire yet), the
            // paginated scanner itself must have queued at least one `t_inv` receipt/output!
            let frontier_ids: Vec<String> = sqlx::query_scalar(
                "SELECT node_id FROM revoke_cleanup_frontier
                 WHERE namespace='n' AND job_id=? AND node_kind='artifact'",
            )
            .bind(&job.job_id)
            .fetch_all(&mut conn)
            .await
            .unwrap();
            if frontier_ids.iter().any(|id| inv_artifact_sids.contains(id)) {
                observed_mid_scan_inv_artifact_queued = true;
                conn.close().await.unwrap();
                break;
            }
        }
        conn.close().await.unwrap();
    }
    assert!(
        observed_drain_late_queued,
        "must directly observe EarlyStopped late receipts queued before fixpoint"
    );
    assert!(
        paused_mid_scan,
        "must observe a persisted mid-pagination __ticket_receipt_scan cursor at edge_page_limit=1"
    );
    assert!(
        observed_mid_scan_inv_artifact_queued,
        "paginated __ticket_receipt_scan must directly queue t_inv receipts/outputs while still expanded=0"
    );

    // Simulate process kill / restart by closing and dropping Store, then reopening.
    let db_path = h.path.clone();
    let admin = h.admin.clone();
    h.store.close().await;
    drop(h.store);
    let reopened = Store::open(&db_path).await.unwrap();
    let done = drive_cleanup(&reopened, &admin, &job.job_id, 1, now + 10).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_eq!(done.last_error, None);

    // Verify zero sentinels remain anywhere in SQLite and all output artifacts are redacted.
    assert_zero_sentinels(&db_path, &all_sentinels).await;
    let post_bundle_err = {
        let mut s = reopened.session().await.unwrap();
        let err = verify_current_bundle_in_session(
            &mut s,
            &admin,
            &cand.bundle_digest,
            &cand.environment_digest,
            cand.revoke_watermark,
        )
        .await
        .unwrap_err();
        drop(s);
        error_signature(&err)
    };
    assert_eq!(
        post_bundle_err, pre_bundle_err,
        "current-build verify_current_bundle post-cleanup refusal must equal pre-cleanup refusal"
    );
    {
        let mut conn = open_ro(&db_path).await;
        for out_id in [
            norm_cand_out,
            norm_base_out,
            "out-late-drain-cand".into(),
            "out-late-drain-base".into(),
        ]
        .into_iter()
        .chain(inv_out_ids)
        {
            let body: String = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(sid("evaluation_execution_output_v1", &out_id))
            .fetch_one(&mut conn)
            .await
            .unwrap();
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["schema_version"], "rsia.redacted.v1", "{out_id}");
        }
        conn.close().await.unwrap();
    }
    reopened.close().await;
}

// ---------------------------------------------------------------------------
// Test 3: Post-stop output write guard (Draining, EarlyStopped, Invalid;
//         pre-cleanup AND post-cleanup; 0 raw bytes in SQLite/WAL; idempotent
//         replay & conflicting replay; unrevoked ticket in same namespace safe)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn post_stop_execution_receipt_writes_redacted_placeholder_directly_with_zero_raw_bytes() {
    let mut h = FormalHarness::new("post-stop-guard").await;
    let cand_rev_id = d("cand-post-stop-rev");
    let cand_rev = h
        .stage_candidate(&cand_rev_id, "src-post-stop-rev", "revoked skill")
        .await;
    let cand_live_id = d("cand-post-stop-live");
    let cand_live = h
        .stage_candidate(&cand_live_id, "src-post-stop-live", "live skill")
        .await;

    // 1) Draining ticket over revoked source (pre-cleanup late receipt).
    let t_drain = h.issue_ticket("ps-drain", &cand_rev, true).await;
    let (da0_c, _, _) = h
        .execute_and_close_slot(
            &t_drain,
            "a0",
            ExecutionSide::Candidate,
            r#"{"answer":"wrong"}"#,
        )
        .await;
    let (da0_b, _, _) = h
        .execute_and_close_slot(
            &t_drain,
            "a0",
            ExecutionSide::Baseline,
            r#"{"answer":"ok"}"#,
        )
        .await;
    let (dr_c_call, dr_c_req, mut dr_c_fence, dr_c_disp) = h
        .reserve_and_start_slot(&t_drain, "r0", ExecutionSide::Candidate, &[])
        .await
        .unwrap();
    IndependentEvaluationControl::record_grader_receipt(
        &h.evaluator,
        &h.store,
        GraderReceiptRequest {
            receipt_id: "grade-ps-drain".into(),
            ticket_id: t_drain.clone(),
            target_id: "a0".into(),
            candidate_execution_receipt_id: da0_c,
            baseline_execution_receipt_id: da0_b,
            issued_at_unix_seconds: 200,
        },
    )
    .await
    .unwrap();
    dr_c_fence.now = 204;
    h.store
        .finalize_budget_call(
            &h.worker,
            &dr_c_fence,
            &UsageCharge {
                amount_micros: 10,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-ps-drain".into(),
                usage_record_id: "usage-ps-drain".into(),
                output_digest: Some(hash(
                    r#"{"answer":"ok","tag":"SENTINEL_POSTSTOP_DRAIN_PRE"}"#.as_bytes(),
                )),
            },
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.worker,
            "billing-rev",
            &dr_c_call,
            &dr_c_disp,
            "draining_call_closed",
            205,
        )
        .await
        .unwrap();

    // 2) EarlyStopped ticket over revoked source (post-cleanup late receipt!).
    let t_early = h.issue_ticket("ps-early", &cand_rev, true).await;
    let (ea0_c, _, _) = h
        .execute_and_close_slot(
            &t_early,
            "a0",
            ExecutionSide::Candidate,
            r#"{"answer":"wrong"}"#,
        )
        .await;
    let (ea0_b, _, _) = h
        .execute_and_close_slot(
            &t_early,
            "a0",
            ExecutionSide::Baseline,
            r#"{"answer":"ok"}"#,
        )
        .await;
    let (er_c_call, er_c_req, mut er_c_fence, er_c_disp) = h
        .reserve_and_start_slot(&t_early, "r0", ExecutionSide::Candidate, &[])
        .await
        .unwrap();
    IndependentEvaluationControl::record_grader_receipt(
        &h.evaluator,
        &h.store,
        GraderReceiptRequest {
            receipt_id: "grade-ps-early".into(),
            ticket_id: t_early.clone(),
            target_id: "a0".into(),
            candidate_execution_receipt_id: ea0_c,
            baseline_execution_receipt_id: ea0_b,
            issued_at_unix_seconds: 210,
        },
    )
    .await
    .unwrap();
    // Finalize & settle r0's call so ticket moves to EarlyStopped while slot remains started.
    er_c_fence.now = 215;
    h.store
        .finalize_budget_call(
            &h.worker,
            &er_c_fence,
            &UsageCharge {
                amount_micros: 12,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-er0".into(),
                usage_record_id: "usage-er0".into(),
                output_digest: Some(hash(
                    r#"{"answer":"ok","tag":"SENTINEL_POSTSTOP_EARLY_POST"}"#.as_bytes(),
                )),
            },
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.worker,
            "billing-rev",
            &er_c_call,
            &er_c_disp,
            "stop",
            216,
        )
        .await
        .unwrap();
    assert_eq!(
        IndependentEvaluationControl::settle_after_stop(&h.evaluator, &h.store, &t_early, 220)
            .await
            .unwrap()
            .ticket
            .lifecycle,
        TicketLifecycle::EarlyStopped
    );

    // 3) Invalid ticket over revoked source (candidate pre-cleanup, baseline post-cleanup).
    let t_inv = h.issue_ticket("ps-inv", &cand_rev, false).await;
    let (inv_b_call, inv_b_req, mut inv_b_fence, inv_b_disp) = h
        .reserve_and_start_slot(&t_inv, "r0", ExecutionSide::Baseline, &[])
        .await
        .unwrap();
    inv_b_fence.now = 224;
    h.store
        .finalize_budget_call(
            &h.worker,
            &inv_b_fence,
            &UsageCharge {
                amount_micros: 11,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-inv-b".into(),
                usage_record_id: "usage-inv-b".into(),
                output_digest: Some(hash(
                    r#"{"answer":"ok","tag":"SENTINEL_POSTSTOP_INV_POST"}"#.as_bytes(),
                )),
            },
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.worker,
            "billing-rev",
            &inv_b_call,
            &inv_b_disp,
            "inv_b_closed",
            225,
        )
        .await
        .unwrap();
    // 4) Unrevoked Invalid ticket in the SAME namespace: dispatch, finalize, close, and
    //    invalidate BEFORE `begin_revoke` so its late receipt arrives AFTER cleanup and proves
    //    that unrevoked tickets in the same namespace still persist unredacted output!
    let s_live = r#"{"answer":"ok","tag":"SENTINEL_UNREVOKED_KEEP_OK"}"#;
    let t_live_inv = h.issue_ticket("ps-live-inv", &cand_live, false).await;
    let (live_call, live_req, mut live_fence, live_disp) = h
        .reserve_and_start_slot(&t_live_inv, "r0", ExecutionSide::Candidate, &[])
        .await
        .unwrap();
    live_fence.now = 226;
    h.store
        .finalize_budget_call(
            &h.worker,
            &live_fence,
            &UsageCharge {
                amount_micros: 9,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-live-inv".into(),
                usage_record_id: "usage-live-inv".into(),
                output_digest: Some(hash(s_live.as_bytes())),
            },
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.worker,
            "billing-rev",
            &live_call,
            &live_disp,
            "live_closed",
            227,
        )
        .await
        .unwrap();
    IndependentEvaluationControl::invalidate(
        &h.evaluator,
        &h.store,
        &t_live_inv,
        "stop_live_inv",
        228,
    )
    .await
    .unwrap();

    // 4b) Unrevoked EarlyStopped ticket in the SAME namespace: verifies that
    //     a healthy EarlyStopped ticket still appends late receipts to
    //     `late_execution_receipt_ids` (so removing `&& source_revoked` fails RED!).
    let s_live_early = r#"{"answer":"ok","tag":"SENTINEL_UNREVOKED_EARLY_KEEP_OK"}"#;
    let t_live_early = h.issue_ticket("ps-live-early", &cand_live, true).await;
    let (lea0_c, _, _) = h
        .execute_and_close_slot(
            &t_live_early,
            "a0",
            ExecutionSide::Candidate,
            r#"{"answer":"wrong"}"#,
        )
        .await;
    let (lea0_b, _, _) = h
        .execute_and_close_slot(
            &t_live_early,
            "a0",
            ExecutionSide::Baseline,
            r#"{"answer":"ok"}"#,
        )
        .await;
    let (le_call, le_req, mut le_fence, le_disp) = h
        .reserve_and_start_slot(&t_live_early, "r0", ExecutionSide::Candidate, &[])
        .await
        .unwrap();
    IndependentEvaluationControl::record_grader_receipt(
        &h.evaluator,
        &h.store,
        GraderReceiptRequest {
            receipt_id: "grade-ps-live-early".into(),
            ticket_id: t_live_early.clone(),
            target_id: "a0".into(),
            candidate_execution_receipt_id: lea0_c,
            baseline_execution_receipt_id: lea0_b,
            issued_at_unix_seconds: 229,
        },
    )
    .await
    .unwrap();
    le_fence.now = 232;
    h.store
        .finalize_budget_call(
            &h.worker,
            &le_fence,
            &UsageCharge {
                amount_micros: 9,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-live-early".into(),
                usage_record_id: "usage-live-early".into(),
                output_digest: Some(hash(s_live_early.as_bytes())),
            },
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.worker,
            "billing-rev",
            &le_call,
            &le_disp,
            "live_early_closed",
            233,
        )
        .await
        .unwrap();
    assert_eq!(
        IndependentEvaluationControl::settle_after_stop(&h.evaluator, &h.store, &t_live_early, 234)
            .await
            .unwrap()
            .ticket
            .lifecycle,
        TicketLifecycle::EarlyStopped
    );
    // Healthy unrevoked EarlyStopped ticket must append its late receipt to
    // `late_execution_receipt_ids` and NOT enter the revoked-early audit-only arm
    // (removing `&& source_revoked` fails RED here!).
    IndependentEvaluationControl::record_execution_receipt(
        &h.worker,
        &h.store,
        ExecutionReceiptRequest {
            receipt_id: "rcpt-ps-live-early".into(),
            ticket_id: t_live_early.clone(),
            target_id: "r0".into(),
            side: ExecutionSide::Candidate,
            request_digest: le_req,
            output_artifact_id: "out-ps-live-early".into(),
            output_utf8: s_live_early.into(),
            budget_call_id: le_call,
            latency_micros: 116,
            issued_at_unix_seconds: 234,
        },
    )
    .await
    .unwrap();
    {
        let mut conn = open_ro(&h.path).await;
        let live_ticket_body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(sid("evaluation_ticket_v2", &t_live_early))
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let live_ticket_val: Value = serde_json::from_str(&live_ticket_body).unwrap();
        let late_ids: Vec<&str> = live_ticket_val["payload"]["late_execution_receipt_ids"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            late_ids.contains(&"rcpt-ps-live-early"),
            "unrevoked EarlyStopped ticket must append late receipt to late_execution_receipt_ids, got {late_ids:?}"
        );
        let live_early_audit: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit
             WHERE namespace='n'
               AND payload LIKE '%\"late_execution_receipt_after_formal\"%'
               AND payload LIKE '%\"rcpt-ps-live-early\"%'",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        assert_eq!(
            live_early_audit, 0,
            "unrevoked EarlyStopped ticket must not take the revoked-early audit-only path"
        );
    }

    let (inv_c_call, inv_c_req, _, inv_c_disp) = h
        .reserve_and_start_slot(&t_inv, "r0", ExecutionSide::Candidate, &[])
        .await
        .unwrap();
    IndependentEvaluationControl::invalidate(&h.evaluator, &h.store, &t_inv, "stop_inv", 235)
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.worker,
            "billing-rev",
            &inv_c_call,
            &inv_c_disp,
            "inv_c_closed",
            236,
        )
        .await
        .unwrap();

    // Revoke `src-post-stop-rev` (logical revoke; cleanup NOT finished yet).
    let job = LifecycleStore::begin_revoke(
        &h.admin,
        &h.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "src-post-stop-rev".into(),
        },
        "post_stop_revoke",
        300,
    )
    .await
    .unwrap();

    // Pre-cleanup late receipts on Draining and Invalid(Candidate).
    let s_drain = r#"{"answer":"ok","tag":"SENTINEL_POSTSTOP_DRAIN_PRE"}"#;
    let drain_req = ExecutionReceiptRequest {
        receipt_id: "rcpt-ps-drain".into(),
        ticket_id: t_drain.clone(),
        target_id: "r0".into(),
        side: ExecutionSide::Candidate,
        request_digest: dr_c_req,
        output_artifact_id: "out-ps-drain".into(),
        output_utf8: s_drain.into(),
        budget_call_id: dr_c_call.clone(),
        latency_micros: 111,
        issued_at_unix_seconds: 310,
    };
    let drain_rcpt = IndependentEvaluationControl::record_execution_receipt(
        &h.worker,
        &h.store,
        drain_req.clone(),
    )
    .await
    .unwrap();
    assert_eq!(drain_rcpt.output_digest, hash(s_drain.as_bytes()));

    let s_inv_pre = r#"{"answer":"ok","tag":"SENTINEL_POSTSTOP_INV_PRE"}"#;
    let inv_pre_req = ExecutionReceiptRequest {
        receipt_id: "rcpt-ps-inv-pre".into(),
        ticket_id: t_inv.clone(),
        target_id: "r0".into(),
        side: ExecutionSide::Candidate,
        request_digest: inv_c_req,
        output_artifact_id: "out-ps-inv-pre".into(),
        output_utf8: s_inv_pre.into(),
        budget_call_id: inv_c_call.clone(),
        latency_micros: 112,
        issued_at_unix_seconds: 311,
    };
    let inv_pre_rcpt = IndependentEvaluationControl::record_execution_receipt(
        &h.worker,
        &h.store,
        inv_pre_req.clone(),
    )
    .await
    .unwrap();
    assert_eq!(inv_pre_rcpt.output_digest, hash(s_inv_pre.as_bytes()));
    // Reconcile billing using true output_digest.
    h.store
        .reconcile_budget_call_cost(
            &h.admin,
            "billing-rev",
            &inv_c_call,
            &UsageCharge {
                amount_micros: 19,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-inv-pre".into(),
                usage_record_id: "usage-inv-pre".into(),
                output_digest: Some(inv_pre_rcpt.output_digest.clone()),
            },
            20_000,
        )
        .await
        .unwrap();

    // Drive cleanup to Complete.
    let done = drive_cleanup(&h.store, &h.admin, &job.job_id, 16, 320).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");

    // Snapshot raw ticket & formal report bytes of `t_early` BEFORE the late
    // receipt arrives on the EarlyStopped + source_revoked ticket.
    let t_early_ticket_sid = sid("evaluation_ticket_v2", &t_early);
    let (t_early_ticket_before, t_early_report_sid, t_early_report_before) = {
        let mut conn = open_ro(&h.path).await;
        let ticket_body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(&t_early_ticket_sid)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let report_rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT id, body FROM objects
             WHERE namespace='n' AND kind='artifact'
               AND body LIKE '%\"record_kind\":\"formal_evaluation_v2\"%'
               AND body LIKE ?",
        )
        .bind(format!("%\"ticket_id\":\"{t_early}\"%"))
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert_eq!(
            report_rows.len(),
            1,
            "expected exactly one formal_evaluation_v2 report for {t_early}"
        );
        conn.close().await.unwrap();
        let (rep_sid, rep_body) = report_rows.into_iter().next().unwrap();
        (ticket_body, rep_sid, rep_body)
    };

    // Post-cleanup late receipts on EarlyStopped and Invalid(Baseline).
    let s_early_post = r#"{"answer":"ok","tag":"SENTINEL_POSTSTOP_EARLY_POST"}"#;
    let early_post_req = ExecutionReceiptRequest {
        receipt_id: "rcpt-ps-early-post".into(),
        ticket_id: t_early.clone(),
        target_id: "r0".into(),
        side: ExecutionSide::Candidate,
        request_digest: er_c_req,
        output_artifact_id: "out-ps-early-post".into(),
        output_utf8: s_early_post.into(),
        budget_call_id: er_c_call.clone(),
        latency_micros: 113,
        issued_at_unix_seconds: 400,
    };
    let early_post_rcpt = IndependentEvaluationControl::record_execution_receipt(
        &h.worker,
        &h.store,
        early_post_req.clone(),
    )
    .await
    .unwrap();
    assert_eq!(early_post_rcpt.output_digest, hash(s_early_post.as_bytes()));

    // Verify all 5 invariants for EarlyStopped && source_revoked late receipt:
    // (1) receipt stored, (2) billing settled, (3) late_execution_receipt_after_formal
    // audit row written, (4) output stored as content-free rsia.redacted.v1,
    // (5) persisted ticket and report bytes remain byte-for-byte unchanged!
    {
        let settled_call = h
            .store
            .budget_call(&h.admin, "billing-rev", &er_c_call)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(settled_call.state, BudgetCallState::Finalized);
        assert_eq!(settled_call.actual_cost_micros, Some(12));
        assert!(settled_call.execution_closed);

        let mut conn = open_ro(&h.path).await;
        let stored_rcpt_body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(sid("execution_receipt_v2", "rcpt-ps-early-post"))
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let stored_rcpt_val: Value = serde_json::from_str(&stored_rcpt_body).unwrap();
        assert_eq!(stored_rcpt_val["record_kind"], "execution_receipt_v2");
        assert_eq!(
            stored_rcpt_val["payload"]["receipt_id"],
            "rcpt-ps-early-post"
        );

        let stored_out_body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(sid("evaluation_execution_output_v1", "out-ps-early-post"))
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let stored_out_val: Value = serde_json::from_str(&stored_out_body).unwrap();
        assert_eq!(stored_out_val["schema_version"], "rsia.redacted.v1");
        assert!(!stored_out_body.contains("SENTINEL_POSTSTOP_EARLY_POST"));

        let audit_hits: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit
             WHERE namespace='n'
               AND payload LIKE '%\"late_execution_receipt_after_formal\"%'
               AND payload LIKE '%\"rcpt-ps-early-post\"%'",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(
            audit_hits, 1,
            "EarlyStopped && source_revoked late receipt must emit late_execution_receipt_after_formal audit row"
        );

        let t_early_ticket_after: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(&t_early_ticket_sid)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(
            t_early_ticket_after, t_early_ticket_before,
            "EarlyStopped && source_revoked ticket bytes must remain byte-for-byte unchanged"
        );

        let t_early_report_after: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(&t_early_report_sid)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        assert_eq!(
            t_early_report_after, t_early_report_before,
            "EarlyStopped && source_revoked formal report bytes must remain byte-for-byte unchanged"
        );
        conn.close().await.unwrap();
    }

    let s_inv_post = r#"{"answer":"ok","tag":"SENTINEL_POSTSTOP_INV_POST"}"#;
    let inv_post_req = ExecutionReceiptRequest {
        receipt_id: "rcpt-ps-inv-post".into(),
        ticket_id: t_inv.clone(),
        target_id: "r0".into(),
        side: ExecutionSide::Baseline,
        request_digest: inv_b_req,
        output_artifact_id: "out-ps-inv-post".into(),
        output_utf8: s_inv_post.into(),
        budget_call_id: inv_b_call.clone(),
        latency_micros: 114,
        issued_at_unix_seconds: 401,
    };
    let inv_post_rcpt = IndependentEvaluationControl::record_execution_receipt(
        &h.worker,
        &h.store,
        inv_post_req.clone(),
    )
    .await
    .unwrap();
    assert_eq!(inv_post_rcpt.output_digest, hash(s_inv_post.as_bytes()));

    // Idempotent replays on already-redacted outputs succeed; altered output_utf8 conflicts.
    assert_eq!(
        IndependentEvaluationControl::record_execution_receipt(&h.worker, &h.store, drain_req)
            .await
            .unwrap()
            .receipt_id,
        drain_rcpt.receipt_id
    );
    assert_eq!(
        IndependentEvaluationControl::record_execution_receipt(
            &h.worker,
            &h.store,
            early_post_req.clone()
        )
        .await
        .unwrap()
        .receipt_id,
        early_post_rcpt.receipt_id
    );
    let mut conflicting = early_post_req;
    conflicting.output_utf8 = r#"{"answer":"tampered"}"#.into();
    assert!(matches!(
        IndependentEvaluationControl::record_execution_receipt(&h.worker, &h.store, conflicting)
            .await,
        Err(Error::Conflict(_))
    ));
    let mut conflicting_out_id = inv_post_req;
    conflicting_out_id.receipt_id = "rcpt-different-id".into();
    conflicting_out_id.output_utf8 = r#"{"answer":"tampered-2"}"#.into();
    assert!(matches!(
        IndependentEvaluationControl::record_execution_receipt(
            &h.worker,
            &h.store,
            conflicting_out_id
        )
        .await,
        Err(Error::Conflict(_))
    ));

    // Unrevoked stopping ticket in the SAME namespace still persists unredacted output!
    IndependentEvaluationControl::record_execution_receipt(
        &h.worker,
        &h.store,
        ExecutionReceiptRequest {
            receipt_id: "rcpt-ps-live".into(),
            ticket_id: t_live_inv.clone(),
            target_id: "r0".into(),
            side: ExecutionSide::Candidate,
            request_digest: live_req,
            output_artifact_id: "out-ps-live".into(),
            output_utf8: s_live.into(),
            budget_call_id: live_call,
            latency_micros: 115,
            issued_at_unix_seconds: 405,
        },
    )
    .await
    .unwrap();

    // Verify 0 occurrences of any revoked post-stop sentinel in every SQLite table AND raw files.
    let revoked_needles = [
        "SENTINEL_POSTSTOP_DRAIN_PRE",
        "SENTINEL_POSTSTOP_INV_PRE",
        "SENTINEL_POSTSTOP_EARLY_POST",
        "SENTINEL_POSTSTOP_INV_POST",
    ];
    assert_zero_sentinels(&h.path, &revoked_needles).await;
    h.store.close().await;
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{}", h.path.display(), suffix));
        if p.exists() {
            let bytes = std::fs::read(&p).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            for needle in revoked_needles {
                assert!(
                    !text.contains(needle),
                    "raw file {} leaked post-stop sentinel {needle}",
                    p.display()
                );
            }
        }
    }
    // Verify unrevoked tickets' outputs stayed unredacted.
    assert!(
        !find_needle_across_all_tables(&h.path, "SENTINEL_UNREVOKED_KEEP_OK")
            .await
            .is_empty(),
        "unrevoked ticket in same namespace must retain unredacted output"
    );
    assert!(
        !find_needle_across_all_tables(&h.path, "SENTINEL_UNREVOKED_EARLY_KEEP_OK")
            .await
            .is_empty(),
        "unrevoked EarlyStopped ticket in same namespace must retain unredacted output"
    );
}

// ---------------------------------------------------------------------------
// Test 4: Formal-side complete source registration on start_execution
//         using compiler-binding closure source (`src-ancestor` outside
//         `candidate.sources`), completes `&[]` reservation, refuses incomplete
//         ref, and refuses unreadable lineage with `source_lineage_unreadable`
//         and zero writes.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn custom_host_start_execution_completes_or_refuses_incomplete_source_closure() {
    let mut h = FormalHarness::new("source-reg").await;

    // Stage candidate whose baseline skill depends on `src-ancestor` (so
    // `src-ancestor` is in `compiler-binding` closure `L` while `cand.sources`
    // holds only `src-direct`).
    let cand_id = d("cand-multi-src");
    let cand = h
        .stage_candidate_with_baseline_dep(
            &cand_id,
            "src-ancestor",
            "src-direct",
            "multi-source skill",
        )
        .await;
    let binding_id = format!(
        "compiler-binding-{}",
        fingerprint(&(&cand.id, &cand.bundle_digest)).unwrap()
    );

    let ticket_id = h.issue_ticket("multi-src", &cand, false).await;

    // Case A: Custom host reserves with `&[]` -> start_execution completes `rsia.budget_call_ref.v1`
    // with BOTH `["src-ancestor", "src-direct"]` before dispatch!
    let (call_a, _, _, disp_a) = h
        .reserve_and_start_slot_with_request(
            &ticket_id,
            "r0",
            ExecutionSide::Candidate,
            &[],
            Some(
                BudgetArtifact::from_serializable(
                    "rsia.formal_task_request.v1",
                    &json!({"prompt":"SENTINEL_ANCESTOR_REQUEST"}),
                )
                .unwrap(),
            ),
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(&h.worker, "billing-rev", &call_a, &disp_a, "closed_a", 90)
        .await
        .unwrap();
    let ref_a_digest =
        fingerprint(&("rsia.budget_call_ref.v1", "n", "billing-rev", &call_a)).unwrap();
    let ref_a_id = format!("budget-ref-{}", &ref_a_digest[..32]);
    {
        let mut s = h.store.session().await.unwrap();
        let body: Value = s.need(&h.admin, "artifact", &ref_a_id).await.unwrap();
        let registered: Vec<String> = body["source_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(registered, vec!["src-ancestor", "src-direct"]);
        s.commit().await.unwrap();
    }

    // Case B: Pre-registered incomplete `rsia.budget_call_ref.v1` holding ONLY `["src-direct"]`
    // (missing `src-ancestor`) MUST be refused with `Error::Conflict` before dispatch!
    let err = h
        .reserve_and_start_slot(
            &ticket_id,
            "r0",
            ExecutionSide::Baseline,
            &["src-direct".to_owned()],
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict for incomplete pre-registered budget_call_ref, got {err:?}"
    );
    // Verify Case B's budget call never entered Dispatched state.
    let calls = {
        let mut s = h.store.session().await.unwrap();
        let rows = s
            .budget_calls_for_group(&h.admin, "billing-rev", &ticket_id)
            .await
            .unwrap();
        s.commit().await.unwrap();
        rows
    };
    assert_eq!(calls.len(), 2);
    let incomplete_call = calls.iter().find(|c| c.call_id != call_a).unwrap();
    assert_eq!(incomplete_call.state, BudgetCallState::Reserved);

    // Case C (Item 1b): Corrupt `compiler-binding` before `start_execution`
    // on a reserved slot -> MUST fail with `source_lineage_unreadable` and ZERO
    // SQLite writes (never silently skipping unreadable lineage)!
    {
        let view_r1 = IndependentEvaluationControl::broker_task(
            &h.worker,
            &h.store,
            &ticket_id,
            "r1",
            ExecutionSide::Candidate,
        )
        .await
        .unwrap();
        let r1_call_id = "call-unreadable-anc-r1".to_owned();
        let r1_lease = "lease-unreadable-anc-r1".to_owned();
        let ticket_storage_id = sid("evaluation_ticket_v2", &ticket_id);
        {
            let mut s = h.store.session().await.unwrap();
            let stored = s
                .object_row(&h.worker, "artifact", &ticket_storage_id)
                .await
                .unwrap()
                .unwrap();
            let ticket_body: Value = serde_json::from_str(&stored.body).unwrap();
            let witness = StagePlanAttribution::E05Ticket(E05TicketWitness {
                ticket_kind: "evaluation_ticket_v2".into(),
                ticket_id: ticket_id.clone(),
                ticket_storage_id,
                ticket_digest: canonical_fingerprint(&ticket_body).unwrap(),
            });
            s.reserve_budget_call_with_stage_plan_typed(
                &h.worker,
                &BudgetCallReservation {
                    billing_scope: "billing-rev".into(),
                    call_id: r1_call_id.clone(),
                    dispatch_group_id: ticket_id.clone(),
                    stage: BudgetStage::TaskExecution,
                    actual_input_digest: view_r1.request_digest.clone(),
                    request_artifact: None,
                    max_cost_micros: 100,
                    lease_token: r1_lease.clone(),
                    lease_until: 10_000,
                    now: 95,
                },
                &[],
                &witness,
            )
            .await
            .unwrap()
            .unwrap();
            s.commit().await.unwrap();
        }
        let orig_binding_body: String = {
            let mut conn = open_rw(&h.path).await;
            let orig: String = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(&binding_id)
            .fetch_one(&mut conn)
            .await
            .unwrap();
            sqlx::query(
                "UPDATE objects SET body=? WHERE namespace='n' AND kind='artifact' AND id=?",
            )
            .bind(r#"{"schema_version":"rsia.persisted_compiler_binding.v2","corrupt":true}"#)
            .bind(&binding_id)
            .execute(&mut conn)
            .await
            .unwrap();
            conn.close().await.unwrap();
            orig
        };
        let db_before = dump_all_tables(&h.path).await;
        let unreadable_err = IndependentEvaluationControl::start_execution(
            &h.worker,
            &h.store,
            StartExecutionRequest {
                ticket_id: ticket_id.clone(),
                target_id: "r1".into(),
                side: ExecutionSide::Candidate,
                fence: BudgetCallFence {
                    billing_scope: "billing-rev".into(),
                    call_id: r1_call_id.clone(),
                    actual_input_digest: view_r1.request_digest.clone(),
                    lease_token: r1_lease,
                    lease_epoch: 1,
                    now: 96,
                },
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&unreadable_err, Error::Conflict(msg) if msg == "source_lineage_unreadable"),
            "expected Conflict(\"source_lineage_unreadable\"), got {unreadable_err:?}"
        );
        assert_eq!(
            dump_all_tables(&h.path).await,
            db_before,
            "start_execution must leave SQLite completely unchanged on unreadable lineage"
        );
        let mut conn = open_rw(&h.path).await;
        sqlx::query("UPDATE objects SET body=? WHERE namespace='n' AND kind='artifact' AND id=?")
            .bind(&orig_binding_body)
            .bind(&binding_id)
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
    }

    // Revoking `src-ancestor` alone now finds and cleans Case A's settled call!
    let mut fence_a = {
        let c = h
            .store
            .budget_call(&h.host, "billing-rev", &call_a)
            .await
            .unwrap()
            .unwrap();
        BudgetCallFence {
            billing_scope: "billing-rev".into(),
            call_id: call_a.clone(),
            actual_input_digest: c.actual_input_digest,
            lease_token: c.lease_token,
            lease_epoch: c.lease_epoch,
            now: 100,
        }
    };
    h.store
        .settle_model_budget_call(
            &h.host,
            &fence_a,
            &UsageCharge {
                amount_micros: 15,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-multi-a".into(),
                usage_record_id: "usage-multi-a".into(),
                output_digest: Some(d("out-multi-a")),
            },
            &ModelCallSettlementEvidence {
                provenance: BudgetExecutionProvenance::ExternalProvider,
                actual_model_digest: Some(d("model-a")),
                transport_artifact: BudgetArtifact::from_serializable(
                    "rsia.actual_formal_provider_capture.v1",
                    &json!({"payload":"SENTINEL_ANCESTOR_TRANSPORT"}),
                )
                .unwrap(),
                usable_response: Some(
                    BudgetArtifact::from_serializable(
                        "rsia.formal_provider_response.v1",
                        &json!({"output":"SENTINEL_ANCESTOR_RESPONSE"}),
                    )
                    .unwrap(),
                ),
                blocked_response: BudgetArtifact::from_serializable(
                    "rsia.blocked_formal_provider_response.v1",
                    &json!({"blocked":true}),
                )
                .unwrap(),
                forced_block_reason: None,
            },
        )
        .await
        .unwrap();
    fence_a.now = 101;
    let job = LifecycleStore::begin_revoke(
        &h.admin,
        &h.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "src-ancestor".into(),
        },
        "ancestor_revoke",
        110,
    )
    .await
    .unwrap();
    let done = drive_cleanup(&h.store, &h.admin, &job.job_id, 16, 111).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_zero_sentinels(
        &h.path,
        &[
            "SENTINEL_ANCESTOR_REQUEST",
            "SENTINEL_ANCESTOR_TRANSPORT",
            "SENTINEL_ANCESTOR_RESPONSE",
        ],
    )
    .await;
    h.store.close().await;
}

// ---------------------------------------------------------------------------
// Test 4b: Source `run` carrying an outgoing `run -> service_run` edge:
//          source set `L` excludes `service_run` (runs are leaves in `L`),
//          while revoking `service_run` still refuses dispatch via liveness.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn source_run_to_service_run_edge_excluded_from_source_set_but_blocks_dispatch_on_revoke() {
    let mut h = FormalHarness::new("run-leaf-svc").await;
    let svc = trace_authority("svc-run-upstream", "service run upstream body");
    store_trace_authority(&h.store, &h.host, &svc)
        .await
        .unwrap();
    let cand_id = d("cand-leaf-run");
    let cand = h
        .stage_candidate(&cand_id, "src-leaf", "leaf run skill")
        .await;
    {
        let mut s = h.store.session().await.unwrap();
        s.put_edge(&h.host, "run", "src-leaf", "run", "svc-run-upstream")
            .await
            .unwrap();
        s.commit().await.unwrap();
    }
    let ticket_id = h.issue_ticket("leaf-run", &cand, false).await;

    let (call_id, _, _, disp_id) = h
        .reserve_and_start_slot(&ticket_id, "r0", ExecutionSide::Candidate, &[])
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(&h.worker, "billing-rev", &call_id, &disp_id, "closed", 50)
        .await
        .unwrap();
    let ref_id = format!(
        "budget-ref-{}",
        &fingerprint(&("rsia.budget_call_ref.v1", "n", "billing-rev", &call_id)).unwrap()[..32]
    );
    {
        let mut s = h.store.session().await.unwrap();
        let body: Value = s.need(&h.admin, "artifact", &ref_id).await.unwrap();
        let registered: Vec<String> = body["source_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            registered,
            vec!["src-leaf"],
            "source set L must treat runs as leaves and exclude outgoing service_run targets"
        );
        s.commit().await.unwrap();
    }

    // Revoking `svc-run-upstream` must still block dispatch via liveness check.
    LifecycleStore::begin_revoke(
        &h.admin,
        &h.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "svc-run-upstream".into(),
        },
        "revoke_service_run",
        60,
    )
    .await
    .unwrap();
    let err = h
        .reserve_and_start_slot(&ticket_id, "r1", ExecutionSide::Candidate, &[])
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Forbidden),
        "dispatch must still be refused by liveness after revoking upstream service_run, got {err:?}"
    );
    h.store.close().await;
}

// ---------------------------------------------------------------------------
// Test 5: Item 9(d) indirect rsia.budget_call_ref.v1 traversal & fail-closed
//         + CLEANUP_RULES_VERSION == 3u64
// ---------------------------------------------------------------------------
#[tokio::test]
async fn item_9d_indirect_budget_call_ref_redacts_call_and_unverifiable_fails_closed() {
    assert_eq!(CLEANUP_RULES_VERSION, 3_u64);
    let h = FormalHarness::new("item-9d").await;

    // Seed two runs: S-other (remains live) and S-revoked (will be revoked).
    for id in ["S-other", "S-revoked", "S-revoked-bad"] {
        let mut s = h.store.session().await.unwrap();
        s.put(
            &h.host,
            "run",
            id,
            h.host.actor(),
            &json!({"id":id,"schema_version":"rsia.optimization.source.v1","body":format!("body-{id}")}),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }

    // Authorize an unbound root budget for direct item 9(d) budget-call tests.
    h.store
        .authorize_root_budget(
            &h.admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-9d".into(),
                billing_scope: "billing-9d".into(),
                allowed_namespaces: vec!["n".into()],
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                payment_subject: "fixture-only".into(),
                authorization_receipt_digest: d("9d-budget-receipt"),
                per_call_cap_micros: 100,
                total_limit_micros: 50_000,
                created_at: 1,
            },
        )
        .await
        .unwrap();

    // 1) Indirect call: budget_call_ref names `["S-other"]` (NOT `S-revoked`),
    //    but depends on `S-revoked` via intermediate artifact `mid-9d`!
    let call_ind = h
        .store
        .reserve_budget_call_with_sources(
            &h.host,
            &BudgetCallReservation {
                billing_scope: "billing-9d".into(),
                call_id: "call-9d-indirect".into(),
                dispatch_group_id: "grp-9d".into(),
                stage: BudgetStage::TaskExecution,
                actual_input_digest: d("in-9d-ind"),
                request_artifact: Some(
                    BudgetArtifact::from_serializable(
                        "rsia.formal_task_request.v1",
                        &json!({"prompt":"SENTINEL_9D_IND_REQ"}),
                    )
                    .unwrap(),
                ),
                max_cost_micros: 50,
                lease_token: "lease-9d-ind".into(),
                lease_until: 1000,
                now: 10,
            },
            &["S-other".to_owned()],
        )
        .await
        .unwrap();
    let fence_ind = BudgetCallFence {
        billing_scope: "billing-9d".into(),
        call_id: call_ind.call_id.clone(),
        actual_input_digest: call_ind.actual_input_digest.clone(),
        lease_token: call_ind.lease_token.clone(),
        lease_epoch: call_ind.lease_epoch,
        now: 11,
    };
    let disp_ind = h
        .store
        .begin_budget_dispatch(&h.host, &fence_ind)
        .await
        .unwrap()
        .call
        .dispatch_id
        .unwrap();
    h.store
        .settle_model_budget_call(
            &h.host,
            &BudgetCallFence {
                now: 12,
                ..fence_ind
            },
            &UsageCharge {
                amount_micros: 22,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-9d-ind".into(),
                usage_record_id: "usage-9d-ind".into(),
                output_digest: Some(d("out-9d-ind")),
            },
            &ModelCallSettlementEvidence {
                provenance: BudgetExecutionProvenance::ExternalProvider,
                actual_model_digest: Some(d("m-9d")),
                transport_artifact: BudgetArtifact::from_serializable(
                    "rsia.actual_formal_provider_capture.v1",
                    &json!({"raw":"SENTINEL_9D_IND_TRANS"}),
                )
                .unwrap(),
                usable_response: Some(
                    BudgetArtifact::from_serializable(
                        "rsia.formal_provider_response.v1",
                        &json!({"out":"SENTINEL_9D_IND_RESP"}),
                    )
                    .unwrap(),
                ),
                blocked_response: BudgetArtifact::from_serializable(
                    "rsia.blocked_formal_provider_response.v1",
                    &json!({"blocked":true}),
                )
                .unwrap(),
                forced_block_reason: None,
            },
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.host,
            "billing-9d",
            &call_ind.call_id,
            &disp_ind,
            "closed_ind",
            12,
        )
        .await
        .unwrap();

    // 2) Settled call whose `request_artifact` is already `rsia.redacted.v1`
    //    (so `__budget_scan` and `redact_late_budget_calls` skip it), while
    //    transport and response still carry unredacted sentinels; Item 9(d)
    //    must redact them when visiting `rsia.budget_call_ref.v1`.
    let call_noreq = h
        .store
        .reserve_budget_call_with_sources(
            &h.host,
            &BudgetCallReservation {
                billing_scope: "billing-9d".into(),
                call_id: "call-9d-noreq".into(),
                dispatch_group_id: "grp-9d".into(),
                stage: BudgetStage::TaskExecution,
                actual_input_digest: d("in-9d-noreq"),
                request_artifact: Some(
                    BudgetArtifact::from_serializable(
                        "rsia.formal_task_request.v1",
                        &json!({"prompt":"pre-redacted-request"}),
                    )
                    .unwrap(),
                ),
                max_cost_micros: 50,
                lease_token: "lease-9d-noreq".into(),
                lease_until: 1000,
                now: 13,
            },
            &["S-revoked".to_owned()],
        )
        .await
        .unwrap();
    let fence_noreq = BudgetCallFence {
        billing_scope: "billing-9d".into(),
        call_id: call_noreq.call_id.clone(),
        actual_input_digest: call_noreq.actual_input_digest.clone(),
        lease_token: call_noreq.lease_token.clone(),
        lease_epoch: call_noreq.lease_epoch,
        now: 14,
    };
    let disp_noreq = h
        .store
        .begin_budget_dispatch(&h.host, &fence_noreq)
        .await
        .unwrap()
        .call
        .dispatch_id
        .unwrap();
    h.store
        .settle_model_budget_call(
            &h.host,
            &BudgetCallFence {
                now: 15,
                ..fence_noreq
            },
            &UsageCharge {
                amount_micros: 23,
                currency: "USD".into(),
                pricing_version: "pricing-v1".into(),
                provider_request_id: "prov-9d-noreq".into(),
                usage_record_id: "usage-9d-noreq".into(),
                output_digest: Some(d("out-9d-noreq")),
            },
            &ModelCallSettlementEvidence {
                provenance: BudgetExecutionProvenance::ExternalProvider,
                actual_model_digest: Some(d("m-9d")),
                transport_artifact: BudgetArtifact::from_serializable(
                    "rsia.actual_formal_provider_capture.v1",
                    &json!({"raw":"SENTINEL_9D_NOREQ_TRANS"}),
                )
                .unwrap(),
                usable_response: Some(
                    BudgetArtifact::from_serializable(
                        "rsia.formal_provider_response.v1",
                        &json!({"out":"SENTINEL_9D_NOREQ_RESP"}),
                    )
                    .unwrap(),
                ),
                blocked_response: BudgetArtifact::from_serializable(
                    "rsia.blocked_formal_provider_response.v1",
                    &json!({"blocked":true}),
                )
                .unwrap(),
                forced_block_reason: None,
            },
        )
        .await
        .unwrap();
    h.store
        .close_budget_call_execution(
            &h.host,
            "billing-9d",
            &call_noreq.call_id,
            &disp_noreq,
            "closed_noreq",
            16,
        )
        .await
        .unwrap();
    // Simulate a call whose request_artifact is NULL (as on custom-host reservation
    // or prior request-only redaction) while transport/response are unredacted.
    {
        let mut conn = open_rw(&h.path).await;
        sqlx::query(
            "UPDATE root_budget_calls
             SET request_artifact_schema=NULL, request_artifact_digest=NULL, request_artifact_body=NULL
             WHERE billing_scope='billing-9d' AND call_id='call-9d-noreq'",
        )
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
    }

    // Wire indirect edge: budget-ref(call-9d-indirect) -> mid-9d -> S-revoked.
    let ref_ind_id = format!(
        "budget-ref-{}",
        &fingerprint(&(
            "rsia.budget_call_ref.v1",
            "n",
            "billing-9d",
            "call-9d-indirect"
        ))
        .unwrap()[..32]
    );
    {
        let mut s = h.store.session().await.unwrap();
        s.put(
            &h.host,
            "artifact",
            "mid-9d",
            h.host.actor(),
            &json!({"id":"mid-9d","schema_version":"rsia.optimization.stage_fact.v1","kind":"terminal_rejected","state":"failed","payload":"mid"}),
        )
        .await
        .unwrap();
        s.put_edge(&h.host, "artifact", "mid-9d", "run", "S-revoked")
            .await
            .unwrap();
        s.put_edge(&h.host, "artifact", &ref_ind_id, "artifact", "mid-9d")
            .await
            .unwrap();
        s.commit().await.unwrap();
    }

    let spent_before = h
        .store
        .root_budget(&h.admin, "billing-9d")
        .await
        .unwrap()
        .unwrap()
        .spent_micros;
    let job = LifecycleStore::begin_revoke(
        &h.admin,
        &h.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "S-revoked".into(),
        },
        "item_9d_indirect",
        50,
    )
    .await
    .unwrap();
    let done = drive_cleanup(&h.store, &h.admin, &job.job_id, 16, 51).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_zero_sentinels(
        &h.path,
        &[
            "SENTINEL_9D_IND_REQ",
            "SENTINEL_9D_IND_TRANS",
            "SENTINEL_9D_IND_RESP",
            "SENTINEL_9D_NOREQ_TRANS",
            "SENTINEL_9D_NOREQ_RESP",
        ],
    )
    .await;
    // Budget call ref is preserved and accounting totals are unchanged.
    {
        let mut s = h.store.session().await.unwrap();
        let kept: Value = s.need(&h.admin, "artifact", &ref_ind_id).await.unwrap();
        assert_eq!(kept["schema_version"], "rsia.budget_call_ref.v1");
        s.commit().await.unwrap();
    }
    assert_eq!(
        h.store
            .root_budget(&h.admin, "billing-9d")
            .await
            .unwrap()
            .unwrap()
            .spent_micros,
        spent_before
    );

    // 3) Unverifiable / missing-call `rsia.budget_call_ref.v1` must fail closed!
    let orphan_ref_id = format!(
        "budget-ref-{}",
        &fingerprint(&("rsia.budget_call_ref.v1", "n", "billing-9d", "call-missing")).unwrap()
            [..32]
    );
    {
        let mut s = h.store.session().await.unwrap();
        s.put(
            &h.host,
            "artifact",
            &orphan_ref_id,
            h.host.actor(),
            &json!({
                "id": orphan_ref_id,
                "schema_version": "rsia.budget_call_ref.v1",
                "namespace": "n",
                "billing_scope": "billing-9d",
                "call_id": "call-missing",
                "source_ids": ["S-revoked-bad"]
            }),
        )
        .await
        .unwrap();
        s.put_edge(&h.host, "artifact", &orphan_ref_id, "run", "S-revoked-bad")
            .await
            .unwrap();
        s.commit().await.unwrap();
    }
    let bad_job = LifecycleStore::begin_revoke(
        &h.admin,
        &h.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "S-revoked-bad".into(),
        },
        "item_9d_orphan_fail_closed",
        80,
    )
    .await
    .unwrap();
    let failed = drive_cleanup(&h.store, &h.admin, &bad_job.job_id, 16, 81).await;
    assert_eq!(failed.state, CleanupState::Failed, "{failed:?}");
    assert_eq!(
        failed.last_error.as_deref(),
        Some("blocked_unknown_scope:budget_call_ref_binding")
    );
    h.store.close().await;
}

// ---------------------------------------------------------------------------
// Test 5b: Oversized (> 256 KiB) rsia.budget_call_ref.v1 with unredacted
//          request body fails closed across direct revocation, indirect
//          revocation, and unrelated-source budget scan (removing the 256 KiB
//          cap from either reader site turns RED).
// ---------------------------------------------------------------------------
#[tokio::test]
async fn oversized_budget_call_ref_with_unredacted_request_fails_closed_for_direct_indirect_and_scan()
 {
    async fn setup_oversized_ref(
        name: &str,
        run_ids: &[&str],
        call_id: &str,
        source_ids: &[String],
        sentinel: Option<&str>,
    ) -> (FormalHarness, String) {
        let h = FormalHarness::new(name).await;
        for id in run_ids {
            let mut s = h.store.session().await.unwrap();
            s.put(
                &h.host,
                "run",
                id,
                h.host.actor(),
                &json!({"id":id,"schema_version":"rsia.optimization.source.v1","body":format!("body-{id}")}),
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }
        h.store
            .authorize_root_budget(
                &h.admin,
                &RootBudgetAuthorization {
                    root_budget_id: format!("root-{name}"),
                    billing_scope: "billing-over".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "fixture-only".into(),
                    authorization_receipt_digest: d(&format!("auth-{name}")),
                    per_call_cap_micros: 100,
                    total_limit_micros: 50_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        h.store
            .reserve_budget_call_with_sources(
                &h.host,
                &BudgetCallReservation {
                    billing_scope: "billing-over".into(),
                    call_id: call_id.into(),
                    dispatch_group_id: format!("grp-{name}"),
                    stage: BudgetStage::TaskExecution,
                    actual_input_digest: d(&format!("in-{name}")),
                    request_artifact: sentinel.map(|text| {
                        BudgetArtifact::from_serializable(
                            "rsia.formal_task_request.v1",
                            &json!({"prompt": text}),
                        )
                        .unwrap()
                    }),
                    max_cost_micros: 50,
                    lease_token: format!("lease-{name}"),
                    lease_until: 10_000,
                    now: 10,
                },
                source_ids,
            )
            .await
            .unwrap();
        let ref_id = format!(
            "budget-ref-{}",
            &fingerprint(&("rsia.budget_call_ref.v1", "n", "billing-over", call_id)).unwrap()[..32]
        );
        // Pad the valid JSON body beyond 256 KiB with trailing spaces so that
        // removing the 256 KiB cap makes it parse as a valid BudgetCallRef.
        let mut conn = open_rw(&h.path).await;
        let orig: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(&ref_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let padded = format!("{orig}{}", " ".repeat(256 * 1024 + 4096));
        assert!(padded.len() > 256 * 1024);
        sqlx::query("UPDATE objects SET body=? WHERE namespace='n' AND kind='artifact' AND id=?")
            .bind(&padded)
            .bind(&ref_id)
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
        (h, ref_id)
    }

    // (i) Direct source revocation: ref has edge directly to S-over-direct and
    //     names S-over-direct; request_artifact is an unredacted formal task
    //     request. `__budget_scan` marks the job `Failed` with
    //     `unreadable_budget_call_ref:rsia.formal_task_request.v1`, frontier
    //     traversal records the `__oversized_budget_ref` sentinel for `ref_id`,
    //     and the already-failed job preserves that earlier `last_error`
    //     without appending duplicate `blocked_unknown_scope` events.
    {
        let (h, ref_id) = setup_oversized_ref(
            "over-direct",
            &["S-over-direct"],
            "call-over-direct",
            &["S-over-direct".into()],
            Some("SENTINEL_OVER_DIRECT_REQ"),
        )
        .await;
        let job = LifecycleStore::begin_revoke(
            &h.admin,
            &h.store,
            TypedObjectRef {
                kind: "run".into(),
                id: "S-over-direct".into(),
            },
            "oversized_direct",
            50,
        )
        .await
        .unwrap();
        let status = drive_cleanup(&h.store, &h.admin, &job.job_id, 16, 51).await;
        assert_eq!(status.state, CleanupState::Failed, "{status:?}");
        assert_eq!(
            status.last_error.as_deref(),
            Some("unreadable_budget_call_ref:rsia.formal_task_request.v1"),
            "unexpected direct oversized error: {status:?}"
        );
        let mut conn = open_ro(&h.path).await;
        let frontier_sentinels: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM revoke_cleanup_frontier
             WHERE namespace='n' AND job_id=?
               AND node_kind='__oversized_budget_ref' AND node_id=?",
        )
        .bind(&job.job_id)
        .bind(&ref_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        let blocked_events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM revoke_cleanup_events
             WHERE namespace='n' AND job_id=? AND node_id=?
               AND event_kind='blocked_unknown_scope'
               AND details LIKE '%unreadable_budget_call_ref:rsia.formal_task_request.v1%'",
        )
        .bind(&job.job_id)
        .bind("call-over-direct")
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        assert_eq!(
            frontier_sentinels, 1,
            "direct oversized budget_call_ref must record __oversized_budget_ref sentinel at frontier node"
        );
        assert!(
            blocked_events >= 1,
            "direct oversized call must record blocked_unknown_scope event for unreadable_budget_call_ref"
        );
        h.store.close().await;
    }

    // (ii) Indirect source revocation with an unredacted formal task request:
    //      ref names ["S-live-other"] (padded > 256 KiB), and
    //      ref -> mid-over -> S-over-indirect. `__budget_scan` marks `Failed`
    //      with `unreadable_budget_call_ref:rsia.formal_task_request.v1` and
    //      frontier traversal records the `__oversized_budget_ref` sentinel.
    {
        let (h, ref_id) = setup_oversized_ref(
            "over-indirect",
            &["S-live-other", "S-over-indirect"],
            "call-over-indirect",
            &["S-live-other".into()],
            Some("SENTINEL_OVER_INDIRECT_REQ"),
        )
        .await;
        {
            let mut s = h.store.session().await.unwrap();
            s.put(
                &h.host,
                "artifact",
                "mid-over",
                h.host.actor(),
                &json!({"id":"mid-over","schema_version":"rsia.optimization.stage_fact.v1","kind":"terminal_rejected","state":"failed","payload":"mid"}),
            )
            .await
            .unwrap();
            s.put_edge(&h.host, "artifact", "mid-over", "run", "S-over-indirect")
                .await
                .unwrap();
            s.put_edge(&h.host, "artifact", &ref_id, "artifact", "mid-over")
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        let job = LifecycleStore::begin_revoke(
            &h.admin,
            &h.store,
            TypedObjectRef {
                kind: "run".into(),
                id: "S-over-indirect".into(),
            },
            "oversized_indirect",
            60,
        )
        .await
        .unwrap();
        let status = drive_cleanup(&h.store, &h.admin, &job.job_id, 16, 61).await;
        assert_eq!(status.state, CleanupState::Failed, "{status:?}");
        assert_eq!(
            status.last_error.as_deref(),
            Some("unreadable_budget_call_ref:rsia.formal_task_request.v1")
        );
        let mut conn = open_ro(&h.path).await;
        let frontier_sentinels: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM revoke_cleanup_frontier
             WHERE namespace='n' AND job_id=?
               AND node_kind='__oversized_budget_ref' AND node_id=?",
        )
        .bind(&job.job_id)
        .bind(&ref_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        assert_eq!(
            frontier_sentinels, 1,
            "indirect oversized budget_call_ref must record __oversized_budget_ref sentinel at frontier node"
        );
        h.store.close().await;
    }

    // (ii-b) Indirect source revocation with `request_artifact: None`:
    //        `__budget_scan` skips rows without a request artifact, so ONLY
    //        frontier `cleanup_node_content` visits `ref_id` via
    //        `ref_id -> mid-over-noreq -> S-over-indirect-noreq`. Must fail
    //        closed with `blocked_unknown_scope:budget_call_ref_binding` at
    //        `node_id = ref_id` (removing the 256 KiB check from frontier
    //        handling would let it decode as Verified and falsely Complete).
    {
        let (h, ref_id) = setup_oversized_ref(
            "over-indirect-noreq",
            &["S-live-other", "S-over-indirect-noreq"],
            "call-over-indirect-noreq",
            &["S-live-other".into()],
            None,
        )
        .await;
        {
            let mut s = h.store.session().await.unwrap();
            s.put(
                &h.host,
                "artifact",
                "mid-over-noreq",
                h.host.actor(),
                &json!({"id":"mid-over-noreq","schema_version":"rsia.optimization.stage_fact.v1","kind":"terminal_rejected","state":"failed","payload":"mid"}),
            )
            .await
            .unwrap();
            s.put_edge(
                &h.host,
                "artifact",
                "mid-over-noreq",
                "run",
                "S-over-indirect-noreq",
            )
            .await
            .unwrap();
            s.put_edge(&h.host, "artifact", &ref_id, "artifact", "mid-over-noreq")
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        let job = LifecycleStore::begin_revoke(
            &h.admin,
            &h.store,
            TypedObjectRef {
                kind: "run".into(),
                id: "S-over-indirect-noreq".into(),
            },
            "oversized_indirect_noreq",
            65,
        )
        .await
        .unwrap();
        let status = drive_cleanup(&h.store, &h.admin, &job.job_id, 16, 66).await;
        assert_eq!(status.state, CleanupState::Failed, "{status:?}");
        assert_eq!(
            status.last_error.as_deref(),
            Some("blocked_unknown_scope:budget_call_ref_binding")
        );
        let mut conn = open_ro(&h.path).await;
        let binding_fail_events: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM revoke_cleanup_events
             WHERE namespace='n' AND job_id=? AND node_id=?
               AND details LIKE '%blocked_unknown_scope:budget_call_ref_binding%'",
        )
        .bind(&job.job_id)
        .bind(&ref_id)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        assert!(
            binding_fail_events >= 1,
            "indirect oversized budget_call_ref without request_artifact must record blocked_unknown_scope:budget_call_ref_binding at frontier node"
        );
        h.store.close().await;
    }

    // (iii) Unrelated-source neighbor call in the same namespace (never in the
    //       dependency graph of S-over-scan; visited ONLY by `__budget_scan` /
    //       `registered_call_source_ids`): padded > 256 KiB ref with unredacted
    //       request -> must fail closed (`unreadable_budget_call_ref:...`), so
    //       removing the 256 KiB cap from `registered_call_source_ids` turns RED!
    {
        let (h, _ref_id) = setup_oversized_ref(
            "over-scan",
            &["S-live-other", "S-over-scan"],
            "call-over-neighbor",
            &["S-live-other".into()],
            Some("SENTINEL_OVER_NEIGHBOR_REQ"),
        )
        .await;
        let job = LifecycleStore::begin_revoke(
            &h.admin,
            &h.store,
            TypedObjectRef {
                kind: "run".into(),
                id: "S-over-scan".into(),
            },
            "oversized_scan_neighbor",
            70,
        )
        .await
        .unwrap();
        let status = drive_cleanup(&h.store, &h.admin, &job.job_id, 16, 71).await;
        assert_eq!(status.state, CleanupState::Failed, "{status:?}");
        assert_eq!(
            status.last_error.as_deref(),
            Some("unreadable_budget_call_ref:rsia.formal_task_request.v1")
        );
        h.store.close().await;
    }
}

// ---------------------------------------------------------------------------
// Tests 6, 7, 8: 3 Dedicated Zero-Free-Text Field-Assertion Tests
//                + Extra-Field & Unknown-Auxiliary-Version Fail-Closed Proof
// ---------------------------------------------------------------------------

async fn run_tampered_preserved_cleanup(kind: &str, id: &str, body: &Value) -> CleanupStatus {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("tamper.sqlite3"))
        .await
        .unwrap();
    let admin = ctx("n", "admin", Role::Admin);
    let host = ctx("n", "host", Role::Host);
    {
        let mut s = store.session().await.unwrap();
        s.put(
            &host,
            "run",
            "S-tamper",
            host.actor(),
            &json!({"id":"S-tamper","schema_version":"rsia.optimization.source.v1","body":"src"}),
        )
        .await
        .unwrap();
        s.put(&admin, kind, id, admin.actor(), body).await.unwrap();
        s.put_edge(&admin, kind, id, "run", "S-tamper")
            .await
            .unwrap();
        s.commit().await.unwrap();
    }
    let job = LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "S-tamper".into(),
        },
        "tamper_check",
        10,
    )
    .await
    .unwrap();
    let status = drive_cleanup(&store, &admin, &job.job_id, 16, 11).await;
    store.close().await;
    status
}

async fn load_real_fixture_record(kind: &str, schema_version: &str) -> (String, Value) {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/provider_other_build/activated.sqlite3");
    let mut conn = open_ro(&src).await;
    let rows =
        sqlx::query("SELECT id, body FROM objects WHERE namespace='n' AND kind=? ORDER BY id")
            .bind(kind)
            .fetch_all(&mut conn)
            .await
            .unwrap();
    conn.close().await.unwrap();
    for row in rows {
        let id: String = row.try_get("id").unwrap();
        let body: String = row.try_get("body").unwrap();
        let val: Value = serde_json::from_str(&body).unwrap();
        if val["schema_version"].as_str() == Some(schema_version) {
            return (id, val);
        }
    }
    panic!("fixture missing {kind} {schema_version}");
}

#[tokio::test]
async fn independent_grade_capture_v1_field_assertion_proves_zero_free_text_and_rejects_extra_fields()
 {
    let (id, val) = load_real_fixture_record("artifact", "rsia.independent_grade_capture.v1").await;
    let obj = val.as_object().unwrap();
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = [
        "id",
        "schema_version",
        "ticket_id",
        "target_id",
        "grader_receipt_digest",
        "host_registration_id",
        "grader_principal",
        "grader_pid",
        "grader_uid",
        "grader_code_digest",
        "grader_workspace",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        keys, expected,
        "unexpected fields in independent_grade_capture.v1"
    );
    assert_eq!(
        obj["schema_version"].as_str(),
        Some("rsia.independent_grade_capture.v1")
    );
    for k in ["id", "ticket_id", "target_id", "host_registration_id"] {
        identifier(obj[k].as_str().unwrap()).unwrap();
    }
    for k in [
        "grader_receipt_digest",
        "grader_principal",
        "grader_code_digest",
    ] {
        assert!(is_sha256_hex(obj[k].as_str().unwrap()), "{k}");
    }
    assert!(obj["grader_pid"].as_u64().unwrap() > 0);
    assert!(obj["grader_uid"].as_u64().is_some());
    let ws = obj["grader_workspace"].as_str().unwrap();
    assert!(!ws.is_empty() && ws.len() <= 4096 && !ws.chars().any(char::is_control));

    // Healthy record passes cleanup and is preserved.
    let ok_status = run_tampered_preserved_cleanup("artifact", &id, &val).await;
    assert_eq!(ok_status.state, CleanupState::Complete, "{ok_status:?}");

    // Injecting any free-text field fails cleanup closed.
    let mut bad = val.clone();
    bad["free_text_note"] = json!("should never be preserved");
    let bad_status = run_tampered_preserved_cleanup("artifact", &id, &bad).await;
    assert_eq!(bad_status.state, CleanupState::Failed, "{bad_status:?}");
}

#[tokio::test]
async fn issued_formal_authority_v3_field_assertion_proves_zero_free_text_and_rejects_extra_fields()
{
    let (id, val) = load_real_fixture_record("artifact", "rsia.issued_formal_authority.v3").await;
    let obj = val.as_object().unwrap();
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = [
        "id",
        "schema_version",
        "report_id",
        "raw_report_digest",
        "ticket_digest",
        "candidate_id",
        "candidate_bundle_digest",
        "environment_digest",
        "compiler_binding",
        "billing_scope",
        "root_seal_digest",
        "episode_cost_digest",
        "host_registration_id",
        "principal_set_digest",
        "report_principal_action_id",
        "provider_captures",
        "grader_captures",
        "closure_roots",
        "closure",
        "watermark",
        "issued_by",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        keys, expected,
        "unexpected top-level fields in issued_formal_authority.v3"
    );
    assert_eq!(
        obj["schema_version"].as_str(),
        Some("rsia.issued_formal_authority.v3")
    );
    for k in [
        "id",
        "report_id",
        "candidate_id",
        "billing_scope",
        "host_registration_id",
        "report_principal_action_id",
        "issued_by",
    ] {
        identifier(obj[k].as_str().unwrap()).unwrap();
    }
    for k in [
        "raw_report_digest",
        "ticket_digest",
        "candidate_bundle_digest",
        "environment_digest",
        "root_seal_digest",
        "episode_cost_digest",
        "principal_set_digest",
    ] {
        assert!(is_sha256_hex(obj[k].as_str().unwrap()), "{k}");
    }
    let binding = obj["compiler_binding"].as_object().unwrap();
    let binding_keys: BTreeSet<&str> = binding.keys().map(String::as_str).collect();
    let expected_binding_keys: BTreeSet<&str> = [
        "schema_version",
        "namespace",
        "profile_registration_id",
        "profile_digest",
        "parent_digest",
        "baseline_digest",
        "parent_skill_digest",
        "parent_strategy_digest",
        "search_parent_skill_digest",
        "search_parent_strategy_digest",
        "baseline_skill_digest",
        "baseline_strategy_digest",
        "environment_digest",
        "capabilities_digest",
        "purpose",
        "application_order",
        "watermark",
        "live_profile_pointer_digest",
        "closure",
        "binding_digest",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        binding_keys, expected_binding_keys,
        "unexpected compiler_binding fields"
    );
    assert_eq!(
        binding["schema_version"].as_str(),
        Some("rsia.formal_compiler_input_binding.v3")
    );
    for elem in binding["application_order"].as_array().unwrap() {
        identifier(elem.as_str().unwrap()).unwrap();
    }
    for arr_key in ["provider_captures", "grader_captures"] {
        for item in obj[arr_key].as_array().unwrap() {
            let m = item.as_object().unwrap();
            let mk: BTreeSet<&str> = m.keys().map(String::as_str).collect();
            assert_eq!(
                mk,
                BTreeSet::from(["kind", "id", "schema_version", "content_digest"])
            );
            identifier(m["kind"].as_str().unwrap()).unwrap();
            identifier(m["id"].as_str().unwrap()).unwrap();
            identifier(m["schema_version"].as_str().unwrap()).unwrap();
            assert!(is_sha256_hex(m["content_digest"].as_str().unwrap()));
        }
    }

    // Healthy record passes cleanup and is preserved.
    let ok_status = run_tampered_preserved_cleanup("artifact", &id, &val).await;
    assert_eq!(ok_status.state, CleanupState::Complete, "{ok_status:?}");

    // Extra free-text field or unknown future schema fails closed.
    let mut bad_extra = val.clone();
    bad_extra["prompt_leak"] = json!("free text");
    assert_eq!(
        run_tampered_preserved_cleanup("artifact", &id, &bad_extra)
            .await
            .state,
        CleanupState::Failed
    );
    let mut bad_version = val.clone();
    bad_version["schema_version"] = json!("rsia.issued_formal_authority.v99");
    assert_eq!(
        run_tampered_preserved_cleanup("artifact", &id, &bad_version)
            .await
            .state,
        CleanupState::Failed
    );

    // Every value-level check in `valid_issued_formal_authority_v3` must fail
    // closed even when the JSON still strictly deserializes to all expected keys.
    let mut value_tamper_cases: Vec<(&str, Value)> = Vec::new();
    {
        let mut v = val.clone();
        v["report_id"] = json!("other-report-id");
        value_tamper_cases.push(("report_id_mismatch", v));
    }
    {
        let mut v = val.clone();
        v["issued_by"] = json!("invalid actor with spaces");
        value_tamper_cases.push(("issued_by_not_identifier", v));
    }
    {
        let mut v = val.clone();
        v["raw_report_digest"] = json!("not-a-64-char-hex-digest");
        value_tamper_cases.push(("raw_report_digest_not_hex", v));
    }
    {
        let mut v = val.clone();
        v["compiler_binding"]["schema_version"] = json!("rsia.formal_compiler_input_binding.v99");
        value_tamper_cases.push(("compiler_binding_schema_version", v));
    }
    {
        let mut v = val.clone();
        v["compiler_binding"]["profile_digest"] = json!("ZZZZ");
        value_tamper_cases.push(("compiler_binding_profile_digest", v));
    }
    {
        let mut v = val.clone();
        v["compiler_binding"]["application_order"] = json!(["bad order!"]);
        value_tamper_cases.push(("compiler_binding_application_order", v));
    }
    {
        let mut v = val.clone();
        v["compiler_binding"]["live_profile_pointer_digest"] = json!("bad-hex");
        value_tamper_cases.push(("compiler_binding_live_profile_pointer_digest", v));
    }
    {
        let mut v = val.clone();
        v["compiler_binding"]["watermark"] = json!([-1, d("wm-neg")]);
        value_tamper_cases.push(("compiler_binding_negative_watermark", v));
    }
    {
        let mut v = val.clone();
        v["provider_captures"] = json!([{
            "kind": "artifact",
            "id": "cap-bad",
            "schema_version": "rsia.actual_formal_provider_capture.v1",
            "content_digest": "not-hex"
        }]);
        value_tamper_cases.push(("provider_captures_bad_digest", v));
    }
    {
        let mut v = val.clone();
        v["grader_captures"] = json!([{
            "kind": "artifact",
            "id": "grader-cap-bad",
            "schema_version": "rsia.independent_grade_capture.v1",
            "content_digest": "not-hex"
        }]);
        value_tamper_cases.push(("grader_captures_bad_digest", v));
    }
    {
        let mut v = val.clone();
        v["compiler_binding"]["closure"]["digest"] = json!("not-hex");
        value_tamper_cases.push(("compiler_binding_closure_bad_digest", v));
    }
    {
        let mut v = val.clone();
        v["closure_roots"] = json!([["bad kind!", "root-1"]]);
        value_tamper_cases.push(("closure_roots_bad_identifier", v));
    }
    {
        let mut v = val.clone();
        v["closure"]["digest"] = json!("not-hex");
        value_tamper_cases.push(("closure_bad_digest", v));
    }
    {
        let mut v = val.clone();
        v["watermark"] = json!([1, "not-hex"]);
        value_tamper_cases.push(("watermark_bad_digest", v));
    }
    for (label, tampered) in value_tamper_cases {
        let st = run_tampered_preserved_cleanup("artifact", &id, &tampered).await;
        assert_eq!(
            st.state,
            CleanupState::Failed,
            "tampered issued_formal_authority.v3 case {label} must fail closed: {st:?}"
        );
    }
}

#[tokio::test]
async fn formal_parent_selection_v1_field_assertion_proves_zero_free_text_and_rejects_extra_fields()
{
    let (id, val) =
        load_real_fixture_record("formal_parent", "rsia.formal_parent_selection.v1").await;
    let obj = val.as_object().unwrap();
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        BTreeSet::from(["id", "schema_version", "authority"]),
        "unexpected fields in formal_parent_selection.v1"
    );
    assert_eq!(
        obj["schema_version"].as_str(),
        Some("rsia.formal_parent_selection.v1")
    );
    identifier(obj["id"].as_str().unwrap()).unwrap();
    let auth = obj["authority"].as_object().unwrap();
    assert_eq!(auth.len(), 1);
    if let Some(empty) = auth.get("EmptyRoot") {
        let m = empty.as_object().unwrap();
        assert_eq!(
            m.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["id"])
        );
        identifier(m["id"].as_str().unwrap()).unwrap();
    } else if let Some(rel) = auth.get("ApprovedRelease") {
        let m = rel.as_object().unwrap();
        assert_eq!(
            m.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            BTreeSet::from(["release_id"])
        );
        identifier(m["release_id"].as_str().unwrap()).unwrap();
    } else {
        panic!("unexpected ParentAuthority variant: {auth:?}");
    }

    // Healthy record passes cleanup and is preserved.
    let ok_status = run_tampered_preserved_cleanup("formal_parent", &id, &val).await;
    assert_eq!(ok_status.state, CleanupState::Complete, "{ok_status:?}");

    // Injecting an extra free-text field fails cleanup closed.
    let mut bad = val;
    bad["comment"] = json!("free text comment");
    let bad_status = run_tampered_preserved_cleanup("formal_parent", &id, &bad).await;
    assert_eq!(bad_status.state, CleanupState::Failed, "{bad_status:?}");
}

// ---------------------------------------------------------------------------
// Test 9: Fixpoint late-receipt recheck (`queue_late_formal_ticket_outputs`):
//         a late unredacted execution output written AFTER `__ticket_receipt_scan`
//         already finished (`expanded=1`) while the job is still `Running` must
//         be discovered and redacted before the job completes.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn late_receipt_written_after_ticket_receipt_scan_expanded_is_cleaned_by_fixpoint_recheck() {
    let h = FormalHarness::new("late-recheck").await;
    let cand_id = d("cand-late-recheck");
    let cand = h
        .stage_candidate(&cand_id, "src-late-recheck", "late recheck skill")
        .await;
    let t_late = h.issue_ticket("late-recheck", &cand, false).await;
    IndependentEvaluationControl::invalidate(&h.evaluator, &h.store, &t_late, "env_drift", 100)
        .await
        .unwrap();

    // Seed several extra dependent artifacts on `src-late-recheck` so that
    // stepping with `limit=1` reaches `__ticket_receipt_scan.expanded = 1`
    // while the job still has pending nodes (`state == Running`).
    {
        let mut s = h.store.session().await.unwrap();
        for idx in 0..8 {
            let aid = format!("zzz-pad-late-recheck-{idx}");
            s.put(
                &h.host,
                "artifact",
                &aid,
                h.host.actor(),
                &json!({"id":aid,"schema_version":"rsia.optimization.stage_fact.v1","kind":"terminal_rejected","state":"failed","payload":"pad"}),
            )
            .await
            .unwrap();
            s.put_edge(&h.host, "artifact", &aid, "run", "src-late-recheck")
                .await
                .unwrap();
        }
        s.commit().await.unwrap();
    }

    let job = LifecycleStore::begin_revoke(
        &h.admin,
        &h.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "src-late-recheck".into(),
        },
        "late_recheck_test",
        200,
    )
    .await
    .unwrap();

    let mut now = 201;
    let mut scan_expanded_while_running = false;
    for _ in 0..400 {
        now += 1;
        let step = LifecycleStore::cleanup_step(&h.admin, &h.store, &job.job_id, 1, now)
            .await
            .unwrap();
        assert_ne!(step.state, CleanupState::Failed, "{step:?}");
        if step.state == CleanupState::Complete {
            break;
        }
        let mut conn = open_ro(&h.path).await;
        let expanded: Option<i64> = sqlx::query_scalar(
            "SELECT expanded FROM revoke_cleanup_frontier
             WHERE namespace='n' AND job_id=? AND node_kind='__ticket_receipt_scan' AND node_id=?",
        )
        .bind(&job.job_id)
        .bind(&t_late)
        .fetch_optional(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        if expanded == Some(1) {
            scan_expanded_while_running = true;
            break;
        }
    }
    assert!(
        scan_expanded_while_running,
        "expected __ticket_receipt_scan to reach expanded=1 while cleanup job is still running"
    );

    // Inject a late unredacted execution output envelope + execution receipt
    // envelope for `t_late` with ZERO edges and ZERO audit rows (modeling a
    // concurrent writer committing right after `__ticket_receipt_scan` ended).
    let out_sid = sid("evaluation_execution_output_v1", "out-post-scan-late");
    let rcpt_sid = sid("execution_receipt_v2", "rcpt-post-scan-late");
    let out_text = r#"{"answer":"ok","tag":"SENTINEL_POST_SCAN_LATE_OUTPUT"}"#;
    let out_digest = hash(out_text.as_bytes());
    let out_envelope = json!({
        "schema_version": "rsia.typed_artifact_envelope.v1",
        "id": out_sid,
        "record_kind": "evaluation_execution_output_v1",
        "payload": {
            "schema_version": "rsia.execution_output.v1",
            "id": "out-post-scan-late",
            "ticket_id": t_late,
            "target_id": "r0",
            "side": "candidate",
            "output_utf8": out_text,
            "output_digest": out_digest
        }
    });
    let rcpt_envelope = json!({
        "schema_version": "rsia.typed_artifact_envelope.v1",
        "id": rcpt_sid,
        "record_kind": "execution_receipt_v2",
        "payload": {
            "schema_version": "rsia.execution_receipt.v2",
            "receipt_id": "rcpt-post-scan-late",
            "ticket_id": t_late,
            "target_id": "r0",
            "side": "candidate",
            "request_digest": d("late-req"),
            "bundle_digest": cand.bundle_digest,
            "environment_digest": cand.environment_digest,
            "output_digest": out_digest,
            "output_artifact_id": "out-post-scan-late",
            "budget_call_id": "call-post-scan-late",
            "executor_actor": h.worker.actor(),
            "latency_micros": 77,
            "issued_at_unix_seconds": now
        }
    });
    {
        let mut s = h.store.session().await.unwrap();
        s.put(
            &h.worker,
            "artifact",
            &out_sid,
            h.worker.actor(),
            &out_envelope,
        )
        .await
        .unwrap();
        s.put(
            &h.worker,
            "artifact",
            &rcpt_sid,
            h.worker.actor(),
            &rcpt_envelope,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();
    }
    assert!(
        !find_needle_across_all_tables(&h.path, "SENTINEL_POST_SCAN_LATE_OUTPUT")
            .await
            .is_empty()
    );

    let done = drive_cleanup(&h.store, &h.admin, &job.job_id, 1, now + 5).await;
    assert_eq!(done.state, CleanupState::Complete, "{done:?}");
    assert_zero_sentinels(&h.path, &["SENTINEL_POST_SCAN_LATE_OUTPUT"]).await;
    {
        let mut conn = open_ro(&h.path).await;
        let body: String = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(&out_sid)
        .fetch_one(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["schema_version"], "rsia.redacted.v1");
    }
    h.store.close().await;
}

// ---------------------------------------------------------------------------
// Test 10: Pre-insert 256 KiB `rsia.budget_call_ref.v1` limit through the
//          engine broker: exact cap reserves, dispatches, and settles cleanly;
//          +1 byte refuses pre-dispatch with zero writes and zero dispatches.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn budget_call_ref_256k_limit_reserves_and_settles_at_exact_cap_and_refuses_over_cap_with_zero_writes_and_zero_dispatches()
 {
    use async_trait::async_trait;
    use evo_core::optimization::{
        ModelInputPart, ModelInputRole, ModelRequest, ModelRequestContext, ModelStage,
    };
    use evo_core::skill_edit::EvidenceRef;
    use evo_engine::broker::{
        BrokerConfig, ModelTransport, PersistentModelBroker, TransportCompletion,
    };
    use evo_engine::model::{
        ModelExecutionProvenance, ModelPort, ModelRejectionKind, ModelResponse, RejectedDispatch,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MAX_BUDGET_CALL_REF_BYTES: usize = 256 * 1024;

    #[derive(Clone)]
    struct CountingTransport {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ModelTransport for CountingTransport {
        fn provenance(&self) -> Option<ModelExecutionProvenance> {
            Some(ModelExecutionProvenance::Fixture)
        }

        async fn execute(
            &self,
            request: &ModelRequest,
            _dispatch_id: &str,
        ) -> evo_core::Result<TransportCompletion> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(TransportCompletion {
                response_id: format!("resp-{}", request.request_id),
                provider_request_id: format!("prov-{}", request.request_id),
                usage_record_id: format!("usage-{}", request.request_id),
                actual_model_digest: request.model_digest.clone(),
                output: "fixture output".into(),
                actual_cost_micros: 10,
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
            })
        }
    }

    fn sources_for_exact_bytes(
        namespace: &str,
        billing_scope: &str,
        call_id: &str,
        target_bytes: usize,
    ) -> Vec<String> {
        let digest =
            fingerprint(&("rsia.budget_call_ref.v1", namespace, billing_scope, call_id)).unwrap();
        let ref_id = format!("budget-ref-{}", &digest[..32]);
        let measure = |source_ids: &[String]| {
            serde_json::to_string(&json!({
                "id": ref_id,
                "schema_version": "rsia.budget_call_ref.v1",
                "namespace": namespace,
                "billing_scope": billing_scope,
                "call_id": call_id,
                "source_ids": source_ids,
            }))
            .unwrap()
            .len()
        };
        let mut ids = Vec::new();
        let mut current = measure(&ids);
        let mut idx = 0_usize;
        while target_bytes - current > 131 {
            let prefix = format!("s{idx:04}-");
            let item = format!("{prefix}{}", "a".repeat(100 - prefix.len()));
            current += item.len() + 2 + usize::from(!ids.is_empty());
            ids.push(item);
            idx += 1;
        }
        let comma = usize::from(!ids.is_empty());
        let last_len = target_bytes - current - comma - 2;
        assert!((8..=128).contains(&last_len), "last_len={last_len}");
        let prefix = format!("z{idx:04}-");
        let last = format!("{prefix}{}", "b".repeat(last_len - prefix.len()));
        ids.push(last);
        ids.sort();
        assert_eq!(measure(&ids), target_bytes);
        ids
    }

    async fn snapshot_counts(path: &Path) -> Vec<i64> {
        let mut conn = open_ro(path).await;
        let mut out = Vec::new();
        for query in [
            "SELECT COUNT(*) FROM root_budget_calls",
            "SELECT COUNT(*) FROM root_budget_events",
            "SELECT COUNT(*) FROM root_budget_dispatch_groups",
            "SELECT COUNT(*) FROM objects",
            "SELECT COUNT(*) FROM dependencies",
            "SELECT COUNT(*) FROM revoke_watermark",
        ] {
            out.push(
                sqlx::query_scalar::<_, i64>(query)
                    .fetch_one(&mut conn)
                    .await
                    .unwrap(),
            );
        }
        conn.close().await.unwrap();
        out
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("broker-ref-cap.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let ns = "ns-broker-cap";
    let scope = "scope-broker-cap";
    let admin = ctx(ns, "admin", Role::Admin);
    store
        .authorize_root_budget(
            &admin,
            &RootBudgetAuthorization {
                root_budget_id: "root-broker-cap".into(),
                billing_scope: scope.into(),
                allowed_namespaces: vec![ns.into()],
                currency: "USD".into(),
                pricing_version: "price-v1".into(),
                payment_subject: "payer-broker-cap".into(),
                authorization_receipt_digest: d("auth-broker-cap"),
                per_call_cap_micros: 50,
                total_limit_micros: 500,
                created_at: 1,
            },
        )
        .await
        .unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let broker = PersistentModelBroker::with_clock(
        store.clone(),
        CountingTransport {
            calls: calls.clone(),
        },
        BrokerConfig {
            billing_scope: scope.into(),
            actor: "trusted-broker".into(),
            currency: "USD".into(),
            pricing_version: "price-v1".into(),
            max_cost_micros: 20,
            lease_seconds: 60,
        },
        Arc::new(|| 20),
    )
    .unwrap();

    let build_req = |req_id: &str, target_bytes: usize| {
        let sources = sources_for_exact_bytes(ns, scope, req_id, target_bytes);
        let source_closure = sources
            .into_iter()
            .map(|id| EvidenceRef {
                digest: hash(id.as_bytes()),
                id,
            })
            .collect();
        ModelRequest::build(
            ModelRequestContext {
                request_id: req_id.into(),
                namespace: ns.into(),
                purpose: Purpose::Development,
                stage: ModelStage::ReflectFailure,
                episode_id: "ep-broker-cap".into(),
                step: 1,
                attempt: 1,
                parent_skill_digest: d("parent"),
                bundle_digest: d("bundle"),
                source_closure,
                model_digest: d("model"),
                tools_digest: d("tools"),
                rules_digest: d("rules"),
                sampling_digest: d("sampling"),
                revoke_watermark: 0,
                max_suggestions: 4,
            },
            vec![ModelInputPart {
                role: ModelInputRole::User,
                label: "task".into(),
                content: "analyze".into(),
            }],
        )
        .unwrap()
    };

    // 1) +1 byte over 256 KiB: refused pre-dispatch, 0 transport calls, 0 new rows.
    let before = snapshot_counts(&db_path).await;
    let over_req = build_req("req-over-256k-plus-1", MAX_BUDGET_CALL_REF_BYTES + 1);
    let over_resp = broker.dispatch(over_req).await.unwrap();
    match over_resp {
        ModelResponse::Rejected {
            kind,
            reason,
            dispatch,
            ..
        } => {
            assert_eq!(kind, ModelRejectionKind::InvalidRequest);
            assert_eq!(reason, "broker_pre_dispatch_v1.invalid_request");
            assert_eq!(dispatch, RejectedDispatch::NotDispatched);
        }
        other => panic!("expected pre-dispatch InvalidRequest refusal, got {other:?}"),
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        snapshot_counts(&db_path).await,
        before,
        "over-cap broker reservation refusal must write zero database rows"
    );

    // 2) Exact 256 KiB cap: reserves, dispatches once, and settles to Finalized.
    let exact_req = build_req("req-exact-256k", MAX_BUDGET_CALL_REF_BYTES);
    let exact_resp = broker.dispatch(exact_req).await.unwrap();
    assert!(
        matches!(exact_resp, ModelResponse::Completed { .. }),
        "exact 256 KiB budget_call_ref must dispatch and settle, got {exact_resp:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let settled = store
        .budget_call(&admin, scope, "req-exact-256k")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.state, BudgetCallState::Finalized);
    assert_eq!(settled.actual_cost_micros, Some(10));

    let ref_digest =
        fingerprint(&("rsia.budget_call_ref.v1", ns, scope, "req-exact-256k")).unwrap();
    let ref_id = format!("budget-ref-{}", &ref_digest[..32]);
    let mut conn = open_ro(&db_path).await;
    let body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
    )
    .bind(ns)
    .bind(&ref_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    assert_eq!(body.len(), MAX_BUDGET_CALL_REF_BYTES);

    store.close().await;
}
