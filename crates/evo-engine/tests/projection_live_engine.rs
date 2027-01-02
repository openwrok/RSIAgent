//! End-to-end live maintenance of `view_candidate_index` and
//! `view_report_index` across staging, formal evaluation reports, approval
//! manifest checks, release state transitions, and revocation cleanup
//! (plan2:AM-40, plan2:D-74, plan2:A1-16).
#![cfg(any(target_os = "macos", target_os = "linux"))]

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::{
    CompileParts, HostCapabilities, ImproverPatch, Profile, SkillPatch, SkillSnapshot,
    SystemSnapshot,
};
use evo_core::evaluation::{
    ControlCondition, ExperimentPlan, FixedOptimizerArm, FixedOptimizerSpec,
    FormalExperimentPlanV41, FormalStatisticalUnit, Money, OptimizationBudgetPlan,
    OptimizerComparisonContract, ProfileKind, RootStageBudgetPlanV1,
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
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::release_store::{
    CurrentReleaseCandidateRecord, CurrentStageBundleRequest, ReleaseStore, TypedSourceRef,
};
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, ExecutionReceiptRequest, ExecutionSide, FixedGraderMethod,
    FixedGraderSpec, FormalEvaluationV2, FrozenOracleEntry, GraderReceiptRequest,
    IndependentEvaluationControl, IssueTicketRequest, ProtectedHoldoutRecordV2, ProtectedInputRef,
    RegisteredEvaluationControlV3, StartExecutionRequest, TicketLifecycle, VerifiedReportVariant,
};
use evo_storage::Store;
use evo_storage::budget::{
    BudgetCallFence, BudgetCallReservation, BudgetStage, RootBudgetAuthorization,
    RootStagePlanBindRequest, UsageCharge,
};
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::projection::{
    backfill_projections, candidate_edit_manifest_digest, projections_complete,
};
use evo_storage::sqlx::{self, Connection, Row, SqliteConnection};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn ctx(namespace: &str, actor: &str, role: Role) -> Context {
    Context::new(namespace, actor, role).unwrap()
}

fn system(profile_id: &str) -> SystemSnapshot {
    SystemSnapshot {
        schema_version: "rsia.system_snapshot.v2".into(),
        profile_id: profile_id.into(),
        host_id: "reference-host".into(),
        host_version: "1.0.0".into(),
        model_id: "model-v1".into(),
        tools: vec!["tool-a".into()],
        mandatory_context_digest: d("mandatory"),
    }
}

fn bundle(profile_id: &str, content: &str) -> evo_core::contract::ResolvedBundleV3 {
    let profile = Profile {
        id: profile_id.into(),
        evolution_enabled: true,
        parent_digest: d("parent"),
        baseline_digest: d("baseline"),
    };
    let parent = SkillSnapshot {
        content: content.into(),
        applicability: "applies".into(),
        counterexample: "counter".into(),
        required_capabilities: vec![],
        dependencies: vec![],
    };
    trusted_compiler_inputs::bundle_content_current(
        CompileParts {
            profile: &profile,
            parent: &parent,
            baseline: &SkillSnapshot::empty(),
            parent_strategy: &Strategy::default(),
            baseline_strategy: &Strategy::default(),
            skill_patch: &SkillPatch::default(),
            improver_patch: &ImproverPatch::default(),
            caps: &HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            },
            revoked: &BTreeSet::new(),
        },
        "n",
        &system(profile_id).digest().unwrap(),
    )
    .unwrap()
}

fn authority(id: &str, body: &str) -> StoredTraceAuthority {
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

async fn setup_sources(store: &Store, namespace: &str) -> (Context, Vec<TypedSourceRef>) {
    let host = ctx(namespace, "host", Role::Host);
    trusted_compiler_inputs::install_bundle_current_sources(store, &bundle("p1", "setup"))
        .await
        .unwrap();
    let proposer = ctx(namespace, "proposer", Role::Worker);
    let first = authority("src-run-1", "first trusted execution");
    let second = authority("src-run-2", "second trusted execution");
    store_trace_authority(store, &host, &first).await.unwrap();
    store_trace_authority(store, &host, &second).await.unwrap();
    let mut session = store.session().await.unwrap();
    let watermark = session
        .bump_watermark(&host, &d("initial-watermark"))
        .await
        .unwrap();
    session.commit().await.unwrap();
    assert_eq!(watermark, 1);
    (
        proposer,
        vec![
            TypedSourceRef {
                kind: "run".into(),
                id: first.record.id,
                content_digest: first.trace.source_digest,
            },
            TypedSourceRef {
                kind: "run".into(),
                id: second.record.id,
                content_digest: second.trace.source_digest,
            },
        ],
    )
}

async fn raw(path: &Path) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

fn copy_fixture(stage: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("{stage}.sqlite3"));
    std::fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/provider_other_build")
            .join(format!("{stage}.sqlite3")),
        &path,
    )
    .unwrap();
    (dir, path)
}

#[tokio::test]
async fn stage_current_bundle_projects_pending_candidate_and_rollback_leaves_zero_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stage-live.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let (proposer, sources) = setup_sources(&store, "n").await;
    let env_digest = system("p1").digest().unwrap();
    let resolved = bundle("p1", "live projected rule");
    let expected_manifest = candidate_edit_manifest_digest(
        &resolved.schema_version,
        &resolved.parent_digest,
        &resolved.origins,
        &resolved.skill,
        &resolved.improver,
        None,
    )
    .unwrap();

    // Uncommitted stage transaction must leave zero projection rows.
    {
        let mut session = store.session().await.unwrap();
        ReleaseStore::stage_current_bundle_in_session(
            &proposer,
            &mut session,
            CurrentStageBundleRequest {
                candidate_id: "cand-uncommitted".into(),
                bundle: resolved.clone(),
                environment_digest: env_digest.clone(),
                proposer_actor: proposer.actor().into(),
                sources: sources.clone(),
                revoke_watermark: 1,
            },
        )
        .await
        .unwrap();
        drop(session);
    }
    let mut conn = raw(&path).await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM view_candidate_index")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(count, 0);

    // Committed stage projects immediately in the same transaction.
    let staged = ReleaseStore::stage_current_bundle(
        &proposer,
        &store,
        CurrentStageBundleRequest {
            candidate_id: "cand-live-1".into(),
            bundle: resolved.clone(),
            environment_digest: env_digest.clone(),
            proposer_actor: proposer.actor().into(),
            sources: sources.clone(),
            revoke_watermark: 1,
        },
    )
    .await
    .unwrap();

    let row = sqlx::query(
        "SELECT seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,
                report_id,report_digest,profile_id,proposer_actor,state,created_at_ms
         FROM view_candidate_index WHERE namespace='n'",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(row.get::<i64, _>("seq"), 1);
    assert_eq!(row.get::<String, _>("candidate_id"), staged.id);
    assert_eq!(row.get::<String, _>("parent_digest"), staged.parent_digest);
    assert_eq!(row.get::<String, _>("bundle_digest"), staged.bundle_digest);
    assert_eq!(
        row.get::<String, _>("edit_manifest_digest"),
        expected_manifest
    );
    assert_eq!(row.get::<Option<String>, _>("report_id"), None);
    assert_eq!(row.get::<Option<String>, _>("report_digest"), None);
    assert_eq!(row.get::<String, _>("profile_id"), "p1");
    assert_eq!(row.get::<String, _>("proposer_actor"), "proposer");
    assert_eq!(row.get::<String, _>("state"), "pending");
    assert!(row.get::<i64, _>("created_at_ms") > 0);

    // Conflicting re-stage is refused and writes nothing to view_candidate_index.
    let conflict = ReleaseStore::stage_current_bundle(
        &proposer,
        &store,
        CurrentStageBundleRequest {
            candidate_id: "cand-live-1".into(),
            bundle: bundle("p1", "different content"),
            environment_digest: env_digest,
            proposer_actor: proposer.actor().into(),
            sources,
            revoke_watermark: 1,
        },
    )
    .await;
    assert!(matches!(conflict, Err(Error::Conflict(_))));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM view_candidate_index")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(count, 1);

    // Backfill sees a complete projection and inserts zero rows.
    assert!(projections_complete(&store).await.unwrap());
    let report = backfill_projections(&store).await.unwrap();
    assert_eq!(report.candidates.projected, 0);
    assert_eq!(report.candidates.source, 1);
    store.close().await;
}

#[tokio::test]
async fn formal_reports_project_live_for_invalidate_and_recompute_matching_views() {
    // 1. Live projection on IndependentEvaluationControl::invalidate (no backfill needed).
    let meta: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/provider_other_build/meta.json")).unwrap();
    let ticket_id = meta["ticket_id"].as_str().unwrap();
    let (_dir, path) = copy_fixture("ticket");
    let store = Store::open(&path).await.unwrap();
    let grader = ctx("n", "grader", Role::Evaluator);
    let admin = ctx("n", "fixture-admin", Role::Admin);
    IndependentEvaluationControl::invalidate(
        &grader,
        &store,
        ticket_id,
        "environment_mismatch",
        evo_core::now().unwrap(),
    )
    .await
    .unwrap();
    let view = IndependentEvaluationControl::verified_report_view(&admin, &store, ticket_id)
        .await
        .unwrap();
    assert_eq!(view.variant, VerifiedReportVariant::Invalid);

    let mut conn = raw(&path).await;
    let row = sqlx::query(
        "SELECT seq,report_id,report_digest,record_kind,report_kind,verdict,state,created_at_ms
         FROM view_report_index WHERE namespace='n' AND report_id=?",
    )
    .bind(ticket_id)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(row.get::<i64, _>("seq"), 1);
    assert_eq!(row.get::<String, _>("report_digest"), view.report_digest);
    assert_eq!(row.get::<String, _>("record_kind"), "formal_evaluation_v2");
    assert_eq!(row.get::<String, _>("report_kind"), "formal");
    assert_eq!(row.get::<String, _>("verdict"), "invalid");
    assert_eq!(row.get::<String, _>("state"), "active");
    assert!(row.get::<i64, _>("created_at_ms") > 0);
    let bf = backfill_projections(&store).await.unwrap();
    assert_eq!(bf.reports.projected, 0);
    store.close().await;

    // 2. Live projection on IndependentEvaluationControl::recompute_judgment with external-host authority.
    let dir2 = tempfile::tempdir().unwrap();
    let path2 = dir2.path().join("recompute-live.sqlite3");
    Store::open(&path2).await.unwrap().close().await;
    trusted_compiler_inputs::restore_legacy_external_history(&path2, "F")
        .await
        .unwrap();
    let store2 = Store::open(&path2).await.unwrap();
    let initial = backfill_projections(&store2).await.unwrap();
    assert_eq!(initial.candidates.projected, 1);
    assert_eq!(initial.reports.projected, 1);

    let derived_id = IndependentEvaluationControl::recompute_judgment(
        &ctx("n", "grader", Role::Evaluator),
        &store2,
        "ticket-ag095",
    )
    .await
    .unwrap();
    let derived_view =
        IndependentEvaluationControl::verified_report_view(&admin, &store2, &derived_id)
            .await
            .unwrap();
    assert_eq!(derived_view.variant, VerifiedReportVariant::CompleteBatch);
    assert_eq!(
        derived_view.evidence_scope,
        EvaluationEvidenceScope::RegisteredExternalHost
    );

    // Immediately present before any second backfill, with authority-bound digest and candidate link updated.
    let mut conn2 = raw(&path2).await;
    let rep_row = sqlx::query(
        "SELECT seq,report_digest,verdict,state FROM view_report_index WHERE namespace='n' AND report_id=?",
    )
    .bind(&derived_id)
    .fetch_one(&mut conn2)
    .await
    .unwrap();
    assert_eq!(rep_row.get::<i64, _>("seq"), 2);
    assert_eq!(
        rep_row.get::<String, _>("report_digest"),
        derived_view.report_digest
    );
    assert_eq!(rep_row.get::<String, _>("state"), "active");

    let cand_row =
        sqlx::query("SELECT report_id,report_digest FROM view_candidate_index WHERE namespace='n'")
            .fetch_one(&mut conn2)
            .await
            .unwrap();
    assert_eq!(
        cand_row.get::<Option<String>, _>("report_id").as_deref(),
        Some(derived_id.as_str())
    );
    assert_eq!(
        cand_row
            .get::<Option<String>, _>("report_digest")
            .as_deref(),
        Some(derived_view.report_digest.as_str())
    );
    let bf2 = backfill_projections(&store2).await.unwrap();
    assert_eq!(bf2.reports.projected, 0);
    assert_eq!(bf2.candidates.projected, 0);
    store2.close().await;
}

#[tokio::test]
async fn approve_refuses_tampered_edit_manifest_and_revoke_flips_candidate_and_report_rows() {
    let meta: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/provider_other_build/meta.json")).unwrap();
    let ticket_id = meta["ticket_id"].as_str().unwrap();
    let (_dir, path) = copy_fixture("activated");
    let store = Store::open(&path).await.unwrap();
    let admin = ctx("n", "fixture-admin", Role::Admin);
    backfill_projections(&store).await.unwrap();

    let mut conn = raw(&path).await;
    let (candidate_id, original_manifest, original_state): (String, String, String) =
        sqlx::query_as(
            "SELECT candidate_id,edit_manifest_digest,state
             FROM view_candidate_index WHERE namespace='n'",
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(original_state, "approved");

    // Tamper the projected edit_manifest_digest -> approve_verified must refuse with Conflict and zero writes.
    sqlx::query("UPDATE view_candidate_index SET edit_manifest_digest=? WHERE namespace='n' AND candidate_id=?")
        .bind(d("tampered-manifest"))
        .bind(&candidate_id)
        .execute(&mut conn)
        .await
        .unwrap();
    let refused = ReleaseStore::approve_verified(&admin, &store, &candidate_id, ticket_id).await;
    assert!(
        matches!(&refused, Err(Error::Conflict(msg)) if msg.contains("manifest")),
        "expected manifest conflict, got {refused:?}"
    );

    // Restore valid edit_manifest_digest -> manifest verification now passes
    // (this other-build fixture proceeds past manifest check to its build-pinned host gate).
    sqlx::query("UPDATE view_candidate_index SET edit_manifest_digest=? WHERE namespace='n' AND candidate_id=?")
        .bind(&original_manifest)
        .bind(&candidate_id)
        .execute(&mut conn)
        .await
        .unwrap();
    let after_restore =
        ReleaseStore::approve_verified(&admin, &store, &candidate_id, ticket_id).await;
    assert!(
        !matches!(&after_restore, Err(Error::Conflict(msg)) if msg.contains("manifest")),
        "valid manifest must pass projection manifest check, got {after_restore:?}"
    );
    store.close().await;

    // Freshly staged candidate + live revocation cleanup -> Complete and candidate row flips to revoked.
    let dir_rev = tempfile::tempdir().unwrap();
    let path_rev = dir_rev.path().join("revoke-live.sqlite3");
    let store_rev = Store::open(&path_rev).await.unwrap();
    let (proposer, sources) = setup_sources(&store_rev, "n").await;
    let admin_rev = ctx("n", "admin", Role::Admin);
    let staged = ReleaseStore::stage_current_bundle(
        &proposer,
        &store_rev,
        CurrentStageBundleRequest {
            candidate_id: "cand-to-revoke".into(),
            bundle: bundle("p1", "rule before revoke"),
            environment_digest: system("p1").digest().unwrap(),
            proposer_actor: proposer.actor().into(),
            sources: sources.clone(),
            revoke_watermark: 1,
        },
    )
    .await
    .unwrap();
    let mut conn_rev = raw(&path_rev).await;
    let before_state: String = sqlx::query_scalar(
        "SELECT state FROM view_candidate_index WHERE namespace='n' AND candidate_id=?",
    )
    .bind(&staged.id)
    .fetch_one(&mut conn_rev)
    .await
    .unwrap();
    assert_eq!(before_state, "pending");

    let now = evo_core::now().unwrap();
    let started = LifecycleStore::begin_revoke(
        &admin_rev,
        &store_rev,
        TypedObjectRef {
            kind: "run".into(),
            id: sources[0].id.clone(),
        },
        "projection_revoke_test",
        now,
    )
    .await
    .unwrap();
    let mut done = false;
    for _ in 0..32 {
        let step = LifecycleStore::cleanup_step(&admin_rev, &store_rev, &started.job_id, 64, now)
            .await
            .unwrap();
        if step.state == CleanupState::Complete {
            done = true;
            break;
        }
        assert!(
            matches!(step.state, CleanupState::Pending | CleanupState::Running),
            "unexpected cleanup state: {step:?}"
        );
    }
    assert!(done, "revocation cleanup must reach Complete");

    let after_state: String = sqlx::query_scalar(
        "SELECT state FROM view_candidate_index WHERE namespace='n' AND candidate_id=?",
    )
    .bind(&staged.id)
    .fetch_one(&mut conn_rev)
    .await
    .unwrap();
    assert_eq!(after_state, "revoked");
    assert!(projections_complete(&store_rev).await.unwrap());
    let bf = backfill_projections(&store_rev).await.unwrap();
    assert_eq!(bf.candidates.projected, 0);
    store_rev.close().await;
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
        root_budget_scope_id: "billing-parity".into(),
        budget_limit: money("0.01"),
    }
}

struct ParityHarness {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
    host: Context,
    proposer: Context,
    evaluator: Context,
    worker: Context,
    watermark: u64,
    next_ordinal: u32,
}

impl ParityHarness {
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
                    root_budget_id: "root-parity".into(),
                    billing_scope: "billing-parity".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    payment_subject: "fixture-only".into(),
                    authorization_receipt_digest: d("parity-budget-receipt"),
                    per_call_cap_micros: 100,
                    total_limit_micros: 10_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();

        let mut budget =
            OptimizationBudgetPlan::unfunded("billing-parity", "fixture-only", "USD").unwrap();
        budget.root_total = money("0.01");
        budget.admin_authorization_receipt_digest = Some(d("parity-budget-receipt"));
        for stage in &mut budget.stages {
            stage.per_call_limit.pricing_version = "pricing-v1".into();
            stage.experiment_total.pricing_version = "pricing-v1".into();
        }
        budget.validate().unwrap();
        store
            .bind_root_stage_plan(
                &admin,
                &RootStagePlanBindRequest {
                    billing_scope: "billing-parity".into(),
                    expected_seq: 0,
                    plan: RootStageBudgetPlanV1::from_optimization_budget(budget),
                },
            )
            .await
            .unwrap();

        let mut session = store.session().await.unwrap();
        let watermark = session
            .bump_watermark(&host, &d("parity-initial-watermark"))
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
            next_ordinal: 1,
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
        let src = authority(source_run_id, &format!("trusted source for {candidate_id}"));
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
        v1.monetary_budget = money("0.01");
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
            OptimizationBudgetPlan::unfunded("billing-parity", "fixture-only", "USD").unwrap();
        budget.root_total = money("0.01");
        budget.admin_authorization_receipt_digest = Some(d("parity-budget-receipt"));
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
        let control =
            RegisteredEvaluationControlV3 {
                schema_version: RegisteredEvaluationControlV3::SCHEMA.into(),
                id: control_id.clone(),
                v1_plan_snapshot: v1.clone(),
                max_regression: evo_core::evaluation::FixedRegressionThreshold::new(
                    if sequential { 0.01 } else { 0.125 },
                )
                .unwrap(),
                formal_plan: formal,
                alpha_plan: alpha.clone(),
                optimizer_comparison: comparison,
                optimization_budget: budget,
                early_stop_plan: early.clone(),
                anchor_matrix: anchors.clone(),
                attempt_id: format!("attempt-{tag}"),
                fixed_sample_claim_id: "fixed-gain".into(),
                billing_scope: "billing-parity".into(),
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

    async fn execute_side(
        &mut self,
        ticket_id: &str,
        target_id: &str,
        side: ExecutionSide,
        answer: &str,
    ) -> String {
        Box::pin(self.execute_side_inner(ticket_id, target_id, side, answer)).await
    }

    async fn execute_side_inner(
        &mut self,
        ticket_id: &str,
        target_id: &str,
        side: ExecutionSide,
        answer: &str,
    ) -> String {
        let ordinal = self.next_ordinal;
        self.next_ordinal += 1;
        let view = IndependentEvaluationControl::broker_task(
            &self.worker,
            &self.store,
            ticket_id,
            target_id,
            side,
        )
        .await
        .unwrap();
        let call_id = format!("call-{ticket_id}-{target_id}-{side:?}-{ordinal}").to_lowercase();
        let lease = format!("lease-{ordinal}");
        let now = 10 + i64::from(ordinal) * 5;
        let ticket_storage_id = format!(
            "e05-{}",
            fingerprint(&("evaluation_ticket_v2", ticket_id)).unwrap()
        );
        {
            let mut session = self.store.session().await.unwrap();
            let stored = session
                .object_row(&self.worker, "artifact", &ticket_storage_id)
                .await
                .unwrap()
                .unwrap();
            let ticket_body: serde_json::Value = serde_json::from_str(&stored.body).unwrap();
            let witness = evo_storage::budget::StagePlanAttribution::E05Ticket(
                evo_storage::budget::E05TicketWitness {
                    ticket_kind: "evaluation_ticket_v2".into(),
                    ticket_id: ticket_id.into(),
                    ticket_storage_id,
                    ticket_digest: evo_core::canonical_fingerprint(&ticket_body).unwrap(),
                },
            );
            let res = session
                .reserve_budget_call_with_stage_plan_typed(
                    &self.worker,
                    &BudgetCallReservation {
                        billing_scope: "billing-parity".into(),
                        call_id: call_id.clone(),
                        dispatch_group_id: ticket_id.into(),
                        stage: BudgetStage::TaskExecution,
                        actual_input_digest: view.request_digest.clone(),
                        request_artifact: None,
                        max_cost_micros: 100,
                        lease_token: lease.clone(),
                        lease_until: now + 1_000,
                        now,
                    },
                    &[],
                    &witness,
                )
                .await
                .unwrap();
            assert!(res.is_ok(), "reservation failed: {res:?}");
            session.commit().await.unwrap();
        }
        let fence = BudgetCallFence {
            billing_scope: "billing-parity".into(),
            call_id: call_id.clone(),
            actual_input_digest: view.request_digest.clone(),
            lease_token: lease,
            lease_epoch: 1,
            now: now + 1,
        };
        let dispatched = IndependentEvaluationControl::start_execution(
            &self.worker,
            &self.store,
            StartExecutionRequest {
                ticket_id: ticket_id.into(),
                target_id: target_id.into(),
                side,
                fence: fence.clone(),
            },
        )
        .await
        .unwrap();
        let receipt_id =
            format!("receipt-{ticket_id}-{target_id}-{side:?}-{ordinal}").to_lowercase();
        let receipt = IndependentEvaluationControl::record_execution_receipt(
            &self.worker,
            &self.store,
            ExecutionReceiptRequest {
                receipt_id: receipt_id.clone(),
                ticket_id: ticket_id.into(),
                target_id: target_id.into(),
                side,
                request_digest: view.request_digest,
                output_artifact_id: format!("output-{ticket_id}-{target_id}-{side:?}-{ordinal}")
                    .to_lowercase(),
                output_utf8: json!({"answer": answer}).to_string(),
                budget_call_id: call_id.clone(),
                latency_micros: 100 + u64::from(ordinal),
                issued_at_unix_seconds: now + 2,
            },
        )
        .await
        .unwrap();
        let mut final_fence = fence;
        final_fence.now = now + 3;
        self.store
            .finalize_budget_call(
                &self.worker,
                &final_fence,
                &UsageCharge {
                    amount_micros: 10,
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    provider_request_id: format!("provider-{ordinal}"),
                    usage_record_id: format!("usage-{ordinal}"),
                    output_digest: Some(receipt.output_digest),
                },
            )
            .await
            .unwrap();
        self.store
            .close_budget_call_execution(
                &self.worker,
                "billing-parity",
                &call_id,
                dispatched.call.dispatch_id.as_deref().unwrap(),
                "fixture_complete",
                now + 4,
            )
            .await
            .unwrap();
        receipt_id
    }

    async fn start_and_reconcile_without_receipt(
        &mut self,
        ticket_id: &str,
        target_id: &str,
        side: ExecutionSide,
    ) -> (BudgetCallFence, String, String) {
        Box::pin(self.start_and_reconcile_without_receipt_inner(ticket_id, target_id, side)).await
    }

    async fn start_and_reconcile_without_receipt_inner(
        &mut self,
        ticket_id: &str,
        target_id: &str,
        side: ExecutionSide,
    ) -> (BudgetCallFence, String, String) {
        let ordinal = self.next_ordinal;
        self.next_ordinal += 1;
        let view = IndependentEvaluationControl::broker_task(
            &self.worker,
            &self.store,
            ticket_id,
            target_id,
            side,
        )
        .await
        .unwrap();
        let call_id = format!("pending-{ticket_id}-{target_id}-{side:?}-{ordinal}").to_lowercase();
        let lease = format!("pending-lease-{ordinal}");
        let now = 100 + i64::from(ordinal) * 5;
        let ticket_storage_id = format!(
            "e05-{}",
            fingerprint(&("evaluation_ticket_v2", ticket_id)).unwrap()
        );
        {
            let mut session = self.store.session().await.unwrap();
            let stored = session
                .object_row(&self.worker, "artifact", &ticket_storage_id)
                .await
                .unwrap()
                .unwrap();
            let ticket_body: serde_json::Value = serde_json::from_str(&stored.body).unwrap();
            let witness = evo_storage::budget::StagePlanAttribution::E05Ticket(
                evo_storage::budget::E05TicketWitness {
                    ticket_kind: "evaluation_ticket_v2".into(),
                    ticket_id: ticket_id.into(),
                    ticket_storage_id,
                    ticket_digest: evo_core::canonical_fingerprint(&ticket_body).unwrap(),
                },
            );
            let res = session
                .reserve_budget_call_with_stage_plan_typed(
                    &self.worker,
                    &BudgetCallReservation {
                        billing_scope: "billing-parity".into(),
                        call_id: call_id.clone(),
                        dispatch_group_id: ticket_id.into(),
                        stage: BudgetStage::TaskExecution,
                        actual_input_digest: view.request_digest.clone(),
                        request_artifact: None,
                        max_cost_micros: 100,
                        lease_token: lease.clone(),
                        lease_until: now + 1_000,
                        now,
                    },
                    &[],
                    &witness,
                )
                .await
                .unwrap();
            assert!(res.is_ok(), "reservation failed: {res:?}");
            session.commit().await.unwrap();
        }
        let fence = BudgetCallFence {
            billing_scope: "billing-parity".into(),
            call_id: call_id.clone(),
            actual_input_digest: view.request_digest,
            lease_token: lease,
            lease_epoch: 1,
            now: now + 1,
        };
        let dispatched = IndependentEvaluationControl::start_execution(
            &self.worker,
            &self.store,
            StartExecutionRequest {
                ticket_id: ticket_id.into(),
                target_id: target_id.into(),
                side,
                fence: fence.clone(),
            },
        )
        .await
        .unwrap();
        (fence, call_id, dispatched.call.dispatch_id.unwrap())
    }

    async fn reconcile_pending(&self, fence: &BudgetCallFence, call_id: &str, dispatch_id: &str) {
        let mut final_fence = fence.clone();
        final_fence.now = 1_150;
        self.store
            .finalize_budget_call(
                &self.worker,
                &final_fence,
                &UsageCharge {
                    amount_micros: 10,
                    currency: "USD".into(),
                    pricing_version: "pricing-v1".into(),
                    provider_request_id: format!("provider-pending-{call_id}"),
                    usage_record_id: format!("usage-pending-{call_id}"),
                    output_digest: Some(d("late-output")),
                },
            )
            .await
            .unwrap();
        self.store
            .close_budget_call_execution(
                &self.worker,
                "billing-parity",
                call_id,
                dispatch_id,
                "late_usage_reconciled",
                1_151,
            )
            .await
            .unwrap();
    }

    async fn grade_target(
        &mut self,
        ticket_id: &str,
        target_id: &str,
        candidate_answer: &str,
        baseline_answer: &str,
    ) {
        let cand_receipt = self
            .execute_side(
                ticket_id,
                target_id,
                ExecutionSide::Candidate,
                candidate_answer,
            )
            .await;
        let base_receipt = self
            .execute_side(
                ticket_id,
                target_id,
                ExecutionSide::Baseline,
                baseline_answer,
            )
            .await;
        let ordinal = self.next_ordinal;
        self.next_ordinal += 1;
        IndependentEvaluationControl::record_grader_receipt(
            &self.evaluator,
            &self.store,
            GraderReceiptRequest {
                receipt_id: format!("grade-{ticket_id}-{target_id}-{ordinal}"),
                ticket_id: ticket_id.into(),
                target_id: target_id.into(),
                candidate_execution_receipt_id: cand_receipt,
                baseline_execution_receipt_id: base_receipt,
                issued_at_unix_seconds: 500 + i64::from(ordinal),
            },
        )
        .await
        .unwrap();
    }

    async fn revoke_and_complete(&self, run_id: &str) {
        let now = evo_core::now().unwrap();
        let started = LifecycleStore::begin_revoke(
            &self.admin,
            &self.store,
            TypedObjectRef {
                kind: "run".into(),
                id: run_id.into(),
            },
            "parity_revoke",
            now,
        )
        .await
        .unwrap();
        let mut done = false;
        for _ in 0..64 {
            let step =
                LifecycleStore::cleanup_step(&self.admin, &self.store, &started.job_id, 64, now)
                    .await
                    .unwrap();
            if step.state == CleanupState::Complete {
                done = true;
                break;
            }
            assert!(
                matches!(step.state, CleanupState::Pending | CleanupState::Running),
                "unexpected cleanup state: {step:?}"
            );
        }
        assert!(done, "revocation cleanup must reach Complete");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateSemanticRow {
    namespace: String,
    candidate_id: String,
    parent_digest: String,
    bundle_digest: String,
    edit_manifest_digest: String,
    report_id: Option<String>,
    report_digest: Option<String>,
    profile_id: String,
    proposer_actor: String,
    state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReportSemanticRow {
    namespace: String,
    report_id: String,
    report_digest: String,
    record_kind: String,
    report_kind: String,
    verdict: String,
    grader_isolation: Option<String>,
    applicable_config_json: String,
    model_unverified: i64,
    state: String,
}

async fn snapshot_projections(
    path: &Path,
) -> (
    BTreeMap<(String, String), CandidateSemanticRow>,
    BTreeMap<(String, String), ReportSemanticRow>,
) {
    let mut conn = raw(path).await;
    let cand_rows = sqlx::query(
        "SELECT namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,
                report_id,report_digest,profile_id,proposer_actor,state,created_at_ms
         FROM view_candidate_index ORDER BY namespace,seq",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    let mut candidates = BTreeMap::new();
    for (idx, row) in cand_rows.into_iter().enumerate() {
        assert_eq!(row.get::<i64, _>("seq"), (idx + 1) as i64);
        assert!(row.get::<i64, _>("created_at_ms") > 0);
        let entry = CandidateSemanticRow {
            namespace: row.get("namespace"),
            candidate_id: row.get("candidate_id"),
            parent_digest: row.get("parent_digest"),
            bundle_digest: row.get("bundle_digest"),
            edit_manifest_digest: row.get("edit_manifest_digest"),
            report_id: row.get("report_id"),
            report_digest: row.get("report_digest"),
            profile_id: row.get("profile_id"),
            proposer_actor: row.get("proposer_actor"),
            state: row.get("state"),
        };
        candidates.insert((entry.namespace.clone(), entry.candidate_id.clone()), entry);
    }

    let rep_rows = sqlx::query(
        "SELECT namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,
                grader_isolation,applicable_config_json,model_unverified,state,created_at_ms
         FROM view_report_index ORDER BY namespace,seq",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap();
    let mut reports = BTreeMap::new();
    for (idx, row) in rep_rows.into_iter().enumerate() {
        assert_eq!(row.get::<i64, _>("seq"), (idx + 1) as i64);
        assert!(row.get::<i64, _>("created_at_ms") > 0);
        let entry = ReportSemanticRow {
            namespace: row.get("namespace"),
            report_id: row.get("report_id"),
            report_digest: row.get("report_digest"),
            record_kind: row.get("record_kind"),
            report_kind: row.get("report_kind"),
            verdict: row.get("verdict"),
            grader_isolation: row.get("grader_isolation"),
            applicable_config_json: row.get("applicable_config_json"),
            model_unverified: row.get("model_unverified"),
            state: row.get("state"),
        };
        reports.insert((entry.namespace.clone(), entry.report_id.clone()), entry);
    }
    (candidates, reports)
}

#[tokio::test]
async fn same_database_live_and_backfill_projections_match_row_for_row() {
    let mut h = ParityHarness::new("same-db-parity").await;

    // 1. CompleteBatch + same-second derived `recompute_judgment` (where derived_id `e05j-...`
    //    sorts lexicographically BEFORE `ticket-complete`).
    let cand_complete_id = d("cand-complete");
    let cand_complete = h
        .stage_candidate(&cand_complete_id, "src-complete", "complete batch rule")
        .await;
    let ticket_complete = h.issue_ticket("complete", &cand_complete, false).await;
    h.grade_target(&ticket_complete, "r0", "ok", "wrong").await;
    h.grade_target(&ticket_complete, "r1", "ok", "wrong").await;
    h.grade_target(&ticket_complete, "a0", "ok", "ok").await;
    let formal = IndependentEvaluationControl::finalize_complete(
        &h.evaluator,
        &h.store,
        &ticket_complete,
        1_000,
    )
    .await
    .unwrap();
    assert!(matches!(formal, FormalEvaluationV2::CompleteBatch { .. }));
    let complete_view =
        IndependentEvaluationControl::verified_report_view(&h.admin, &h.store, &ticket_complete)
            .await
            .unwrap();

    // Immediately verify live finalize_complete wrote both view_report_index and view_candidate_index.
    let (live_cands_mid, live_reps_mid) = snapshot_projections(&h.path).await;
    let mid_cand = &live_cands_mid[&("n".into(), cand_complete_id.clone())];
    assert_eq!(
        mid_cand.report_id.as_deref(),
        Some(ticket_complete.as_str())
    );
    assert_eq!(
        mid_cand.report_digest.as_deref(),
        Some(complete_view.report_digest.as_str())
    );
    assert_eq!(
        live_reps_mid[&("n".into(), ticket_complete.clone())].report_digest,
        complete_view.report_digest
    );

    // Derive a new judgment in the same second; its `e05j-...` id sorts before `ticket-complete`.
    let derived_id =
        IndependentEvaluationControl::recompute_judgment(&h.evaluator, &h.store, &ticket_complete)
            .await
            .unwrap();
    assert!(
        derived_id < ticket_complete,
        "expected derived_id < ticket_id to exercise same-second audit_seq tie-breaking"
    );
    let derived_view =
        IndependentEvaluationControl::verified_report_view(&h.admin, &h.store, &derived_id)
            .await
            .unwrap();

    // 2. Live EarlyStopped (`maybe_store_early_formal`) without any backfill.
    let cand_early_id = d("cand-early");
    let cand_early = h
        .stage_candidate(&cand_early_id, "src-early", "early stop rule")
        .await;
    let ticket_early = h.issue_ticket("early", &cand_early, true).await;
    h.grade_target(&ticket_early, "a0", "wrong", "ok").await;
    let early_status = IndependentEvaluationControl::status(&h.evaluator, &h.store, &ticket_early)
        .await
        .unwrap();
    assert_eq!(early_status.ticket.lifecycle, TicketLifecycle::EarlyStopped);
    let early_view =
        IndependentEvaluationControl::verified_report_view(&h.admin, &h.store, &ticket_early)
            .await
            .unwrap();
    assert_eq!(early_view.variant, VerifiedReportVariant::EarlyStopped);

    // 3. Live Invalid (`invalidate_in_session`).
    let cand_invalid_id = d("cand-invalid");
    let cand_invalid = h
        .stage_candidate(&cand_invalid_id, "src-invalid", "invalid report rule")
        .await;
    let ticket_invalid = h.issue_ticket("invalid", &cand_invalid, false).await;
    IndependentEvaluationControl::invalidate(
        &h.evaluator,
        &h.store,
        &ticket_invalid,
        "environment_mismatch",
        1_050,
    )
    .await
    .unwrap();

    // 4. Post-revocation reports on `cand-revoked`:
    //    - `ticket_post_rev_tomb`: `invalidate` after `begin_revoke` (before cleanup runs)
    //    - `ticket_post_rev_redacted`: `invalidate` after full `cleanup_step` (candidate redacted)
    //    - `ticket_post_rev_early`: bound `settle_after_stop` refuses revoked source with zero writes
    let cand_revoked_id = d("cand-revoked");
    let cand_revoked = h
        .stage_candidate(&cand_revoked_id, "src-revoked", "revoked candidate rule")
        .await;
    let ticket_post_rev_tomb = h.issue_ticket("post-rev-tomb", &cand_revoked, false).await;
    let ticket_post_rev_redacted = h
        .issue_ticket("post-rev-redacted", &cand_revoked, false)
        .await;
    let ticket_post_rev_early = h.issue_ticket("post-rev-early", &cand_revoked, true).await;
    // Execute a0's two sides first (closing their budget calls), then dispatch r0 without
    // receipt, then grade a0 -> critical anchor stop enters Draining (no report written yet).
    let a0_cand = h
        .execute_side(
            &ticket_post_rev_early,
            "a0",
            ExecutionSide::Candidate,
            "wrong",
        )
        .await;
    let a0_base = h
        .execute_side(&ticket_post_rev_early, "a0", ExecutionSide::Baseline, "ok")
        .await;
    let (pending_fence, pending_call_id, pending_dispatch_id) = h
        .start_and_reconcile_without_receipt(&ticket_post_rev_early, "r0", ExecutionSide::Candidate)
        .await;
    IndependentEvaluationControl::record_grader_receipt(
        &h.evaluator,
        &h.store,
        GraderReceiptRequest {
            receipt_id: "grade-post-rev-early-a0".into(),
            ticket_id: ticket_post_rev_early.clone(),
            target_id: "a0".into(),
            candidate_execution_receipt_id: a0_cand,
            baseline_execution_receipt_id: a0_base,
            issued_at_unix_seconds: 1_110,
        },
    )
    .await
    .unwrap();
    let draining_status =
        IndependentEvaluationControl::status(&h.evaluator, &h.store, &ticket_post_rev_early)
            .await
            .unwrap();
    assert_eq!(draining_status.ticket.lifecycle, TicketLifecycle::Draining);
    assert!(draining_status.formal.is_none());
    h.reconcile_pending(&pending_fence, &pending_call_id, &pending_dispatch_id)
        .await;

    // 4a. Tombstone `src-revoked` (before cleanup runs):
    //     - bound `settle_after_stop` refuses with `Forbidden` and writes no projection row
    //     - `invalidate` succeeds and immediately projects `state = 'revoked'`
    let now = evo_core::now().unwrap();
    let started_rev = LifecycleStore::begin_revoke(
        &h.admin,
        &h.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "src-revoked".into(),
        },
        "parity_revoke",
        now,
    )
    .await
    .unwrap();
    let refused_early = IndependentEvaluationControl::settle_after_stop(
        &h.evaluator,
        &h.store,
        &ticket_post_rev_early,
        1_200,
    )
    .await;
    assert!(
        matches!(refused_early, Err(Error::Forbidden)),
        "expected bound settle_after_stop after revoke to refuse, got {refused_early:?}"
    );
    IndependentEvaluationControl::invalidate(
        &h.evaluator,
        &h.store,
        &ticket_post_rev_tomb,
        "environment_mismatch",
        1_090,
    )
    .await
    .unwrap();
    let (_, mid_post_rev_reps) = snapshot_projections(&h.path).await;
    assert!(
        !mid_post_rev_reps.contains_key(&("n".into(), ticket_post_rev_early.clone())),
        "refused settle_after_stop must write zero projection rows"
    );
    assert_eq!(
        mid_post_rev_reps[&("n".into(), ticket_post_rev_tomb.clone())].state,
        "revoked"
    );

    // 4b. Finish cleanup (redacting `cand-revoked`) BEFORE `invalidate` runs on `ticket_post_rev_redacted`.
    let mut done = false;
    for _ in 0..64 {
        let step = LifecycleStore::cleanup_step(&h.admin, &h.store, &started_rev.job_id, 64, now)
            .await
            .unwrap();
        if step.state == CleanupState::Complete {
            done = true;
            break;
        }
        assert!(
            matches!(step.state, CleanupState::Pending | CleanupState::Running),
            "unexpected cleanup state: {step:?}"
        );
    }
    assert!(done, "revocation cleanup must reach Complete");

    IndependentEvaluationControl::invalidate(
        &h.evaluator,
        &h.store,
        &ticket_post_rev_redacted,
        "environment_mismatch",
        1_100,
    )
    .await
    .unwrap();

    // Snapshot BOTH live tables BEFORE any backfill.
    let (live_cands, live_reps) = snapshot_projections(&h.path).await;
    assert_eq!(live_cands.len(), 4);
    assert_eq!(live_reps.len(), 6);
    assert_eq!(
        live_cands[&("n".into(), cand_complete_id.clone())]
            .report_id
            .as_deref(),
        Some(derived_id.as_str())
    );
    assert_eq!(
        live_cands[&("n".into(), cand_complete_id)]
            .report_digest
            .as_deref(),
        Some(derived_view.report_digest.as_str())
    );
    assert_eq!(
        live_cands[&("n".into(), cand_revoked_id.clone())].state,
        "revoked"
    );
    assert_eq!(
        live_reps[&("n".into(), ticket_early.clone())].verdict,
        "early_stopped"
    );
    assert_eq!(
        live_reps[&("n".into(), ticket_early.clone())].report_digest,
        early_view.report_digest
    );
    assert_eq!(
        live_reps[&("n".into(), ticket_early.clone())].state,
        "active"
    );
    assert_eq!(
        live_reps[&("n".into(), ticket_post_rev_tomb.clone())].state,
        "revoked"
    );
    assert_eq!(
        live_reps[&("n".into(), ticket_post_rev_redacted.clone())].state,
        "revoked"
    );
    assert!(projections_complete(&h.store).await.unwrap());

    // Clear BOTH projection tables and run backfill on the EXACT same database.
    {
        let mut conn = raw(&h.path).await;
        sqlx::query("DELETE FROM view_candidate_index")
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query("DELETE FROM view_report_index")
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let bf = backfill_projections(&h.store).await.unwrap();
    assert_eq!(bf.candidates.source, 3);
    assert_eq!(bf.candidates.projected, 3);
    assert_eq!(bf.candidates.skipped_unparseable, 1);
    assert_eq!(bf.reports.source, 6);
    assert_eq!(bf.reports.projected, 6);
    assert_eq!(bf.reports.skipped_unparseable, 0);

    let (bf_cands, bf_reps) = snapshot_projections(&h.path).await;
    // Live keeps the revoked row for the redacted candidate; backfill skips redacted candidates.
    let mut live_unredacted_cands = live_cands.clone();
    live_unredacted_cands.remove(&("n".into(), cand_revoked_id));
    assert_eq!(
        live_unredacted_cands, bf_cands,
        "live and clear-and-backfill view_candidate_index must match row-for-row"
    );
    assert_eq!(
        live_reps, bf_reps,
        "live and clear-and-backfill view_report_index must match row-for-row across all 6 reports"
    );
    h.store.close().await;
}

#[tokio::test]
async fn revoking_derived_formal_judgment_marks_report_row_revoked_without_candidate_cascade() {
    let mut h = ParityHarness::new("derived-revoke-site").await;
    let cand_derived_id = d("cand-derived");
    let cand = h
        .stage_candidate(&cand_derived_id, "src-derived", "derived revoke rule")
        .await;
    let ticket_id = h.issue_ticket("derived", &cand, false).await;
    h.grade_target(&ticket_id, "r0", "ok", "wrong").await;
    h.grade_target(&ticket_id, "r1", "ok", "wrong").await;
    h.grade_target(&ticket_id, "a0", "ok", "ok").await;
    IndependentEvaluationControl::finalize_complete(&h.evaluator, &h.store, &ticket_id, 1_000)
        .await
        .unwrap();
    let derived_id =
        IndependentEvaluationControl::recompute_judgment(&h.evaluator, &h.store, &ticket_id)
            .await
            .unwrap();

    // Remove view_candidate_index so candidate revocation cannot cascade to `derived_id`
    // via `view_candidate_index.report_id`; only `redact_formal_judgment_derived` can flip it.
    {
        let mut conn = raw(&h.path).await;
        sqlx::query("DELETE FROM view_candidate_index")
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let (_, before_reps) = snapshot_projections(&h.path).await;
    assert_eq!(
        before_reps[&("n".into(), derived_id.clone())].state,
        "active"
    );
    assert_eq!(
        before_reps[&("n".into(), ticket_id.clone())].state,
        "active"
    );

    h.revoke_and_complete("src-derived").await;

    // Confirm the derived report object actually passed through `redact_formal_judgment_derived`.
    let derived_sid = format!(
        "e05-{}",
        fingerprint(&("formal_evaluation_v2", &derived_id)).unwrap()
    );
    let mut conn = raw(&h.path).await;
    let body: String = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
    )
    .bind(&derived_sid)
    .fetch_one(&mut conn)
    .await
    .unwrap();
    let redacted: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(redacted["schema_version"], "rsia.redacted.v1");
    assert_eq!(redacted["metadata"]["report_id"], derived_id);

    let (_, after_reps) = snapshot_projections(&h.path).await;
    assert_eq!(
        after_reps[&("n".into(), derived_id.clone())].state,
        "revoked"
    );
    assert_eq!(after_reps[&("n".into(), ticket_id)].state, "revoked");
    h.store.close().await;
}

#[cfg(unix)]
fn run_formal_local_host_authority_probe(database: &Path) -> std::process::Output {
    use evo_core::contract::{
        HostCapabilities, SYSTEM_SNAPSHOT_SCHEMA_V3, SystemSnapshotV3, TOOL_SOURCE_SCHEMA,
        ToolSourceV1,
    };
    use evo_engine::formal_authority::{
        HOST_SCHEMA_V3, LoadedRegisteredFormalHost, PRINCIPALS_SCHEMA, RegisteredFormalHostV3,
        RegisteredPrincipal, RegisteredPrincipalSet, ServingPrincipal,
    };
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::{Duration, Instant};

    const SERVING_KEY: &str = "RSIA_PROJ_LIVE_SERVING_KEY";
    const SERVING_SECRET: &str = "proj-live-serving-secret-32-bytes!";

    let ws_guard = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    std::fs::set_permissions(ws_guard.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let ws = std::fs::canonicalize(ws_guard.path()).unwrap();
    let sock_guard = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o750))
        .tempdir()
        .unwrap();
    std::fs::set_permissions(sock_guard.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    let sock_dir = std::fs::canonicalize(sock_guard.path()).unwrap();
    let socket = sock_dir.join("p.sock");

    let uid = std::fs::metadata(&ws).unwrap().uid();
    let bin_digest = hash(&std::fs::read(env!("CARGO_BIN_EXE_formal_local_host")).unwrap());
    let mut other_uids = (26_201_u32..).filter(|u| *u != uid);
    let (host_uid, grader_uid, admin_uid) = (
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
    );
    let mut principals = RegisteredPrincipalSet {
        id: String::new(),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: "n".into(),
        host_registration_id: String::new(),
        version: 1,
        host: RegisteredPrincipal {
            uid: host_uid,
            actor: "proj-host".into(),
            principal: hash(b"proj-host-provider-secret"),
            credential_digest: hash(b"proj-host-socket-secret-32-bytes!"),
        },
        grader: RegisteredPrincipal {
            uid: grader_uid,
            actor: "proj-grader".into(),
            principal: hash(b"proj-grader-principal"),
            credential_digest: hash(b"proj-grader-socket-secret-32byte!"),
        },
        administrator: RegisteredPrincipal {
            uid: admin_uid,
            actor: "proj-admin".into(),
            principal: hash(b"proj-admin-principal"),
            credential_digest: hash(b"proj-admin-socket-secret-32bytes!"),
        },
        worker: RegisteredPrincipal {
            uid,
            actor: "proj-worker".into(),
            principal: hash(b"proj-worker-principal"),
            credential_digest: hash(b"proj-worker-socket-secret-32byte!"),
        },
    };
    let cred_binding = principals.credential_binding_digest_v2().unwrap();
    let mut v3 = RegisteredFormalHostV3 {
        id: String::new(),
        schema_version: HOST_SCHEMA_V3.into(),
        namespace: "n".into(),
        host_id: "formal-local-host".into(),
        host_version: "3.0.0".into(),
        code_digest: hash(b"proj-host-bin"),
        grader_code_digest: hash(b"proj-grader-bin"),
        host_uid,
        grader_uid,
        administrator_uid: admin_uid,
        host_workspace: "/tmp/proj-distinct-host-ws".into(),
        grader_workspace: "/tmp/proj-distinct-grader-ws".into(),
        grader_credential_environment_key: "RSIA_PROJ_UNUSED_GRADER_KEY".into(),
        host_principal: principals.host.principal.clone(),
        grader_principal: principals.grader.principal.clone(),
        administrator_principal: principals.administrator.principal.clone(),
        worker_principal: principals.worker.principal.clone(),
        credential_binding_digest: cred_binding,
        isolated_workspace_digest: hash(b"proj-host-ws"),
        grader_workspace_digest: hash(b"proj-grader-ws"),
        snapshot: SystemSnapshotV3 {
            schema_version: SYSTEM_SNAPSHOT_SCHEMA_V3.into(),
            profile_id: "proj-profile".into(),
            host_id: "formal-local-host".into(),
            host_version: "3.0.0".into(),
            model_id: "proj-model".into(),
            tools: vec![],
            mandatory_context_digest: hash(b"proj-mandatory"),
            tool_source: ToolSourceV1 {
                schema_version: TOOL_SOURCE_SCHEMA.into(),
                domain: "registered_chat_wire_v1_adapter".into(),
                producer_id: "evo-engine.RegisteredExternalTransport".into(),
                producer_version: "rsia.chat_wire_v1.native_tool_contract.v1".into(),
                definitions: vec![],
            },
        },
        capabilities: HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        host_surface_digest: hash(b"proj-surface"),
        adapter_digest: hash(b"proj-adapter"),
        authorized_by: "proj-admin".into(),
        serving_principal: ServingPrincipal {
            uid,
            actor: "proj-serving".into(),
            code_digest: bin_digest,
            workspace: ws.to_string_lossy().into_owned(),
            principal: hash(SERVING_SECRET.as_bytes()),
            credential_environment_key: SERVING_KEY.into(),
        },
    };
    v3.id = v3.recompute_id().unwrap();
    principals.host_registration_id = v3.id.clone();
    principals.id = format!("formal-principals-{}", v3.id);
    principals.validate_serving_host(&v3).unwrap();
    let loaded = LoadedRegisteredFormalHost::from(v3);

    let payload = serde_json::to_vec(&json!({
        "operation": "authority",
        "database": database.to_str().unwrap(),
        "host": loaded,
        "principals": principals,
        "socket": socket.to_str().unwrap(),
        "connections": 1,
    }))
    .unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let done_c = done.clone();
    let sock_c = socket.clone();
    let connector = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done_c.load(Ordering::SeqCst) && Instant::now() < deadline {
            if let Ok(stream) = UnixStream::connect(&sock_c) {
                drop(stream);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
        .current_dir(&ws)
        .env_clear()
        .env(SERVING_KEY, SERVING_SECRET)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&payload).unwrap();
    let output = child.wait_with_output().unwrap();
    done.store(true, Ordering::SeqCst);
    connector.join().unwrap();
    output
}

#[cfg(unix)]
fn assert_formal_authority_probe_succeeds(database: &Path) {
    let output = run_formal_local_host_authority_probe(database);
    assert!(
        output.status.success(),
        "formal_local_host authority probe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        summary["schema_version"],
        "rsia.finite_principal_authority_run.v1"
    );
}

/// Staging a candidate (via the `stage_current_bundle` path used by
/// `FormalOperatorCommand::StageCurrent`) and writing formal reports via the
/// exact report writers invoked behind `formal_local_host` authority
/// (`record_grader_receipt` early-stop + `finalize_complete` complete-batch)
/// keep `projections_complete` true so the shipped `formal_local_host`
/// `authority` binary passes its startup projection gate without ever running
/// `backfill_projections` (plan2:AM-40, plan2:AM-43, plan2:D-74).
#[cfg(unix)]
#[tokio::test]
async fn formal_local_host_writes_keep_projections_complete_without_backfill() {
    use std::os::unix::fs::PermissionsExt;

    let mut h = ParityHarness::new("formal-host-live").await;
    std::fs::set_permissions(
        h.path.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();

    // 1. Stage candidate (the exact writer behind `FormalOperatorCommand::StageCurrent`).
    let cand_id = d("cand-formal-host");
    let cand = h
        .stage_candidate(&cand_id, "src-formal-host", "formal host live rule")
        .await;
    assert!(
        projections_complete(&h.store).await.unwrap(),
        "projections_complete must be true immediately after staging without backfill"
    );

    // 2. Issue two tickets: one sequential early-stop and one complete-batch; run executions.
    let ticket_early = h.issue_ticket("fh-early", &cand, true).await;
    let early_a0_cand = h
        .execute_side(&ticket_early, "a0", ExecutionSide::Candidate, "wrong")
        .await;
    let early_a0_base = h
        .execute_side(&ticket_early, "a0", ExecutionSide::Baseline, "ok")
        .await;

    let ticket_complete = h.issue_ticket("fh-complete", &cand, false).await;
    let r0_cand = h
        .execute_side(&ticket_complete, "r0", ExecutionSide::Candidate, "ok")
        .await;
    let r0_base = h
        .execute_side(&ticket_complete, "r0", ExecutionSide::Baseline, "wrong")
        .await;
    let r1_cand = h
        .execute_side(&ticket_complete, "r1", ExecutionSide::Candidate, "ok")
        .await;
    let r1_base = h
        .execute_side(&ticket_complete, "r1", ExecutionSide::Baseline, "wrong")
        .await;
    let a0_cand = h
        .execute_side(&ticket_complete, "a0", ExecutionSide::Candidate, "ok")
        .await;
    let a0_base = h
        .execute_side(&ticket_complete, "a0", ExecutionSide::Baseline, "ok")
        .await;

    // Release the DB and confirm shipped `formal_local_host` `authority` accepts it without backfill.
    h.store.close().await;
    assert_formal_authority_probe_succeeds(&h.path);

    // 3. Early-stop grading writer (`maybe_store_early_formal` behind `CommitGrade`) keeps projections complete.
    {
        let store = Store::open(&h.path).await.unwrap();
        IndependentEvaluationControl::record_grader_receipt(
            &h.evaluator,
            &store,
            GraderReceiptRequest {
                receipt_id: "fh-grade-early-a0".into(),
                ticket_id: ticket_early.clone(),
                target_id: "a0".into(),
                candidate_execution_receipt_id: early_a0_cand,
                baseline_execution_receipt_id: early_a0_base,
                issued_at_unix_seconds: 600,
            },
        )
        .await
        .unwrap();
        assert!(
            projections_complete(&store).await.unwrap(),
            "projections_complete must remain true after early-stop grade without backfill"
        );
        store.close().await;
    }
    assert_formal_authority_probe_succeeds(&h.path);

    // 4. Complete-batch grading x3 + `finalize_complete` (behind `FormalOperatorCommand::Finalize`).
    {
        let store = Store::open(&h.path).await.unwrap();
        for (rid, target, cand_rec, base_rec, ts) in [
            ("fh-grade-r0", "r0", r0_cand, r0_base, 610),
            ("fh-grade-r1", "r1", r1_cand, r1_base, 620),
            ("fh-grade-a0", "a0", a0_cand, a0_base, 630),
        ] {
            IndependentEvaluationControl::record_grader_receipt(
                &h.evaluator,
                &store,
                GraderReceiptRequest {
                    receipt_id: rid.into(),
                    ticket_id: ticket_complete.clone(),
                    target_id: target.into(),
                    candidate_execution_receipt_id: cand_rec,
                    baseline_execution_receipt_id: base_rec,
                    issued_at_unix_seconds: ts,
                },
            )
            .await
            .unwrap();
        }
        IndependentEvaluationControl::finalize_complete(
            &h.evaluator,
            &store,
            &ticket_complete,
            640,
        )
        .await
        .unwrap();
        store.close().await;
    }
    assert_formal_authority_probe_succeeds(&h.path);

    // 5. Reopen WITHOUT calling `backfill_projections` -> `projections_complete` is true and rows match.
    let store = Store::open(&h.path).await.unwrap();
    assert!(
        projections_complete(&store).await.unwrap(),
        "projections_complete must remain true after formal finalize without backfill"
    );
    let complete_view =
        IndependentEvaluationControl::verified_report_view(&h.admin, &store, &ticket_complete)
            .await
            .unwrap();
    let early_view =
        IndependentEvaluationControl::verified_report_view(&h.admin, &store, &ticket_early)
            .await
            .unwrap();

    let (cands, reps) = snapshot_projections(&h.path).await;
    assert_eq!(cands.len(), 1);
    assert_eq!(reps.len(), 2);
    let cand_row = &cands[&("n".into(), cand_id)];
    assert_eq!(
        cand_row.report_id.as_deref(),
        Some(ticket_complete.as_str())
    );
    assert_eq!(
        cand_row.report_digest.as_deref(),
        Some(complete_view.report_digest.as_str())
    );
    assert_eq!(
        reps[&("n".into(), ticket_early)].report_digest,
        early_view.report_digest
    );
    assert_eq!(
        reps[&("n".into(), ticket_complete.clone())].report_digest,
        complete_view.report_digest
    );

    // Calling backfill afterwards confirms 0 missing rows needed to be inserted.
    let bf = backfill_projections(&store).await.unwrap();
    assert_eq!(bf.candidates.projected, 0);
    assert_eq!(bf.candidates.source, 1);
    assert_eq!(bf.reports.projected, 0);
    assert_eq!(bf.reports.source, 2);
    store.close().await;

    // 6. Negative check: removing a projected report row makes `formal_local_host` `authority`
    // refuse with `conflict` (`projection_backfill_required`).
    {
        let mut conn = raw(&h.path).await;
        sqlx::query("DELETE FROM view_report_index WHERE report_id = ?")
            .bind(&ticket_complete)
            .execute(&mut conn)
            .await
            .unwrap();
    }
    let refused = run_formal_local_host_authority_probe(&h.path);
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&refused.stderr).unwrap(),
        json!({"status": "refused", "reason": "conflict"})
    );
}

impl ParityHarness {
    async fn attach_holdout_source(&self, tag: &str, holdout_source_run_id: &str) {
        let src = authority(
            holdout_source_run_id,
            &format!("holdout source for holdout-{tag}"),
        );
        store_trace_authority(&self.store, &self.host, &src)
            .await
            .unwrap();
        let holdout_sid = format!(
            "e05-{}",
            fingerprint(&("protected_holdout_v41", format!("holdout-{tag}"))).unwrap()
        );
        let mut session = self.store.session().await.unwrap();
        session
            .put_edge(
                &self.admin,
                "artifact",
                &holdout_sid,
                "run",
                holdout_source_run_id,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    async fn record_active_release(
        &self,
        release_id: &str,
        candidate: &CurrentReleaseCandidateRecord,
        report_id: &str,
    ) {
        let report_sid = format!(
            "e05-{}",
            fingerprint(&("formal_evaluation_v2", report_id)).unwrap()
        );
        let mut session = self.store.session().await.unwrap();
        session
            .put(
                &self.admin,
                "release",
                release_id,
                self.admin.actor(),
                &json!({
                    "schema_version": "rsia.persistent_release.v1",
                    "id": release_id,
                    "candidate_id": candidate.id,
                    "bundle_digest": candidate.bundle_digest,
                    "environment_digest": candidate.environment_digest,
                    "profile_id": candidate.profile_id,
                    "parent_digest": candidate.parent_digest,
                    "report_id": report_id,
                    "state": "active",
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(
                &self.admin,
                "release",
                release_id,
                "artifact",
                &candidate.id,
            )
            .await
            .unwrap();
        session
            .put_edge(&self.admin, "release", release_id, "artifact", &report_sid)
            .await
            .unwrap();
        session
            .sync_candidate_projection_state(&self.admin, &candidate.id)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
}

/// Differential live-vs-backfill matrix across 2 revocation scopes (candidate source
/// vs holdout-only source) x 2 release states (without vs with active release), where
/// every candidate also has an EarlyStopped or Invalid report in addition to its
/// CompleteBatch report. After cleanup reaches Complete, clearing both projection
/// tables and running backfill must produce identical `(state, report_id, report_digest)`
/// for every still-parseable source row (plan2:AM-40, plan2:A1-16).
#[tokio::test]
async fn differential_live_vs_backfill_across_revocation_and_release_matrix() {
    #[derive(Clone, Copy)]
    enum RevokeKind {
        CandidateSource,
        HoldoutOnly,
    }
    #[derive(Clone, Copy)]
    enum ExtraKind {
        EarlyStopped,
        Invalid,
    }

    let cases = [
        (
            "cand-no-rel",
            RevokeKind::CandidateSource,
            false,
            ExtraKind::EarlyStopped,
        ),
        (
            "cand-with-rel",
            RevokeKind::CandidateSource,
            true,
            ExtraKind::Invalid,
        ),
        (
            "holdout-no-rel",
            RevokeKind::HoldoutOnly,
            false,
            ExtraKind::EarlyStopped,
        ),
        (
            "holdout-with-rel",
            RevokeKind::HoldoutOnly,
            true,
            ExtraKind::Invalid,
        ),
    ];

    for (label, revoke_kind, has_active_release, extra_kind) in cases {
        let mut h = ParityHarness::new(&format!("diff-{label}")).await;
        let cand_id = d(&format!("cand-{label}"));
        let cand_src = format!("src-cand-{label}");
        let holdout_src = format!("src-holdout-{label}");
        let cand = h
            .stage_candidate(&cand_id, &cand_src, &format!("rule for {label}"))
            .await;

        let comp_tag = format!("comp-{label}");
        let ticket_comp = h.issue_ticket(&comp_tag, &cand, false).await;
        h.grade_target(&ticket_comp, "r0", "ok", "wrong").await;
        h.grade_target(&ticket_comp, "r1", "ok", "wrong").await;
        h.grade_target(&ticket_comp, "a0", "ok", "ok").await;
        IndependentEvaluationControl::finalize_complete(
            &h.evaluator,
            &h.store,
            &ticket_comp,
            1_000,
        )
        .await
        .unwrap();
        h.attach_holdout_source(&comp_tag, &holdout_src).await;

        let extra_tag = format!("extra-{label}");
        let ticket_extra = match extra_kind {
            ExtraKind::EarlyStopped => {
                let tid = h.issue_ticket(&extra_tag, &cand, true).await;
                h.grade_target(&tid, "a0", "wrong", "ok").await;
                let st = IndependentEvaluationControl::status(&h.evaluator, &h.store, &tid)
                    .await
                    .unwrap();
                assert_eq!(st.ticket.lifecycle, TicketLifecycle::EarlyStopped);
                tid
            }
            ExtraKind::Invalid => {
                let tid = h.issue_ticket(&extra_tag, &cand, false).await;
                IndependentEvaluationControl::invalidate(
                    &h.evaluator,
                    &h.store,
                    &tid,
                    "environment_mismatch",
                    1_050,
                )
                .await
                .unwrap();
                tid
            }
        };

        if has_active_release {
            h.record_active_release(&format!("rel-{label}"), &cand, &ticket_comp)
                .await;
        }

        let target_run = match revoke_kind {
            RevokeKind::CandidateSource => cand_src.as_str(),
            RevokeKind::HoldoutOnly => holdout_src.as_str(),
        };
        h.revoke_and_complete(target_run).await;

        let (live_cands, live_reps) = snapshot_projections(&h.path).await;
        let expected_cand_state = match (revoke_kind, has_active_release) {
            (RevokeKind::CandidateSource, _) => "revoked",
            (RevokeKind::HoldoutOnly, true) => "approved",
            (RevokeKind::HoldoutOnly, false) => "pending",
        };
        let expected_extra_state = match revoke_kind {
            RevokeKind::CandidateSource => "revoked",
            RevokeKind::HoldoutOnly => "active",
        };
        let live_cand = &live_cands[&("n".into(), cand_id.clone())];
        assert_eq!(
            live_cand.state, expected_cand_state,
            "case {label}: unexpected live candidate state"
        );
        assert_eq!(
            live_cand.report_id.as_deref(),
            Some(ticket_comp.as_str()),
            "case {label}: candidate report_id must remain CompleteBatch report"
        );
        assert_eq!(
            live_reps[&("n".into(), ticket_comp.clone())].state,
            "revoked",
            "case {label}: CompleteBatch report must be revoked"
        );
        assert_eq!(
            live_reps[&("n".into(), ticket_extra.clone())].state,
            expected_extra_state,
            "case {label}: unexpected extra report state"
        );

        // Clear BOTH projection tables and backfill on the exact same database.
        {
            let mut conn = raw(&h.path).await;
            sqlx::query("DELETE FROM view_candidate_index")
                .execute(&mut conn)
                .await
                .unwrap();
            sqlx::query("DELETE FROM view_report_index")
                .execute(&mut conn)
                .await
                .unwrap();
        }
        backfill_projections(&h.store).await.unwrap();
        let (bf_cands, bf_reps) = snapshot_projections(&h.path).await;

        // For every row whose source object is still parseable (present in backfill),
        // `(state, report_id, report_digest)` must equal the live row before clearing.
        for (key, bf_row) in &bf_cands {
            let live_row = &live_cands[key];
            assert_eq!(
                (
                    live_row.state.as_str(),
                    live_row.report_id.as_deref(),
                    live_row.report_digest.as_deref()
                ),
                (
                    bf_row.state.as_str(),
                    bf_row.report_id.as_deref(),
                    bf_row.report_digest.as_deref()
                ),
                "case {label}: live vs backfill candidate mismatch for {key:?}"
            );
        }
        match revoke_kind {
            RevokeKind::CandidateSource => {
                assert!(
                    bf_cands.is_empty(),
                    "case {label}: redacted candidate is unparseable for backfill"
                );
            }
            RevokeKind::HoldoutOnly => {
                assert_eq!(
                    bf_cands.len(),
                    1,
                    "case {label}: unredacted candidate must be backfilled"
                );
            }
        }
        assert_eq!(
            bf_reps.len(),
            2,
            "case {label}: both reports stay parseable"
        );
        for (key, bf_row) in &bf_reps {
            let live_row = &live_reps[key];
            assert_eq!(
                (live_row.state.as_str(), live_row.report_digest.as_str()),
                (bf_row.state.as_str(), bf_row.report_digest.as_str()),
                "case {label}: live vs backfill report mismatch for {key:?}"
            );
        }
        h.store.close().await;
    }
}

/// An already-revoked report projection row overwritten during engine re-derivation
/// or re-judging must remain `revoked` (plan2:AM-40, plan2:D-74).
#[tokio::test]
async fn revoked_report_row_remains_revoked_across_engine_rewrite_and_recompute() {
    let mut h = ParityHarness::new("t2-engine-rewrite").await;
    let cand_id = d("cand-t2-engine");
    let cand = h
        .stage_candidate(&cand_id, "src-t2-engine", "t2 rewrite rule")
        .await;
    let ticket_id = h.issue_ticket("t2-engine", &cand, false).await;
    h.grade_target(&ticket_id, "r0", "ok", "wrong").await;
    h.grade_target(&ticket_id, "r1", "ok", "wrong").await;
    h.grade_target(&ticket_id, "a0", "ok", "ok").await;
    IndependentEvaluationControl::finalize_complete(&h.evaluator, &h.store, &ticket_id, 1_000)
        .await
        .unwrap();

    // Compute the exact derived report id first on an identical call by inspecting what
    // recompute produces, or pre-seed a `revoked` row for an invalidation overwrite.
    let ticket_inv = h.issue_ticket("t2-inv", &cand, false).await;
    {
        let mut session = h.store.session().await.unwrap();
        session
            .project_report_recorded(
                &h.admin,
                &evo_storage::projection::ReportProjectionInput {
                    report_id: &ticket_inv,
                    report_digest: &d("prior-digest"),
                    record_kind: "formal_evaluation_v2",
                    report_kind: evo_storage::projection::ReportKind::Formal,
                    verdict: "early_stopped",
                    grader_isolation: None,
                    applicable_config_json: "null",
                    model_unverified: false,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    {
        let mut conn = raw(&h.path).await;
        sqlx::query(
            "UPDATE view_report_index SET state='revoked'
             WHERE namespace='n' AND report_id=?",
        )
        .bind(&ticket_inv)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    // Engine overwrite via `invalidate` (with no tombstone on sources) must keep `revoked`.
    IndependentEvaluationControl::invalidate(
        &h.evaluator,
        &h.store,
        &ticket_inv,
        "environment_mismatch",
        1_100,
    )
    .await
    .unwrap();
    let inv_view =
        IndependentEvaluationControl::verified_report_view(&h.admin, &h.store, &ticket_inv)
            .await
            .unwrap();
    let (_, reps_after_inv) = snapshot_projections(&h.path).await;
    let inv_row = &reps_after_inv[&("n".into(), ticket_inv.clone())];
    assert_eq!(inv_row.state, "revoked");
    assert_eq!(inv_row.verdict, "invalid");
    assert_eq!(inv_row.report_digest, inv_view.report_digest);

    // Also verify `recompute_judgment` rewriting a pre-existing `revoked` derived row
    // keeps `state = 'revoked'`. First run recompute to obtain the deterministic derived id,
    // reset only the derived artifact object while leaving its projection row marked `revoked`,
    // then run `recompute_judgment` again.
    let derived_id =
        IndependentEvaluationControl::recompute_judgment(&h.evaluator, &h.store, &ticket_id)
            .await
            .unwrap();
    let derived_sid = format!(
        "e05-{}",
        fingerprint(&("formal_evaluation_v2", &derived_id)).unwrap()
    );
    {
        let mut conn = raw(&h.path).await;
        sqlx::query(
            "UPDATE view_report_index SET state='revoked', report_digest=?
             WHERE namespace='n' AND report_id=?",
        )
        .bind(d("stale-derived-digest"))
        .bind(&derived_id)
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query("DELETE FROM objects WHERE namespace='n' AND kind='artifact' AND id=?")
            .bind(&derived_sid)
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query(
            "DELETE FROM dependencies WHERE namespace='n' AND src_kind='artifact' AND src_id=?",
        )
        .bind(&derived_sid)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    let derived_id_2 =
        IndependentEvaluationControl::recompute_judgment(&h.evaluator, &h.store, &ticket_id)
            .await
            .unwrap();
    assert_eq!(derived_id_2, derived_id);
    let derived_view =
        IndependentEvaluationControl::verified_report_view(&h.admin, &h.store, &derived_id)
            .await
            .unwrap();
    let (_, reps_after_recompute) = snapshot_projections(&h.path).await;
    let derived_row = &reps_after_recompute[&("n".into(), derived_id)];
    assert_eq!(derived_row.state, "revoked");
    assert_eq!(derived_row.report_digest, derived_view.report_digest);
    h.store.close().await;
}

/// Cleaning a current `rsia.formal_evaluation.v3` formal report directly (with neither
/// its ticket nor its candidate in the revocation closure) must mark its
/// `view_report_index` row `revoked` via the `rsia.formal_evaluation.v3` branch of
/// `report_id_from_envelope` (plan2:AM-40, plan2:D-74).
#[tokio::test]
async fn revoking_current_v3_formal_report_marks_report_row_revoked() {
    let mut h = ParityHarness::new("t5-v3-report-revoke").await;
    let cand_id = d("cand-t5-v3");
    let cand = h
        .stage_candidate(&cand_id, "src-t5-cand", "t5 v3 rule")
        .await;
    let ticket_id = h.issue_ticket("t5-v3", &cand, false).await;
    h.grade_target(&ticket_id, "r0", "ok", "wrong").await;
    h.grade_target(&ticket_id, "r1", "ok", "wrong").await;
    h.grade_target(&ticket_id, "a0", "ok", "ok").await;
    IndependentEvaluationControl::finalize_complete(&h.evaluator, &h.store, &ticket_id, 1_000)
        .await
        .unwrap();

    // Confirm the stored report is truly `rsia.formal_evaluation.v3`.
    let report_sid = format!(
        "e05-{}",
        fingerprint(&("formal_evaluation_v2", &ticket_id)).unwrap()
    );
    let report_body: String = {
        let mut conn = raw(&h.path).await;
        sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(&report_sid)
        .fetch_one(&mut conn)
        .await
        .unwrap()
    };
    let report_json: serde_json::Value = serde_json::from_str(&report_body).unwrap();
    assert_eq!(
        report_json["payload"]["schema_version"],
        "rsia.formal_evaluation.v3"
    );

    // Attach a dedicated run ONLY to the `rsia.formal_evaluation.v3` report artifact so
    // neither the evaluation ticket nor the candidate enters the revocation closure.
    let report_only_run = authority("run-v3-report-only", "direct v3 report source");
    store_trace_authority(&h.store, &h.host, &report_only_run)
        .await
        .unwrap();
    {
        let mut session = h.store.session().await.unwrap();
        session
            .put_edge(
                &h.admin,
                "artifact",
                &report_sid,
                "run",
                "run-v3-report-only",
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let (cands_before, reps_before) = snapshot_projections(&h.path).await;
    assert_eq!(
        cands_before[&("n".into(), cand_id.clone())].state,
        "pending"
    );
    assert_eq!(
        reps_before[&("n".into(), ticket_id.clone())].state,
        "active"
    );

    h.revoke_and_complete("run-v3-report-only").await;

    // Report artifact is preserved (still `rsia.formal_evaluation.v3`) and its row is `revoked`,
    // while the candidate row (outside the closure) stays `pending`.
    let report_body_after: String = {
        let mut conn = raw(&h.path).await;
        sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='n' AND kind='artifact' AND id=?",
        )
        .bind(&report_sid)
        .fetch_one(&mut conn)
        .await
        .unwrap()
    };
    assert_eq!(report_body_after, report_body);
    let (cands_after, reps_after) = snapshot_projections(&h.path).await;
    assert_eq!(reps_after[&("n".into(), ticket_id)].state, "revoked");
    assert_eq!(cands_after[&("n".into(), cand_id)].state, "pending");
    h.store.close().await;
}

/// Recomputing judgment attaches the exact derived `report_id` and `report_digest`
/// to the candidate named by the ticket's `candidate_dependency_binding`, leaving
/// unrelated candidate rows untouched (plan2:AM-40, plan2:D-74).
#[tokio::test]
async fn recompute_judgment_attaches_derived_report_to_bound_candidate() {
    let mut h = ParityHarness::new("t6-recompute-bound").await;
    let bound_cand_id = d("cand-t6-bound");
    let other_cand_id = d("cand-t6-other");
    let bound_cand = h
        .stage_candidate(&bound_cand_id, "src-t6-bound", "t6 bound rule")
        .await;
    let _other_cand = h
        .stage_candidate(&other_cand_id, "src-t6-other", "t6 unrelated rule")
        .await;

    let ticket_id = h.issue_ticket("t6-bound", &bound_cand, false).await;
    let issued = IndependentEvaluationControl::status(&h.evaluator, &h.store, &ticket_id)
        .await
        .unwrap();
    let binding = issued
        .ticket
        .candidate_dependency_binding
        .as_ref()
        .expect("ticket must carry candidate_dependency_binding");
    assert_eq!(binding.candidate_id, bound_cand_id);

    h.grade_target(&ticket_id, "r0", "ok", "wrong").await;
    h.grade_target(&ticket_id, "r1", "ok", "wrong").await;
    h.grade_target(&ticket_id, "a0", "ok", "ok").await;
    IndependentEvaluationControl::finalize_complete(&h.evaluator, &h.store, &ticket_id, 1_000)
        .await
        .unwrap();
    let orig_view =
        IndependentEvaluationControl::verified_report_view(&h.admin, &h.store, &ticket_id)
            .await
            .unwrap();

    let (cands_before, _) = snapshot_projections(&h.path).await;
    assert_eq!(
        cands_before[&("n".into(), bound_cand_id.clone())]
            .report_id
            .as_deref(),
        Some(ticket_id.as_str())
    );
    assert_eq!(
        cands_before[&("n".into(), bound_cand_id.clone())]
            .report_digest
            .as_deref(),
        Some(orig_view.report_digest.as_str())
    );
    assert_eq!(
        cands_before[&("n".into(), other_cand_id.clone())].report_id,
        None
    );

    let derived_id =
        IndependentEvaluationControl::recompute_judgment(&h.evaluator, &h.store, &ticket_id)
            .await
            .unwrap();
    assert_ne!(derived_id, ticket_id);
    let derived_view =
        IndependentEvaluationControl::verified_report_view(&h.admin, &h.store, &derived_id)
            .await
            .unwrap();

    let (cands_after, reps_after) = snapshot_projections(&h.path).await;
    assert_eq!(
        cands_after[&("n".into(), bound_cand_id.clone())]
            .report_id
            .as_deref(),
        Some(derived_id.as_str())
    );
    assert_eq!(
        cands_after[&("n".into(), bound_cand_id)]
            .report_digest
            .as_deref(),
        Some(derived_view.report_digest.as_str())
    );
    assert_eq!(
        cands_after[&("n".into(), other_cand_id)].report_id,
        None,
        "unrelated candidate row must remain untouched"
    );
    assert_eq!(
        reps_after[&("n".into(), derived_id)].report_digest,
        derived_view.report_digest
    );
    h.store.close().await;
}
