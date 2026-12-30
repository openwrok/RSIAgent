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
use evo_core::evidence::{ExecutionAttestation, Purpose, TaskOrigin};
use evo_core::optimization::{OptimizationTrace, TraceOutcome};
use evo_core::{Context, Error, Role, Strategy, hash};
use evo_engine::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
use evo_engine::release_store::{CurrentStageBundleRequest, ReleaseStore, TypedSourceRef};
use evo_engine::streaming_evaluator::{
    EvaluationEvidenceScope, IndependentEvaluationControl, VerifiedReportVariant,
};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::projection::{
    backfill_projections, candidate_edit_manifest_digest, projections_complete,
};
use evo_storage::sqlx::{self, Connection, Row, SqliteConnection};
use std::collections::BTreeSet;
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
