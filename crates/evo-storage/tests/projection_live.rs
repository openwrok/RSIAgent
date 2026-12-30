//! Live transactional maintenance of `view_candidate_index` and
//! `view_report_index` on staging, report recording, release transitions,
//! rollback, and revocation cleanup (plan2:AM-40, plan2:D-74, plan2:A1-16).
use evo_core::contract::{OriginLayer, SkillSnapshot, ValueOrigin};
use evo_core::evaluation::Verdict;
use evo_core::{Context, Error, Role, Strategy, hash};
use evo_storage::Store;
use evo_storage::lifecycle::{CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::projection::{
    CandidateProjectionInput, FormalOutcome, ReportKind, ReportProjectionInput,
    backfill_projections, candidate_edit_manifest_digest, formal_verdict, projections_complete,
};
use evo_storage::sqlx::{self, Connection, Row, SqliteConnection};
use serde_json::json;
use std::path::{Path, PathBuf};

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    store: Store,
    admin: Context,
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("projection-live.sqlite3");
    let store = Store::open(&path).await.unwrap();
    let admin = Context::new("ns-a", "admin", Role::Admin).unwrap();
    Fixture {
        _dir: dir,
        path,
        store,
        admin,
    }
}

fn hex(label: &str) -> String {
    hash(label.as_bytes())
}

async fn raw(path: &Path) -> SqliteConnection {
    SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap()
}

async fn candidate_rows(
    path: &Path,
) -> Vec<(String, i64, String, String, Option<String>, Option<String>)> {
    let mut conn = raw(path).await;
    sqlx::query(
        "SELECT namespace,seq,candidate_id,state,report_id,report_digest
         FROM view_candidate_index ORDER BY namespace,seq",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap()
    .into_iter()
    .map(|row| {
        (
            row.get("namespace"),
            row.get("seq"),
            row.get("candidate_id"),
            row.get("state"),
            row.get("report_id"),
            row.get("report_digest"),
        )
    })
    .collect()
}

async fn report_rows(
    path: &Path,
) -> Vec<(String, i64, String, String, String, String, String, i64)> {
    let mut conn = raw(path).await;
    sqlx::query(
        "SELECT namespace,seq,report_id,report_digest,report_kind,verdict,state,created_at_ms
         FROM view_report_index ORDER BY namespace,seq",
    )
    .fetch_all(&mut conn)
    .await
    .unwrap()
    .into_iter()
    .map(|row| {
        (
            row.get("namespace"),
            row.get("seq"),
            row.get("report_id"),
            row.get("report_digest"),
            row.get("report_kind"),
            row.get("verdict"),
            row.get("state"),
            row.get("created_at_ms"),
        )
    })
    .collect()
}

#[tokio::test]
async fn candidate_projection_stage_manifest_check_transitions_and_rollback() {
    let f = fixture().await;
    let parent_digest = hex("parent-1");
    let bundle_digest = hex("bundle-1");
    let edit_manifest = candidate_edit_manifest_digest(
        "rsia.resolved_bundle.v3",
        &parent_digest,
        &[ValueOrigin {
            field: "skill.content".into(),
            layer: OriginLayer::Explicit,
            source_digest: hex("src"),
            op: "set".into(),
            value_digest: hex("val"),
        }],
        &SkillSnapshot::empty(),
        &Strategy::default(),
        None,
    )
    .unwrap();

    // Uncommitted session rolls back projection writes cleanly.
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_candidate_staged(
                &f.admin,
                &CandidateProjectionInput {
                    candidate_id: "cand-rolled-back",
                    parent_digest: &parent_digest,
                    bundle_digest: &bundle_digest,
                    edit_manifest_digest: &edit_manifest,
                    profile_id: "default",
                    proposer_actor: "worker",
                },
            )
            .await
            .unwrap();
        drop(session);
    }
    assert!(candidate_rows(&f.path).await.is_empty());

    // Committed stage creates seq=1 pending row; repeated stage is idempotent.
    {
        let mut session = f.store.session().await.unwrap();
        let input = CandidateProjectionInput {
            candidate_id: "cand-1",
            parent_digest: &parent_digest,
            bundle_digest: &bundle_digest,
            edit_manifest_digest: &edit_manifest,
            profile_id: "default",
            proposer_actor: "worker",
        };
        session
            .project_candidate_staged(&f.admin, &input)
            .await
            .unwrap();
        session
            .project_candidate_staged(&f.admin, &input)
            .await
            .unwrap();
        session
            .verify_candidate_projection_manifest(
                &f.admin,
                "cand-1",
                &parent_digest,
                &bundle_digest,
                &edit_manifest,
            )
            .await
            .unwrap();
        let bad = session
            .verify_candidate_projection_manifest(
                &f.admin,
                "cand-1",
                &parent_digest,
                &bundle_digest,
                &hex("tampered-manifest"),
            )
            .await;
        assert!(matches!(bad, Err(Error::Conflict(_))));
        // Non-existent candidate row is a no-op so legacy un-backfilled fixtures stay readable.
        session
            .verify_candidate_projection_manifest(
                &f.admin,
                "cand-absent",
                &parent_digest,
                &bundle_digest,
                &edit_manifest,
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(
        candidate_rows(&f.path).await,
        vec![(
            "ns-a".into(),
            1,
            "cand-1".into(),
            "pending".into(),
            None,
            None
        )]
    );

    // Attach formal report id & digest.
    let rep_digest = hex("report-digest-1");
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_candidate_report(&f.admin, "cand-1", "rep-1", &rep_digest)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(
        candidate_rows(&f.path).await,
        vec![(
            "ns-a".into(),
            1,
            "cand-1".into(),
            "pending".into(),
            Some("rep-1".into()),
            Some(rep_digest.clone()),
        )]
    );

    // Release state transitions: approved -> active -> superseded -> rolled_back (reactivated via r2).
    let put_release = |id: &'static str, state: &'static str| {
        let store = f.store.clone();
        let admin = f.admin.clone();
        async move {
            let mut session = store.session().await.unwrap();
            session
                .put(
                    &admin,
                    "release",
                    id,
                    admin.actor(),
                    &json!({
                        "schema_version": "rsia.persistent_release.v1",
                        "id": id,
                        "candidate_id": "cand-1",
                        "state": state,
                    }),
                )
                .await
                .unwrap();
            session
                .sync_candidate_projection_state(&admin, "cand-1")
                .await
                .unwrap();
            session.commit().await.unwrap();
        }
    };

    put_release("rel-1", "approved").await;
    assert_eq!(candidate_rows(&f.path).await[0].3, "approved");

    put_release("rel-1", "canary").await;
    assert_eq!(candidate_rows(&f.path).await[0].3, "approved");

    put_release("rel-1", "active").await;
    assert_eq!(candidate_rows(&f.path).await[0].3, "approved");

    put_release("rel-1", "superseded").await;
    assert_eq!(candidate_rows(&f.path).await[0].3, "superseded");

    // Second release approved keeps candidate approved even while rel-1 is superseded.
    put_release("rel-2", "approved").await;
    assert_eq!(candidate_rows(&f.path).await[0].3, "approved");

    put_release("rel-2", "rolled_back").await;
    assert_eq!(candidate_rows(&f.path).await[0].3, "superseded");

    // Rollback reactivating rel-1 moves state back to approved.
    put_release("rel-1", "active").await;
    assert_eq!(candidate_rows(&f.path).await[0].3, "approved");

    // Uncommitted release state change rolls back both objects and projection state.
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &f.admin,
                "release",
                "rel-1",
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.persistent_release.v1",
                    "id": "rel-1",
                    "candidate_id": "cand-1",
                    "state": "superseded",
                }),
            )
            .await
            .unwrap();
        session
            .sync_candidate_projection_state(&f.admin, "cand-1")
            .await
            .unwrap();
        drop(session);
    }
    assert_eq!(candidate_rows(&f.path).await[0].3, "approved");
}

#[tokio::test]
async fn report_projection_handles_insert_rederive_validation_and_rollback() {
    let f = fixture().await;
    let d1 = hex("rep-v1");
    let d2 = hex("rep-v2");

    // Invalid inputs refused with zero writes.
    {
        let mut session = f.store.session().await.unwrap();
        let bad_digest = session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: "r1",
                    report_digest: "not-hex",
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
                    verdict: formal_verdict(FormalOutcome::Invalid),
                    grader_isolation: None,
                    applicable_config_json: "null",
                    model_unverified: false,
                },
            )
            .await;
        assert!(matches!(bad_digest, Err(Error::Invalid(_))));
        let bad_isolation = session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: "r1",
                    report_digest: &d1,
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
                    verdict: "invalid",
                    grader_isolation: Some("same_uid"),
                    applicable_config_json: "null",
                    model_unverified: false,
                },
            )
            .await;
        assert!(matches!(bad_isolation, Err(Error::Invalid(_))));
        let bad_json = session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: "r1",
                    report_digest: &d1,
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
                    verdict: "invalid",
                    grader_isolation: None,
                    applicable_config_json: "{broken",
                    model_unverified: false,
                },
            )
            .await;
        assert!(matches!(bad_json, Err(Error::Invalid(_))));
        session.commit().await.unwrap();
    }
    assert!(report_rows(&f.path).await.is_empty());

    // Uncommitted insert rolls back.
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: "r-rb",
                    report_digest: &d1,
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
                    verdict: formal_verdict(FormalOutcome::EarlyStopped),
                    grader_isolation: None,
                    applicable_config_json: "null",
                    model_unverified: false,
                },
            )
            .await
            .unwrap();
        drop(session);
    }
    assert!(report_rows(&f.path).await.is_empty());

    // Committed insert creates seq=1 active row; re-derivation updates digest/verdict without shifting seq/created_at_ms.
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: "r1",
                    report_digest: &d1,
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
                    verdict: formal_verdict(FormalOutcome::EarlyStopped),
                    grader_isolation: None,
                    applicable_config_json: "null",
                    model_unverified: false,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let first = report_rows(&f.path).await;
    assert_eq!(first.len(), 1);
    assert_eq!(
        (
            first[0].1,
            first[0].2.as_str(),
            first[0].3.as_str(),
            first[0].5.as_str(),
            first[0].6.as_str()
        ),
        (1, "r1", d1.as_str(), "early_stopped", "active")
    );
    let original_ts = first[0].7;

    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: "r1",
                    report_digest: &d2,
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
                    verdict: formal_verdict(FormalOutcome::CompleteBatch(Verdict::Improved)),
                    grader_isolation: Some("distinct_uid"),
                    applicable_config_json: r#"{"mode":"formal"}"#,
                    model_unverified: false,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let updated = report_rows(&f.path).await;
    assert_eq!(updated.len(), 1);
    assert_eq!(
        (
            updated[0].1,
            updated[0].3.as_str(),
            updated[0].5.as_str(),
            updated[0].6.as_str(),
            updated[0].7
        ),
        (1, d2.as_str(), "improved", "active", original_ts)
    );
}

#[tokio::test]
async fn revocation_cleanup_marks_candidate_and_report_projections_revoked_atomically() {
    let f = fixture().await;
    let rep_id = "ticket-rev-1";
    let rep_storage_id = format!(
        "e05-{}",
        evo_core::fingerprint(&("formal_evaluation_v2", rep_id)).unwrap()
    );
    let cand_id = "cand-rev-1";
    let parent_digest = hex("p");
    let bundle_digest = hex("b");
    let manifest_digest = hex("m");
    let rep_digest = hex("rd");

    // Seed a source run, a candidate depending on it, a formal report depending on the candidate,
    // and matching live projection rows.
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &f.admin,
                "run",
                "run-src-1",
                f.admin.actor(),
                &json!({"id": "run-src-1", "goal": "seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                cand_id,
                f.admin.actor(),
                &json!({
                    "id": cand_id,
                    "schema_version": "rsia.release_candidate.v2",
                    "bundle_digest": bundle_digest,
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f.admin, "artifact", cand_id, "run", "run-src-1")
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                &rep_storage_id,
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": rep_storage_id,
                    "record_kind": "formal_evaluation_v2",
                    "payload": {
                        "variant": "invalid",
                        "evidence_scope": "program_fixture",
                        "ticket_id": rep_id,
                        "ticket_digest": hex("td"),
                        "reasons": ["revoked_test"],
                    }
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f.admin, "artifact", &rep_storage_id, "artifact", cand_id)
            .await
            .unwrap();
        session
            .project_candidate_staged(
                &f.admin,
                &CandidateProjectionInput {
                    candidate_id: cand_id,
                    parent_digest: &parent_digest,
                    bundle_digest: &bundle_digest,
                    edit_manifest_digest: &manifest_digest,
                    profile_id: "default",
                    proposer_actor: "worker",
                },
            )
            .await
            .unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: rep_id,
                    report_digest: &rep_digest,
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
                    verdict: "invalid",
                    grader_isolation: None,
                    applicable_config_json: "null",
                    model_unverified: false,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let now = evo_core::now().unwrap();
    let started = LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-src-1".into(),
        },
        "test_revoke",
        now,
    )
    .await
    .unwrap();
    for _ in 0..32 {
        let step = LifecycleStore::cleanup_step(&f.admin, &f.store, &started.job_id, 64, now)
            .await
            .unwrap();
        if step.state == CleanupState::Complete {
            break;
        }
        assert!(
            matches!(step.state, CleanupState::Pending | CleanupState::Running),
            "unexpected cleanup state: {step:?}"
        );
    }

    let cands = candidate_rows(&f.path).await;
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].3, "revoked");
    let reps = report_rows(&f.path).await;
    assert_eq!(reps.len(), 1);
    assert_eq!(reps[0].6, "revoked");

    // Subsequent release sync can never un-revoke a revoked candidate row.
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &f.admin,
                "release",
                "rel-after-revoke",
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.persistent_release.v1",
                    "id": "rel-after-revoke",
                    "candidate_id": cand_id,
                    "state": "active",
                }),
            )
            .await
            .unwrap();
        session
            .sync_candidate_projection_state(&f.admin, cand_id)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(candidate_rows(&f.path).await[0].3, "revoked");

    // Backfill sees complete projections with 0 new rows needed.
    assert!(projections_complete(&f.store).await.unwrap());
    let bf = backfill_projections(&f.store).await.unwrap();
    assert_eq!(bf.candidates.projected, 0);
    assert_eq!(bf.reports.projected, 0);

    // Preserved release node reached by revocation also marks its candidate projection revoked.
    let f2 = fixture().await;
    {
        let mut session = f2.store.session().await.unwrap();
        session
            .put(
                &f2.admin,
                "run",
                "run-rel-src",
                f2.admin.actor(),
                &json!({"id": "run-rel-src", "goal": "release-seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f2.admin,
                "release",
                "rel-rev-1",
                f2.admin.actor(),
                &json!({
                    "schema_version": "rsia.persistent_release.v1",
                    "id": "rel-rev-1",
                    "candidate_id": "cand-via-rel",
                    "state": "active",
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f2.admin, "release", "rel-rev-1", "run", "run-rel-src")
            .await
            .unwrap();
        session
            .project_candidate_staged(
                &f2.admin,
                &CandidateProjectionInput {
                    candidate_id: "cand-via-rel",
                    parent_digest: &parent_digest,
                    bundle_digest: &bundle_digest,
                    edit_manifest_digest: &manifest_digest,
                    profile_id: "default",
                    proposer_actor: "worker",
                },
            )
            .await
            .unwrap();
        session
            .sync_candidate_projection_state(&f2.admin, "cand-via-rel")
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(candidate_rows(&f2.path).await[0].3, "approved");
    let started2 = LifecycleStore::begin_revoke(
        &f2.admin,
        &f2.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-rel-src".into(),
        },
        "release_revoke_test",
        now,
    )
    .await
    .unwrap();
    for _ in 0..32 {
        let step = LifecycleStore::cleanup_step(&f2.admin, &f2.store, &started2.job_id, 64, now)
            .await
            .unwrap();
        if step.state == CleanupState::Complete {
            break;
        }
        assert!(
            matches!(step.state, CleanupState::Pending | CleanupState::Running),
            "unexpected cleanup state: {step:?}"
        );
    }
    assert_eq!(candidate_rows(&f2.path).await[0].3, "revoked");
}
