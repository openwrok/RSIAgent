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

    // Preserved release node reached by revoking a non-candidate source does NOT
    // mark its candidate projection revoked: candidate state stays `approved`
    // unless the candidate node itself is cleaned (matches backfill semantics).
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
    assert_eq!(candidate_rows(&f2.path).await[0].3, "approved");
}

async fn finish_cleanup(store: &Store, admin: &Context, job_id: &str, now: i64) {
    let mut done = false;
    for _ in 0..32 {
        let step = LifecycleStore::cleanup_step(admin, store, job_id, 64, now)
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

fn envelope_storage_id(record_kind: &str, logical_id: &str) -> String {
    format!(
        "e05-{}",
        evo_core::fingerprint(&(record_kind, logical_id)).unwrap()
    )
}

#[tokio::test]
async fn post_revocation_report_projects_revoked_and_never_unrevokes() {
    let f = fixture().await;
    let now = evo_core::now().unwrap();
    let parent_digest = hex("p-post");
    let bundle_digest = hex("b-post");
    let manifest_digest = hex("m-post");

    // Case A: tombstone-only (before cleanup runs) -> newly projected report starts `revoked`.
    let ticket_tomb_id = "ticket-post-tomb";
    let ticket_tomb_sid = envelope_storage_id("evaluation_ticket_v2", ticket_tomb_id);
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &f.admin,
                "run",
                "run-tomb",
                f.admin.actor(),
                &json!({"id": "run-tomb", "goal": "seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                "cand-tomb",
                f.admin.actor(),
                &json!({
                    "id": "cand-tomb",
                    "schema_version": "rsia.release_candidate.v2",
                    "bundle_digest": bundle_digest,
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f.admin, "artifact", "cand-tomb", "run", "run-tomb")
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                &ticket_tomb_sid,
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": ticket_tomb_sid,
                    "record_kind": "evaluation_ticket_v2",
                    "payload": {
                        "id": ticket_tomb_id,
                        "candidate_digest": "cand-tomb",
                        "candidate_dependency_binding": { "candidate_id": "cand-tomb" },
                    }
                }),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-tomb".into(),
        },
        "tombstone_before_report",
        now,
    )
    .await
    .unwrap();
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: ticket_tomb_id,
                    report_digest: &hex("rd-tomb"),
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
    let rows = report_rows(&f.path).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].2.as_str(), rows[0].6.as_str()),
        (ticket_tomb_id, "revoked")
    );

    // Case B: post-redaction (cleanup already completed) -> newly projected report starts `revoked`,
    // and repeated project_candidate_staged cannot un-revoke the revoked candidate row.
    let ticket_red_id = "ticket-post-red";
    let ticket_red_sid = envelope_storage_id("evaluation_ticket_v2", ticket_red_id);
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &f.admin,
                "run",
                "run-red",
                f.admin.actor(),
                &json!({"id": "run-red", "goal": "seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                "cand-red",
                f.admin.actor(),
                &json!({
                    "id": "cand-red",
                    "schema_version": "rsia.release_candidate.v2",
                    "bundle_digest": bundle_digest,
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f.admin, "artifact", "cand-red", "run", "run-red")
            .await
            .unwrap();
        session
            .project_candidate_staged(
                &f.admin,
                &CandidateProjectionInput {
                    candidate_id: "cand-red",
                    parent_digest: &parent_digest,
                    bundle_digest: &bundle_digest,
                    edit_manifest_digest: &manifest_digest,
                    profile_id: "default",
                    proposer_actor: "worker",
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let started_red = LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-red".into(),
        },
        "redact_before_report",
        now,
    )
    .await
    .unwrap();
    finish_cleanup(&f.store, &f.admin, &started_red.job_id, now).await;
    assert_eq!(candidate_rows(&f.path).await[0].3, "revoked");
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                &ticket_red_sid,
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": ticket_red_sid,
                    "record_kind": "evaluation_ticket_v2",
                    "payload": {
                        "id": ticket_red_id,
                        "candidate_digest": "cand-red",
                        "candidate_dependency_binding": { "candidate_id": "cand-red" },
                    }
                }),
            )
            .await
            .unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: ticket_red_id,
                    report_digest: &hex("rd-red"),
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
                    verdict: "early_stopped",
                    grader_isolation: None,
                    applicable_config_json: "null",
                    model_unverified: false,
                },
            )
            .await
            .unwrap();
        // Repeated staging on an already-revoked candidate cannot un-revoke it.
        session
            .project_candidate_staged(
                &f.admin,
                &CandidateProjectionInput {
                    candidate_id: "cand-red",
                    parent_digest: &parent_digest,
                    bundle_digest: &bundle_digest,
                    edit_manifest_digest: &manifest_digest,
                    profile_id: "default",
                    proposer_actor: "worker",
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(candidate_rows(&f.path).await[0].3, "revoked");
    let rows = report_rows(&f.path).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[1].2.as_str(), rows[1].6.as_str()),
        (ticket_red_id, "revoked")
    );

    // Case C: existing active report updated after upstream tombstone flips to `revoked`,
    // preserves `seq`/`created_at_ms`, and subsequent updates never flip `revoked` back to `active`.
    let ticket_upd_id = "ticket-post-upd";
    let ticket_upd_sid = envelope_storage_id("evaluation_ticket_v2", ticket_upd_id);
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &f.admin,
                "run",
                "run-upd",
                f.admin.actor(),
                &json!({"id": "run-upd", "goal": "seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                "cand-upd",
                f.admin.actor(),
                &json!({
                    "id": "cand-upd",
                    "schema_version": "rsia.release_candidate.v2",
                    "bundle_digest": bundle_digest,
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f.admin, "artifact", "cand-upd", "run", "run-upd")
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                &ticket_upd_sid,
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": ticket_upd_sid,
                    "record_kind": "evaluation_ticket_v2",
                    "payload": {
                        "id": ticket_upd_id,
                        "candidate_digest": "cand-upd",
                        "candidate_dependency_binding": { "candidate_id": "cand-upd" },
                    }
                }),
            )
            .await
            .unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: ticket_upd_id,
                    report_digest: &hex("rd-upd-1"),
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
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
    let before_upd = report_rows(&f.path).await;
    assert_eq!(before_upd[2].6, "active");
    let orig_seq = before_upd[2].1;
    let orig_ts = before_upd[2].7;

    LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-upd".into(),
        },
        "tombstone_before_update",
        now,
    )
    .await
    .unwrap();
    let d_upd_2 = hex("rd-upd-2");
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: ticket_upd_id,
                    report_digest: &d_upd_2,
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
    let after_upd = report_rows(&f.path).await;
    assert_eq!(
        (
            after_upd[2].1,
            after_upd[2].3.as_str(),
            after_upd[2].5.as_str(),
            after_upd[2].6.as_str(),
            after_upd[2].7
        ),
        (orig_seq, d_upd_2.as_str(), "invalid", "revoked", orig_ts)
    );

    // Even when a revoked report has no upstream tombstone (descriptive record kind),
    // re-projecting it can never flip `revoked` back to `active`.
    let d_upd_3 = hex("rd-upd-3");
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: ticket_upd_id,
                    report_digest: &d_upd_3,
                    record_kind: "descriptive_report_v1",
                    report_kind: ReportKind::Descriptive,
                    verdict: "inconclusive",
                    grader_isolation: None,
                    applicable_config_json: "null",
                    model_unverified: false,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let after_desc = report_rows(&f.path).await;
    assert_eq!(
        (after_desc[2].3.as_str(), after_desc[2].6.as_str()),
        (d_upd_3.as_str(), "revoked")
    );
}

#[tokio::test]
async fn revocation_updates_are_scoped_by_namespace_and_id_and_cover_redacted_revisits() {
    let f = fixture().await;
    let admin_b = Context::new("ns-b", "admin", Role::Admin).unwrap();
    let now = evo_core::now().unwrap();
    let p = hex("p-scope");
    let b = hex("b-scope");
    let m = hex("m-scope");
    let rd = hex("rd-scope");

    let rep_target_sid = envelope_storage_id("formal_evaluation_v2", "rep-rev-1");
    let rep_pre_red_sid = envelope_storage_id("formal_evaluation_v2", "rep-pre-red");

    {
        let mut session = f.store.session().await.unwrap();
        // Seed target and sibling candidates/reports in ns-a (unattached report so candidate and
        // report lifecycle branches are exercised independently) plus identical IDs in ns-b.
        for (ctx, cand_ids, rep_ids) in [
            (
                &f.admin,
                &["cand-rev-1", "cand-other", "cand-pre-red"][..],
                &["rep-rev-1", "rep-other", "rep-pre-red"][..],
            ),
            (
                &admin_b,
                &["cand-rev-1", "cand-pre-red"][..],
                &["rep-rev-1", "rep-pre-red"][..],
            ),
        ] {
            for cand_id in cand_ids {
                session
                    .project_candidate_staged(
                        ctx,
                        &CandidateProjectionInput {
                            candidate_id: cand_id,
                            parent_digest: &p,
                            bundle_digest: &b,
                            edit_manifest_digest: &m,
                            profile_id: "default",
                            proposer_actor: "worker",
                        },
                    )
                    .await
                    .unwrap();
            }
            for rep_id in rep_ids {
                session
                    .project_report_recorded(
                        ctx,
                        &ReportProjectionInput {
                            report_id: rep_id,
                            report_digest: &rd,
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
            }
        }

        // Objects in ns-a for live redacted candidate + preserved formal report (unattached).
        session
            .put(
                &f.admin,
                "run",
                "run-scope-a",
                f.admin.actor(),
                &json!({"id": "run-scope-a", "goal": "seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                "cand-rev-1",
                f.admin.actor(),
                &json!({
                    "id": "cand-rev-1",
                    "schema_version": "rsia.release_candidate.v2",
                    "bundle_digest": b,
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f.admin, "artifact", "cand-rev-1", "run", "run-scope-a")
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                &rep_target_sid,
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": rep_target_sid,
                    "record_kind": "formal_evaluation_v2",
                    "payload": {
                        "variant": "invalid",
                        "evidence_scope": "program_fixture",
                        "ticket_id": "rep-rev-1",
                        "ticket_digest": hex("td-scope"),
                        "reasons": ["scope_test"],
                    }
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f.admin, "artifact", &rep_target_sid, "run", "run-scope-a")
            .await
            .unwrap();

        // Already-redacted candidate (`rsia.redacted.v1`, original_schema candidate v2) in ns-a.
        session
            .put(
                &f.admin,
                "run",
                "run-pre-cand",
                f.admin.actor(),
                &json!({"id": "run-pre-cand", "goal": "seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                "cand-pre-red",
                f.admin.actor(),
                &json!({
                    "id": "cand-pre-red",
                    "schema_version": "rsia.redacted.v1",
                    "state": "source_revoked",
                    "original_kind": "artifact",
                    "original_schema": "rsia.release_candidate.v2",
                    "original_digest": hex("orig-cand-pre"),
                    "metadata": {},
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f.admin, "artifact", "cand-pre-red", "run", "run-pre-cand")
            .await
            .unwrap();

        // Already-redacted formal report (`rsia.redacted.v1`, original_schema envelope) in ns-a.
        session
            .put(
                &f.admin,
                "run",
                "run-pre-rep",
                f.admin.actor(),
                &json!({"id": "run-pre-rep", "goal": "seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                &rep_pre_red_sid,
                f.admin.actor(),
                &json!({
                    "id": rep_pre_red_sid,
                    "schema_version": "rsia.redacted.v1",
                    "state": "source_revoked",
                    "original_kind": "artifact",
                    "original_schema": "rsia.typed_artifact_envelope.v1",
                    "original_digest": hex("orig-rep-pre"),
                    "metadata": {
                        "record_kind": "formal_evaluation_v2",
                        "report_id": "rep-pre-red",
                    },
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(&f.admin, "artifact", &rep_pre_red_sid, "run", "run-pre-rep")
            .await
            .unwrap();

        session.commit().await.unwrap();
    }

    // 1. Revoke live candidate + unattached preserved report in ns-a only.
    let job1 = LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-scope-a".into(),
        },
        "scope_check",
        now,
    )
    .await
    .unwrap();
    finish_cleanup(&f.store, &f.admin, &job1.job_id, now).await;

    let cand_states: std::collections::BTreeMap<(String, String), String> = candidate_rows(&f.path)
        .await
        .into_iter()
        .map(|(ns, _, id, st, _, _)| ((ns, id), st))
        .collect();
    assert_eq!(
        cand_states[&("ns-a".into(), "cand-rev-1".into())],
        "revoked"
    );
    assert_eq!(
        cand_states[&("ns-a".into(), "cand-other".into())],
        "pending"
    );
    assert_eq!(
        cand_states[&("ns-a".into(), "cand-pre-red".into())],
        "pending"
    );
    assert_eq!(
        cand_states[&("ns-b".into(), "cand-rev-1".into())],
        "pending"
    );
    assert_eq!(
        cand_states[&("ns-b".into(), "cand-pre-red".into())],
        "pending"
    );

    let rep_states: std::collections::BTreeMap<(String, String), String> = report_rows(&f.path)
        .await
        .into_iter()
        .map(|(ns, _, id, _, _, _, st, _)| ((ns, id), st))
        .collect();
    assert_eq!(rep_states[&("ns-a".into(), "rep-rev-1".into())], "revoked");
    assert_eq!(rep_states[&("ns-a".into(), "rep-other".into())], "active");
    assert_eq!(rep_states[&("ns-a".into(), "rep-pre-red".into())], "active");
    assert_eq!(rep_states[&("ns-b".into(), "rep-rev-1".into())], "active");
    assert_eq!(rep_states[&("ns-b".into(), "rep-pre-red".into())], "active");

    // 2. Revisit already-redacted candidate in ns-a -> marks only ns-a/cand-pre-red revoked.
    let job2 = LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-pre-cand".into(),
        },
        "pre_redacted_candidate",
        now,
    )
    .await
    .unwrap();
    finish_cleanup(&f.store, &f.admin, &job2.job_id, now).await;

    let cand_states: std::collections::BTreeMap<(String, String), String> = candidate_rows(&f.path)
        .await
        .into_iter()
        .map(|(ns, _, id, st, _, _)| ((ns, id), st))
        .collect();
    assert_eq!(
        cand_states[&("ns-a".into(), "cand-pre-red".into())],
        "revoked"
    );
    assert_eq!(
        cand_states[&("ns-a".into(), "cand-other".into())],
        "pending"
    );
    assert_eq!(
        cand_states[&("ns-b".into(), "cand-pre-red".into())],
        "pending"
    );

    // 3. Revisit already-redacted formal report in ns-a -> marks only ns-a/rep-pre-red revoked.
    let job3 = LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-pre-rep".into(),
        },
        "pre_redacted_report",
        now,
    )
    .await
    .unwrap();
    finish_cleanup(&f.store, &f.admin, &job3.job_id, now).await;

    let rep_states: std::collections::BTreeMap<(String, String), String> = report_rows(&f.path)
        .await
        .into_iter()
        .map(|(ns, _, id, _, _, _, st, _)| ((ns, id), st))
        .collect();
    assert_eq!(
        rep_states[&("ns-a".into(), "rep-pre-red".into())],
        "revoked"
    );
    assert_eq!(rep_states[&("ns-a".into(), "rep-other".into())], "active");
    assert_eq!(rep_states[&("ns-b".into(), "rep-pre-red".into())], "active");
}

#[tokio::test]
async fn revoked_formal_report_stays_revoked_when_rewritten() {
    let f = fixture().await;
    let d1 = hex("revoked-formal-d1");
    let d2 = hex("revoked-formal-d2");

    // Insert an active formal report row with NO upstream tombstone, then mark the
    // projection row `revoked` directly so `report_is_revoked_in_tx` returns false
    // on rewrite. Rewriting the formal row must preserve `state = 'revoked'`, `seq`,
    // and `created_at_ms` while updating digest and verdict.
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: "rep-formal-rewrite",
                    report_digest: &d1,
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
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
    let before = report_rows(&f.path).await;
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].6, "active");
    let orig_seq = before[0].1;
    let orig_ts = before[0].7;

    {
        let mut conn = raw(&f.path).await;
        sqlx::query(
            "UPDATE view_report_index SET state='revoked'
             WHERE namespace='ns-a' AND report_id='rep-formal-rewrite'",
        )
        .execute(&mut conn)
        .await
        .unwrap();
    }

    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: "rep-formal-rewrite",
                    report_digest: &d2,
                    record_kind: "formal_evaluation_v2",
                    report_kind: ReportKind::Formal,
                    verdict: "improved",
                    grader_isolation: Some("distinct_uid"),
                    applicable_config_json: "null",
                    model_unverified: true,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let after = report_rows(&f.path).await;
    assert_eq!(after.len(), 1);
    assert_eq!(
        (
            after[0].1,
            after[0].2.as_str(),
            after[0].3.as_str(),
            after[0].5.as_str(),
            after[0].6.as_str(),
            after[0].7
        ),
        (
            orig_seq,
            "rep-formal-rewrite",
            d2.as_str(),
            "improved",
            "revoked",
            orig_ts
        )
    );
}

#[tokio::test]
async fn tombstone_before_cleanup_marks_new_report_revoked_for_ticket_and_candidate_sources() {
    let f = fixture().await;
    let now = evo_core::now().unwrap();
    let p = hex("p-t3");
    let b = hex("b-t3");
    let m = hex("m-t3");

    // Case 1: ONLY the ticket's upstream source has a tombstone (cleanup has NOT run).
    // Candidate has no revoked source/edge and stays `pending`; report object has no
    // direct edge to the revoked run. Only the ticket root check in `report_is_revoked_in_tx`
    // can discover the tombstone.
    let ticket_only_id = "ticket-upstream-only";
    let ticket_only_sid = envelope_storage_id("evaluation_ticket_v2", ticket_only_id);
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &f.admin,
                "run",
                "run-ticket-only-rev",
                f.admin.actor(),
                &json!({"id": "run-ticket-only-rev", "goal": "holdout-seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "run",
                "run-cand-clean",
                f.admin.actor(),
                &json!({"id": "run-cand-clean", "goal": "clean-seed"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                "cand-clean-t3",
                f.admin.actor(),
                &json!({
                    "id": "cand-clean-t3",
                    "schema_version": "rsia.release_candidate.v2",
                    "bundle_digest": b,
                    "sources": [{"kind": "run", "id": "run-cand-clean", "content_digest": hex("c-clean")}],
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(
                &f.admin,
                "artifact",
                "cand-clean-t3",
                "run",
                "run-cand-clean",
            )
            .await
            .unwrap();
        session
            .project_candidate_staged(
                &f.admin,
                &CandidateProjectionInput {
                    candidate_id: "cand-clean-t3",
                    parent_digest: &p,
                    bundle_digest: &b,
                    edit_manifest_digest: &m,
                    profile_id: "default",
                    proposer_actor: "worker",
                },
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                &ticket_only_sid,
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": ticket_only_sid,
                    "record_kind": "evaluation_ticket_v2",
                    "payload": {
                        "id": ticket_only_id,
                        "candidate_digest": "cand-clean-t3",
                    }
                }),
            )
            .await
            .unwrap();
        // Only the ticket links to the revoked run; neither candidate nor report has that edge.
        session
            .put_edge(
                &f.admin,
                "artifact",
                &ticket_only_sid,
                "run",
                "run-ticket-only-rev",
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-ticket-only-rev".into(),
        },
        "ticket_upstream_only_tombstone",
        now,
    )
    .await
    .unwrap();
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: ticket_only_id,
                    report_digest: &hex("rd-t3-ticket"),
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
    let rows = report_rows(&f.path).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].2.as_str(), rows[0].6.as_str()),
        (ticket_only_id, "revoked")
    );
    // Candidate row remains `pending` before cleanup (and its own source was not revoked).
    assert_eq!(candidate_rows(&f.path).await[0].3, "pending");

    // Case 2: ONLY a source listed in the candidate JSON `sources` array has a tombstone
    // (cleanup has NOT run). There is NO dependency edge from report, ticket, or candidate
    // to that run, and the candidate projection row is still `pending`. Only the candidate
    // `sources` inspection in `report_is_revoked_in_tx` can discover the tombstone.
    let ticket_src_id = "ticket-cand-sources-only";
    let ticket_src_sid = envelope_storage_id("evaluation_ticket_v2", ticket_src_id);
    {
        let mut session = f.store.session().await.unwrap();
        session
            .put(
                &f.admin,
                "run",
                "run-cand-sources-only-rev",
                f.admin.actor(),
                &json!({"id": "run-cand-sources-only-rev", "goal": "cand-json-source"}),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                "cand-sources-only-t3",
                f.admin.actor(),
                &json!({
                    "id": "cand-sources-only-t3",
                    "schema_version": "rsia.release_candidate.v2",
                    "bundle_digest": b,
                    "sources": [{
                        "kind": "run",
                        "id": "run-cand-sources-only-rev",
                        "content_digest": hex("c-src-only"),
                    }],
                }),
            )
            .await
            .unwrap();
        // Deliberately NO dependency edge to `run-cand-sources-only-rev`.
        session
            .project_candidate_staged(
                &f.admin,
                &CandidateProjectionInput {
                    candidate_id: "cand-sources-only-t3",
                    parent_digest: &p,
                    bundle_digest: &b,
                    edit_manifest_digest: &m,
                    profile_id: "default",
                    proposer_actor: "worker",
                },
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "artifact",
                &ticket_src_sid,
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": ticket_src_sid,
                    "record_kind": "evaluation_ticket_v2",
                    "payload": {
                        "id": ticket_src_id,
                        "candidate_digest": "cand-sources-only-t3",
                    }
                }),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    LifecycleStore::begin_revoke(
        &f.admin,
        &f.store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-cand-sources-only-rev".into(),
        },
        "candidate_sources_only_tombstone",
        now,
    )
    .await
    .unwrap();
    {
        let mut session = f.store.session().await.unwrap();
        session
            .project_report_recorded(
                &f.admin,
                &ReportProjectionInput {
                    report_id: ticket_src_id,
                    report_digest: &hex("rd-t3-sources"),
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
    let rows = report_rows(&f.path).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[1].2.as_str(), rows[1].6.as_str()),
        (ticket_src_id, "revoked")
    );
    assert_eq!(candidate_rows(&f.path).await[1].3, "pending");
}

#[tokio::test]
async fn sync_candidate_projection_state_scopes_to_named_candidate() {
    let f = fixture().await;
    let p = hex("p-t4");
    let b = hex("b-t4");
    let m = hex("m-t4");

    {
        let mut session = f.store.session().await.unwrap();
        for cand_id in ["cand-sync-a", "cand-sync-b"] {
            session
                .project_candidate_staged(
                    &f.admin,
                    &CandidateProjectionInput {
                        candidate_id: cand_id,
                        parent_digest: &p,
                        bundle_digest: &b,
                        edit_manifest_digest: &m,
                        profile_id: "default",
                        proposer_actor: "worker",
                    },
                )
                .await
                .unwrap();
        }
        // cand-sync-a has only a rolled-back release -> should compute `superseded`.
        // cand-sync-b has an active release -> should compute `approved`.
        session
            .put(
                &f.admin,
                "release",
                "rel-sync-a",
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.persistent_release.v1",
                    "id": "rel-sync-a",
                    "candidate_id": "cand-sync-a",
                    "state": "rolled_back",
                }),
            )
            .await
            .unwrap();
        session
            .put(
                &f.admin,
                "release",
                "rel-sync-b",
                f.admin.actor(),
                &json!({
                    "schema_version": "rsia.persistent_release.v1",
                    "id": "rel-sync-b",
                    "candidate_id": "cand-sync-b",
                    "state": "active",
                }),
            )
            .await
            .unwrap();
        // Sync ONLY cand-sync-a: its SELECT must ignore rel-sync-b (`active`) and its
        // UPDATE must leave cand-sync-b at `pending`.
        session
            .sync_candidate_projection_state(&f.admin, "cand-sync-a")
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let states: std::collections::BTreeMap<String, String> = candidate_rows(&f.path)
        .await
        .into_iter()
        .map(|(_, _, id, st, _, _)| (id, st))
        .collect();
    assert_eq!(states["cand-sync-a"], "superseded");
    assert_eq!(states["cand-sync-b"], "pending");

    // Now sync ONLY cand-sync-b: cand-sync-b becomes `approved`, cand-sync-a stays `superseded`.
    {
        let mut session = f.store.session().await.unwrap();
        session
            .sync_candidate_projection_state(&f.admin, "cand-sync-b")
            .await
            .unwrap();
        session.commit().await.unwrap();
    }

    let states: std::collections::BTreeMap<String, String> = candidate_rows(&f.path)
        .await
        .into_iter()
        .map(|(_, _, id, st, _, _)| (id, st))
        .collect();
    assert_eq!(states["cand-sync-a"], "superseded");
    assert_eq!(states["cand-sync-b"], "approved");
}
