//! Live projection-table wiring and `serve_owned` backfill gate tests
//! (`plan2:A1-16`, `plan2:AM-40`, `plan2:D-65`, `plan2:D-74`, `plan2:D-82`,
//! `plan2:D-104`, `plan2:D-114`).

#![cfg(unix)]

#[path = "support/trusted_compiler_inputs.rs"]
mod trusted_compiler_inputs;

use evo_core::contract::HostCapabilities;
use evo_core::{Context, Error, Role, Strategy, fingerprint, hash};
use evo_engine::formal_authority::{
    PRINCIPALS_SCHEMA, PrincipalAuthorityService, RegisteredPrincipal, RegisteredPrincipalSet,
};
use evo_engine::release_store::{
    PERSISTENT_RELEASE_SCHEMA, PersistentRelease, PersistentReleaseState,
};
use evo_storage::Store;
use evo_storage::projection::{backfill_projections, projections_complete};
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

const NS: &str = "proj-live-ns";
const GRADER_KEY: &str = "RSIA_PROJ_LIVE_GRADER_KEY";
const GRADER_SECRET: &str = "proj-live-grader-configured-secret-over-32-bytes";

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn principal(uid: u32, actor: &str, secret: &str) -> RegisteredPrincipal {
    RegisteredPrincipal {
        uid,
        actor: actor.into(),
        principal: hash(secret.as_bytes()),
        credential_digest: hash(secret.as_bytes()),
    }
}

fn legacy_candidate_json(id: &str, source: &str) -> Value {
    json!({
        "id": id,
        "schema_version": "rsia.release_candidate.v2",
        "bundle": {
            "schema_version": "bundle",
            "compiler_version": "compiler",
            "profile_id": "default",
            "parent_digest": d("parent"),
            "baseline_digest": d("baseline"),
            "skill": {
                "content": id,
                "applicability": "",
                "counterexample": "",
                "required_capabilities": [],
                "dependencies": []
            },
            "improver": Strategy::default(),
            "origins": [],
            "digest": d(id),
        },
        "bundle_digest": d(id),
        "environment_digest": d("env"),
        "profile_id": "default",
        "parent_digest": d("parent"),
        "proposer_actor": "worker",
        "sources": [{"kind": "run", "id": source, "content_digest": d(source)}],
        "revoke_watermark": 0,
    })
}

async fn query_rows(path: &Path, sql: &'static str) -> Vec<String> {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    let rows: Vec<String> = sqlx::query_scalar(sql).fetch_all(&mut conn).await.unwrap();
    conn.close().await.unwrap();
    rows
}

#[tokio::test]
async fn serve_owned_refuses_unbackfilled_db_with_zero_writes_and_accepts_after_backfill() {
    const CHILD: &str = "RSIA_PROJ_LIVE_SERVE_OWNED_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "serve_owned_refuses_unbackfilled_db_with_zero_writes_and_accepts_after_backfill",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env(GRADER_KEY, GRADER_SECRET)
            .current_dir(directory.path())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let workspace = std::env::current_dir().unwrap();
    let grader_uid = std::fs::metadata(&workspace).unwrap().uid();
    let mut other = (10_001_u32..).filter(|uid| *uid != grader_uid);
    let base = trusted_compiler_inputs::inputs(
        NS,
        "owned-backfill",
        evo_core::contract::SkillSnapshot::empty(),
        Strategy::default(),
        HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        },
        &d("owned environment"),
    );
    let set = RegisteredPrincipalSet {
        id: format!("formal-principals-{}", base.host.id),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: NS.into(),
        host_registration_id: base.host.id.clone(),
        version: 1,
        host: principal(
            other.next().unwrap(),
            "host-actor",
            "owned-host-configured-secret-over-32-bytes",
        ),
        grader: principal(grader_uid, "grader-actor", GRADER_SECRET),
        administrator: principal(
            other.next().unwrap(),
            "admin-actor",
            "owned-admin-configured-secret-over-32-bytes",
        ),
        worker: principal(
            other.next().unwrap(),
            "worker-actor",
            "owned-worker-configured-secret-over-32-bytes",
        ),
    };
    let mut host = base.host;
    host.host_uid = set.host.uid;
    host.grader_uid = grader_uid;
    host.administrator_uid = set.administrator.uid;
    host.grader_workspace = workspace.to_str().unwrap().into();
    host.grader_code_digest = hash(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
    host.grader_credential_environment_key = GRADER_KEY.into();
    host.host_principal = set.host.principal.clone();
    host.grader_principal = set.grader.principal.clone();
    host.administrator_principal = set.administrator.principal.clone();
    host.worker_principal = set.worker.principal.clone();
    host.credential_binding_digest = set.binding_digest().unwrap();
    set.validate(&host).unwrap();

    let data_dir = workspace.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let database = data_dir.join("authority.sqlite3");

    // Seed an unbackfilled legacy candidate directly in objects.
    {
        let store = Store::open(&database).await.unwrap();
        let admin = Context::new(NS, "admin-actor", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                "cand-unbackfilled",
                admin.actor(),
                &legacy_candidate_json("cand-unbackfilled", "run-legacy-1"),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        assert!(!projections_complete(&store).await.unwrap());
        store.close().await;
    }

    let socket_dir = tempfile::Builder::new()
        .prefix("w713a-owned-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let socket = std::fs::canonicalize(socket_dir.path()).unwrap().join("s");

    // 1. serve_owned MUST refuse with projection_backfill_required and write nothing.
    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        PrincipalAuthorityService::serve_owned(
            database.clone(),
            host.clone().into(),
            set.clone(),
            socket.clone(),
            1,
        ),
    )
    .await
    .expect("serve_owned must refuse promptly instead of binding socket")
    .unwrap_err();
    assert!(
        matches!(&refused, Error::Conflict(code) if code == "projection_backfill_required"),
        "expected projection_backfill_required, got {refused:?}"
    );
    assert!(!socket.exists(), "socket must not be created on refusal");
    assert!(
        query_rows(&database, "SELECT candidate_id FROM view_candidate_index")
            .await
            .is_empty(),
        "serve_owned refusal must perform zero writes to view_candidate_index"
    );

    // 2. Backfill the store, then serve_owned accepts and serves cleanly.
    {
        let store = Store::open(&database).await.unwrap();
        let report = backfill_projections(&store).await.unwrap();
        assert_eq!(report.candidates.projected, 1);
        assert!(projections_complete(&store).await.unwrap());
        store.close().await;
    }

    let mut serve = Box::pin(PrincipalAuthorityService::serve_owned(
        database.clone(),
        host.into(),
        set,
        socket.clone(),
        1,
    ));
    tokio::select! {
        res = &mut serve => panic!("serve_owned exited before accepting connection: {res:?}"),
        () = async {
            for _ in 0..500 {
                if socket.exists() {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            panic!("serve_owned did not bind its socket after backfill");
        } => {}
    }
    let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let request = serde_json::to_vec(&json!({
        "credential": "owned-admin-configured-secret-over-32-bytes",
        "command": {"operation": "bootstrap"}
    }))
    .unwrap();
    stream.write_all(&request).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let summary = serve.await.unwrap();
    assert_eq!(summary["refused"], 1);
}

#[tokio::test]
async fn live_projection_helpers_and_revocation_cleanup_stay_in_sync_with_backfill() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("live.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = Context::new(NS, "admin", Role::Admin).unwrap();
    let evaluator = Context::new(NS, "evaluator", Role::Evaluator).unwrap();

    // 1. Live candidate write + project_candidate_in_session -> immediately indexed as pending.
    let cand_id = "cand-live-1";
    let source_run = "run-live-1";
    {
        let mut session = store.session().await.unwrap();
        let cand = legacy_candidate_json(cand_id, source_run);
        session
            .put(&admin, "artifact", cand_id, admin.actor(), &cand)
            .await
            .unwrap();
        evo_storage::projection::project_candidate_in_session(&mut session, &admin, cand_id)
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    assert!(projections_complete(&store).await.unwrap());
    assert_eq!(
        query_rows(
            &db_path,
            "SELECT candidate_id||'|'||state||'|'||COALESCE(report_id,'-') FROM view_candidate_index"
        )
        .await,
        vec![format!("{cand_id}|pending|-")]
    );

    // 2. Live formal report write + project_formal_report_in_session -> updates both tables.
    let rep_id = "rep-live-1";
    {
        let mut session = store.session().await.unwrap();
        let ticket_id = format!(
            "e05-{}",
            fingerprint(&("evaluation_ticket_v2", rep_id)).unwrap()
        );
        let rep_phys = format!(
            "e05-{}",
            fingerprint(&("formal_evaluation_v2", rep_id)).unwrap()
        );
        let ticket_env = json!({
            "schema_version": "rsia.typed_artifact_envelope.v1",
            "id": ticket_id,
            "record_kind": "evaluation_ticket_v2",
            "payload": {"id": rep_id, "candidate_digest": cand_id},
        });
        session
            .put(
                &evaluator,
                "artifact",
                &ticket_id,
                evaluator.actor(),
                &ticket_env,
            )
            .await
            .unwrap();
        let rep_payload = json!({
            "variant": "complete_batch",
            "evidence_scope": "program_fixture",
            "cost_evidence_scope": "ticket_execution_only",
            "ticket_id": rep_id,
            "ticket_digest": d("t"),
            "manifest_digest": d("m"),
            "candidate_bundle_digest": d(cand_id),
            "baseline_bundle_digest": d("baseline"),
            "environment_digest": d("env"),
            "verdict": "improved",
            "report": {},
            "anchor_evidence_digest": d("a"),
            "resource_evidence_digest": d("r"),
        });
        // Preserve exact field order of TypedArtifactEnvelope.
        #[derive(serde::Serialize)]
        struct Env<'a> {
            schema_version: &'a str,
            id: &'a str,
            record_kind: &'a str,
            payload: &'a Value,
        }
        let env = Env {
            schema_version: "rsia.typed_artifact_envelope.v1",
            id: &rep_phys,
            record_kind: "formal_evaluation_v2",
            payload: &rep_payload,
        };
        session
            .put(&evaluator, "artifact", &rep_phys, evaluator.actor(), &env)
            .await
            .unwrap();
        evo_storage::projection::project_formal_report_in_session(
            &mut session,
            &evaluator,
            rep_id,
            true,
        )
        .await
        .unwrap();
        session.commit().await.unwrap();
    }
    assert!(projections_complete(&store).await.unwrap());
    assert_eq!(
        query_rows(
            &db_path,
            "SELECT report_id||'|'||verdict||'|'||state FROM view_report_index"
        )
        .await,
        vec![format!("{rep_id}|improved|active")]
    );
    assert_eq!(
        query_rows(
            &db_path,
            "SELECT candidate_id||'|'||state||'|'||COALESCE(report_id,'-') FROM view_candidate_index"
        )
        .await,
        vec![format!("{cand_id}|pending|{rep_id}")]
    );

    // 3. Release write -> pending -> approved -> superseded (rolled_back).
    {
        let mut session = store.session().await.unwrap();
        let rel = PersistentRelease {
            id: "rel-live-1".into(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: cand_id.into(),
            bundle_digest: d(cand_id),
            environment_digest: d("env"),
            profile_id: "default".into(),
            parent_digest: d("parent"),
            baseline_bundle_digest: d("baseline"),
            report_id: rep_id.into(),
            report_digest: d("rep-digest"),
            proposer_actor: "worker".into(),
            evaluator_actor: "evaluator".into(),
            approved_by: "admin".into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: 0,
            state: PersistentReleaseState::Approved,
        };
        session
            .put(&admin, "release", &rel.id, admin.actor(), &rel)
            .await
            .unwrap();
        evo_storage::projection::sync_candidate_state_from_releases_in_session(
            &mut session,
            &admin,
            cand_id,
        )
        .await
        .unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(
        query_rows(
            &db_path,
            "SELECT candidate_id||'|'||state FROM view_candidate_index"
        )
        .await,
        vec![format!("{cand_id}|approved")]
    );
    {
        let mut session = store.session().await.unwrap();
        let mut rel: PersistentRelease =
            session.need(&admin, "release", "rel-live-1").await.unwrap();
        rel.state = PersistentReleaseState::RolledBack;
        session
            .put(&admin, "release", &rel.id, admin.actor(), &rel)
            .await
            .unwrap();
        evo_storage::projection::sync_candidate_state_from_releases_in_session(
            &mut session,
            &admin,
            cand_id,
        )
        .await
        .unwrap();
        session.commit().await.unwrap();
    }
    assert_eq!(
        query_rows(
            &db_path,
            "SELECT candidate_id||'|'||state FROM view_candidate_index"
        )
        .await,
        vec![format!("{cand_id}|superseded")]
    );

    // 4. Backfill afterwards adds 0 rows!
    let after_live = backfill_projections(&store).await.unwrap();
    assert_eq!(after_live.candidates.projected, 0);
    assert_eq!(after_live.reports.projected, 0);

    // 5. Real live invalidation via IndependentEvaluationControl::invalidate writes view_report_index immediately.
    let (_tmp_copy, copy_path) = {
        let copy_dir = tempfile::tempdir().unwrap();
        let path = copy_dir.path().join("ticket.sqlite3");
        std::fs::copy(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/provider_other_build/ticket.sqlite3"),
            &path,
        )
        .unwrap();
        (copy_dir, path)
    };
    let meta: Value =
        serde_json::from_str(include_str!("fixtures/provider_other_build/meta.json")).unwrap();
    let ticket_id = meta["ticket_id"].as_str().unwrap();
    let copy_store = Store::open(&copy_path).await.unwrap();
    evo_engine::streaming_evaluator::IndependentEvaluationControl::invalidate(
        &Context::new("n", "grader", Role::Evaluator).unwrap(),
        &copy_store,
        ticket_id,
        "environment_mismatch",
        evo_core::now().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        query_rows(
            &copy_path,
            "SELECT report_id||'|'||verdict||'|'||state FROM view_report_index"
        )
        .await,
        vec![format!("{ticket_id}|invalid|active")]
    );
    copy_store.close().await;

    store.close().await;
}
