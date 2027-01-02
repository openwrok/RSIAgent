//! AG-162 (plan v4.5 L799–L806, L823, §11.3, §11.3.1, E08, V100.a, V101.b,
//! V102.a/b/c, V017): `source.revoke` is wired as an Admin async job. One
//! transaction raises the watermark, writes the tombstone, the pending cleanup
//! row with its frontier and event, and the terminal job state. The reason is
//! the fixed `management_source_revoke`, never wire text. Revoking an already
//! revoked source writes nothing and returns its existing cleanup job.
//!
//! R10 Draining rule: the job makes no budget call and commits in one
//! transaction, so the handler never sets Draining itself; every status poll
//! of a job that runs asserts it, and a restarted Running job fails closed. A
//! cancel of a claimed job passes through Draining on the generic cancel path
//! and recovery lands it on Cancelled with no business write.
#[path = "support/revocation_management.rs"]
mod revocation_management;

use evo_core::{Error, Role};
use evo_engine::dispatch::{
    ManagementCancelArrival, ManagementJobState, ManagementResultV2, ManagementRevocationResultV2,
    ManagementRevocationSourceKind,
};
use evo_storage::lifecycle::CleanupState;
use revocation_management::{
    Fixture, REVOKE_SCHEMA, context, continue_payload, fact, import_source, revoke_payload,
    seeded_job,
};
use serde_json::{Value, json};

const OPERATION: &str = "source.revoke";

/// The typed result of a succeeded revocation job.
fn revoked(
    status: &Value,
) -> (
    ManagementRevocationSourceKind,
    String,
    String,
    u64,
    CleanupState,
) {
    assert_eq!(status["state"], json!("succeeded"), "{status}");
    assert_eq!(status["step"], json!("source_revoked"));
    assert_eq!(status["error_code"], Value::Null);
    let Some(ManagementResultV2::Revocation(ManagementRevocationResultV2::SourceRevoked {
        source_kind,
        source_id,
        cleanup_job_id,
        watermark_seq,
        cleanup_state,
    })) = serde_json::from_value(status["result"].clone()).unwrap()
    else {
        panic!("expected a source revocation result: {status}")
    };
    (
        source_kind,
        source_id,
        cleanup_job_id,
        watermark_seq,
        cleanup_state,
    )
}

#[tokio::test]
async fn the_revocation_commits_its_facts_and_names_the_cleanup() {
    let fixture = Fixture::new().await;
    fixture.graph("source").await;
    let status = fixture
        .run_job(OPERATION, revoke_payload("revoke-1", "run", "source"))
        .await;
    let (kind, id, cleanup_job_id, seq, state) = revoked(&status);
    assert_eq!(
        (kind, id.as_str()),
        (ManagementRevocationSourceKind::Run, "source")
    );
    assert_eq!(state, CleanupState::Pending);
    let snapshot = fixture.snapshot();
    assert_eq!(snapshot["watermark"], json!([[seq]]));
    assert_eq!(
        snapshot["tombstones"],
        json!([["source", "run", "management_source_revoke", seq]])
    );
    assert_eq!(
        snapshot["jobs"],
        json!([[cleanup_job_id, "run", "source", seq, "pending", 0]])
    );
    assert_eq!(snapshot["frontier"].as_array().unwrap().len(), 3);
    assert_eq!(
        serde_json::to_value(&status["committed_side_effects"]).unwrap(),
        json!([{
            "kind": "source_revoked",
            "source_kind": "run",
            "source_id": "source",
            "cleanup_job_id": cleanup_job_id,
            "watermark_seq": seq,
        }])
    );
    // The result carries no reason, digest or diagnostic text.
    let text = status["result"].to_string();
    assert!(!text.contains("management_source_revoke") && !text.contains("digest"));
}

#[tokio::test]
async fn a_replay_or_a_new_key_never_raises_the_watermark_twice() {
    let fixture = Fixture::new().await;
    fixture.run("source").await;
    let original = fixture
        .run_job(OPERATION, revoke_payload("revoke-1", "run", "source"))
        .await;
    let (_, _, cleanup_job_id, seq, _) = revoked(&original);
    let after = fixture.snapshot();

    let replay = fixture
        .submit(OPERATION, revoke_payload("revoke-1", "run", "source"))
        .await
        .unwrap();
    assert_eq!(replay.identity().id, original["id"].as_str().unwrap());
    assert_eq!(fixture.snapshot(), after);

    // Another key revokes the same source again: the existing cleanup comes
    // back and nothing of the revocation is written.
    let again = fixture
        .run_job(OPERATION, revoke_payload("revoke-2", "run", "source"))
        .await;
    assert_ne!(again["id"], original["id"]);
    let (_, _, again_job, again_seq, _) = revoked(&again);
    assert_eq!((again_job, again_seq), (cleanup_job_id, seq));
    assert_eq!(fixture.snapshot(), after);
}

#[tokio::test]
async fn a_missing_source_or_a_kind_conflict_writes_no_revocation() {
    let fixture = Fixture::new().await;
    let before = fixture.snapshot();
    let missing = fixture
        .run_job(OPERATION, revoke_payload("missing", "run", "absent"))
        .await;
    assert_eq!(missing["state"], json!("failed"), "{missing}");
    assert_eq!(missing["error_code"], json!("not_found"));
    assert_eq!(missing["result"], Value::Null);
    // plan2:D-119: submitting the management job is this empty namespace's
    // first real write and initializes the level-0 watermark row (seq = 0),
    // while writing zero revocation tombstones, jobs, frontier, or events.
    let mut expected_after_missing = before.clone();
    expected_after_missing["watermark"] = json!([[0]]);
    assert_eq!(fixture.snapshot(), expected_after_missing);

    // A run and an artifact share one id; the run is revoked first.
    fixture.run("shared").await;
    fixture
        .put("artifact", "shared", &fact("shared"), &[])
        .await;
    revoked(
        &fixture
            .run_job(OPERATION, revoke_payload("shared-run", "run", "shared"))
            .await,
    );
    let after = fixture.snapshot();
    let conflict = fixture
        .run_job(
            OPERATION,
            revoke_payload("shared-artifact", "artifact", "shared"),
        )
        .await;
    assert_eq!(conflict["state"], json!("failed"), "{conflict}");
    assert_eq!(conflict["error_code"], json!("conflict"));
    assert_eq!(fixture.snapshot(), after);

    // An artifact that is not a strict import_source is not revocable.
    fixture.put("artifact", "plain", &fact("plain"), &[]).await;
    let with_plain = fixture.snapshot();
    let plain = fixture
        .run_job(OPERATION, revoke_payload("plain", "artifact", "plain"))
        .await;
    assert_eq!(plain["state"], json!("failed"), "{plain}");
    assert_eq!(plain["error_code"], json!("invalid_input"));
    assert_eq!(fixture.snapshot(), with_plain);
}

#[tokio::test]
async fn an_import_source_artifact_is_revocable() {
    let fixture = Fixture::new().await;
    fixture
        .put(
            "artifact",
            "imported",
            &import_source("imported", fixture.admin.actor()),
            &[],
        )
        .await;
    let status = fixture
        .run_job(OPERATION, revoke_payload("import", "artifact", "imported"))
        .await;
    let (kind, id, cleanup_job_id, seq, _) = revoked(&status);
    assert_eq!(
        (kind, id.as_str()),
        (ManagementRevocationSourceKind::Artifact, "imported")
    );
    let snapshot = fixture.snapshot();
    assert_eq!(
        snapshot["tombstones"],
        json!([["imported", "artifact", "management_source_revoke", seq]])
    );
    assert_eq!(
        snapshot["jobs"],
        json!([[cleanup_job_id, "artifact", "imported", seq, "pending", 0]])
    );
}

#[tokio::test]
async fn the_revocation_and_the_terminal_job_state_share_one_commit() {
    let fixture = Fixture::new().await;
    fixture.run("source").await;
    let before = fixture.snapshot();
    fixture.sqlite(
        "import sqlite3,sys\nc=sqlite3.connect(sys.argv[1], timeout=30)\nc.execute(\"CREATE TRIGGER stop_revoke_finish BEFORE INSERT ON objects WHEN NEW.id LIKE 'management-job-%' AND json_extract(NEW.body,'$.state')='succeeded' BEGIN SELECT RAISE(ABORT,'injected-job-stop'); END\")\nc.commit()\nprint('ok')",
    );
    let failed = fixture
        .run_job(OPERATION, revoke_payload("atomic-1", "run", "source"))
        .await;
    assert_eq!(failed["state"], json!("failed"), "{failed}");
    assert_eq!(failed["error_code"], json!("internal_error"));
    assert_eq!(failed["result"], Value::Null);
    assert_eq!(fixture.snapshot(), before, "no tombstone, watermark or row");
    fixture.sqlite(
        "import sqlite3,sys\nc=sqlite3.connect(sys.argv[1], timeout=30)\nc.execute('DROP TRIGGER stop_revoke_finish')\nc.commit()\nprint('ok')",
    );
    revoked(
        &fixture
            .run_job(OPERATION, revoke_payload("atomic-2", "run", "source"))
            .await,
    );
}

#[tokio::test]
async fn the_cleanup_never_redacts_its_own_inputs_but_redacts_a_dependent_one() {
    let fixture = Fixture::new().await;
    let facts = fixture.graph("source").await;
    // Positive control: a drift request whose private input depends on two
    // facts of the source (it fails on its own; its input edges stay).
    let drift = fixture
        .run_job(
            "monitoring.drift.record",
            json!({
                "schema_version": "rsia.management.monitoring_drift_record.v1",
                "request_key": "dependent",
                "previous_environment_id": facts[0],
                "current_environment_id": facts[1],
                "scope_id": facts[2],
                "reason": "fixture dependent",
            }),
        )
        .await;
    let drift_input = drift["private_input_ref"].as_str().unwrap().to_owned();
    let revoke = fixture
        .run_job(OPERATION, revoke_payload("revoke", "run", "source"))
        .await;
    let (_, _, cleanup_job_id, _, _) = revoked(&revoke);
    let mut last = Value::Null;
    for key in 0..20 {
        last = fixture
            .run_job(
                "cleanup.continue",
                continue_payload(&format!("page-{key}"), &cleanup_job_id, 1000),
            )
            .await;
        if last["result"]["cleanup_state"] == json!("complete") {
            break;
        }
    }
    assert_eq!(last["result"]["cleanup_state"], json!("complete"), "{last}");
    let schema = |value: Option<Value>| value.unwrap()["schema_version"].clone();
    assert_eq!(
        schema(fixture.get("artifact", &drift_input).await),
        json!("rsia.redacted.v1")
    );
    for fact_id in &facts {
        assert_eq!(
            schema(fixture.get("artifact", fact_id).await),
            json!("rsia.redacted.v1")
        );
    }
    for job in [&revoke, &last] {
        let input = job["private_input_ref"].as_str().unwrap();
        assert_ne!(
            schema(fixture.get("artifact", input).await),
            json!("rsia.redacted.v1"),
            "{input}"
        );
        let id = job["id"].as_str().unwrap();
        let read = fixture.terminal(id).await;
        assert_eq!(read["state"], json!("succeeded"));
        assert_eq!(read["result"], job["result"]);
    }
}

#[tokio::test]
async fn the_revocation_role_and_wire_are_strict() {
    let fixture = Fixture::new().await;
    fixture.run("source").await;
    let before = fixture.snapshot();
    for role in [Role::Worker, Role::Host, Role::Evaluator] {
        let refused = fixture
            .dispatcher
            .submit(
                &context("someone", role),
                OPERATION,
                revoke_payload("role", "run", "source"),
            )
            .await;
        assert!(matches!(refused, Err(Error::Forbidden)), "{role:?}");
    }
    let mut reason = revoke_payload("wire", "run", "source");
    reason["reason"] = json!("free text");
    let mut actor = revoke_payload("wire", "run", "source");
    actor["actor"] = json!("admin");
    let mut watermark = revoke_payload("wire", "run", "source");
    watermark["revoke_watermark"] = json!(1);
    let mut missing = revoke_payload("wire", "run", "source");
    missing.as_object_mut().unwrap().remove("source_id");
    for payload in [
        reason,
        actor,
        watermark,
        missing,
        revoke_payload("wire", "trace", "source"),
        revoke_payload("wire", "Run", "source"),
    ] {
        let refused = fixture.submit(OPERATION, payload.clone()).await;
        assert!(
            matches!(&refused, Err(Error::Invalid(message)) if message == "invalid management payload"),
            "{payload}: {refused:?}"
        );
    }
    let mut schema = revoke_payload("wire", "run", "source");
    schema["schema_version"] = json!(REVOKE_SCHEMA.replace(".v1", ".v2"));
    let refused = fixture.submit(OPERATION, schema).await;
    assert!(
        matches!(&refused, Err(Error::Invalid(message)) if message == "unsupported management payload schema"),
        "{refused:?}"
    );
    let refused = fixture
        .submit(OPERATION, revoke_payload("wire", "run", "bad id!"))
        .await;
    assert!(matches!(refused, Err(Error::Invalid(_))), "{refused:?}");
    assert_eq!(fixture.snapshot(), before);
    let mut session = fixture.store.session().await.unwrap();
    let jobs: Vec<Value> = session.list(&fixture.admin, "job").await.unwrap();
    assert!(jobs.is_empty(), "{jobs:?}");
    session.commit().await.unwrap();
}

#[tokio::test]
async fn cancelling_before_the_effect_writes_no_revocation() {
    let fixture = Fixture::new().await;
    fixture.run("source").await;
    let before = fixture.snapshot();
    let job = seeded_job(
        &fixture.admin,
        OPERATION,
        "cancel-before",
        ManagementJobState::Queued,
    );
    fixture.put_job(&job).await;
    let cancelled = fixture
        .dispatcher
        .cancel(&fixture.admin, &job.id)
        .await
        .unwrap();
    assert_eq!(cancelled.identity().state, ManagementJobState::Cancelled);
    assert_eq!(
        cancelled.cancel_arrival(),
        Some(ManagementCancelArrival::BeforeSideEffect)
    );
    assert!(cancelled.result().is_none());
    assert_eq!(fixture.snapshot(), before);
}

#[tokio::test]
async fn cancelling_after_the_effect_keeps_the_revocation_and_its_cleanup_continues() {
    let fixture = Fixture::new().await;
    fixture.graph("source").await;
    let completed = fixture
        .run_job(OPERATION, revoke_payload("revoke", "run", "source"))
        .await;
    let (_, _, cleanup_job_id, _, _) = revoked(&completed);
    let after = fixture.snapshot();
    let id = completed["id"].as_str().unwrap();
    let cancelled = fixture.dispatcher.cancel(&fixture.admin, id).await.unwrap();
    assert_eq!(cancelled.identity().state, ManagementJobState::Succeeded);
    assert!(cancelled.cancel_requested());
    assert_eq!(
        cancelled.cancel_arrival(),
        Some(ManagementCancelArrival::AfterSideEffect)
    );
    assert_eq!(
        serde_json::to_value(cancelled.result()).unwrap(),
        completed["result"]
    );
    assert_eq!(fixture.snapshot(), after, "the revocation is never undone");
    // Cancelling the request never cancels the cleanup it opened.
    let page = fixture
        .run_job(
            "cleanup.continue",
            continue_payload("after-cancel", &cleanup_job_id, 1),
        )
        .await;
    assert_eq!(page["state"], json!("succeeded"), "{page}");
    assert_eq!(page["result"]["cleanup_state"], json!("running"));
}

#[tokio::test]
async fn a_restarted_running_revocation_fails_closed_without_draining() {
    let fixture = Fixture::new().await;
    fixture.run("source").await;
    let before = fixture.snapshot();
    let job = seeded_job(
        &fixture.admin,
        OPERATION,
        "restarted",
        ManagementJobState::Running,
    );
    fixture.put_job(&job).await;
    // A new process owns the data directory: the Running job left no effect,
    // so recovery reads NotCommitted and fails it closed, never Draining.
    let restarted = evo_engine::dispatch::ManagementDispatcher::new(
        fixture.store.clone(),
        vec![fixture.admin.clone()],
    )
    .unwrap();
    assert_eq!(restarted.recover_pending().await.unwrap(), 1);
    let failed = fixture.terminal(&job.id).await;
    assert_eq!(failed["state"], json!("failed"), "{failed}");
    assert_eq!(failed["step"], json!("worker_exited_before_commit"));
    assert_eq!(failed["error_code"], json!("management_worker_exited"));
    assert_eq!(failed["result"], Value::Null);
    assert_eq!(fixture.snapshot(), before);
}

/// R10 §1.5.1, V101.b: the handler never sets Draining itself, but a cancel of
/// a claimed job goes through the generic cancel path and is Draining until
/// recovery observes the exited worker: it proved no effect, so the job lands
/// on Cancelled with no business row written.
#[tokio::test]
async fn cancelling_a_running_revocation_drains_until_recovery_cancels_it() {
    let fixture = Fixture::new().await;
    fixture.run("source").await;
    let before = fixture.snapshot();
    let job = seeded_job(
        &fixture.admin,
        OPERATION,
        "cancel-running",
        ManagementJobState::Running,
    );
    fixture.put_job(&job).await;
    let draining = fixture
        .dispatcher
        .cancel(&fixture.admin, &job.id)
        .await
        .unwrap();
    assert_eq!(draining.identity().state, ManagementJobState::Draining);
    assert!(draining.cancel_requested());
    let restarted = evo_engine::dispatch::ManagementDispatcher::new(
        fixture.store.clone(),
        vec![fixture.admin.clone()],
    )
    .unwrap();
    assert_eq!(restarted.recover_pending().await.unwrap(), 1);
    let landed = tokio::time::timeout(std::time::Duration::from_secs(90), async {
        loop {
            let job = fixture
                .dispatcher
                .status(&fixture.admin, &job.id)
                .await
                .unwrap();
            if job.identity().state != ManagementJobState::Draining {
                break job;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the cancelled job leaves Draining");
    assert_eq!(
        landed.identity().state,
        ManagementJobState::Cancelled,
        "{:?}",
        serde_json::to_value(&landed).unwrap()
    );
    assert_eq!(
        landed.cancel_arrival(),
        Some(ManagementCancelArrival::BeforeSideEffect)
    );
    assert!(landed.result().is_none());
    assert_eq!(
        fixture.snapshot(),
        before,
        "no tombstone, watermark or cleanup row"
    );
}

/// A memory record with a chosen id, in a bank of this namespace.
async fn put_memory_record(store: &evo_storage::Store, database: &std::path::Path, id: &str) {
    use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind};
    use evo_storage::sqlx::{self, Connection};
    let mut session = store.session().await.unwrap();
    let request = CreateBankRequest {
        request_key: "memory-bank".into(),
        repo_id: "repo".into(),
        bank_label: "main".into(),
        data_use: DataUse::Development,
    };
    let admin =
        evo_core::Context::new(revocation_management::NS, "admin", evo_core::Role::Admin).unwrap();
    let bank = session
        .create_memory_bank(&admin, InstanceKind::PersistentDev, &request)
        .await
        .unwrap();
    session.commit().await.unwrap();
    let mut connection =
        sqlx::SqliteConnection::connect(&format!("sqlite://{}", database.display()))
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,state,narrative_summary,content_sha256,run_id,commit_seq,created_at_ms) VALUES(?,?,'lineage',?,'project','working_fact','active','summary',?,'run',1,0)",
    )
    .bind(id)
    .bind(bank.bank_id)
    .bind("a".repeat(64))
    .bind("b".repeat(64))
    .execute(&mut connection)
    .await
    .unwrap();
    sqlx::query("UPDATE memory_banks SET current_seq=1,record_count=1,active_count=1")
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
}

#[tokio::test]
async fn a_memory_record_is_revoked_and_its_text_is_cleared() {
    use evo_storage::sqlx::{self, Connection};
    let fixture = Fixture::new().await;
    let record = format!("rec_{}", "a".repeat(32));
    put_memory_record(&fixture.store, &fixture.database, &record).await;
    let status = fixture
        .run_job(
            OPERATION,
            revoke_payload("revoke-record", "memory_record", &record),
        )
        .await;
    let (kind, id, cleanup_job_id, _, _) = revoked(&status);
    assert_eq!(
        (kind, id.as_str()),
        (
            ManagementRevocationSourceKind::MemoryRecord,
            record.as_str()
        )
    );
    let mut last = Value::Null;
    for key in 0..20 {
        last = fixture
            .run_job(
                "cleanup.continue",
                continue_payload(&format!("record-page-{key}"), &cleanup_job_id, 16),
            )
            .await;
        assert_eq!(
            last["result"]["source_kind"],
            json!("memory_record"),
            "{last}"
        );
        if last["result"]["cleanup_state"] == json!("complete") {
            break;
        }
    }
    assert_eq!(last["result"]["cleanup_state"], json!("complete"), "{last}");
    let mut connection =
        sqlx::SqliteConnection::connect(&format!("sqlite://{}", fixture.database.display()))
            .await
            .unwrap();
    let (state, summary): (String, Option<String>) =
        sqlx::query_as("SELECT state,narrative_summary FROM memory_records WHERE record_id=?")
            .bind(&record)
            .fetch_one(&mut connection)
            .await
            .unwrap();
    assert_eq!(state, "revoked");
    assert_ne!(summary.as_deref(), Some("summary"));
}

/// Extracts the brace-delimited body of a named `fn` item from Rust source.
fn extract_fn_block(source: &str, signature_prefix: &str) -> Result<String, String> {
    let start = source
        .find(signature_prefix)
        .ok_or_else(|| format!("missing function signature `{signature_prefix}`"))?;
    let brace_rel = source[start..]
        .find('{')
        .ok_or_else(|| format!("missing opening brace for `{signature_prefix}`"))?;
    let body_start = start + brace_rel;
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut i = body_start;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(source[start..=i].to_owned());
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(format!("unbalanced braces for `{signature_prefix}`"))
}

/// Machine-verifies the exact two `main@df5fc78` refusal predicates in
/// `crates/evo-storage/src/lifecycle.rs` (plan2:A1-19, plan2:D-114):
///
/// 1. `validate_source` accepted only `source.kind == "run"` or `"artifact"`
///    and returned `Error::Invalid(...)` (mapped to HTTP 400 `invalid_input`)
///    for `"memory_record"`.
/// 2. `begin_revoke_in_session` looked up sources only in `objects` and for
///    `source.kind == "artifact"` accepted only strict E16 `import_source`
///    artifacts (`registered_import_source`), returning `Error::Invalid(...)`
///    for a `trusted_host_snapshot` service run.
fn verify_df5fc78_lifecycle_baseline(source: &str) -> Result<(), String> {
    let compact = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");

    if source.contains("\"memory_record\"") {
        return Err("baseline lifecycle.rs unexpectedly mentions \"memory_record\"".into());
    }
    if source.contains("registered_memory_record_in_tx")
        || source.contains("valid_service_run_source")
        || source.contains("ServiceRunStrict")
    {
        return Err(
            "baseline lifecycle.rs unexpectedly contains Phase-2 revocation helpers".into(),
        );
    }

    let validate_fn = compact(&extract_fn_block(source, "fn validate_source(")?);
    if !validate_fn.contains("if source.kind != \"run\" && source.kind != \"artifact\"") {
        return Err("baseline validate_source guard differs from run|artifact allowlist".into());
    }
    if !validate_fn.contains(
        "return Err(Error::Invalid( \"initial E08 revoke source must be a run or strict E16 import_source artifact\".into(), ));",
    ) {
        return Err("baseline validate_source did not return expected Error::Invalid".into());
    }

    let begin_fn = compact(&extract_fn_block(
        source,
        "pub async fn begin_revoke_in_session(",
    )?);
    if !begin_fn
        .contains("let existing_source = session.object_row(ctx, &source.kind, &source.id).await?;")
    {
        return Err(
            "baseline begin_revoke_in_session did not look up source only in objects".into(),
        );
    }
    if !begin_fn.contains("if source.kind == \"artifact\"") {
        return Err("baseline begin_revoke_in_session missing artifact guard".into());
    }
    if !begin_fn.contains("registered_import_source(ctx.namespace(), &source, value)") {
        return Err(
            "baseline begin_revoke_in_session missing strict E16 import_source check".into(),
        );
    }
    if !begin_fn.contains(
        "return Err(Error::Invalid( \"only a strict E16 import_source artifact is a revocable source\".into(), ));",
    ) {
        return Err(
            "baseline begin_revoke_in_session did not return expected Error::Invalid for non-E16 artifact"
                .into(),
        );
    }
    Ok(())
}

#[test]
fn baseline_df5fc78_predicate_checker_rejects_drifted_source() {
    let valid_baseline = r#"
        pub async fn begin_revoke_in_session(ctx: &Context, session: &mut Session, source: TypedObjectRef) -> Result<()> {
            let existing_source = session.object_row(ctx, &source.kind, &source.id).await?;
            if source.kind == "artifact" {
                let row = existing_source.ok_or(Error::NotFound)?;
                if !parse_strict_json(&row.body).ok().as_ref().is_some_and(|value| registered_import_source(ctx.namespace(), &source, value)) {
                    return Err(Error::Invalid(
                        "only a strict E16 import_source artifact is a revocable source".into(),
                    ));
                }
            }
            Ok(())
        }
        fn validate_source(source: &TypedObjectRef) -> Result<()> {
            if source.kind != "run" && source.kind != "artifact" {
                return Err(Error::Invalid(
                    "initial E08 revoke source must be a run or strict E16 import_source artifact".into(),
                ));
            }
            identifier(&source.id)
        }
    "#;
    verify_df5fc78_lifecycle_baseline(valid_baseline).unwrap();

    for (label, mutated) in [
        (
            "allows_memory_record",
            valid_baseline.replace(
                "source.kind != \"artifact\"",
                "source.kind != \"artifact\" && source.kind != \"memory_record\"",
            ),
        ),
        (
            "uses_service_run_helper",
            valid_baseline.replace(
                "registered_import_source(ctx.namespace(), &source, value)",
                "valid_service_run_source(value)",
            ),
        ),
        (
            "returns_not_found_instead_of_invalid",
            valid_baseline.replace(
                "Err(Error::Invalid(\n                    \"initial E08",
                "Err(Error::NotFound); // \"initial E08",
            ),
        ),
        (
            "accepts_service_run_in_artifact_error",
            valid_baseline.replace(
                "only a strict E16 import_source artifact is a revocable source",
                "only a strict E16 import_source artifact or a service run is a revocable source",
            ),
        ),
    ] {
        assert!(
            verify_df5fc78_lifecycle_baseline(&mutated).is_err(),
            "baseline checker failed to reject mutation `{label}`"
        );
    }
}

/// Automated `main@df5fc78` baseline comparison for direct `source.revoke`
/// entries (plan2:A1-19, plan2:D-114).
///
/// Rationale for git-object verification instead of building a second binary at
/// `df5fc78` inside `cargo test`: offline test execution cannot fetch crates,
/// shares the active Cargo lock, and compiling a second historical workspace
/// target tree would consume multi-GiB disk on constrained hosts. Because every
/// workspace checkout and CI job (`fetch-depth: 0`) preserves full commit
/// ancestry, this test machine-verifies the exact `df5fc78` refusal predicates
/// from local git object storage and contrasts them against live `HEAD`
/// behavior on the same two source types.
#[tokio::test]
async fn baseline_df5fc78_refused_direct_memory_record_and_service_run_revoke() {
    use std::path::Path;
    use std::process::Command;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ancestor = Command::new("git")
        .current_dir(&repo_root)
        .args(["merge-base", "--is-ancestor", "df5fc78", "HEAD"])
        .status()
        .expect("run git merge-base");
    assert!(
        ancestor.success(),
        "expected df5fc78 to be an ancestor of HEAD in full-history checkout"
    );

    let baseline_file = Command::new("git")
        .current_dir(&repo_root)
        .args(["show", "df5fc78:crates/evo-storage/src/lifecycle.rs"])
        .output()
        .expect("run git show df5fc78:crates/evo-storage/src/lifecycle.rs");
    assert!(
        baseline_file.status.success(),
        "git show df5fc78 failed: {}",
        String::from_utf8_lossy(&baseline_file.stderr)
    );
    let baseline_src = String::from_utf8(baseline_file.stdout).expect("UTF-8 lifecycle.rs");
    verify_df5fc78_lifecycle_baseline(&baseline_src)
        .expect("df5fc78 lifecycle.rs baseline predicates must hold");

    // Live HEAD contrast on ManagementDispatcher:
    // 1. Unknown source_kind still fails with Error::Invalid (HTTP 400 invalid_input),
    //    matching the error variant df5fc78 returned for `memory_record`.
    let fixture = Fixture::new().await;
    let before = fixture.snapshot();
    let unknown_err = fixture
        .dispatcher
        .submit(
            &fixture.admin,
            OPERATION,
            revoke_payload("bad-kind", "unknown_kind", "id-1"),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(unknown_err, Error::Invalid(_)),
        "expected Error::Invalid (400 invalid_input), got {unknown_err:?}"
    );
    assert_eq!(fixture.snapshot(), before);

    // 2. On HEAD, both `memory_record` and a `trusted_host_snapshot` service
    //    run (`source_kind = "artifact"`) succeed and complete cleanup.
    let record_id = format!("rec_{}", "b".repeat(32));
    put_memory_record(&fixture.store, &fixture.database, &record_id).await;
    let rec_status = fixture
        .run_job(
            OPERATION,
            revoke_payload("head-revoke-mem", "memory_record", &record_id),
        )
        .await;
    let (rec_kind, rec_got, rec_cleanup_id, _, _) = revoked(&rec_status);
    assert_eq!(rec_kind, ManagementRevocationSourceKind::MemoryRecord);
    assert_eq!(rec_got, record_id);

    let service_run_id = "svc-run-baseline-contrast-1";
    {
        let mut session = fixture.store.session().await.unwrap();
        session
            .put(
                &fixture.admin,
                "artifact",
                service_run_id,
                fixture.admin.actor(),
                &json!({
                    "id": service_run_id,
                    "owner": "agent",
                    "goal": "baseline contrast goal",
                    "snapshot_id": "snap-baseline-1",
                    "improver_version": "unavailable",
                    "capabilities": ["fs_read"],
                    "status": "prepared",
                    "source": "trusted_host_snapshot",
                    "created_at": 1
                }),
            )
            .await
            .unwrap();
        session
            .put_edge(
                &fixture.admin,
                "artifact",
                service_run_id,
                "artifact",
                "snap-baseline-1",
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
    }
    let run_status = fixture
        .run_job(
            OPERATION,
            revoke_payload("head-revoke-svc-run", "artifact", service_run_id),
        )
        .await;
    let (run_kind, run_got, run_cleanup_id, _, _) = revoked(&run_status);
    assert_eq!(run_kind, ManagementRevocationSourceKind::Artifact);
    assert_eq!(run_got, service_run_id);

    for (prefix, job_id) in [("rec", rec_cleanup_id), ("svc", run_cleanup_id)] {
        let mut last = Value::Null;
        for step in 0..20 {
            last = fixture
                .run_job(
                    "cleanup.continue",
                    continue_payload(&format!("contrast-{prefix}-{step}"), &job_id, 16),
                )
                .await;
            if last["result"]["cleanup_state"] == json!("complete") {
                break;
            }
        }
        assert_eq!(last["result"]["cleanup_state"], json!("complete"), "{last}");
    }
}
