//! Integration tests for synchronous command `findings.ack`
//! (`plan2:AM-07`, `plan2:AM-54`, `plan2:D-95`, `plan2:D-111`, `plan2:D-121`,
//! `plan2:H3-04`, `plan2:P1-3`).

use evo_core::capacity::CapacityLimits;
use evo_core::clock::Clock;
use evo_core::{Context, Error, Role, hash};
use evo_engine::dispatch::{
    CommandError, ManagementDispatcher, ManagementJobState, ManagementJobV2, ManagementOutcome,
    ViewContext,
};
use evo_engine::release_store::{
    PERSISTENT_RELEASE_SCHEMA, PersistentRelease, PersistentReleaseState,
};
use evo_storage::lifecycle::{BackupManifest, BackupName};
use evo_storage::views::{FINDING_ACK_SCHEMA, FindingAckRecord};
use evo_storage::{Store, sqlx};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;

const NS: &str = "findings-ack-ns";
const OTHER_NS: &str = "findings-ack-other";
const RESTORE_SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/restore_backup.py"
);

fn ctx(actor: &str, role: Role) -> Context {
    Context::new(NS, actor, role).unwrap()
}

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

async fn call_ack(
    dispatcher: &ManagementDispatcher,
    caller: &Context,
    payload: Value,
) -> std::result::Result<Value, CommandError> {
    match dispatcher.execute(caller, "findings.ack", payload).await? {
        ManagementOutcome::Command(val) => Ok(val),
        ManagementOutcome::Job(_) => panic!("findings.ack must be a synchronous command"),
    }
}

async fn call_findings_view_in(
    dispatcher: &ManagementDispatcher,
    namespace: &str,
    body: Value,
) -> Value {
    let raw = serde_json::to_vec(&body).unwrap();
    let vctx = ViewContext::new(namespace).unwrap();
    dispatcher
        .execute_view(&vctx, "view.findings.list", &body, raw.len())
        .await
        .unwrap()
}

async fn call_findings_view(dispatcher: &ManagementDispatcher, body: Value) -> Value {
    call_findings_view_in(dispatcher, NS, body).await
}

async fn persistent_snapshot(db_path: &Path) -> Vec<(String, i64, String)> {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap();
    let mut out = Vec::new();
    for (table, sql) in [
        (
            "objects",
            "SELECT namespace || '|' || kind || '|' || id || '|' || owner || '|' || body FROM objects ORDER BY namespace, kind, id",
        ),
        (
            "audit",
            "SELECT CAST(seq AS TEXT) || '|' || namespace || '|' || payload || '|' || digest FROM audit ORDER BY seq",
        ),
        (
            "idempotency",
            "SELECT namespace || '|' || actor || '|' || operation || '|' || request_key || '|' || response FROM idempotency ORDER BY namespace, actor, operation, request_key",
        ),
    ] {
        let rows: Vec<String> = sqlx::query_scalar(sql).fetch_all(&pool).await.unwrap();
        out.push((
            table.into(),
            rows.len() as i64,
            hash(rows.join("\n").as_bytes()),
        ));
    }
    pool.close().await;
    out
}

async fn data_version(db_path: &Path) -> i64 {
    use sqlx::Connection;
    let mut conn =
        sqlx::SqliteConnection::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
            .await
            .unwrap();
    let v: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    v
}

async fn seed_rolled_back_releases(store: &Store, admin: &Context, count: usize, prefix: &str) {
    let mut session = store.session().await.unwrap();
    for i in 1..=count {
        let id = format!("{prefix}-{i:03}");
        let rel = PersistentRelease {
            id: id.clone(),
            schema_version: PERSISTENT_RELEASE_SCHEMA.into(),
            candidate_id: format!("cand-{prefix}-{i:03}"),
            bundle_digest: d(&format!("bundle-{prefix}-{i}")),
            environment_digest: d("env"),
            profile_id: format!("prof-{prefix}"),
            parent_digest: d("parent"),
            baseline_bundle_digest: d("baseline"),
            report_id: format!("rep-{prefix}-{i:03}"),
            report_digest: d(&format!("repd-{prefix}-{i}")),
            proposer_actor: "worker-1".into(),
            evaluator_actor: "eval-1".into(),
            approved_by: admin.actor().into(),
            expected_parent_release_id: None,
            expected_pointer_epoch: u64::try_from(i).unwrap(),
            state: PersistentReleaseState::RolledBack,
            delivery_environment_digest: None,
        };
        session
            .put(admin, "release", &id, admin.actor(), &rel)
            .await
            .unwrap();
    }
    session.commit().await.unwrap();
}

async fn seed_fresh_backup_job(store: &Store, admin: &Context, now_s: i64) {
    let mut session = store.session().await.unwrap();
    let job = ManagementJobV2 {
        id: "job-backup-fresh".into(),
        schema_version: "rsia.management_job.v2".into(),
        operation: "backup.create".into(),
        request_key: "rk-backup-fresh".into(),
        payload_digest: d("backup-fresh"),
        owner_actor: admin.actor().into(),
        owner_role: Role::Admin,
        state: ManagementJobState::Succeeded,
        step: "done".into(),
        private_input_ref: "in-backup-fresh".into(),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: None,
        lease_until: 0,
        generation: 0,
        diagnostics: Vec::new(),
        created_at: now_s - 5,
        finished_at: Some(now_s - 4),
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest: None,
        routing_model_digest: None,
        development_control_id: None,
    };
    session
        .put(admin, "job", &job.id, admin.actor(), &job)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn seed_blocked_job(
    store: &Store,
    admin: &Context,
    job_id: &str,
    operation: &str,
    created_at_s: i64,
    state: ManagementJobState,
) {
    let mut session = store.session().await.unwrap();
    let job = ManagementJobV2 {
        id: job_id.into(),
        schema_version: "rsia.management_job.v2".into(),
        operation: operation.into(),
        request_key: format!("rk-{job_id}"),
        payload_digest: d(job_id),
        owner_actor: admin.actor().into(),
        owner_role: Role::Admin,
        state,
        step: "blocked".into(),
        private_input_ref: format!("in-{job_id}"),
        result: None,
        error_code: Some("blocked_feature".into()),
        cancel_requested: false,
        lease_token: None,
        lease_until: 0,
        generation: 0,
        diagnostics: Vec::new(),
        created_at: created_at_s,
        finished_at: None,
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest: None,
        routing_model_digest: None,
        development_control_id: None,
    };
    session
        .put(admin, "job", &job.id, admin.actor(), &job)
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn bulk_insert_stale_acks(db_path: &Path, namespace: &str, count: usize, created_at_ms: i64) {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    for i in 0..count {
        let key = format!("{i:032x}");
        let id = format!("fack-{key}");
        let body = serde_json::to_string(&FindingAckRecord {
            schema_version: FINDING_ACK_SCHEMA.into(),
            id: id.clone(),
            finding_key: key,
            kind: "rollback_recorded".into(),
            actor: "admin-1".into(),
            note_sha256: None,
            created_at_ms,
        })
        .unwrap();
        sqlx::query(
            "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?1,'artifact',?2,'admin-1',?3,1)",
        )
        .bind(namespace)
        .bind(&id)
        .bind(&body)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    pool.close().await;
}

async fn count_ack_objects(db_path: &Path) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects WHERE kind='artifact' AND id >= 'fack-' AND id < 'fack.'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    n
}

async fn count_ack_objects_in(db_path: &Path, namespace: &str) -> i64 {
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM objects WHERE namespace = ?1 AND kind='artifact' AND id >= 'fack-' AND id < 'fack.'",
    )
    .bind(namespace)
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    n
}

fn assert_ack_response_schema(resp: &Value, expected_replayed: bool) {
    let obj = resp.as_object().expect("response object");
    assert_eq!(obj.len(), 2);
    assert_eq!(obj["replayed"], Value::Bool(expected_replayed));
    let ack = obj["ack"].as_object().expect("ack object");
    assert_eq!(ack.len(), 7, "exact 7 keys in rsia.finding_ack.v1: {ack:?}");
    assert_eq!(ack["schema_version"], FINDING_ACK_SCHEMA);
    let key = ack["finding_key"].as_str().unwrap();
    assert!(is_hex32(key), "invalid finding_key: {key}");
    assert_eq!(ack["id"].as_str().unwrap(), format!("fack-{key}"));
    assert!(ack["kind"].is_string());
    assert!(ack["actor"].is_string());
    assert!(
        ack.contains_key("note_sha256"),
        "note_sha256 key must never be omitted"
    );
    if let Some(s) = ack["note_sha256"].as_str() {
        assert!(is_hex64(s));
    } else {
        assert!(ack["note_sha256"].is_null());
    }
    assert!(ack["created_at_ms"].is_i64());
}

#[tokio::test]
async fn findings_ack_writes_record_audit_replays_zero_write_and_reflects_in_view_and_backup_restore()
 {
    let guard = tempfile::Builder::new()
        .permissions(<std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700))
        .tempdir()
        .unwrap();
    let root = guard.path().canonicalize().unwrap();
    let db_path = root.join("rsia.sqlite3");
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&db_path)
            .unwrap();
    }
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let mut s = store.session().await.unwrap();
    s.bump_watermark(&admin, &d("wm-ack-init")).await.unwrap();
    s.commit().await.unwrap();

    let now_s = store.now().unwrap();
    seed_fresh_backup_job(&store, &admin, now_s).await;
    // Seed 15 rolled_back releases so the 15th is truncated by view.findings.list (cap 14)
    // yet STILL in the uncapped candidate set for findings.ack (plan2:H3-04).
    seed_rolled_back_releases(&store, &admin, 15, "rb").await;
    // Seed a blocked job to test condition-cleared -> re-occurred with a new finding_key.
    seed_blocked_job(
        &store,
        &admin,
        "job-block-1",
        "meta.start",
        now_s - 60,
        ManagementJobState::Blocked,
    )
    .await;

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let listed = call_findings_view(&dispatcher, json!({"page_size": 50})).await;
    let items = listed["items"].as_array().unwrap();
    let rb_items: Vec<&Value> = items
        .iter()
        .filter(|it| it["kind"] == "rollback_recorded")
        .collect();
    assert_eq!(rb_items.len(), 14, "view truncates per-kind at 14");
    let jb_item = items.iter().find(|it| it["kind"] == "job_blocked").unwrap();
    let jb_key_1 = jb_item["finding_key"].as_str().unwrap().to_owned();
    let rb_key_1 = rb_items[0]["finding_key"].as_str().unwrap().to_owned();
    let rb_key_2 = rb_items[1]["finding_key"].as_str().unwrap().to_owned();
    let rb_key_3 = rb_items[2]["finding_key"].as_str().unwrap().to_owned();

    // Compute the 15th rollback finding_key (epoch=1, rb-001, truncated out of view.findings.list).
    let truncated_15th_key = evo_engine::monitoring::findings::describe(
        &evo_engine::monitoring::findings::Condition::RollbackRecorded {
            profile_id: "prof-rb".into(),
            release_id: "rb-001".into(),
        },
        store.now_millis().unwrap(),
    )
    .unwrap()
    .unwrap()
    .finding_key;
    assert!(
        !rb_items
            .iter()
            .any(|it| it["finding_key"] == truncated_15th_key),
        "rb-001 must be outside the 14-item view slice"
    );

    // 1. Ack without note -> note_sha256: null (key never omitted), 1 object + 1 audit row.
    let before_audit: i64 = {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
            .await
            .unwrap();
        let n = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        n
    };
    let r1 = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-ack-1", "finding_key": rb_key_1}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&r1, false);
    assert!(r1["ack"]["note_sha256"].is_null());
    assert_eq!(r1["ack"]["kind"], "rollback_recorded");
    assert_eq!(r1["ack"]["actor"], "admin-1");
    assert_eq!(count_ack_objects(&db_path).await, 1);
    let after_audit: i64 = {
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
            .await
            .unwrap();
        let n = sqlx::query_scalar("SELECT COUNT(*) FROM audit")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        n
    };
    assert_eq!(after_audit, before_audit + 1, "exactly 1 audit row written");

    // 2. Ack with empty string note -> note_sha256 == hash(b"").
    let r2 = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-ack-2", "finding_key": rb_key_2, "note": ""}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&r2, false);
    assert_eq!(r2["ack"]["note_sha256"], hash(b""));

    // 3. Ack with sensitive note text -> stored record holds ONLY note_sha256, raw text appears 0 times in DB.
    let secret_note = "PRIVATE_OPERATOR_ACK_NOTE_NEVER_STORED_RAW";
    let r3 = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-ack-3", "finding_key": rb_key_3, "note": secret_note}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&r3, false);
    assert_eq!(r3["ack"]["note_sha256"], hash(secret_note.as_bytes()));
    let snap_after_note = persistent_snapshot(&db_path).await;
    let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", db_path.display()))
        .await
        .unwrap();
    let raw_hits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM objects WHERE instr(body, ?1) > 0")
            .bind(secret_note)
            .fetch_one(&pool)
            .await
            .unwrap();
    let audit_hits: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE instr(payload, ?1) > 0")
            .bind(secret_note)
            .fetch_one(&pool)
            .await
            .unwrap();
    pool.close().await;
    assert_eq!(raw_hits, 0, "raw note must never be stored in objects");
    assert_eq!(audit_hits, 0, "raw note must never be stored in audit");

    // 4. Acking the 15th finding (pre-truncation candidate set) succeeds!
    let r15 = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-ack-15", "finding_key": truncated_15th_key}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&r15, false);

    // 5. view.findings.list reflects acked=true & non-null ack; include_acked=false hides acked items.
    let listed_after = call_findings_view(&dispatcher, json!({"page_size": 50})).await;
    let acked_item = listed_after["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["finding_key"] == rb_key_1)
        .unwrap();
    assert_eq!(acked_item["acked"], true);
    assert_eq!(acked_item["ack"]["actor"], "admin-1");
    assert_eq!(
        acked_item["ack"]["created_at_ms"],
        r1["ack"]["created_at_ms"]
    );

    let unacked_only = call_findings_view(
        &dispatcher,
        json!({"include_acked": false, "page_size": 50}),
    )
    .await;
    assert!(
        !unacked_only["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|it| it["finding_key"] == rb_key_1)
    );

    // 6. Replay returns first ack with replayed=true and ZERO writes.
    let ver_before_replay = data_version(&db_path).await;
    let snap_before_replay = persistent_snapshot(&db_path).await;
    let replay = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-ack-replay", "finding_key": rb_key_3, "note": "different note"}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&replay, true);
    assert_eq!(replay["ack"], r3["ack"]);
    assert_eq!(
        data_version(&db_path).await,
        ver_before_replay,
        "replay zero writes"
    );
    assert_eq!(
        persistent_snapshot(&db_path).await,
        snap_before_replay,
        "replay zero writes"
    );
    let _ = snap_after_note;

    // 7. Ack job_blocked #1, clear condition with succeeded job, then re-trigger with job #2 ->
    //    new finding_key is acked=false, while replay of old finding_key STILL returns replayed=true (zero writes)!
    let r_jb1 = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-jb-1", "finding_key": jb_key_1}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&r_jb1, false);
    seed_blocked_job(
        &store,
        &admin,
        "job-block-2-ok",
        "meta.start",
        now_s - 30,
        ManagementJobState::Succeeded,
    )
    .await;
    // Replay of cleared finding STILL succeeds with replayed=true and zero writes (replay-first!).
    let ver_cleared = data_version(&db_path).await;
    let snap_cleared = persistent_snapshot(&db_path).await;
    let r_jb1_replay = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-jb-1-again", "finding_key": jb_key_1}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&r_jb1_replay, true);
    assert_eq!(r_jb1_replay["ack"], r_jb1["ack"]);
    assert_eq!(data_version(&db_path).await, ver_cleared, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        snap_cleared,
        "zero writes"
    );

    seed_blocked_job(
        &store,
        &admin,
        "job-block-3",
        "meta.start",
        now_s - 10,
        ManagementJobState::Blocked,
    )
    .await;
    let listed_reoccur = call_findings_view(&dispatcher, json!({"kind": "job_blocked"})).await;
    let jb2 = &listed_reoccur["items"].as_array().unwrap()[0];
    assert_ne!(jb2["finding_key"].as_str().unwrap(), jb_key_1);
    assert_eq!(jb2["acked"], false);

    // 8. Backup & restore round-trip preserves rsia.finding_ack.v1 (plan2:H3-04(6)).
    store
        .backup(&admin, BackupName::parse("ack-backup").unwrap())
        .unwrap()
        .complete()
        .await
        .unwrap();
    store.close().await;

    let backup_dir = root.join("backups/ack-backup");
    let manifest_bytes = std::fs::read(backup_dir.join("backup-manifest.json")).unwrap();
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let base = &manifest.watermarks[0];
    let delta_path = root.join("ack-delta.json");
    std::fs::write(
        &delta_path,
        serde_json::to_vec(&json!({
            "schema_version": "rsia.revoke_delta.v1",
            "base_manifest_sha256": hash(&manifest_bytes),
            "namespaces": [{
                "namespace": base.namespace,
                "base_seq": base.seq,
                "base_digest": base.digest,
                "events": [],
                "latest_seq": base.seq,
                "latest_digest": base.digest,
            }],
        }))
        .unwrap(),
    )
    .unwrap();
    let restored_dir = root.join("restored");
    let out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(RESTORE_SCRIPT)
        .arg("--backup")
        .arg(&backup_dir)
        .arg("--dest")
        .arg(&restored_dir)
        .arg("--revoke-delta")
        .arg(&delta_path)
        .arg("--trusted-revocations-db")
        .arg(&db_path)
        .arg("--defer-scrub")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "restore_backup.py failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let restored_db = restored_dir.join("rsia.sqlite3");
    {
        let scrub_store = Store::open_for_restore_scrub(&restored_db).await.unwrap();
        evo_storage::memory::scrub::restore_scrub(&scrub_store)
            .await
            .unwrap();
        scrub_store.close().await;
    }
    let restored_store = Store::open(&restored_db).await.unwrap();
    let restored_disp = ManagementDispatcher::new(restored_store.clone(), vec![admin]).unwrap();
    let restored_list = call_findings_view(&restored_disp, json!({"page_size": 50})).await;
    let restored_acked = restored_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["finding_key"] == rb_key_1)
        .unwrap();
    assert_eq!(restored_acked["acked"], true);
    assert_eq!(restored_acked["ack"]["actor"], "admin-1");
    restored_store.close().await;
}

#[tokio::test]
async fn findings_ack_enforces_auth_validation_not_found_and_non_ackable_with_zero_writes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ack_rejects.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let evaluator = ctx("eval-1", Role::Evaluator);
    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), evaluator.clone()]).unwrap();

    let before_ver = data_version(&db_path).await;
    let before_snap = persistent_snapshot(&db_path).await;

    // 1. Non-Admin principals -> 403 Forbidden BEFORE payload validation (even with invalid JSON!).
    for caller in [
        evaluator,
        ctx("agent-1", Role::Agent),
        ctx("host-1", Role::Host),
        ctx("worker-1", Role::Worker),
        Context::new(OTHER_NS, "admin-other", Role::Admin).unwrap(),
    ] {
        assert!(
            matches!(
                dispatcher
                    .execute(&caller, "findings.ack", Value::Null)
                    .await,
                Err(CommandError::Engine(Error::Forbidden))
            ),
            "expected Forbidden for {caller:?}"
        );
    }

    // 2. Invalid payloads -> 400 invalid_input.
    let valid_key = "a".repeat(32);
    for bad in [
        Value::Null,
        json!([]),
        json!({}),
        json!({"finding_key": valid_key}),
        json!({"request_key": "rk-1"}),
        json!({"request_key": "", "finding_key": valid_key}),
        json!({"request_key": "rk/bad", "finding_key": valid_key}),
        json!({"request_key": "rk-1", "finding_key": "a".repeat(31)}),
        json!({"request_key": "rk-1", "finding_key": "A".repeat(32)}),
        json!({"request_key": "rk-1", "finding_key": "g".repeat(32)}),
        json!({"request_key": "rk-1", "finding_key": valid_key, "note": null}),
        json!({"request_key": "rk-1", "finding_key": valid_key, "note": 123}),
        json!({"request_key": "rk-1", "finding_key": valid_key, "note": "x".repeat(513)}),
        json!({"request_key": "rk-1", "finding_key": valid_key, "extra": 1}),
    ] {
        let err = call_ack(&dispatcher, &admin, bad.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                CommandError::Refusal {
                    code: "invalid_input",
                    details: None
                }
            ),
            "expected invalid_input for {bad}, got {err:?}"
        );
    }

    // 3. Valid 32-hex finding_key not in current candidate set -> 404 not_found.
    let err = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-missing", "finding_key": valid_key, "note": "x".repeat(512)}),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, CommandError::Engine(Error::NotFound)),
        "expected NotFound, got {err:?}"
    );

    assert_eq!(data_version(&db_path).await, before_ver, "zero writes");
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero writes"
    );
    store.close().await;
}

/// Planned capacity test (`plan2:AM-07`, `plan2:H3-04`): with 9,999 acknowledgements
/// stored (one below `MAX_FINDING_ACKS = 10_000`), one more write succeeds.
#[tokio::test]
async fn finding_acks_is_accepted_just_below_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ack_below_limit.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let now_s = store.now().unwrap();
    seed_fresh_backup_job(&store, &admin, now_s).await;
    seed_rolled_back_releases(&store, &admin, 1, "below").await;
    bulk_insert_stale_acks(&db_path, NS, 9_999, store.now_millis().unwrap() - 1_000).await;
    assert_eq!(count_ack_objects(&db_path).await, 9_999);

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let list = call_findings_view(&dispatcher, json!({})).await;
    let key = list["items"][0]["finding_key"].as_str().unwrap().to_owned();

    let resp = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-10000", "finding_key": key}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&resp, false);
    assert_eq!(count_ack_objects(&db_path).await, 10_000);
    store.close().await;
}

/// Planned capacity test (`plan2:AM-07`, `plan2:H3-04`): with 10,000 records
/// stored (9,990 outside the present candidate set and 10 live), the 10,001st
/// acknowledgement drops those 9,990 stale records in the same write transaction,
/// keeps the 10 live records, and succeeds (final count = 11).
#[tokio::test]
async fn finding_acks_at_the_limit_drops_stale_records_and_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ack_gc_10000.sqlite3");
    let store = Store::open(&db_path).await.unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let now_s = store.now().unwrap();
    seed_fresh_backup_job(&store, &admin, now_s).await;
    seed_rolled_back_releases(&store, &admin, 11, "gc").await;

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let list = call_findings_view(&dispatcher, json!({"page_size": 50})).await;
    let keys: Vec<String> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["finding_key"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(keys.len(), 11);

    // Ack the first 10 live findings normally.
    for (i, key) in keys[..10].iter().enumerate() {
        let r = call_ack(
            &dispatcher,
            &admin,
            json!({"request_key": format!("rk-live-{i}"), "finding_key": key}),
        )
        .await
        .unwrap();
        assert_ack_response_schema(&r, false);
    }
    // Pre-seed 9,990 stale acks outside the current candidate set -> total = 10,000.
    bulk_insert_stale_acks(&db_path, NS, 9_990, store.now_millis().unwrap() - 1_000).await;
    assert_eq!(count_ack_objects(&db_path).await, 10_000);

    // Ack the 11th live finding -> same write tx drops 9,990 stale rows, keeps 10 live + adds 11th = 11!
    let r11 = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-live-10", "finding_key": keys[10]}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&r11, false);
    assert_eq!(count_ack_objects(&db_path).await, 11);

    // All 11 live findings are still marked acked=true.
    let list_after = call_findings_view(&dispatcher, json!({"page_size": 50})).await;
    assert!(
        list_after["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|it| it["acked"] == true)
    );
    store.close().await;
}

/// Planned capacity test (`plan2:AM-07`, `plan2:H3-04`, `plan2:P1-3`): with the
/// test seam bound set to 8 and 8 records all in the present candidate set, one
/// more answers 409 `finding_ack_capacity_exceeded` with zero writes.
#[tokio::test]
async fn finding_acks_is_refused_when_every_record_is_still_a_candidate() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ack_cap_8.sqlite3");
    let limits = CapacityLimits {
        finding_acks: 8,
        ..CapacityLimits::default()
    };
    let store = Store::open_with_seams(&db_path, Clock::process(), limits)
        .await
        .unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let now_s = store.now().unwrap();
    seed_fresh_backup_job(&store, &admin, now_s).await;
    seed_rolled_back_releases(&store, &admin, 9, "cap").await;

    let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
    let list = call_findings_view(&dispatcher, json!({"page_size": 50})).await;
    let keys: Vec<String> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["finding_key"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(keys.len(), 9);

    for (i, key) in keys[..8].iter().enumerate() {
        let r = call_ack(
            &dispatcher,
            &admin,
            json!({"request_key": format!("rk-cap-{i}"), "finding_key": key}),
        )
        .await
        .unwrap();
        assert_ack_response_schema(&r, false);
    }
    assert_eq!(count_ack_objects(&db_path).await, 8);

    // 9th active finding when all 8 stored acks are still live -> 409 finding_ack_capacity_exceeded, zero writes.
    let before_ver = data_version(&db_path).await;
    let before_snap = persistent_snapshot(&db_path).await;
    let err = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-cap-8", "finding_key": keys[8]}),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            CommandError::Refusal {
                code: "finding_ack_capacity_exceeded",
                details: None
            }
        ),
        "expected finding_ack_capacity_exceeded, got {err:?}"
    );
    assert_eq!(
        data_version(&db_path).await,
        before_ver,
        "zero writes on 409"
    );
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero writes on 409"
    );

    // Replay of one of the 8 existing acks STILL succeeds (replay-first before capacity check!).
    let replay = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-cap-replay", "finding_key": keys[0]}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&replay, true);
    assert_eq!(
        data_version(&db_path).await,
        before_ver,
        "replay zero writes"
    );

    store.close().await;
}

/// Cross-namespace reclaim at the instance-wide `finding_acks` limit
/// (`plan2:AM-07`, `plan2:H3-04`): when the caller's namespace has zero stale
/// records, stale acknowledgements in other namespaces are reclaimed while
/// every still-live acknowledgement in those other namespaces is preserved.
#[tokio::test]
async fn finding_acks_reclaims_stale_records_in_other_namespaces_without_dropping_live_ones() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ack_cross_ns_reclaim.sqlite3");
    let limits = CapacityLimits {
        finding_acks: 8,
        ..CapacityLimits::default()
    };
    let store = Store::open_with_seams(&db_path, Clock::process(), limits)
        .await
        .unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let other_admin = Context::new(OTHER_NS, "other-admin", Role::Admin).unwrap();
    let now_s = store.now().unwrap();
    seed_fresh_backup_job(&store, &admin, now_s).await;
    seed_fresh_backup_job(&store, &other_admin, now_s).await;
    seed_rolled_back_releases(&store, &admin, 3, "xns-main").await;
    seed_rolled_back_releases(&store, &other_admin, 3, "xns-other").await;

    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), other_admin.clone()]).unwrap();
    let ns_keys: Vec<String> = call_findings_view_in(&dispatcher, NS, json!({"page_size": 50}))
        .await["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["finding_key"].as_str().unwrap().to_owned())
        .collect();
    let other_keys: Vec<String> =
        call_findings_view_in(&dispatcher, OTHER_NS, json!({"page_size": 50})).await["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["finding_key"].as_str().unwrap().to_owned())
            .collect();
    assert_eq!(ns_keys.len(), 3);
    assert_eq!(other_keys.len(), 3);

    // 2 live acks in NS + 3 live acks in OTHER_NS + 3 stale acks in OTHER_NS = 8 (at limit).
    for (i, key) in ns_keys[..2].iter().enumerate() {
        let r = call_ack(
            &dispatcher,
            &admin,
            json!({"request_key": format!("rk-ns-{i}"), "finding_key": key}),
        )
        .await
        .unwrap();
        assert_ack_response_schema(&r, false);
    }
    for (i, key) in other_keys.iter().enumerate() {
        let r = call_ack(
            &dispatcher,
            &other_admin,
            json!({"request_key": format!("rk-other-{i}"), "finding_key": key}),
        )
        .await
        .unwrap();
        assert_ack_response_schema(&r, false);
    }
    bulk_insert_stale_acks(&db_path, OTHER_NS, 3, store.now_millis().unwrap() - 1_000).await;
    assert_eq!(count_ack_objects_in(&db_path, NS).await, 2);
    assert_eq!(count_ack_objects_in(&db_path, OTHER_NS).await, 6);
    assert_eq!(count_ack_objects(&db_path).await, 8);

    // Acking a 3rd live finding in NS must reclaim the 3 stale acks in OTHER_NS,
    // keep all 3 live acks in OTHER_NS intact, and write the new ack in NS.
    let added = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-ns-2", "finding_key": ns_keys[2]}),
    )
    .await
    .unwrap();
    assert_ack_response_schema(&added, false);

    assert_eq!(
        count_ack_objects_in(&db_path, OTHER_NS).await,
        3,
        "other namespace must lose only its 3 stale acks and keep all 3 live acks"
    );
    assert_eq!(count_ack_objects_in(&db_path, NS).await, 3);
    assert_eq!(count_ack_objects(&db_path).await, 6);

    let other_after = call_findings_view_in(&dispatcher, OTHER_NS, json!({"page_size": 50})).await;
    let other_items = other_after["items"].as_array().unwrap();
    assert_eq!(other_items.len(), 3);
    assert!(
        other_items.iter().all(|it| it["acked"] == true),
        "every live ack in OTHER_NS must remain acked=true: {other_after}"
    );

    let ns_after = call_findings_view_in(&dispatcher, NS, json!({"page_size": 50})).await;
    let ns_items = ns_after["items"].as_array().unwrap();
    assert_eq!(ns_items.len(), 3);
    assert!(
        ns_items.iter().all(|it| it["acked"] == true),
        "every live finding in NS including newly acked one must be acked=true: {ns_after}"
    );

    store.close().await;
}

/// Cross-namespace full-live capacity refusal (`plan2:AM-07`, `plan2:H3-04`):
/// when every ack across all namespaces is still a live candidate at the limit,
/// a new acknowledgement returns 409 `finding_ack_capacity_exceeded` with zero
/// changes in any namespace.
#[tokio::test]
async fn finding_acks_refuses_when_all_records_across_namespaces_are_still_live() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("ack_cross_ns_full.sqlite3");
    let limits = CapacityLimits {
        finding_acks: 8,
        ..CapacityLimits::default()
    };
    let store = Store::open_with_seams(&db_path, Clock::process(), limits)
        .await
        .unwrap();
    let admin = ctx("admin-1", Role::Admin);
    let other_admin = Context::new(OTHER_NS, "other-admin", Role::Admin).unwrap();
    let now_s = store.now().unwrap();
    seed_fresh_backup_job(&store, &admin, now_s).await;
    seed_fresh_backup_job(&store, &other_admin, now_s).await;
    seed_rolled_back_releases(&store, &admin, 5, "xfull-main").await;
    seed_rolled_back_releases(&store, &other_admin, 4, "xfull-other").await;

    let dispatcher =
        ManagementDispatcher::new(store.clone(), vec![admin.clone(), other_admin.clone()]).unwrap();
    let ns_keys: Vec<String> = call_findings_view_in(&dispatcher, NS, json!({"page_size": 50}))
        .await["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["finding_key"].as_str().unwrap().to_owned())
        .collect();
    let other_keys: Vec<String> =
        call_findings_view_in(&dispatcher, OTHER_NS, json!({"page_size": 50})).await["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| it["finding_key"].as_str().unwrap().to_owned())
            .collect();
    assert_eq!(ns_keys.len(), 5);
    assert_eq!(other_keys.len(), 4);

    // 4 live acks in NS + 4 live acks in OTHER_NS = 8 (every ack across both namespaces is live).
    for (i, key) in ns_keys[..4].iter().enumerate() {
        let r = call_ack(
            &dispatcher,
            &admin,
            json!({"request_key": format!("rk-full-ns-{i}"), "finding_key": key}),
        )
        .await
        .unwrap();
        assert_ack_response_schema(&r, false);
    }
    for (i, key) in other_keys.iter().enumerate() {
        let r = call_ack(
            &dispatcher,
            &other_admin,
            json!({"request_key": format!("rk-full-other-{i}"), "finding_key": key}),
        )
        .await
        .unwrap();
        assert_ack_response_schema(&r, false);
    }
    assert_eq!(count_ack_objects_in(&db_path, NS).await, 4);
    assert_eq!(count_ack_objects_in(&db_path, OTHER_NS).await, 4);
    assert_eq!(count_ack_objects(&db_path).await, 8);

    let before_ver = data_version(&db_path).await;
    let before_snap = persistent_snapshot(&db_path).await;

    let err = call_ack(
        &dispatcher,
        &admin,
        json!({"request_key": "rk-full-ns-4", "finding_key": ns_keys[4]}),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            CommandError::Refusal {
                code: "finding_ack_capacity_exceeded",
                details: None
            }
        ),
        "expected finding_ack_capacity_exceeded, got {err:?}"
    );
    assert_eq!(
        data_version(&db_path).await,
        before_ver,
        "zero writes across all namespaces on 409"
    );
    assert_eq!(
        persistent_snapshot(&db_path).await,
        before_snap,
        "zero changes in any namespace on 409"
    );
    assert_eq!(count_ack_objects_in(&db_path, NS).await, 4);
    assert_eq!(count_ack_objects_in(&db_path, OTHER_NS).await, 4);

    store.close().await;
}
