//! Integration tests for `rsia serve` startup projection backfill and
//! diagnostic logging (`plan2:A1-16`, `plan2:D-65`, `plan2:D-82`,
//! `plan2:D-104`, `plan2:D-114`).

#![cfg(unix)]

use evo_core::{Context, Role, Strategy, fingerprint, hash};
use evo_storage::Store;
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use serde_json::{Value, json};
use std::fs::{self, Permissions};
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const ENVELOPE: &str = "rsia.typed_artifact_envelope.v1";

fn envelope_body(id: &str, record_kind: &str, payload: &Value) -> String {
    let payload_str = serde_json::to_string(payload).unwrap();
    format!(
        "{{\"schema_version\":\"{ENVELOPE}\",\"id\":\"{id}\",\"record_kind\":\"{record_kind}\",\"payload\":{payload_str}}}"
    )
}

async fn insert_raw_object(db_path: &Path, namespace: &str, kind: &str, id: &str, body: &str) {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO objects(namespace,kind,id,owner,body,revision) VALUES(?,?,?,'admin',?,1)",
    )
    .bind(namespace)
    .bind(kind)
    .bind(id)
    .bind(body)
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-backfill-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private scratch dir");
        Self(path.canonicalize().expect("canonicalize scratch dir"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn free_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);
    addr.to_string()
}

fn d(label: &str) -> String {
    hash(label.as_bytes())
}

fn candidate_json(id: &str, version: u8, source: &str) -> Value {
    let mut bundle = json!({
        "schema_version": "bundle",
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
    });
    if version == 2 {
        bundle["compiler_version"] = json!("compiler");
    }
    json!({
        "id": id,
        "schema_version": format!("rsia.release_candidate.v{version}"),
        "bundle": bundle,
        "bundle_digest": d(id),
        "environment_digest": d("env"),
        "profile_id": "default",
        "parent_digest": d("parent"),
        "proposer_actor": "worker",
        "sources": [{"kind": "run", "id": source, "content_digest": d(source)}],
        "revoke_watermark": 0,
    })
}

fn physical(kind: &str, logical: &str) -> String {
    format!("e05-{}", fingerprint(&(kind, logical)).unwrap())
}

fn complete_report_payload(report: &str, evidence_scope: &str) -> Value {
    json!({
        "variant": "complete_batch",
        "evidence_scope": evidence_scope,
        "cost_evidence_scope": "ticket_execution_only",
        "ticket_id": report,
        "ticket_digest": d("ticket"),
        "manifest_digest": d("manifest"),
        "candidate_bundle_digest": d("c"),
        "baseline_bundle_digest": d("b"),
        "environment_digest": d("env"),
        "verdict": "noninferior",
        "report": {},
        "anchor_evidence_digest": d("anchor"),
        "resource_evidence_digest": d("resource"),
    })
}

async fn query_lines(db_path: &Path, sql: &'static str) -> Vec<String> {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    let rows: Vec<String> = sqlx::query_scalar(sql).fetch_all(&mut conn).await.unwrap();
    conn.close().await.unwrap();
    rows
}

async fn exec_sql(db_path: &Path, sql: &'static str) {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    sqlx::query(sql).execute(&mut conn).await.unwrap();
    conn.close().await.unwrap();
}

fn wait_for_serve_exit_failure(mut child: Child) -> (std::process::ExitStatus, String) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(_status) = child.try_wait().expect("try_wait") {
            let output = child.wait_with_output().expect("wait_with_output");
            return (
                output.status,
                String::from_utf8_lossy(&output.stderr).into_owned(),
            );
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().expect("wait killed serve");
            panic!(
                "rsia serve did not exit within 15s (expected startup failure):\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn spawn_serve(db_path: &Path, bind: &str) -> Child {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.args([
        "serve",
        "--bind",
        bind,
        "--data",
        db_path.to_str().unwrap(),
        "--namespace",
        "default",
    ]);
    for key in [
        "RSIA_AGENT_IDENTITIES_FILE",
        "RSIA_HTTP_TOKEN",
        "RSIA_HOST_TOKEN",
        "RSIA_ADMIN_TOKEN",
        "RSIA_ADMIN_TOKEN_SHA256",
        "RSIA_EVALUATOR_TOKEN",
        "RSIA_MANAGEMENT_TOKEN",
    ] {
        cmd.env_remove(key);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.spawn().expect("spawn rsia serve")
}

async fn run_serve_until_ready_and_collect_stderr(db_path: &Path) -> String {
    run_serve_until_ready_and_collect_stderr_with_timeout(db_path, Duration::from_secs(20)).await
}

async fn run_serve_until_ready_and_collect_stderr_with_timeout(
    db_path: &Path,
    ready_timeout: Duration,
) -> String {
    let bind = free_addr();
    let mut child = spawn_serve(db_path, &bind);
    let url = format!("http://{bind}/healthz");
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = tokio::time::Instant::now() + ready_timeout;
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            let out = child.wait_with_output().expect("collect output");
            panic!(
                "rsia serve exited before /healthz:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if let Ok(resp) = client.get(&url).header("connection", "close").send().await
            && resp.status().is_success()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for /healthz on {bind}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    drop(client);
    let pid = child.id().to_string();
    let _ = Command::new("kill").args(["-TERM", &pid]).status();
    let stop_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            break;
        }
        if tokio::time::Instant::now() >= stop_deadline {
            let _ = child.kill();
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let output = child.wait_with_output().expect("wait rsia serve");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn parse_json_events(stderr: &str) -> Vec<Value> {
    stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .collect()
}

#[tokio::test]
async fn serve_empty_db_backfills_zero_and_starts_cleanly() {
    let dir = Scratch::new("empty");
    let db_path = dir.0.join("rsia.sqlite3");
    let stderr = run_serve_until_ready_and_collect_stderr(&db_path).await;
    let start_pos = stderr
        .find("\"projection_backfill_start\"")
        .unwrap_or_else(|| panic!("missing projection_backfill_start in stderr:\n{stderr}"));
    let summary_pos = stderr
        .find("\"projection_backfill\"")
        .unwrap_or_else(|| panic!("missing projection_backfill in stderr:\n{stderr}"));
    let finish_pos = stderr
        .find("\"projection_backfill_finish\"")
        .unwrap_or_else(|| panic!("missing projection_backfill_finish in stderr:\n{stderr}"));
    let listen_pos = stderr
        .find("rsia http listening on")
        .unwrap_or_else(|| panic!("missing listening log in stderr:\n{stderr}"));
    assert!(
        start_pos < summary_pos && summary_pos < finish_pos && finish_pos < listen_pos,
        "expected start < summary < finish < listening:\n{stderr}"
    );
    let events = parse_json_events(&stderr);
    let summary = events
        .iter()
        .find(|e| e["event"] == "projection_backfill")
        .unwrap_or_else(|| panic!("missing projection_backfill event in stderr:\n{stderr}"));
    assert_eq!(summary["candidates"]["projected"], 0);
    assert_eq!(summary["candidates"]["source"], 0);
    assert_eq!(summary["candidates"]["skipped_unparseable"], 0);
    assert_eq!(summary["reports"]["projected"], 0);
    assert_eq!(summary["reports"]["source"], 0);
    assert_eq!(summary["reports"]["skipped_unparseable"], 0);
    let finish = events
        .iter()
        .find(|e| e["event"] == "projection_backfill_finish")
        .unwrap();
    assert_eq!(finish["status"], "ok");
    assert_eq!(finish["scanned_object_rows"], 0);
    // Bootstrap writes 2 initial audit rows before startup backfill runs;
    // delivery-surface sync runs after backfill and adds 2 attested records
    // (2 objects + 2 audit rows -> 4 audit rows total after startup).
    let audit_rows = query_lines(&db_path, "SELECT CAST(COUNT(*) AS TEXT) FROM audit").await;
    assert_eq!(finish["scanned_audit_rows"], 2);
    assert_eq!(audit_rows[0].parse::<u64>().unwrap(), 4);
    assert_eq!(finish["candidates_source"], 0);
    assert_eq!(finish["candidates_projected"], 0);
    assert_eq!(finish["reports_source"], 0);
    assert_eq!(finish["reports_projected"], 0);
    assert!(finish["elapsed_ms"].is_u64());
    assert!(
        events
            .iter()
            .all(|e| e["event"] != "projection_backfill_untimed"
                && e["event"] != "projection_backfill_report_only_digest"
                && e["event"] != "projection_backfill_unknown_candidate_version"),
        "empty DB must emit no diagnostic lines: {events:?}"
    );
}

#[tokio::test]
async fn serve_legacy_db_backfills_prints_all_three_diagnostics_and_is_idempotent_across_restarts()
{
    let dir = Scratch::new("legacy");
    let db_path = dir.0.join("rsia.sqlite3");
    fs::set_permissions(&dir.0, Permissions::from_mode(0o700)).unwrap();

    // Seed an unbackfilled legacy database with all three diagnostic classes.
    {
        let store = Store::open(&db_path).await.unwrap();
        let admin = Context::new("default", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        // 1. Timed candidate
        let c_timed = candidate_json("cand-timed", 2, "run-1");
        session
            .put(&admin, "artifact", "cand-timed", admin.actor(), &c_timed)
            .await
            .unwrap();
        session
            .audit(&admin, "stage_candidate", "cand-timed")
            .await
            .unwrap();
        // 2. Untimed candidate (no audit row)
        let c_untimed = candidate_json("cand-untimed", 1, "run-2");
        session
            .put(
                &admin,
                "artifact",
                "cand-untimed",
                admin.actor(),
                &c_untimed,
            )
            .await
            .unwrap();
        // 3. Unknown candidate version
        let c_unknown = json!({
            "id": "cand-v99",
            "schema_version": "rsia.release_candidate.v99",
        });
        session
            .put(&admin, "artifact", "cand-v99", admin.actor(), &c_unknown)
            .await
            .unwrap();
        // 4. Timed program_fixture formal report bound to cand-timed
        session
            .audit(&admin, "complete_formal_evaluation", "rep-ok")
            .await
            .unwrap();
        // 5. External-host formal report missing formal-authority-* (report_only_digests)
        session
            .audit(&admin, "complete_formal_evaluation", "rep-noauth")
            .await
            .unwrap();
        session.commit().await.unwrap();
        store.close().await;
    }
    let t_ok_id = physical("evaluation_ticket_v2", "rep-ok");
    insert_raw_object(
        &db_path,
        "default",
        "artifact",
        &t_ok_id,
        &envelope_body(
            &t_ok_id,
            "evaluation_ticket_v2",
            &json!({"id": "rep-ok", "candidate_digest": "cand-timed"}),
        ),
    )
    .await;
    let r_ok_id = physical("formal_evaluation_v2", "rep-ok");
    insert_raw_object(
        &db_path,
        "default",
        "artifact",
        &r_ok_id,
        &envelope_body(
            &r_ok_id,
            "formal_evaluation_v2",
            &complete_report_payload("rep-ok", "program_fixture"),
        ),
    )
    .await;
    let t_ext_id = physical("evaluation_ticket_v2", "rep-noauth");
    insert_raw_object(
        &db_path,
        "default",
        "artifact",
        &t_ext_id,
        &envelope_body(
            &t_ext_id,
            "evaluation_ticket_v2",
            &json!({"id": "rep-noauth", "candidate_digest": "cand-untimed"}),
        ),
    )
    .await;
    let r_ext_id = physical("formal_evaluation_v2", "rep-noauth");
    insert_raw_object(
        &db_path,
        "default",
        "artifact",
        &r_ext_id,
        &envelope_body(
            &r_ext_id,
            "formal_evaluation_v2",
            &complete_report_payload("rep-noauth", "registered_external_host"),
        ),
    )
    .await;

    // Run 1: backfills before binding and prints summary + all 3 diagnostic line classes.
    let stderr_1 = run_serve_until_ready_and_collect_stderr(&db_path).await;
    let start_pos_1 = stderr_1
        .find("\"projection_backfill_start\"")
        .expect("projection_backfill_start log present");
    let backfill_pos = stderr_1
        .find("\"projection_backfill\"")
        .expect("projection_backfill log present");
    let finish_pos_1 = stderr_1
        .find("\"projection_backfill_finish\"")
        .expect("projection_backfill_finish log present");
    let listen_pos = stderr_1
        .find("rsia http listening on")
        .expect("listening log present");
    assert!(
        start_pos_1 < backfill_pos && backfill_pos < finish_pos_1 && finish_pos_1 < listen_pos,
        "backfill start/summary/finish must precede binding port:\n{stderr_1}"
    );
    let events_1 = parse_json_events(&stderr_1);
    let summary_1 = events_1
        .iter()
        .find(|e| e["event"] == "projection_backfill")
        .unwrap();
    assert_eq!(summary_1["candidates"]["projected"], 2);
    assert_eq!(summary_1["candidates"]["source"], 2);
    assert_eq!(summary_1["candidates"]["skipped_unparseable"], 1);
    assert_eq!(summary_1["reports"]["projected"], 2);
    assert_eq!(summary_1["reports"]["source"], 2);
    assert_eq!(summary_1["reports"]["skipped_unparseable"], 0);
    let finish_1 = events_1
        .iter()
        .find(|e| e["event"] == "projection_backfill_finish")
        .unwrap();
    assert_eq!(finish_1["status"], "ok");
    assert_eq!(finish_1["scanned_object_rows"], 7);
    // 3 seeded audit rows + 2 bootstrap audit rows exist before startup backfill;
    // bootstrap also writes 1 structural host surface object and post-backfill
    // delivery-surface sync adds 2 attested objects + 2 audit rows (10 objects,
    // 7 audit rows total after Run 1).
    let object_rows_1: u64 = query_lines(&db_path, "SELECT CAST(COUNT(*) AS TEXT) FROM objects")
        .await[0]
        .parse()
        .unwrap();
    let audit_rows_1: u64 = query_lines(&db_path, "SELECT CAST(COUNT(*) AS TEXT) FROM audit").await
        [0]
    .parse()
    .unwrap();
    assert_eq!(finish_1["scanned_audit_rows"], 5);
    assert_eq!(object_rows_1, 10);
    assert_eq!(audit_rows_1, 7);
    assert_eq!(finish_1["candidates_source"], 2);
    assert_eq!(finish_1["candidates_projected"], 2);
    assert_eq!(finish_1["reports_source"], 2);
    assert_eq!(finish_1["reports_projected"], 2);
    assert!(finish_1["elapsed_ms"].is_u64());

    // Verify all 3 diagnostic classes printed line-by-line.
    assert!(
        events_1.iter().any(|e| {
            e["event"] == "projection_backfill_untimed"
                && e["namespace"] == "default"
                && e["class"] == "candidate"
                && e["id"] == "cand-untimed"
        }),
        "missing untimed diagnostic line:\n{stderr_1}"
    );
    assert!(
        events_1.iter().any(|e| {
            e["event"] == "projection_backfill_report_only_digest"
                && e["namespace"] == "default"
                && e["report_id"] == "rep-noauth"
                && e["reason"] == "authority_missing"
        }),
        "missing report_only_digests diagnostic line:\n{stderr_1}"
    );
    assert!(
        events_1.iter().any(|e| {
            e["event"] == "projection_backfill_unknown_candidate_version"
                && e["schema_version"] == "rsia.release_candidate.v99"
                && e["count"] == 1
        }),
        "missing unknown_candidate_versions diagnostic line:\n{stderr_1}"
    );

    let cands_after_1 = query_lines(
        &db_path,
        "SELECT seq||'|'||candidate_id||'|'||state||'|'||COALESCE(report_id,'-') FROM view_candidate_index ORDER BY seq",
    )
    .await;
    let reps_after_1 = query_lines(
        &db_path,
        "SELECT seq||'|'||report_id||'|'||verdict||'|'||state FROM view_report_index ORDER BY seq",
    )
    .await;
    assert_eq!(cands_after_1.len(), 2);
    assert_eq!(reps_after_1.len(), 2);

    // Run 2: restart on the exact same DB -> idempotent (0 new rows, identical table contents).
    let stderr_2 = run_serve_until_ready_and_collect_stderr(&db_path).await;
    let events_2 = parse_json_events(&stderr_2);
    assert!(
        events_2
            .iter()
            .any(|e| e["event"] == "projection_backfill_start")
    );
    let finish_2 = events_2
        .iter()
        .find(|e| e["event"] == "projection_backfill_finish")
        .unwrap();
    assert_eq!(finish_2["status"], "ok");
    assert_eq!(finish_2["scanned_object_rows"], 7);
    let object_rows_2: u64 = query_lines(&db_path, "SELECT CAST(COUNT(*) AS TEXT) FROM objects")
        .await[0]
        .parse()
        .unwrap();
    let audit_rows_2: u64 = query_lines(&db_path, "SELECT CAST(COUNT(*) AS TEXT) FROM audit").await
        [0]
    .parse()
    .unwrap();
    assert_eq!(finish_2["scanned_audit_rows"].as_u64(), Some(audit_rows_1));
    assert_eq!(object_rows_2, object_rows_1);
    assert_eq!(audit_rows_2, audit_rows_1);
    assert_eq!(finish_2["candidates_source"], 2);
    assert_eq!(finish_2["candidates_projected"], 0);
    assert_eq!(finish_2["reports_source"], 2);
    assert_eq!(finish_2["reports_projected"], 0);
    assert!(finish_2["elapsed_ms"].is_u64());
    let summary_2 = events_2
        .iter()
        .find(|e| e["event"] == "projection_backfill")
        .unwrap();
    assert_eq!(summary_2["candidates"]["projected"], 0);
    assert_eq!(summary_2["candidates"]["source"], 2);
    assert_eq!(summary_2["candidates"]["skipped_unparseable"], 1);
    assert_eq!(summary_2["reports"]["projected"], 0);
    assert_eq!(summary_2["reports"]["source"], 2);
    assert_eq!(summary_2["reports"]["skipped_unparseable"], 0);
    assert!(
        events_2
            .iter()
            .all(|e| e["event"] != "projection_backfill_untimed"
                && e["event"] != "projection_backfill_report_only_digest"),
        "second restart must not re-project already-indexed rows: {events_2:?}"
    );
    let cands_after_2 = query_lines(
        &db_path,
        "SELECT seq||'|'||candidate_id||'|'||state||'|'||COALESCE(report_id,'-') FROM view_candidate_index ORDER BY seq",
    )
    .await;
    let reps_after_2 = query_lines(
        &db_path,
        "SELECT seq||'|'||report_id||'|'||verdict||'|'||state FROM view_report_index ORDER BY seq",
    )
    .await;
    assert_eq!(cands_after_1, cands_after_2);
    assert_eq!(reps_after_1, reps_after_2);
}

#[tokio::test]
async fn serve_rolls_back_interrupted_backfill_and_recovers_on_restart_and_refuses_mismatch() {
    // 1. Mid-backfill crash rolls back completely; removing fault recovers cleanly on restart.
    let dir = Scratch::new("interrupted");
    let db_path = dir.0.join("rsia.sqlite3");
    {
        let store = Store::open(&db_path).await.unwrap();
        let admin = Context::new("default", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                "cand-1",
                admin.actor(),
                &candidate_json("cand-1", 2, "run-1"),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        store.close().await;
    }
    let r1_id = physical("formal_evaluation_v2", "rep-1");
    insert_raw_object(
        &db_path,
        "default",
        "artifact",
        &r1_id,
        &envelope_body(
            &r1_id,
            "formal_evaluation_v2",
            &complete_report_payload("rep-1", "program_fixture"),
        ),
    )
    .await;

    exec_sql(
        &db_path,
        "CREATE TRIGGER fault_mid_backfill BEFORE INSERT ON view_report_index
         BEGIN SELECT RAISE(ABORT, 'simulated_mid_backfill_fault'); END",
    )
    .await;

    let bind = free_addr();
    let failed = spawn_serve(&db_path, &bind);
    let (status, failed_stderr) = wait_for_serve_exit_failure(failed);
    assert!(
        !status.success(),
        "serve must fail when backfill aborts mid-transaction"
    );
    let failed_events = parse_json_events(&failed_stderr);
    assert!(
        failed_events
            .iter()
            .any(|e| e["event"] == "projection_backfill_start"),
        "expected projection_backfill_start on aborted backfill:\n{failed_stderr}"
    );
    let failed_finish = failed_events
        .iter()
        .find(|e| e["event"] == "projection_backfill_finish")
        .unwrap_or_else(|| {
            panic!("expected projection_backfill_finish on aborted backfill:\n{failed_stderr}")
        });
    assert_eq!(failed_finish["status"], "error");
    assert!(failed_finish["elapsed_ms"].is_u64());
    assert!(
        !failed_stderr.contains("rsia http listening on"),
        "serve must not bind port when backfill fails:\n{failed_stderr}"
    );
    assert!(
        query_lines(&db_path, "SELECT candidate_id FROM view_candidate_index")
            .await
            .is_empty(),
        "aborted backfill must roll back candidate rows too"
    );
    assert!(
        query_lines(&db_path, "SELECT report_id FROM view_report_index")
            .await
            .is_empty()
    );

    // Drop fault trigger and restart -> completes backfill cleanly.
    exec_sql(&db_path, "DROP TRIGGER fault_mid_backfill").await;
    let recovered_stderr = run_serve_until_ready_and_collect_stderr(&db_path).await;
    let recovered_events = parse_json_events(&recovered_stderr);
    let summary = recovered_events
        .iter()
        .find(|e| e["event"] == "projection_backfill")
        .unwrap();
    assert_eq!(summary["candidates"]["projected"], 1);
    assert_eq!(summary["reports"]["projected"], 1);

    // 2. Omitted row triggers projection_backfill_mismatch before binding port.
    let dir2 = Scratch::new("mismatch");
    let db2 = dir2.0.join("rsia.sqlite3");
    {
        let store = Store::open(&db2).await.unwrap();
        let admin = Context::new("default", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin,
                "artifact",
                "cand-skip",
                admin.actor(),
                &candidate_json("cand-skip", 2, "run-skip"),
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        store.close().await;
    }
    exec_sql(
        &db2,
        "CREATE TRIGGER skip_candidate BEFORE INSERT ON view_candidate_index
         WHEN NEW.candidate_id = 'cand-skip'
         BEGIN SELECT RAISE(IGNORE); END",
    )
    .await;
    let bind2 = free_addr();
    let mismatch = spawn_serve(&db2, &bind2);
    let (status2, stderr2) = wait_for_serve_exit_failure(mismatch);
    assert!(!status2.success());
    assert!(
        stderr2.contains("projection_backfill_mismatch"),
        "expected projection_backfill_mismatch in stderr:\n{stderr2}"
    );
    let mismatch_events = parse_json_events(&stderr2);
    assert!(
        mismatch_events
            .iter()
            .any(|e| e["event"] == "projection_backfill_start")
    );
    let mismatch_finish = mismatch_events
        .iter()
        .find(|e| e["event"] == "projection_backfill_finish")
        .unwrap();
    assert_eq!(mismatch_finish["status"], "error");
    assert!(mismatch_finish["elapsed_ms"].is_u64());
    assert!(!stderr2.contains("rsia http listening on"));
}

/// Measure real `rsia serve` startup backfill latency at 10,000-row scale
/// (10,000 candidates + 10,000 audit rows), both cold first-backfill and warm restart.
///
/// Run with:
/// `cargo test --locked --release -p rsia --test serve_backfill_wiring measure_ten_thousand_row_startup_backfill -- --ignored --nocapture`
#[tokio::test]
#[ignore = "10,000-row startup backfill timing measurement"]
async fn measure_ten_thousand_row_startup_backfill() {
    let dir = Scratch::new("scale-10k");
    let db_path = dir.0.join("rsia.sqlite3");
    {
        let store = Store::open(&db_path).await.unwrap();
        let admin = Context::new("default", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        for i in 0..10_000_u64 {
            let id = format!("cand-{i:05}");
            let body = candidate_json(&id, 2, &format!("run-{i:05}"));
            session
                .put(&admin, "artifact", &id, admin.actor(), &body)
                .await
                .unwrap();
            session.audit(&admin, "stage_candidate", &id).await.unwrap();
        }
        session.commit().await.unwrap();
        store.close().await;
    }

    let cold_stderr =
        run_serve_until_ready_and_collect_stderr_with_timeout(&db_path, Duration::from_secs(120))
            .await;
    let cold_finish = parse_json_events(&cold_stderr)
        .into_iter()
        .find(|e| e["event"] == "projection_backfill_finish")
        .expect("cold projection_backfill_finish");
    assert_eq!(cold_finish["status"], "ok");
    assert_eq!(cold_finish["scanned_object_rows"], 10_000);
    assert!(cold_finish["scanned_audit_rows"].as_u64().unwrap() >= 10_000);
    assert_eq!(cold_finish["candidates_projected"], 10_000);

    let warm_stderr =
        run_serve_until_ready_and_collect_stderr_with_timeout(&db_path, Duration::from_secs(120))
            .await;
    let warm_finish = parse_json_events(&warm_stderr)
        .into_iter()
        .find(|e| e["event"] == "projection_backfill_finish")
        .expect("warm projection_backfill_finish");
    assert_eq!(warm_finish["status"], "ok");
    assert_eq!(warm_finish["scanned_object_rows"], 10_000);
    assert!(warm_finish["scanned_audit_rows"].as_u64().unwrap() >= 10_000);
    assert_eq!(warm_finish["candidates_projected"], 0);

    println!("10K_COLD={cold_finish}");
    println!("10K_WARM={warm_finish}");
}
