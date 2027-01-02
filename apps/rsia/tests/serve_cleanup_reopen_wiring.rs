//! Integration tests for `rsia serve` and `rsia mcp` startup reopening of
//! outdated revocation cleanup jobs (`plan2:D-124`, `plan2:AM-58`, `plan2:LC-07`).

#![cfg(unix)]

use evo_core::{Context, Role, hash};
use evo_engine::startup_gate::RESTORE_RECEIPT_FILE;
use evo_storage::Store;
use evo_storage::lifecycle::{CLEANUP_RULES_VERSION, CleanupState, LifecycleStore, TypedObjectRef};
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-cleanup-reopen-{label}-{}-{nonce}",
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

fn admin(namespace: &str) -> Context {
    Context::new(namespace, "admin", Role::Admin).unwrap()
}

fn source_ref(id: &str) -> TypedObjectRef {
    TypedObjectRef {
        kind: "run".into(),
        id: id.into(),
    }
}

async fn put_source(store: &Store, namespace: &str, id: &str) {
    let ctx = admin(namespace);
    let mut session = store.session().await.unwrap();
    session
        .put(
            &ctx,
            "run",
            id,
            ctx.actor(),
            &json!({"id": id, "payload": "reopen-wiring-source"}),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
}

async fn open_raw(path: &Path) -> SqliteConnection {
    SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path))
        .await
        .unwrap()
}

async fn open_raw_ro(path: &Path) -> SqliteConnection {
    SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path).read_only(true))
        .await
        .unwrap()
}

async fn exec_sql(path: &Path, sql: &str) {
    let mut conn = open_raw(path).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

async fn query_lines(path: &Path, sql: &str) -> Vec<String> {
    let mut conn = open_raw_ro(path).await;
    let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_all(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    rows
}

async fn drive_to_terminal(
    store: &Store,
    namespace: &str,
    job_id: &str,
    mut now: i64,
) -> CleanupState {
    let ctx = admin(namespace);
    for _ in 0..32 {
        let step = LifecycleStore::cleanup_step(&ctx, store, job_id, 128, now)
            .await
            .unwrap();
        now += 1;
        if matches!(step.state, CleanupState::Complete | CleanupState::Failed) {
            return step.state;
        }
    }
    panic!("cleanup job {job_id} did not reach terminal state");
}

async fn delete_rules_applied_events(path: &Path, namespace: &str, job_id: &str) {
    let mut conn = open_raw(path).await;
    sqlx::query(
        "DELETE FROM revoke_cleanup_events
         WHERE namespace=? AND job_id=? AND event_kind='cleanup_rules_applied'",
    )
    .bind(namespace)
    .bind(job_id)
    .execute(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
}

fn sqlite_change_counter(db_path: &Path) -> [u8; 4] {
    let bytes = fs::read(db_path).expect("read sqlite file");
    assert!(bytes.len() >= 28, "sqlite file too short: {}", bytes.len());
    [bytes[24], bytes[25], bytes[26], bytes[27]]
}

#[derive(Debug, PartialEq, Eq)]
struct FileSnap {
    mode: u32,
    size: u64,
    sha256: String,
}

fn snapshot_dir(dir: &Path) -> BTreeMap<String, FileSnap> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(entry.path()).expect("symlink_metadata");
        assert!(meta.is_file(), "unexpected non-file entry {name}");
        let bytes = fs::read(entry.path()).expect("read entry");
        out.insert(
            name,
            FileSnap {
                mode: meta.permissions().mode() & 0o7777,
                size: meta.size(),
                sha256: hash(&bytes),
            },
        );
    }
    out
}

fn clear_auth_env(cmd: &mut Command) {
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
}

fn spawn_serve(db_path: &Path, bind: &str, trusted_db: Option<&Path>) -> Child {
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
    if let Some(trusted) = trusted_db {
        cmd.args(["--trusted-revocations-db", trusted.to_str().unwrap()]);
    }
    clear_auth_env(&mut cmd);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.spawn().expect("spawn rsia serve")
}

fn run_mcp_eof(db_path: &Path, trusted_db: Option<&Path>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rsia"));
    cmd.args([
        "mcp",
        "--data",
        db_path.to_str().unwrap(),
        "--namespace",
        "default",
        "--actor",
        "stdio-agent",
    ]);
    if let Some(trusted) = trusted_db {
        cmd.args(["--trusted-revocations-db", trusted.to_str().unwrap()]);
    }
    clear_auth_env(&mut cmd);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd.output().expect("run rsia mcp")
}

fn wait_for_exit_failure(mut child: Child) -> Output {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            return child.wait_with_output().expect("wait_with_output");
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().expect("wait killed child");
            panic!(
                "rsia serve did not exit within 15s:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

async fn run_serve_until_ready_and_collect_stderr(db_path: &Path) -> String {
    let bind = free_addr();
    let mut child = spawn_serve(db_path, &bind, None);
    let url = format!("http://{bind}/healthz");
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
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

async fn install_cleanup_write_guard_triggers(db_path: &Path) {
    let mut sql = String::new();
    for table in [
        "revoke_cleanup_jobs",
        "revoke_cleanup_frontier",
        "revoke_cleanup_events",
    ] {
        for op in ["INSERT", "UPDATE", "DELETE"] {
            sql.push_str(&format!(
                "CREATE TRIGGER guard_no_write_{table}_{op} BEFORE {op} ON {table} \
                 BEGIN SELECT RAISE(ABORT, 'unexpected_cleanup_write_on_second_startup'); END;\n"
            ));
        }
    }
    exec_sql(db_path, &sql).await;
}

async fn drop_cleanup_write_guard_triggers(db_path: &Path) {
    let mut sql = String::new();
    for table in [
        "revoke_cleanup_jobs",
        "revoke_cleanup_frontier",
        "revoke_cleanup_events",
    ] {
        for op in ["INSERT", "UPDATE", "DELETE"] {
            sql.push_str(&format!(
                "DROP TRIGGER IF EXISTS guard_no_write_{table}_{op};\n"
            ));
        }
    }
    exec_sql(db_path, &sql).await;
}

#[tokio::test]
async fn serve_first_startup_reopens_outdated_jobs_and_second_startup_does_zero_writes() {
    let dir = Scratch::new("serve-reopen");
    let db_path = dir.0.join("rsia.sqlite3");

    // Seed 4 outdated (version-0) jobs covering all 4 CleanupState values plus 1 current job.
    let (j_pending, j_running, j_complete, j_failed, j_current) = {
        let store = Store::open(&db_path).await.unwrap();
        let admin_def = admin("default");
        let admin_b = admin("ns-b");

        for (ns, id) in [
            ("default", "src-pending"),
            ("default", "src-running"),
            ("ns-b", "src-complete"),
            ("ns-b", "src-failed"),
            ("ns-b", "src-current"),
        ] {
            put_source(&store, ns, id).await;
        }

        let mut session = store.session().await.unwrap();
        session
            .put(
                &admin_b,
                "artifact",
                "unknown-derived",
                admin_b.actor(),
                &json!({"schema_version": "rsia.unknown_future_record.v99", "payload": "keep"}),
            )
            .await
            .unwrap();
        session
            .put_edge(&admin_b, "artifact", "unknown-derived", "run", "src-failed")
            .await
            .unwrap();
        session.commit().await.unwrap();

        let jp = LifecycleStore::begin_revoke(
            &admin_def,
            &store,
            source_ref("src-pending"),
            "legacy pending",
            10,
        )
        .await
        .unwrap();
        let jr = LifecycleStore::begin_revoke(
            &admin_def,
            &store,
            source_ref("src-running"),
            "legacy running",
            11,
        )
        .await
        .unwrap();
        let jc = LifecycleStore::begin_revoke(
            &admin_b,
            &store,
            source_ref("src-complete"),
            "legacy complete",
            12,
        )
        .await
        .unwrap();
        assert_eq!(
            drive_to_terminal(&store, "ns-b", &jc.job_id, 13).await,
            CleanupState::Complete
        );
        let jf = LifecycleStore::begin_revoke(
            &admin_b,
            &store,
            source_ref("src-failed"),
            "legacy failed",
            20,
        )
        .await
        .unwrap();
        assert_eq!(
            drive_to_terminal(&store, "ns-b", &jf.job_id, 21).await,
            CleanupState::Failed
        );
        let jcur = LifecycleStore::begin_revoke(
            &admin_b,
            &store,
            source_ref("src-current"),
            "already current",
            30,
        )
        .await
        .unwrap();
        assert_eq!(
            drive_to_terminal(&store, "ns-b", &jcur.job_id, 31).await,
            CleanupState::Complete
        );
        store.close().await;
        (jp.job_id, jr.job_id, jc.job_id, jf.job_id, jcur.job_id)
    };

    for (ns, jid) in [
        ("default", j_pending.as_str()),
        ("default", j_running.as_str()),
        ("ns-b", j_complete.as_str()),
        ("ns-b", j_failed.as_str()),
    ] {
        delete_rules_applied_events(&db_path, ns, jid).await;
    }
    exec_sql(
        &db_path,
        &format!(
            "UPDATE revoke_cleanup_jobs SET state='running', processed_nodes=3 WHERE namespace='default' AND job_id='{j_running}';
             UPDATE revoke_cleanup_frontier SET expanded=1, cursor_src_kind='artifact', cursor_src_id='c-1' WHERE namespace='default' AND job_id='{j_running}';
             UPDATE revoke_cleanup_jobs SET processed_nodes=1 WHERE namespace='default' AND job_id='{j_pending}';
             UPDATE revoke_cleanup_frontier SET expanded=1 WHERE namespace='default' AND job_id='{j_pending}';"
        ),
    )
    .await;

    let watermarks_before = query_lines(
        &db_path,
        "SELECT namespace || '|' || seq || '|' || digest FROM revoke_watermark ORDER BY namespace",
    )
    .await;
    let tombstones_before = query_lines(
        &db_path,
        "SELECT namespace || '|' || kind || '|' || id || '|' || body FROM objects WHERE kind='tombstone' ORDER BY namespace, id",
    )
    .await;
    let ns_b_objects_before = query_lines(
        &db_path,
        "SELECT kind || '|' || id || '|' || revision || '|' || body FROM objects WHERE namespace='ns-b' ORDER BY kind, id",
    )
    .await;

    // Run 1: rsia serve admits directory, reopens all 4 outdated jobs BEFORE binding port,
    // prints structured report to stderr, and leaves the current job & protected facts intact.
    let stderr_1 = run_serve_until_ready_and_collect_stderr(&db_path).await;
    let reopen_pos = stderr_1
        .find("\"cleanup_rules_reopen\"")
        .unwrap_or_else(|| panic!("missing cleanup_rules_reopen in stderr:\n{stderr_1}"));
    let backfill_pos = stderr_1
        .find("\"projection_backfill_start\"")
        .unwrap_or_else(|| panic!("missing projection_backfill_start in stderr:\n{stderr_1}"));
    let listen_pos = stderr_1
        .find("rsia http listening on")
        .unwrap_or_else(|| panic!("missing listening log in stderr:\n{stderr_1}"));
    assert!(
        reopen_pos < backfill_pos && backfill_pos < listen_pos,
        "cleanup reopen must precede projection backfill and port binding:\n{stderr_1}"
    );

    let events_1 = parse_json_events(&stderr_1);
    let reopen_event_1 = events_1
        .iter()
        .find(|e| e["event"] == "cleanup_rules_reopen")
        .expect("cleanup_rules_reopen json line");
    assert_eq!(
        reopen_event_1["current_rules_version"].as_u64(),
        Some(CLEANUP_RULES_VERSION)
    );
    assert_eq!(reopen_event_1["jobs_scanned"].as_u64(), Some(5));
    assert_eq!(reopen_event_1["reopened_count"].as_u64(), Some(4));
    assert_eq!(
        reopen_event_1["reopened_job_ids_truncated"].as_bool(),
        Some(false)
    );
    assert!(
        reopen_event_1.get("reopened").is_none(),
        "stderr log must emit bounded reopened_job_ids instead of full reopened entries: {reopen_event_1}"
    );
    let reopened_ids: Vec<&str> = reopen_event_1["reopened_job_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect();
    for expected_id in [&j_pending, &j_running, &j_complete, &j_failed] {
        assert!(
            reopened_ids.contains(&expected_id.as_str()),
            "expected {expected_id} in reopened report: {reopen_event_1}"
        );
    }
    assert!(
        !reopened_ids.contains(&j_current.as_str()),
        "current version-1 job must not be reopened: {reopen_event_1}"
    );

    // Verify DB state after Run 1: all 4 reopened jobs reset to pending, zero auto-execution,
    // current job untouched, tombstones/watermarks/ns-b objects unchanged.
    for (ns, jid) in [
        ("default", j_pending.as_str()),
        ("default", j_running.as_str()),
        ("ns-b", j_complete.as_str()),
        ("ns-b", j_failed.as_str()),
    ] {
        let rows = query_lines(
            &db_path,
            &format!(
                "SELECT state || '|' || processed_nodes || '|' || COALESCE(last_error, '<null>') \
                 FROM revoke_cleanup_jobs WHERE namespace='{ns}' AND job_id='{jid}'"
            ),
        )
        .await;
        assert_eq!(rows, vec!["pending|0|<null>"], "job {ns}/{jid}");
        let bad_frontier = query_lines(
            &db_path,
            &format!(
                "SELECT CAST(COUNT(*) AS TEXT) FROM revoke_cleanup_frontier \
                 WHERE namespace='{ns}' AND job_id='{jid}' \
                 AND (expanded != 0 OR cursor_src_kind IS NOT NULL OR cursor_src_id IS NOT NULL)"
            ),
        )
        .await;
        assert_eq!(bad_frontier, vec!["0"], "frontier not reset for {ns}/{jid}");
        let latest_rule = query_lines(
            &db_path,
            &format!(
                "SELECT details FROM revoke_cleanup_events \
                 WHERE namespace='{ns}' AND job_id='{jid}' AND event_kind='cleanup_rules_applied' \
                 ORDER BY seq DESC LIMIT 1"
            ),
        )
        .await;
        assert_eq!(
            latest_rule,
            vec![format!("{{\"rules_version\":{CLEANUP_RULES_VERSION}}}")]
        );
    }
    let cur_state = query_lines(
        &db_path,
        &format!(
            "SELECT state FROM revoke_cleanup_jobs WHERE namespace='ns-b' AND job_id='{j_current}'"
        ),
    )
    .await;
    assert_eq!(cur_state, vec!["complete"]);
    assert_eq!(
        query_lines(
            &db_path,
            "SELECT namespace || '|' || seq || '|' || digest FROM revoke_watermark ORDER BY namespace"
        )
        .await,
        watermarks_before
    );
    assert_eq!(
        query_lines(
            &db_path,
            "SELECT namespace || '|' || kind || '|' || id || '|' || body FROM objects WHERE kind='tombstone' ORDER BY namespace, id"
        )
        .await,
        tombstones_before
    );
    assert_eq!(
        query_lines(
            &db_path,
            "SELECT kind || '|' || id || '|' || revision || '|' || body FROM objects WHERE namespace='ns-b' ORDER BY kind, id"
        )
        .await,
        ns_b_objects_before
    );

    // Run 2: install BEFORE INSERT/UPDATE/DELETE RAISE(ABORT) triggers on all three cleanup
    // tables so any write during the second startup aborts startup immediately.
    let jobs_before_2 = query_lines(
        &db_path,
        "SELECT namespace||'|'||job_id||'|'||state||'|'||processed_nodes||'|'||COALESCE(last_error,'<null>') FROM revoke_cleanup_jobs ORDER BY namespace, job_id",
    )
    .await;
    let events_before_2 = query_lines(
        &db_path,
        "SELECT seq||'|'||namespace||'|'||job_id||'|'||event_kind||'|'||details FROM revoke_cleanup_events ORDER BY seq",
    )
    .await;
    let audit_count_before_2 =
        query_lines(&db_path, "SELECT CAST(COUNT(*) AS TEXT) FROM audit").await;

    install_cleanup_write_guard_triggers(&db_path).await;
    let stderr_2 = run_serve_until_ready_and_collect_stderr(&db_path).await;
    assert!(
        !stderr_2.contains("cleanup_rules_reopen"),
        "zero-reopen rsia serve startup must not emit cleanup_rules_reopen on stderr:\n{stderr_2}"
    );
    assert_eq!(
        query_lines(
            &db_path,
            "SELECT namespace||'|'||job_id||'|'||state||'|'||processed_nodes||'|'||COALESCE(last_error,'<null>') FROM revoke_cleanup_jobs ORDER BY namespace, job_id",
        )
        .await,
        jobs_before_2
    );
    assert_eq!(
        query_lines(
            &db_path,
            "SELECT seq||'|'||namespace||'|'||job_id||'|'||event_kind||'|'||details FROM revoke_cleanup_events ORDER BY seq",
        )
        .await,
        events_before_2
    );
    assert_eq!(
        query_lines(&db_path, "SELECT CAST(COUNT(*) AS TEXT) FROM audit").await,
        audit_count_before_2
    );

    // Drop triggers and also verify SQLite header change counter (bytes 24..28) and file SHA-256
    // remain byte-for-byte identical across a direct reopen_outdated_cleanup_jobs call.
    drop_cleanup_write_guard_triggers(&db_path).await;
    {
        let store = Store::open(&db_path).await.unwrap();
        store.close().await;
    }
    let counter_before = sqlite_change_counter(&db_path);
    let sha_before = hash(&fs::read(&db_path).unwrap());
    {
        let store = Store::open(&db_path).await.unwrap();
        let report = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 999_999)
            .await
            .unwrap();
        assert_eq!(report.jobs_scanned, 5);
        assert!(report.reopened.is_empty());
        assert_eq!(
            sqlite_change_counter(&db_path),
            counter_before,
            "SQLite header change counter must not change on zero-reopen scan"
        );
        // Holding an external BEGIN IMMEDIATE write lock proves zero-reopen startup
        // does not even attempt to acquire a SQLite write transaction.
        let mut locker = open_raw(&db_path).await;
        sqlx::raw_sql("BEGIN IMMEDIATE")
            .execute(&mut locker)
            .await
            .unwrap();
        let locked_report = LifecycleStore::reopen_outdated_cleanup_jobs(&store, 1_000_000)
            .await
            .expect("zero-reopen scan must stay read-only and never call BEGIN IMMEDIATE");
        assert_eq!(locked_report.jobs_scanned, 5);
        assert!(locked_report.reopened.is_empty());
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut locker)
            .await
            .unwrap();
        locker.close().await.unwrap();
        store.close().await;
    }
    assert_eq!(sqlite_change_counter(&db_path), counter_before);
    assert_eq!(hash(&fs::read(&db_path).unwrap()), sha_before);
}

#[tokio::test]
async fn mcp_startup_reopens_outdated_job_on_stderr_only_and_second_run_writes_zero() {
    let dir = Scratch::new("mcp-reopen");
    let db_path = dir.0.join("rsia.sqlite3");

    let job_id = {
        let store = Store::open(&db_path).await.unwrap();
        put_source(&store, "default", "src-mcp-old").await;
        let ctx = admin("default");
        let job = LifecycleStore::begin_revoke(
            &ctx,
            &store,
            source_ref("src-mcp-old"),
            "legacy mcp job",
            10,
        )
        .await
        .unwrap();
        assert_eq!(
            drive_to_terminal(&store, "default", &job.job_id, 11).await,
            CleanupState::Complete
        );
        store.close().await;
        job.job_id
    };
    delete_rules_applied_events(&db_path, "default", &job_id).await;

    // First rsia mcp run reopens the outdated job and writes report strictly to stderr.
    let out1 = run_mcp_eof(&db_path, None);
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    assert!(
        stdout1.is_empty(),
        "rsia mcp startup reopen must never write to stdout: {stdout1:?}\nstderr:\n{stderr1}"
    );
    let events1 = parse_json_events(&stderr1);
    let reopen1 = events1
        .iter()
        .find(|e| e["event"] == "cleanup_rules_reopen")
        .unwrap_or_else(|| panic!("missing cleanup_rules_reopen on mcp stderr:\n{stderr1}"));
    assert_eq!(reopen1["jobs_scanned"].as_u64(), Some(1));
    assert_eq!(reopen1["reopened_count"].as_u64(), Some(1));
    assert_eq!(reopen1["reopened_job_ids_truncated"].as_bool(), Some(false));
    assert_eq!(
        reopen1["reopened_job_ids"][0].as_str(),
        Some(job_id.as_str())
    );

    let state = query_lines(
        &db_path,
        &format!(
            "SELECT state FROM revoke_cleanup_jobs WHERE namespace='default' AND job_id='{job_id}'"
        ),
    )
    .await;
    assert_eq!(state, vec!["pending"]);

    // Second rsia mcp run with write-guard triggers on all 3 cleanup tables performs zero writes
    // and emits nothing on stderr (matching strict stderr checks such as test_mcp_stdio.py).
    install_cleanup_write_guard_triggers(&db_path).await;
    let out2 = run_mcp_eof(&db_path, None);
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(
        stdout2.is_empty(),
        "mcp stdout must remain empty: {stdout2:?}"
    );
    assert!(
        !stderr2.contains("cleanup_rules_reopen"),
        "zero-reopen rsia mcp startup must not emit cleanup_rules_reopen on stderr:\n{stderr2}"
    );
    assert!(
        !stderr2.contains("unexpected_cleanup_write_on_second_startup"),
        "second mcp startup must not write to cleanup tables:\n{stderr2}"
    );
}

#[tokio::test]
async fn quarantine_posture_refuses_serve_and_mcp_with_zero_writes_and_never_reopens() {
    let dir = Scratch::new("quarantine-reopen");
    let data_dir = dir.0.join("restored");
    let anchor_dir = dir.0.join("anchor");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&anchor_dir)
        .unwrap();

    let db_path = data_dir.join("rsia.sqlite3");
    let anchor_db = anchor_dir.join("rsia.sqlite3");

    let job_id = {
        let store = Store::open(&db_path).await.unwrap();
        put_source(&store, "default", "src-quarantined").await;
        let ctx = admin("default");
        let job = LifecycleStore::begin_revoke(
            &ctx,
            &store,
            source_ref("src-quarantined"),
            "legacy quarantined job",
            10,
        )
        .await
        .unwrap();
        assert_eq!(
            drive_to_terminal(&store, "default", &job.job_id, 11).await,
            CleanupState::Complete
        );
        store.close().await;
        job.job_id
    };
    delete_rules_applied_events(&db_path, "default", &job_id).await;
    // Checkpoint and remove any transient -wal/-shm before snapping the quarantined dir.
    {
        let store = Store::open(&db_path).await.unwrap();
        store.close().await;
    }
    for suffix in ["-wal", "-shm"] {
        let p = PathBuf::from(format!("{}{suffix}", db_path.display()));
        let _ = fs::remove_file(&p);
    }

    // Create an unrelated anchor DB for the mismatched --trusted-revocations-db case.
    {
        let store = Store::open(&anchor_db).await.unwrap();
        put_source(&store, "default", "src-other-anchor").await;
        let ctx = admin("default");
        LifecycleStore::begin_revoke(&ctx, &store, source_ref("src-other-anchor"), "anchor", 50)
            .await
            .unwrap();
        store.close().await;
    }

    // Place a restore receipt (0600) so the directory enters quarantine posture.
    let receipt_path = data_dir.join(RESTORE_RECEIPT_FILE);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&receipt_path)
            .unwrap();
        writeln!(
            f,
            "{}",
            json!({
                "schema_version": "rsia.restore_receipt.v3",
                "backup_schema": "rsia.backup.v2",
                "backup_manifest_sha256": hash(b"fake-manifest"),
                "trusted_facts_digest": hash(b"fake-facts"),
                "restored_at": 100,
                "watermarks": {},
                "new_namespaces": [],
                "replayed_revoke_events": 0,
            })
        )
        .unwrap();
    }

    let snap_before = snapshot_dir(&data_dir);
    let counter_before = sqlite_change_counter(&db_path);
    assert!(
        !snap_before.contains_key(".rsia.lock")
            && !snap_before.contains_key("rsia.sqlite3-wal")
            && !snap_before.contains_key("rsia.sqlite3-shm"),
        "clean quarantined fixture must contain no lock or wal/shm: {snap_before:?}"
    );

    // 1. rsia serve without --trusted-revocations-db -> quarantine, zero writes
    let bind1 = free_addr();
    let out_serve_missing = wait_for_exit_failure(spawn_serve(&db_path, &bind1, None));
    assert!(!out_serve_missing.status.success());
    let err_sm = String::from_utf8_lossy(&out_serve_missing.stderr);
    assert!(
        err_sm.contains("recovery_quarantine") || err_sm.contains("quarantine"),
        "expected quarantine error on serve (missing anchor):\n{err_sm}"
    );
    assert!(
        !err_sm.contains("cleanup_rules_reopen"),
        "quarantined serve must never emit cleanup_rules_reopen:\n{err_sm}"
    );
    assert_eq!(snapshot_dir(&data_dir), snap_before);
    assert_eq!(sqlite_change_counter(&db_path), counter_before);

    // 2. rsia serve with mismatched --trusted-revocations-db -> quarantine, zero writes
    let bind2 = free_addr();
    let out_serve_mismatch = wait_for_exit_failure(spawn_serve(&db_path, &bind2, Some(&anchor_db)));
    assert!(!out_serve_mismatch.status.success());
    let err_sx = String::from_utf8_lossy(&out_serve_mismatch.stderr);
    assert!(
        err_sx.contains("recovery_quarantine") || err_sx.contains("quarantine"),
        "expected quarantine error on serve (mismatched anchor):\n{err_sx}"
    );
    assert!(
        !err_sx.contains("cleanup_rules_reopen"),
        "quarantined serve (mismatched anchor) must never emit cleanup_rules_reopen:\n{err_sx}"
    );
    assert_eq!(snapshot_dir(&data_dir), snap_before);
    assert_eq!(sqlite_change_counter(&db_path), counter_before);

    // 3. rsia mcp without --trusted-revocations-db -> quarantine, zero writes
    let out_mcp_missing = run_mcp_eof(&db_path, None);
    assert!(!out_mcp_missing.status.success());
    assert!(out_mcp_missing.stdout.is_empty());
    let err_mm = String::from_utf8_lossy(&out_mcp_missing.stderr);
    assert!(
        err_mm.contains("recovery_quarantine") || err_mm.contains("quarantine"),
        "expected quarantine error on mcp (missing anchor):\n{err_mm}"
    );
    assert!(
        !err_mm.contains("cleanup_rules_reopen"),
        "quarantined mcp must never emit cleanup_rules_reopen:\n{err_mm}"
    );
    assert_eq!(snapshot_dir(&data_dir), snap_before);
    assert_eq!(sqlite_change_counter(&db_path), counter_before);

    // 4. rsia mcp with mismatched --trusted-revocations-db -> quarantine, zero writes
    let out_mcp_mismatch = run_mcp_eof(&db_path, Some(&anchor_db));
    assert!(!out_mcp_mismatch.status.success());
    assert!(out_mcp_mismatch.stdout.is_empty());
    let err_mx = String::from_utf8_lossy(&out_mcp_mismatch.stderr);
    assert!(
        err_mx.contains("recovery_quarantine") || err_mx.contains("quarantine"),
        "expected quarantine error on mcp (mismatched anchor):\n{err_mx}"
    );
    assert!(
        !err_mx.contains("cleanup_rules_reopen"),
        "quarantined mcp (mismatched anchor) must never emit cleanup_rules_reopen:\n{err_mx}"
    );
    assert_eq!(snapshot_dir(&data_dir), snap_before);
    assert_eq!(sqlite_change_counter(&db_path), counter_before);

    // Confirm read-only that the outdated job is still `complete` and untouched.
    let final_state = query_lines(
        &db_path,
        &format!(
            "SELECT state FROM revoke_cleanup_jobs WHERE namespace='default' AND job_id='{job_id}'"
        ),
    )
    .await;
    assert_eq!(final_state, vec!["complete"]);
    let reopen_events = query_lines(
        &db_path,
        &format!("SELECT CAST(COUNT(*) AS TEXT) FROM revoke_cleanup_events WHERE namespace='default' AND job_id='{job_id}' AND event_kind='cleanup_resweep_reopened'"),
    )
    .await;
    assert_eq!(reopen_events, vec!["0"]);
}

#[tokio::test]
async fn serve_startup_reopen_caps_logged_job_ids_at_20_with_total_count() {
    let dir = Scratch::new("cap-20");
    let db_path = dir.0.join("rsia.sqlite3");

    let mut job_ids = Vec::new();
    {
        let store = Store::open(&db_path).await.unwrap();
        let ctx = admin("default");
        for idx in 0..25 {
            let src = format!("src-cap-{idx:02}");
            put_source(&store, "default", &src).await;
            let job = LifecycleStore::begin_revoke(
                &ctx,
                &store,
                source_ref(&src),
                "legacy bulk job",
                100 + idx as i64,
            )
            .await
            .unwrap();
            assert_eq!(
                drive_to_terminal(&store, "default", &job.job_id, 200 + idx as i64 * 4).await,
                CleanupState::Complete
            );
            job_ids.push(job.job_id);
        }
        store.close().await;
    }
    for job_id in &job_ids {
        delete_rules_applied_events(&db_path, "default", job_id).await;
    }

    let stderr_1 = run_serve_until_ready_and_collect_stderr(&db_path).await;
    let events_1 = parse_json_events(&stderr_1);
    let reopen_events: Vec<&Value> = events_1
        .iter()
        .filter(|e| e["event"] == "cleanup_rules_reopen")
        .collect();
    assert_eq!(
        reopen_events.len(),
        1,
        "expected 1 reopen event:\n{stderr_1}"
    );
    let ev = reopen_events[0];
    assert_eq!(ev["jobs_scanned"].as_u64(), Some(25));
    assert_eq!(ev["reopened_count"].as_u64(), Some(25));
    assert_eq!(ev["reopened_job_ids_truncated"].as_bool(), Some(true));
    let logged_ids = ev["reopened_job_ids"].as_array().unwrap();
    assert_eq!(logged_ids.len(), 20, "must cap logged job IDs at 20: {ev}");
    assert!(ev.get("reopened").is_none());

    let pending_count = query_lines(
        &db_path,
        "SELECT CAST(COUNT(*) AS TEXT) FROM revoke_cleanup_jobs WHERE state='pending'",
    )
    .await;
    assert_eq!(pending_count, vec!["25"]);

    // Second startup emits no cleanup_rules_reopen line and writes nothing.
    install_cleanup_write_guard_triggers(&db_path).await;
    let stderr_2 = run_serve_until_ready_and_collect_stderr(&db_path).await;
    assert!(
        !stderr_2.contains("cleanup_rules_reopen"),
        "second startup with 0 reopened jobs must stay silent:\n{stderr_2}"
    );
}
