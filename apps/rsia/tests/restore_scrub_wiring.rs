//! Integration tests for `rsia restore-scrub` CLI wiring, `mount_gate` enforcement,
//! migration-set verification, retry after mid-scrub interruption, and
//! `scripts/restore_backup.py` invocation (`plan2:A1-03`, `plan2:AM-47`,
//! `plan2:D-77`, `plan2:LC-05`).

#![cfg(unix)]

use evo_core::{Context, Role, hash};
use evo_engine::data_directory_lock::DataDirectoryLock;
use evo_engine::startup_gate::{RESTORE_ADMISSION_FILE, RESTORE_RECEIPT_FILE, RESTORE_SCRUB_FILE};
use evo_storage::Store;
use evo_storage::lifecycle::{BackupManifest, BackupName, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::Read as _;
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RESTORE_SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/restore_backup.py"
);
const MARKER: &str = "zzqxrestorescrubmarker";

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-restore-scrub-{label}-{}-{nonce}",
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

async fn query_texts(db_path: &Path, sql: &str) -> Vec<String> {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    let rows = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_all(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    rows
}

async fn execute_sql(db_path: &Path, sql: &str) {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

fn raw_files_contain_marker(db_path: &Path, marker: &str) -> bool {
    for suffix in ["", "-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let candidate = PathBuf::from(os);
        if let Ok(bytes) = fs::read(&candidate)
            && bytes.windows(marker.len()).any(|w| w == marker.as_bytes())
        {
            return true;
        }
    }
    false
}

struct RestorableBackup {
    _scratch: Scratch,
    root: PathBuf,
    live: PathBuf,
    backup: PathBuf,
    delta: PathBuf,
    original_epoch: String,
}

async fn create_revoked_memory_backup(label: &str) -> RestorableBackup {
    let scratch = Scratch::new(label);
    let root = scratch.0.clone();
    let live_dir = root.join("live");
    fs::DirBuilder::new().mode(0o700).create(&live_dir).unwrap();
    let live = live_dir.join("rsia.sqlite3");

    let store = Store::open(&live).await.unwrap();
    let ctx = admin("default");

    let mut session = store.session().await.unwrap();
    let created = session
        .create_memory_bank(
            &ctx,
            InstanceKind::PersistentDev,
            &CreateBankRequest {
                request_key: "create-main".into(),
                repo_id: "repo".into(),
                bank_label: "main".into(),
                data_use: DataUse::Development,
            },
        )
        .await
        .unwrap();
    session
        .configure_memory_bank(
            &ctx,
            &ConfigureBankRequest {
                request_key: "enable-main".into(),
                bank_id: created.bank_id.clone(),
                allow_host_scope_promotion: None,
                extraction_enabled: Some(true),
            },
        )
        .await
        .unwrap();
    for run_id in ["run-revoked", "run-kept"] {
        let body = json!({
            "id": run_id,
            "owner": "agent",
            "goal": "g",
            "snapshot_id": "snapshot",
            "improver_version": "unavailable",
            "capabilities": [],
            "status": "prepared",
            "source": "trusted_host_snapshot",
            "created_at": 1,
            "host_class": "claude",
            "ingress": "http"
        });
        session
            .put(&ctx, "artifact", run_id, "admin", &body)
            .await
            .unwrap();
        session
            .put_edge(&ctx, "artifact", run_id, "artifact", "snapshot")
            .await
            .unwrap();
    }
    session
        .put_edge(
            &ctx,
            "memory_record",
            "rec-revoked",
            "artifact",
            "run-revoked",
        )
        .await
        .unwrap();
    session
        .put_edge(&ctx, "memory_record", "rec-kept", "artifact", "run-kept")
        .await
        .unwrap();
    session
        .bump_watermark(&ctx, &hash(b"wm-initial"))
        .await
        .unwrap();
    session.commit().await.unwrap();
    store.close().await;

    let bank_id = &created.bank_id;
    let sig_revoked = hash(b"sig-revoked");
    let sig_kept = hash(b"sig-kept");
    let content_revoked = hash(format!("{MARKER} secret narrative").as_bytes());
    let content_kept = hash(b"preserved narrative");
    let patch_sha = "c".repeat(64);
    let pre_tree = "1".repeat(40);
    let post_tree = "2".repeat(40);
    let seed_sql = format!(
        "INSERT INTO memory_records(record_id,bank_id,lineage_id,signal_sha256,scope_id,kind,origin,state,narrative_summary,own_details,inherited_details_block,content_sha256,run_id,ingest_id,commit_seq,ended_seq,created_at_ms) \
         VALUES('rec-revoked','{bank_id}','lin-revoked','{sig_revoked}','project','working_fact','extracted','active','{MARKER} secret narrative','{MARKER} detail',NULL,'{content_revoked}','run-revoked','ing-revoked',1,NULL,1000), \
               ('rec-kept','{bank_id}','lin-kept','{sig_kept}','project','working_fact','extracted','active','preserved narrative',NULL,NULL,'{content_kept}','run-kept','ing-kept',2,NULL,1001); \
         INSERT INTO memory_token_postings(bank_id,token,record_id,term_freq,doc_len,tokenizer_version) \
         VALUES('{bank_id}','{MARKER}','rec-revoked',1,3,'tok-v1'), \
               ('{bank_id}','preserved','rec-kept',1,2,'tok-v1'); \
         INSERT INTO code_threads(thread_id,bank_id,run_id,step_key,scope_id,state,created_at_ms) \
         VALUES('thr_00000000000000000000000000000001','{bank_id}','run-revoked','s1','project','open',1000); \
         INSERT INTO code_rounds(thread_id,bank_id,round_seq,record_id,pre_tree_sha,post_tree_sha,worktree_side,worktree_state_sha256,original_patch_sha256,redacted_patch_sha256,patch_blob,exact_replayable,gap_reasons_json,recorded_at_ms) \
         VALUES('thr_00000000000000000000000000000001','{bank_id}',1,'rec-revoked','{pre_tree}','{post_tree}','none',NULL,'{patch_sha}',NULL,CAST('+{MARKER} patch' AS BLOB),1,'[]',1000); \
         UPDATE memory_banks SET current_seq=2,record_count=2,active_count=2,session_active_count=0 WHERE bank_id='{bank_id}';"
    );
    execute_sql(&live, &seed_sql).await;

    let store = Store::open(&live).await.unwrap();

    // Backup before revoking run-revoked.
    store
        .backup(&ctx, BackupName::parse("snap").unwrap())
        .unwrap()
        .complete()
        .await
        .unwrap();
    let backup = live_dir.join("backups/snap");

    // Revoke run-revoked on the live DB after the backup.
    let revoked = LifecycleStore::begin_revoke(
        &ctx,
        &store,
        TypedObjectRef {
            kind: "artifact".into(),
            id: "run-revoked".into(),
        },
        "revoked after backup",
        9,
    )
    .await
    .unwrap();
    store.close().await;
    let tombstone_raw = query_texts(
        &live,
        "SELECT body FROM objects WHERE namespace='default' AND kind='tombstone' AND id='run-revoked'",
    )
    .await
    .remove(0);

    let manifest_bytes = fs::read(backup.join("backup-manifest.json")).unwrap();
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let base = &manifest.watermarks[0];
    let delta = root.join("delta.json");
    fs::write(
        &delta,
        serde_json::to_vec(&json!({
            "schema_version": "rsia.revoke_delta.v1",
            "base_manifest_sha256": hash(&manifest_bytes),
            "namespaces": [{
                "namespace": base.namespace,
                "base_seq": base.seq,
                "base_digest": base.digest,
                "events": [{
                    "seq": base.seq + 1,
                    "previous_digest": base.digest,
                    "digest": revoked.watermark_digest,
                    "source_kind": "artifact",
                    "source_id": "run-revoked",
                    "tombstone_digest": hash(tombstone_raw.as_bytes()),
                    "reason": "revoked after backup",
                    "created_at": 9,
                }],
                "latest_seq": base.seq + 1,
                "latest_digest": revoked.watermark_digest,
            }],
        }))
        .unwrap(),
    )
    .unwrap();

    RestorableBackup {
        _scratch: scratch,
        root,
        live,
        backup,
        delta,
        original_epoch: created.bank_epoch_id,
    }
}

fn dir_snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        let bytes = fs::read(entry.path()).unwrap_or_default();
        out.insert(name, bytes);
    }
    out
}

async fn run_expect_refused(args: &[&str]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let output = child.wait_with_output().unwrap();
            assert!(
                !status.success(),
                "expected refusal for {args:?}, exited 0: stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
            return String::from_utf8_lossy(&output.stderr).into_owned();
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "expected immediate refusal for {args:?}, but process kept running: stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_health(child: &mut Child, addr: &str) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("http://{addr}/healthz");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("rsia serve exited early ({status}): stderr={stderr}");
        }
        if let Ok(resp) = client
            .get(&url)
            .header(reqwest::header::CONNECTION, "close")
            .send()
            .await
            && resp.status().is_success()
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {url}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn stop_child(mut child: Child) -> String {
    let pid = child.id().to_string();
    let _ = Command::new("kill").args(["-TERM", &pid]).status();
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if child.try_wait().unwrap().is_some() {
            let output = child.wait_with_output().unwrap();
            return String::from_utf8_lossy(&output.stderr).into_owned();
        }
        if tokio::time::Instant::now() >= wait_deadline {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "rsia serve did not exit after SIGTERM: stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_health_and_stop(mut child: Child, addr: &str) -> String {
    wait_health(&mut child, addr).await;
    stop_child(child).await
}

fn restore_without_scrub(fixture: &RestorableBackup, dest: &Path) {
    let restore_out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env_remove("RSIA_BIN")
        .arg(RESTORE_SCRIPT)
        .args(["--backup", fixture.backup.to_str().unwrap()])
        .args(["--dest", dest.to_str().unwrap()])
        .args(["--revoke-delta", fixture.delta.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .arg("--defer-scrub")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&restore_out.stdout);
    let stderr = String::from_utf8_lossy(&restore_out.stderr);
    assert!(
        restore_out.status.success(),
        "restore_backup.py --defer-scrub failed: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("SCRUB_DEFERRED") && stdout.contains("rsia restore-scrub"),
        "expected SCRUB_DEFERRED guidance in stdout: {stdout}"
    );
}

async fn user_version(db_path: &Path) -> i64 {
    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(db_path))
        .await
        .unwrap();
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    version
}

#[tokio::test]
async fn unscrubbed_restored_dir_is_refused_by_serve_and_mcp_then_admitted_after_restore_scrub() {
    let fixture = create_revoked_memory_backup("gate").await;
    let restored = fixture.root.join("restored-unscrubbed");
    restore_without_scrub(&fixture, &restored);
    let data = restored.join("rsia.sqlite3");
    let before_serve = dir_snapshot(&restored);

    // 1. Starting `rsia serve` before `restore-scrub` must be refused with zero writes.
    let bind1 = free_addr();
    let serve_err = run_expect_refused(&[
        "serve",
        "--bind",
        &bind1,
        "--data",
        data.to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        serve_err.contains("recovery_quarantine") && serve_err.contains("restore-scrub"),
        "unexpected serve refusal: {serve_err}"
    );
    assert_eq!(
        dir_snapshot(&restored),
        before_serve,
        "refused serve must leave restored directory untouched"
    );
    assert!(!restored.join(RESTORE_ADMISSION_FILE).exists());

    // 2. Starting `rsia mcp` before `restore-scrub` must also be refused with zero writes.
    let _mcp_err = run_expect_refused(&[
        "mcp",
        "--data",
        data.to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert_eq!(dir_snapshot(&restored), before_serve);

    // 3. Even a forged `restore.scrub.json` without running `restore-scrub` must be refused
    //    by `rsia serve` (and `rsia mcp`) with ZERO writes — even when started under a
    //    different `--namespace`, so the restored directory is never poisoned.
    let receipt_sha = hash(&fs::read(restored.join(RESTORE_RECEIPT_FILE)).unwrap());
    let forged = json!({
        "format": "restore_scrub_v1",
        "receipt_sha256": receipt_sha,
        "scrubbed_at": 1,
        "scope": "local_only_not_for_export",
    });
    let scrub_path = restored.join(RESTORE_SCRUB_FILE);
    {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&scrub_path)
            .unwrap();
        f.write_all(serde_json::to_vec(&forged).unwrap().as_slice())
            .unwrap();
    }
    let before_forged = dir_snapshot(&restored);
    let bind2 = free_addr();
    let forged_err = run_expect_refused(&[
        "serve",
        "--bind",
        &bind2,
        "--namespace",
        "other-ns",
        "--data",
        data.to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        forged_err.contains("restore_scrub_required"),
        "unexpected forged-receipt refusal (pending marker set): {forged_err}"
    );
    assert_eq!(
        dir_snapshot(&restored),
        before_forged,
        "forged-receipt refusal must leave restored directory byte-identical with zero writes"
    );
    assert!(
        !restored.join(RESTORE_ADMISSION_FILE).exists(),
        "refused serve must not write restore.admission.json"
    );
    let forged_mcp_err = run_expect_refused(&[
        "mcp",
        "--namespace",
        "other-ns",
        "--data",
        data.to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        forged_mcp_err.contains("restore_scrub_required"),
        "unexpected forged-receipt mcp refusal (pending marker set): {forged_mcp_err}"
    );
    assert_eq!(
        dir_snapshot(&restored),
        before_forged,
        "forged-receipt mcp refusal must leave restored directory byte-identical with zero writes"
    );
    // Even if someone also manually zeroes PRAGMA user_version without scrubbing,
    // `verify_restored_scrubbed_readonly` still refuses with `restore_scrub_incomplete` and zero writes.
    execute_sql(&data, "PRAGMA user_version = 0").await;
    let before_zeroed = dir_snapshot(&restored);
    let bind2b = free_addr();
    let forged_zeroed_err = run_expect_refused(&[
        "serve",
        "--bind",
        &bind2b,
        "--namespace",
        "other-ns",
        "--data",
        data.to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        forged_zeroed_err.contains("restore_scrub_incomplete"),
        "expected restore_scrub_incomplete when marker manually cleared: {forged_zeroed_err}"
    );
    assert_eq!(dir_snapshot(&restored), before_zeroed);
    execute_sql(&data, "PRAGMA user_version = 1").await;
    fs::remove_file(&scrub_path).unwrap();

    // 4. `rsia restore-scrub` without `--trusted-revocations-db` on an unadmitted restore
    //    must be refused by `mount_gate`.
    let scrub_no_anchor = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", restored.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !scrub_no_anchor.status.success(),
        "restore-scrub must enforce mount_gate anchor check on unadmitted restore"
    );
    assert!(
        String::from_utf8_lossy(&scrub_no_anchor.stderr).contains("recovery_quarantine"),
        "stderr={}",
        String::from_utf8_lossy(&scrub_no_anchor.stderr)
    );

    // 5. Run `rsia restore-scrub --data-dir <restored> --trusted-revocations-db <live>`.
    let scrub_out = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", restored.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        scrub_out.status.success(),
        "restore-scrub failed: stdout={} stderr={}",
        String::from_utf8_lossy(&scrub_out.stdout),
        String::from_utf8_lossy(&scrub_out.stderr)
    );
    let report: Value = serde_json::from_slice(&scrub_out.stdout).unwrap();
    assert_eq!(report["cleanup_jobs_run"], 1);
    assert_eq!(report["epochs_rotated"], 1);
    assert!(scrub_path.is_file());
    assert_eq!(
        fs::symlink_metadata(&scrub_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert!(
        !restored.join(RESTORE_ADMISSION_FILE).exists(),
        "restore-scrub must not prematurely write restore.admission.json"
    );

    // Verify revoked memory text, postings, patch_blob, and raw SQLite files are clean.
    let revoked_text = query_texts(
        &data,
        "SELECT COALESCE(narrative_summary, own_details, inherited_details_block, '') FROM memory_records WHERE run_id='run-revoked'",
    )
    .await;
    assert_eq!(revoked_text, [""]);
    let leaked_postings = query_texts(
        &data,
        &format!("SELECT token FROM memory_token_postings WHERE token LIKE '%{MARKER}%'"),
    )
    .await;
    assert!(leaked_postings.is_empty());
    let patches = query_texts(
        &data,
        "SELECT COALESCE(CAST(patch_blob AS TEXT), '') FROM code_rounds",
    )
    .await;
    assert_eq!(patches, [""]);
    assert!(!raw_files_contain_marker(&data, MARKER));
    let epochs = query_texts(&data, "SELECT bank_epoch_id FROM memory_banks").await;
    assert_ne!(epochs, std::slice::from_ref(&fixture.original_epoch));
    let jobs = query_texts(&data, "SELECT state FROM revoke_cleanup_jobs").await;
    assert_eq!(jobs, ["complete"]);

    // 6. Now `rsia serve` admits and starts cleanly, then restarts without anchor.
    let addr = free_addr();
    let child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["serve", "--bind", &addr, "--data", data.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = wait_health_and_stop(child, &addr).await;
    assert!(
        stderr.contains("recovery=restored_verified"),
        "expected restored_verified in stderr: {stderr}"
    );
    assert!(restored.join(RESTORE_ADMISSION_FILE).is_file());

    let addr2 = free_addr();
    let child2 = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["serve", "--bind", &addr2, "--data", data.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr2 = wait_health_and_stop(child2, &addr2).await;
    assert!(
        stderr2.contains("recovery=admitted_previously"),
        "expected admitted_previously in stderr: {stderr2}"
    );
    // Revoked text remains unreadable after serve starts.
    let post_serve_text = query_texts(
        &data,
        "SELECT COALESCE(narrative_summary, own_details, inherited_details_block, '') FROM memory_records WHERE run_id='run-revoked'",
    )
    .await;
    assert_eq!(post_serve_text, [""]);
}

#[tokio::test]
async fn midway_scrub_failure_leaves_pending_state_blocks_serve_and_succeeds_on_retry() {
    let fixture = create_revoked_memory_backup("midway").await;
    let restored = fixture.root.join("restored-midway");
    restore_without_scrub(&fixture, &restored);
    let data = restored.join("rsia.sqlite3");

    // Inject an abort before epoch rotation so `rsia restore-scrub` stops part-way through.
    execute_sql(
        &data,
        "CREATE TRIGGER fail_mid_scrub BEFORE UPDATE OF bank_epoch_id ON memory_banks \
         BEGIN SELECT RAISE(ABORT, 'simulated midway failure'); END;",
    )
    .await;

    let failed = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", restored.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !failed.status.success(),
        "mid-way failure must fail restore-scrub"
    );
    assert!(
        !restored.join(RESTORE_SCRUB_FILE).exists(),
        "failed restore-scrub must not write restore.scrub.json"
    );

    // Because scrub did not finish, `rsia serve` must still refuse startup.
    let bind1 = free_addr();
    let serve_err = run_expect_refused(&[
        "serve",
        "--bind",
        &bind1,
        "--data",
        data.to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        serve_err.contains("recovery_quarantine") && serve_err.contains("restore-scrub"),
        "expected pending-scrub refusal after failed scrub: {serve_err}"
    );
    assert!(!restored.join(RESTORE_ADMISSION_FILE).exists());

    // Remove the injected failure and re-run `rsia restore-scrub`: it must complete cleanly.
    execute_sql(&data, "DROP TRIGGER fail_mid_scrub;").await;
    let retry = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", restored.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        retry.status.success(),
        "retrying restore-scrub after mid-way failure must succeed: stderr={}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert!(restored.join(RESTORE_SCRUB_FILE).is_file());
    assert!(!raw_files_contain_marker(&data, MARKER));

    // Now `rsia serve` admits and starts cleanly and revoked text is unreadable.
    let addr = free_addr();
    let child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["serve", "--bind", &addr, "--data", data.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = wait_health_and_stop(child, &addr).await;
    assert!(stderr.contains("recovery=restored_verified"), "{stderr}");
    assert!(restored.join(RESTORE_ADMISSION_FILE).is_file());
    let revoked_text = query_texts(
        &data,
        "SELECT COALESCE(narrative_summary, own_details, inherited_details_block, '') FROM memory_records WHERE run_id='run-revoked'",
    )
    .await;
    assert_eq!(revoked_text, [""]);
}

#[tokio::test]
async fn restore_backup_with_rsia_bin_invokes_restore_scrub_and_admits_serve_directly() {
    let fixture = create_revoked_memory_backup("script-wired").await;
    let restored = fixture.root.join("restored-wired");

    let restore_out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(RESTORE_SCRIPT)
        .args(["--backup", fixture.backup.to_str().unwrap()])
        .args(["--dest", restored.to_str().unwrap()])
        .args(["--revoke-delta", fixture.delta.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .args(["--rsia-bin", env!("CARGO_BIN_EXE_rsia")])
        .output()
        .unwrap();
    assert!(
        restore_out.status.success(),
        "restore_backup.py --rsia-bin failed: stdout={} stderr={}",
        String::from_utf8_lossy(&restore_out.stdout),
        String::from_utf8_lossy(&restore_out.stderr)
    );
    assert!(restored.join(RESTORE_SCRUB_FILE).is_file());
    assert!(
        !restored.join(".rsia.lock").exists(),
        "transient .rsia.lock should be removed before publish"
    );

    let data = restored.join("rsia.sqlite3");
    let jobs = query_texts(&data, "SELECT state FROM revoke_cleanup_jobs").await;
    assert_eq!(jobs, ["complete"]);
    let epochs = query_texts(&data, "SELECT bank_epoch_id FROM memory_banks").await;
    assert_ne!(epochs, [fixture.original_epoch]);
    assert!(!raw_files_contain_marker(&data, MARKER));

    // Service starts immediately on the first attempt without needing a separate scrub step.
    let addr = free_addr();
    let child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["serve", "--bind", &addr, "--data", data.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = wait_health_and_stop(child, &addr).await;
    assert!(stderr.contains("recovery=restored_verified"), "{stderr}");
    assert!(restored.join(RESTORE_ADMISSION_FILE).is_file());

    // Negative: a failing `--rsia-bin` isolates the restore and never publishes dest.
    let failing_bin = fixture.root.join("failing-rsia");
    fs::write(&failing_bin, "#!/bin/sh\necho scrub boom >&2\nexit 1\n").unwrap();
    fs::set_permissions(&failing_bin, Permissions::from_mode(0o700)).unwrap();
    let isolated_dest = fixture.root.join("restored-failed-scrub");
    let fail_out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(RESTORE_SCRIPT)
        .args(["--backup", fixture.backup.to_str().unwrap()])
        .args(["--dest", isolated_dest.to_str().unwrap()])
        .args(["--revoke-delta", fixture.delta.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .args(["--rsia-bin", failing_bin.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(fail_out.status.code(), Some(1));
    assert!(!isolated_dest.exists());
    let fail_err = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        fail_err.contains("ISOLATE") && fail_err.contains("restore-scrub"),
        "unexpected stderr: {fail_err}"
    );
}

#[tokio::test]
async fn restore_scrub_refuses_while_rsia_serve_is_running() {
    let scratch = Scratch::new("running-serve");
    let dir = scratch.0.join("live");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let data = dir.join("rsia.sqlite3");
    Store::open(&data).await.unwrap().close().await;

    let addr = free_addr();
    let mut serve = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["serve", "--bind", &addr, "--data", data.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_health(&mut serve, &addr).await;

    let scrub_out = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", dir.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&scrub_out.stderr);
    assert!(
        !scrub_out.status.success(),
        "restore-scrub must refuse while rsia serve is running"
    );
    assert!(
        stderr.contains("already locked by another RSIA process"),
        "unexpected lock refusal stderr: {stderr}"
    );

    let _ = stop_child(serve).await;
}

#[tokio::test]
async fn restore_scrub_refuses_migration_mismatch_with_zero_writes() {
    let scratch = Scratch::new("migration-mismatch");

    for (label, mutate_sql) in [
        (
            "checksum-drift",
            "UPDATE _sqlx_migrations SET checksum = zeroblob(48) WHERE version = 1;",
        ),
        (
            "missing-migration",
            "DELETE FROM _sqlx_migrations WHERE version = (SELECT MAX(version) FROM _sqlx_migrations);",
        ),
    ] {
        let dir = scratch.0.join(label);
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let data = dir.join("rsia.sqlite3");
        Store::open(&data).await.unwrap().close().await;
        execute_sql(&data, mutate_sql).await;
        // Close leaves an unopened WAL database with no -wal/-shm files.
        let before = dir_snapshot(&dir);

        let out = Command::new(env!("CARGO_BIN_EXE_rsia"))
            .args(["restore-scrub", "--data-dir", dir.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "{label}: restore-scrub must refuse migration mismatch"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("migration set is not the compiled-in set"),
            "{label}: unexpected stderr={stderr}"
        );
        assert_eq!(
            dir_snapshot(&dir),
            before,
            "{label}: migration mismatch refusal must leave data directory byte-identical with zero writes"
        );
    }
}

#[tokio::test]
async fn restore_scrub_rejects_missing_locked_or_insecure_directory() {
    let scratch = Scratch::new("guards");

    // 1. Missing directory / missing DB must fail without creating anything.
    let missing_dir = scratch.0.join("does-not-exist");
    let out = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", missing_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        !missing_dir.exists(),
        "restore-scrub must not create missing data directory"
    );

    // 2. Locked data directory must be refused by mount_gate.
    let locked_dir = scratch.0.join("locked");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&locked_dir)
        .unwrap();
    let locked_db = locked_dir.join("rsia.sqlite3");
    Store::open(&locked_db).await.unwrap().close().await;
    let _guard = DataDirectoryLock::acquire(&locked_db).unwrap();
    let out_locked = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", locked_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !out_locked.status.success(),
        "restore-scrub must refuse a locked data directory"
    );
    drop(_guard);

    // 3. Insecure directory permissions (0755) must be refused by mount_gate.
    let insecure_dir = scratch.0.join("insecure");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&insecure_dir)
        .unwrap();
    let insecure_db = insecure_dir.join("rsia.sqlite3");
    Store::open(&insecure_db).await.unwrap().close().await;
    execute_sql(&insecure_db, "SELECT 1").await;
    fs::set_permissions(&insecure_dir, Permissions::from_mode(0o755)).unwrap();
    let out_insecure = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "restore-scrub",
            "--data-dir",
            insecure_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out_insecure.status.success(),
        "restore-scrub must refuse insecure directory permissions"
    );
    let err_insecure = String::from_utf8_lossy(&out_insecure.stderr);
    assert!(
        err_insecure.contains("data_directory_insecure"),
        "unexpected stderr: {err_insecure}"
    );
    fs::set_permissions(&insecure_dir, Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn rerun_midway_failure_invalidates_prior_scrub_receipt_and_blocks_serve() {
    let fixture = create_revoked_memory_backup("rerun-midway").await;
    let restored = fixture.root.join("restored-rerun");
    restore_without_scrub(&fixture, &restored);
    let data = restored.join("rsia.sqlite3");
    let scrub_path = restored.join(RESTORE_SCRUB_FILE);

    // 1. First scrub succeeds and writes restore.scrub.json with intact postings for rec-kept.
    let first = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", restored.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(first.status.success());
    assert!(scrub_path.is_file());
    let initial_postings = query_texts(&data, "SELECT token FROM memory_token_postings").await;
    assert!(!initial_postings.is_empty());

    // 2. Abort a second restore-scrub right after drop_postings, before build_postings inserts.
    execute_sql(
        &data,
        "CREATE TRIGGER fail_before_rebuild BEFORE INSERT ON memory_token_postings \
         BEGIN SELECT RAISE(ABORT, 'simulated rerun abort'); END;",
    )
    .await;
    let second = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", restored.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        !second.status.success(),
        "second scrub must fail when rebuild trigger aborts"
    );
    assert!(
        !scrub_path.exists(),
        "re-running restore-scrub must clear the prior restore.scrub.json before mutating the store"
    );
    let after_abort_postings = query_texts(&data, "SELECT token FROM memory_token_postings").await;
    assert!(after_abort_postings.is_empty());

    // Drop the trigger; serve must STILL refuse startup (both missing receipt AND empty postings).
    execute_sql(&data, "DROP TRIGGER fail_before_rebuild;").await;
    let before_serve = dir_snapshot(&restored);
    let bind1 = free_addr();
    let serve_err = run_expect_refused(&[
        "serve",
        "--bind",
        &bind1,
        "--data",
        data.to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        serve_err.contains("recovery_quarantine") && serve_err.contains("restore-scrub"),
        "unexpected serve refusal after interrupted rerun: {serve_err}"
    );
    assert_eq!(dir_snapshot(&restored), before_serve);
    assert!(!restored.join(RESTORE_ADMISSION_FILE).exists());

    // 3. Third restore-scrub finishes cleanly, restores postings, and admits serve.
    let third = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", restored.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        third.status.success(),
        "third scrub must succeed: {}",
        String::from_utf8_lossy(&third.stderr)
    );
    assert!(scrub_path.is_file());
    let rebuilt_postings = query_texts(&data, "SELECT token FROM memory_token_postings").await;
    assert_eq!(rebuilt_postings, initial_postings);

    let addr = free_addr();
    let child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["serve", "--bind", &addr, "--data", data.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = wait_health_and_stop(child, &addr).await;
    assert!(stderr.contains("recovery=restored_verified"), "{stderr}");
    assert!(restored.join(RESTORE_ADMISSION_FILE).is_file());
}

#[tokio::test]
async fn tampered_or_mismatched_restore_scrub_receipt_is_refused_with_zero_writes() {
    use std::io::Write as _;
    let fixture = create_revoked_memory_backup("tampered-receipt").await;
    let restored = fixture.root.join("restored-tampered");
    restore_without_scrub(&fixture, &restored);
    let data = restored.join("rsia.sqlite3");

    // Scrub cleanly so the DB itself passes post-scrub invariants; only restore.scrub.json is bad.
    let ok = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args(["restore-scrub", "--data-dir", restored.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok.status.success());

    let scrub_path = restored.join(RESTORE_SCRUB_FILE);
    let valid_sha = hash(&fs::read(restored.join(RESTORE_RECEIPT_FILE)).unwrap());
    let other_sha = hash(b"different-restore-receipt");
    assert_ne!(valid_sha, other_sha);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "wrong_receipt_sha256",
            serde_json::to_vec(&json!({
                "format": "restore_scrub_v1",
                "receipt_sha256": other_sha,
                "scrubbed_at": 1,
                "scope": "local_only_not_for_export",
            }))
            .unwrap(),
        ),
        (
            "wrong_format",
            serde_json::to_vec(&json!({
                "format": "restore_scrub_v2",
                "receipt_sha256": valid_sha,
                "scrubbed_at": 1,
                "scope": "local_only_not_for_export",
            }))
            .unwrap(),
        ),
        (
            "wrong_scope",
            serde_json::to_vec(&json!({
                "format": "restore_scrub_v1",
                "receipt_sha256": valid_sha,
                "scrubbed_at": 1,
                "scope": "exportable",
            }))
            .unwrap(),
        ),
        (
            "negative_scrubbed_at",
            serde_json::to_vec(&json!({
                "format": "restore_scrub_v1",
                "receipt_sha256": valid_sha,
                "scrubbed_at": -1,
                "scope": "local_only_not_for_export",
            }))
            .unwrap(),
        ),
        (
            "non_hex_sha",
            serde_json::to_vec(&json!({
                "format": "restore_scrub_v1",
                "receipt_sha256": "G".repeat(64),
                "scrubbed_at": 1,
                "scope": "local_only_not_for_export",
            }))
            .unwrap(),
        ),
        (
            "unknown_field",
            serde_json::to_vec(&json!({
                "format": "restore_scrub_v1",
                "receipt_sha256": valid_sha,
                "scrubbed_at": 1,
                "scope": "local_only_not_for_export",
                "extra": true,
            }))
            .unwrap(),
        ),
        (
            "duplicate_json_key",
            format!(
                r#"{{"format":"restore_scrub_v1","format":"restore_scrub_v1","receipt_sha256":"{valid_sha}","scrubbed_at":1,"scope":"local_only_not_for_export"}}"#
            )
            .into_bytes(),
        ),
        ("invalid_utf8", vec![0xff, 0xfe, 0xfd]),
    ];

    for (label, payload) in cases {
        let _ = fs::remove_file(&scrub_path);
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&scrub_path)
            .unwrap();
        f.write_all(&payload).unwrap();
        drop(f);

        let before = dir_snapshot(&restored);
        let bind = free_addr();
        let err = run_expect_refused(&[
            "serve",
            "--bind",
            &bind,
            "--data",
            data.to_str().unwrap(),
            "--trusted-revocations-db",
            fixture.live.to_str().unwrap(),
        ])
        .await;
        assert!(
            err.contains("recovery_quarantine"),
            "{label}: expected recovery_quarantine, got {err}"
        );
        assert_eq!(
            dir_snapshot(&restored),
            before,
            "{label}: refused serve must leave restored directory untouched"
        );
        assert!(!restored.join(RESTORE_ADMISSION_FILE).exists());
    }

    // Symlink restore.scrub.json must also be refused with zero writes.
    let real_target = fixture.root.join("outside-scrub.json");
    {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&real_target)
            .unwrap();
        f.write_all(
            serde_json::to_vec(&json!({
                "format": "restore_scrub_v1",
                "receipt_sha256": valid_sha,
                "scrubbed_at": 1,
                "scope": "local_only_not_for_export",
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
    }
    fs::remove_file(&scrub_path).unwrap();
    std::os::unix::fs::symlink(&real_target, &scrub_path).unwrap();
    let bind = free_addr();
    let sym_err = run_expect_refused(&[
        "serve",
        "--bind",
        &bind,
        "--data",
        data.to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        sym_err.contains("startup_rejected") || sym_err.contains("recovery_quarantine"),
        "symlink restore.scrub.json must be refused: {sym_err}"
    );
    assert!(!restored.join(RESTORE_ADMISSION_FILE).exists());
}

#[tokio::test]
async fn in_db_pending_scrub_marker_blocks_all_four_evasion_paths_and_all_entry_points() {
    let fixture = create_revoked_memory_backup("evasion").await;

    // 1. Delete `restore.json` on an unscrubbed restored dir and start without anchor:
    //    `serve`, `mcp`, `upgrade-snapshot --check`, `upgrade-snapshot`, and `Store::open`
    //    must ALL refuse with non-zero exit and zero writes (not even `.rsia.lock`).
    let dir_no_receipt = fixture.root.join("no-restore-json");
    restore_without_scrub(&fixture, &dir_no_receipt);
    let db_no_receipt = dir_no_receipt.join("rsia.sqlite3");
    assert_eq!(user_version(&db_no_receipt).await, 1);
    fs::remove_file(dir_no_receipt.join(RESTORE_RECEIPT_FILE)).unwrap();
    let snap_no_receipt = dir_snapshot(&dir_no_receipt);

    let bind = free_addr();
    let err_serve = run_expect_refused(&[
        "serve",
        "--bind",
        &bind,
        "--data",
        db_no_receipt.to_str().unwrap(),
    ])
    .await;
    assert!(
        err_serve.contains("restore_scrub_required"),
        "serve after deleting restore.json: {err_serve}"
    );
    assert_eq!(dir_snapshot(&dir_no_receipt), snap_no_receipt);

    let err_mcp = run_expect_refused(&["mcp", "--data", db_no_receipt.to_str().unwrap()]).await;
    assert!(
        err_mcp.contains("restore_scrub_required"),
        "mcp after deleting restore.json: {err_mcp}"
    );
    assert_eq!(dir_snapshot(&dir_no_receipt), snap_no_receipt);

    let up_check = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "upgrade-snapshot",
            "--data-dir",
            dir_no_receipt.to_str().unwrap(),
            "--name",
            "blocked-snap",
            "--check",
        ])
        .output()
        .unwrap();
    assert!(!up_check.status.success());
    assert!(
        String::from_utf8_lossy(&up_check.stderr).contains("restore_scrub_required")
            || String::from_utf8_lossy(&up_check.stdout).contains("restore_scrub_required"),
        "upgrade-snapshot --check: out={} err={}",
        String::from_utf8_lossy(&up_check.stdout),
        String::from_utf8_lossy(&up_check.stderr)
    );
    assert_eq!(dir_snapshot(&dir_no_receipt), snap_no_receipt);

    let up_run = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "upgrade-snapshot",
            "--data-dir",
            dir_no_receipt.to_str().unwrap(),
            "--name",
            "blocked-snap-run",
        ])
        .output()
        .unwrap();
    assert!(!up_run.status.success());
    assert_eq!(dir_snapshot(&dir_no_receipt), snap_no_receipt);

    // Direct `Store::open` (the shared opener used by formal_local_host, serve_owned, and custom hosts)
    // and `mount_gate` both refuse with zero writes.
    let err_store = Store::open(&db_no_receipt)
        .await
        .err()
        .expect("Store::open must refuse pending-scrub DB");
    assert!(err_store.to_string().contains("restore_scrub_required"));
    let err_gate = evo_engine::data_directory_lock::mount_gate(&db_no_receipt, None)
        .await
        .expect_err("mount_gate must refuse pending-scrub DB");
    assert!(err_gate.to_string().contains("restore_scrub_required"));
    assert_eq!(dir_snapshot(&dir_no_receipt), snap_no_receipt);
    assert!(!dir_no_receipt.join(".rsia.lock").exists());

    // 2. Delete `restore.scrub.json` after scrub completes (before first-start admission):
    //    `serve` and `mcp` must still refuse with zero writes.
    let dir_del_scrub = fixture.root.join("deleted-scrub-receipt");
    restore_without_scrub(&fixture, &dir_del_scrub);
    let scrub_ok = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "restore-scrub",
            "--data-dir",
            dir_del_scrub.to_str().unwrap(),
            "--trusted-revocations-db",
            fixture.live.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(scrub_ok.status.success());
    fs::remove_file(dir_del_scrub.join(RESTORE_SCRUB_FILE)).unwrap();
    let snap_del_scrub = dir_snapshot(&dir_del_scrub);
    let bind_del = free_addr();
    let err_del_scrub = run_expect_refused(&[
        "serve",
        "--bind",
        &bind_del,
        "--data",
        dir_del_scrub.join("rsia.sqlite3").to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        err_del_scrub.contains("recovery_quarantine") && err_del_scrub.contains("restore-scrub"),
        "serve after deleting restore.scrub.json: {err_del_scrub}"
    );
    assert_eq!(dir_snapshot(&dir_del_scrub), snap_del_scrub);
    let err_del_scrub_mcp = run_expect_refused(&[
        "mcp",
        "--data",
        dir_del_scrub.join("rsia.sqlite3").to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        err_del_scrub_mcp.contains("recovery_quarantine")
            && err_del_scrub_mcp.contains("restore-scrub"),
        "mcp after deleting restore.scrub.json: {err_del_scrub_mcp}"
    );
    assert_eq!(dir_snapshot(&dir_del_scrub), snap_del_scrub);

    // 3. Copy ONLY the three SQLite files (`rsia.sqlite3`, `-wal`, `-shm`) from an
    //    interrupted WAL-mode unscrubbed database into a clean private directory:
    //    `serve`, `mcp`, and `upgrade-snapshot` all refuse with zero writes.
    let dir_wal_src = fixture.root.join("wal-src");
    restore_without_scrub(&fixture, &dir_wal_src);
    let db_wal_src = dir_wal_src.join("rsia.sqlite3");
    // Open with `Store::open_for_restore_scrub` + trigger to create real WAL/SHM sidecars
    // while `PRAGMA user_version = 1` remains set in page 1.
    execute_sql(
        &db_wal_src,
        "CREATE TRIGGER abort_wal BEFORE UPDATE OF bank_epoch_id ON memory_banks \
         BEGIN SELECT RAISE(ABORT, 'abort with wal'); END;",
    )
    .await;
    let _ = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "restore-scrub",
            "--data-dir",
            dir_wal_src.to_str().unwrap(),
            "--trusted-revocations-db",
            fixture.live.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    // Ensure a non-empty -wal and -shm exist alongside the main DB file while user_version=1.
    let mut wal_conn =
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db_wal_src))
            .await
            .unwrap();
    sqlx::query("PRAGMA journal_mode = WAL")
        .execute(&mut wal_conn)
        .await
        .unwrap();
    sqlx::query("PRAGMA user_version = 1")
        .execute(&mut wal_conn)
        .await
        .unwrap();
    let dir_three = fixture.root.join("only-sqlite-three");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir_three)
        .unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let mut src = db_wal_src.as_os_str().to_os_string();
        src.push(suffix);
        let src_path = PathBuf::from(src);
        assert!(
            src_path.is_file(),
            "expected SQLite member to exist: {}",
            src_path.display()
        );
        let dst_path = dir_three.join(format!("rsia.sqlite3{suffix}"));
        fs::copy(&src_path, &dst_path).unwrap();
        fs::set_permissions(&dst_path, Permissions::from_mode(0o600)).unwrap();
    }
    wal_conn.close().await.unwrap();
    let db_three = dir_three.join("rsia.sqlite3");
    let snap_three = dir_snapshot(&dir_three);
    let bind_three = free_addr();
    let err_three_serve = run_expect_refused(&[
        "serve",
        "--bind",
        &bind_three,
        "--data",
        db_three.to_str().unwrap(),
    ])
    .await;
    assert!(
        err_three_serve.contains("restore_scrub_required"),
        "serve on 3-file SQLite copy: {err_three_serve}"
    );
    assert_eq!(
        dir_snapshot(&dir_three),
        snap_three,
        "3-file SQLite copy refusal must leave all three files byte-identical with zero writes"
    );
    let err_three_mcp = run_expect_refused(&["mcp", "--data", db_three.to_str().unwrap()]).await;
    assert!(err_three_mcp.contains("restore_scrub_required"));
    assert_eq!(dir_snapshot(&dir_three), snap_three);
    let up_three = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "upgrade-snapshot",
            "--data-dir",
            dir_three.to_str().unwrap(),
            "--name",
            "blocked-three",
            "--check",
        ])
        .output()
        .unwrap();
    assert!(!up_three.status.success());
    assert_eq!(dir_snapshot(&dir_three), snap_three);

    // 3b. RestoredVerified path (`restore.json` present + `--trusted-revocations-db` given)
    //     with uncheckpointed WAL carrying `PRAGMA user_version = 1` and NO `-shm` file:
    //     must refuse with `restore_scrub_required` and ZERO writes (must NOT create `-shm`!).
    let dir_restored_wal = fixture.root.join("restored-uncheckpointed-wal");
    restore_without_scrub(&fixture, &dir_restored_wal);
    let db_restored_wal = dir_restored_wal.join("rsia.sqlite3");
    // Reset page 1 to 0, switch to WAL, disable autocheckpoint, write user_version = 1 to WAL only.
    {
        let mut c = SqliteConnection::connect_with(
            &SqliteConnectOptions::new()
                .filename(&db_restored_wal)
                .create_if_missing(false),
        )
        .await
        .unwrap();
        sqlx::query("PRAGMA user_version = 0")
            .execute(&mut c)
            .await
            .unwrap();
        sqlx::query("PRAGMA journal_mode = WAL")
            .execute(&mut c)
            .await
            .unwrap();
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&mut c)
            .await
            .unwrap();
        sqlx::query("PRAGMA wal_autocheckpoint = 0")
            .execute(&mut c)
            .await
            .unwrap();
        sqlx::query("PRAGMA user_version = 1")
            .execute(&mut c)
            .await
            .unwrap();
        // Copy main + -wal (without -shm) into a clean restored directory with restore.json.
        let dir_wal_only = fixture.root.join("restored-wal-no-shm");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir_wal_only)
            .unwrap();
        fs::copy(
            dir_restored_wal.join(RESTORE_RECEIPT_FILE),
            dir_wal_only.join(RESTORE_RECEIPT_FILE),
        )
        .unwrap();
        fs::set_permissions(
            dir_wal_only.join(RESTORE_RECEIPT_FILE),
            Permissions::from_mode(0o600),
        )
        .unwrap();
        for suffix in ["", "-wal"] {
            let mut src = db_restored_wal.as_os_str().to_os_string();
            src.push(suffix);
            let dst = dir_wal_only.join(format!("rsia.sqlite3{suffix}"));
            fs::copy(&src, &dst).unwrap();
            fs::set_permissions(&dst, Permissions::from_mode(0o600)).unwrap();
        }
        c.close().await.unwrap();

        assert!(!dir_wal_only.join("rsia.sqlite3-shm").exists());
        let snap_wal_only = dir_snapshot(&dir_wal_only);
        let bind_wal_only = free_addr();
        let err_wal_only = run_expect_refused(&[
            "serve",
            "--bind",
            &bind_wal_only,
            "--data",
            dir_wal_only.join("rsia.sqlite3").to_str().unwrap(),
            "--trusted-revocations-db",
            fixture.live.to_str().unwrap(),
        ])
        .await;
        assert!(
            err_wal_only.contains("restore_scrub_required"),
            "RestoredVerified uncheckpointed WAL refusal: {err_wal_only}"
        );
        assert!(
            !dir_wal_only.join("rsia.sqlite3-shm").exists(),
            "refusal on RestoredVerified uncheckpointed WAL must not create -shm"
        );
        assert_eq!(dir_snapshot(&dir_wal_only), snap_wal_only);
    }

    // 4. Rename the SQLite file and move it to a different directory:
    //    `serve` and `mcp` refuse with zero writes.
    let dir_renamed = fixture.root.join("moved-dir");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir_renamed)
        .unwrap();
    let renamed_db = dir_renamed.join("custom-renamed.sqlite3");
    fs::copy(&db_no_receipt, &renamed_db).unwrap();
    fs::set_permissions(&renamed_db, Permissions::from_mode(0o600)).unwrap();
    let snap_renamed = dir_snapshot(&dir_renamed);
    let bind_renamed = free_addr();
    let err_renamed = run_expect_refused(&[
        "serve",
        "--bind",
        &bind_renamed,
        "--data",
        renamed_db.to_str().unwrap(),
    ])
    .await;
    assert!(
        err_renamed.contains("restore_scrub_required"),
        "serve on renamed/moved DB: {err_renamed}"
    );
    assert_eq!(dir_snapshot(&dir_renamed), snap_renamed);
    let err_renamed_mcp =
        run_expect_refused(&["mcp", "--data", renamed_db.to_str().unwrap()]).await;
    assert!(
        err_renamed_mcp.contains("restore_scrub_required"),
        "mcp on renamed/moved DB: {err_renamed_mcp}"
    );
    assert_eq!(dir_snapshot(&dir_renamed), snap_renamed);

    // 5. Zero-revocation restore (`events = []`) STILL writes PRAGMA user_version = 1,
    //    refuses `serve`, rotates bank_epoch_id on `restore-scrub`, and admits afterward.
    let manifest_bytes = fs::read(fixture.backup.join("backup-manifest.json")).unwrap();
    let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes).unwrap();
    let anchor_zero = fixture.root.join("anchor-zero.sqlite3");
    fs::copy(fixture.backup.join("rsia.sqlite3"), &anchor_zero).unwrap();
    fs::set_permissions(&anchor_zero, Permissions::from_mode(0o600)).unwrap();
    let delta_zero = fixture.root.join("delta-zero.json");
    fs::write(
        &delta_zero,
        serde_json::to_vec(&json!({
            "schema_version": "rsia.revoke_delta.v1",
            "base_manifest_sha256": hash(&manifest_bytes),
            "namespaces": manifest.watermarks.iter().map(|m| json!({
                "namespace": m.namespace,
                "base_seq": m.seq,
                "base_digest": m.digest,
                "events": [],
                "latest_seq": m.seq,
                "latest_digest": m.digest,
            })).collect::<Vec<_>>(),
        }))
        .unwrap(),
    )
    .unwrap();
    let dir_zero = fixture.root.join("restored-zero-events");
    let out_zero = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env_remove("RSIA_BIN")
        .arg(RESTORE_SCRIPT)
        .args(["--backup", fixture.backup.to_str().unwrap()])
        .args(["--dest", dir_zero.to_str().unwrap()])
        .args(["--revoke-delta", delta_zero.to_str().unwrap()])
        .args(["--trusted-revocations-db", anchor_zero.to_str().unwrap()])
        .arg("--defer-scrub")
        .output()
        .unwrap();
    assert!(
        out_zero.status.success(),
        "{} {}",
        String::from_utf8_lossy(&out_zero.stdout),
        String::from_utf8_lossy(&out_zero.stderr)
    );
    let db_zero = dir_zero.join("rsia.sqlite3");
    assert_eq!(user_version(&db_zero).await, 1);
    let bind_zero = free_addr();
    let err_zero = run_expect_refused(&[
        "serve",
        "--bind",
        &bind_zero,
        "--data",
        db_zero.to_str().unwrap(),
        "--trusted-revocations-db",
        anchor_zero.to_str().unwrap(),
    ])
    .await;
    assert!(err_zero.contains("restore_scrub_required"), "{err_zero}");

    let scrub_zero = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "restore-scrub",
            "--data-dir",
            dir_zero.to_str().unwrap(),
            "--trusted-revocations-db",
            anchor_zero.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(scrub_zero.status.success());
    assert_eq!(user_version(&db_zero).await, 0);
    let epochs_after_zero = query_texts(&db_zero, "SELECT bank_epoch_id FROM memory_banks").await;
    assert_ne!(epochs_after_zero, [fixture.original_epoch]);

    let bind_zero_ok = free_addr();
    let child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .args([
            "serve",
            "--bind",
            &bind_zero_ok,
            "--data",
            db_zero.to_str().unwrap(),
            "--trusted-revocations-db",
            anchor_zero.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr_ok = wait_health_and_stop(child, &bind_zero_ok).await;
    assert!(
        stderr_ok.contains("recovery=restored_verified"),
        "{stderr_ok}"
    );
}
