//! Integration tests for `rsia restore-scrub` CLI wiring, `mount_gate` enforcement,
//! and `scripts/restore_backup.py` invocation (`plan2:A1-03`, `plan2:AM-47`,
//! `plan2:D-77`, `plan2:LC-05`).

#![cfg(unix)]

use evo_core::{Context, Role, hash};
use evo_engine::data_directory_lock::DataDirectoryLock;
use evo_engine::startup_gate::{RESTORE_ADMISSION_FILE, RESTORE_RECEIPT_FILE};
use evo_storage::Store;
use evo_storage::lifecycle::{BackupManifest, BackupName, LifecycleStore, TypedObjectRef};
use evo_storage::memory::banks::{ConfigureBankRequest, CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::ingest::{CodeRoundInput, IngestCandidate, IngestInput};
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, Permissions};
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
    let host = Context::new("default", "host-1", Role::Host).unwrap();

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
        .ingest_memory_trace(
            &host,
            &IngestInput {
                bank_id: created.bank_id.clone(),
                bank_epoch_id: created.bank_epoch_id.clone(),
                ingest_id: "ing-revoked".into(),
                run_id: "run-revoked".into(),
                scope_id: "project".into(),
                role_tag: "coder".into(),
                payload_sha256: "a".repeat(64),
                actor_host: "host-1".into(),
                actor_host_class: "claude".into(),
                echo_spans_json: "[]".into(),
                echo_spans_truncated: false,
                redactions: BTreeMap::new(),
                gap_reasons: Vec::new(),
                candidates: vec![IngestCandidate {
                    signal_sha256: hash(b"sig-revoked"),
                    narrative_summary: format!("{MARKER} secret narrative"),
                    own_details: Some(format!("{MARKER} detail")),
                }],
                code_round: Some(CodeRoundInput {
                    step_key: "s1".into(),
                    pre_tree_sha: "1".repeat(40),
                    post_tree_sha: "2".repeat(40),
                    worktree_side: "none".into(),
                    worktree_state_sha256: None,
                    patch: format!("+{MARKER} patch"),
                    original_patch_sha256: "c".repeat(64),
                    redacted_patch_sha256: None,
                    exact_replayable: true,
                    gap_reasons: Vec::new(),
                }),
            },
        )
        .await
        .unwrap();
    session
        .ingest_memory_trace(
            &host,
            &IngestInput {
                bank_id: created.bank_id.clone(),
                bank_epoch_id: created.bank_epoch_id.clone(),
                ingest_id: "ing-kept".into(),
                run_id: "run-kept".into(),
                scope_id: "project".into(),
                role_tag: "coder".into(),
                payload_sha256: "b".repeat(64),
                actor_host: "host-1".into(),
                actor_host_class: "claude".into(),
                echo_spans_json: "[]".into(),
                echo_spans_truncated: false,
                redactions: BTreeMap::new(),
                gap_reasons: Vec::new(),
                candidates: vec![IngestCandidate {
                    signal_sha256: hash(b"sig-kept"),
                    narrative_summary: "preserved narrative".into(),
                    own_details: None,
                }],
                code_round: None,
            },
        )
        .await
        .unwrap();
    session
        .bump_watermark(&ctx, &hash(b"wm-initial"))
        .await
        .unwrap();
    session.commit().await.unwrap();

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

async fn wait_health_and_stop(mut child: Child, addr: &str) -> String {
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
            let output = child.wait_with_output().unwrap();
            panic!(
                "rsia serve exited early ({status}): stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        if let Ok(resp) = client
            .get(&url)
            .header(reqwest::header::CONNECTION, "close")
            .send()
            .await
            && resp.status().is_success()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {url}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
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

#[tokio::test]
async fn unscrubbed_restored_dir_is_refused_by_serve_and_mcp_then_admitted_after_restore_scrub() {
    let fixture = create_revoked_memory_backup("gate").await;
    let restored = fixture.root.join("restored-unscrubbed");

    // Restore without invoking --rsia-bin so the directory has restore.json and
    // pending revocation cleanup, but has not been scrubbed yet.
    let restore_out = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env_remove("RSIA_BIN")
        .arg(RESTORE_SCRIPT)
        .args(["--backup", fixture.backup.to_str().unwrap()])
        .args(["--dest", restored.to_str().unwrap()])
        .args(["--revoke-delta", fixture.delta.to_str().unwrap()])
        .args(["--trusted-revocations-db", fixture.live.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        restore_out.status.success(),
        "restore_backup.py failed: {} {}",
        String::from_utf8_lossy(&restore_out.stdout),
        String::from_utf8_lossy(&restore_out.stderr)
    );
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

    // 3. Even a forged `restore.scrub.json` (plus manual epoch rotation without running
    //    `restore-scrub`) must be refused by `rsia serve` before admission.
    let receipt_sha = hash(&fs::read(restored.join(RESTORE_RECEIPT_FILE)).unwrap());
    let forged = json!({
        "format": "restore_scrub_v1",
        "receipt_sha256": receipt_sha,
        "scrubbed_at": 1,
        "scope": "local_only_not_for_export",
    });
    let scrub_path = restored.join("restore.scrub.json");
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
    let bind2 = free_addr();
    let _forged_err = run_expect_refused(&[
        "serve",
        "--bind",
        &bind2,
        "--data",
        data.to_str().unwrap(),
        "--trusted-revocations-db",
        fixture.live.to_str().unwrap(),
    ])
    .await;
    assert!(
        !restored.join(RESTORE_ADMISSION_FILE).exists(),
        "refused serve must not write restore.admission.json"
    );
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

    // Verify revoked memory text, postings, and patch_blob were physically erased.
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
    assert!(restored.join("restore.scrub.json").is_file());
    assert!(
        !restored.join(".rsia.lock").exists(),
        "transient .rsia.lock should be removed before publish"
    );

    let data = restored.join("rsia.sqlite3");
    let jobs = query_texts(&data, "SELECT state FROM revoke_cleanup_jobs").await;
    assert_eq!(jobs, ["complete"]);
    let epochs = query_texts(&data, "SELECT bank_epoch_id FROM memory_banks").await;
    assert_ne!(epochs, [fixture.original_epoch]);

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
