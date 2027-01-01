//! End-to-end restart test for `rsia serve` after `memory.cleanup.run` exports
//! deleted recall receipts to `exports/cleanup-<job_id>.jsonl`
//! (`plan2:AM-16`, `plan2:D-84`, `plan2:A1-14`).

#![cfg(unix)]

use evo_core::clock::Clock;
use evo_core::{Context, Role};
use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind};
use evo_storage::memory::cleanup::DeletedReceipt;
use evo_storage::sqlx::{self, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use evo_storage::{LocalPermissionTarget, Store, check_local_permissions};
use serde_json::{Value, json};
use std::fs::{self, Permissions};
use std::net::TcpListener;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DAY_MS: i64 = 86_400_000;
const ADMIN_TOKEN: &str = "CLEANUP-RESTART-ADMIN-0123456789";
const AGENT_TOKEN: &str = "CLEANUP-RESTART-AGENT-0123456789";
const HOST_TOKEN: &str = "CLEANUP-RESTART-HOST-01234567890";
const EVAL_TOKEN: &str = "CLEANUP-RESTART-EVAL-01234567890";

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-cleanup-restart-{label}-{}-{nonce}",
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
        "RSIA_ADMIN_TOKEN_SHA256",
        "RSIA_MANAGEMENT_TOKEN",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("RSIA_HTTP_TOKEN", AGENT_TOKEN);
    cmd.env("RSIA_HOST_TOKEN", HOST_TOKEN);
    cmd.env("RSIA_ADMIN_TOKEN", ADMIN_TOKEN);
    cmd.env("RSIA_EVALUATOR_TOKEN", EVAL_TOKEN);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.spawn().expect("spawn rsia serve")
}

async fn wait_health_ready(child: &mut Child, bind: &str) {
    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("http://{bind}/v1/health");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                use std::io::Read;
                let _ = stderr.read_to_string(&mut err);
            }
            panic!("rsia serve exited before /v1/health ready:\n{err}");
        }
        if let Ok(resp) = client
            .get(&url)
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .header("connection", "close")
            .send()
            .await
            && resp.status().is_success()
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for /v1/health on {bind}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn stop_serve(mut child: Child) {
    let pid = child.id().to_string();
    let _ = Command::new("kill").args(["-TERM", &pid]).status();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            assert!(
                status.success(),
                "rsia serve should stop cleanly on SIGTERM: {status:?}"
            );
            return;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("rsia serve did not exit on SIGTERM within 10s");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_serve_refused(mut child: Child) -> String {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            let out = child.wait_with_output().expect("wait_with_output");
            assert!(
                !out.status.success(),
                "expected rsia serve startup refusal, got success"
            );
            return String::from_utf8_lossy(&out.stderr).into_owned();
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let out = child.wait_with_output().expect("wait killed");
            panic!(
                "rsia serve stayed alive instead of refusing startup:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[tokio::test]
async fn real_rsia_serve_restarts_cleanly_after_cleanup_export_and_refuses_tampering() {
    let scratch = Scratch::new("serve");
    let data_dir = scratch.0.join("data");
    fs::DirBuilder::new().mode(0o700).create(&data_dir).unwrap();
    let db_path = data_dir.join("rsia.sqlite3");

    // Seed a bank and one old (>30d) recall receipt in the database before starting rsia serve.
    let bank_id = {
        let store = Store::open(&db_path).await.unwrap();
        let admin = Context::new("default", "service-admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        let created = session
            .create_memory_bank(
                &admin,
                InstanceKind::PersistentDev,
                &CreateBankRequest {
                    request_key: "seed-bank-restart".into(),
                    repo_id: "repo-restart".into(),
                    bank_label: "main".into(),
                    data_use: DataUse::Development,
                },
            )
            .await
            .unwrap();
        session.commit().await.unwrap();
        let d = "a".repeat(64);
        let old_ts = Clock::process().millis().unwrap() - 45 * DAY_MS;
        let mut conn =
            SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db_path))
                .await
                .unwrap();
        sqlx::query(
            "INSERT INTO memory_recall_receipts(
                receipt_id,bank_id,bank_epoch_id,snapshot_id,actor,actor_host_class,
                source_ingress,request_key,request_payload_sha256,run_id,
                read_watermark_seq,ns_revoke_seq,ns_revoke_digest,
                memory_context_sha256,policy_digest,offered_count,delivered_count,
                attached_status,recorded_at_ms
             ) VALUES('rcpt-restart-old',?,?,NULL,'agent','host-class','http','rk-old',?,'run-1',1,0,?,NULL,?,0,0,'not_claimed',?)",
        )
        .bind(&created.bank_id)
        .bind(&created.bank_epoch_id)
        .bind(&d)
        .bind(&d)
        .bind(&d)
        .bind(old_ts)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();
        store.close().await;
        created.bank_id
    };

    // 1. Start real `rsia serve` #1 and run `memory.cleanup.run` over HTTP.
    let bind1 = free_addr();
    let mut serve1 = spawn_serve(&db_path, &bind1);
    wait_health_ready(&mut serve1, &bind1).await;

    let client = reqwest::Client::builder()
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let submit: Value = client
        .post(format!("http://{bind1}/v1/manage/memory.cleanup.run"))
        .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
        .header("connection", "close")
        .json(&json!({
            "request_key": "restart-cleanup-1",
            "bank_id": bank_id,
            "receipt_retention_days": 30,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let job_id = submit["id"].as_str().expect("job id").to_owned();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let done: Value = loop {
        let view: Value = client
            .get(format!("http://{bind1}/v1/manage/jobs/{job_id}"))
            .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
            .header("connection", "close")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if matches!(
            view["state"].as_str(),
            Some("succeeded" | "failed" | "cancelled" | "blocked")
        ) {
            break view;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "cleanup job did not finish: {view}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert_eq!(done["state"], "succeeded", "{done}");
    assert_eq!(done["result"]["receipts_deleted"], 1, "{done}");
    let export_rel = done["result"]["export_file"].as_str().unwrap().to_owned();
    assert_eq!(export_rel, format!("exports/cleanup-{job_id}.jsonl"));

    // Gracefully stop `rsia serve` #1.
    drop(client);
    stop_serve(serve1);

    // 2. Verify exported JSONL metadata and `check_local_permissions` passes.
    let export_path = data_dir.join(&export_rel);
    let meta = fs::symlink_metadata(&export_path).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let lines: Vec<DeletedReceipt> = fs::read_to_string(&export_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].receipt_id, "rcpt-restart-old");
    check_local_permissions(LocalPermissionTarget::Database(&db_path))
        .expect("check_local_permissions must allow cleanup-<job_id>.jsonl after cleanup");

    // 3. Restart real `rsia serve` #2 on the SAME data directory -> must boot and answer /v1/health!
    let bind2 = free_addr();
    let mut serve2 = spawn_serve(&db_path, &bind2);
    wait_health_ready(&mut serve2, &bind2).await;
    stop_serve(serve2);

    // 4. Negative restart checks on real `rsia serve`:
    //    (a) chmod 0644 on cleanup-<job_id>.jsonl -> refused with data_directory_insecure.
    fs::set_permissions(&export_path, Permissions::from_mode(0o644)).unwrap();
    let err = wait_serve_refused(spawn_serve(&db_path, &free_addr()));
    assert!(err.contains("data_directory_insecure"), "stderr={err}");
    fs::set_permissions(&export_path, Permissions::from_mode(0o600)).unwrap();

    //    (b) hardlink (nlink == 2) -> refused.
    let alias = scratch.0.join("hardlink-alias.jsonl");
    fs::hard_link(&export_path, &alias).unwrap();
    let err = wait_serve_refused(spawn_serve(&db_path, &free_addr()));
    assert!(err.contains("data_directory_insecure"), "stderr={err}");
    fs::remove_file(&alias).unwrap();

    //    (c) unrelated regular filename under exports/ -> refused.
    let other_file = data_dir.join("exports/other.jsonl");
    fs::write(&other_file, b"{}\n").unwrap();
    fs::set_permissions(&other_file, Permissions::from_mode(0o600)).unwrap();
    let err = wait_serve_refused(spawn_serve(&db_path, &free_addr()));
    assert!(err.contains("data_directory_insecure"), "stderr={err}");
    fs::remove_file(&other_file).unwrap();

    //    (d) symlink with exact same name cleanup-<job_id>.jsonl -> refused.
    let outside = scratch.0.join("outside.jsonl");
    fs::write(&outside, b"{}\n").unwrap();
    fs::set_permissions(&outside, Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&export_path).unwrap();
    symlink(&outside, &export_path).unwrap();
    let err = wait_serve_refused(spawn_serve(&db_path, &free_addr()));
    assert!(err.contains("data_directory_insecure"), "stderr={err}");
}
