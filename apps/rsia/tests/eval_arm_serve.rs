//! Startup refusals of `rsia serve` for the instance kind and the evaluation
//! arm file (plan2:D-36, plan2:D-56, plan2:A2-18).
#![cfg(unix)]

use evo_core::{Context, Role, hash};
use evo_storage::Store;
use evo_storage::memory::banks::{CreateBankRequest, DataUse, InstanceKind};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RUN: &str = "run-1";

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rsia-eval-arm-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let path = path.canonicalize().unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path.join(RUN))
            .unwrap();
        Self(path)
    }

    fn database(&self) -> PathBuf {
        self.0.join(RUN).join("rsia.sqlite3")
    }

    /// A well-formed candidate arm for this data directory.
    fn arm_file(&self) -> PathBuf {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../conformance-vectors/resolved-bundle/g2-v4-null-policy.json"
        ))
        .unwrap();
        let bundle = vector["input"]["bundle"].clone();
        let arm = json!({
            "schema": "rsia.eval_arm.v1",
            "registration_id": RUN,
            "audit_genesis_digest": hash(b"genesis"),
            "origin": "candidate",
            "arm": "cand_1",
            "eval_arm_skill_id": "cand_1",
            "bundle_digest": bundle["digest"],
            "bundle": bundle,
            "memory_policy": null,
        });
        let path = self.0.join("arm.json");
        fs::write(&path, serde_json::to_vec(&arm).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    /// Every file below the scratch directory with the digest of its bytes.
    fn files(&self) -> BTreeMap<PathBuf, String> {
        fn walk(directory: &Path, found: &mut BTreeMap<PathBuf, String>) {
            for entry in fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found);
                } else {
                    found.insert(path.clone(), hash(&fs::read(&path).unwrap()));
                }
            }
        }
        let mut found = BTreeMap::new();
        walk(&self.0, &mut found);
        found
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Run `rsia serve` to its exit; a server that stays up is killed and fails.
fn serve(database: &Path, extra: &[&str]) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsia"))
        .env_clear()
        .args(["serve", "--bind", "127.0.0.1:0", "--data"])
        .arg(database)
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn an_arm_file_on_a_persistent_instance_writes_no_file() {
    let scratch = Scratch::new("persistent");
    let arm = scratch.arm_file();
    let before = scratch.files();
    let (code, stderr) = serve(
        &scratch.database(),
        &["--eval-arm-file", arm.to_str().unwrap()],
    );
    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(stderr.trim(), "eval_arm_requires_ephemeral_eval");
    assert_eq!(scratch.files(), before);
}

#[test]
fn a_valid_arm_is_refused_before_any_write_while_delivery_is_not_wired() {
    let scratch = Scratch::new("unwired");
    let arm = scratch.arm_file();
    let before = scratch.files();
    let (code, stderr) = serve(
        &scratch.database(),
        &[
            "--instance-kind",
            "ephemeral_eval",
            "--eval-arm-file",
            arm.to_str().unwrap(),
        ],
    );
    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(stderr.trim(), "eval_arm_delivery_not_wired");
    assert_eq!(scratch.files(), before);
}

#[tokio::test]
async fn a_bank_with_another_data_use_refuses_the_start() {
    let scratch = Scratch::new("bank");
    let database = scratch.database();
    let store = Store::open(&database).await.unwrap();
    let admin = Context::new("elsewhere", "service-admin", Role::Admin).unwrap();
    let mut session = store.write_session().await.unwrap();
    session
        .create_memory_bank(
            &admin,
            InstanceKind::EphemeralEval,
            &CreateBankRequest {
                request_key: "bank-create".into(),
                repo_id: "repo-1".into(),
                bank_label: "main".into(),
                data_use: DataUse::EphemeralEval,
            },
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    store.close().await;
    let (code, stderr) = serve(&database, &[]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr
            .lines()
            .any(|line| line == "data_use_instance_mismatch"),
        "{stderr}"
    );
}
