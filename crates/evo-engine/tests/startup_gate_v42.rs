//! E16.5 startup recovery quarantine and deployment gate (AG-018).
//!
//! Every positive and negative case that involves a restored directory starts
//! from a real `Store::backup` and a real run of `scripts/restore_backup.py`, so
//! the gate is tested against the receipt and the database the script actually
//! produces, not against a hand-written imitation.
//!
//! Zero-write is asserted structurally: every failure helper snapshots the data
//! directory (file list plus the sha256 of each file) before and after the
//! evaluation and requires the two to be identical.

use evo_core::{Context, Role, hash};
use evo_engine::startup_gate::{
    RECEIPT_SCOPE, RESTORE_ADMISSION_FILE, RESTORE_ADMISSION_SCHEMA, RESTORE_RECEIPT_FILE,
    RESTORE_RECEIPT_SCHEMA, RESTORE_RECEIPT_V2_SCHEMA, RecoveryPosture, StartupGate,
    StartupGateError, deployment_config,
};
use evo_storage::Store;
use evo_storage::lifecycle::{
    BACKUP_SCHEMA, BACKUP_SCHEMA_V2, BackupManifest, BackupName, LifecycleStore,
    PROJECTION_IMMUTABLE_TABLES, PROTECTED_ACTION_SCHEMA_VERSIONS,
    PROTECTED_ARCHIVE_SCHEMA_VERSIONS, PROTECTED_OBJECT_KINDS, PROTECTED_SCHEMA_VERSIONS,
    ROOT_BUDGET_TABLE_QUERY, ROUTING_TABLES, RevokeTombstone, TypedObjectRef,
    read_anchor_control_plane_facts, read_control_plane_facts, revoke_cleanup_job_id,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const RESTORE_SCRIPT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../scripts/restore_backup.py"
);
const ANCHOR_WITHOUT_RESTORE: &str = "startup_rejected: --trusted-revocations-db is only accepted for a restored data directory that has not been admitted";

const ROOT_BUDGET_FACTS: &str = "INSERT OR IGNORE INTO revoke_watermark(namespace,seq,digest) VALUES('n',0,'0000000000000000000000000000000000000000000000000000000000000000');
INSERT INTO root_budgets(billing_scope,root_budget_id,authorizing_namespace,currency,pricing_version,payment_subject,authorization_receipt_digest,per_call_cap_micros,total_limit_micros,spent_micros,reserved_micros,created_at) VALUES('scope-a','root-a','n','USD','pv1','subject','0000000000000000000000000000000000000000000000000000000000000000',100,1000,10,0,1);
INSERT INTO root_budget_namespaces(billing_scope,namespace) VALUES('scope-a','n');
INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','reservation','res-1','admin','{\"id\":\"res-1\",\"state\":\"reserved\"}');
INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact','ledger-1','admin','{\"schema_version\":\"rsia.typed_artifact_envelope.v1\",\"id\":\"ledger-1\",\"record_kind\":\"exposure_ledger_v1\",\"payload\":{\"spent\":1}}')";

// The startup gate requires the data directory itself to be private; the
// default tempdir follows the process umask, so D is created 0700 here.
fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(<std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn ctx(actor: &str, role: Role) -> Context {
    Context::new("n", actor, role).unwrap()
}

/// Raw SQL through Python's `sqlite3` (this crate has no direct sqlx dependency).
fn sql(database: &Path, script: &str) {
    let status = Command::new("python3")
        .arg("-c")
        .arg("import sqlite3,sys\ncon=sqlite3.connect(sys.argv[1])\ncon.executescript(sys.argv[2])\ncon.commit()\ncon.close()")
        .arg(database)
        .arg(script)
        .status()
        .unwrap();
    assert!(status.success(), "sql failed: {script}");
}

/// Relative path -> content hash (files), target (symlinks) or "dir".
fn snapshot(root: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let relative = path.strip_prefix(root).unwrap().display().to_string();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                out.insert(
                    relative,
                    format!("symlink:{}", std::fs::read_link(&path).unwrap().display()),
                );
            } else if meta.is_dir() {
                out.insert(relative, "dir".into());
                walk(root, &path, out);
            } else {
                out.insert(relative, hash(&std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// A real backup of a live database, restored by the real script into `restored`.
struct Fixture {
    _guard: tempfile::TempDir,
    root: PathBuf,
    /// The live database: the trusted anchor the restore was verified against.
    live: PathBuf,
    /// The restored data directory (`D`).
    restored: PathBuf,
    /// `D/rsia.sqlite3`, the `--data` file.
    data: PathBuf,
}

impl Fixture {
    /// The live database holds namespace `n` with two runs, a root budget row, a
    /// reservation and an exposure-ledger artifact. `run-2` is revoked after the
    /// backup, so the restore replays one revocation into `D`.
    async fn new() -> Self {
        let guard = private_tempdir();
        let root = guard.path().canonicalize().unwrap();
        let live = root.join("rsia.sqlite3");
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(live.clone())
                .unwrap();
        }
        Store::open(&live).await.unwrap().close().await;
        sql(&live, ROOT_BUDGET_FACTS);

        let store = Store::open(&live).await.unwrap();
        let admin = ctx("admin", Role::Admin);
        let host = ctx("host", Role::Host);
        let mut session = store.session().await.unwrap();
        session
            .bump_watermark(&admin, &hash(b"initial-watermark"))
            .await
            .unwrap();
        for id in ["run-1", "run-2"] {
            session
                .put(
                    &host,
                    "run",
                    id,
                    host.actor(),
                    &json!({"id":id,"schema_version":"rsia.optimization.source.v1","body":id}),
                )
                .await
                .unwrap();
        }
        session.commit().await.unwrap();
        let backup = root.join("backups/backup");
        store
            .backup(
                &admin,
                evo_storage::lifecycle::BackupName::parse("backup").unwrap(),
            )
            .unwrap()
            .complete()
            .await
            .unwrap();

        let revoked = LifecycleStore::begin_revoke(
            &admin,
            &store,
            TypedObjectRef {
                kind: "run".into(),
                id: "run-2".into(),
            },
            "revoked after the backup",
            9,
        )
        .await
        .unwrap();
        let mut session = store.session().await.unwrap();
        let tombstone: RevokeTombstone = session.need(&admin, "tombstone", "run-2").await.unwrap();
        session.commit().await.unwrap();
        store.close().await;

        let manifest_bytes = std::fs::read(backup.join("backup-manifest.json")).unwrap();
        let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(manifest.watermarks.len(), 1);
        let base = &manifest.watermarks[0];
        let delta = root.join("delta.json");
        std::fs::write(
            &delta,
            serde_json::to_vec(&json!({
                "schema_version":"rsia.revoke_delta.v1",
                "base_manifest_sha256":hash(&manifest_bytes),
                "namespaces":[{
                    "namespace":base.namespace,
                    "base_seq":base.seq,
                    "base_digest":base.digest,
                    "events":[{
                        "seq":base.seq + 1,
                        "previous_digest":base.digest,
                        "digest":revoked.watermark_digest,
                        "source_kind":"run",
                        "source_id":"run-2",
                        "tombstone_digest":hash(&serde_json::to_vec(&tombstone).unwrap()),
                        "reason":"revoked after the backup",
                        "created_at":9,
                    }],
                    "latest_seq":base.seq + 1,
                    "latest_digest":revoked.watermark_digest,
                }],
            }))
            .unwrap(),
        )
        .unwrap();

        let restored = root.join("restored");
        let output = Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg(RESTORE_SCRIPT)
            .arg("--backup")
            .arg(&backup)
            .arg("--dest")
            .arg(&restored)
            .arg("--revoke-delta")
            .arg(&delta)
            .arg("--trusted-revocations-db")
            .arg(&live)
            .arg("--defer-scrub")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("RESTORE_OK events=1"),
            "restore failed: {stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let data = restored.join("rsia.sqlite3");
        scrub_restored_dir(&data).await;
        Self {
            _guard: guard,
            root,
            live,
            restored,
            data,
        }
    }

    fn unanchored(&self) -> StartupGate {
        StartupGate::new(&self.data, None)
    }

    fn anchored(&self) -> StartupGate {
        self.with_anchor(&self.live)
    }

    fn with_anchor(&self, anchor: &Path) -> StartupGate {
        StartupGate::new(&self.data, Some(anchor))
    }

    fn receipt_path(&self) -> PathBuf {
        self.restored.join(RESTORE_RECEIPT_FILE)
    }

    fn receipt_bytes(&self) -> Vec<u8> {
        std::fs::read(self.receipt_path()).unwrap()
    }

    fn receipt_text(&self) -> String {
        String::from_utf8(self.receipt_bytes()).unwrap()
    }

    fn admission_path(&self) -> PathBuf {
        self.restored.join(RESTORE_ADMISSION_FILE)
    }

    /// A directory that holds an independent, byte-identical copy of the live
    /// database (the live database is closed, so the copy is complete).
    fn independent_anchor(&self, name: &str) -> PathBuf {
        let dir = self.root.join(name);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(&dir).unwrap();
        let anchor = dir.join("rsia.sqlite3");
        std::fs::copy(&self.live, &anchor).unwrap();
        anchor
    }

    /// Evaluate against the live anchor and admit, as the service does.
    async fn admit(&self) {
        let decision = self.anchored().evaluate().await.unwrap();
        assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
        decision.admit().unwrap();
    }
}

/// The evaluation must be refused with `recovery_quarantine` naming `needle`,
/// and must not have touched `protected` (the data directory).
async fn expect_quarantine(gate: &StartupGate, protected: &Path, needle: &str) -> String {
    let before = snapshot(protected);
    let error = gate.evaluate().await.unwrap_err();
    let StartupGateError::Quarantine(reason) = &error else {
        panic!("expected a quarantine containing {needle:?}, got {error}");
    };
    let text = error.to_string();
    assert!(
        text.starts_with("recovery_quarantine: ") && text.ends_with("; not mounting"),
        "{text}"
    );
    assert!(reason.contains(needle), "{needle:?} not in {text:?}");
    assert_eq!(
        snapshot(protected),
        before,
        "a refused startup changed the data directory ({text})"
    );
    text
}

#[derive(Debug, PartialEq, Eq)]
struct PermissionImageEntry {
    kind: &'static str,
    bytes: Vec<u8>,
    target: Option<PathBuf>,
    mode: u32,
    uid: u32,
    links: u64,
    device: u64,
    inode: u64,
}

// Only the five filesystem bad points whose first endpoint changed under §11.7.
// The old quarantine and anchor-without-restore helpers stay strict and unchanged.
async fn expect_permission_rejected(gate: &StartupGate, protected: &Path) {
    fn image(root: &Path) -> BTreeMap<PathBuf, PermissionImageEntry> {
        fn visit(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, PermissionImageEntry>) {
            let metadata = std::fs::symlink_metadata(path).unwrap();
            #[cfg(unix)]
            let (mode, uid, links, device, inode) = (
                metadata.mode(),
                metadata.uid(),
                metadata.nlink(),
                metadata.dev(),
                metadata.ino(),
            );
            #[cfg(not(unix))]
            let (mode, uid, links, device, inode) =
                panic!("unsupported permission fixture platform");
            let link = metadata.file_type().is_symlink();
            let directory = metadata.is_dir();
            out.insert(
                path.strip_prefix(root).unwrap().to_path_buf(),
                PermissionImageEntry {
                    kind: if link {
                        "symlink"
                    } else if directory {
                        "directory"
                    } else if metadata.is_file() {
                        "regular"
                    } else {
                        "special"
                    },
                    bytes: if metadata.is_file() && !link {
                        std::fs::read(path).unwrap()
                    } else {
                        Vec::new()
                    },
                    target: if link {
                        Some(std::fs::read_link(path).unwrap())
                    } else {
                        None
                    },
                    mode,
                    uid,
                    links,
                    device,
                    inode,
                },
            );
            if directory && !link {
                for entry in std::fs::read_dir(path).unwrap() {
                    visit(root, &entry.unwrap().path(), out);
                }
            }
        }
        let mut out = BTreeMap::new();
        visit(root, root, &mut out);
        out
    }
    let before = image(protected);
    let error = gate.evaluate().await.unwrap_err();
    let StartupGateError::Rejected(payload) = &error else {
        panic!("expected the exact permission rejection, got {error}");
    };
    assert_eq!(payload, "data_directory_insecure");
    assert_eq!(
        error.to_string(),
        "startup_rejected: data_directory_insecure"
    );
    let after = image(protected);
    assert_eq!(
        after.keys().collect::<Vec<_>>(),
        before.keys().collect::<Vec<_>>(),
        "a permission refusal added or removed a lock, database, temp or member"
    );
    assert_eq!(
        after, before,
        "permission refusal changed complete filesystem bytes or metadata"
    );
}

async fn expect_rejected(gate: &StartupGate, protected: &Path) {
    let before = snapshot(protected);
    let error = gate.evaluate().await.unwrap_err();
    assert_eq!(error.to_string(), ANCHOR_WITHOUT_RESTORE);
    assert!(matches!(error, StartupGateError::Rejected(_)));
    assert_eq!(snapshot(protected), before, "a rejected startup wrote");
}

fn no_admission_temp_files(dir: &Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".tmp-"),
            "a temporary admission file was left behind: {name}"
        );
    }
}

// ---------------------------------------------------------------------------
// 1. no receipt, no anchor: Normal, and the gate itself writes nothing
// ---------------------------------------------------------------------------
#[tokio::test]
async fn an_ordinary_directory_is_normal_and_the_gate_writes_nothing() {
    let dir = private_tempdir();
    let data = dir.path().join("rsia.sqlite3");
    Store::open(&data).await.unwrap().close().await;
    let before = snapshot(dir.path());

    let decision = StartupGate::new(&data, None).evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::Normal);
    assert!(decision.pending_admission().is_none());
    assert_eq!(
        decision.startup_line(),
        "rsia startup: code_execution=disabled sandbox=unavailable recovery=normal"
    );
    assert!(!decision.isolation().sandbox_available);
    decision.admit().unwrap();
    assert_eq!(snapshot(dir.path()), before, "evaluate and admit wrote");

    // A directory that does not exist yet is normal too, and stays nonexistent.
    let missing = dir.path().join("not-yet").join("rsia.sqlite3");
    let decision = StartupGate::new(&missing, None).evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::Normal);
    assert!(!dir.path().join("not-yet").exists());

    // A bare file name reads its empty parent as the current directory (the
    // package root under `cargo test`, which holds no restore.json). That
    // directory's own mode decides the permission gate, so the bare spelling
    // must reach exactly the same outcome as the explicit current directory.
    let bare = StartupGate::new(Path::new("rsia.sqlite3"), None)
        .evaluate()
        .await;
    let explicit = StartupGate::new(&std::env::current_dir().unwrap().join("rsia.sqlite3"), None)
        .evaluate()
        .await;
    match (bare, explicit) {
        (Ok(bare), Ok(explicit)) => {
            assert_eq!(bare.posture(), RecoveryPosture::Normal);
            assert_eq!(explicit.posture(), RecoveryPosture::Normal);
        }
        (Err(bare), Err(explicit)) => assert_eq!(bare.to_string(), explicit.to_string()),
        (bare, explicit) => panic!(
            "bare {:?} differs from explicit {:?}",
            bare.err(),
            explicit.err()
        ),
    }
}

// ---------------------------------------------------------------------------
// 2. a receipt without an anchor is quarantined, untouched
// ---------------------------------------------------------------------------
#[tokio::test]
async fn a_restored_directory_without_an_anchor_is_quarantined_untouched() {
    let fixture = Fixture::new().await;
    let receipt = fixture.receipt_bytes();
    let database = std::fs::read(&fixture.data).unwrap();
    let before = snapshot(&fixture.restored);
    assert_eq!(
        before.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["restore.json", "restore.scrub.json", "rsia.sqlite3"]
    );

    expect_quarantine(
        &fixture.unanchored(),
        &fixture.restored,
        "no admission record and no --trusted-revocations-db",
    )
    .await;

    assert_eq!(fixture.receipt_bytes(), receipt);
    assert_eq!(std::fs::read(&fixture.data).unwrap(), database);
    assert_eq!(snapshot(&fixture.restored), before);
    assert!(!fixture.admission_path().exists());
}

// ---------------------------------------------------------------------------
// 3. verified -> admitted once -> admitted previously, anchor no longer needed
// ---------------------------------------------------------------------------
#[tokio::test]
async fn a_verified_restore_is_admitted_once_and_then_needs_no_anchor() {
    let fixture = Fixture::new().await;
    let root_before = snapshot(&fixture.root);

    let decision = fixture.anchored().evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
    assert_eq!(
        decision.startup_line(),
        "rsia startup: code_execution=disabled sandbox=unavailable recovery=restored_verified"
    );
    assert_eq!(
        snapshot(&fixture.root),
        root_before,
        "verification wrote somewhere (data directory, anchor directory or backup)"
    );
    let pending = decision.pending_admission().unwrap().clone();
    assert_eq!(pending.namespaces, vec!["n".to_owned()]);
    assert_eq!(
        pending.anchor_path_local_only,
        fixture.live.to_str().unwrap()
    );
    assert_eq!(pending.receipt_sha256, hash(&fixture.receipt_bytes()));
    assert_eq!(pending.verified_facts_digest.len(), 64);
    assert!(
        !fixture.admission_path().exists(),
        "evaluate admits nothing"
    );

    // The caller bootstraps the store between evaluating and admitting.
    Store::open(&fixture.data).await.unwrap().close().await;
    let receipt_before = fixture.receipt_bytes();
    decision.admit().unwrap();

    // restore.json stays; the admission binds to its exact bytes.
    assert_eq!(fixture.receipt_bytes(), receipt_before);
    let admission_bytes = std::fs::read(fixture.admission_path()).unwrap();
    assert!(admission_bytes.ends_with(b"\n"));
    let admission: Value = serde_json::from_slice(&admission_bytes).unwrap();
    let keys: Vec<&str> = admission
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut sorted_keys = keys.clone();
    sorted_keys.sort_unstable();
    assert_eq!(
        sorted_keys,
        vec![
            "admitted_at",
            "anchor_path_local_only",
            "namespaces",
            "receipt_sha256",
            "schema_version",
            "scope",
            "verified_facts_digest"
        ]
    );
    // on disk the fields follow the record's declared order
    let text = String::from_utf8(admission_bytes.clone()).unwrap();
    let positions: Vec<usize> = [
        "schema_version",
        "receipt_sha256",
        "anchor_path_local_only",
        "verified_facts_digest",
        "namespaces",
        "admitted_at",
        "scope",
    ]
    .iter()
    .map(|key| text.find(&format!("\"{key}\":")).unwrap())
    .collect();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
    assert_eq!(admission["schema_version"], RESTORE_ADMISSION_SCHEMA);
    assert_eq!(admission["scope"], RECEIPT_SCOPE);
    assert_eq!(admission["receipt_sha256"], hash(&receipt_before));
    assert_eq!(
        admission["anchor_path_local_only"],
        fixture.live.to_str().unwrap()
    );
    assert_eq!(admission["namespaces"], json!(["n"]));
    assert_eq!(
        admission["verified_facts_digest"],
        pending.verified_facts_digest
    );
    let admitted_at = admission["admitted_at"].as_i64().unwrap();
    assert!((evo_core::now().unwrap() - admitted_at).abs() < 300);
    no_admission_temp_files(&fixture.restored);

    // Second start: the admission record is enough, and the anchor is not needed.
    let after_admission = snapshot(&fixture.restored);
    let second = fixture.unanchored().evaluate().await.unwrap();
    assert_eq!(second.posture(), RecoveryPosture::AdmittedPreviously);
    assert!(second.pending_admission().is_none());
    assert_eq!(
        second.startup_line(),
        "rsia startup: code_execution=disabled sandbox=unavailable recovery=admitted_previously"
    );
    second.admit().unwrap();
    assert_eq!(snapshot(&fixture.restored), after_admission);

    // An anchor for an admitted directory is refused.
    expect_rejected(&fixture.anchored(), &fixture.restored).await;

    // An admission is never overwritten: the stale decision cannot publish again.
    let again = decision.admit().unwrap_err().to_string();
    assert!(again.starts_with("recovery_admission_failed: "), "{again}");
    assert!(again.ends_with("; not serving"), "{again}");
    assert_eq!(
        std::fs::read(fixture.admission_path()).unwrap(),
        admission_bytes
    );
    no_admission_temp_files(&fixture.restored);
}

#[tokio::test]
async fn a_crash_before_admission_is_reverified_without_writing_anything() {
    let fixture = Fixture::new().await;
    let decision = fixture.anchored().evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
    // bootstrap ran (the database now carries a WAL-mode header), then the process died
    Store::open(&fixture.data).await.unwrap().close().await;
    assert!(!fixture.admission_path().exists());

    let before = snapshot(&fixture.restored);
    let again = fixture.anchored().evaluate().await.unwrap();
    assert_eq!(again.posture(), RecoveryPosture::RestoredVerified);
    assert_eq!(
        again.pending_admission().unwrap().verified_facts_digest,
        decision.pending_admission().unwrap().verified_facts_digest,
        "bootstrapping changed none of the compared facts"
    );
    assert_eq!(snapshot(&fixture.restored), before);
    // and without the anchor it is still quarantined
    expect_quarantine(
        &fixture.unanchored(),
        &fixture.restored,
        "no admission record",
    )
    .await;
}

// ---------------------------------------------------------------------------
// 4. the anchor moved on after the restore
// ---------------------------------------------------------------------------
#[tokio::test]
async fn an_anchor_that_advanced_since_the_restore_quarantines_the_directory() {
    let fixture = Fixture::new().await;
    // A new revocation lands on the live control plane after the restore.
    let store = Store::open(&fixture.live).await.unwrap();
    let admin = ctx("admin", Role::Admin);
    let host = ctx("host", Role::Host);
    let mut session = store.session().await.unwrap();
    session
        .put(
            &host,
            "run",
            "run-3",
            host.actor(),
            &json!({"id":"run-3","schema_version":"rsia.optimization.source.v1","body":"3"}),
        )
        .await
        .unwrap();
    session.commit().await.unwrap();
    LifecycleStore::begin_revoke(
        &admin,
        &store,
        TypedObjectRef {
            kind: "run".into(),
            id: "run-3".into(),
        },
        "revoked after the restore",
        11,
    )
    .await
    .unwrap();
    store.close().await;

    let reason = expect_quarantine(
        &fixture.anchored(),
        &fixture.restored,
        "advanced since restore",
    )
    .await;
    assert!(reason.contains("(namespace n: seq 2 → 3)"), "{reason}");
    assert!(reason.contains("re-run restore_backup.py"), "{reason}");
}

#[tokio::test]
async fn an_anchor_with_a_namespace_the_restore_never_saw_is_quarantined() {
    let fixture = Fixture::new().await;
    let store = Store::open(&fixture.live).await.unwrap();
    let other = Context::new("m", "admin", Role::Admin).unwrap();
    let mut session = store.session().await.unwrap();
    session
        .bump_watermark(&other, &hash(b"another-namespace"))
        .await
        .unwrap();
    session.commit().await.unwrap();
    store.close().await;
    let reason = expect_quarantine(
        &fixture.anchored(),
        &fixture.restored,
        "advanced since restore (new namespace(s): m)",
    )
    .await;
    assert!(reason.contains("re-run restore_backup.py"), "{reason}");
}

// ---------------------------------------------------------------------------
// 5. the anchor consumed facts the restored directory does not have
// ---------------------------------------------------------------------------
#[tokio::test]
async fn an_anchor_that_consumed_more_exposure_is_quarantined() {
    let fixture = Fixture::new().await;
    sql(
        &fixture.live,
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','artifact','consumed-query','admin','{\"schema_version\":\"rsia.typed_artifact_envelope.v1\",\"id\":\"consumed-query\",\"record_kind\":\"exposure_ledger_v1\",\"payload\":{\"spent\":2}}')",
    );
    let reason = expect_quarantine(
        &fixture.anchored(),
        &fixture.restored,
        "consumed accounting facts differ",
    )
    .await;
    assert!(
        reason.contains("only in the trusted anchor: n/artifact/consumed-query"),
        "{reason}"
    );
}

#[tokio::test]
async fn an_anchor_that_spent_more_of_the_root_budget_is_quarantined() {
    let fixture = Fixture::new().await;
    sql(
        &fixture.live,
        "UPDATE root_budgets SET spent_micros=spent_micros+5 WHERE billing_scope='scope-a'",
    );
    let reason = expect_quarantine(
        &fixture.anchored(),
        &fixture.restored,
        "root budget tables differ",
    )
    .await;
    assert!(reason.contains("changed: root_budgets"), "{reason}");

    // an appended dispatch event is also consumed state
    let fixture = Fixture::new().await;
    sql(
        &fixture.live,
        "INSERT INTO root_budget_events(billing_scope,call_id,event_kind,event_at,details) VALUES('scope-a',NULL,'dispatched',5,'{}')",
    );
    let reason = expect_quarantine(
        &fixture.anchored(),
        &fixture.restored,
        "root budget tables differ",
    )
    .await;
    assert!(reason.contains("root_budget_events"), "{reason}");
}

// ---------------------------------------------------------------------------
// 6. the anchor must be independent of the directory it vouches for
// ---------------------------------------------------------------------------
#[cfg(unix)]
#[tokio::test]
async fn an_anchor_must_be_independent_of_the_data_directory() {
    let fixture = Fixture::new().await;

    // the data directory's own database
    expect_quarantine(
        &fixture.with_anchor(&fixture.data),
        &fixture.restored,
        "trusted anchor",
    )
    .await;
    // a hard link to it (also created outside the directory)
    let hard_link = fixture.root.join("hard-link.sqlite3");
    std::fs::hard_link(&fixture.data, &hard_link).unwrap();
    let data_meta = std::fs::metadata(&fixture.data).unwrap();
    let alias_meta = std::fs::metadata(&hard_link).unwrap();
    assert_eq!(
        (data_meta.dev(), data_meta.ino()),
        (alias_meta.dev(), alias_meta.ino())
    );
    assert_eq!(data_meta.nlink(), 2);
    assert_eq!(alias_meta.nlink(), 2);
    expect_permission_rejected(&fixture.with_anchor(&hard_link), &fixture.root).await;
    std::fs::remove_file(&hard_link).unwrap();

    // a copy inside the data directory
    let inside = fixture.restored.join("copy.sqlite3");
    std::fs::copy(&fixture.live, &inside).unwrap();
    expect_quarantine(
        &fixture.with_anchor(&inside),
        &fixture.restored,
        "lies inside the data directory",
    )
    .await;
    std::fs::remove_file(&inside).unwrap();

    // a symlink to a perfectly good database
    let link = fixture.root.join("link.sqlite3");
    std::os::unix::fs::symlink(&fixture.live, &link).unwrap();
    expect_quarantine(
        &fixture.with_anchor(&link),
        &fixture.restored,
        "must not be a symlink",
    )
    .await;

    // a path that reaches the anchor through a symlinked directory
    let via_dir = fixture.root.join("via-dir");
    std::os::unix::fs::symlink(&fixture.root, &via_dir).unwrap();
    expect_quarantine(
        &fixture.with_anchor(&via_dir.join("rsia.sqlite3")),
        &fixture.restored,
        "not canonical",
    )
    .await;

    // relative and dot-dot paths
    expect_quarantine(
        &fixture.with_anchor(Path::new("rsia.sqlite3")),
        &fixture.restored,
        "must be absolute",
    )
    .await;
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(fixture.root.join("sub")).unwrap();
    expect_quarantine(
        &fixture.with_anchor(&fixture.root.join("sub").join("..").join("rsia.sqlite3")),
        &fixture.restored,
        "not canonical",
    )
    .await;

    // a directory that holds a backup manifest
    let backup_like = fixture.independent_anchor("backup-like");
    std::fs::write(
        backup_like.parent().unwrap().join("backup-manifest.json"),
        b"{}",
    )
    .unwrap();
    expect_quarantine(
        &fixture.with_anchor(&backup_like),
        &fixture.restored,
        "backup-manifest.json",
    )
    .await;

    // a missing and a non-database anchor
    expect_quarantine(
        &fixture.with_anchor(&fixture.root.join("missing.sqlite3")),
        &fixture.restored,
        "not accessible",
    )
    .await;
    let not_sqlite = fixture.root.join("not-sqlite.db");
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
        .open(&not_sqlite)
        .unwrap()
        .write_all(&[b'x'; 200])
        .unwrap();
    expect_quarantine(
        &fixture.with_anchor(&not_sqlite),
        &fixture.restored,
        "not a valid SQLite format 3 file",
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn an_anchor_directory_locked_by_a_running_rsia_process_is_refused() {
    let fixture = Fixture::new().await;

    // Another fd in this process holds the anchor directory's lock.
    let held = fixture.independent_anchor("held-by-fd");
    let lock_path = held.parent().unwrap().join(".rsia.lock");
    let holder = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&lock_path)
        .unwrap();
    holder.lock().unwrap();
    expect_quarantine(
        &fixture.with_anchor(&held),
        &fixture.restored,
        "anchor is held by a running RSIA process",
    )
    .await;
    holder.unlock().unwrap();
    drop(holder);
    // once released the same anchor is fine
    let root_before = snapshot(&fixture.root);
    let decision = fixture.with_anchor(&held).evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
    assert_eq!(
        snapshot(&fixture.root),
        root_before,
        "the probe left no trace"
    );

    // Another process holds it.
    let held_by_process = fixture.independent_anchor("held-by-process");
    let process_lock = held_by_process.parent().unwrap().join(".rsia.lock");
    let mut child = Command::new("python3")
        .arg("-c")
        .arg("import fcntl,sys\nf=open(sys.argv[1],'a+')\nfcntl.flock(f,fcntl.LOCK_EX)\nprint('locked',flush=True)\nsys.stdin.read()")
        .arg(&process_lock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "locked");
    expect_quarantine(
        &fixture.with_anchor(&held_by_process),
        &fixture.restored,
        "anchor is held by a running RSIA process",
    )
    .await;
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    assert_eq!(
        fixture
            .with_anchor(&held_by_process)
            .evaluate()
            .await
            .unwrap()
            .posture(),
        RecoveryPosture::RestoredVerified
    );
}

#[tokio::test]
async fn an_independent_copy_of_the_live_database_is_an_acceptable_anchor() {
    // The positive control for the independence cases: nothing but the stated
    // property differs between this anchor and the refused ones.
    let fixture = Fixture::new().await;
    let anchor = fixture.independent_anchor("independent");
    let before = snapshot(&fixture.root);
    let decision = fixture.with_anchor(&anchor).evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
    assert_eq!(
        decision.pending_admission().unwrap().anchor_path_local_only,
        anchor.to_str().unwrap()
    );
    assert_eq!(snapshot(&fixture.root), before);
}

// ---------------------------------------------------------------------------
// 7. malformed receipts
// ---------------------------------------------------------------------------
#[tokio::test]
async fn malformed_restore_receipts_are_quarantined() {
    let fixture = Fixture::new().await;
    let original = fixture.receipt_text();
    assert!(original.contains("\"isolated\": false"));
    assert!(original.contains("\"receipt_scope\": \"local_only_not_for_export\""));
    let value: Value = serde_json::from_str(&original).unwrap();
    let watermark = value["trusted_anchor"]["watermarks"]["n"].clone();
    let watermark_text = serde_json::to_string(&watermark).unwrap();

    let with = |edit: &dyn Fn(&mut Value)| {
        let mut changed = value.clone();
        edit(&mut changed);
        serde_json::to_vec(&changed).unwrap()
    };
    let mut cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "first-version receipt",
            br#"{"watermark_rows":1,"isolated":false}"#.to_vec(),
            "no schema_version",
        ),
        (
            "isolated",
            original
                .replace("\"isolated\": false", "\"isolated\": true")
                .into_bytes(),
            "isolated",
        ),
        (
            "unknown top-level key",
            with(&|v| {
                v["extra"] = json!(1);
            }),
            "does not match the v3 schema",
        ),
        (
            "unknown anchor key",
            with(&|v| {
                v["trusted_anchor"]["extra"] = json!(1);
            }),
            "does not match the v3 schema",
        ),
        (
            "duplicate top-level key",
            original
                .replacen(
                    "\"isolated\": false",
                    "\"isolated\": false, \"isolated\": false",
                    1,
                )
                .into_bytes(),
            "duplicate JSON key: isolated",
        ),
        (
            "duplicate watermark namespace",
            original
                .replacen(
                    "\"watermarks\": {",
                    &format!("\"watermarks\": {{\"n\": {watermark_text}, "),
                    1,
                )
                .into_bytes(),
            "duplicate JSON key: n",
        ),
        (
            "wrong scope",
            original
                .replace("local_only_not_for_export", "for_export")
                .into_bytes(),
            "scope is",
        ),
        (
            "other schema version",
            original
                .replace("rsia.restore_receipt.v3", "rsia.restore_receipt.v1")
                .into_bytes(),
            "unsupported restore receipt schema_version",
        ),
        (
            "uppercase hex",
            with(&|v| {
                let digest = v["backup_manifest_sha256"].as_str().unwrap().to_uppercase();
                v["backup_manifest_sha256"] = json!(digest);
            }),
            "not 64 lowercase hex",
        ),
        (
            "short hex",
            with(&|v| {
                v["trusted_anchor"]["control_plane_digest"] = json!("abc");
            }),
            "not 64 lowercase hex",
        ),
        (
            "no watermark",
            with(&|v| {
                v["trusted_anchor"]["watermarks"] = json!({});
            }),
            "no revoke watermark",
        ),
        (
            "watermark that differs from the data directory",
            with(&|v| {
                v["trusted_anchor"]["watermarks"]["n"]["seq"] = json!(5);
            }),
            "data directory watermarks differ from the restore receipt",
        ),
        (
            "watermark digest that differs from the data directory",
            with(&|v| {
                v["trusted_anchor"]["watermarks"]["n"]["digest"] = json!("a".repeat(64));
            }),
            "data directory watermarks differ from the restore receipt",
        ),
        (
            "extra namespace in the receipt",
            with(&|v| {
                v["trusted_anchor"]["watermarks"]["m"] =
                    json!({"seq": 1, "digest": "b".repeat(64)});
            }),
            "data directory watermarks differ from the restore receipt",
        ),
        ("not UTF-8", vec![0xFF, 0xFE, b'{', b'}'], "not valid UTF-8"),
        ("empty", Vec::new(), "not strict JSON"),
        (
            "trailing content",
            [original.as_bytes(), b"x"].concat(),
            "not strict JSON",
        ),
        ("not an object", b"[]".to_vec(), "not a JSON object"),
    ];
    let mut oversized = original.clone().into_bytes();
    oversized.extend(std::iter::repeat_n(b' ', 64 * 1024));
    cases.push(("larger than 64 KiB", oversized, "larger than"));

    for (name, bytes, needle) in cases {
        std::fs::write(fixture.receipt_path(), &bytes).unwrap();
        let text = expect_quarantine(&fixture.anchored(), &fixture.restored, needle).await;
        assert!(!text.is_empty(), "{name}");
        assert!(!fixture.admission_path().exists(), "{name}");
    }

    // a symlink to an otherwise perfect receipt
    let elsewhere = fixture.root.join("elsewhere.json");
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
        .open(&elsewhere)
        .unwrap()
        .write_all(original.as_bytes())
        .unwrap();
    std::fs::remove_file(fixture.receipt_path()).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&elsewhere, fixture.receipt_path()).unwrap();
        expect_permission_rejected(&fixture.anchored(), &fixture.restored).await;
        expect_permission_rejected(&fixture.unanchored(), &fixture.restored).await;
        std::fs::remove_file(fixture.receipt_path()).unwrap();
    }
    // a directory where the receipt should be
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(fixture.receipt_path()).unwrap();
    expect_permission_rejected(&fixture.anchored(), &fixture.restored).await;
    std::fs::remove_dir(fixture.receipt_path()).unwrap();

    // the genuine receipt verifies again
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
        .open(fixture.receipt_path())
        .unwrap()
        .write_all(original.as_bytes())
        .unwrap();
    assert_eq!(
        fixture.anchored().evaluate().await.unwrap().posture(),
        RecoveryPosture::RestoredVerified
    );
}

// ---------------------------------------------------------------------------
// 8. the restored directory was changed after the restore
// ---------------------------------------------------------------------------
#[tokio::test]
async fn a_restored_directory_altered_after_the_restore_is_quarantined() {
    let fixture = Fixture::new().await;
    let pristine = fixture.root.join("pristine.sqlite3");
    std::fs::copy(&fixture.data, &pristine).unwrap();
    let reset = || std::fs::copy(&pristine, &fixture.data).unwrap();
    let gate = fixture.anchored();
    // sanity: the copy verifies, so every failure below is the alteration
    assert_eq!(
        gate.evaluate().await.unwrap().posture(),
        RecoveryPosture::RestoredVerified
    );

    // a revocation tombstone deleted: the revoked run would come back
    sql(
        &fixture.data,
        "DELETE FROM objects WHERE namespace='n' AND kind='tombstone' AND id='run-2'",
    );
    let reason = expect_quarantine(&gate, &fixture.restored, "revocation tombstones differ").await;
    assert!(
        reason.contains("only in the trusted anchor: n/run-2"),
        "{reason}"
    );
    reset();

    // the watermark rolled back to the backup's
    sql(
        &fixture.data,
        "UPDATE revoke_watermark SET seq=1 WHERE namespace='n'",
    );
    expect_quarantine(&gate, &fixture.restored, "advanced since restore").await;
    reset();

    // a namespace the anchor does not know, and watermarks that disagree with it
    sql(
        &fixture.data,
        &format!(
            "INSERT INTO revoke_watermark(namespace,seq,digest) VALUES('z',1,'{}')",
            "d".repeat(64)
        ),
    );
    expect_quarantine(
        &gate,
        &fixture.restored,
        "namespace(s) the trusted anchor does not know: z",
    )
    .await;
    reset();
    sql(
        &fixture.data,
        "UPDATE revoke_watermark SET seq=9 WHERE namespace='n'",
    );
    expect_quarantine(
        &gate,
        &fixture.restored,
        "ahead of the trusted anchor (namespace n: seq 9 vs 2)",
    )
    .await;
    reset();
    sql(
        &fixture.data,
        &format!(
            "UPDATE revoke_watermark SET digest='{}' WHERE namespace='n'",
            "e".repeat(64)
        ),
    );
    expect_quarantine(
        &gate,
        &fixture.restored,
        "watermark digest differs at seq 2 (namespace n)",
    )
    .await;
    reset();
    // no watermark at all: nothing proves which revocations were applied
    sql(&fixture.data, "DELETE FROM revoke_watermark");
    expect_quarantine(&gate, &fixture.restored, "no revoke watermark").await;
    reset();

    // a root budget spend rolled back
    sql(
        &fixture.data,
        "UPDATE root_budgets SET spent_micros=spent_micros-1 WHERE billing_scope='scope-a'",
    );
    expect_quarantine(&gate, &fixture.restored, "root budget tables differ").await;
    reset();

    // an exposure-ledger fact removed
    sql(&fixture.data, "DELETE FROM objects WHERE id='ledger-1'");
    let reason =
        expect_quarantine(&gate, &fixture.restored, "consumed accounting facts differ").await;
    assert!(reason.contains("n/artifact/ledger-1"), "{reason}");
    reset();

    // a consumed fact edited in place
    sql(
        &fixture.data,
        "UPDATE objects SET body='{\"id\":\"res-1\",\"state\":\"released\"}' WHERE id='res-1'",
    );
    let reason =
        expect_quarantine(&gate, &fixture.restored, "consumed accounting facts differ").await;
    assert!(reason.contains("changed: n/reservation/res-1"), "{reason}");
    reset();

    // a fact the anchor never had
    sql(
        &fixture.data,
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','receipt','forged','admin','{\"id\":\"forged\"}')",
    );
    let reason =
        expect_quarantine(&gate, &fixture.restored, "consumed accounting facts differ").await;
    assert!(
        reason.contains("only in the data directory: n/receipt/forged"),
        "{reason}"
    );
    reset();

    // the pristine copy is accepted again
    assert_eq!(
        gate.evaluate().await.unwrap().posture(),
        RecoveryPosture::RestoredVerified
    );
}

// ---------------------------------------------------------------------------
// 9. migration checksums
// ---------------------------------------------------------------------------
#[tokio::test]
async fn a_migration_checksum_change_in_either_database_is_quarantined() {
    let fixture = Fixture::new().await;
    let pristine = fixture.root.join("pristine.sqlite3");
    std::fs::copy(&fixture.data, &pristine).unwrap();

    sql(
        &fixture.data,
        "UPDATE _sqlx_migrations SET checksum=zeroblob(48) WHERE version=1",
    );
    expect_quarantine(
        &fixture.anchored(),
        &fixture.restored,
        "data directory database: migration set is not the compiled-in set",
    )
    .await;
    std::fs::copy(&pristine, &fixture.data).unwrap();

    // a migration missing from the data directory
    sql(
        &fixture.data,
        "DELETE FROM _sqlx_migrations WHERE version=6",
    );
    expect_quarantine(
        &fixture.anchored(),
        &fixture.restored,
        "data directory database: migration set is not the compiled-in set",
    )
    .await;
    std::fs::copy(&pristine, &fixture.data).unwrap();

    // a migration that did not succeed
    sql(
        &fixture.data,
        "UPDATE _sqlx_migrations SET success=0 WHERE version=5",
    );
    expect_quarantine(
        &fixture.anchored(),
        &fixture.restored,
        "data directory database: migration set is not the compiled-in set",
    )
    .await;
    std::fs::copy(&pristine, &fixture.data).unwrap();

    // the anchor's checksum changed
    let anchor = fixture.independent_anchor("tampered-anchor");
    sql(
        &anchor,
        "UPDATE _sqlx_migrations SET checksum=zeroblob(48) WHERE version=2",
    );
    expect_quarantine(
        &fixture.with_anchor(&anchor),
        &fixture.restored,
        "trusted anchor database: migration set is not the compiled-in set",
    )
    .await;

    // a database that is not an RSIA database at all
    let foreign = fixture.root.join("foreign");
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(&foreign).unwrap();
    let foreign = foreign.join("rsia.sqlite3");
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    drop(options.open(&foreign).unwrap());
    sql(&foreign, "CREATE TABLE t(x)");
    expect_quarantine(
        &fixture.with_anchor(&foreign),
        &fixture.restored,
        "trusted anchor database:",
    )
    .await;
}

// ---------------------------------------------------------------------------
// 10. the anchor is only for a restored directory that has not been admitted
// ---------------------------------------------------------------------------
#[tokio::test]
async fn an_anchor_is_rejected_unless_the_directory_is_restored_and_unadmitted() {
    // never restored
    let dir = private_tempdir();
    let data = dir.path().join("rsia.sqlite3");
    Store::open(&data).await.unwrap().close().await;
    let anchor = Path::new("/anchor/rsia.sqlite3");
    expect_rejected(&StartupGate::new(&data, Some(anchor)), dir.path()).await;

    // a directory that does not even exist
    let missing = dir.path().join("missing").join("rsia.sqlite3");
    let error = StartupGate::new(&missing, Some(anchor))
        .evaluate()
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), ANCHOR_WITHOUT_RESTORE);
    assert!(!dir.path().join("missing").exists());

    // restored and already admitted
    let fixture = Fixture::new().await;
    fixture.admit().await;
    expect_rejected(&fixture.anchored(), &fixture.restored).await;
    expect_rejected(
        &fixture.with_anchor(&fixture.independent_anchor("other")),
        &fixture.restored,
    )
    .await;
    // and it still starts without one
    assert_eq!(
        fixture.unanchored().evaluate().await.unwrap().posture(),
        RecoveryPosture::AdmittedPreviously
    );
}

// ---------------------------------------------------------------------------
// 11. admission records that do not match the receipt
// ---------------------------------------------------------------------------
#[tokio::test]
async fn an_admission_record_that_does_not_match_the_receipt_quarantines_the_directory() {
    let fixture = Fixture::new().await;
    fixture.admit().await;
    let admission = std::fs::read_to_string(fixture.admission_path()).unwrap();
    let record: Value = serde_json::from_str(&admission).unwrap();
    let receipt = fixture.receipt_bytes();
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut changed = record.clone();
        edit(&mut changed);
        serde_json::to_vec(&changed).unwrap()
    };
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "bound to another receipt",
            with(&|v| v["receipt_sha256"] = json!("c".repeat(64))),
            "bound to a different restore receipt",
        ),
        ("unparsable", b"{".to_vec(), "not strict JSON"),
        ("empty", Vec::new(), "not strict JSON"),
        ("not UTF-8", vec![0xFF, 0xFF], "not valid UTF-8"),
        (
            "unknown field",
            with(&|v| v["extra"] = json!(true)),
            "does not match its schema",
        ),
        (
            "missing field",
            with(&|v| {
                v.as_object_mut().unwrap().remove("scope");
            }),
            "does not match its schema",
        ),
        (
            "duplicate key",
            admission
                .replacen("\"scope\"", "\"scope\": \"x\", \"scope\"", 1)
                .into_bytes(),
            "duplicate JSON key: scope",
        ),
        (
            "other schema",
            with(&|v| v["schema_version"] = json!("rsia.restore_admission.v0")),
            "malformed",
        ),
        (
            "other scope",
            with(&|v| v["scope"] = json!("exportable")),
            "malformed",
        ),
        (
            "short digest",
            with(&|v| v["verified_facts_digest"] = json!("abc")),
            "malformed",
        ),
        (
            "no namespaces",
            with(&|v| v["namespaces"] = json!([])),
            "malformed",
        ),
        (
            "unsorted namespaces",
            with(&|v| v["namespaces"] = json!(["z", "a"])),
            "malformed",
        ),
        (
            "negative time",
            with(&|v| v["admitted_at"] = json!(-1)),
            "malformed",
        ),
    ];
    for (name, bytes, needle) in cases {
        std::fs::write(fixture.admission_path(), &bytes).unwrap();
        let text = expect_quarantine(&fixture.unanchored(), &fixture.restored, needle).await;
        assert!(!text.is_empty(), "{name}");
        // an anchor does not turn a bad admission into an admission
        expect_quarantine(&fixture.anchored(), &fixture.restored, needle).await;
    }

    // a symlinked admission record
    let elsewhere = fixture.root.join("admission-elsewhere.json");
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
        .open(&elsewhere)
        .unwrap()
        .write_all(admission.as_bytes())
        .unwrap();
    std::fs::remove_file(fixture.admission_path()).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&elsewhere, fixture.admission_path()).unwrap();
        expect_permission_rejected(&fixture.unanchored(), &fixture.restored).await;
        std::fs::remove_file(fixture.admission_path()).unwrap();
    }

    // a valid record, but the receipt it covered was replaced
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
        .open(fixture.admission_path())
        .unwrap()
        .write_all(admission.as_bytes())
        .unwrap();
    assert_eq!(
        fixture.unanchored().evaluate().await.unwrap().posture(),
        RecoveryPosture::AdmittedPreviously
    );
    std::fs::write(fixture.receipt_path(), [receipt.as_slice(), b" "].concat()).unwrap();
    expect_quarantine(
        &fixture.unanchored(),
        &fixture.restored,
        "bound to a different restore receipt",
    )
    .await;
    std::fs::write(fixture.receipt_path(), &receipt).unwrap();
    assert_eq!(
        fixture.unanchored().evaluate().await.unwrap().posture(),
        RecoveryPosture::AdmittedPreviously
    );
}

#[tokio::test]
async fn without_a_receipt_the_directory_is_normal_even_beside_an_admission_record() {
    // Known boundary: the gate cannot tell a directory that was never restored
    // from one whose receipt an administrator deleted.
    let fixture = Fixture::new().await;
    fixture.admit().await;
    std::fs::remove_file(fixture.receipt_path()).unwrap();
    let decision = fixture.unanchored().evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::Normal);
}

// ---------------------------------------------------------------------------
// 12. zero write on every failure path
// ---------------------------------------------------------------------------
#[tokio::test]
async fn failure_paths_leave_the_data_directory_byte_identical() {
    let fixture = Fixture::new().await;
    let pristine = fixture.root.join("pristine.sqlite3");
    std::fs::copy(&fixture.data, &pristine).unwrap();

    // Each scenario runs against an unchanged restored directory, and the
    // snapshot (file list and sha256 of every file) must not move.
    let scenarios: Vec<(&str, StartupGate)> = vec![
        ("no anchor", fixture.unanchored()),
        (
            "missing anchor",
            fixture.with_anchor(&fixture.root.join("missing.sqlite3")),
        ),
        (
            "anchor is the data file",
            fixture.with_anchor(&fixture.data),
        ),
        (
            "relative anchor",
            fixture.with_anchor(Path::new("rsia.sqlite3")),
        ),
    ];
    for (name, gate) in &scenarios {
        let before = snapshot(&fixture.restored);
        assert!(gate.evaluate().await.is_err(), "{name}");
        assert_eq!(snapshot(&fixture.restored), before, "{name}");
    }

    // Failures that only surface after both databases were opened and compared.
    sql(
        &fixture.live,
        "UPDATE root_budgets SET spent_micros=spent_micros+1",
    );
    let before = snapshot(&fixture.restored);
    for _ in 0..3 {
        assert!(fixture.anchored().evaluate().await.is_err());
        assert_eq!(snapshot(&fixture.restored), before, "compared facts differ");
    }
    sql(
        &fixture.live,
        "UPDATE root_budgets SET spent_micros=spent_micros-1",
    );
    sql(&fixture.data, "DELETE FROM objects WHERE kind='tombstone'");
    let before = snapshot(&fixture.restored);
    assert!(fixture.anchored().evaluate().await.is_err());
    assert_eq!(snapshot(&fixture.restored), before, "tombstone deleted");

    // A restored directory whose database was opened by the service before
    // (WAL-mode header, no side files) is read without creating them.
    std::fs::copy(&pristine, &fixture.data).unwrap();
    Store::open(&fixture.data).await.unwrap().close().await;
    sql(
        &fixture.live,
        "UPDATE root_budgets SET spent_micros=spent_micros+1",
    );
    let before = snapshot(&fixture.restored);
    assert!(fixture.anchored().evaluate().await.is_err());
    assert_eq!(snapshot(&fixture.restored), before, "WAL-mode database");
    assert!(
        !fixture.restored.join(".rsia.lock").exists(),
        "the gate never takes the data lock"
    );
}

// ---------------------------------------------------------------------------
// 13. drift guard against scripts/restore_backup.py
// ---------------------------------------------------------------------------
fn python_tuple(source: &str, marker: &str) -> Vec<String> {
    assert_eq!(
        source.matches(marker).count(),
        1,
        "{marker:?} must appear exactly once in restore_backup.py"
    );
    let rest = &source[source.find(marker).unwrap() + marker.len()..];
    let body = &rest[..rest.find(')').expect("closing parenthesis")];
    let mut out = Vec::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            out.push(chars.by_ref().take_while(|c| *c != '"').collect());
        }
    }
    out
}

#[test]
fn protected_fact_selectors_match_restore_backup_py() {
    let script = std::fs::read_to_string(RESTORE_SCRIPT).unwrap();
    let protected = &script[script.find("def protected_facts").unwrap()..];
    let protected = &protected[..protected.find("def verify_delta").unwrap()];

    let mut kinds = python_tuple(protected, "if kind in (");
    let mut schemas = python_tuple(protected, "schema in (");
    let mut rust_kinds: Vec<String> = PROTECTED_OBJECT_KINDS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let mut rust_schemas: Vec<String> = PROTECTED_SCHEMA_VERSIONS
        .iter()
        .chain(PROTECTED_ACTION_SCHEMA_VERSIONS.iter())
        .chain(PROTECTED_ARCHIVE_SCHEMA_VERSIONS.iter())
        .map(|s| (*s).to_owned())
        .collect();
    assert!(!kinds.is_empty() && !schemas.is_empty());
    kinds.sort();
    schemas.sort();
    rust_kinds.sort();
    rust_schemas.sort();
    assert_eq!(rust_kinds, kinds, "protected object kinds drifted");
    assert_eq!(rust_schemas, schemas, "protected schema versions drifted");
    let mut deduped = schemas.clone();
    deduped.dedup();
    assert_eq!(deduped, schemas, "duplicate schema in the script");

    // the root budget tables are selected by the very same SQL text
    assert!(
        protected.contains(ROOT_BUDGET_TABLE_QUERY),
        "root budget table selector drifted"
    );
    // backup schema constants, projection immutable columns, and routing tables stay in lockstep
    assert!(script.contains(&format!("BACKUP_SCHEMA = \"{BACKUP_SCHEMA}\"")));
    assert!(script.contains(&format!("BACKUP_SCHEMA_V2 = \"{BACKUP_SCHEMA_V2}\"")));
    let script_routing = python_tuple(&script, "ROUTING_TABLES = (");
    let rust_routing: Vec<String> = ROUTING_TABLES.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(rust_routing, script_routing, "routing tables drifted");
    let proj_region = &script[script.find("PROJECTION_IMMUTABLE_TABLES = (").unwrap()..];
    let proj_region = &proj_region[..proj_region.find("ROUTING_TABLES = (").unwrap()];
    for (table, columns) in PROJECTION_IMMUTABLE_TABLES {
        let marker = format!("\"{table}\",\n        (");
        let script_cols = python_tuple(proj_region, &marker);
        let rust_cols: Vec<String> = columns.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            rust_cols, script_cols,
            "projection immutable columns drifted for {table}"
        );
    }
    // and the tombstone / watermark / receipt vocabulary the gate relies on
    assert!(script.contains("kind='tombstone'"));
    assert!(script.contains("SELECT namespace,seq,digest FROM revoke_watermark"));
    assert!(script.contains(&format!("\"schema_version\":\"{RESTORE_RECEIPT_SCHEMA}\"")));
    assert!(script.contains(&format!("\"receipt_scope\":\"{RECEIPT_SCOPE}\"")));
    assert!(script.contains(&format!("os.open(temp/\"{RESTORE_RECEIPT_FILE}\",")));
}

// ---------------------------------------------------------------------------
// deployment gate: code execution stays disabled
// ---------------------------------------------------------------------------
#[tokio::test]
async fn every_posture_reports_code_execution_disabled_and_no_sandbox() {
    let fixture = Fixture::new().await;
    let normal_dir = private_tempdir();
    let normal = StartupGate::new(&normal_dir.path().join("rsia.sqlite3"), None)
        .evaluate()
        .await
        .unwrap();
    let verified = fixture.anchored().evaluate().await.unwrap();
    verified.admit().unwrap();
    let admitted = fixture.unanchored().evaluate().await.unwrap();
    for (decision, posture) in [
        (&normal, "normal"),
        (&verified, "restored_verified"),
        (&admitted, "admitted_previously"),
    ] {
        assert_eq!(
            decision.startup_line(),
            format!("rsia startup: code_execution=disabled sandbox=unavailable recovery={posture}")
        );
        assert_eq!(decision.isolation().code_execution, "disabled");
        assert!(!decision.isolation().sandbox_available);
        assert!(!decision.isolation().allow_network);
        assert_eq!(
            decision
                .isolation()
                .run_shell("true")
                .unwrap_err()
                .to_string(),
            "invalid input: sandbox_unavailable",
            "no host shell fallback"
        );
        assert!(decision.isolation().execute_code(b"x").is_err());
    }
    let config = deployment_config(Some(&fixture.live));
    assert!(
        !config.allow_code_execution && !config.sandbox_enabled && !config.allow_external_network
    );
}

#[tokio::test]
async fn restore_admission_is_created_0600_with_original_receipt_binding() {
    let fixture = Fixture::new().await;
    let receipt = fixture.receipt_bytes();
    let decision = fixture.anchored().evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
    decision.admit().unwrap();
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(fixture.admission_path()).unwrap().mode() & 0o777,
        0o600
    );
    let admission: Value =
        serde_json::from_slice(&std::fs::read(fixture.admission_path()).unwrap()).unwrap();
    assert_eq!(admission["schema_version"], RESTORE_ADMISSION_SCHEMA);
    assert_eq!(admission["receipt_sha256"], hash(&receipt));
    assert_eq!(admission["scope"], RECEIPT_SCOPE);
    assert_eq!(fixture.receipt_bytes(), receipt);
    assert_eq!(
        fixture.unanchored().evaluate().await.unwrap().posture(),
        RecoveryPosture::AdmittedPreviously
    );
    no_admission_temp_files(&fixture.restored);
}

// ---------------------------------------------------------------------------
// A0A-15: a trusted anchor that carries newer migrations
// ---------------------------------------------------------------------------
fn add_migration(database: &Path, version: &str, success: &str) {
    sql(
        database,
        &format!(
            "INSERT INTO _sqlx_migrations(version,description,success,checksum,execution_time) \
             VALUES({version},'synthetic',{success},zeroblob(48),0)"
        ),
    );
}

const MIGRATIONS_DIFFER: &str = "trusted anchor database: migration set is not the compiled-in set";

/// Gives the ledger a second row for version 1: rebuilt without its primary key.
const REPEATED_ROW: &str = "CREATE TABLE ledger AS SELECT * FROM _sqlx_migrations;\
     DROP TABLE _sqlx_migrations; ALTER TABLE ledger RENAME TO _sqlx_migrations;\
     INSERT INTO _sqlx_migrations SELECT * FROM _sqlx_migrations WHERE version=1;";

/// The same, with the second row for the later version 11.
const REPEATED_LATER_ROW: &str = "CREATE TABLE ledger AS SELECT * FROM _sqlx_migrations;\
     DROP TABLE _sqlx_migrations; ALTER TABLE ledger RENAME TO _sqlx_migrations;\
     INSERT INTO _sqlx_migrations SELECT * FROM _sqlx_migrations WHERE version=11;";

/// The ledger rebuilt without column types, with version 11 held as the REAL 11.0.
const REAL_ELEVEN: &str = "CREATE TABLE ledger(version,description,installed_on,success,checksum,execution_time);\
     INSERT INTO ledger SELECT * FROM _sqlx_migrations; DROP TABLE _sqlx_migrations;\
     ALTER TABLE ledger RENAME TO _sqlx_migrations;\
     UPDATE _sqlx_migrations SET version=11.0 WHERE version=11;";

#[tokio::test]
async fn a_newer_migration_is_tolerated_in_the_anchor_only() {
    let fixture = Fixture::new().await;
    for (name, newest) in [
        ("eleven", 11),
        ("to-twelve", 12),
        ("to-thirteen", 13),
        ("to-fifteen", 15),
    ] {
        let anchor = fixture.independent_anchor(name);
        for version in 11..=newest {
            add_migration(&anchor, &version.to_string(), "1");
        }
        let decision = fixture.with_anchor(&anchor).evaluate().await.unwrap();
        assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
    }
    // The same ledger is refused in the directory being verified.
    for version in 11..=15 {
        add_migration(&fixture.data, &version.to_string(), "1");
    }
    expect_quarantine(
        &fixture.anchored(),
        &fixture.restored,
        "data directory database: migration set is not the compiled-in set",
    )
    .await;
}

#[tokio::test]
async fn a_newer_anchor_is_still_compared() {
    let fixture = Fixture::new().await;
    let facts: [(&str, &str, &str); 7] = [
        (
            "job",
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','job','later','admin',\
             '{\"id\":\"later\",\"schema_version\":\"rsia.management_job.v2\"}')",
            "consumed accounting facts differ",
        ),
        (
            "spend",
            "UPDATE root_budgets SET spent_micros=spent_micros+1",
            "root budget tables differ",
        ),
        (
            "tombstone",
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','tombstone','run-1','admin',\
             '{\"id\":\"run-1\"}')",
            "revocation tombstones differ",
        ),
        (
            "watermark",
            "UPDATE revoke_watermark SET seq=seq+1",
            "trusted anchor advanced since restore",
        ),
        (
            "new-namespace",
            "INSERT INTO revoke_watermark(namespace,seq,digest) VALUES('ghost',0,\
             '0000000000000000000000000000000000000000000000000000000000000000')",
            "trusted anchor advanced since restore (new namespace(s): ghost)",
        ),
        // A later migration must leave the root_budget% tables as they are.
        (
            "budget-column",
            "ALTER TABLE root_budgets ADD COLUMN later TEXT",
            "root budget tables differ",
        ),
        (
            "budget-table",
            "CREATE TABLE root_budget_later(id TEXT PRIMARY KEY)",
            "root budget tables differ",
        ),
    ];
    for (name, change, needle) in facts {
        let anchor = fixture.independent_anchor(name);
        add_migration(&anchor, "11", "1");
        sql(&anchor, change);
        expect_quarantine(&fixture.with_anchor(&anchor), &fixture.restored, needle).await;
    }
}

#[tokio::test]
async fn a_newer_anchor_stays_bounded() {
    let fixture = Fixture::new().await;
    // (name, added (version, success) rows, further change)
    type Ledger<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str);
    let ledgers: [Ledger; 13] = [
        ("unsuccessful", &[("11", "0")], ""),
        ("number-three", &[("3", "1")], ""),
        ("success-two", &[("11", "2")], ""),
        ("number-zero", &[("0", "1")], ""),
        ("number-minus-one", &[("-1", "1")], ""),
        ("twelve-without-eleven", &[("12", "1")], ""),
        ("eleven-thirteen", &[("11", "1"), ("13", "1")], ""),
        (
            "hole-at-thirteen",
            &[("11", "1"), ("12", "1"), ("14", "1")],
            "",
        ),
        ("repeated-row", &[("11", "1")], REPEATED_ROW),
        ("eleven-eleven", &[("11", "1")], REPEATED_LATER_ROW),
        (
            "eleven-eleven-twelve",
            &[("11", "1"), ("12", "1")],
            REPEATED_LATER_ROW,
        ),
        (
            "changed-checksum",
            &[("11", "1")],
            "UPDATE _sqlx_migrations SET checksum=zeroblob(48) WHERE version=2",
        ),
        (
            "missing-known",
            &[("11", "1")],
            "DELETE FROM _sqlx_migrations WHERE version=5",
        ),
    ];
    for (name, rows, change) in ledgers {
        let anchor = fixture.independent_anchor(name);
        for (version, success) in rows {
            add_migration(&anchor, version, success);
        }
        if !change.is_empty() {
            sql(&anchor, change);
        }
        expect_quarantine(
            &fixture.with_anchor(&anchor),
            &fixture.restored,
            MIGRATIONS_DIFFER,
        )
        .await;
    }
    // An index redeclared over another column fails the integrity check.
    let anchor = fixture.independent_anchor("integrity");
    add_migration(&anchor, "11", "1");
    sql(
        &anchor,
        "CREATE TABLE later_bad(a,b); CREATE INDEX later_bad_i ON later_bad(a);\
         INSERT INTO later_bad VALUES(1,2); PRAGMA writable_schema=ON;\
         UPDATE sqlite_master SET sql='CREATE INDEX later_bad_i ON later_bad(b)' WHERE name='later_bad_i';",
    );
    expect_quarantine(
        &fixture.with_anchor(&anchor),
        &fixture.restored,
        "trusted anchor database: database integrity check failed",
    )
    .await;
}

/// The script and the gate judge the same migration ledgers the same way.
#[tokio::test]
async fn the_script_and_the_gate_agree_on_migration_ledgers() {
    const VERDICTS: &str = "import sys\n\
        from pathlib import Path\n\
        sys.path.insert(0, sys.argv[1])\n\
        import restore_backup as r\n\
        con = r.readonly(Path(sys.argv[2]))\n\
        for source in (False, True):\n\
        \x20   try:\n\
        \x20       r.verify_db_schema(con, r.current_migrations(), revocation_source=source); print(1)\n\
        \x20   except r.IsolationError:\n\
        \x20       print(0)\n";
    const ROW: &str =
        "INSERT INTO _sqlx_migrations(version,description,success,checksum,execution_time) VALUES";
    let row = |version: &str, success: &str| {
        format!("{ROW}({version},'synthetic',{success},zeroblob(48),0);")
    };
    let after_eleven = |change: &str| row("11", "1") + change;
    // (name, SQL, accepted as strict, accepted as anchor)
    let samples: Vec<(&str, String, bool, bool)> = vec![
        ("unchanged", String::new(), true, true),
        ("11", row("11", "1"), false, true),
        ("11,12", row("11", "1") + &row("12", "1"), false, true),
        ("12 only", row("12", "1"), false, false),
        ("13", row("13", "1"), false, false),
        ("11,13", row("11", "1") + &row("13", "1"), false, false),
        (
            "11,12,13",
            row("11", "1") + &row("12", "1") + &row("13", "1"),
            false,
            true,
        ),
        (
            "11..15",
            (11..=15).map(|v| row(&v.to_string(), "1")).collect(),
            false,
            true,
        ),
        (
            "11,12,14",
            row("11", "1") + &row("12", "1") + &row("14", "1"),
            false,
            false,
        ),
        ("repeated row", REPEATED_ROW.into(), false, false),
        ("11, repeated row", after_eleven(REPEATED_ROW), false, false),
        ("11,11", after_eleven(REPEATED_LATER_ROW), false, false),
        (
            "11,11,12",
            row("11", "1") + &row("12", "1") + REPEATED_LATER_ROW,
            false,
            false,
        ),
        ("11 as REAL", after_eleven(REAL_ELEVEN), false, false),
        ("-1", row("-1", "1"), false, false),
        ("0", row("0", "1"), false, false),
        ("3", row("3", "1"), false, false),
        ("10.5", row("10.5", "1"), false, false),
        ("text version", row("'later'", "1"), false, false),
        ("11 failed", row("11", "0"), false, false),
        ("11 success=2", row("11", "2"), false, false),
        (
            "checksum of 2",
            after_eleven("UPDATE _sqlx_migrations SET checksum=zeroblob(48) WHERE version=2;"),
            false,
            false,
        ),
        (
            "1 missing",
            after_eleven("DELETE FROM _sqlx_migrations WHERE version=1;"),
            false,
            false,
        ),
        (
            "5 missing",
            after_eleven("DELETE FROM _sqlx_migrations WHERE version=5;"),
            false,
            false,
        ),
        (
            "10 missing, nothing added",
            "DELETE FROM _sqlx_migrations WHERE version=10;".into(),
            false,
            false,
        ),
        (
            "10 missing",
            after_eleven("DELETE FROM _sqlx_migrations WHERE version=10;"),
            false,
            false,
        ),
    ];
    let fixture = Fixture::new().await;
    let scripts = Path::new(RESTORE_SCRIPT).parent().unwrap();
    for (index, (name, change, strict, anchor)) in samples.into_iter().enumerate() {
        let database = fixture.independent_anchor(&format!("sample-{index}"));
        if !change.is_empty() {
            sql(&database, &change);
        }
        let output = Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .args(["-c", VERDICTS])
            .arg(scripts)
            .arg(&database)
            .output()
            .unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        let script = String::from_utf8(output.stdout).unwrap();
        let rust = [
            read_control_plane_facts(&database).await.is_ok(),
            read_anchor_control_plane_facts(&database).await.is_ok(),
        ];
        assert_eq!(rust, [strict, anchor], "gate: {name}");
        assert_eq!(
            script.split_whitespace().collect::<Vec<_>>(),
            [strict, anchor].map(|ok| if ok { "1" } else { "0" }),
            "script: {name}"
        );
    }
    // A difference of the strict comparison that predates the anchor rule and is
    // left alone: Rust reads any non-zero `success` as success, the script only 1.
    let database = fixture.independent_anchor("strict-success-two");
    sql(
        &database,
        "UPDATE _sqlx_migrations SET success=2 WHERE version=8",
    );
    assert!(read_control_plane_facts(&database).await.is_ok());
    assert!(read_anchor_control_plane_facts(&database).await.is_err());
}

/// The relaxed reader, and the relaxed mode of the script, each keep exactly one
/// non-test caller.
#[test]
fn the_relaxed_anchor_reader_has_a_single_caller() {
    fn visit(directory: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let source = std::fs::read_to_string(&path).unwrap();
                for line in source.lines() {
                    let line = line.trim();
                    if !line.starts_with("//") && line.contains("read_anchor_control_plane_facts") {
                        let file = path.file_name().unwrap().to_string_lossy();
                        found.push(format!("{file}: {line}"));
                    }
                }
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    for group in ["crates", "apps"] {
        for package in std::fs::read_dir(root.join(group)).unwrap() {
            let source = package.unwrap().path().join("src");
            if source.is_dir() {
                visit(&source, &mut found);
            }
        }
    }
    let calls: Vec<&String> = found
        .iter()
        .filter(|line| line.contains("read_anchor_control_plane_facts(") && !line.contains(" fn "))
        .collect();
    assert_eq!(calls.len(), 1, "{found:?}");
    assert!(calls[0].starts_with("startup_gate.rs: "), "{found:?}");
    // definition, import and the one call
    assert_eq!(found.len(), 3, "{found:?}");
    let script = std::fs::read_to_string(RESTORE_SCRIPT).unwrap();
    assert_eq!(script.matches("revocation_source=True").count(), 1);
    assert!(
        script.contains("verify_db_schema(trusted,current_migrations(),revocation_source=True)")
    );
}

#[tokio::test]
async fn a_backup_source_with_a_newer_migration_is_still_refused() {
    let fixture = Fixture::new().await;
    let store = Store::open(&fixture.live).await.unwrap();
    for version in 11..=15 {
        add_migration(&fixture.live, &version.to_string(), "1");
    }
    let name = BackupName::parse("after").unwrap();
    let error = store
        .backup(&ctx("admin", Role::Admin), name)
        .unwrap()
        .complete()
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("backup migration checksums differ from current code"),
        "{error}"
    );
    store.close().await;
    assert!(!fixture.root.join("backups/after").exists());
}

// ---------------------------------------------------------------------------
// A0A-15: level-0 watermark rows, the direct backup, and missing rows
// ---------------------------------------------------------------------------
const LEVEL_ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn add_level_zero_row(database: &Path, namespace: &str) {
    sql(
        database,
        &format!(
            "INSERT INTO revoke_watermark(namespace,seq,digest) VALUES('{namespace}',0,'{LEVEL_ZERO}')"
        ),
    );
}

async fn scrub_restored_dir(data: &Path) {
    let store = Store::open_for_restore_scrub(data).await.unwrap();
    evo_storage::memory::scrub::restore_scrub(&store)
        .await
        .unwrap();
    store.close().await;
    evo_engine::startup_gate::write_restore_scrub_receipt(data).unwrap();
}

fn run_restore(backup: &Path, dest: &Path, delta: &Path, anchor: &Path) -> (bool, String) {
    let output = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg(RESTORE_SCRIPT)
        .arg("--backup")
        .arg(backup)
        .arg("--dest")
        .arg(dest)
        .arg("--revoke-delta")
        .arg(delta)
        .arg("--trusted-revocations-db")
        .arg(anchor)
        .arg("--defer-scrub")
        .output()
        .unwrap();
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

async fn revoke_run(store: &Store, id: &str) -> (RevokeTombstone, u64) {
    let admin = ctx("admin", Role::Admin);
    let revoked = LifecycleStore::begin_revoke(
        &admin,
        store,
        TypedObjectRef {
            kind: "run".into(),
            id: id.into(),
        },
        "revoked after the backup",
        9,
    )
    .await
    .unwrap();
    let mut session = store.session().await.unwrap();
    let tombstone: RevokeTombstone = session.need(&admin, "tombstone", id).await.unwrap();
    session.commit().await.unwrap();
    (tombstone, revoked.watermark_seq as u64)
}

/// A namespace that was never revoked from gets a level-0 watermark before the
/// snapshot. The direct `Store::backup` (no management job) then restores against
/// a newer anchor, blob included, and the first revocation is sequence 1 whether
/// it happens before the restore (replayed from the delta) or after admission.
#[tokio::test]
async fn a_direct_backup_with_level_zero_watermark_restores_against_a_newer_anchor() {
    for revoked_before_restore in [true, false] {
        let guard = private_tempdir();
        let root = guard.path().canonicalize().unwrap();
        let live = root.join("rsia.sqlite3");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&live)
            .unwrap();
        let admin = ctx("admin", Role::Admin);
        let host = ctx("host", Role::Host);
        let store = Store::open(&live).await.unwrap();
        let mut session = store.session().await.unwrap();
        session
            .put(
                &host,
                "run",
                "run-1",
                host.actor(),
                &json!({"id":"run-1","schema_version":"rsia.optimization.source.v1","body":"run-1"}),
            )
            .await
            .unwrap();
        assert_eq!(
            session.watermark(&admin).await.unwrap(),
            Some((0, LEVEL_ZERO.to_owned()))
        );
        session.commit().await.unwrap();
        let blob = store.put_blob(&host, b"direct backup blob").await.unwrap();
        let name = || BackupName::parse("backup").unwrap();
        // Removing the level-0 row still causes Store::backup to refuse.
        sql(&live, "DELETE FROM revoke_watermark WHERE namespace='n'");
        let refused = store.backup(&admin, name()).unwrap().complete().await;
        let refused = refused.unwrap_err().to_string();
        assert!(
            refused.contains("namespace lacks revoke watermark"),
            "{refused}"
        );
        store.close().await;
        add_level_zero_row(&live, "n");

        let store = Store::open(&live).await.unwrap();
        store
            .backup(&admin, name())
            .unwrap()
            .complete()
            .await
            .unwrap();
        let replayed = if revoked_before_restore {
            Some(revoke_run(&store, "run-1").await)
        } else {
            None
        };
        store.close().await;
        for version in ["11", "12", "13"] {
            add_migration(&live, version, "1");
        }

        let backup = root.join("backups/backup");
        let manifest_bytes = std::fs::read(backup.join("backup-manifest.json")).unwrap();
        let manifest: BackupManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(manifest.watermarks.len(), 1);
        assert_eq!(manifest.watermarks[0].seq, 0);
        assert_eq!(manifest.blobs.len(), 1);
        let mut namespace = json!({
            "namespace":"n","base_seq":0,"base_digest":LEVEL_ZERO,"events":[],
            "latest_seq":0,"latest_digest":LEVEL_ZERO,
        });
        if let Some((tombstone, seq)) = &replayed {
            assert_eq!(*seq, 1);
            namespace["events"] = json!([{
                "seq":1,"previous_digest":LEVEL_ZERO,"digest":tombstone.watermark_digest,
                "source_kind":"run","source_id":"run-1",
                "tombstone_digest":hash(&serde_json::to_vec(tombstone).unwrap()),
                "reason":"revoked after the backup","created_at":9,
            }]);
            namespace["latest_seq"] = json!(1);
            namespace["latest_digest"] = json!(tombstone.watermark_digest);
        }
        let delta = root.join("delta.json");
        std::fs::write(
            &delta,
            serde_json::to_vec(&json!({
                "schema_version":"rsia.revoke_delta.v1",
                "base_manifest_sha256":hash(&manifest_bytes),
                "namespaces":[namespace],
            }))
            .unwrap(),
        )
        .unwrap();
        let restored = root.join("restored");
        let (ok, output) = run_restore(&backup, &restored, &delta, &live);
        let events = usize::from(revoked_before_restore);
        assert!(
            ok && output.contains(&format!("RESTORE_OK events={events} ")),
            "{output}"
        );
        let data = restored.join("rsia.sqlite3");
        scrub_restored_dir(&data).await;
        let decision = StartupGate::new(&data, Some(&live))
            .evaluate()
            .await
            .unwrap();
        assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
        let reopened = Store::open(&data).await.unwrap();
        decision.admit().unwrap();
        assert_eq!(
            reopened.read_blob(&host, &blob, 1024).await.unwrap(),
            b"direct backup blob"
        );
        if !revoked_before_restore {
            assert_eq!(revoke_run(&reopened, "run-1").await.1, 1);
        }
        reopened.close().await;
        assert_eq!(
            StartupGate::new(&data, None)
                .evaluate()
                .await
                .unwrap()
                .posture(),
            RecoveryPosture::AdmittedPreviously
        );
    }
}

/// Closed by plan2:D-119: namespaces are compared over the union of both
/// databases, so a management job in a namespace without any watermark row in
/// the anchor is quarantined.
#[tokio::test]
async fn a_job_in_a_namespace_without_any_watermark_row_is_quarantined() {
    let fixture = Fixture::new().await;
    let anchor = fixture.independent_anchor("rowless");
    sql(
        &anchor,
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ghost','job','later','admin',\
         '{\"id\":\"later\",\"schema_version\":\"rsia.management_job.v2\"}')",
    );
    expect_quarantine(
        &fixture.with_anchor(&anchor),
        &fixture.restored,
        "trusted anchor advanced since restore (new namespace(s): ghost)",
    )
    .await;
}

#[tokio::test]
async fn a_new_level_zero_namespace_in_the_anchor_passes_the_script_but_not_the_gate() {
    let fixture = Fixture::new().await;
    let anchor = fixture.independent_anchor("new-row");
    add_level_zero_row(&anchor, "ghost");
    let (ok, output) = run_restore(
        &fixture.root.join("backups/backup"),
        &fixture.root.join("restored-again"),
        &fixture.root.join("delta.json"),
        &anchor,
    );
    assert!(ok && output.contains("RESTORE_OK events=1"), "{output}");
    expect_quarantine(
        &fixture.with_anchor(&anchor),
        &fixture.restored,
        "trusted anchor advanced since restore (new namespace(s): ghost)",
    )
    .await;
}

#[tokio::test]
async fn a_level_zero_row_only_in_the_backup_copy_is_refused_by_script_and_gate() {
    let fixture = Fixture::new().await;
    // A copy of the backup gets the row; the live database does not.
    let backup = fixture.root.join("backup-with-row");
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(&backup).unwrap();
    for file in ["rsia.sqlite3", "backup-manifest.json"] {
        std::fs::copy(
            fixture.root.join("backups/backup").join(file),
            backup.join(file),
        )
        .unwrap();
    }
    add_level_zero_row(&backup.join("rsia.sqlite3"), "ghost");
    let database = std::fs::read(backup.join("rsia.sqlite3")).unwrap();
    let manifest_path = backup.join("backup-manifest.json");
    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    manifest["database"]["sha256"] = json!(hash(&database));
    manifest["database"]["bytes"] = json!(database.len());
    manifest["watermarks"]
        .as_array_mut()
        .unwrap()
        .push(json!({"namespace":"ghost","seq":0,"digest":LEVEL_ZERO}));
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    std::fs::write(&manifest_path, &manifest_bytes).unwrap();
    let delta_path = fixture.root.join("delta-with-row.json");
    let mut delta: Value =
        serde_json::from_slice(&std::fs::read(fixture.root.join("delta.json")).unwrap()).unwrap();
    delta["base_manifest_sha256"] = json!(hash(&manifest_bytes));
    delta["namespaces"].as_array_mut().unwrap().push(json!({
        "namespace":"ghost","base_seq":0,"base_digest":LEVEL_ZERO,"events":[],
        "latest_seq":0,"latest_digest":LEVEL_ZERO,
    }));
    std::fs::write(&delta_path, serde_json::to_vec(&delta).unwrap()).unwrap();

    let dest = fixture.root.join("refused");
    let (ok, output) = run_restore(&backup, &dest, &delta_path, &fixture.live);
    assert!(
        !ok && output.contains("ISOLATE missing or stale trusted revocation anchor"),
        "{output}"
    );
    assert!(!dest.exists());

    // The script never yields such a directory against the live database. To see
    // the gate, restore against a copy that has the row, then anchor on the live one.
    let with_row = fixture.independent_anchor("with-row");
    add_level_zero_row(&with_row, "ghost");
    let dest = fixture.root.join("restored-with-row");
    let (ok, output) = run_restore(&backup, &dest, &delta_path, &with_row);
    assert!(ok, "{output}");
    let data = dest.join("rsia.sqlite3");
    scrub_restored_dir(&data).await;
    expect_quarantine(
        &StartupGate::new(&data, Some(&fixture.live)),
        &dest,
        "data directory has namespace(s) the trusted anchor does not know: ghost",
    )
    .await;
}

/// plan2:D-119 / plan2:LC-07: namespaces added on the anchor after the backup
/// that remain at revocation level 0 with no tombstone and no protected objects
/// are admitted by both `restore_backup.py` (v3 receipt + `NEW_NAMESPACE` lines)
/// and `StartupGate`.
#[tokio::test]
async fn a_new_level_zero_namespace_recorded_in_v3_receipt_is_admitted() {
    let fixture = Fixture::new().await;
    let anchor = fixture.independent_anchor("new-level-zero");
    // Insert two namespaces out of order and add an unprotected run to one of them.
    add_level_zero_row(&anchor, "zeta");
    add_level_zero_row(&anchor, "alpha");
    sql(
        &anchor,
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('alpha','run','unprotected','host','{\"id\":\"unprotected\"}')",
    );
    let restored = fixture.root.join("restored-v3-new-ns");
    let (ok, output) = run_restore(
        &fixture.root.join("backups/backup"),
        &restored,
        &fixture.root.join("delta.json"),
        &anchor,
    );
    assert!(ok && output.contains("RESTORE_OK events=1"), "{output}");
    let alpha_pos = output.find("NEW_NAMESPACE \"alpha\"").expect(&output);
    let zeta_pos = output.find("NEW_NAMESPACE \"zeta\"").expect(&output);
    assert!(alpha_pos < zeta_pos, "byte-order NEW_NAMESPACE: {output}");

    let receipt: Value =
        serde_json::from_slice(&std::fs::read(restored.join(RESTORE_RECEIPT_FILE)).unwrap())
            .unwrap();
    assert_eq!(receipt["schema_version"], RESTORE_RECEIPT_SCHEMA);
    assert_eq!(receipt["new_namespaces"], json!(["alpha", "zeta"]));
    assert!(
        receipt["trusted_anchor"]["watermarks"]
            .get("alpha")
            .is_none()
    );
    assert!(
        receipt["trusted_anchor"]["watermarks"]
            .get("zeta")
            .is_none()
    );

    let data = restored.join("rsia.sqlite3");
    scrub_restored_dir(&data).await;
    let decision = StartupGate::new(&data, Some(&anchor))
        .evaluate()
        .await
        .unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
    decision.admit().unwrap();
    assert_eq!(
        StartupGate::new(&data, None)
            .evaluate()
            .await
            .unwrap()
            .posture(),
        RecoveryPosture::AdmittedPreviously
    );
}

/// plan2:D-119 / plan2:LC-07: `StartupGate` independently verifies new
/// namespaces against the anchor database rather than trusting the receipt's
/// `new_namespaces` field, and strictly validates the v3 receipt shape.
#[tokio::test]
async fn v3_new_namespaces_are_independently_verified_and_strictly_parsed() {
    let fixture = Fixture::new().await;
    let base_anchor = fixture.independent_anchor("v3-base-anchor");
    add_level_zero_row(&base_anchor, "ghost");
    let restored = fixture.root.join("restored-v3-check");
    let (ok, output) = run_restore(
        &fixture.root.join("backups/backup"),
        &restored,
        &fixture.root.join("delta.json"),
        &base_anchor,
    );
    assert!(ok && output.contains("RESTORE_OK events=1"), "{output}");
    let data = restored.join("rsia.sqlite3");
    scrub_restored_dir(&data).await;
    let receipt_path = restored.join(RESTORE_RECEIPT_FILE);
    let original_receipt = std::fs::read(&receipt_path).unwrap();
    let original_value: Value = serde_json::from_slice(&original_receipt).unwrap();

    // 1. Anchor mutations after restore: even though the receipt lists "ghost",
    //    StartupGate re-verifies "ghost" independently from the anchor.
    let anchor_cases: [(&str, &str, &str); 6] = [
        (
            "ghost-seq-1",
            "UPDATE revoke_watermark SET seq=1, digest='1111111111111111111111111111111111111111111111111111111111111111' WHERE namespace='ghost'",
            "not at revocation level 0",
        ),
        (
            "ghost-seq-0-nonzero-digest",
            "UPDATE revoke_watermark SET seq=0, digest='1111111111111111111111111111111111111111111111111111111111111111' WHERE namespace='ghost'",
            "not at revocation level 0",
        ),
        (
            "ghost-tombstone",
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ghost','tombstone','r1','admin','{\"id\":\"r1\"}')",
            "tombstone at revocation level 0",
        ),
        (
            "ghost-protected-job",
            "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ghost','job','j1','admin','{\"id\":\"j1\",\"schema_version\":\"rsia.management_job.v2\"}')",
            "consumed accounting facts differ",
        ),
        (
            "ghost-missing-watermark",
            "DELETE FROM revoke_watermark WHERE namespace='ghost';\
             INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ghost','run','r1','host','{\"id\":\"r1\"}')",
            "has no revoke watermark",
        ),
        (
            "unlisted-ghost2",
            "INSERT INTO revoke_watermark(namespace,seq,digest) VALUES('ghost2',0,\
             '0000000000000000000000000000000000000000000000000000000000000000')",
            "trusted anchor advanced since restore (new namespace(s): ghost2)",
        ),
    ];
    for (name, mutation, needle) in anchor_cases {
        let anchor = fixture.independent_anchor(name);
        add_level_zero_row(&anchor, "ghost");
        sql(&anchor, mutation);
        expect_quarantine(&StartupGate::new(&data, Some(&anchor)), &restored, needle).await;
    }

    // 2. Anchor missing the namespace claimed in `receipt.new_namespaces`.
    expect_quarantine(
        &StartupGate::new(&data, Some(&fixture.live)),
        &restored,
        "restore receipt new_namespaces does not match the trusted anchor (extra: ghost)",
    )
    .await;

    // 3. Malformed `new_namespaces` shapes in v3 receipt.
    let with_receipt = |edit: &dyn Fn(&mut Value)| {
        let mut changed = original_value.clone();
        edit(&mut changed);
        serde_json::to_vec(&changed).unwrap()
    };
    let receipt_cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "missing new_namespaces key",
            with_receipt(&|v| {
                v.as_object_mut().unwrap().remove("new_namespaces");
            }),
            "does not match the v3 schema",
        ),
        (
            "unsorted new_namespaces",
            with_receipt(&|v| {
                v["new_namespaces"] = json!(["zeta", "alpha"]);
            }),
            "unique and sorted in byte order",
        ),
        (
            "duplicate new_namespaces",
            with_receipt(&|v| {
                v["new_namespaces"] = json!(["ghost", "ghost"]);
            }),
            "unique and sorted in byte order",
        ),
        (
            "empty namespace in new_namespaces",
            with_receipt(&|v| {
                v["new_namespaces"] = json!([""]);
            }),
            "empty namespace",
        ),
        (
            "overlap with watermarks",
            with_receipt(&|v| {
                v["new_namespaces"] = json!(["n"]);
            }),
            "both watermarks and new_namespaces",
        ),
    ];
    for (label, bytes, needle) in receipt_cases {
        std::fs::write(&receipt_path, &bytes).unwrap();
        let reason = expect_quarantine(
            &StartupGate::new(&data, Some(&base_anchor)),
            &restored,
            needle,
        )
        .await;
        assert!(reason.contains(needle), "{label}: {reason}");
    }
    std::fs::write(&receipt_path, &original_receipt).unwrap();
}

/// plan2:LC-07: v2 restore receipts remain strictly parsed (rejecting
/// `new_namespaces`) and enforce the v2 rule (rejecting any new namespace on
/// the anchor, even at level 0).
#[tokio::test]
async fn v2_restore_receipt_remains_strictly_parsed_and_enforces_v2_rules() {
    let fixture = Fixture::new().await;
    let receipt_path = fixture.restored.join(RESTORE_RECEIPT_FILE);
    let original_bytes = std::fs::read(&receipt_path).unwrap();
    let mut v2_value: Value = serde_json::from_slice(&original_bytes).unwrap();
    v2_value["schema_version"] = json!(RESTORE_RECEIPT_V2_SCHEMA);

    // 1. v2 receipt with `new_namespaces` field still present is rejected.
    std::fs::write(&receipt_path, serde_json::to_vec(&v2_value).unwrap()).unwrap();
    expect_quarantine(
        &fixture.with_anchor(&fixture.live),
        &fixture.restored,
        "does not match the v2 schema",
    )
    .await;

    // 2. Valid v2 receipt (without `new_namespaces`) rejects a new level-0 anchor namespace.
    v2_value.as_object_mut().unwrap().remove("new_namespaces");
    std::fs::write(&receipt_path, serde_json::to_vec(&v2_value).unwrap()).unwrap();
    let anchor_with_ghost = fixture.independent_anchor("v2-ghost");
    add_level_zero_row(&anchor_with_ghost, "ghost");
    expect_quarantine(
        &fixture.with_anchor(&anchor_with_ghost),
        &fixture.restored,
        "trusted anchor advanced since restore (new namespace(s): ghost)",
    )
    .await;

    // 2b. Valid v2 receipt also rejects a new anchor namespace that has objects
    //     but NO revoke_watermark row (`actual_new` path in compare_facts).
    let anchor_with_unwatermarked = fixture.independent_anchor("v2-ghost-unwatermarked");
    sql(
        &anchor_with_unwatermarked,
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('ghost-no-wm','run','r1','host','{\"id\":\"r1\"}')",
    );
    expect_quarantine(
        &fixture.with_anchor(&anchor_with_unwatermarked),
        &fixture.restored,
        "trusted anchor advanced since restore (new namespace(s): ghost-no-wm)",
    )
    .await;

    // 3. Valid v2 receipt with matching anchor is admitted cleanly once its
    //    scrub receipt is bound to the rewritten v2 receipt bytes.
    evo_engine::startup_gate::write_restore_scrub_receipt(&fixture.data).unwrap();
    let decision = fixture.with_anchor(&fixture.live).evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
    decision.admit().unwrap();
}

/// plan2:D-119 / plan2:LC-07: if a restored data directory holds a namespace
/// without a watermark row and the trusted anchor later recorded a revocation
/// (non-level-0 watermark) for that namespace, `StartupGate` must quarantine.
#[tokio::test]
async fn v3_unwatermarked_backup_namespace_revoked_later_is_quarantined() {
    let fixture = Fixture::new().await;
    // Place an ordinary (unprotected) run in an unwatermarked namespace in both
    // the restored DB and the anchor so `actual_new` is empty and protected
    // facts remain identical.
    let insert_unwatermarked = "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('legacy-no-wm','run','r1','host','{\"id\":\"r1\"}')";
    sql(&fixture.data, insert_unwatermarked);

    for (label, wm_sql) in [
        (
            "revoked-seq-1",
            "INSERT INTO revoke_watermark(namespace,seq,digest) VALUES('legacy-no-wm',1,'1111111111111111111111111111111111111111111111111111111111111111')",
        ),
        (
            "seq-0-nonzero-digest",
            "INSERT INTO revoke_watermark(namespace,seq,digest) VALUES('legacy-no-wm',0,'2222222222222222222222222222222222222222222222222222222222222222')",
        ),
    ] {
        let anchor = fixture.independent_anchor(label);
        sql(&anchor, insert_unwatermarked);
        sql(&anchor, wm_sql);
        expect_quarantine(
            &fixture.with_anchor(&anchor),
            &fixture.restored,
            "namespace without a watermark in the backup was revoked later (namespace legacy-no-wm)",
        )
        .await;
    }
}

/// plan2:A1-03 / plan2:AM-47: StartupGate compares immutable columns of
/// `view_candidate_index` and `view_report_index` (ignoring mutable `state`)
/// and all columns of the three routing/service tables.
#[tokio::test]
async fn v3_projection_immutable_and_routing_tables_gate_enforcement() {
    let fixture = Fixture::new().await;
    let d1 = "1".repeat(64);
    let d2 = "2".repeat(64);
    let d3 = "3".repeat(64);
    let d4 = "4".repeat(64);
    let seed = format!(
        "INSERT INTO view_candidate_index(namespace,seq,candidate_id,parent_digest,bundle_digest,edit_manifest_digest,report_id,report_digest,profile_id,proposer_actor,state,created_at_ms) \
         VALUES('n',1,'cand-1','{d1}','{d2}','{d3}',NULL,NULL,'prof-1','agent','pending',1000);
         INSERT INTO view_report_index(namespace,seq,report_id,report_digest,record_kind,report_kind,verdict,grader_isolation,applicable_config_json,model_unverified,state,created_at_ms) \
         VALUES('n',1,'rep-1','{d4}','formal_evaluation_v2','formal','improved',NULL,'{{}}',0,'active',2000);
         INSERT INTO model_routing_policies(namespace,policy_digest,policy_json,created_by,created_at_ms) \
         VALUES('n','{d1}','{{\"version\":1}}','admin',3000);
         INSERT INTO model_routing_bindings(namespace,binding_seq,policy_digest,bound_by,bound_at_ms,request_key,request_sha256) \
         VALUES('n',1,'{d1}','admin',3001,'rk-1','{d2}');
         INSERT INTO model_service_registrations(namespace,service_id,revision,state,registration_json,registration_digest,registered_by,registered_at_ms,request_key,request_sha256) \
         VALUES('n','svc-1',1,'active','{{\"id\":\"svc-1\"}}','{d3}','admin',3002,'rk-2','{d4}');"
    );
    sql(&fixture.data, &seed);
    sql(&fixture.live, &seed);

    // Changing only mutable `state` on the anchor still admits before scrub.
    let anchor_state_only = fixture.independent_anchor("proj-state-only");
    sql(
        &anchor_state_only,
        "UPDATE view_candidate_index SET state='revoked' WHERE candidate_id='cand-1';
         UPDATE view_report_index SET state='revoked' WHERE report_id='rep-1';",
    );
    let decision = fixture
        .with_anchor(&anchor_state_only)
        .evaluate()
        .await
        .unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);

    // Changing any immutable projection column quarantines.
    let d5 = "5".repeat(64);
    for (label, stmt) in [
        (
            "cand-bundle",
            format!(
                "UPDATE view_candidate_index SET bundle_digest='{d5}' WHERE candidate_id='cand-1';"
            ),
        ),
        (
            "rep-digest",
            format!("UPDATE view_report_index SET report_digest='{d5}' WHERE report_id='rep-1';"),
        ),
    ] {
        let anchor = fixture.independent_anchor(label);
        sql(&anchor, &stmt);
        expect_quarantine(
            &fixture.with_anchor(&anchor),
            &fixture.restored,
            "projection index tables differ",
        )
        .await;
    }

    // Changing any of the three routing/service tables quarantines.
    for (label, stmt) in [
        (
            "routing-policy",
            format!(
                "INSERT INTO model_routing_policies(namespace,policy_digest,policy_json,created_by,created_at_ms) VALUES('n','{d5}','{{\"version\":2}}','admin',3100);"
            ),
        ),
        (
            "routing-binding",
            format!(
                "INSERT INTO model_routing_bindings(namespace,binding_seq,policy_digest,bound_by,bound_at_ms,request_key,request_sha256) VALUES('n',2,'{d1}','admin',3101,'rk-2','{d5}');"
            ),
        ),
        (
            "service-reg",
            format!(
                "INSERT INTO model_service_registrations(namespace,service_id,revision,state,registration_json,registration_digest,registered_by,registered_at_ms,request_key,request_sha256) VALUES('n','svc-2',1,'active','{{\"id\":\"svc-2\"}}','{d5}','admin',3102,'rk-3','{d5}');"
            ),
        ),
    ] {
        let anchor = fixture.independent_anchor(label);
        sql(&anchor, &stmt);
        expect_quarantine(
            &fixture.with_anchor(&anchor),
            &fixture.restored,
            "model routing tables differ",
        )
        .await;
    }
}

/// plan2:A1-03 / plan2:AM-47: StartupGate exempts only anchor-only monotonic
/// `source.revoke` `rsia.management_job.v2` objects bound 1-to-1 to tombstones
/// replayed in this restore, and quarantines every non-bound, duplicate,
/// mismatched, failed, or other management job difference.
#[tokio::test]
async fn v3_source_revoke_exemption_one_to_one_allow_and_refuse() {
    let fixture = Fixture::new().await;
    let facts = read_control_plane_facts(&fixture.live).await.unwrap();
    let tomb = &facts.tombstones[&("n".to_owned(), "run-2".to_owned())];
    let seq = tomb["watermark_seq"].as_u64().unwrap();
    let digest = tomb["watermark_digest"].as_str().unwrap();
    let cleanup_job_id = revoke_cleanup_job_id("n", "run", "run-2", seq, digest).unwrap();

    let make_revoke_job =
        |job_id: &str, state: &str, source_kind: &str, source_id: &str, wseq: u64, cjob: &str| {
            json!({
                "id": job_id,
                "schema_version": "rsia.management_job.v2",
                "operation": "source.revoke",
                "request_key": format!("rk-{job_id}"),
                "payload_digest": "a".repeat(64),
                "owner_actor": "admin",
                "owner_role": "admin",
                "state": state,
                "step": "source_revoked",
                "private_input_ref": format!("priv-{job_id}"),
                "result": {
                    "result": "source_revoked",
                    "source_kind": source_kind,
                    "source_id": source_id,
                    "cleanup_job_id": cjob,
                    "watermark_seq": wseq,
                    "cleanup_state": "complete",
                },
                "error_code": null,
                "cancel_requested": false,
                "lease_token": null,
                "lease_until": 0,
                "generation": 1,
                "diagnostics": [],
                "created_at": 10,
            })
        };
    let insert_job = |db: &Path, job_id: &str, body: &Value| {
        let escaped = body.to_string().replace('\'', "''");
        sql(
            db,
            &format!(
                "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','job','{job_id}','admin','{escaped}');"
            ),
        );
    };

    // 1. Exact 1-to-1 anchor-only source.revoke job bound to replayed `run-2` ADMITS.
    let anchor_ok = fixture.independent_anchor("revoke-job-ok");
    let valid_job = make_revoke_job(
        "job-rev-1",
        "succeeded",
        "run",
        "run-2",
        seq,
        &cleanup_job_id,
    );
    insert_job(&anchor_ok, "job-rev-1", &valid_job);
    let decision = fixture.with_anchor(&anchor_ok).evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);

    // 2. Duplicate second source.revoke job for the SAME replayed tombstone QUARANTINES,
    //    even when `replayed_revoke_events` is 2 (proving 1-to-1 per-tombstone uniqueness,
    //    not just the total event-count cap).
    let anchor_dup = fixture.independent_anchor("revoke-job-dup");
    insert_job(&anchor_dup, "job-rev-1", &valid_job);
    let dup_job = make_revoke_job(
        "job-rev-2",
        "succeeded",
        "run",
        "run-2",
        seq,
        &cleanup_job_id,
    );
    insert_job(&anchor_dup, "job-rev-2", &dup_job);
    expect_quarantine(
        &fixture.with_anchor(&anchor_dup),
        &fixture.restored,
        "consumed accounting facts differ",
    )
    .await;
    let orig_receipt = fixture.receipt_bytes();
    let mut receipt_two: Value = serde_json::from_slice(&orig_receipt).unwrap();
    receipt_two["replayed_revoke_events"] = json!(2);
    std::fs::write(
        fixture.receipt_path(),
        serde_json::to_vec(&receipt_two).unwrap(),
    )
    .unwrap();
    expect_quarantine(
        &fixture.with_anchor(&anchor_dup),
        &fixture.restored,
        "consumed accounting facts differ",
    )
    .await;
    std::fs::write(fixture.receipt_path(), &orig_receipt).unwrap();

    // 3. Mismatched cleanup_job_id, wrong watermark_seq, failed state, wrong source_kind,
    //    or non-source.revoke job ALL QUARANTINE.
    for (label, bad_job) in [
        (
            "bad-cleanup-id",
            make_revoke_job("job-bad-1", "succeeded", "run", "run-2", seq, "revoke-0000"),
        ),
        (
            "bad-seq",
            make_revoke_job(
                "job-bad-2",
                "succeeded",
                "run",
                "run-2",
                seq + 1,
                &cleanup_job_id,
            ),
        ),
        (
            "failed-state",
            make_revoke_job("job-bad-3", "failed", "run", "run-2", seq, &cleanup_job_id),
        ),
        (
            "wrong-kind",
            make_revoke_job(
                "job-bad-4",
                "succeeded",
                "artifact",
                "run-2",
                seq,
                &cleanup_job_id,
            ),
        ),
        (
            "other-operation",
            json!({
                "id": "job-bad-6",
                "schema_version": "rsia.management_job.v2",
                "operation": "cleanup.continue",
                "request_key": "rk-other",
                "payload_digest": "a".repeat(64),
                "owner_actor": "admin",
                "owner_role": "admin",
                "state": "succeeded",
                "step": "cleanup_continued",
                "private_input_ref": "priv-other",
                "result": null,
                "error_code": null,
                "cancel_requested": false,
                "lease_token": null,
                "lease_until": 0,
                "generation": 1,
                "diagnostics": [],
                "created_at": 10,
            }),
        ),
    ] {
        let anchor = fixture.independent_anchor(label);
        insert_job(&anchor, bad_job["id"].as_str().unwrap(), &bad_job);
        expect_quarantine(
            &fixture.with_anchor(&anchor),
            &fixture.restored,
            "consumed accounting facts differ",
        )
        .await;
    }

    // 4. Pre-backup tombstone (present in both data & anchor with owner='admin',
    //    not newly replayed) CANNOT exempt an anchor-only source.revoke job.
    let pre_digest = hash(b"pre-backup-tomb");
    let pre_tomb = json!({
        "id": "run-1",
        "schema_version": "rsia.revoke_tombstone.v1",
        "source_kind": "run",
        "reason": "pre-backup",
        "watermark_seq": 1,
        "watermark_digest": pre_digest,
        "created_at": 5,
    });
    let pre_tomb_sql = format!(
        "INSERT INTO objects(namespace,kind,id,owner,body) VALUES('n','tombstone','run-1','admin','{}');",
        pre_tomb.to_string().replace('\'', "''")
    );
    let pre_cjob = revoke_cleanup_job_id("n", "run", "run-1", 1, &pre_digest).unwrap();
    let pre_job = make_revoke_job("job-bad-pre", "succeeded", "run", "run-1", 1, &pre_cjob);
    sql(&fixture.data, &pre_tomb_sql);
    let anchor_pre = fixture.independent_anchor("pre-backup-tomb");
    sql(&anchor_pre, &pre_tomb_sql);
    insert_job(&anchor_pre, "job-bad-pre", &pre_job);
    expect_quarantine(
        &fixture.with_anchor(&anchor_pre),
        &fixture.restored,
        "consumed accounting facts differ",
    )
    .await;
}

/// plan2:D-119 #4: StartupGate exempts at most one `backup.create` job matching
/// all five conditions against `receipt.backup_manifest_sha256` and quarantines
/// every violation (including unverified/Blocked publication and a second job).
#[tokio::test]
async fn v3_backup_create_exemption_d119_allow_and_refuse() {
    let fixture = Fixture::new().await;
    let receipt: Value = serde_json::from_slice(&fixture.receipt_bytes()).unwrap();
    let manifest_sha = receipt["backup_manifest_sha256"]
        .as_str()
        .unwrap()
        .to_owned();

    let backup_side = |id: &str, phase: &str, state: &str| {
        json!({
            "id": id,
            "schema_version": "rsia.management_job.v2",
            "operation": "backup.create",
            "request_key": format!("rk-{id}"),
            "payload_digest": "b".repeat(64),
            "owner_actor": "admin",
            "owner_role": "admin",
            "state": state,
            "step": "claimed",
            "private_input_ref": format!("priv-{id}"),
            "result": null,
            "error_code": null,
            "cancel_requested": false,
            "lease_token": "lease",
            "lease_until": 300,
            "generation": 1,
            "diagnostics": [],
            "created_at": 123,
            "backup": {
                "phase": phase,
                "durability": "unverified",
                "snapshot_generation": 1,
                "snapshot_lease_token": "lease",
            },
        })
    };
    let anchor_side = |id: &str, state: &str, durability: &str, sha: &str, err: Option<&str>| {
        json!({
            "id": id,
            "schema_version": "rsia.management_job.v2",
            "operation": "backup.create",
            "request_key": format!("rk-{id}"),
            "payload_digest": "b".repeat(64),
            "owner_actor": "admin",
            "owner_role": "admin",
            "state": state,
            "step": "backup_published",
            "private_input_ref": format!("priv-{id}"),
            "result": {
                "result": "backup_created",
                "relative_name": "snap",
                "manifest_sha256": sha,
                "durability": durability,
            },
            "error_code": err,
            "cancel_requested": false,
            "lease_token": null,
            "lease_until": 0,
            "generation": 1,
            "diagnostics": [],
            "created_at": 123,
            "backup": {
                "phase": "published",
                "durability": durability,
                "snapshot_generation": 1,
                "snapshot_lease_token": null,
                "manifest_sha256": sha,
            },
        })
    };
    let put_job = |db: &Path, id: &str, body: &Value| {
        let escaped = body.to_string().replace('\'', "''");
        sql(
            db,
            &format!(
                "INSERT OR REPLACE INTO objects(namespace,kind,id,owner,body) VALUES('n','job','{id}','admin','{escaped}');"
            ),
        );
    };

    // 1. All five conditions satisfied -> ADMITS.
    put_job(
        &fixture.data,
        "bk-1",
        &backup_side("bk-1", "preparing", "running"),
    );
    let anchor_ok = fixture.independent_anchor("bk-ok");
    put_job(
        &anchor_ok,
        "bk-1",
        &anchor_side("bk-1", "succeeded", "verified", &manifest_sha, None),
    );
    let decision = fixture.with_anchor(&anchor_ok).evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);

    // 2. Unverified/Blocked publication, wrong manifest_sha256, and every identity mismatch QUARANTINE.
    let wrong_sha = "c".repeat(64);
    let mut bad_cases: Vec<(&str, Value)> = vec![
        (
            "blocked-unverified",
            anchor_side(
                "bk-1",
                "blocked",
                "unverified",
                &manifest_sha,
                Some("backup_publication_unverified"),
            ),
        ),
        (
            "succeeded-unverified",
            anchor_side("bk-1", "succeeded", "unverified", &manifest_sha, None),
        ),
        ("succeeded-unverified-no-backup", {
            let mut job = anchor_side("bk-1", "succeeded", "unverified", &manifest_sha, None);
            job["backup"] = Value::Null;
            job
        }),
        (
            "wrong-manifest-sha",
            anchor_side("bk-1", "succeeded", "verified", &wrong_sha, None),
        ),
        ("wrong-result-sha-no-backup", {
            let mut job = anchor_side("bk-1", "succeeded", "verified", &wrong_sha, None);
            job["backup"] = Value::Null;
            job
        }),
    ];
    for (field, new_val) in [
        ("request_key", json!("rk-other")),
        ("payload_digest", json!("d".repeat(64))),
        ("owner_actor", json!("other-admin")),
        ("owner_role", json!("host")),
        ("private_input_ref", json!("priv-other")),
        ("created_at", json!(999)),
    ] {
        let mut tampered = anchor_side("bk-1", "succeeded", "verified", &manifest_sha, None);
        tampered[field] = new_val;
        bad_cases.push((field, tampered));
    }
    for (label, anchor_job) in bad_cases {
        let anchor = fixture.independent_anchor(&format!("bk-bad-{label}"));
        put_job(&anchor, "bk-1", &anchor_job);
        expect_quarantine(
            &fixture.with_anchor(&anchor),
            &fixture.restored,
            "consumed accounting facts differ",
        )
        .await;
    }

    // 3. Second distinct backup.create job exceeding cardinality 1 QUARANTINES.
    let anchor_two = fixture.independent_anchor("bk-two");
    put_job(
        &fixture.data,
        "bk-2",
        &backup_side("bk-2", "preparing", "running"),
    );
    put_job(
        &anchor_two,
        "bk-1",
        &anchor_side("bk-1", "succeeded", "verified", &manifest_sha, None),
    );
    put_job(
        &anchor_two,
        "bk-2",
        &anchor_side("bk-2", "succeeded", "verified", &manifest_sha, None),
    );
    expect_quarantine(
        &fixture.with_anchor(&anchor_two),
        &fixture.restored,
        "consumed accounting facts differ",
    )
    .await;

    // 4. Backup side with phase != "preparing" QUARANTINES.
    sql(&fixture.data, "DELETE FROM objects WHERE id='bk-2';");
    put_job(
        &fixture.data,
        "bk-1",
        &backup_side("bk-1", "prepared", "running"),
    );
    expect_quarantine(
        &fixture.with_anchor(&anchor_ok),
        &fixture.restored,
        "consumed accounting facts differ",
    )
    .await;
}

/// plan2:A1-03: v3 restore receipt accepts `upgraded_from: "rsia.backup.v2"` and
/// rejects any other value.
#[tokio::test]
async fn v3_restore_receipt_upgraded_from_validation() {
    let fixture = Fixture::new().await;
    let receipt_path = fixture.receipt_path();
    let mut receipt: Value = serde_json::from_slice(&fixture.receipt_bytes()).unwrap();

    for bad in ["rsia.backup.v1", "rsia.backup.v3", ""] {
        receipt["upgraded_from"] = json!(bad);
        std::fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
        expect_quarantine(&fixture.anchored(), &fixture.restored, "upgraded_from").await;
    }

    receipt["upgraded_from"] = json!(BACKUP_SCHEMA_V2);
    std::fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    evo_engine::startup_gate::write_restore_scrub_receipt(&fixture.data).unwrap();
    let decision = fixture.anchored().evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
}

#[cfg(unix)]
fn run_formal_authority_window(database: &Path) -> std::process::Output {
    use evo_core::contract::{
        HostCapabilities, SYSTEM_SNAPSHOT_SCHEMA_V3, SystemSnapshotV3, TOOL_SOURCE_SCHEMA,
        ToolSourceV1,
    };
    use evo_engine::formal_authority::{
        HOST_SCHEMA_V3, LoadedRegisteredFormalHost, PRINCIPALS_SCHEMA, RegisteredFormalHostV3,
        RegisteredPrincipal, RegisteredPrincipalSet, ServingPrincipal,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::{Duration, Instant};

    const SERVING_KEY: &str = "RSIA_STARTUP_GATE_SERVING_KEY";
    const SERVING_SECRET: &str = "startup-gate-serving-secret-32b!!";

    let ws_guard = private_tempdir();
    let ws = std::fs::canonicalize(ws_guard.path()).unwrap();
    let sock_guard = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o750))
        .tempdir()
        .unwrap();
    std::fs::set_permissions(sock_guard.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
    let sock_dir = std::fs::canonicalize(sock_guard.path()).unwrap();
    let socket = sock_dir.join("g.sock");

    let uid = std::fs::metadata(&ws).unwrap().uid();
    let bin_digest = hash(&std::fs::read(env!("CARGO_BIN_EXE_formal_local_host")).unwrap());
    let mut other_uids = (26_101_u32..).filter(|u| *u != uid);
    let (host_uid, grader_uid, admin_uid) = (
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
        other_uids.next().unwrap(),
    );
    let mut principals = RegisteredPrincipalSet {
        id: String::new(),
        schema_version: PRINCIPALS_SCHEMA.into(),
        namespace: "n".into(),
        host_registration_id: String::new(),
        version: 1,
        host: RegisteredPrincipal {
            uid: host_uid,
            actor: "gate-host".into(),
            principal: hash(b"gate-host-provider-secret"),
            credential_digest: hash(b"gate-host-socket-secret-32-bytes!"),
        },
        grader: RegisteredPrincipal {
            uid: grader_uid,
            actor: "gate-grader".into(),
            principal: hash(b"gate-grader-principal"),
            credential_digest: hash(b"gate-grader-socket-secret-32byte!"),
        },
        administrator: RegisteredPrincipal {
            uid: admin_uid,
            actor: "gate-admin".into(),
            principal: hash(b"gate-admin-principal"),
            credential_digest: hash(b"gate-admin-socket-secret-32bytes!"),
        },
        worker: RegisteredPrincipal {
            uid,
            actor: "gate-worker".into(),
            principal: hash(b"gate-worker-principal"),
            credential_digest: hash(b"gate-worker-socket-secret-32byte!"),
        },
    };
    let cred_binding = principals.credential_binding_digest_v2().unwrap();
    let mut v3 = RegisteredFormalHostV3 {
        id: String::new(),
        schema_version: HOST_SCHEMA_V3.into(),
        namespace: "n".into(),
        host_id: "formal-local-host".into(),
        host_version: "3.0.0".into(),
        code_digest: hash(b"gate-host-bin"),
        grader_code_digest: hash(b"gate-grader-bin"),
        host_uid,
        grader_uid,
        administrator_uid: admin_uid,
        host_workspace: "/tmp/gate-distinct-host-ws".into(),
        grader_workspace: "/tmp/gate-distinct-grader-ws".into(),
        grader_credential_environment_key: "RSIA_GATE_UNUSED_GRADER_KEY".into(),
        host_principal: principals.host.principal.clone(),
        grader_principal: principals.grader.principal.clone(),
        administrator_principal: principals.administrator.principal.clone(),
        worker_principal: principals.worker.principal.clone(),
        credential_binding_digest: cred_binding,
        isolated_workspace_digest: hash(b"gate-host-ws"),
        grader_workspace_digest: hash(b"gate-grader-ws"),
        snapshot: SystemSnapshotV3 {
            schema_version: SYSTEM_SNAPSHOT_SCHEMA_V3.into(),
            profile_id: "gate-profile".into(),
            host_id: "formal-local-host".into(),
            host_version: "3.0.0".into(),
            model_id: "gate-model".into(),
            tools: vec![],
            mandatory_context_digest: hash(b"gate-mandatory"),
            tool_source: ToolSourceV1 {
                schema_version: TOOL_SOURCE_SCHEMA.into(),
                domain: "registered_chat_wire_v1_adapter".into(),
                producer_id: "evo-engine.RegisteredExternalTransport".into(),
                producer_version: "rsia.chat_wire_v1.native_tool_contract.v1".into(),
                definitions: vec![],
            },
        },
        capabilities: HostCapabilities {
            available: Default::default(),
            granted: Default::default(),
        },
        host_surface_digest: hash(b"gate-surface"),
        adapter_digest: hash(b"gate-adapter"),
        authorized_by: "gate-admin".into(),
        serving_principal: ServingPrincipal {
            uid,
            actor: "gate-serving".into(),
            code_digest: bin_digest,
            workspace: ws.to_string_lossy().into_owned(),
            principal: hash(SERVING_SECRET.as_bytes()),
            credential_environment_key: SERVING_KEY.into(),
        },
    };
    v3.id = v3.recompute_id().unwrap();
    principals.host_registration_id = v3.id.clone();
    principals.id = format!("formal-principals-{}", v3.id);
    principals.validate_serving_host(&v3).unwrap();
    let loaded = LoadedRegisteredFormalHost::from(v3);

    let payload = serde_json::to_vec(&json!({
        "operation": "authority",
        "database": database.to_str().unwrap(),
        "host": loaded,
        "principals": principals,
        "socket": socket.to_str().unwrap(),
        "connections": 1,
    }))
    .unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let done_c = done.clone();
    let sock_c = socket.clone();
    let connector = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done_c.load(Ordering::SeqCst) && Instant::now() < deadline {
            if let Ok(stream) = UnixStream::connect(&sock_c) {
                drop(stream);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_formal_local_host"))
        .current_dir(&ws)
        .env_clear()
        .env(SERVING_KEY, SERVING_SECRET)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&payload).unwrap();
    let out = child.wait_with_output().unwrap();
    done.store(true, Ordering::SeqCst);
    connector.join().unwrap();
    out
}

#[cfg(unix)]
#[tokio::test]
async fn formal_local_host_refuses_pending_scrub_database_with_zero_writes() {
    let fixture = Fixture::new().await;
    let restored = fixture.root.join("restored-for-formal-host");
    let (ok, output) = run_restore(
        &fixture.root.join("backups/backup"),
        &restored,
        &fixture.root.join("delta.json"),
        &fixture.live,
    );
    assert!(ok, "{output}");
    // Delete restore.json so only the in-DB pending-scrub marker (`PRAGMA user_version = 1`) remains.
    std::fs::remove_file(restored.join(RESTORE_RECEIPT_FILE)).unwrap();
    let db = restored.join("rsia.sqlite3");
    let before = snapshot(&restored);

    let out = run_formal_authority_window(&db);
    assert!(
        !out.status.success(),
        "formal_local_host must exit non-zero on pending-scrub DB: out={} err={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stderr).unwrap(),
        json!({"status": "refused", "reason": "conflict"})
    );
    assert_eq!(
        snapshot(&restored),
        before,
        "formal_local_host refusal must leave restored dir byte-identical with zero writes"
    );
    assert!(!restored.join(".rsia.lock").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn formal_local_host_refuses_restored_directory_missing_scrub_receipt_with_zero_writes() {
    let fixture = Fixture::new().await;
    // Fixture::new() produces a scrubbed restored directory (`PRAGMA user_version = 0`)
    // containing `restore.json` and `restore.scrub.json` without `restore.admitted.json`.
    // Remove `restore.scrub.json` so the restored directory has no scrub receipt.
    std::fs::remove_file(
        fixture
            .restored
            .join(evo_engine::startup_gate::RESTORE_SCRUB_FILE),
    )
    .unwrap();
    let before = snapshot(&fixture.restored);

    let refused = run_formal_authority_window(&fixture.data);
    assert!(
        !refused.status.success(),
        "formal_local_host must exit non-zero when restore.scrub.json is missing: out={} err={}",
        String::from_utf8_lossy(&refused.stdout),
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(refused.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.stderr).unwrap(),
        json!({"status": "refused", "reason": "conflict"})
    );
    assert_eq!(
        snapshot(&fixture.restored),
        before,
        "formal_local_host refusal without scrub receipt must leave restored dir untouched"
    );
    assert!(!fixture.restored.join(".rsia.lock").exists());

    // Anchored startup gate also refuses explicitly for missing scrub receipt with zero writes.
    expect_quarantine(
        &fixture.with_anchor(&fixture.live),
        &fixture.restored,
        "restored data directory has not been scrubbed; run rsia restore-scrub",
    )
    .await;
    assert_eq!(snapshot(&fixture.restored), before);

    // Once the scrub receipt is present and first-start admission completes, formal_local_host
    // authority passes mount_gate, Store::open, and projections_complete and serves its window.
    evo_engine::startup_gate::write_restore_scrub_receipt(&fixture.data).unwrap();
    let decision = fixture.with_anchor(&fixture.live).evaluate().await.unwrap();
    assert_eq!(decision.posture(), RecoveryPosture::RestoredVerified);
    decision.admit().unwrap();

    let admitted = run_formal_authority_window(&fixture.data);
    assert!(
        admitted.status.success(),
        "admitted formal_local_host authority must succeed: out={} err={}",
        String::from_utf8_lossy(&admitted.stdout),
        String::from_utf8_lossy(&admitted.stderr)
    );
    assert!(admitted.stderr.is_empty());
    let summary: Value = serde_json::from_slice(&admitted.stdout).unwrap();
    assert_eq!(
        summary["schema_version"],
        "rsia.finite_principal_authority_run.v1"
    );
}
