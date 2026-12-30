use evo_core::{Context, Role, hash};
use evo_storage::Store;
use evo_storage::upgrade_scan::UpgradeScanOptions;
use evo_storage::upgrade_snapshot::{
    UPGRADE_SNAPSHOT_AUDIT_OPERATION, UpgradeSnapshotRequest, open_upgrade_database,
    run_upgrade_snapshot_with_hook,
};
use serde_json::{Value, json};
use sqlx::{ConnectOptions, Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

const FIXED_NOW_MS: i64 = 1_760_000_000_000;
const FIXED_TS_S: i64 = 1_759_000_000;

struct Phase1Fixture {
    _dir: TempDir,
    root: PathBuf,
}

impl Phase1Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod dir");
        }
        let root = dir.path().canonicalize().expect("canonicalize tempdir");
        let db_path = root.join("rsia.sqlite3");
        let mut conn = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .connect()
            .await
            .expect("create db");
        sqlx::query("PRAGMA journal_mode = WAL;")
            .execute(&mut conn)
            .await
            .expect("wal");
        sqlx::query("PRAGMA foreign_keys = ON;")
            .execute(&mut conn)
            .await
            .expect("fk");

        let migrator = sqlx::migrate!("./migrations");
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS _sqlx_migrations (
                version BIGINT PRIMARY KEY,
                description TEXT NOT NULL,
                installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN NOT NULL,
                checksum BLOB NOT NULL,
                execution_time BIGINT NOT NULL
            );",
        )
        .execute(&mut conn)
        .await
        .expect("create _sqlx_migrations");

        for migration in migrator.iter().filter(|m| m.version <= 8) {
            sqlx::raw_sql(sqlx::AssertSqlSafe(migration.sql.as_ref().to_owned()))
                .execute(&mut conn)
                .await
                .unwrap_or_else(|e| panic!("apply migration {}: {e}", migration.version));
            sqlx::query(
                "INSERT INTO _sqlx_migrations(version, description, success, checksum, execution_time)
                 VALUES(?, ?, 1, ?, 1)",
            )
            .bind(migration.version)
            .bind(migration.description.as_ref())
            .bind(migration.checksum.as_ref())
            .execute(&mut conn)
            .await
            .expect("record migration");
        }

        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE);")
            .execute(&mut conn)
            .await
            .expect("checkpoint");
        conn.close().await.expect("close");
        let _ = fs::remove_file(root.join("rsia.sqlite3-wal"));
        let _ = fs::remove_file(root.join("rsia.sqlite3-shm"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).expect("chmod db");
        }
        Self { _dir: dir, root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn db_path(&self) -> PathBuf {
        self.root.join("rsia.sqlite3")
    }

    async fn open_rw(&self) -> SqliteConnection {
        let mut conn = SqliteConnectOptions::new()
            .filename(self.db_path())
            .create_if_missing(false)
            .connect()
            .await
            .expect("open rw");
        sqlx::query("PRAGMA foreign_keys = ON;")
            .execute(&mut conn)
            .await
            .expect("fk");
        conn
    }

    async fn close_clean(&self, mut conn: SqliteConnection) {
        sqlx::query("PRAGMA wal_checkpoint(TRUNCATE);")
            .execute(&mut conn)
            .await
            .expect("checkpoint");
        conn.close().await.expect("close");
        let _ = fs::remove_file(self.root.join("rsia.sqlite3-wal"));
        let _ = fs::remove_file(self.root.join("rsia.sqlite3-shm"));
    }

    async fn insert_object(
        &self,
        conn: &mut SqliteConnection,
        ns: &str,
        kind: &str,
        id: &str,
        body: &Value,
    ) {
        let text = serde_json::to_string(body).expect("json");
        sqlx::query(
            "INSERT INTO objects(namespace, kind, id, owner, body) VALUES(?, ?, ?, 'admin', ?)",
        )
        .bind(ns)
        .bind(kind)
        .bind(id)
        .bind(text)
        .execute(&mut *conn)
        .await
        .expect("insert object");
    }

    async fn insert_watermark(
        &self,
        conn: &mut SqliteConnection,
        ns: &str,
        seq: i64,
        digest: &str,
    ) {
        sqlx::query("INSERT INTO revoke_watermark(namespace, seq, digest) VALUES(?, ?, ?)")
            .bind(ns)
            .bind(seq)
            .bind(digest)
            .execute(&mut *conn)
            .await
            .expect("insert watermark");
    }

    async fn append_valid_audit(
        &self,
        conn: &mut SqliteConnection,
        ns: &str,
        prev: &str,
        op: &str,
        entity: &str,
    ) -> String {
        let payload = json!({
            "actor": "service-admin",
            "role": "admin",
            "operation": op,
            "entity": entity,
            "timestamp": FIXED_TS_S,
        })
        .to_string();
        let digest = hash(format!("{prev}\n{payload}").as_bytes());
        sqlx::query(
            "INSERT INTO audit(namespace, payload, previous_hash, digest) VALUES(?, ?, ?, ?)",
        )
        .bind(ns)
        .bind(payload)
        .bind(prev)
        .bind(&digest)
        .execute(&mut *conn)
        .await
        .expect("insert audit");
        digest
    }

    fn write_blob(&self, part: &str, content: &[u8]) -> (String, String) {
        let digest = hash(content);
        let blobs_root = self.root.join("blobs");
        let part_dir = blobs_root.join(part);
        fs::create_dir_all(&part_dir).expect("mkdir blobs");
        let path = part_dir.join(&digest);
        fs::write(&path, content).expect("write blob");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&blobs_root, fs::Permissions::from_mode(0o700)).expect("chmod");
            fs::set_permissions(&part_dir, fs::Permissions::from_mode(0o700)).expect("chmod");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        (format!("blobs/{part}/{digest}"), digest)
    }
}

fn list_relative_files(root: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir") {
            let entry = entry.expect("entry");
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.insert(
                    p.strip_prefix(root)
                        .expect("strip")
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    out
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("repo")
        .to_path_buf()
}

#[tokio::test]
async fn normal_snapshot_backfills_level0_writes_non_wal_v2_manifest_restores_twice_and_passes_audit_witness()
 {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_object(
        &mut conn,
        "ns_missing",
        "artifact",
        "obj-1",
        &json!({"k": 1}),
    )
    .await;
    fix.append_valid_audit(&mut conn, "ns_missing", "", "host.register", "h1")
        .await;
    fix.insert_object(
        &mut conn,
        "ns_existing",
        "artifact",
        "obj-2",
        &json!({"k": 2}),
    )
    .await;
    fix.insert_watermark(&mut conn, "ns_existing", 0, &"0".repeat(64))
        .await;
    fix.close_clean(conn).await;

    let (blob1_rel, blob1_sha) = fix.write_blob("ns_missing", b"hello-blob-1");
    let (blob2_rel, blob2_sha) = fix.write_blob("ns_existing", b"hello-blob-2");

    let mut handle = open_upgrade_database(&fix.db_path()).await.expect("open");
    let req = UpgradeSnapshotRequest {
        name: "pre-upgrade-01".into(),
        check_only: false,
        accept_listed: None,
        scan_options: UpgradeScanOptions {
            now_ms: Some(FIXED_NOW_MS),
            current_tool_sources: Vec::new(),
        },
    };
    let outcome = run_upgrade_snapshot_with_hook(&mut handle, &req, None)
        .await
        .expect("snapshot run");
    handle.close().await.expect("close handle");

    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert_eq!(outcome.backfilled_namespaces, vec!["ns_missing"]);
    let snap_dir = PathBuf::from(outcome.snapshot_dir.as_ref().expect("snapshot_dir"));
    let delta_path = PathBuf::from(outcome.revoke_delta_path.as_ref().expect("delta"));
    let manifest_sha = outcome.manifest_sha256.as_ref().expect("manifest_sha256");

    // Verify 7 exact manifest keys, rsia.backup.v2, complete blobs, watermarks
    let manifest_raw = fs::read(snap_dir.join("backup-manifest.json")).expect("read manifest");
    assert_eq!(hash(&manifest_raw), *manifest_sha);
    let manifest: Value = serde_json::from_slice(&manifest_raw).expect("parse manifest");
    let keys: BTreeSet<&str> = manifest
        .as_object()
        .expect("obj")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "schema_version",
            "complete",
            "database",
            "blobs",
            "migrations",
            "watermarks",
            "created_at",
        ])
    );
    assert_eq!(manifest["schema_version"], "rsia.backup.v2");
    assert_eq!(manifest["complete"], true);
    assert_eq!(manifest["migrations"].as_array().unwrap().len(), 7);
    assert_eq!(manifest["watermarks"].as_array().unwrap().len(), 2);

    let blobs: BTreeSet<(String, String)> = manifest["blobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            (
                b["path"].as_str().unwrap().to_owned(),
                b["sha256"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        blobs,
        BTreeSet::from([
            (blob1_rel.clone(), blob1_sha),
            (blob2_rel.clone(), blob2_sha)
        ])
    );

    // Snapshot DB must NOT be in WAL mode: SQLite header bytes 18 & 19 == 1
    let db_header = fs::read(snap_dir.join("rsia.sqlite3")).expect("read snap db");
    assert!(db_header.len() >= 100);
    assert_eq!(
        db_header[18], 1,
        "snapshot DB write version must be 1 (non-WAL)"
    );
    assert_eq!(
        db_header[19], 1,
        "snapshot DB read version must be 1 (non-WAL)"
    );

    // Permissions: 0700 dir, 0600 files
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&snap_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(snap_dir.join("rsia.sqlite3"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(snap_dir.join("backup-manifest.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&delta_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Empty revoke delta bound to manifest_sha256
    let delta: Value =
        serde_json::from_slice(&fs::read(&delta_path).expect("read delta")).expect("parse delta");
    assert_eq!(delta["schema_version"], "rsia.revoke_delta.v1");
    assert_eq!(delta["base_manifest_sha256"], *manifest_sha);
    let ns_entries = delta["namespaces"].as_array().unwrap();
    assert_eq!(ns_entries.len(), 2);
    for entry in ns_entries {
        assert_eq!(entry["events"].as_array().unwrap().len(), 0);
        assert_eq!(entry["latest_seq"], entry["base_seq"]);
        assert_eq!(entry["latest_digest"], entry["base_digest"]);
    }

    // Verify Phase-2 `Store::open` upgrades a copy of the backfilled live DB
    // cleanly AND `has_role_audit_witness` passes without audit mismatch, then
    // use that upgraded live DB as the trusted anchor to run `scripts/restore_backup.py`
    // TWICE on our Phase-1 (7-migration) snapshot with zero extra files created in `snap_dir`.
    let expected_entity = "0".repeat(64);
    let live_copy_dir = tempfile::tempdir().expect("live copy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(live_copy_dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod");
    }
    let live_copy_root = live_copy_dir.path().canonicalize().expect("canonicalize");
    let live_copy_db = live_copy_root.join("rsia.sqlite3");
    fs::copy(fix.db_path(), &live_copy_db).expect("copy live db");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&live_copy_db, fs::Permissions::from_mode(0o600)).expect("chmod db");
    }
    {
        let store = Store::open(&live_copy_db)
            .await
            .expect("open upgraded live copy");
        let mut session = store.session().await.expect("session");
        let ctx = Context::new("ns_missing", "service-admin", Role::Admin).expect("ctx");
        let matched = session
            .has_role_audit_witness(
                &ctx,
                Role::Admin,
                UPGRADE_SNAPSHOT_AUDIT_OPERATION,
                &expected_entity,
            )
            .await
            .expect("has_role_audit_witness on live DB");
        assert!(
            matched,
            "expected level-0 backfill audit witness in live DB"
        );
        let unrelated = session
            .has_role_audit_witness(
                &ctx,
                Role::Admin,
                "formal.unrelated.witness",
                &"a".repeat(64),
            )
            .await
            .expect("unrelated witness check on live DB");
        assert!(!unrelated);
        session.commit().await.expect("commit");
        store.close().await;
    }

    // Run scripts/restore_backup.py TWICE on the snapshot; zero extra files in snapshot dir!
    let files_before = list_relative_files(&snap_dir);
    let restore_script = repo_root().join("scripts/restore_backup.py");
    let restore_parent = tempfile::tempdir().expect("restore parent");
    let restore_root = restore_parent.path().canonicalize().expect("canonicalize");
    let target1 = restore_root.join("r1");
    let target2 = restore_root.join("r2");
    for target in [&target1, &target2] {
        let out = Command::new("python3")
            .arg(&restore_script)
            .arg("--backup")
            .arg(&snap_dir)
            .arg("--dest")
            .arg(target)
            .arg("--revoke-delta")
            .arg(&delta_path)
            .arg("--trusted-revocations-db")
            .arg(&live_copy_db)
            .output()
            .expect("run restore_backup.py");
        assert!(
            out.status.success(),
            "restore_backup.py failed for {}:\nstdout={}\nstderr={}",
            target.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            list_relative_files(&snap_dir),
            files_before,
            "restore_backup.py must leave zero extra files in snapshot directory"
        );
    }

    // Verify kernel `has_role_audit_witness` ALSO passes on the restored DB!
    {
        let store = Store::open(&target1.join("rsia.sqlite3"))
            .await
            .expect("open restored db");
        let mut session = store.session().await.expect("session");
        let ctx = Context::new("ns_missing", "service-admin", Role::Admin).expect("ctx");
        let matched = session
            .has_role_audit_witness(
                &ctx,
                Role::Admin,
                UPGRADE_SNAPSHOT_AUDIT_OPERATION,
                &expected_entity,
            )
            .await
            .expect("has_role_audit_witness on restored DB");
        assert!(
            matched,
            "expected level-0 backfill audit witness in restored DB"
        );
        let unrelated = session
            .has_role_audit_witness(
                &ctx,
                Role::Admin,
                "formal.unrelated.witness",
                &"a".repeat(64),
            )
            .await
            .expect("unrelated witness check on restored DB");
        assert!(!unrelated);
        session.commit().await.expect("commit");
        store.close().await;
    }
}

#[tokio::test]
async fn post_commit_injected_failure_keeps_level0_rows_leaves_no_snapshot_and_retry_succeeds() {
    let fix = Phase1Fixture::new().await;
    let mut conn = fix.open_rw().await;
    fix.insert_object(&mut conn, "ns_retry", "artifact", "o1", &json!({"x": 1}))
        .await;
    fix.close_clean(conn).await;

    let mut handle = open_upgrade_database(&fix.db_path()).await.expect("open");
    let req = UpgradeSnapshotRequest {
        name: "retry-snap".into(),
        check_only: false,
        accept_listed: None,
        scan_options: UpgradeScanOptions {
            now_ms: Some(FIXED_NOW_MS),
            current_tool_sources: Vec::new(),
        },
    };
    let err = run_upgrade_snapshot_with_hook(
        &mut handle,
        &req,
        Some(Box::new(|| {
            Err(evo_core::Error::Conflict(
                "injected failure after level-0 commit".into(),
            ))
        })),
    )
    .await;
    handle.close().await.expect("close");
    assert!(err.is_err(), "expected injected failure");

    // Snapshot dir and delta file must NOT exist
    assert!(!fix.path().join("backups/retry-snap").exists());
    assert!(
        !fix.path()
            .join("backups/retry-snap.revoke-delta.json")
            .exists()
    );

    // Level-0 watermark row and audit row MUST be retained in the live DB
    let mut conn = fix.open_rw().await;
    let wm: Option<(i64, String)> =
        sqlx::query_as("SELECT seq, digest FROM revoke_watermark WHERE namespace='ns_retry'")
            .fetch_optional(&mut conn)
            .await
            .unwrap();
    assert_eq!(wm, Some((0, "0".repeat(64))));
    let audit_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE namespace='ns_retry'")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(audit_count, 1);
    fix.close_clean(conn).await;

    // Retrying with the same name now succeeds cleanly without adding duplicate audit rows!
    let mut handle2 = open_upgrade_database(&fix.db_path()).await.expect("open 2");
    let outcome = run_upgrade_snapshot_with_hook(&mut handle2, &req, None)
        .await
        .expect("retry snapshot");
    handle2.close().await.expect("close 2");
    assert_eq!(outcome.exit_code, 0, "{outcome:?}");
    assert!(outcome.backfilled_namespaces.is_empty());
    assert!(
        fix.path()
            .join("backups/retry-snap/backup-manifest.json")
            .exists()
    );
    assert!(
        fix.path()
            .join("backups/retry-snap.revoke-delta.json")
            .exists()
    );

    let mut conn = fix.open_rw().await;
    let audit_count_after: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit WHERE namespace='ns_retry'")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(
        audit_count_after, 1,
        "retry must not duplicate level-0 audit row"
    );
    fix.close_clean(conn).await;
}

#[tokio::test]
async fn non_empty_wal_checkpoints_into_snapshot_and_busy_reader_fails_cleanly_then_retries() {
    // 1. Pre-existing non-empty -wal is checkpointed and included in snapshot; -wal absent or 0 B after
    {
        let src = Phase1Fixture::new().await;
        let mut conn = src.open_rw().await;
        // Disable auto-checkpoint so committed rows stay in -wal, then clone
        // main db + -wal while open to simulate an uncheckpointed crash!
        sqlx::query("PRAGMA wal_autocheckpoint = 0;")
            .execute(&mut conn)
            .await
            .unwrap();
        src.insert_object(
            &mut conn,
            "ns_wal",
            "artifact",
            "from-wal",
            &json!({"wal": true}),
        )
        .await;

        let crash_dir = tempfile::tempdir().expect("crash tempdir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(crash_dir.path(), fs::Permissions::from_mode(0o700))
                .expect("chmod");
        }
        let crash_root = crash_dir.path().canonicalize().expect("canonicalize");
        let crash_db = crash_root.join("rsia.sqlite3");
        let crash_wal = crash_root.join("rsia.sqlite3-wal");
        fs::copy(src.db_path(), &crash_db).expect("copy db");
        fs::copy(src.path().join("rsia.sqlite3-wal"), &crash_wal).expect("copy wal");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&crash_db, fs::Permissions::from_mode(0o600)).expect("chmod db");
            fs::set_permissions(&crash_wal, fs::Permissions::from_mode(0o600)).expect("chmod wal");
        }
        conn.close().await.unwrap();

        assert!(
            fs::metadata(&crash_wal).map(|m| m.len()).unwrap_or(0) > 0,
            "fixture must start with non-empty -wal"
        );

        let mut handle = open_upgrade_database(&crash_db).await.expect("open");
        let req = UpgradeSnapshotRequest {
            name: "wal-snap".into(),
            check_only: false,
            accept_listed: None,
            scan_options: UpgradeScanOptions {
                now_ms: Some(FIXED_NOW_MS),
                current_tool_sources: Vec::new(),
            },
        };
        let outcome = run_upgrade_snapshot_with_hook(&mut handle, &req, None)
            .await
            .expect("wal snapshot");
        handle.close().await.expect("close");

        assert_eq!(outcome.exit_code, 0, "{outcome:?}");
        assert!(
            fs::metadata(&crash_wal).map(|m| m.len()).unwrap_or(0) == 0,
            "-wal must be absent or 0 bytes after snapshot"
        );

        // Verify snapshot contains the committed row from -wal
        let snap_db = PathBuf::from(outcome.snapshot_dir.unwrap()).join("rsia.sqlite3");
        let mut snap_conn = SqliteConnectOptions::new()
            .filename(&snap_db)
            .read_only(true)
            .immutable(true)
            .connect()
            .await
            .unwrap();
        let body: Option<String> = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace='ns_wal' AND kind='artifact' AND id='from-wal'",
        )
        .fetch_optional(&mut snap_conn)
        .await
        .unwrap();
        assert_eq!(body.as_deref(), Some("{\"wal\":true}"));
        snap_conn.close().await.unwrap();
    }

    // 2. Active reader blocking wal_checkpoint(TRUNCATE): fails, keeps level-0 row, no snapshot, retry succeeds
    {
        let fix = Phase1Fixture::new().await;
        let mut conn = fix.open_rw().await;
        fix.insert_object(&mut conn, "ns_busy", "artifact", "o1", &json!({"v": 1}))
            .await;
        fix.close_clean(conn).await;

        // Hold an active read transaction at the pre-backfill snapshot!
        let mut reader = SqliteConnectOptions::new()
            .filename(fix.db_path())
            .read_only(true)
            .connect()
            .await
            .unwrap();
        sqlx::query("BEGIN;").execute(&mut reader).await.unwrap();
        let _: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM objects")
            .fetch_one(&mut reader)
            .await
            .unwrap();

        let mut handle = open_upgrade_database(&fix.db_path()).await.expect("open");
        let req = UpgradeSnapshotRequest {
            name: "busy-snap".into(),
            check_only: false,
            accept_listed: None,
            scan_options: UpgradeScanOptions {
                now_ms: Some(FIXED_NOW_MS),
                current_tool_sources: Vec::new(),
            },
        };
        let res = run_upgrade_snapshot_with_hook(&mut handle, &req, None).await;
        handle.close().await.expect("close");
        assert!(
            res.is_err(),
            "checkpoint blocked by reader must fail: {res:?}"
        );
        assert!(!fix.path().join("backups/busy-snap").exists());
        assert!(
            !fix.path()
                .join("backups/busy-snap.revoke-delta.json")
                .exists()
        );

        // End reader transaction & close reader
        sqlx::query("ROLLBACK;").execute(&mut reader).await.unwrap();
        reader.close().await.unwrap();

        // Level-0 watermark row MUST remain in DB
        let mut conn = fix.open_rw().await;
        let wm: Option<(i64, String)> =
            sqlx::query_as("SELECT seq, digest FROM revoke_watermark WHERE namespace='ns_busy'")
                .fetch_optional(&mut conn)
                .await
                .unwrap();
        assert_eq!(wm, Some((0, "0".repeat(64))));
        conn.close().await.unwrap();

        // Re-running now succeeds!
        let mut handle2 = open_upgrade_database(&fix.db_path()).await.expect("open 2");
        let outcome = run_upgrade_snapshot_with_hook(&mut handle2, &req, None)
            .await
            .expect("retry after reader closed");
        handle2.close().await.expect("close 2");
        assert_eq!(outcome.exit_code, 0, "{outcome:?}");
        assert!(
            fix.path()
                .join("backups/busy-snap/backup-manifest.json")
                .exists()
        );
        assert!(
            fix.path()
                .join("backups/busy-snap.revoke-delta.json")
                .exists()
        );
    }
}
