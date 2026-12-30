//! Offline pre-upgrade snapshot workflow for `rsia upgrade-snapshot`
//! (`plan2:AM-59`, `plan2:D-119`, `plan2:A1-21`).
//!
//! Opens the target Phase-1 database without running migrations and without
//! creating missing files (`open_upgrade_database`), executes the full
//! read-only scan first (leaving the main database file and any uncheckpointed
//! `-wal` unchanged, while SQLite itself may create or update `-shm`), and only
//! on non-`--check` passes with zero hard blockers and matching
//! `--accept-listed` commits level-0 watermarks + kernel-readable 5-key audit
//! rows in one transaction, checkpoints WAL with `PRAGMA wal_checkpoint(TRUNCATE)`,
//! builds a non-WAL `VACUUM INTO` snapshot with complete `blobs/` and a 7-key
//! `rsia.backup.v2` manifest, self-verifies, and atomically publishes both the
//! snapshot directory and its empty `rsia.revoke_delta.v1` file.

use crate::internal;
use crate::lifecycle::{
    BACKUP_SCHEMA, BackupFileEntry, BackupManifest, BackupMigrationEntry, BackupWatermarkEntry,
    backup_identity, check_backup_ancestors, create_backup_dir, file_entry, hex,
    is_unopened_wal_database, publish_backup_directory, sync_directory, sync_file,
    verify_backup_members, write_backup_member,
};
use crate::upgrade_scan::{
    CapacityFullAdvisory, ExternalServicesHeadroom, JsonColumnAuditEntry, UpgradeAdvisory,
    UpgradeConfirmationItem, UpgradeHardBlocker, UpgradeScanOptions, UpgradeScanReport,
    scan_upgrade_connection_with_options,
};
use evo_core::clock::Clock;
use evo_core::{Error, Result, Role, hash, identifier};
use serde::Serialize;
use serde_json::json;
use sqlx::{ConnectOptions, Connection, Row, SqliteConnection, sqlite::SqliteConnectOptions};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

/// Dedicated audit actor written by `rsia upgrade-snapshot` when backfilling
/// missing level-0 revoke watermarks (`plan2:AM-59`, `plan2:A1-21`).
pub const UPGRADE_SNAPSHOT_AUDIT_ACTOR: &str = "rsia-upgrade-snapshot";

/// Dedicated audit operation name distinct from all existing content-witness
/// and service-fact operation names (`plan2:AM-59`, `plan2:A1-21`).
pub const UPGRADE_SNAPSHOT_AUDIT_OPERATION: &str = "upgrade.snapshot.level0_watermark";

const REVOKE_DELTA_SCHEMA: &str = "rsia.revoke_delta.v1";
const PHASE1_MAX_MIGRATION_VERSION: i64 = 8;
const LEVEL0_WATERMARK_DIGEST: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Optional test-injected hook run immediately after the level-0 watermark
/// write transaction commits and before WAL checkpoint / snapshot staging
/// (`plan2:A1-21`).
pub type PostCommitHook = Box<dyn FnOnce() -> Result<()> + Send>;

/// Reviewed non-migrating database handle for `rsia upgrade-snapshot`.
/// Starts strictly read-only (`PRAGMA query_only = ON`) so `--check` and every
/// pre-write refusal cannot mutate `rsia.sqlite3`, `-wal`, or `-shm`.
pub struct UpgradeDatabaseHandle {
    data_dir: PathBuf,
    db_path: PathBuf,
    connection: Option<SqliteConnection>,
}

impl UpgradeDatabaseHandle {
    /// Explicitly close the underlying SQLite connection before releasing
    /// `.rsia.lock`.
    pub async fn close(mut self) -> Result<()> {
        if let Some(conn) = self.connection.take() {
            conn.close().await.map_err(internal)?;
        }
        Ok(())
    }

    async fn close_current(&mut self) -> Result<()> {
        if let Some(conn) = self.connection.take() {
            conn.close().await.map_err(internal)?;
        }
        Ok(())
    }
}

/// Reviewed non-migrating opener for `rsia upgrade-snapshot` (`plan2:AM-59`,
/// `plan2:LC-05`). Never creates missing directories/files and never runs
/// migrations.
pub async fn open_upgrade_database(db_path: &Path) -> Result<UpgradeDatabaseHandle> {
    let meta = fs::symlink_metadata(db_path)
        .map_err(|e| Error::Conflict(format!("database missing or unreadable: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Error::Conflict(
            "database path must be a regular non-symlink file".into(),
        ));
    }
    let data_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::Conflict("database path has no parent directory".into()))?
        .to_path_buf();

    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(false)
        .read_only(true)
        .immutable(is_unopened_wal_database(db_path))
        .busy_timeout(Duration::from_secs(5))
        .disable_statement_logging();
    let mut conn = opts
        .connect()
        .await
        .map_err(|e| Error::Conflict(format!("cannot open database read-only: {e}")))?;
    if let Err(error) = sqlx::query("PRAGMA query_only = ON")
        .execute(&mut conn)
        .await
    {
        let _ = conn.close().await;
        return Err(Error::Conflict(format!(
            "cannot enforce PRAGMA query_only=ON: {error}"
        )));
    }
    Ok(UpgradeDatabaseHandle {
        data_dir,
        db_path: db_path.to_path_buf(),
        connection: Some(conn),
    })
}

/// Request parameters for `run_upgrade_snapshot` / `run_upgrade_snapshot_with_hook`.
#[derive(Debug, Clone)]
pub struct UpgradeSnapshotRequest {
    pub name: String,
    pub check_only: bool,
    pub accept_listed: Option<String>,
    pub scan_options: UpgradeScanOptions,
}

/// Single-line JSON output emitted by `rsia upgrade-snapshot`.
#[derive(Debug, Clone, Serialize)]
pub struct UpgradeSnapshotOutcome {
    pub status: String,
    pub exit_code: i32,
    pub check_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub hard_blockers: Vec<UpgradeHardBlocker>,
    pub confirmation_list: Vec<UpgradeConfirmationItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmation_list_sha256: Option<String>,
    pub namespaces_needing_level0_watermark: Vec<String>,
    pub backfilled_namespaces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoke_delta_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_operation: Option<String>,
    pub external_services: Option<ExternalServicesHeadroom>,
    pub capacity_full_advisories: Vec<CapacityFullAdvisory>,
    pub advisories: Vec<UpgradeAdvisory>,
    pub source_run_out_edge_downgrade_notice: String,
    pub json_column_audit: Vec<JsonColumnAuditEntry>,
}

impl UpgradeSnapshotOutcome {
    fn from_scan(
        status: &str,
        exit_code: i32,
        check_only: bool,
        error: Option<String>,
        report: UpgradeScanReport,
    ) -> Self {
        Self {
            status: status.into(),
            exit_code,
            check_only,
            error,
            hard_blockers: report.hard_blockers,
            confirmation_list: report.confirmation_list,
            confirmation_list_sha256: report.confirmation_list_sha256,
            namespaces_needing_level0_watermark: report.namespaces_needing_level0_watermark,
            backfilled_namespaces: Vec::new(),
            snapshot_dir: None,
            manifest_sha256: None,
            revoke_delta_path: None,
            audit_operation: None,
            external_services: report.external_services,
            capacity_full_advisories: report.capacity_full_advisories,
            advisories: report.advisories,
            source_run_out_edge_downgrade_notice: report.source_run_out_edge_downgrade_notice,
            json_column_audit: report.json_column_audit,
        }
    }
}

/// Validate `--name` as a safe single-segment snapshot directory name.
pub fn validate_snapshot_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
    {
        return Err(Error::Invalid(
            "snapshot --name must be a single safe identifier without leading dot or separators"
                .into(),
        ));
    }
    identifier(name)
}

/// Validate `--accept-listed` as a 64-character lowercase hexadecimal SHA-256.
pub fn validate_accept_listed(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Invalid(
            "--accept-listed must be a 64-character lowercase hex SHA-256 digest".into(),
        ));
    }
    Ok(())
}

/// Execute the complete `rsia upgrade-snapshot` workflow against an already
/// locked and opened [`UpgradeDatabaseHandle`].
pub async fn run_upgrade_snapshot(
    handle: &mut UpgradeDatabaseHandle,
    request: &UpgradeSnapshotRequest,
) -> Result<UpgradeSnapshotOutcome> {
    run_upgrade_snapshot_with_hook(handle, request, None).await
}

/// Same as [`run_upgrade_snapshot`] with an optional test hook invoked
/// immediately after the level-0 watermark transaction commits.
pub async fn run_upgrade_snapshot_with_hook(
    handle: &mut UpgradeDatabaseHandle,
    request: &UpgradeSnapshotRequest,
    post_commit_hook: Option<PostCommitHook>,
) -> Result<UpgradeSnapshotOutcome> {
    validate_snapshot_name(&request.name)?;
    if let Some(accepted) = request.accept_listed.as_deref() {
        validate_accept_listed(accepted)?;
    }

    let now_ms = request
        .scan_options
        .now_ms
        .unwrap_or_else(|| Clock::process().millis().unwrap_or(0));
    let now_secs = now_ms / 1000;

    // Step 1: Strictly read-only scan on the initial read-only connection.
    let report = {
        let conn = handle
            .connection
            .as_mut()
            .ok_or_else(|| Error::Conflict("upgrade database handle is closed".into()))?;
        scan_upgrade_connection_with_options(conn, now_ms, &request.scan_options).await
    };

    if report.has_hard_blockers() {
        return Ok(UpgradeSnapshotOutcome::from_scan(
            "refused",
            1,
            request.check_only,
            Some("upgrade hard blockers detected".into()),
            report,
        ));
    }

    if !report.confirmation_accepted(request.accept_listed.as_deref()) {
        return Ok(UpgradeSnapshotOutcome::from_scan(
            "confirmation_required",
            3,
            request.check_only,
            Some("confirmation list requires exact --accept-listed <sha256>".into()),
            report,
        ));
    }

    if request.check_only {
        return Ok(UpgradeSnapshotOutcome::from_scan(
            "ok", 0, true, None, report,
        ));
    }

    // Step 2: Pre-write destination checks before opening read-write.
    let canonical_root = canonical_secure_root(&handle.data_dir)?;
    let backups_dir = canonical_root.join("backups");
    let dest_dir = backups_dir.join(&request.name);
    let delta_dest = backups_dir.join(format!("{}.revoke-delta.json", request.name));
    if dest_dir.exists() || fs::symlink_metadata(&dest_dir).is_ok() {
        return Err(Error::Conflict(format!(
            "snapshot destination already exists: {}",
            dest_dir.display()
        )));
    }
    if delta_dest.exists() || fs::symlink_metadata(&delta_dest).is_ok() {
        return Err(Error::Conflict(format!(
            "revoke delta destination already exists: {}",
            delta_dest.display()
        )));
    }

    // Verify at least one watermark will exist after backfill (refuse empty DB before writing).
    let existing_wm_count: i64 = {
        let conn = handle
            .connection
            .as_mut()
            .ok_or_else(|| Error::Conflict("upgrade database handle is closed".into()))?;
        sqlx::query_scalar("SELECT COUNT(*) FROM revoke_watermark")
            .fetch_one(&mut *conn)
            .await
            .map_err(internal)?
    };
    if existing_wm_count == 0 && report.namespaces_needing_level0_watermark.is_empty() {
        return Err(Error::Conflict(
            "database has no active namespace with a verifiable revoke watermark".into(),
        ));
    }

    // Step 3: Transition from read-only handle to read-write connection without migrations.
    handle.close_current().await?;
    let mut rw_conn = SqliteConnectOptions::new()
        .filename(&handle.db_path)
        .create_if_missing(false)
        .read_only(false)
        .busy_timeout(Duration::from_secs(5))
        .disable_statement_logging()
        .connect()
        .await
        .map_err(|e| Error::Conflict(format!("cannot open database read-write: {e}")))?;
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut rw_conn)
        .await
        .map_err(internal)?;
    handle.connection = Some(rw_conn);

    // Step 4: Single write transaction inserting level-0 watermarks + kernel-compatible audit rows.
    let audit_entity = report
        .confirmation_list_sha256
        .as_deref()
        .unwrap_or(LEVEL0_WATERMARK_DIGEST)
        .to_owned();
    let backfilled = {
        let conn = handle.connection.as_mut().ok_or(Error::Internal)?;
        backfill_level0_watermarks_in_tx(
            conn,
            &report.namespaces_needing_level0_watermark,
            &audit_entity,
            now_secs,
        )
        .await?
    };

    // Optional post-commit failpoint hook (A1-21 (6)): level-0 rows are already committed.
    if let Some(hook) = post_commit_hook {
        hook()?;
    }

    // Step 5: WAL checkpoint (TRUNCATE) verifying busy == 0 and -wal absent or 0 bytes.
    {
        let conn = handle.connection.as_mut().ok_or(Error::Internal)?;
        checkpoint_wal_truncate(conn, &handle.db_path).await?;
    }

    // Step 6: Stage non-WAL VACUUM INTO snapshot + complete blobs + 7-key manifest + self-verify.
    ensure_backups_dir(&backups_dir)?;
    let stage_id = Uuid::new_v4();
    let temp_dir = backups_dir.join(format!(".upgrade-snapshot-tmp-{stage_id}"));
    let temp_delta = backups_dir.join(format!(".{}.revoke-delta-tmp-{stage_id}", request.name));
    let mut stage_guard = StagingCleanupGuard::new(temp_dir.clone(), temp_delta.clone());

    create_backup_dir(&temp_dir)?;
    let snap_db_path = temp_dir.join("rsia.sqlite3");
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&snap_db_path).map_err(internal)?;
    }

    let (migrations, watermarks) = {
        let conn = handle.connection.as_mut().ok_or(Error::Internal)?;
        sqlx::query("VACUUM INTO ?")
            .bind(snap_db_path.to_string_lossy().as_ref())
            .execute(&mut *conn)
            .await
            .map_err(internal)?;
        let migrations = load_phase1_migrations(conn).await?;
        let watermarks = load_all_watermarks(conn).await?;
        (migrations, watermarks)
    };
    sync_file(&snap_db_path).await?;

    // Verify snapshot database is strictly non-WAL (header bytes 18 and 19 == 1).
    verify_non_wal_sqlite_header(&snap_db_path)?;

    let database = file_entry(&snap_db_path, "rsia.sqlite3").await?;
    let mut blobs = copy_all_blobs(&canonical_root, &temp_dir).await?;
    blobs.sort_by(|left, right| left.path.cmp(&right.path));

    let manifest = BackupManifest {
        schema_version: BACKUP_SCHEMA.into(),
        complete: true,
        database,
        blobs,
        migrations,
        watermarks: watermarks.clone(),
        created_at: now_secs,
    };
    let manifest_raw = serde_json::to_string_pretty(&manifest).map_err(internal)?;
    let manifest_sha256 = hash(manifest_raw.as_bytes());
    write_backup_member(
        &temp_dir.join("backup-manifest.json"),
        manifest_raw.as_bytes(),
    )
    .await?;
    sync_directory(temp_dir.clone()).await?;

    // Self-verify staged snapshot members, SQLite integrity, migrations, and watermarks.
    verify_backup_members(&temp_dir, &manifest).await?;
    self_verify_snapshot_db(&snap_db_path, &manifest).await?;

    // Build and stage empty revoke delta bound to manifest_sha256.
    let delta_raw = build_empty_revoke_delta(&manifest_sha256, &watermarks)?;
    write_backup_member(&temp_delta, delta_raw.as_bytes()).await?;

    // Step 7: Atomically publish snapshot dir and empty revoke delta.
    publish_backup_directory(&temp_dir, &dest_dir)?;
    stage_guard.disarm_dir();
    if let Err(error) = publish_backup_directory(&temp_delta, &delta_dest) {
        let _ = fs::remove_dir_all(&dest_dir);
        return Err(error);
    }
    stage_guard.disarm_delta();
    sync_directory(backups_dir).await?;

    let mut outcome = UpgradeSnapshotOutcome::from_scan("ok", 0, false, None, report);
    outcome.backfilled_namespaces = backfilled;
    outcome.snapshot_dir = Some(dest_dir.to_string_lossy().into_owned());
    outcome.manifest_sha256 = Some(manifest_sha256);
    outcome.revoke_delta_path = Some(delta_dest.to_string_lossy().into_owned());
    if !outcome.backfilled_namespaces.is_empty() {
        outcome.audit_operation = Some(UPGRADE_SNAPSHOT_AUDIT_OPERATION.into());
    }
    Ok(outcome)
}

struct StagingCleanupGuard {
    dir: Option<PathBuf>,
    delta: Option<PathBuf>,
}

impl StagingCleanupGuard {
    fn new(dir: PathBuf, delta: PathBuf) -> Self {
        Self {
            dir: Some(dir),
            delta: Some(delta),
        }
    }
    fn disarm_dir(&mut self) {
        self.dir = None;
    }
    fn disarm_delta(&mut self) {
        self.delta = None;
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
        if let Some(delta) = self.delta.take() {
            let _ = fs::remove_file(delta);
        }
    }
}

fn canonical_secure_root(data_dir: &Path) -> Result<PathBuf> {
    let absolute = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir().map_err(internal)?.join(data_dir)
    };
    let mut prefix = PathBuf::new();
    for component in absolute.components() {
        prefix.push(component.as_os_str());
        if fs::symlink_metadata(&prefix)
            .map_err(internal)?
            .file_type()
            .is_symlink()
        {
            return Err(Error::Conflict("data_directory_insecure".into()));
        }
    }
    let root = absolute.canonicalize().map_err(internal)?;
    check_backup_ancestors(&root)?;
    backup_identity(&root, true)?;
    Ok(root)
}

fn ensure_backups_dir(backups_dir: &Path) -> Result<()> {
    if !backups_dir.exists() {
        create_backup_dir(backups_dir)?;
    }
    check_backup_ancestors(backups_dir)?;
    backup_identity(backups_dir, true)?;
    Ok(())
}

async fn backfill_level0_watermarks_in_tx(
    conn: &mut SqliteConnection,
    missing_namespaces: &[String],
    audit_entity: &str,
    now_secs: i64,
) -> Result<Vec<String>> {
    if missing_namespaces.is_empty() {
        return Ok(Vec::new());
    }
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await.map_err(internal)?;

    let mut inserted = Vec::with_capacity(missing_namespaces.len());
    for ns in missing_namespaces {
        let already_present: i64 =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM revoke_watermark WHERE namespace=?)")
                .bind(ns)
                .fetch_one(&mut *tx)
                .await
                .map_err(internal)?;
        if already_present != 0 {
            continue;
        }
        sqlx::query("INSERT INTO revoke_watermark(namespace, seq, digest) VALUES(?, 0, ?)")
            .bind(ns)
            .bind(LEVEL0_WATERMARK_DIGEST)
            .execute(&mut *tx)
            .await
            .map_err(internal)?;

        let prev: String = sqlx::query_scalar(
            "SELECT digest FROM audit WHERE namespace=? ORDER BY seq DESC LIMIT 1",
        )
        .bind(ns)
        .fetch_optional(&mut *tx)
        .await
        .map_err(internal)?
        .unwrap_or_default();

        let timestamp = now_secs.max(0);
        let payload = json!({
            "actor": UPGRADE_SNAPSHOT_AUDIT_ACTOR,
            "role": Role::Admin,
            "operation": UPGRADE_SNAPSHOT_AUDIT_OPERATION,
            "entity": audit_entity,
            "timestamp": timestamp,
        })
        .to_string();
        let digest = hash(format!("{prev}\n{payload}").as_bytes());
        sqlx::query(
            "INSERT INTO audit(namespace, payload, previous_hash, digest) VALUES(?, ?, ?, ?)",
        )
        .bind(ns)
        .bind(payload)
        .bind(prev)
        .bind(digest)
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        inserted.push(ns.clone());
    }

    // Re-check watermark invariant inside the same transaction.
    let still_missing: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM (
            SELECT namespace FROM objects
            UNION SELECT namespace FROM audit
            UNION SELECT namespace FROM root_budget_namespaces
         ) active
         WHERE NOT EXISTS (
            SELECT 1 FROM revoke_watermark w WHERE w.namespace = active.namespace
         )",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(internal)?;
    if still_missing != 0 {
        tx.rollback().await.map_err(internal)?;
        return Err(Error::Conflict(
            "watermark invariant violated after level-0 backfill".into(),
        ));
    }

    tx.commit().await.map_err(internal)?;
    Ok(inserted)
}

async fn checkpoint_wal_truncate(conn: &mut SqliteConnection, db_path: &Path) -> Result<()> {
    sqlx::query("PRAGMA busy_timeout = 200")
        .execute(&mut *conn)
        .await
        .map_err(internal)?;
    let row = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .fetch_one(&mut *conn)
        .await
        .map_err(internal)?;
    let busy: i64 = row.try_get(0).map_err(internal)?;
    let _log: i64 = row.try_get(1).map_err(internal)?;
    let _checkpointed: i64 = row.try_get(2).map_err(internal)?;
    if busy != 0 {
        return Err(Error::Conflict(
            "wal_checkpoint(TRUNCATE) did not complete (busy != 0)".into(),
        ));
    }
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);
    if let Ok(meta) = fs::symlink_metadata(&wal_path)
        && meta.len() > 0
    {
        return Err(Error::Conflict(format!(
            "wal file remained non-empty ({} bytes) after wal_checkpoint(TRUNCATE)",
            meta.len()
        )));
    }
    Ok(())
}

fn verify_non_wal_sqlite_header(snap_db_path: &Path) -> Result<()> {
    use std::io::Read;
    let mut header = [0u8; 20];
    let mut file = fs::File::open(snap_db_path).map_err(internal)?;
    file.read_exact(&mut header).map_err(internal)?;
    if &header[..16] != b"SQLite format 3\0" {
        return Err(Error::Conflict(
            "snapshot file is not a SQLite database".into(),
        ));
    }
    if header[18] != 1 || header[19] != 1 {
        return Err(Error::Conflict(format!(
            "snapshot database is not in rollback journal mode (header bytes 18..=19 = [{}, {}])",
            header[18], header[19]
        )));
    }
    Ok(())
}

async fn load_phase1_migrations(conn: &mut SqliteConnection) -> Result<Vec<BackupMigrationEntry>> {
    let rows = sqlx::query(
        "SELECT version, description, checksum, success FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(internal)?;
    let mut migrations = Vec::with_capacity(rows.len());
    for row in rows {
        let checksum: Vec<u8> = row.try_get("checksum").map_err(internal)?;
        migrations.push(BackupMigrationEntry {
            version: row.try_get("version").map_err(internal)?,
            description: row.try_get("description").map_err(internal)?,
            checksum_hex: hex(&checksum),
            success: row.try_get::<i64, _>("success").map_err(internal)? == 1,
        });
    }
    let compiled = sqlx::migrate!("./migrations");
    let expected: Vec<_> = compiled
        .iter()
        .filter(|m| m.version <= PHASE1_MAX_MIGRATION_VERSION)
        .collect();
    if migrations.len() != expected.len()
        || migrations.iter().any(|m| !m.success)
        || migrations.iter().zip(expected.iter()).any(|(saved, exp)| {
            saved.version != exp.version || saved.checksum_hex != hex(exp.checksum.as_ref())
        })
    {
        return Err(Error::Conflict(
            "database migrations do not match exact Phase-1 kernel set".into(),
        ));
    }
    Ok(migrations)
}

async fn load_all_watermarks(conn: &mut SqliteConnection) -> Result<Vec<BackupWatermarkEntry>> {
    let rows =
        sqlx::query("SELECT namespace, seq, digest FROM revoke_watermark ORDER BY namespace")
            .fetch_all(&mut *conn)
            .await
            .map_err(internal)?;
    if rows.is_empty() {
        return Err(Error::Conflict(
            "revoke_watermark table has zero rows".into(),
        ));
    }
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(BackupWatermarkEntry {
            namespace: row.try_get("namespace").map_err(internal)?,
            seq: row.try_get("seq").map_err(internal)?,
            digest: row.try_get("digest").map_err(internal)?,
        });
    }
    Ok(out)
}

async fn copy_all_blobs(data_dir: &Path, temp: &Path) -> Result<Vec<BackupFileEntry>> {
    let source = data_dir.join("blobs");
    if !source.exists() {
        return Ok(Vec::new());
    }
    backup_identity(&source, true)?;
    let target_root = temp.join("blobs");
    let mut entries = Vec::new();
    let mut parts = tokio::fs::read_dir(&source).await.map_err(internal)?;
    while let Some(part) = parts.next_entry().await.map_err(internal)? {
        if !part.file_type().await.map_err(internal)?.is_dir() {
            return Err(Error::Conflict(
                "unexpected non-directory in blob root".into(),
            ));
        }
        let part_name = part.file_name();
        let part_text = part_name
            .to_str()
            .ok_or_else(|| Error::Invalid("blob partition path is not UTF-8".into()))?;
        let target_part = target_root.join(&part_name);
        backup_identity(&part.path(), true)?;
        let mut files = tokio::fs::read_dir(part.path()).await.map_err(internal)?;
        while let Some(file) = files.next_entry().await.map_err(internal)? {
            if !file.file_type().await.map_err(internal)?.is_file() {
                return Err(Error::Conflict("blob entry is not a regular file".into()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if file.metadata().await.map_err(internal)?.nlink() != 1 {
                    return Err(Error::Conflict(
                        "hard-linked blob is not a snapshot member".into(),
                    ));
                }
            }
            let file_name = file.file_name();
            let file_text = file_name
                .to_str()
                .ok_or_else(|| Error::Invalid("blob path is not UTF-8".into()))?;
            let relative = format!("blobs/{part_text}/{file_text}");
            let bytes = tokio::fs::read(file.path()).await.map_err(internal)?;
            let digest = hash(&bytes);
            if digest != file_text {
                return Err(Error::Conflict("blob filename digest mismatch".into()));
            }
            if !target_root.exists() {
                create_backup_dir(&target_root)?;
            }
            if !target_part.exists() {
                create_backup_dir(&target_part)?;
            }
            backup_identity(&file.path(), false)?;
            write_backup_member(&target_part.join(&file_name), &bytes).await?;
            entries.push(BackupFileEntry {
                path: relative,
                sha256: digest,
                bytes: u64::try_from(bytes.len()).map_err(|_| Error::Internal)?,
            });
        }
    }
    if target_root.exists() {
        let mut directories = tokio::fs::read_dir(&target_root).await.map_err(internal)?;
        while let Some(directory) = directories.next_entry().await.map_err(internal)? {
            sync_directory(directory.path()).await?;
        }
        sync_directory(target_root).await?;
    }
    Ok(entries)
}

async fn self_verify_snapshot_db(snap_db_path: &Path, manifest: &BackupManifest) -> Result<()> {
    let mut conn = SqliteConnectOptions::new()
        .filename(snap_db_path)
        .create_if_missing(false)
        .read_only(true)
        .immutable(true)
        .disable_statement_logging()
        .connect()
        .await
        .map_err(internal)?;

    let check_result: Result<()> = async {
        let integrity: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_all(&mut conn)
            .await
            .map_err(internal)?;
        if integrity != vec!["ok".to_owned()] {
            return Err(Error::Conflict(format!(
                "snapshot integrity_check failed: {integrity:?}"
            )));
        }
        let migrations = load_phase1_migrations(&mut conn).await?;
        let m_versions: Vec<i64> = migrations.iter().map(|m| m.version).collect();
        let exp_versions: Vec<i64> = manifest.migrations.iter().map(|m| m.version).collect();
        if m_versions != exp_versions {
            return Err(Error::Conflict(
                "snapshot database migrations differ from manifest".into(),
            ));
        }
        let watermarks = load_all_watermarks(&mut conn).await?;
        let wm_set: BTreeSet<(&str, i64, &str)> = watermarks
            .iter()
            .map(|w| (w.namespace.as_str(), w.seq, w.digest.as_str()))
            .collect();
        let exp_set: BTreeSet<(&str, i64, &str)> = manifest
            .watermarks
            .iter()
            .map(|w| (w.namespace.as_str(), w.seq, w.digest.as_str()))
            .collect();
        if wm_set != exp_set {
            return Err(Error::Conflict(
                "snapshot database watermarks differ from manifest".into(),
            ));
        }
        Ok(())
    }
    .await;

    let _ = conn.close().await;
    check_result
}

#[derive(Serialize)]
struct RevokeDeltaV1<'a> {
    schema_version: &'static str,
    base_manifest_sha256: &'a str,
    namespaces: Vec<RevokeDeltaNamespace<'a>>,
}

#[derive(Serialize)]
struct RevokeDeltaNamespace<'a> {
    namespace: &'a str,
    base_seq: i64,
    base_digest: &'a str,
    events: Vec<serde_json::Value>,
    latest_seq: i64,
    latest_digest: &'a str,
}

fn build_empty_revoke_delta(
    manifest_sha256: &str,
    watermarks: &[BackupWatermarkEntry],
) -> Result<String> {
    let mut sorted: Vec<&BackupWatermarkEntry> = watermarks.iter().collect();
    sorted.sort_by(|a, b| a.namespace.cmp(&b.namespace));
    let namespaces = sorted
        .into_iter()
        .map(|wm| RevokeDeltaNamespace {
            namespace: &wm.namespace,
            base_seq: wm.seq,
            base_digest: &wm.digest,
            events: Vec::new(),
            latest_seq: wm.seq,
            latest_digest: &wm.digest,
        })
        .collect();
    let delta = RevokeDeltaV1 {
        schema_version: REVOKE_DELTA_SCHEMA,
        base_manifest_sha256: manifest_sha256,
        namespaces,
    };
    serde_json::to_string_pretty(&delta).map_err(internal)
}
