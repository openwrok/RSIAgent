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

use crate::lifecycle::{
    BackupFileEntry, BackupManifest, BackupMigrationEntry, BackupWatermarkEntry, backup_identity,
    backup_schema_for_migrations, check_backup_ancestors, create_backup_dir, file_entry, hex,
    is_unopened_wal_database, publish_backup_directory, sync_directory, sync_file,
    verify_backup_members, write_backup_member,
};
use crate::upgrade_scan::{
    CapacityFullAdvisory, ExternalServicesHeadroom, JsonColumnAuditEntry, UpgradeAdvisory,
    UpgradeConfirmationItem, UpgradeHardBlocker, UpgradeScanOptions, UpgradeScanReport,
    scan_upgrade_connection_with_options,
};
use crate::{ZERO_WATERMARK_DIGEST, insert_level0_revoke_watermark, internal};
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

/// Optional test-injected hook run immediately after the level-0 watermark
/// write transaction commits and before WAL checkpoint / snapshot staging
/// (`plan2:A1-21`).
#[cfg(feature = "test-seams")]
pub type PostCommitHook = Box<dyn FnOnce() -> Result<()> + Send>;

type NamespaceBackfillHook = Box<dyn FnMut(usize, &str) -> Result<()> + Send>;
type SnapshotPathHook = Box<dyn FnOnce(&Path) -> Result<()> + Send>;
#[cfg(feature = "test-seams")]
type SnapshotTwoPathHook = Box<dyn FnOnce(&Path, &Path) -> Result<()> + Send>;

/// Optional fault-injection hooks for `run_upgrade_snapshot_with_hooks`
/// (`plan2:A1-21`). Compiled only under the `test-seams` feature.
#[cfg(feature = "test-seams")]
#[derive(Default)]
pub struct UpgradeSnapshotHooks {
    /// Invoked inside the level-0 backfill transaction immediately after
    /// inserting the Nth namespace (1-indexed) and before commit.
    pub after_backfill_namespace: Option<NamespaceBackfillHook>,
    /// Invoked immediately after the level-0 backfill transaction commits.
    pub post_commit: Option<PostCommitHook>,
    /// Invoked right after `PRAGMA wal_checkpoint(TRUNCATE)` returns `busy == 0`
    /// and before checking the `-wal` file size.
    pub after_checkpoint: Option<SnapshotPathHook>,
    /// Invoked right after `VACUUM INTO` writes the staged snapshot database and
    /// before `verify_non_wal_sqlite_header` / `file_entry`.
    pub after_vacuum_into: Option<SnapshotPathHook>,
    /// Invoked right after `backup-manifest.json` is written to disk and before
    /// reading it back from disk to recompute and verify its SHA-256.
    pub after_manifest_write: Option<SnapshotPathHook>,
    /// Invoked after disk manifest verification and before the two self-checks
    /// (`verify_backup_members` and `self_verify_snapshot_db`).
    pub before_self_verify: Option<SnapshotPathHook>,
    /// Invoked after publishing the snapshot directory and before publishing the
    /// revoke delta file.
    pub before_delta_publish: Option<SnapshotTwoPathHook>,
}

#[cfg(not(feature = "test-seams"))]
#[derive(Default)]
struct UpgradeSnapshotHooks {}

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

    crate::check_restore_scrub_header_user_version(db_path, false)?;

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
    if let Err(error) = crate::check_restore_scrub_marker_conn(&mut conn, false).await {
        let _ = conn.close().await;
        return Err(error);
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
    run_upgrade_snapshot_inner(handle, request, UpgradeSnapshotHooks::default()).await
}

/// Same as [`run_upgrade_snapshot`] with an optional test hook invoked
/// immediately after the level-0 watermark transaction commits.
#[cfg(feature = "test-seams")]
pub async fn run_upgrade_snapshot_with_hook(
    handle: &mut UpgradeDatabaseHandle,
    request: &UpgradeSnapshotRequest,
    post_commit_hook: Option<PostCommitHook>,
) -> Result<UpgradeSnapshotOutcome> {
    run_upgrade_snapshot_inner(
        handle,
        request,
        UpgradeSnapshotHooks {
            post_commit: post_commit_hook,
            ..Default::default()
        },
    )
    .await
}

/// Same as [`run_upgrade_snapshot`] with full fault-injection hooks for tests.
#[cfg(feature = "test-seams")]
pub async fn run_upgrade_snapshot_with_hooks(
    handle: &mut UpgradeDatabaseHandle,
    request: &UpgradeSnapshotRequest,
    hooks: UpgradeSnapshotHooks,
) -> Result<UpgradeSnapshotOutcome> {
    run_upgrade_snapshot_inner(handle, request, hooks).await
}

fn hard_blocker_error_message(report: &UpgradeScanReport) -> String {
    let already_phase2 = report.hard_blockers.iter().any(|blocker| {
        matches!(
            blocker,
            UpgradeHardBlocker::MigrationLedgerMismatch {
                installed_versions,
                ..
            } if installed_versions.iter().any(|&version| version >= 9)
        )
    });
    if already_phase2 {
        "this database is already Phase 2; upgrade-snapshot is only for Phase-1 databases; use backup.create for backups".into()
    } else {
        "upgrade hard blockers detected".into()
    }
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[allow(unused_mut, unused_variables)]
async fn run_upgrade_snapshot_inner(
    handle: &mut UpgradeDatabaseHandle,
    request: &UpgradeSnapshotRequest,
    mut hooks: UpgradeSnapshotHooks,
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

    // Step 1: Strictly read-only scan on the initial read-only connection
    // (migration ledger, integrity, FK, restore admission, hard blockers,
    // preconditions, confirmation list, and advisories).
    let report = {
        let conn = handle
            .connection
            .as_mut()
            .ok_or_else(|| Error::Conflict("upgrade database handle is closed".into()))?;
        scan_upgrade_connection_with_options(conn, now_ms, &request.scan_options).await
    };

    // Step 2: Hard blockers refuse immediately with exit 1 and zero writes.
    if report.has_hard_blockers() {
        let msg = hard_blocker_error_message(&report);
        return Ok(UpgradeSnapshotOutcome::from_scan(
            "refused",
            1,
            request.check_only,
            Some(msg),
            report,
        ));
    }

    // Step 3: Pre-write environment checks (run BEFORE confirmation list and BEFORE
    // --check returns 0; any failure exits 1 with zero writes and never creates backups/).
    let canonical_root = canonical_secure_root(&handle.data_dir)?;

    // 3a. At least one watermark row must exist or be backfillable.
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
        return Err(Error::Conflict(format!(
            "database {} has no active namespace with a verifiable revoke watermark",
            handle.db_path.display()
        )));
    }

    // 3c. Validate existing backups/ directory without creating it, or verify data_dir is writable.
    let backups_dir = canonical_root.join("backups");
    check_backups_dir_prewrite(&canonical_root, &backups_dir)?;

    // 3b & interrupted-publish check: verify destination dir & delta file do not exist.
    let dest_dir = backups_dir.join(&request.name);
    let delta_dest = backups_dir.join(format!("{}.revoke-delta.json", request.name));
    check_destination_prewrite(&dest_dir, &delta_dest)?;

    // 3d. Pre-walk blobs/ before any write: only dirs under root, only regular 64-lower-hex
    // nlink==1 files inside each dir (leftover .tmp rejected here with full path & remediation).
    prewalk_blobs(&canonical_root)?;

    // Step 4: Confirmation list check (exit 3, zero writes).
    if !report.confirmation_accepted(request.accept_listed.as_deref()) {
        return Ok(UpgradeSnapshotOutcome::from_scan(
            "confirmation_required",
            3,
            request.check_only,
            Some("confirmation list requires exact --accept-listed <sha256>".into()),
            report,
        ));
    }

    // Step 5: --check returns 0 here with zero writes and without creating backups/.
    if request.check_only {
        return Ok(UpgradeSnapshotOutcome::from_scan(
            "ok", 0, true, None, report,
        ));
    }

    // Step 6: Transition from read-only handle to read-write connection without migrations.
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

    // Step 7: Single write transaction inserting level-0 watermarks (via shared
    // insert_level0_revoke_watermark helper) + kernel-compatible 5-key audit rows.
    let audit_entity = report
        .confirmation_list_sha256
        .as_deref()
        .unwrap_or(ZERO_WATERMARK_DIGEST)
        .to_owned();
    let backfilled = {
        let conn = handle.connection.as_mut().ok_or(Error::Internal)?;
        #[cfg(feature = "test-seams")]
        let ns_hook = hooks.after_backfill_namespace.as_mut();
        #[cfg(not(feature = "test-seams"))]
        let ns_hook: Option<&mut NamespaceBackfillHook> = None;
        backfill_level0_watermarks_in_tx(
            conn,
            &report.namespaces_needing_level0_watermark,
            &audit_entity,
            now_secs,
            ns_hook,
        )
        .await?
    };

    // Optional post-commit failpoint hook (A1-21 (6)): level-0 rows are already committed.
    #[cfg(feature = "test-seams")]
    if let Some(hook) = hooks.post_commit.take() {
        hook()?;
    }

    // Step 8: WAL checkpoint (TRUNCATE) verifying busy == 0 and -wal absent or 0 bytes.
    {
        let conn = handle.connection.as_mut().ok_or(Error::Internal)?;
        #[cfg(feature = "test-seams")]
        let ckpt_hook = hooks.after_checkpoint.take();
        #[cfg(not(feature = "test-seams"))]
        let ckpt_hook: Option<SnapshotPathHook> = None;
        checkpoint_wal_truncate(conn, &handle.db_path, ckpt_hook).await?;
    }

    // Step 9: Create backups/ (only after commit & checkpoint) and stage non-WAL VACUUM INTO snapshot.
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

    #[cfg(feature = "test-seams")]
    if let Some(hook) = hooks.after_vacuum_into.take() {
        hook(&snap_db_path)?;
    }

    // Verify snapshot database is strictly non-WAL (header bytes 18 and 19 == 1).
    verify_non_wal_sqlite_header(&snap_db_path)?;

    let database = file_entry(&snap_db_path, "rsia.sqlite3").await?;
    let mut blobs = copy_all_blobs(&canonical_root, &temp_dir).await?;
    blobs.sort_by(|left, right| left.path.cmp(&right.path));

    let manifest = BackupManifest {
        schema_version: backup_schema_for_migrations(&migrations).into(),
        complete: true,
        database,
        blobs,
        migrations,
        watermarks: watermarks.clone(),
        created_at: now_secs,
    };
    let manifest_raw = serde_json::to_string_pretty(&manifest).map_err(internal)?;
    let expected_manifest_sha256 = hash(manifest_raw.as_bytes());
    let manifest_path = temp_dir.join("backup-manifest.json");
    write_backup_member(&manifest_path, manifest_raw.as_bytes()).await?;
    sync_directory(temp_dir.clone()).await?;

    #[cfg(feature = "test-seams")]
    if let Some(hook) = hooks.after_manifest_write.take() {
        hook(&manifest_path)?;
    }

    // Re-read backup-manifest.json from disk, compute its SHA-256, and verify it
    // matches the in-memory digest before binding the revoke delta to the disk digest.
    let disk_manifest_bytes = tokio::fs::read(&manifest_path).await.map_err(internal)?;
    let manifest_sha256 = hash(&disk_manifest_bytes);
    if manifest_sha256 != expected_manifest_sha256 {
        return Err(Error::Conflict(format!(
            "backup-manifest.json digest mismatch after disk readback: {}",
            manifest_path.display()
        )));
    }

    #[cfg(feature = "test-seams")]
    if let Some(hook) = hooks.before_self_verify.take() {
        hook(&temp_dir)?;
    }

    // Self-verify staged snapshot members, SQLite integrity, migrations, and watermarks.
    verify_backup_members(&temp_dir, &manifest).await?;
    self_verify_snapshot_db(&snap_db_path, &manifest).await?;

    // Build and stage empty revoke delta bound to disk-reread manifest_sha256.
    let delta_raw = build_empty_revoke_delta(&manifest_sha256, &watermarks)?;
    write_backup_member(&temp_delta, delta_raw.as_bytes()).await?;

    // Step 10: Atomically publish snapshot dir and empty revoke delta.
    publish_backup_directory(&temp_dir, &dest_dir)?;
    stage_guard.disarm_dir();

    #[cfg(feature = "test-seams")]
    if let Some(hook) = hooks.before_delta_publish.take()
        && let Err(error) = hook(&dest_dir, &delta_dest)
    {
        let _ = fs::remove_dir_all(&dest_dir);
        return Err(error);
    }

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
            .map_err(|e| {
                Error::Conflict(format!(
                    "data_directory_insecure ({}): {e}",
                    prefix.display()
                ))
            })?
            .file_type()
            .is_symlink()
        {
            return Err(Error::Conflict(format!(
                "data_directory_insecure: symlink path component at {}",
                prefix.display()
            )));
        }
    }
    let root = absolute.canonicalize().map_err(|e| {
        Error::Conflict(format!(
            "data_directory_insecure ({}): {e}",
            absolute.display()
        ))
    })?;
    check_backup_ancestors(&root).map_err(|_| {
        Error::Conflict(format!(
            "data_directory_insecure: unsafe ancestor of {}",
            root.display()
        ))
    })?;
    backup_identity(&root, true).map_err(|_| {
        Error::Conflict(format!(
            "data_directory_insecure: unsafe owner or permissions on {}",
            root.display()
        ))
    })?;
    Ok(root)
}

fn check_backups_dir_prewrite(canonical_root: &Path, backups_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(backups_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Error::Conflict(format!(
                    "backups path {} must be a real directory (not a symlink or file)",
                    backups_dir.display()
                )));
            }
            check_backup_ancestors(backups_dir).map_err(|_| {
                Error::Conflict(format!(
                    "backups directory {} has insecure ancestor permissions",
                    backups_dir.display()
                ))
            })?;
            backup_identity(backups_dir, true).map_err(|_| {
                Error::Conflict(format!(
                    "backups directory {} must be owned by the current user with mode 0700",
                    backups_dir.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode != 0o700 {
                    return Err(Error::Conflict(format!(
                        "backups directory {} has mode {mode:04o} (must be 0700)",
                        backups_dir.display()
                    )));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let root_meta = fs::symlink_metadata(canonical_root).map_err(internal)?;
                let owner_writable = (root_meta.permissions().mode() & 0o200) != 0;
                let kernel_writable =
                    rustix::fs::access(canonical_root, rustix::fs::Access::WRITE_OK).is_ok();
                if !owner_writable || !kernel_writable {
                    return Err(Error::Conflict(format!(
                        "data directory {} is not writable; cannot create backups directory {}",
                        canonical_root.display(),
                        backups_dir.display()
                    )));
                }
            }
            Ok(())
        }
        Err(error) => Err(Error::Conflict(format!(
            "cannot inspect backups directory {}: {error}",
            backups_dir.display()
        ))),
    }
}

fn check_destination_prewrite(dest_dir: &Path, delta_dest: &Path) -> Result<()> {
    let dir_exists = fs::symlink_metadata(dest_dir).is_ok();
    let delta_exists = fs::symlink_metadata(delta_dest).is_ok();
    match (dir_exists, delta_exists) {
        (false, false) => Ok(()),
        (true, true) => Err(Error::Conflict(format!(
            "snapshot destination {} and revoke delta {} already exist; choose a different --name",
            dest_dir.display(),
            delta_dest.display()
        ))),
        (true, false) => Err(Error::Conflict(format!(
            "previous publish was interrupted: snapshot directory {} exists without revoke delta {} and cannot be used for restore; remove {} and re-run, or choose a different --name",
            dest_dir.display(),
            delta_dest.display(),
            dest_dir.display()
        ))),
        (false, true) => Err(Error::Conflict(format!(
            "previous publish was interrupted: revoke delta {} exists without snapshot directory {} and cannot be used for restore; remove {} and re-run, or choose a different --name",
            delta_dest.display(),
            dest_dir.display(),
            delta_dest.display()
        ))),
    }
}

fn prewalk_blobs(canonical_root: &Path) -> Result<()> {
    let blobs_root = canonical_root.join("blobs");
    let root_meta = match fs::symlink_metadata(&blobs_root) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(Error::Conflict(format!(
                "cannot inspect blobs directory {}: {error}",
                blobs_root.display()
            )));
        }
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(Error::Conflict(format!(
            "blobs path {} must be a real directory (not a symlink or file)",
            blobs_root.display()
        )));
    }
    backup_identity(&blobs_root, true).map_err(|_| {
        Error::Conflict(format!(
            "blobs directory {} has insecure owner or permissions",
            blobs_root.display()
        ))
    })?;

    let mut part_entries: Vec<_> = fs::read_dir(&blobs_root)
        .map_err(|e| {
            Error::Conflict(format!(
                "cannot read blobs directory {}: {e}",
                blobs_root.display()
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| {
            Error::Conflict(format!(
                "cannot read blobs directory {}: {e}",
                blobs_root.display()
            ))
        })?;
    part_entries.sort_by_key(|entry| entry.file_name());

    for part in part_entries {
        let part_path = part.path();
        let part_meta = fs::symlink_metadata(&part_path).map_err(|e| {
            Error::Conflict(format!(
                "cannot inspect blob entry {}: {e}",
                part_path.display()
            ))
        })?;
        if part_meta.file_type().is_symlink() || !part_meta.is_dir() {
            return Err(Error::Conflict(format!(
                "unexpected non-directory entry in blobs root: {}; ensure the service is stopped and, while holding the data-directory lock, remove {} and re-run",
                part_path.display(),
                part_path.display()
            )));
        }
        if part.file_name().to_str().is_none() {
            return Err(Error::Conflict(format!(
                "blob partition path is not valid UTF-8: {}",
                part_path.display()
            )));
        }
        backup_identity(&part_path, true).map_err(|_| {
            Error::Conflict(format!(
                "blob partition directory {} has insecure owner or permissions",
                part_path.display()
            ))
        })?;

        let mut file_entries: Vec<_> = fs::read_dir(&part_path)
            .map_err(|e| {
                Error::Conflict(format!(
                    "cannot read blob partition {}: {e}",
                    part_path.display()
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| {
                Error::Conflict(format!(
                    "cannot read blob partition {}: {e}",
                    part_path.display()
                ))
            })?;
        file_entries.sort_by_key(|entry| entry.file_name());

        for file in file_entries {
            let file_path = file.path();
            let file_meta = fs::symlink_metadata(&file_path).map_err(|e| {
                Error::Conflict(format!(
                    "cannot inspect blob file {}: {e}",
                    file_path.display()
                ))
            })?;
            if file_meta.file_type().is_symlink() || !file_meta.is_file() {
                return Err(Error::Conflict(format!(
                    "blob entry is not a regular file: {}; ensure the service is stopped and, while holding the data-directory lock, remove {} and re-run",
                    file_path.display(),
                    file_path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if file_meta.nlink() != 1 {
                    return Err(Error::Conflict(format!(
                        "hard-linked blob entry (nlink={}): {}; ensure the service is stopped and, while holding the data-directory lock, replace or remove {} and re-run",
                        file_meta.nlink(),
                        file_path.display(),
                        file_path.display()
                    )));
                }
            }
            backup_identity(&file_path, false).map_err(|_| {
                Error::Conflict(format!(
                    "blob file {} has insecure owner or permissions",
                    file_path.display()
                ))
            })?;
            let file_name = file.file_name();
            let Some(file_text) = file_name.to_str() else {
                return Err(Error::Conflict(format!(
                    "blob filename is not valid UTF-8: {}; ensure the service is stopped and, while holding the data-directory lock, remove {} and re-run",
                    file_path.display(),
                    file_path.display()
                )));
            };
            if !is_lower_hex_64(file_text) {
                return Err(Error::Conflict(format!(
                    "invalid or leftover blob filename {} (expected 64 lowercase hex characters): ensure the service is stopped and, while holding the data-directory lock, remove {} and re-run",
                    file_path.display(),
                    file_path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Enrich a `mount_gate` refusal with the exact offending path under `blobs/`
/// or `data_dir` without mutating any files (`plan2:AM-59`, `plan2:A1-21`).
pub fn enrich_mount_gate_error(data_dir: &Path, base: &str) -> String {
    if !base.contains("data_directory_insecure") {
        return base.to_owned();
    }
    if let Err(blob_error) = prewalk_blobs(data_dir) {
        return format!("{base}: {blob_error}");
    }
    format!("{base}: {}", data_dir.display())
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
    mut after_ns_hook: Option<&mut NamespaceBackfillHook>,
) -> Result<Vec<String>> {
    if missing_namespaces.is_empty() {
        return Ok(Vec::new());
    }
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await.map_err(internal)?;

    let mut inserted = Vec::with_capacity(missing_namespaces.len());
    for (idx, ns) in missing_namespaces.iter().enumerate() {
        let inserted_row = insert_level0_revoke_watermark(&mut tx, ns).await?;
        if !inserted_row {
            continue;
        }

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

        if let Some(hook) = after_ns_hook.as_deref_mut()
            && let Err(error) = hook(idx + 1, ns)
        {
            tx.rollback().await.map_err(internal)?;
            return Err(error);
        }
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

fn check_checkpoint_result(busy: i64, db_path: &Path) -> Result<()> {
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
            "wal file {} remained non-empty ({} bytes) after wal_checkpoint(TRUNCATE)",
            wal_path.display(),
            meta.len()
        )));
    }
    Ok(())
}

async fn checkpoint_wal_truncate(
    conn: &mut SqliteConnection,
    db_path: &Path,
    after_checkpoint_hook: Option<SnapshotPathHook>,
) -> Result<()> {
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
    if busy == 0
        && let Some(hook) = after_checkpoint_hook
    {
        hook(db_path)?;
    }
    check_checkpoint_result(busy, db_path)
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
    if migrations.iter().any(|m| m.version >= 9) {
        return Err(Error::Conflict(
            "this database is already Phase 2; upgrade-snapshot is only for Phase-1 databases; use backup.create for backups".into(),
        ));
    }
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
    match fs::symlink_metadata(&source) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        Ok(_) => {
            return Err(Error::Conflict(format!(
                "blobs path {} must be a real directory",
                source.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(internal(error)),
    }
    backup_identity(&source, true)?;
    let target_root = temp.join("blobs");
    let mut entries = Vec::new();
    let mut parts = tokio::fs::read_dir(&source).await.map_err(internal)?;
    while let Some(part) = parts.next_entry().await.map_err(internal)? {
        let part_path = part.path();
        let part_meta = fs::symlink_metadata(&part_path).map_err(internal)?;
        if part_meta.file_type().is_symlink() || !part_meta.is_dir() {
            return Err(Error::Conflict(format!(
                "unexpected non-directory in blob root: {}",
                part_path.display()
            )));
        }
        let part_name = part.file_name();
        let part_text = part_name
            .to_str()
            .ok_or_else(|| Error::Invalid("blob partition path is not UTF-8".into()))?;
        let target_part = target_root.join(&part_name);
        backup_identity(&part_path, true)?;
        let mut files = tokio::fs::read_dir(&part_path).await.map_err(internal)?;
        while let Some(file) = files.next_entry().await.map_err(internal)? {
            let file_path = file.path();
            let file_meta = fs::symlink_metadata(&file_path).map_err(internal)?;
            if file_meta.file_type().is_symlink() || !file_meta.is_file() {
                return Err(Error::Conflict(format!(
                    "blob entry is not a regular file: {}",
                    file_path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if file_meta.nlink() != 1 {
                    return Err(Error::Conflict(format!(
                        "hard-linked blob is not a snapshot member: {}",
                        file_path.display()
                    )));
                }
            }
            let file_name = file.file_name();
            let file_text = file_name
                .to_str()
                .ok_or_else(|| Error::Invalid("blob path is not UTF-8".into()))?;
            if !is_lower_hex_64(file_text) {
                return Err(Error::Conflict(format!(
                    "invalid blob filename: {}",
                    file_path.display()
                )));
            }
            let relative = format!("blobs/{part_text}/{file_text}");
            let bytes = tokio::fs::read(&file_path).await.map_err(internal)?;
            let digest = hash(&bytes);
            if digest != file_text {
                return Err(Error::Conflict(format!(
                    "blob filename digest mismatch: {}",
                    file_path.display()
                )));
            }
            if !target_root.exists() {
                create_backup_dir(&target_root)?;
            }
            if !target_part.exists() {
                create_backup_dir(&target_part)?;
            }
            backup_identity(&file_path, false)?;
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

#[cfg(test)]
mod tests {
    use super::check_checkpoint_result;

    #[test]
    fn check_checkpoint_result_refuses_busy_even_when_wal_is_absent_or_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("rsia.sqlite3");
        std::fs::write(&db_path, b"").expect("write db");
        assert!(check_checkpoint_result(0, &db_path).is_ok());
        assert!(check_checkpoint_result(1, &db_path).is_err());

        let wal_path = dir.path().join("rsia.sqlite3-wal");
        std::fs::write(&wal_path, b"").expect("write empty wal");
        assert!(check_checkpoint_result(0, &db_path).is_ok());
        assert!(check_checkpoint_result(1, &db_path).is_err());

        std::fs::write(&wal_path, b"non-empty").expect("write non-empty wal");
        assert!(check_checkpoint_result(0, &db_path).is_err());
    }
}
