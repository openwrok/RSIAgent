//! Read-only Phase-1 upgrade scanner for `rsia upgrade-snapshot`
//! (`plan2:AM-59`, `plan2:D-119`, `plan2:A1-21`).
//!
//! Opens the database strictly read-only without running migrations, without
//! calling `Store::open`, and without creating sidecar files when an unopened
//! WAL database has no `-wal` or `-shm`. All detected hard blockers and
//! advisories are collected in a single pass instead of stopping at the first.

use crate::capacity::{count_events_unindexed, count_external_services, count_skills_unindexed};
use crate::lifecycle::{is_unopened_wal_database, parse_strict_json};
use crate::occurrence::occurrence_floor_millis;
use crate::revocation::{registered_source_in_tx, valid_service_run_source};
use crate::{
    LocalPermissionTarget, MANAGEMENT_JOB_V1_SCHEMA, MANAGEMENT_JOB_V2_SCHEMA, REDACTED_SCHEMA,
    check_local_permissions,
};
use evo_core::capacity::CapacityItem;
use evo_core::clock::Clock;
use evo_core::evidence::RevocableSourceKind;
use evo_core::{Error, Role, hash, identifier};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{
    ConnectOptions, Connection, Row, Sqlite, SqliteConnection, Transaction,
    sqlite::SqliteConnectOptions,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

/// Last Phase-1 kernel migration version (migrations 0001..=0008, excluding 0003).
const PHASE1_MAX_MIGRATION_VERSION: i64 = 8;
const RESTORE_RECEIPT_FILE: &str = "restore.json";
const RESTORE_ADMISSION_FILE: &str = "restore.admission.json";
const RESTORE_ADMISSION_SCHEMA: &str = "rsia.restore_admission.v1";
const RESTORE_RECEIPT_SCOPE: &str = "local_only_not_for_export";
const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
const PROFILE_POINTER_SCHEMA: &str = "rsia.profile_pointer.v1";
const PROFILE_SELECTION_SCHEMA: &str = "rsia.formal_profile_selection.v1";
const FROZEN_PROFILE_V1_SCHEMA: &str = "rsia.frozen_compiler_profile.v1";
const FROZEN_PROFILE_V2_SCHEMA: &str = "rsia.frozen_compiler_profile.v2";
const SOURCE_REVOKE_OPERATION: &str = "source.revoke";
const FK_VIOLATION_SAMPLE_LIMIT: usize = 8;

/// Structured output of the read-only upgrade scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct UpgradeScanReport {
    /// Hard refusals that block upgrade (exit code 1).
    pub hard_blockers: Vec<UpgradeHardBlocker>,
    /// Namespaces with persisted state that lack a `revoke_watermark` row and
    /// have zero hard-refusal traces; eligible for level-0 watermark backfill.
    pub namespaces_needing_level0_watermark: Vec<String>,
    /// External-service slot headroom and estimated upgrade demand (advisory only).
    pub external_services: Option<ExternalServicesHeadroom>,
    /// Advisory notices when `Event` or `Skill` capacity is already at cap.
    pub capacity_full_advisories: Vec<CapacityFullAdvisory>,
    /// Additional non-blocking advisories (e.g., clock behind storage).
    pub advisories: Vec<UpgradeAdvisory>,
}

impl UpgradeScanReport {
    pub fn has_hard_blockers(&self) -> bool {
        !self.hard_blockers.is_empty()
    }
}

/// Hard-refusal finding reported by [`scan_upgrade_directory`] /
/// [`scan_upgrade_connection`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum UpgradeHardBlocker {
    LocalPermissions {
        detail: String,
    },
    DatabaseMissingOrInvalid {
        detail: String,
    },
    RestoreNotAdmitted {
        detail: String,
    },
    DatabaseOpenFailed {
        detail: String,
    },
    IntegrityCheckFailed {
        detail: String,
    },
    ForeignKeyCheckFailed {
        violation_count: usize,
        sample: Vec<String>,
    },
    MigrationLedgerMismatch {
        detail: String,
        installed_versions: Vec<i64>,
        expected_versions: Vec<i64>,
    },
    OccurrenceTimeColumnInvalid {
        detail: String,
    },
    MissingWatermarkHasTombstone {
        namespace: String,
    },
    MissingWatermarkHasCleanupRows {
        namespace: String,
        tables: Vec<String>,
    },
    MissingWatermarkHasRedactedObject {
        namespace: String,
    },
    MissingWatermarkHasSucceededRevokeJob {
        namespace: String,
        job_ids: Vec<String>,
    },
    MissingWatermarkAuditChainInvalid {
        namespace: String,
        detail: String,
    },
    NonTerminalManagementJob {
        namespace: String,
        job_id: String,
        operation: String,
        state: String,
    },
    OpenBudgetExecution {
        billing_scope: String,
        call_id: String,
        state: String,
    },
    RunServiceRunIdCollision {
        namespace: String,
        id: String,
    },
}

/// External-services slot summary (`plan2:AM-59`, `plan2:D-119`). Advisory only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExternalServicesHeadroom {
    pub used: u64,
    pub remaining: u64,
    pub limit: u64,
    pub expected: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shortage_advisory: Option<String>,
}

/// Advisory emitted when `Event` or `Skill` capacity is already at cap
/// (`plan2:D-119`, `plan2:A1-21`). Never blocks or alters exit code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapacityFullAdvisory {
    pub item: String,
    pub used: u64,
    pub limit: u64,
    pub upgrade_effect: String,
    pub remediation: String,
}

/// Non-blocking operational advisory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum UpgradeAdvisory {
    ClockBehindStorage { floor_ms: i64, now_ms: i64 },
}

/// Run the full read-only hard-blocker and advisory scan against `data_dir`
/// using the current process wall clock.
pub async fn scan_upgrade_directory(data_dir: &Path) -> UpgradeScanReport {
    let now_ms = Clock::process().millis().unwrap_or(0);
    scan_upgrade_directory_at(data_dir, now_ms).await
}

/// Run the full read-only hard-blocker and advisory scan against `data_dir`
/// using an explicit reference clock `now_ms` (Unix milliseconds).
pub async fn scan_upgrade_directory_at(data_dir: &Path, now_ms: i64) -> UpgradeScanReport {
    let mut report = UpgradeScanReport::default();
    let db_path = data_dir.join("rsia.sqlite3");

    if let Err(error) = check_local_permissions(LocalPermissionTarget::Database(&db_path)) {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::LocalPermissions {
                detail: error.to_string(),
            });
    }

    if let Err(detail) = check_restore_admission(data_dir) {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::RestoreNotAdmitted { detail });
    }

    match fs::symlink_metadata(&db_path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::DatabaseMissingOrInvalid {
                    detail: format!("{} is not a regular file", db_path.display()),
                });
            return report;
        }
        Err(error) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::DatabaseMissingOrInvalid {
                    detail: format!("cannot stat {}: {error}", db_path.display()),
                });
            return report;
        }
    }

    let options = SqliteConnectOptions::new()
        .filename(&db_path)
        .read_only(true)
        .immutable(is_unopened_wal_database(&db_path))
        .create_if_missing(false)
        .busy_timeout(Duration::from_secs(5))
        .disable_statement_logging();

    let mut connection = match options.connect().await {
        Ok(conn) => conn,
        Err(error) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::DatabaseOpenFailed {
                    detail: format!("cannot open {} read-only: {error}", db_path.display()),
                });
            return report;
        }
    };

    let db_report = scan_upgrade_connection(&mut connection, now_ms).await;
    let _ = connection.close().await;

    report.hard_blockers.extend(db_report.hard_blockers);
    report.namespaces_needing_level0_watermark = db_report.namespaces_needing_level0_watermark;
    report.external_services = db_report.external_services;
    report.capacity_full_advisories = db_report.capacity_full_advisories;
    report.advisories.extend(db_report.advisories);
    report
}

/// Run the database-level read-only hard-blocker and advisory scan over an
/// existing SQLite connection. Enforces `PRAGMA query_only = ON`.
pub async fn scan_upgrade_connection(
    connection: &mut SqliteConnection,
    now_ms: i64,
) -> UpgradeScanReport {
    let mut report = UpgradeScanReport::default();

    if let Err(error) = sqlx::query("PRAGMA query_only = ON")
        .execute(&mut *connection)
        .await
    {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::DatabaseOpenFailed {
                detail: format!("cannot enforce PRAGMA query_only=ON: {error}"),
            });
        return report;
    }

    // Check occurrence-time columns & clock floor before opening the transaction.
    match occurrence_floor_millis(connection).await {
        Ok(Some(floor_ms)) if now_ms < floor_ms => {
            report
                .advisories
                .push(UpgradeAdvisory::ClockBehindStorage { floor_ms, now_ms });
        }
        Ok(_) => {}
        Err(Error::OccurrenceTimeColumnInvalid) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::OccurrenceTimeColumnInvalid {
                    detail: "one or more registered occurrence-time columns hold invalid values"
                        .into(),
                });
        }
        Err(error) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::OccurrenceTimeColumnInvalid {
                    detail: format!("occurrence-time floor check failed: {error}"),
                });
        }
    }

    let mut tx = match connection.begin().await {
        Ok(tx) => tx,
        Err(error) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::DatabaseOpenFailed {
                    detail: format!("cannot begin read transaction: {error}"),
                });
            return report;
        }
    };

    check_integrity(&mut tx, &mut report).await;
    check_foreign_keys(&mut tx, &mut report).await;

    let tables = existing_tables(&mut tx).await;
    check_phase1_migrations(&mut tx, &tables, &mut report).await;
    check_watermarks_and_backfill_criteria(&mut tx, &tables, &mut report).await;
    check_non_terminal_management_jobs(&mut tx, &tables, &mut report).await;
    check_open_budget_executions(&mut tx, &tables, &mut report).await;
    check_run_service_run_collisions(&mut tx, &tables, &mut report).await;
    check_external_services_and_capacity_full(&mut tx, &tables, &mut report).await;

    let _ = tx.rollback().await;
    report
}

fn check_restore_admission(data_dir: &Path) -> std::result::Result<(), String> {
    let receipt_path = data_dir.join(RESTORE_RECEIPT_FILE);
    match fs::symlink_metadata(&receipt_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!("cannot inspect {RESTORE_RECEIPT_FILE}: {error}"));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(format!("{RESTORE_RECEIPT_FILE} is not a regular file"));
        }
        Ok(_) => {}
    }

    let receipt_bytes = read_small_regular(&receipt_path, RESTORE_RECEIPT_FILE)?;
    let receipt_sha256 = hash(&receipt_bytes);

    let admission_path = data_dir.join(RESTORE_ADMISSION_FILE);
    match fs::symlink_metadata(&admission_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(
                "restored data directory has restore.json without restore.admission.json".into(),
            );
        }
        Err(error) => {
            return Err(format!("cannot inspect {RESTORE_ADMISSION_FILE}: {error}"));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(format!("{RESTORE_ADMISSION_FILE} is not a regular file"));
        }
        Ok(_) => {}
    }

    let admission_bytes = read_small_regular(&admission_path, RESTORE_ADMISSION_FILE)?;
    let admission_text = std::str::from_utf8(&admission_bytes)
        .map_err(|_| format!("{RESTORE_ADMISSION_FILE} is not valid UTF-8"))?;
    let value = parse_strict_json(admission_text)
        .map_err(|error| format!("{RESTORE_ADMISSION_FILE} is invalid JSON: {error}"))?;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AdmissionFields {
        schema_version: String,
        receipt_sha256: String,
        #[allow(dead_code)]
        anchor_path_local_only: String,
        #[allow(dead_code)]
        verified_facts_digest: String,
        #[allow(dead_code)]
        namespaces: Vec<String>,
        admitted_at: i64,
        scope: String,
    }

    let admission: AdmissionFields = serde_json::from_value(value)
        .map_err(|error| format!("{RESTORE_ADMISSION_FILE} has invalid shape: {error}"))?;
    if admission.schema_version != RESTORE_ADMISSION_SCHEMA {
        return Err(format!(
            "{RESTORE_ADMISSION_FILE} has unexpected schema_version"
        ));
    }
    if admission.scope != RESTORE_RECEIPT_SCOPE {
        return Err(format!("{RESTORE_ADMISSION_FILE} has unexpected scope"));
    }
    if admission.admitted_at < 0 {
        return Err(format!("{RESTORE_ADMISSION_FILE} has negative admitted_at"));
    }
    if admission.receipt_sha256 != receipt_sha256 {
        return Err("restore.admission.json receipt_sha256 does not match restore.json".into());
    }
    Ok(())
}

fn read_small_regular(path: &Path, label: &str) -> std::result::Result<Vec<u8>, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("cannot open {label}: {e}"))?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_RECEIPT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {label}: {e}"))?;
    if buf.len() as u64 > MAX_RECEIPT_BYTES {
        return Err(format!("{label} exceeds {MAX_RECEIPT_BYTES} bytes"));
    }
    Ok(buf)
}

async fn existing_tables(tx: &mut Transaction<'_, Sqlite>) -> BTreeSet<String> {
    sqlx::query_scalar::<_, String>("SELECT name FROM sqlite_schema WHERE type='table'")
        .fetch_all(&mut **tx)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect()
}

async fn check_integrity(tx: &mut Transaction<'_, Sqlite>, report: &mut UpgradeScanReport) {
    match sqlx::query_scalar::<_, String>("PRAGMA integrity_check")
        .fetch_all(&mut **tx)
        .await
    {
        Ok(rows) if rows.len() == 1 && rows[0] == "ok" => {}
        Ok(rows) => {
            let first = rows.first().map(String::as_str).unwrap_or("empty result");
            report
                .hard_blockers
                .push(UpgradeHardBlocker::IntegrityCheckFailed {
                    detail: first.chars().take(200).collect(),
                });
        }
        Err(error) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::IntegrityCheckFailed {
                    detail: format!("PRAGMA integrity_check failed: {error}"),
                });
        }
    }
}

async fn check_foreign_keys(tx: &mut Transaction<'_, Sqlite>, report: &mut UpgradeScanReport) {
    match sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&mut **tx)
        .await
    {
        Ok(rows) if rows.is_empty() => {}
        Ok(rows) => {
            let sample = rows
                .iter()
                .take(FK_VIOLATION_SAMPLE_LIMIT)
                .map(|row| {
                    let table: String = row.try_get(0).unwrap_or_else(|_| "?".into());
                    let rowid: Option<i64> = row.try_get(1).ok();
                    let parent: String = row.try_get(2).unwrap_or_else(|_| "?".into());
                    format!("{table}(rowid={rowid:?})->{parent}")
                })
                .collect();
            report
                .hard_blockers
                .push(UpgradeHardBlocker::ForeignKeyCheckFailed {
                    violation_count: rows.len(),
                    sample,
                });
        }
        Err(error) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::ForeignKeyCheckFailed {
                    violation_count: 1,
                    sample: vec![format!("PRAGMA foreign_key_check failed: {error}")],
                });
        }
    }
}

async fn check_phase1_migrations(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    report: &mut UpgradeScanReport,
) {
    let compiled = sqlx::migrate!("./migrations");
    let expected: Vec<(i64, Vec<u8>)> = compiled
        .iter()
        .filter(|m| m.version <= PHASE1_MAX_MIGRATION_VERSION)
        .map(|m| (m.version, m.checksum.as_ref().to_vec()))
        .collect();
    let expected_versions: Vec<i64> = expected.iter().map(|(v, _)| *v).collect();

    if !tables.contains("_sqlx_migrations") {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::MigrationLedgerMismatch {
                detail: "_sqlx_migrations table is absent".into(),
                installed_versions: Vec::new(),
                expected_versions,
            });
        return;
    }

    let rows = match sqlx::query(
        "SELECT version, checksum, success IS 1 AS ok FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut **tx)
    .await
    {
        Ok(rows) => rows,
        Err(error) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::MigrationLedgerMismatch {
                    detail: format!("cannot read _sqlx_migrations: {error}"),
                    installed_versions: Vec::new(),
                    expected_versions,
                });
            return;
        }
    };

    let mut installed_versions = Vec::with_capacity(rows.len());
    let mut installed_map: BTreeMap<i64, (Vec<u8>, bool)> = BTreeMap::new();
    for row in rows {
        let version: i64 = match row.try_get("version") {
            Ok(v) => v,
            Err(error) => {
                report
                    .hard_blockers
                    .push(UpgradeHardBlocker::MigrationLedgerMismatch {
                        detail: format!("invalid _sqlx_migrations.version: {error}"),
                        installed_versions,
                        expected_versions,
                    });
                return;
            }
        };
        let checksum: Vec<u8> = row.try_get("checksum").unwrap_or_default();
        let ok: bool = row.try_get::<i64, _>("ok").unwrap_or(0) == 1;
        installed_versions.push(version);
        installed_map.insert(version, (checksum, ok));
    }

    let mut problems = Vec::new();
    let failed: Vec<i64> = installed_map
        .iter()
        .filter_map(|(v, (_, ok))| (!ok).then_some(*v))
        .collect();
    if !failed.is_empty() {
        problems.push(format!("failed migrations: {failed:?}"));
    }

    let missing: Vec<i64> = expected_versions
        .iter()
        .copied()
        .filter(|v| !installed_map.contains_key(v))
        .collect();
    if !missing.is_empty() {
        problems.push(format!("missing Phase-1 migrations: {missing:?}"));
    }

    let extra: Vec<i64> = installed_versions
        .iter()
        .copied()
        .filter(|v| !expected_versions.contains(v))
        .collect();
    if !extra.is_empty() {
        problems.push(format!(
            "unexpected migrations beyond Phase-1 set: {extra:?}"
        ));
    }

    let mut bad_checksums = Vec::new();
    for (version, exp_sum) in &expected {
        if let Some((saved_sum, _)) = installed_map.get(version)
            && saved_sum != exp_sum
        {
            bad_checksums.push(*version);
        }
    }
    if !bad_checksums.is_empty() {
        problems.push(format!("migration checksum mismatch: {bad_checksums:?}"));
    }

    if !problems.is_empty() {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::MigrationLedgerMismatch {
                detail: problems.join("; "),
                installed_versions,
                expected_versions,
            });
    }
}

async fn check_watermarks_and_backfill_criteria(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    report: &mut UpgradeScanReport,
) {
    let mut active_namespaces = BTreeSet::<String>::new();
    for table in ["objects", "audit", "root_budget_namespaces"] {
        if !tables.contains(table) {
            continue;
        }
        // Audited: `table` is selected strictly from the constant array above.
        if let Ok(rows) = sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT namespace FROM {table}"
        )))
        .fetch_all(&mut **tx)
        .await
        {
            active_namespaces.extend(rows);
        }
    }

    let existing_watermarks: BTreeSet<String> = if tables.contains("revoke_watermark") {
        sqlx::query_scalar::<_, String>("SELECT namespace FROM revoke_watermark")
            .fetch_all(&mut **tx)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect()
    } else {
        BTreeSet::new()
    };

    for ns in active_namespaces.difference(&existing_watermarks) {
        let mut ns_hard_refused = false;

        // Hard refusal 1: revocation tombstone in this namespace.
        if tables.contains("objects") {
            let has_tombstone: i64 = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE namespace=? AND kind='tombstone')",
            )
            .bind(ns)
            .fetch_one(&mut **tx)
            .await
            .unwrap_or(1);
            if has_tombstone != 0 {
                ns_hard_refused = true;
                report
                    .hard_blockers
                    .push(UpgradeHardBlocker::MissingWatermarkHasTombstone {
                        namespace: ns.clone(),
                    });
            }
        }

        // Hard refusal 2: any row in the three revoke cleanup tables for this namespace.
        let mut cleanup_tables = Vec::new();
        for cleanup_table in [
            "revoke_cleanup_jobs",
            "revoke_cleanup_frontier",
            "revoke_cleanup_events",
        ] {
            if !tables.contains(cleanup_table) {
                continue;
            }
            // Audited: `cleanup_table` comes strictly from the constant array above.
            let present: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT EXISTS(SELECT 1 FROM {cleanup_table} WHERE namespace=?)"
            )))
            .bind(ns)
            .fetch_one(&mut **tx)
            .await
            .unwrap_or(1);
            if present != 0 {
                cleanup_tables.push(cleanup_table.to_owned());
            }
        }
        if !cleanup_tables.is_empty() {
            ns_hard_refused = true;
            report
                .hard_blockers
                .push(UpgradeHardBlocker::MissingWatermarkHasCleanupRows {
                    namespace: ns.clone(),
                    tables: cleanup_tables,
                });
        }

        // Hard refusal 3: `objects.body` top-level `schema_version == "rsia.redacted.v1"`
        // (strictly `objects` only, never `root_budget_calls`).
        if tables.contains("objects") {
            let candidates: Vec<String> = sqlx::query_scalar(
                "SELECT body FROM objects WHERE namespace=? AND body LIKE '%rsia.redacted.v1%'",
            )
            .bind(ns)
            .fetch_all(&mut **tx)
            .await
            .unwrap_or_default();
            let has_redacted = candidates.iter().any(|raw| {
                parse_strict_json(raw).ok().is_some_and(|value| {
                    value
                        .as_object()
                        .and_then(|obj| obj.get("schema_version"))
                        .and_then(Value::as_str)
                        == Some(REDACTED_SCHEMA)
                })
            });
            if has_redacted {
                ns_hard_refused = true;
                report
                    .hard_blockers
                    .push(UpgradeHardBlocker::MissingWatermarkHasRedactedObject {
                        namespace: ns.clone(),
                    });
            }
        }

        // Hard refusal 4: succeeded `source.revoke` management job in this namespace.
        if tables.contains("objects") {
            let rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT id, body FROM objects WHERE namespace=? AND kind='job' ORDER BY id",
            )
            .bind(ns)
            .fetch_all(&mut **tx)
            .await
            .unwrap_or_default();
            let mut revoke_jobs = Vec::new();
            for (job_id, raw) in rows {
                if let Some((op, state)) = parse_management_job_op_and_state(&raw)
                    && op == SOURCE_REVOKE_OPERATION
                    && state == "succeeded"
                {
                    revoke_jobs.push(job_id);
                }
            }
            if !revoke_jobs.is_empty() {
                ns_hard_refused = true;
                report.hard_blockers.push(
                    UpgradeHardBlocker::MissingWatermarkHasSucceededRevokeJob {
                        namespace: ns.clone(),
                        job_ids: revoke_jobs,
                    },
                );
            }
        }

        // Hard refusal 5: audit chain verification failed in this namespace.
        if tables.contains("audit")
            && let Err(detail) = verify_namespace_audit_chain_in_tx(tx, ns).await
        {
            ns_hard_refused = true;
            report
                .hard_blockers
                .push(UpgradeHardBlocker::MissingWatermarkAuditChainInvalid {
                    namespace: ns.clone(),
                    detail,
                });
        }

        if !ns_hard_refused {
            report.namespaces_needing_level0_watermark.push(ns.clone());
        }
    }
}

async fn verify_namespace_audit_chain_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
) -> std::result::Result<(), String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AuditPayload<'a> {
        #[serde(borrow)]
        actor: std::borrow::Cow<'a, str>,
        #[allow(dead_code)]
        role: Role,
        #[allow(dead_code)]
        #[serde(borrow)]
        operation: std::borrow::Cow<'a, str>,
        #[allow(dead_code)]
        #[serde(borrow)]
        entity: std::borrow::Cow<'a, str>,
        timestamp: i64,
    }

    let rows = sqlx::query(
        "SELECT seq, typeof(payload) AS payload_type, CAST(payload AS BLOB) AS payload_blob,
                previous_hash, digest
         FROM audit WHERE namespace=? ORDER BY seq",
    )
    .bind(namespace)
    .fetch_all(&mut **tx)
    .await
    .map_err(|error| format!("cannot read audit rows: {error}"))?;

    let mut previous = String::new();
    let mut last_seq: i64 = 0;
    for row in rows {
        let seq: i64 = row
            .try_get("seq")
            .map_err(|e| format!("invalid audit seq: {e}"))?;
        let payload_type: String = row
            .try_get("payload_type")
            .map_err(|e| format!("invalid audit payload type: {e}"))?;
        let payload_blob: Vec<u8> = row
            .try_get("payload_blob")
            .map_err(|e| format!("invalid audit payload blob: {e}"))?;
        let prev: String = row
            .try_get("previous_hash")
            .map_err(|e| format!("invalid audit previous_hash: {e}"))?;
        let digest: String = row
            .try_get("digest")
            .map_err(|e| format!("invalid audit digest: {e}"))?;

        if seq <= last_seq || payload_type != "text" || payload_blob.is_empty() {
            return Err(format!(
                "audit row seq={seq} has invalid sequence or payload type"
            ));
        }
        if prev != previous {
            return Err(format!("audit chain previous_hash mismatch at seq={seq}"));
        }
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(format!("audit digest malformed at seq={seq}"));
        }
        let mut authenticated = Vec::with_capacity(prev.len() + 1 + payload_blob.len());
        authenticated.extend_from_slice(prev.as_bytes());
        authenticated.push(b'\n');
        authenticated.extend_from_slice(&payload_blob);
        if hash(&authenticated) != digest {
            return Err(format!("audit digest mismatch at seq={seq}"));
        }
        let payload: AuditPayload<'_> = serde_json::from_slice(&payload_blob)
            .map_err(|error| format!("audit payload parse failed at seq={seq}: {error}"))?;
        if payload.timestamp < 0 || identifier(payload.actor.as_ref()).is_err() {
            return Err(format!(
                "audit payload invalid actor or timestamp at seq={seq}"
            ));
        }
        previous = digest;
        last_seq = seq;
    }
    Ok(())
}

fn parse_management_job_op_and_state(raw: &str) -> Option<(String, String)> {
    let value = match parse_strict_json(raw) {
        Ok(value) => value,
        Err(_) => {
            return (raw.contains(MANAGEMENT_JOB_V1_SCHEMA)
                || raw.contains(MANAGEMENT_JOB_V2_SCHEMA))
            .then(|| ("<unparseable>".to_owned(), "<unparseable>".to_owned()));
        }
    };
    let obj = value.as_object()?;
    let schema = obj.get("schema_version").and_then(Value::as_str)?;
    if schema != MANAGEMENT_JOB_V1_SCHEMA && schema != MANAGEMENT_JOB_V2_SCHEMA {
        return None;
    }
    let operation = obj
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>")
        .to_owned();
    let state = obj
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>")
        .to_owned();
    Some((operation, state))
}

async fn check_non_terminal_management_jobs(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    report: &mut UpgradeScanReport,
) {
    if !tables.contains("objects") {
        return;
    }
    let rows: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT namespace, id, body FROM objects WHERE kind='job' ORDER BY namespace, id",
    )
    .fetch_all(&mut **tx)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return,
    };

    for (namespace, job_id, raw) in rows {
        let Some((operation, state)) = parse_management_job_op_and_state(&raw) else {
            continue;
        };
        if !matches!(
            state.as_str(),
            "succeeded" | "failed" | "cancelled" | "blocked"
        ) {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::NonTerminalManagementJob {
                    namespace,
                    job_id,
                    operation,
                    state,
                });
        }
    }
}

async fn check_open_budget_executions(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    report: &mut UpgradeScanReport,
) {
    if !tables.contains("root_budget_calls") {
        return;
    }
    // Exact union of the three open-execution states from plan2:D-119 #5
    // (including formal execution calls whose lease has not expired).
    let rows: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT billing_scope, call_id, state
         FROM root_budget_calls
         WHERE state = 'dispatched'
            OR (state = 'uncertain' AND dispatch_id IS NOT NULL AND execution_closed = 0)
            OR (state = 'finalized' AND execution_closed = 0)
         ORDER BY billing_scope, call_id",
    )
    .fetch_all(&mut **tx)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return,
    };

    for (billing_scope, call_id, state) in rows {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::OpenBudgetExecution {
                billing_scope,
                call_id,
                state,
            });
    }
}

async fn check_run_service_run_collisions(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    report: &mut UpgradeScanReport,
) {
    if !tables.contains("objects") || !tables.contains("dependencies") {
        return;
    }
    let candidates: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT r.namespace, r.id, a.body
         FROM objects r
         JOIN objects a
           ON a.namespace = r.namespace AND a.kind = 'artifact' AND a.id = r.id
         WHERE r.kind = 'run'
         ORDER BY r.namespace, r.id",
    )
    .fetch_all(&mut **tx)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return,
    };

    for (namespace, id, artifact_body) in candidates {
        let Ok(artifact_value) = parse_strict_json(&artifact_body) else {
            continue;
        };
        let is_service_run = valid_service_run_source(tx, &namespace, &id, &artifact_value)
            .await
            .unwrap_or(false);
        if !is_service_run {
            continue;
        }
        let is_trusted_run =
            registered_source_in_tx(tx, &namespace, RevocableSourceKind::TrustedRun, &id)
                .await
                .unwrap_or(false);
        if is_trusted_run {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::RunServiceRunIdCollision { namespace, id });
        }
    }
}

async fn check_external_services_and_capacity_full(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    report: &mut UpgradeScanReport,
) {
    if !tables.contains("objects") {
        return;
    }

    // 1. External services headroom (limit = 50) + expected upgrade demand per
    //    active formal release pointer.
    let limit = CapacityItem::ExternalService.limit();
    if let Ok(used) = count_external_services(tx).await {
        let remaining = limit.saturating_sub(used);
        let expected = estimate_external_services_needed(tx).await;
        let shortage_advisory = (remaining < expected).then(|| {
            format!(
                "external_services remaining ({remaining}) is below expected upgrade demand ({expected}) against limit {limit}"
            )
        });
        report.external_services = Some(ExternalServicesHeadroom {
            used,
            remaining,
            limit,
            expected,
            shortage_advisory,
        });
    }

    // 2. Event and Skill capacity-full advisories (plan2:D-119 #5, plan2:A1-21).
    let event_limit = CapacityItem::Event.limit();
    if let Ok(event_used) = count_events_unindexed(tx).await
        && event_used >= event_limit
    {
        report.capacity_full_advisories.push(CapacityFullAdvisory {
            item: "Event".into(),
            used: event_used,
            limit: event_limit,
            upgrade_effect: "This upgrade will not allow the instance to accept new runs.".into(),
            remediation: "Event has no archive path; free slots by revoking unused event/import sources and running revocation cleanup to completion, or migrate to a new instance if slots cannot be freed.".into(),
        });
    }

    let skill_limit = CapacityItem::Skill.limit();
    if let Ok(skill_used) = count_skills_unindexed(tx).await
        && skill_used >= skill_limit
    {
        report.capacity_full_advisories.push(CapacityFullAdvisory {
            item: "Skill".into(),
            used: skill_used,
            limit: skill_limit,
            upgrade_effect: "This upgrade will not allow the instance to accept new runs.".into(),
            remediation: "Skill has no archive path; free slots by revoking unused skill sources and running revocation cleanup to completion, or migrate to a new instance if slots cannot be freed.".into(),
        });
    }
}

async fn estimate_external_services_needed(tx: &mut Transaction<'_, Sqlite>) -> u64 {
    let pointers: Vec<(String, String)> = match sqlx::query_as(
        "SELECT namespace, body FROM objects WHERE kind='pointer' ORDER BY namespace, id",
    )
    .fetch_all(&mut **tx)
    .await
    {
        Ok(rows) => rows,
        Err(_) => return 0,
    };

    let mut expected = 0u64;
    for (namespace, raw) in pointers {
        let Ok(value) = parse_strict_json(&raw) else {
            continue;
        };
        if value.get("schema_version").and_then(Value::as_str) != Some(PROFILE_POINTER_SCHEMA) {
            continue;
        }
        let Some(active_release_id) = value
            .get("active_release_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        let Some(profile_id) = value
            .get("profile_id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        // Verify the active release record exists and is not redacted.
        let release_raw: Option<String> = sqlx::query_scalar(
            "SELECT body FROM objects WHERE namespace=? AND kind='release' AND id=?",
        )
        .bind(&namespace)
        .bind(active_release_id)
        .fetch_optional(&mut **tx)
        .await
        .ok()
        .flatten();
        let release_active = release_raw.as_deref().is_some_and(|raw| {
            parse_strict_json(raw).ok().is_some_and(|v| {
                v.get("schema_version").and_then(Value::as_str) != Some(REDACTED_SCHEMA)
            })
        });
        if !release_active {
            continue;
        }

        // +1 provider registration for every pointer with an active formal release.
        expected = expected.saturating_add(1);

        // +1 meter registration when that pointer's frozen profile carries
        // `resource_instrumentation_id`.
        if profile_has_resource_meter(tx, &namespace, profile_id).await {
            expected = expected.saturating_add(1);
        }
    }
    expected
}

async fn profile_has_resource_meter(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    profile_id: &str,
) -> bool {
    let selection_id = format!("formal-profile-{profile_id}");
    let selection_raw: Option<String> = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
    )
    .bind(namespace)
    .bind(&selection_id)
    .fetch_optional(&mut **tx)
    .await
    .ok()
    .flatten();
    let Some(registration_id) = selection_raw.as_deref().and_then(|raw| {
        let value = parse_strict_json(raw).ok()?;
        (value.get("schema_version").and_then(Value::as_str) == Some(PROFILE_SELECTION_SCHEMA))
            .then(|| {
                value
                    .get("registration_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .flatten()
    }) else {
        return false;
    };

    let profile_raw: Option<String> = sqlx::query_scalar(
        "SELECT body FROM objects WHERE namespace=? AND kind='artifact' AND id=?",
    )
    .bind(namespace)
    .bind(&registration_id)
    .fetch_optional(&mut **tx)
    .await
    .ok()
    .flatten();
    profile_raw.as_deref().is_some_and(|raw| {
        parse_strict_json(raw).ok().is_some_and(|value| {
            matches!(
                value.get("schema_version").and_then(Value::as_str),
                Some(FROZEN_PROFILE_V1_SCHEMA | FROZEN_PROFILE_V2_SCHEMA)
            ) && value
                .get("resource_instrumentation_id")
                .and_then(Value::as_str)
                .is_some_and(|id| !id.is_empty())
        })
    })
}
