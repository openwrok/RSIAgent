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
use evo_core::contract::ToolSourceV1;
use evo_core::evidence::RevocableSourceKind;
use evo_core::{Error, Role, canonical_fingerprint, hash, identifier};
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
const PERSISTENT_RELEASE_SCHEMA: &str = "rsia.persistent_release.v1";
const RELEASE_CANDIDATE_V1_SCHEMA: &str = "rsia.release_candidate.v1";
const RELEASE_CANDIDATE_V2_SCHEMA: &str = "rsia.release_candidate.v2";
const AUTHENTICATED_BUNDLE_V3_SCHEMA: &str = "rsia.authenticated_bundle.v3";
const TYPED_ARTIFACT_ENVELOPE_SCHEMA: &str = "rsia.typed_artifact_envelope.v1";
const EVALUATION_TICKET_RECORD_KIND: &str = "evaluation_ticket_v2";
const FORMAL_EVALUATION_RECORD_KIND: &str = "formal_evaluation_v2";
const EVALUATION_TICKET_V2_SCHEMA: &str = "rsia.evaluation_ticket.v2";
const EVALUATION_TICKET_V3_SCHEMA: &str = "rsia.evaluation_ticket.v3";
const EVALUATION_TICKET_V4_SCHEMA: &str = "rsia.evaluation_ticket.v4";
const FORMAL_EVALUATION_V3_SCHEMA: &str = "rsia.formal_evaluation.v3";
const FORMAL_JUDGMENT_V1_SCHEMA: &str = "rsia.formal_judgment.v1";
const CANDIDATE_DEP_BINDING_SCHEMA: &str = "rsia.formal_candidate_dependency_binding.v1";
const STORED_DEP_BINDING_SCHEMA: &str = "rsia.formal_stored_dependency_binding.v1";
const SOURCE_REVOKE_OPERATION: &str = "source.revoke";
const FK_VIOLATION_SAMPLE_LIMIT: usize = 8;
const MAX_EMBEDDED_JSON_DEPTH: usize = 16;

const SOURCE_RUN_OUT_EDGE_DOWNGRADE_NOTICE: &str = "Post-upgrade data with outgoing edges from source runs cannot be read by the Phase-1 kernel; do not feed post-upgrade data containing source-run outgoing edges back to the Phase-1 binary (rollback is only supported inside the rollback window using the pre-upgrade snapshot).";

const INVALIDATED_AFTER_REGISTRATION_APPEND_CONSEQUENCE: &str = "Invalidated after upgrade and registration version append; must be re-evaluated and re-approved under the new build.";
const TICKET_INCOMPLETE_CONSEQUENCE: &str = "Evaluation quota already spent and non-refundable; invalidated after upgrade and registration version append; must be re-evaluated and re-approved under the new build.";
const ACTIVE_RELEASE_CONSEQUENCE: &str = "Cannot roll back to the old release after upgrade until append-only registration versioning lands.";
const TOOL_DEFINITION_CHANGED_CONSEQUENCE: &str = "Tool definitions changed in this upgrade; this pointer must be re-promoted once after upgrade and cannot roll back to the old release.";
const NULL_WATERMARK_CONSEQUENCE: &str = "Record holds a null watermark/revoke_watermark field in a namespace missing a revoke_watermark row; review before backfilling a level-0 watermark.";
const PINNED_SOURCE_RUN_OUT_EDGE_CONSEQUENCE: &str = "Candidate, ticket, or binding pinning a source run outgoing edge will mismatch under the stop-at-source-run rule and must be regenerated after upgrade.";

/// Explicit audit entry for every JSON-storing column and blob store in the
/// Phase-1 schema (`plan2:D-119`, `plan2:A1-21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonColumnAuditEntry {
    pub table: &'static str,
    pub column: &'static str,
    pub checked: bool,
    pub rationale: &'static str,
}

/// Complete inventory of Phase-1 JSON-storing columns (migrations 0001..=0008,
/// excluding 0003) plus the filesystem blob store, declaring whether each is
/// scanned for `watermark` / `revoke_watermark` == `null` and why.
pub const PHASE1_JSON_COLUMN_AUDIT: &[JsonColumnAuditEntry] = &[
    JsonColumnAuditEntry {
        table: "objects",
        column: "body",
        checked: true,
        rationale: "Primary typed object store; scanned recursively including JSON embedded in strings for watermark/revoke_watermark == null in namespaces missing a revoke_watermark row.",
    },
    JsonColumnAuditEntry {
        table: "idempotency",
        column: "response",
        checked: true,
        rationale: "Cached operation responses; scanned recursively including JSON embedded in strings for watermark/revoke_watermark == null in namespaces missing a revoke_watermark row.",
    },
    JsonColumnAuditEntry {
        table: "audit",
        column: "payload",
        checked: false,
        rationale: "Closed 5-key kernel audit schema {actor, role, operation, entity, timestamp} strictly verified by audit chain verification; cannot carry watermark fields.",
    },
    JsonColumnAuditEntry {
        table: "replay_worlds",
        column: "manifest",
        checked: false,
        rationale: "Replay world manifest records dataset/seed metadata and does not carry source revocation watermarks.",
    },
    JsonColumnAuditEntry {
        table: "root_budget_calls",
        column: "request_artifact_body",
        checked: false,
        rationale: "Outbound model/provider request payload artifact; outside the null-watermark consent scan (cleanup rows are caught separately).",
    },
    JsonColumnAuditEntry {
        table: "root_budget_calls",
        column: "transport_artifact_body",
        checked: false,
        rationale: "Provider transport metadata artifact; does not store revocation watermarks.",
    },
    JsonColumnAuditEntry {
        table: "root_budget_calls",
        column: "response_artifact_body",
        checked: false,
        rationale: "Provider response output artifact; does not store revocation watermarks.",
    },
    JsonColumnAuditEntry {
        table: "root_budget_events",
        column: "details",
        checked: false,
        rationale: "Append-only root budget reservation/dispatch/settlement event log; does not carry source revocation watermarks.",
    },
    JsonColumnAuditEntry {
        table: "revoke_cleanup_events",
        column: "details",
        checked: false,
        rationale: "Any row in revoke_cleanup_events for a missing-watermark namespace is already a hard refusal, never consent-admitted.",
    },
    JsonColumnAuditEntry {
        table: "root_budget_stage_plan_bindings",
        column: "plan_body",
        checked: false,
        rationale: "Frozen stage-plan budget authorization binding; records billing allocations and does not carry revocation watermarks.",
    },
    JsonColumnAuditEntry {
        table: "blobs",
        column: "<part>/<sha256>",
        checked: false,
        rationale: "Content-addressed raw blob attachments on disk referenced by digest from objects; do not carry structured watermark authority fields and are copied byte-for-byte into snapshots.",
    },
];

/// Configuration inputs supplied by the caller to the read-only upgrade scanner.
#[derive(Debug, Clone, Default)]
pub struct UpgradeScanOptions {
    /// Explicit reference wall clock (Unix milliseconds). Defaults to process clock.
    pub now_ms: Option<i64>,
    /// Current build's registered tool sources (keyed by `domain`) for checking
    /// whether active pointers are affected by tool-definition changes
    /// (`plan2:D-119`, `plan2:A1-21`, `plan2:RV-79`).
    pub current_tool_sources: Vec<ToolSourceV1>,
}

/// Operator-confirmation item (exit code 3 until accepted via exact
/// `--accept-listed <sha256>`). Covers the six confirmation categories plus
/// pinned source-run outgoing edges (`plan2:D-119`, `plan2:A1-21`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "category", rename_all = "snake_case")]
pub enum UpgradeConfirmationItem {
    NullWatermarkRecord {
        namespace: String,
        source_table: String,
        record_ref: String,
        field_path: String,
        consequence: String,
    },
    IssuedEvaluationTicketIncomplete {
        namespace: String,
        ticket_id: String,
        physical_id: String,
        lifecycle: String,
        consequence: String,
    },
    ReportedCandidateUnapproved {
        namespace: String,
        candidate_id: String,
        report_id: String,
        ticket_id: String,
        consequence: String,
    },
    ReleaseUnactivated {
        namespace: String,
        release_id: String,
        profile_id: String,
        candidate_id: String,
        state: String,
        consequence: String,
    },
    ActiveFormalRelease {
        namespace: String,
        profile_id: String,
        release_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pointer_id: Option<String>,
        consequence: String,
    },
    ToolDefinitionChanged {
        namespace: String,
        pointer_id: String,
        profile_id: String,
        release_id: String,
        domain: String,
        stored_tool_source_digest: String,
        current_tool_source_digest: String,
        consequence: String,
    },
    PinnedSourceRunOutEdge {
        namespace: String,
        object_kind: String,
        object_id: String,
        source: String,
        run_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        outgoing_edge_count: Option<u64>,
        consequence: String,
    },
}

/// Compute the deterministic canonical SHA-256 digest of a sorted confirmation
/// list (`None` when empty).
pub fn confirmation_list_digest(
    items: &[UpgradeConfirmationItem],
) -> evo_core::Result<Option<String>> {
    if items.is_empty() {
        return Ok(None);
    }
    let mut canonical = items.to_vec();
    canonical.sort();
    canonical.dedup();
    Ok(Some(canonical_fingerprint(&canonical)?))
}

/// Structured output of the read-only upgrade scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpgradeScanReport {
    /// Hard refusals that block upgrade (exit code 1).
    pub hard_blockers: Vec<UpgradeHardBlocker>,
    /// Canonical sorted list of items requiring operator confirmation (exit code 3).
    pub confirmation_list: Vec<UpgradeConfirmationItem>,
    /// Canonical JCS SHA-256 of `confirmation_list` when non-empty (`--accept-listed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmation_list_sha256: Option<String>,
    /// Namespaces with persisted state that lack a `revoke_watermark` row and
    /// have zero hard-refusal traces; eligible for level-0 watermark backfill.
    pub namespaces_needing_level0_watermark: Vec<String>,
    /// External-service slot headroom and estimated upgrade demand (advisory only).
    pub external_services: Option<ExternalServicesHeadroom>,
    /// Advisory notices when `Event` or `Skill` capacity is already at cap.
    pub capacity_full_advisories: Vec<CapacityFullAdvisory>,
    /// Additional non-blocking advisories (e.g., clock behind storage).
    pub advisories: Vec<UpgradeAdvisory>,
    /// Mandatory downgrade warning regarding post-upgrade source-run outgoing edges.
    pub source_run_out_edge_downgrade_notice: String,
    /// Audited inventory of every Phase-1 JSON-storing column and blob store.
    pub json_column_audit: Vec<JsonColumnAuditEntry>,
}

impl Default for UpgradeScanReport {
    fn default() -> Self {
        Self {
            hard_blockers: Vec::new(),
            confirmation_list: Vec::new(),
            confirmation_list_sha256: None,
            namespaces_needing_level0_watermark: Vec::new(),
            external_services: None,
            capacity_full_advisories: Vec::new(),
            advisories: Vec::new(),
            source_run_out_edge_downgrade_notice: SOURCE_RUN_OUT_EDGE_DOWNGRADE_NOTICE.into(),
            json_column_audit: PHASE1_JSON_COLUMN_AUDIT.to_vec(),
        }
    }
}

impl UpgradeScanReport {
    pub fn has_hard_blockers(&self) -> bool {
        !self.hard_blockers.is_empty()
    }

    pub fn has_confirmation_items(&self) -> bool {
        !self.confirmation_list.is_empty()
    }

    /// Returns `true` if no confirmation is required, or if `accept_listed`
    /// matches `confirmation_list_sha256` exactly.
    pub fn confirmation_accepted(&self, accept_listed: Option<&str>) -> bool {
        match &self.confirmation_list_sha256 {
            None => true,
            Some(expected) => accept_listed == Some(expected.as_str()),
        }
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

/// Run the full read-only hard-blocker, confirmation-list, and advisory scan
/// against `data_dir` using an explicit reference clock `now_ms` (Unix milliseconds).
pub async fn scan_upgrade_directory_at(data_dir: &Path, now_ms: i64) -> UpgradeScanReport {
    let options = UpgradeScanOptions {
        now_ms: Some(now_ms),
        current_tool_sources: Vec::new(),
    };
    scan_upgrade_directory_with_options(data_dir, &options).await
}

/// Run the full read-only hard-blocker, confirmation-list, and advisory scan
/// against `data_dir` with explicit scan options.
pub async fn scan_upgrade_directory_with_options(
    data_dir: &Path,
    options: &UpgradeScanOptions,
) -> UpgradeScanReport {
    let now_ms = options
        .now_ms
        .unwrap_or_else(|| Clock::process().millis().unwrap_or(0));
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

    let connect_options = SqliteConnectOptions::new()
        .filename(&db_path)
        .read_only(true)
        .immutable(is_unopened_wal_database(&db_path))
        .create_if_missing(false)
        .busy_timeout(Duration::from_secs(5))
        .disable_statement_logging();

    let mut connection = match connect_options.connect().await {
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

    let db_report = scan_upgrade_connection_with_options(&mut connection, now_ms, options).await;
    let _ = connection.close().await;

    report.hard_blockers.extend(db_report.hard_blockers);
    report.confirmation_list = db_report.confirmation_list;
    report.confirmation_list_sha256 = db_report.confirmation_list_sha256;
    report.namespaces_needing_level0_watermark = db_report.namespaces_needing_level0_watermark;
    report.external_services = db_report.external_services;
    report.capacity_full_advisories = db_report.capacity_full_advisories;
    report.advisories.extend(db_report.advisories);
    report
}

/// Run the database-level read-only hard-blocker, confirmation-list, and advisory
/// scan over an existing SQLite connection. Enforces `PRAGMA query_only = ON`.
pub async fn scan_upgrade_connection(
    connection: &mut SqliteConnection,
    now_ms: i64,
) -> UpgradeScanReport {
    let options = UpgradeScanOptions {
        now_ms: Some(now_ms),
        current_tool_sources: Vec::new(),
    };
    scan_upgrade_connection_with_options(connection, now_ms, &options).await
}

/// Run the database-level read-only scan over an existing SQLite connection with
/// explicit options. Enforces `PRAGMA query_only = ON`.
pub async fn scan_upgrade_connection_with_options(
    connection: &mut SqliteConnection,
    now_ms: i64,
    options: &UpgradeScanOptions,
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
    let missing_watermark_namespaces =
        check_watermarks_and_backfill_criteria(&mut tx, &tables, &mut report).await;
    check_non_terminal_management_jobs(&mut tx, &tables, &mut report).await;
    check_open_budget_executions(&mut tx, &tables, &mut report).await;
    check_run_service_run_collisions(&mut tx, &tables, &mut report).await;
    check_external_services_and_capacity_full(&mut tx, &tables, &mut report).await;
    check_confirmation_items(
        &mut tx,
        &tables,
        &missing_watermark_namespaces,
        &options.current_tool_sources,
        &mut report,
    )
    .await;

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
) -> Vec<String> {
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

    let missing: Vec<String> = active_namespaces
        .difference(&existing_watermarks)
        .cloned()
        .collect();

    for ns in &missing {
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
    missing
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

async fn check_confirmation_items(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    missing_watermark_namespaces: &[String],
    current_tool_sources: &[ToolSourceV1],
    report: &mut UpgradeScanReport,
) {
    // Category 6: null watermark/revoke_watermark in objects.body & idempotency.response
    // for namespaces missing a revoke_watermark row.
    collect_null_watermark_records(
        tx,
        tables,
        missing_watermark_namespaces,
        &mut report.confirmation_list,
    )
    .await;

    // Categories 1..5: evaluation tickets, reported candidates, unactivated releases,
    // active formal releases, and tool-definition changes on active pointers.
    collect_lifecycle_and_tool_confirmations(
        tx,
        tables,
        current_tool_sources,
        &mut report.confirmation_list,
    )
    .await;

    // Pinned source-run outgoing edges in stored typed closures and dependency
    // binding node tables (`plan2:D-119`).
    collect_pinned_source_run_out_edges(tx, tables, &mut report.confirmation_list).await;

    report.confirmation_list.sort();
    report.confirmation_list.dedup();
    report.confirmation_list_sha256 = confirmation_list_digest(&report.confirmation_list)
        .ok()
        .flatten();
}

async fn collect_null_watermark_records(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    missing_watermark_namespaces: &[String],
    out: &mut Vec<UpgradeConfirmationItem>,
) {
    for ns in missing_watermark_namespaces {
        if tables.contains("objects") {
            let rows: Vec<(String, String, String)> = sqlx::query_as(
                "SELECT kind, id, body FROM objects WHERE namespace=? ORDER BY kind, id",
            )
            .bind(ns)
            .fetch_all(&mut **tx)
            .await
            .unwrap_or_default();
            for (kind, id, raw) in rows {
                if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                    let mut paths = Vec::new();
                    collect_null_watermark_paths(&value, "$", 0, &mut paths);
                    for field_path in paths {
                        out.push(UpgradeConfirmationItem::NullWatermarkRecord {
                            namespace: ns.clone(),
                            source_table: "objects".into(),
                            record_ref: format!("{kind}:{id}"),
                            field_path,
                            consequence: NULL_WATERMARK_CONSEQUENCE.into(),
                        });
                    }
                }
            }
        }

        if tables.contains("idempotency") {
            let rows: Vec<(String, String, String, String)> = sqlx::query_as(
                "SELECT actor, operation, request_key, response FROM idempotency
                 WHERE namespace=? ORDER BY actor, operation, request_key",
            )
            .bind(ns)
            .fetch_all(&mut **tx)
            .await
            .unwrap_or_default();
            for (actor, operation, request_key, raw) in rows {
                if let Ok(value) = serde_json::from_str::<Value>(&raw) {
                    let mut paths = Vec::new();
                    collect_null_watermark_paths(&value, "$", 0, &mut paths);
                    for field_path in paths {
                        out.push(UpgradeConfirmationItem::NullWatermarkRecord {
                            namespace: ns.clone(),
                            source_table: "idempotency".into(),
                            record_ref: format!("{actor}:{operation}:{request_key}"),
                            field_path,
                            consequence: NULL_WATERMARK_CONSEQUENCE.into(),
                        });
                    }
                }
            }
        }
    }
}

fn collect_null_watermark_paths(
    value: &Value,
    prefix: &str,
    embedded_depth: usize,
    out: &mut Vec<String>,
) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                let child = &map[key];
                let path = format!("{prefix}.{key}");
                if (key == "watermark" || key == "revoke_watermark") && child.is_null() {
                    out.push(path);
                } else {
                    collect_null_watermark_paths(child, &path, embedded_depth, out);
                }
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let path = format!("{prefix}[{idx}]");
                collect_null_watermark_paths(item, &path, embedded_depth, out);
            }
        }
        Value::String(text) if embedded_depth < MAX_EMBEDDED_JSON_DEPTH => {
            let trimmed = text.trim();
            if (trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"'))
                && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
            {
                let path = format!("{prefix}[json]");
                collect_null_watermark_paths(&parsed, &path, embedded_depth + 1, out);
            }
        }
        _ => {}
    }
}

struct ParsedTicket {
    physical_id: String,
    ticket_id: String,
    lifecycle: String,
    candidate_id: Option<String>,
    candidate_digest: Option<String>,
    candidate_bundle_digest: Option<String>,
}

struct ParsedFormalReport {
    report_id: String,
    ticket_id: String,
    is_complete_batch: bool,
    candidate_bundle_digest: Option<String>,
}

struct ParsedRelease {
    profile_id: String,
    candidate_id: String,
    bundle_digest: String,
    environment_digest: String,
    state: String,
}

struct ParsedPointer {
    pointer_id: String,
    profile_id: String,
    active_release_id: String,
}

async fn collect_lifecycle_and_tool_confirmations(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    current_tool_sources: &[ToolSourceV1],
    out: &mut Vec<UpgradeConfirmationItem>,
) {
    if !tables.contains("objects") {
        return;
    }

    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT namespace, kind, id, body FROM objects
         WHERE kind IN ('artifact', 'candidate', 'release', 'pointer')
         ORDER BY namespace, kind, id",
    )
    .fetch_all(&mut **tx)
    .await
    .unwrap_or_default();

    let mut tickets = BTreeMap::<(String, String), ParsedTicket>::new();
    let mut reports = Vec::<(String, ParsedFormalReport)>::new();
    let mut reports_by_ticket = BTreeSet::<(String, String)>::new();
    let mut redacted_candidates = BTreeSet::<(String, String)>::new();
    let mut candidates_by_bundle = BTreeMap::<(String, String), String>::new();
    let mut releases = BTreeMap::<(String, String), ParsedRelease>::new();
    let mut releases_by_candidate = BTreeSet::<(String, String)>::new();
    let mut releases_by_report = BTreeSet::<(String, String)>::new();
    let mut active_pointers = Vec::<(String, ParsedPointer)>::new();
    let mut pointer_for_release = BTreeMap::<(String, String), String>::new();
    let mut bundle_tool_sources = BTreeMap::<(String, String), Value>::new();
    let mut profile_selections = BTreeMap::<(String, String), String>::new();
    let mut frozen_profile_tool_sources_by_id = BTreeMap::<(String, String), Value>::new();
    let mut frozen_profile_tool_sources_by_env = BTreeMap::<(String, String, String), Value>::new();

    for (ns, kind, id, raw) in rows {
        let Ok(value) = parse_strict_json(&raw) else {
            continue;
        };
        let schema = value
            .get("schema_version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if schema == REDACTED_SCHEMA {
            if matches!(kind.as_str(), "artifact" | "candidate") {
                redacted_candidates.insert((ns, id));
            }
            continue;
        }

        match (kind.as_str(), schema) {
            (
                "artifact" | "candidate",
                RELEASE_CANDIDATE_V1_SCHEMA | RELEASE_CANDIDATE_V2_SCHEMA,
            ) => {
                if let Some(bundle_digest) = value.get("bundle_digest").and_then(Value::as_str) {
                    candidates_by_bundle
                        .entry((ns.clone(), bundle_digest.to_owned()))
                        .or_insert_with(|| id.clone());
                }
            }
            ("artifact", TYPED_ARTIFACT_ENVELOPE_SCHEMA) => {
                let record_kind = value
                    .get("record_kind")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let payload = &value["payload"];
                if record_kind == EVALUATION_TICKET_RECORD_KIND {
                    if let Some(ticket) = parse_ticket_payload(&id, payload) {
                        tickets.insert((ns, ticket.ticket_id.clone()), ticket);
                    }
                } else if record_kind == FORMAL_EVALUATION_RECORD_KIND
                    && let Some(parsed) = parse_formal_report_payload(payload)
                {
                    reports_by_ticket.insert((ns.clone(), parsed.ticket_id.clone()));
                    reports.push((ns, parsed));
                }
            }
            ("release", PERSISTENT_RELEASE_SCHEMA) => {
                let release_id = value
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or(&id)
                    .to_owned();
                let profile_id = value
                    .get("profile_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let candidate_id = value
                    .get("candidate_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let bundle_digest = value
                    .get("bundle_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let environment_digest = value
                    .get("environment_digest")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let report_id = value
                    .get("report_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let state = value
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if !candidate_id.is_empty() {
                    releases_by_candidate.insert((ns.clone(), candidate_id.clone()));
                }
                if !report_id.is_empty() {
                    releases_by_report.insert((ns.clone(), report_id.clone()));
                }
                releases.insert(
                    (ns, release_id),
                    ParsedRelease {
                        profile_id,
                        candidate_id,
                        bundle_digest,
                        environment_digest,
                        state,
                    },
                );
            }
            ("pointer", PROFILE_POINTER_SCHEMA) => {
                if let (Some(profile_id), Some(active_release_id)) = (
                    value
                        .get("profile_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty()),
                    value
                        .get("active_release_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty()),
                ) {
                    let pointer_id = value
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or(&id)
                        .to_owned();
                    pointer_for_release
                        .entry((ns.clone(), active_release_id.to_owned()))
                        .or_insert_with(|| pointer_id.clone());
                    active_pointers.push((
                        ns,
                        ParsedPointer {
                            pointer_id,
                            profile_id: profile_id.to_owned(),
                            active_release_id: active_release_id.to_owned(),
                        },
                    ));
                }
            }
            ("artifact", AUTHENTICATED_BUNDLE_V3_SCHEMA) => {
                if let Some(bundle_digest) = value
                    .get("bundle")
                    .and_then(|b| b.get("digest"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    && let Some(tool_source) = value
                        .get("original_baseline")
                        .and_then(|b| b.get("system_snapshot"))
                        .and_then(|s| s.get("tool_source"))
                        .filter(|ts| ts.is_object())
                {
                    bundle_tool_sources
                        .entry((ns, bundle_digest.to_owned()))
                        .or_insert_with(|| tool_source.clone());
                }
            }
            ("artifact", PROFILE_SELECTION_SCHEMA) => {
                if let (Some(profile_id), Some(registration_id)) = (
                    value
                        .get("profile_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty()),
                    value
                        .get("registration_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty()),
                ) {
                    profile_selections
                        .insert((ns, profile_id.to_owned()), registration_id.to_owned());
                }
            }
            ("artifact", FROZEN_PROFILE_V2_SCHEMA) => {
                if let Some(tool_source) = value
                    .get("system_snapshot")
                    .and_then(|s| s.get("tool_source"))
                    .filter(|ts| ts.is_object())
                {
                    frozen_profile_tool_sources_by_id
                        .insert((ns.clone(), id.clone()), tool_source.clone());
                    if let (Some(profile_id), Some(env_digest)) = (
                        value
                            .get("profile_id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty()),
                        value
                            .get("environment_digest")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty()),
                    ) {
                        frozen_profile_tool_sources_by_env
                            .entry((ns, profile_id.to_owned(), env_digest.to_owned()))
                            .or_insert_with(|| tool_source.clone());
                    }
                }
            }
            _ => {}
        }
    }

    // Category 1: issued evaluation ticket not completed.
    for ((ns, ticket_id), ticket) in &tickets {
        let terminal_lifecycle = matches!(
            ticket.lifecycle.as_str(),
            "complete_batch" | "early_stopped" | "invalid"
        );
        let has_report = reports_by_ticket.contains(&(ns.clone(), ticket_id.clone()));
        if !terminal_lifecycle || !has_report {
            out.push(UpgradeConfirmationItem::IssuedEvaluationTicketIncomplete {
                namespace: ns.clone(),
                ticket_id: ticket_id.clone(),
                physical_id: ticket.physical_id.clone(),
                lifecycle: ticket.lifecycle.clone(),
                consequence: TICKET_INCOMPLETE_CONSEQUENCE.into(),
            });
        }
    }

    // Category 2: reported candidate (CompleteBatch formal report) not approved.
    for (ns, report) in &reports {
        if !report.is_complete_batch {
            continue;
        }
        if releases_by_report.contains(&(ns.clone(), report.report_id.clone())) {
            continue;
        }
        let ticket = tickets.get(&(ns.clone(), report.ticket_id.clone()));
        let candidate_id = ticket
            .and_then(|t| t.candidate_id.clone())
            .or_else(|| {
                report
                    .candidate_bundle_digest
                    .as_ref()
                    .and_then(|d| candidates_by_bundle.get(&(ns.clone(), d.clone())).cloned())
            })
            .or_else(|| {
                ticket
                    .and_then(|t| t.candidate_bundle_digest.as_ref())
                    .and_then(|d| candidates_by_bundle.get(&(ns.clone(), d.clone())).cloned())
            })
            .or_else(|| ticket.and_then(|t| t.candidate_digest.clone()))
            .unwrap_or_else(|| report.ticket_id.clone());

        if redacted_candidates.contains(&(ns.clone(), candidate_id.clone())) {
            continue;
        }
        if releases_by_candidate.contains(&(ns.clone(), candidate_id.clone())) {
            continue;
        }
        out.push(UpgradeConfirmationItem::ReportedCandidateUnapproved {
            namespace: ns.clone(),
            candidate_id,
            report_id: report.report_id.clone(),
            ticket_id: report.ticket_id.clone(),
            consequence: INVALIDATED_AFTER_REGISTRATION_APPEND_CONSEQUENCE.into(),
        });
    }

    // Category 3 (Approved/Canary not activated) & Category 4 (Active formal release).
    let mut emitted_active = BTreeSet::<(String, String)>::new();
    for ((ns, release_id), release) in &releases {
        match release.state.as_str() {
            "approved" | "canary" => {
                out.push(UpgradeConfirmationItem::ReleaseUnactivated {
                    namespace: ns.clone(),
                    release_id: release_id.clone(),
                    profile_id: release.profile_id.clone(),
                    candidate_id: release.candidate_id.clone(),
                    state: release.state.clone(),
                    consequence: INVALIDATED_AFTER_REGISTRATION_APPEND_CONSEQUENCE.into(),
                });
            }
            "active" => {
                emitted_active.insert((ns.clone(), release_id.clone()));
                out.push(UpgradeConfirmationItem::ActiveFormalRelease {
                    namespace: ns.clone(),
                    profile_id: release.profile_id.clone(),
                    release_id: release_id.clone(),
                    pointer_id: pointer_for_release
                        .get(&(ns.clone(), release_id.clone()))
                        .cloned(),
                    consequence: ACTIVE_RELEASE_CONSEQUENCE.into(),
                });
            }
            _ => {}
        }
    }
    for (ns, ptr) in &active_pointers {
        let key = (ns.clone(), ptr.active_release_id.clone());
        if releases.contains_key(&key) && emitted_active.insert(key) {
            out.push(UpgradeConfirmationItem::ActiveFormalRelease {
                namespace: ns.clone(),
                profile_id: ptr.profile_id.clone(),
                release_id: ptr.active_release_id.clone(),
                pointer_id: Some(ptr.pointer_id.clone()),
                consequence: ACTIVE_RELEASE_CONSEQUENCE.into(),
            });
        }
    }

    // Category 5: active pointers whose stored tool definitions differ from this build.
    if !current_tool_sources.is_empty() {
        let current_by_domain: BTreeMap<&str, String> = current_tool_sources
            .iter()
            .filter_map(|source| {
                let value = serde_json::to_value(source).ok()?;
                let digest = canonical_fingerprint(&value).ok()?;
                Some((source.domain.as_str(), digest))
            })
            .collect();

        for (ns, ptr) in &active_pointers {
            let Some(release) = releases.get(&(ns.clone(), ptr.active_release_id.clone())) else {
                continue;
            };
            let stored_tool_source = bundle_tool_sources
                .get(&(ns.clone(), release.bundle_digest.clone()))
                .or_else(|| {
                    profile_selections
                        .get(&(ns.clone(), ptr.profile_id.clone()))
                        .and_then(|reg_id| {
                            frozen_profile_tool_sources_by_id.get(&(ns.clone(), reg_id.clone()))
                        })
                })
                .or_else(|| {
                    frozen_profile_tool_sources_by_env.get(&(
                        ns.clone(),
                        ptr.profile_id.clone(),
                        release.environment_digest.clone(),
                    ))
                });
            let Some(stored_tool_source) = stored_tool_source else {
                continue;
            };
            let Some(domain) = stored_tool_source.get("domain").and_then(Value::as_str) else {
                continue;
            };
            let Some(current_digest) = current_by_domain.get(domain) else {
                continue;
            };
            let Ok(stored_digest) = canonical_fingerprint(stored_tool_source) else {
                continue;
            };
            if &stored_digest != current_digest {
                out.push(UpgradeConfirmationItem::ToolDefinitionChanged {
                    namespace: ns.clone(),
                    pointer_id: ptr.pointer_id.clone(),
                    profile_id: ptr.profile_id.clone(),
                    release_id: ptr.active_release_id.clone(),
                    domain: domain.to_owned(),
                    stored_tool_source_digest: stored_digest,
                    current_tool_source_digest: current_digest.clone(),
                    consequence: TOOL_DEFINITION_CHANGED_CONSEQUENCE.into(),
                });
            }
        }
    }
}

fn parse_ticket_payload(physical_id: &str, payload: &Value) -> Option<ParsedTicket> {
    let schema = payload.get("schema_version").and_then(Value::as_str)?;
    if !matches!(
        schema,
        EVALUATION_TICKET_V2_SCHEMA | EVALUATION_TICKET_V3_SCHEMA | EVALUATION_TICKET_V4_SCHEMA
    ) {
        return None;
    }
    let ticket_id = payload
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let lifecycle = payload
        .get("lifecycle")
        .and_then(Value::as_str)
        .unwrap_or("<unknown>")
        .to_owned();
    let candidate_id = payload
        .get("candidate_dependency_binding")
        .and_then(|b| b.get("candidate_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let candidate_digest = payload
        .get("candidate_digest")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let candidate_bundle_digest = payload
        .get("candidate_bundle_digest")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(ParsedTicket {
        physical_id: physical_id.to_owned(),
        ticket_id,
        lifecycle,
        candidate_id,
        candidate_digest,
        candidate_bundle_digest,
    })
}

fn parse_formal_report_payload(payload: &Value) -> Option<ParsedFormalReport> {
    let (report_id, ticket_id, inner) = match payload.get("schema_version").and_then(Value::as_str)
    {
        None => {
            let tid = payload
                .get("ticket_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?
                .to_owned();
            (tid.clone(), tid, payload)
        }
        Some(FORMAL_EVALUATION_V3_SCHEMA) => {
            let result = payload.get("result")?;
            let tid = result
                .get("ticket_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?
                .to_owned();
            (tid.clone(), tid, result)
        }
        Some(FORMAL_JUDGMENT_V1_SCHEMA) => {
            let judgment = payload.get("judgment")?;
            let rid = payload
                .get("report_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?
                .to_owned();
            let tid = payload
                .get("source_ticket_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())?
                .to_owned();
            (rid, tid, judgment)
        }
        Some(_) => return None,
    };
    let variant = inner.get("variant").and_then(Value::as_str)?;
    let is_complete_batch = variant == "complete_batch";
    let candidate_bundle_digest = inner
        .get("candidate_bundle_digest")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(ParsedFormalReport {
        report_id,
        ticket_id,
        is_complete_batch,
        candidate_bundle_digest,
    })
}

async fn collect_pinned_source_run_out_edges(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    out: &mut Vec<UpgradeConfirmationItem>,
) {
    if !tables.contains("objects") {
        return;
    }

    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT namespace, kind, id, body FROM objects
         WHERE kind <> 'tombstone'
         ORDER BY namespace, kind, id",
    )
    .fetch_all(&mut **tx)
    .await
    .unwrap_or_default();

    for (ns, kind, id, raw) in rows {
        let Ok(value) = parse_strict_json(&raw) else {
            continue;
        };
        if value.get("schema_version").and_then(Value::as_str) == Some(REDACTED_SCHEMA) {
            continue;
        }
        let envelope_record_kind = (value.get("schema_version").and_then(Value::as_str)
            == Some(TYPED_ARTIFACT_ENVELOPE_SCHEMA))
        .then(|| value.get("record_kind").and_then(Value::as_str))
        .flatten();
        collect_pinned_source_run_out_edges_in_value(
            &ns,
            &kind,
            &id,
            envelope_record_kind,
            &value,
            out,
        );
    }
}

fn collect_pinned_source_run_out_edges_in_value(
    namespace: &str,
    object_kind: &str,
    object_id: &str,
    envelope_record_kind: Option<&str>,
    value: &Value,
    out: &mut Vec<UpgradeConfirmationItem>,
) {
    match value {
        Value::Object(map) => {
            // 1. Stored typed content closure: `{nodes: [...], edges: [...], digest: "..."}`
            if let (Some(Value::Array(edges)), Some(Value::Array(_)), Some(Value::String(_))) =
                (map.get("edges"), map.get("nodes"), map.get("digest"))
            {
                for edge in edges {
                    if edge.get("from_kind").and_then(Value::as_str) == Some("run")
                        && let Some(from_id) = edge.get("from_id").and_then(Value::as_str)
                    {
                        let target = match (
                            edge.get("to_kind").and_then(Value::as_str),
                            edge.get("to_id").and_then(Value::as_str),
                        ) {
                            (Some(tk), Some(ti)) => Some(format!("{tk}:{ti}")),
                            _ => None,
                        };
                        out.push(UpgradeConfirmationItem::PinnedSourceRunOutEdge {
                            namespace: namespace.to_owned(),
                            object_kind: object_kind.to_owned(),
                            object_id: object_id.to_owned(),
                            source: "typed_closure_edge".into(),
                            run_id: from_id.to_owned(),
                            target,
                            outgoing_edge_count: None,
                            consequence: PINNED_SOURCE_RUN_OUT_EDGE_CONSEQUENCE.into(),
                        });
                    }
                }
            }

            // 2. Ticket / report dependency binding node table: `nodes[]` with
            //    `kind == "run"` and `outgoing_edge_count > 0`.
            if let Some(Value::Array(nodes)) = map.get("nodes") {
                let schema = map.get("schema_version").and_then(Value::as_str);
                let node_source = match (schema, envelope_record_kind) {
                    (Some(CANDIDATE_DEP_BINDING_SCHEMA), _)
                    | (_, Some(EVALUATION_TICKET_RECORD_KIND)) => "ticket_node_table",
                    (Some(STORED_DEP_BINDING_SCHEMA), _)
                    | (_, Some(FORMAL_EVALUATION_RECORD_KIND)) => "report_node_table",
                    _ => "dependency_node_table",
                };
                for node in nodes {
                    if node.get("kind").and_then(Value::as_str) == Some("run")
                        && let Some(count) = node.get("outgoing_edge_count").and_then(Value::as_u64)
                        && count > 0
                    {
                        let run_id = node
                            .get("logical_id")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .or_else(|| node.get("id").and_then(Value::as_str))
                            .unwrap_or("<unknown>")
                            .to_owned();
                        out.push(UpgradeConfirmationItem::PinnedSourceRunOutEdge {
                            namespace: namespace.to_owned(),
                            object_kind: object_kind.to_owned(),
                            object_id: object_id.to_owned(),
                            source: node_source.into(),
                            run_id,
                            target: None,
                            outgoing_edge_count: Some(count),
                            consequence: PINNED_SOURCE_RUN_OUT_EDGE_CONSEQUENCE.into(),
                        });
                    }
                }
            }

            for child in map.values() {
                collect_pinned_source_run_out_edges_in_value(
                    namespace,
                    object_kind,
                    object_id,
                    envelope_record_kind,
                    child,
                    out,
                );
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_pinned_source_run_out_edges_in_value(
                    namespace,
                    object_kind,
                    object_id,
                    envelope_record_kind,
                    item,
                    out,
                );
            }
        }
        _ => {}
    }
}
