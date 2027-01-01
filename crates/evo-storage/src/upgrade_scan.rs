//! Read-only Phase-1 upgrade scanner for `rsia upgrade-snapshot`
//! (`plan2:AM-59`, `plan2:D-119`, `plan2:A1-21`).
//!
//! Opens the database strictly read-only without running migrations, without
//! calling `Store::open`, and without creating sidecar files when an unopened
//! WAL database has no `-wal` or `-shm`. When an uncheckpointed `-wal` is
//! present, read-only SQLite access leaves the main database file and `-wal`
//! unchanged, while SQLite itself may create or update `-shm`. All detected
//! hard blockers and advisories are collected in a single pass instead of
//! stopping at the first.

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
const TOOL_DEFINITION_SOURCE_UNRESOLVED_CONSEQUENCE: &str = "Tool definition source could not be resolved for this active pointer; verify tool definitions and plan to re-promote once after upgrade (cannot roll back to the old release).";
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
    ScanReadFailed {
        check: String,
        table: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        record_ref: Option<String>,
        detail: String,
    },
    UnparseableObjectRecord {
        check: String,
        namespace: String,
        kind: String,
        id: String,
        detail: String,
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
                    detail: format!("cannot stat {}: {}", db_path.display(), error.kind()),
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
                    detail: format!(
                        "cannot open {} read-only: {}",
                        db_path.display(),
                        format_sqlx_error(&error)
                    ),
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
                detail: format!(
                    "cannot enforce PRAGMA query_only=ON: {}",
                    format_sqlx_error(&error)
                ),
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
        Err(_) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::OccurrenceTimeColumnInvalid {
                    detail: "occurrence-time floor check failed: storage read error".into(),
                });
        }
    }

    let mut tx = match connection.begin().await {
        Ok(tx) => tx,
        Err(error) => {
            report
                .hard_blockers
                .push(UpgradeHardBlocker::DatabaseOpenFailed {
                    detail: format!(
                        "cannot begin read transaction: {}",
                        format_sqlx_error(&error)
                    ),
                });
            return report;
        }
    };

    check_integrity(&mut tx, &mut report).await;
    check_foreign_keys(&mut tx, &mut report).await;

    let tables = existing_tables(&mut tx, &mut report).await;
    check_phase1_migrations(&mut tx, &tables, &mut report).await;

    let (missing_watermark_namespaces, watermark_read_failed, mut ns_hard_refused) =
        collect_missing_watermark_namespaces_and_non_object_checks(&mut tx, &tables, &mut report)
            .await;
    let missing_watermark_set: BTreeSet<String> =
        missing_watermark_namespaces.iter().cloned().collect();

    let (objects_summary, objects_unknown_ns_read_failed) = scan_objects_streaming(
        &mut tx,
        &tables,
        &missing_watermark_set,
        &mut ns_hard_refused,
        &mut report,
    )
    .await;

    let idempotency_unknown_ns_read_failed = scan_idempotency_null_watermarks_streaming(
        &mut tx,
        &tables,
        &missing_watermark_set,
        &mut ns_hard_refused,
        &mut report,
    )
    .await;

    if !watermark_read_failed
        && !objects_unknown_ns_read_failed
        && !idempotency_unknown_ns_read_failed
    {
        for ns in &missing_watermark_namespaces {
            if !ns_hard_refused.contains(ns) {
                report.namespaces_needing_level0_watermark.push(ns.clone());
            }
        }
    }

    check_open_budget_executions(&mut tx, &tables, &mut report).await;
    check_run_service_run_collisions(
        &mut tx,
        &tables,
        &objects_summary.unparseable_objects,
        &mut report,
    )
    .await;
    check_external_services_and_capacity_full(&mut tx, &tables, &objects_summary, &mut report)
        .await;
    finalize_lifecycle_and_tool_confirmations(
        &objects_summary,
        &options.current_tool_sources,
        &mut report,
    );

    let _ = tx.rollback().await;
    report
}

fn check_restore_admission(data_dir: &Path) -> std::result::Result<(), String> {
    let receipt_path = data_dir.join(RESTORE_RECEIPT_FILE);
    match fs::symlink_metadata(&receipt_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "cannot inspect {RESTORE_RECEIPT_FILE}: {}",
                error.kind()
            ));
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
            return Err(format!(
                "cannot inspect {RESTORE_ADMISSION_FILE}: {}",
                error.kind()
            ));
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
        .map_err(|_| format!("{RESTORE_ADMISSION_FILE} failed strict JSON parsing"))?;
    let Some(obj) = value.as_object() else {
        return Err(format!("{RESTORE_ADMISSION_FILE} is not a JSON object"));
    };

    const ALLOWED_ADMISSION_FIELDS: &[&str] = &[
        "schema_version",
        "receipt_sha256",
        "anchor_path_local_only",
        "verified_facts_digest",
        "namespaces",
        "admitted_at",
        "scope",
    ];
    for key in obj.keys() {
        if !ALLOWED_ADMISSION_FIELDS.contains(&key.as_str()) {
            return Err(format!("{RESTORE_ADMISSION_FILE} has unexpected field"));
        }
    }

    let schema_version = match obj.get("schema_version") {
        Some(Value::String(s)) => s.as_str(),
        _ => {
            return Err(format!(
                "{RESTORE_ADMISSION_FILE} has invalid field schema_version"
            ));
        }
    };
    let adm_receipt_sha256 = match obj.get("receipt_sha256") {
        Some(Value::String(s)) => s.as_str(),
        _ => {
            return Err(format!(
                "{RESTORE_ADMISSION_FILE} has invalid field receipt_sha256"
            ));
        }
    };
    if !matches!(obj.get("anchor_path_local_only"), Some(Value::String(_))) {
        return Err(format!(
            "{RESTORE_ADMISSION_FILE} has invalid field anchor_path_local_only"
        ));
    }
    if !matches!(obj.get("verified_facts_digest"), Some(Value::String(_))) {
        return Err(format!(
            "{RESTORE_ADMISSION_FILE} has invalid field verified_facts_digest"
        ));
    }
    match obj.get("namespaces") {
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => {}
        _ => {
            return Err(format!(
                "{RESTORE_ADMISSION_FILE} has invalid field namespaces"
            ));
        }
    }
    let admitted_at = match obj.get("admitted_at").and_then(Value::as_i64) {
        Some(ts) => ts,
        None => {
            return Err(format!(
                "{RESTORE_ADMISSION_FILE} has invalid field admitted_at"
            ));
        }
    };
    let scope = match obj.get("scope") {
        Some(Value::String(s)) => s.as_str(),
        _ => {
            return Err(format!("{RESTORE_ADMISSION_FILE} has invalid field scope"));
        }
    };

    if schema_version != RESTORE_ADMISSION_SCHEMA {
        return Err(format!(
            "{RESTORE_ADMISSION_FILE} has unexpected schema_version"
        ));
    }
    if scope != RESTORE_RECEIPT_SCOPE {
        return Err(format!("{RESTORE_ADMISSION_FILE} has unexpected scope"));
    }
    if admitted_at < 0 {
        return Err(format!("{RESTORE_ADMISSION_FILE} has negative admitted_at"));
    }
    if adm_receipt_sha256 != receipt_sha256 {
        return Err("restore.admission.json receipt_sha256 does not match restore.json".into());
    }
    Ok(())
}

fn read_small_regular(path: &Path, label: &str) -> std::result::Result<Vec<u8>, String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("cannot open {label}: {}", e.kind()))?;
    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_RECEIPT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {label}: {}", e.kind()))?;
    if buf.len() as u64 > MAX_RECEIPT_BYTES {
        return Err(format!("{label} exceeds {MAX_RECEIPT_BYTES} bytes"));
    }
    Ok(buf)
}

fn format_sqlx_error(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Decode(_) => {
            "column decode failed (invalid UTF-8 or unexpected column type)".into()
        }
        sqlx::Error::Database(db) => {
            format!(
                "database error ({})",
                db.code().as_deref().unwrap_or("unknown")
            )
        }
        _ => "query execution failed".into(),
    }
}

fn push_read_failure(
    report: &mut UpgradeScanReport,
    check: &str,
    table: &str,
    namespace: Option<String>,
    record_ref: Option<String>,
    detail: impl Into<String>,
) {
    report
        .hard_blockers
        .push(UpgradeHardBlocker::ScanReadFailed {
            check: check.to_owned(),
            table: table.to_owned(),
            namespace,
            record_ref,
            detail: detail.into(),
        });
}

fn decode_text_blob_column(
    row: &sqlx::sqlite::SqliteRow,
    type_col: &str,
    blob_col: &str,
    logical_col: &str,
) -> std::result::Result<String, String> {
    let col_type: String = row
        .try_get(type_col)
        .map_err(|_| format!("cannot read SQLite storage type of column {logical_col}"))?;
    if col_type != "text" {
        return Err(format!(
            "column {logical_col} has non-text SQLite storage type {col_type}"
        ));
    }
    let bytes: Vec<u8> = row
        .try_get(blob_col)
        .map_err(|_| format!("cannot read bytes of column {logical_col}"))?;
    String::from_utf8(bytes)
        .map_err(|_| format!("column {logical_col} contains invalid UTF-8 bytes"))
}

async fn existing_tables(
    tx: &mut Transaction<'_, Sqlite>,
    report: &mut UpgradeScanReport,
) -> BTreeSet<String> {
    match sqlx::query_scalar::<_, String>("SELECT name FROM sqlite_schema WHERE type='table'")
        .fetch_all(&mut **tx)
        .await
    {
        Ok(rows) => rows.into_iter().collect(),
        Err(error) => {
            push_read_failure(
                report,
                "existing_tables",
                "sqlite_schema",
                None,
                None,
                format_sqlx_error(&error),
            );
            BTreeSet::new()
        }
    }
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
                    detail: format!(
                        "PRAGMA integrity_check failed: {}",
                        format_sqlx_error(&error)
                    ),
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
                    sample: vec![format!(
                        "PRAGMA foreign_key_check failed: {}",
                        format_sqlx_error(&error)
                    )],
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
                    detail: format!(
                        "cannot read _sqlx_migrations: {}",
                        format_sqlx_error(&error)
                    ),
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
                        detail: format!(
                            "invalid _sqlx_migrations.version: {}",
                            format_sqlx_error(&error)
                        ),
                        installed_versions,
                        expected_versions,
                    });
                return;
            }
        };
        let checksum: Vec<u8> = match row.try_get("checksum") {
            Ok(v) => v,
            Err(error) => {
                report
                    .hard_blockers
                    .push(UpgradeHardBlocker::MigrationLedgerMismatch {
                        detail: format!(
                            "invalid _sqlx_migrations.checksum: {}",
                            format_sqlx_error(&error)
                        ),
                        installed_versions,
                        expected_versions,
                    });
                return;
            }
        };
        let ok: bool = match row.try_get::<i64, _>("ok") {
            Ok(v) => v == 1,
            Err(error) => {
                report
                    .hard_blockers
                    .push(UpgradeHardBlocker::MigrationLedgerMismatch {
                        detail: format!(
                            "invalid _sqlx_migrations.success: {}",
                            format_sqlx_error(&error)
                        ),
                        installed_versions,
                        expected_versions,
                    });
                return;
            }
        };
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
        let phase2_extra: Vec<i64> = extra.iter().copied().filter(|&v| v >= 9).collect();
        let other_extra: Vec<i64> = extra.iter().copied().filter(|&v| v < 9).collect();
        if !phase2_extra.is_empty() {
            problems.push(format!(
                "this database is already Phase 2 (installed migrations {phase2_extra:?} >= 9); upgrade-snapshot is only for Phase-1 databases; use backup.create for backups"
            ));
        }
        if !other_extra.is_empty() {
            problems.push(format!(
                "unexpected migrations beyond Phase-1 set: {other_extra:?}"
            ));
        }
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

async fn collect_missing_watermark_namespaces_and_non_object_checks(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    report: &mut UpgradeScanReport,
) -> (Vec<String>, bool, BTreeSet<String>) {
    let mut active_namespaces = BTreeSet::<String>::new();
    let mut read_failed = false;
    for table in ["objects", "audit", "root_budget_namespaces"] {
        if !tables.contains(table) {
            continue;
        }
        // Audited: `table` is selected strictly from the constant array above.
        match sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT namespace FROM {table}"
        )))
        .fetch_all(&mut **tx)
        .await
        {
            Ok(rows) => active_namespaces.extend(rows),
            Err(error) => {
                read_failed = true;
                push_read_failure(
                    report,
                    "active_namespaces",
                    table,
                    None,
                    None,
                    format_sqlx_error(&error),
                );
            }
        }
    }

    let existing_watermarks: BTreeSet<String> = if tables.contains("revoke_watermark") {
        match sqlx::query_scalar::<_, String>("SELECT namespace FROM revoke_watermark")
            .fetch_all(&mut **tx)
            .await
        {
            Ok(rows) => rows.into_iter().collect(),
            Err(error) => {
                read_failed = true;
                push_read_failure(
                    report,
                    "existing_watermarks",
                    "revoke_watermark",
                    None,
                    None,
                    format_sqlx_error(&error),
                );
                BTreeSet::new()
            }
        }
    } else {
        BTreeSet::new()
    };

    let missing: Vec<String> = active_namespaces
        .difference(&existing_watermarks)
        .cloned()
        .collect();
    let mut ns_hard_refused = BTreeSet::<String>::new();

    for ns in &missing {
        // Hard refusal 1: revocation tombstone in this namespace.
        if tables.contains("objects") {
            match sqlx::query_scalar::<_, i64>(
                "SELECT EXISTS(SELECT 1 FROM objects WHERE namespace=? AND kind='tombstone')",
            )
            .bind(ns)
            .fetch_one(&mut **tx)
            .await
            {
                Ok(has_tombstone) if has_tombstone != 0 => {
                    ns_hard_refused.insert(ns.clone());
                    report
                        .hard_blockers
                        .push(UpgradeHardBlocker::MissingWatermarkHasTombstone {
                            namespace: ns.clone(),
                        });
                }
                Ok(_) => {}
                Err(error) => {
                    ns_hard_refused.insert(ns.clone());
                    push_read_failure(
                        report,
                        "missing_watermark_tombstone",
                        "objects",
                        Some(ns.clone()),
                        None,
                        format_sqlx_error(&error),
                    );
                }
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
            match sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                "SELECT EXISTS(SELECT 1 FROM {cleanup_table} WHERE namespace=?)"
            )))
            .bind(ns)
            .fetch_one(&mut **tx)
            .await
            {
                Ok(present) if present != 0 => {
                    cleanup_tables.push(cleanup_table.to_owned());
                }
                Ok(_) => {}
                Err(error) => {
                    ns_hard_refused.insert(ns.clone());
                    push_read_failure(
                        report,
                        "missing_watermark_cleanup",
                        cleanup_table,
                        Some(ns.clone()),
                        None,
                        format_sqlx_error(&error),
                    );
                }
            }
        }
        if !cleanup_tables.is_empty() {
            ns_hard_refused.insert(ns.clone());
            report
                .hard_blockers
                .push(UpgradeHardBlocker::MissingWatermarkHasCleanupRows {
                    namespace: ns.clone(),
                    tables: cleanup_tables,
                });
        }

        // Hard refusal 5: audit chain verification failed in this namespace.
        if tables.contains("audit")
            && let Err(detail) = verify_namespace_audit_chain_in_tx(tx, ns).await
        {
            ns_hard_refused.insert(ns.clone());
            report
                .hard_blockers
                .push(UpgradeHardBlocker::MissingWatermarkAuditChainInvalid {
                    namespace: ns.clone(),
                    detail,
                });
        }
    }

    (missing, read_failed, ns_hard_refused)
}

async fn next_audit_row(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
    after_seq: Option<i64>,
) -> std::result::Result<Option<sqlx::sqlite::SqliteRow>, sqlx::Error> {
    match after_seq {
        None => sqlx::query(
            "SELECT seq, typeof(payload) AS payload_type, CAST(payload AS BLOB) AS payload_blob,
                        previous_hash, digest
                 FROM audit WHERE namespace=? ORDER BY seq ASC LIMIT 1",
        )
        .bind(namespace)
        .fetch_optional(&mut **tx)
        .await,
        Some(cursor) => sqlx::query(
            "SELECT seq, typeof(payload) AS payload_type, CAST(payload AS BLOB) AS payload_blob,
                        previous_hash, digest
                 FROM audit WHERE namespace=? AND seq > ? ORDER BY seq ASC LIMIT 1",
        )
        .bind(namespace)
        .bind(cursor)
        .fetch_optional(&mut **tx)
        .await,
    }
}

async fn verify_namespace_audit_chain_in_tx(
    tx: &mut Transaction<'_, Sqlite>,
    namespace: &str,
) -> std::result::Result<usize, String> {
    const ALLOWED_AUDIT_FIELDS: &[&str] = &["actor", "role", "operation", "entity", "timestamp"];

    let mut previous = String::new();
    let mut last_seq: i64 = 0;
    let mut cursor: Option<i64> = None;
    let mut rows_fetched = 0usize;

    loop {
        let Some(row) = next_audit_row(tx, namespace, cursor)
            .await
            .map_err(|error| format!("cannot read audit rows: {}", format_sqlx_error(&error)))?
        else {
            break;
        };
        rows_fetched += 1;

        let seq: i64 = row
            .try_get("seq")
            .map_err(|e| format!("invalid audit seq: {}", format_sqlx_error(&e)))?;
        cursor = Some(seq);
        let payload_type: String = row
            .try_get("payload_type")
            .map_err(|e| format!("invalid audit payload type: {}", format_sqlx_error(&e)))?;
        let payload_blob: Vec<u8> = row
            .try_get("payload_blob")
            .map_err(|e| format!("invalid audit payload blob: {}", format_sqlx_error(&e)))?;
        let prev: String = row
            .try_get("previous_hash")
            .map_err(|e| format!("invalid audit previous_hash: {}", format_sqlx_error(&e)))?;
        let digest: String = row
            .try_get("digest")
            .map_err(|e| format!("invalid audit digest: {}", format_sqlx_error(&e)))?;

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
        let payload_text = std::str::from_utf8(&payload_blob)
            .map_err(|_| format!("audit payload is not valid UTF-8 at seq={seq}"))?;
        let payload_value = parse_strict_json(payload_text)
            .map_err(|_| format!("audit payload failed strict JSON parsing at seq={seq}"))?;
        let Some(obj) = payload_value.as_object() else {
            return Err(format!("audit payload is not a JSON object at seq={seq}"));
        };
        for key in obj.keys() {
            if !ALLOWED_AUDIT_FIELDS.contains(&key.as_str()) {
                return Err(format!("audit payload has unexpected field at seq={seq}"));
            }
        }
        let actor = match obj.get("actor") {
            Some(Value::String(s)) => s.as_str(),
            _ => return Err(format!("audit payload invalid field actor at seq={seq}")),
        };
        let role_ok = obj
            .get("role")
            .is_some_and(|v| serde_json::from_value::<Role>(v.clone()).is_ok());
        if !role_ok {
            return Err(format!("audit payload invalid field role at seq={seq}"));
        }
        if !matches!(obj.get("operation"), Some(Value::String(_))) {
            return Err(format!(
                "audit payload invalid field operation at seq={seq}"
            ));
        }
        if !matches!(obj.get("entity"), Some(Value::String(_))) {
            return Err(format!("audit payload invalid field entity at seq={seq}"));
        }
        let timestamp = match obj.get("timestamp").and_then(Value::as_i64) {
            Some(ts) => ts,
            None => {
                return Err(format!(
                    "audit payload invalid field timestamp at seq={seq}"
                ));
            }
        };
        if timestamp < 0 || identifier(actor).is_err() {
            return Err(format!(
                "audit payload invalid actor or timestamp at seq={seq}"
            ));
        }
        previous = digest;
        last_seq = seq;
    }
    Ok(rows_fetched)
}

enum ParsedJobRow {
    Management { operation: String, state: String },
    Redacted,
    LegacyValidationJob,
    Invalid { detail: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyPhase1ValidationJob {
    #[allow(dead_code)]
    id: String,
    #[allow(dead_code)]
    owner: String,
    #[allow(dead_code)]
    run_id: String,
    #[allow(dead_code)]
    state: evo_core::JobState,
    #[allow(dead_code)]
    lease_token: Option<String>,
    #[allow(dead_code)]
    lease_until: i64,
    #[allow(dead_code)]
    deadline: i64,
    #[allow(dead_code)]
    attempts: u32,
    #[allow(dead_code)]
    improver_version: String,
    #[allow(dead_code)]
    task_snapshot: String,
    #[allow(dead_code)]
    result_ids: Vec<String>,
    #[allow(dead_code)]
    error_code: Option<String>,
}

fn classify_job_row(value: &Value) -> ParsedJobRow {
    let Some(obj) = value.as_object() else {
        return ParsedJobRow::Invalid {
            detail: "job body is not a JSON object".into(),
        };
    };
    match obj.get("schema_version") {
        Some(Value::String(schema)) if schema == REDACTED_SCHEMA => ParsedJobRow::Redacted,
        Some(Value::String(schema))
            if schema == MANAGEMENT_JOB_V1_SCHEMA || schema == MANAGEMENT_JOB_V2_SCHEMA =>
        {
            let Some(operation) = obj
                .get("operation")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return ParsedJobRow::Invalid {
                    detail: "management job is missing non-empty string operation".into(),
                };
            };
            let Some(state) = obj
                .get("state")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return ParsedJobRow::Invalid {
                    detail: "management job is missing non-empty string state".into(),
                };
            };
            ParsedJobRow::Management {
                operation: operation.to_owned(),
                state: state.to_owned(),
            }
        }
        Some(Value::String(_)) => ParsedJobRow::Invalid {
            detail: "job row has unrecognized schema_version".into(),
        },
        Some(_) => ParsedJobRow::Invalid {
            detail: "job row has non-string schema_version".into(),
        },
        None => {
            if serde_json::from_value::<LegacyPhase1ValidationJob>(value.clone()).is_ok() {
                ParsedJobRow::LegacyValidationJob
            } else {
                ParsedJobRow::Invalid {
                    detail:
                        "job row has no schema_version and does not match Phase-1 validation job"
                            .into(),
                }
            }
        }
    }
}

async fn next_open_budget_call_row(
    tx: &mut Transaction<'_, Sqlite>,
    after_rowid: Option<i64>,
) -> std::result::Result<Option<sqlx::sqlite::SqliteRow>, sqlx::Error> {
    match after_rowid {
        None => {
            sqlx::query(
                "SELECT rowid,
                        typeof(billing_scope) AS scope_type, CAST(billing_scope AS BLOB) AS scope_blob,
                        typeof(call_id) AS call_type, CAST(call_id AS BLOB) AS call_blob,
                        typeof(state) AS state_type, CAST(state AS BLOB) AS state_blob
                 FROM root_budget_calls
                 WHERE state = 'dispatched'
                    OR (state = 'uncertain' AND dispatch_id IS NOT NULL AND execution_closed = 0)
                    OR (state = 'finalized' AND execution_closed = 0)
                    OR typeof(state) <> 'text'
                    OR state NOT IN ('reserved','dispatched','uncertain','finalized','released','cancelled')
                 ORDER BY rowid ASC LIMIT 1",
            )
            .fetch_optional(&mut **tx)
            .await
        }
        Some(cursor) => {
            sqlx::query(
                "SELECT rowid,
                        typeof(billing_scope) AS scope_type, CAST(billing_scope AS BLOB) AS scope_blob,
                        typeof(call_id) AS call_type, CAST(call_id AS BLOB) AS call_blob,
                        typeof(state) AS state_type, CAST(state AS BLOB) AS state_blob
                 FROM root_budget_calls
                 WHERE (state = 'dispatched'
                    OR (state = 'uncertain' AND dispatch_id IS NOT NULL AND execution_closed = 0)
                    OR (state = 'finalized' AND execution_closed = 0)
                    OR typeof(state) <> 'text'
                    OR state NOT IN ('reserved','dispatched','uncertain','finalized','released','cancelled'))
                   AND rowid > ?
                 ORDER BY rowid ASC LIMIT 1",
            )
            .bind(cursor)
            .fetch_optional(&mut **tx)
            .await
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
    let mut cursor: Option<i64> = None;
    let mut open_calls = Vec::<(String, String, String)>::new();
    loop {
        let row = match next_open_budget_call_row(tx, cursor).await {
            Ok(Some(row)) => row,
            Ok(None) => break,
            Err(error) => {
                push_read_failure(
                    report,
                    "open_budget_executions",
                    "root_budget_calls",
                    None,
                    None,
                    format_sqlx_error(&error),
                );
                break;
            }
        };
        let rowid: i64 = match row.try_get("rowid") {
            Ok(id) => id,
            Err(error) => {
                push_read_failure(
                    report,
                    "open_budget_executions",
                    "root_budget_calls",
                    None,
                    None,
                    format_sqlx_error(&error),
                );
                break;
            }
        };
        cursor = Some(rowid);

        let billing_scope =
            match decode_text_blob_column(&row, "scope_type", "scope_blob", "billing_scope") {
                Ok(v) => v,
                Err(detail) => {
                    push_read_failure(
                        report,
                        "open_budget_executions",
                        "root_budget_calls",
                        None,
                        Some(format!("rowid:{rowid}")),
                        detail,
                    );
                    continue;
                }
            };
        let call_id = match decode_text_blob_column(&row, "call_type", "call_blob", "call_id") {
            Ok(v) => v,
            Err(detail) => {
                push_read_failure(
                    report,
                    "open_budget_executions",
                    "root_budget_calls",
                    None,
                    Some(format!("scope:{billing_scope}/rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        let state = match decode_text_blob_column(&row, "state_type", "state_blob", "state") {
            Ok(v) => v,
            Err(detail) => {
                push_read_failure(
                    report,
                    "open_budget_executions",
                    "root_budget_calls",
                    None,
                    Some(format!("scope:{billing_scope}/call:{call_id}")),
                    detail,
                );
                continue;
            }
        };
        if !matches!(state.as_str(), "dispatched" | "uncertain" | "finalized") {
            push_read_failure(
                report,
                "open_budget_executions",
                "root_budget_calls",
                None,
                Some(format!("scope:{billing_scope}/call:{call_id}")),
                "column state has unrecognized budget call state",
            );
            continue;
        }
        open_calls.push((billing_scope, call_id, state));
    }

    open_calls.sort();
    for (billing_scope, call_id, state) in open_calls {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::OpenBudgetExecution {
                billing_scope,
                call_id,
                state,
            });
    }
}

async fn next_run_collision_candidate_row(
    tx: &mut Transaction<'_, Sqlite>,
    after_rowid: Option<i64>,
) -> std::result::Result<Option<sqlx::sqlite::SqliteRow>, sqlx::Error> {
    match after_rowid {
        None => {
            sqlx::query(
                "SELECT r.rowid AS r_rowid,
                        typeof(r.namespace) AS ns_type, CAST(r.namespace AS BLOB) AS ns_blob,
                        typeof(r.id) AS id_type, CAST(r.id AS BLOB) AS id_blob,
                        typeof(a.body) AS body_type, CAST(a.body AS BLOB) AS body_blob
                 FROM objects r
                 JOIN objects a
                   ON a.namespace = r.namespace AND a.kind = 'artifact' AND a.id = r.id
                 WHERE r.kind = 'run'
                 ORDER BY r.rowid ASC LIMIT 1",
            )
            .fetch_optional(&mut **tx)
            .await
        }
        Some(cursor) => {
            sqlx::query(
                "SELECT r.rowid AS r_rowid,
                        typeof(r.namespace) AS ns_type, CAST(r.namespace AS BLOB) AS ns_blob,
                        typeof(r.id) AS id_type, CAST(r.id AS BLOB) AS id_blob,
                        typeof(a.body) AS body_type, CAST(a.body AS BLOB) AS body_blob
                 FROM objects r
                 JOIN objects a
                   ON a.namespace = r.namespace AND a.kind = 'artifact' AND a.id = r.id
                 WHERE r.kind = 'run' AND r.rowid > ?
                 ORDER BY r.rowid ASC LIMIT 1",
            )
            .bind(cursor)
            .fetch_optional(&mut **tx)
            .await
        }
    }
}

async fn check_run_service_run_collisions(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    already_unparseable: &BTreeSet<(String, String, String)>,
    report: &mut UpgradeScanReport,
) {
    if !tables.contains("objects") || !tables.contains("dependencies") {
        return;
    }

    let mut cursor: Option<i64> = None;
    let mut collisions = Vec::<(String, String)>::new();
    loop {
        let row = match next_run_collision_candidate_row(tx, cursor).await {
            Ok(Some(row)) => row,
            Ok(None) => break,
            Err(error) => {
                push_read_failure(
                    report,
                    "run_service_run_collisions",
                    "objects",
                    None,
                    None,
                    format_sqlx_error(&error),
                );
                break;
            }
        };
        let rowid: i64 = match row.try_get("r_rowid") {
            Ok(id) => id,
            Err(error) => {
                push_read_failure(
                    report,
                    "run_service_run_collisions",
                    "objects",
                    None,
                    None,
                    format_sqlx_error(&error),
                );
                break;
            }
        };
        cursor = Some(rowid);

        let namespace = match decode_text_blob_column(&row, "ns_type", "ns_blob", "namespace") {
            Ok(v) => v,
            Err(detail) => {
                push_read_failure(
                    report,
                    "run_service_run_collisions",
                    "objects",
                    None,
                    Some(format!("rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        let id = match decode_text_blob_column(&row, "id_type", "id_blob", "id") {
            Ok(v) => v,
            Err(detail) => {
                push_read_failure(
                    report,
                    "run_service_run_collisions",
                    "objects",
                    Some(namespace),
                    Some(format!("rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        let artifact_body = match decode_text_blob_column(&row, "body_type", "body_blob", "body") {
            Ok(v) => v,
            Err(detail) => {
                push_read_failure(
                    report,
                    "run_service_run_collisions",
                    "objects",
                    Some(namespace),
                    Some(format!("artifact:{id}")),
                    detail,
                );
                continue;
            }
        };
        let artifact_value = match parse_strict_json(&artifact_body) {
            Ok(value) => value,
            Err(_) => {
                if !already_unparseable.contains(&(
                    namespace.clone(),
                    "artifact".into(),
                    id.clone(),
                )) {
                    report
                        .hard_blockers
                        .push(UpgradeHardBlocker::UnparseableObjectRecord {
                            check: "run_service_run_collisions".into(),
                            namespace,
                            kind: "artifact".into(),
                            id,
                            detail: "artifact body failed strict JSON parsing".into(),
                        });
                }
                continue;
            }
        };
        let is_service_run =
            match valid_service_run_source(tx, &namespace, &id, &artifact_value).await {
                Ok(v) => v,
                Err(_) => {
                    push_read_failure(
                        report,
                        "run_service_run_collisions.service_run",
                        "objects",
                        Some(namespace),
                        Some(format!("artifact:{id}")),
                        "failed to check service-run dependency source",
                    );
                    continue;
                }
            };
        if !is_service_run {
            continue;
        }
        let is_trusted_run =
            match registered_source_in_tx(tx, &namespace, RevocableSourceKind::TrustedRun, &id)
                .await
            {
                Ok(v) => v,
                Err(_) => {
                    push_read_failure(
                        report,
                        "run_service_run_collisions.trusted_run",
                        "objects",
                        Some(namespace),
                        Some(format!("run:{id}")),
                        "failed to check trusted-run source registration",
                    );
                    continue;
                }
            };
        if is_trusted_run {
            collisions.push((namespace, id));
        }
    }

    collisions.sort();
    for (namespace, id) in collisions {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::RunServiceRunIdCollision { namespace, id });
    }
}

async fn check_external_services_and_capacity_full(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    summary: &ObjectsScanSummary,
    report: &mut UpgradeScanReport,
) {
    if !tables.contains("objects") {
        return;
    }

    // 1. External services headroom (limit = 50) + expected upgrade demand per
    //    active formal release pointer (computed from already-streamed metadata).
    let limit = CapacityItem::ExternalService.limit();
    match count_external_services(tx).await {
        Ok(used) => {
            let remaining = limit.saturating_sub(used);
            let expected = estimate_external_services_needed(summary);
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
        Err(_) => {
            push_read_failure(
                report,
                "external_services_count",
                "objects",
                None,
                None,
                "failed to count external services",
            );
        }
    }

    // 2. Event and Skill capacity-full advisories (plan2:D-119 #5, plan2:A1-21).
    let event_limit = CapacityItem::Event.limit();
    match count_events_unindexed(tx).await {
        Ok(event_used) if event_used >= event_limit => {
            report.capacity_full_advisories.push(CapacityFullAdvisory {
                item: "Event".into(),
                used: event_used,
                limit: event_limit,
                upgrade_effect: "This upgrade will not allow the instance to accept new runs."
                    .into(),
                remediation: "Event has no archive path; free slots by revoking unused event/import sources and running revocation cleanup to completion, or migrate to a new instance if slots cannot be freed.".into(),
            });
        }
        Ok(_) => {}
        Err(_) => {
            push_read_failure(
                report,
                "event_capacity_count",
                "objects",
                None,
                None,
                "failed to count event capacity",
            );
        }
    }

    let skill_limit = CapacityItem::Skill.limit();
    match count_skills_unindexed(tx).await {
        Ok(skill_used) if skill_used >= skill_limit => {
            report.capacity_full_advisories.push(CapacityFullAdvisory {
                item: "Skill".into(),
                used: skill_used,
                limit: skill_limit,
                upgrade_effect: "This upgrade will not allow the instance to accept new runs."
                    .into(),
                remediation: "Skill has no archive path; free slots by revoking unused skill sources and running revocation cleanup to completion, or migrate to a new instance if slots cannot be freed.".into(),
            });
        }
        Ok(_) => {}
        Err(_) => {
            push_read_failure(
                report,
                "skill_capacity_count",
                "objects",
                None,
                None,
                "failed to count skill capacity",
            );
        }
    }
}

fn estimate_external_services_needed(summary: &ObjectsScanSummary) -> u64 {
    let mut expected = 0u64;
    for (namespace, ptr) in &summary.active_pointers {
        if !summary
            .non_redacted_releases
            .contains(&(namespace.clone(), ptr.active_release_id.clone()))
        {
            continue;
        }
        // +1 provider registration for every pointer with an active formal release.
        expected = expected.saturating_add(1);

        // +1 meter registration when that pointer's frozen profile carries
        // `resource_instrumentation_id`.
        let selection_id = format!("formal-profile-{}", ptr.profile_id);
        if let Some(registration_id) = summary
            .profile_selections_by_id
            .get(&(namespace.clone(), selection_id))
            && summary
                .frozen_profiles_with_meter
                .contains(&(namespace.clone(), registration_id.clone()))
        {
            expected = expected.saturating_add(1);
        }
    }
    expected
}

async fn next_idempotency_row(
    tx: &mut Transaction<'_, Sqlite>,
    after_rowid: Option<i64>,
) -> std::result::Result<Option<sqlx::sqlite::SqliteRow>, sqlx::Error> {
    match after_rowid {
        None => {
            sqlx::query(
                "SELECT rowid,
                        typeof(namespace) AS ns_type, CAST(namespace AS BLOB) AS ns_blob,
                        typeof(actor) AS actor_type, CAST(actor AS BLOB) AS actor_blob,
                        typeof(operation) AS op_type, CAST(operation AS BLOB) AS op_blob,
                        typeof(request_key) AS rk_type, CAST(request_key AS BLOB) AS rk_blob,
                        typeof(response) AS resp_type, CAST(response AS BLOB) AS resp_blob
                 FROM idempotency ORDER BY rowid ASC LIMIT 1",
            )
            .fetch_optional(&mut **tx)
            .await
        }
        Some(cursor) => {
            sqlx::query(
                "SELECT rowid,
                        typeof(namespace) AS ns_type, CAST(namespace AS BLOB) AS ns_blob,
                        typeof(actor) AS actor_type, CAST(actor AS BLOB) AS actor_blob,
                        typeof(operation) AS op_type, CAST(operation AS BLOB) AS op_blob,
                        typeof(request_key) AS rk_type, CAST(request_key AS BLOB) AS rk_blob,
                        typeof(response) AS resp_type, CAST(response AS BLOB) AS resp_blob
                 FROM idempotency WHERE rowid > ? ORDER BY rowid ASC LIMIT 1",
            )
            .bind(cursor)
            .fetch_optional(&mut **tx)
            .await
        }
    }
}

async fn scan_idempotency_null_watermarks_streaming(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    missing_watermark_set: &BTreeSet<String>,
    ns_hard_refused: &mut BTreeSet<String>,
    report: &mut UpgradeScanReport,
) -> bool {
    if !tables.contains("idempotency") || missing_watermark_set.is_empty() {
        return false;
    }

    let mut cursor: Option<i64> = None;
    let mut unknown_ns_read_failed = false;

    loop {
        let row = match next_idempotency_row(tx, cursor).await {
            Ok(Some(row)) => row,
            Ok(None) => break,
            Err(error) => {
                unknown_ns_read_failed = true;
                push_read_failure(
                    report,
                    "null_watermark_idempotency",
                    "idempotency",
                    None,
                    None,
                    format_sqlx_error(&error),
                );
                break;
            }
        };
        let rowid: i64 = match row.try_get("rowid") {
            Ok(id) => id,
            Err(error) => {
                unknown_ns_read_failed = true;
                push_read_failure(
                    report,
                    "null_watermark_idempotency",
                    "idempotency",
                    None,
                    None,
                    format_sqlx_error(&error),
                );
                break;
            }
        };
        cursor = Some(rowid);

        let ns = match decode_text_blob_column(&row, "ns_type", "ns_blob", "namespace") {
            Ok(v) => v,
            Err(detail) => {
                unknown_ns_read_failed = true;
                push_read_failure(
                    report,
                    "null_watermark_idempotency",
                    "idempotency",
                    None,
                    Some(format!("rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        if !missing_watermark_set.contains(&ns) {
            continue;
        }
        let actor = match decode_text_blob_column(&row, "actor_type", "actor_blob", "actor") {
            Ok(v) => v,
            Err(detail) => {
                ns_hard_refused.insert(ns.clone());
                push_read_failure(
                    report,
                    "null_watermark_idempotency",
                    "idempotency",
                    Some(ns),
                    Some(format!("rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        let operation = match decode_text_blob_column(&row, "op_type", "op_blob", "operation") {
            Ok(v) => v,
            Err(detail) => {
                ns_hard_refused.insert(ns.clone());
                push_read_failure(
                    report,
                    "null_watermark_idempotency",
                    "idempotency",
                    Some(ns),
                    Some(format!("{actor}:rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        let request_key = match decode_text_blob_column(&row, "rk_type", "rk_blob", "request_key") {
            Ok(v) => v,
            Err(detail) => {
                ns_hard_refused.insert(ns.clone());
                push_read_failure(
                    report,
                    "null_watermark_idempotency",
                    "idempotency",
                    Some(ns),
                    Some(format!("{actor}:{operation}:rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        let record_ref = format!("{actor}:{operation}:{request_key}");
        let raw = match decode_text_blob_column(&row, "resp_type", "resp_blob", "response") {
            Ok(v) => v,
            Err(detail) => {
                ns_hard_refused.insert(ns.clone());
                push_read_failure(
                    report,
                    "null_watermark_idempotency",
                    "idempotency",
                    Some(ns),
                    Some(record_ref),
                    detail,
                );
                continue;
            }
        };
        let value = match parse_strict_json(&raw) {
            Ok(v) => v,
            Err(_) => {
                ns_hard_refused.insert(ns.clone());
                report
                    .hard_blockers
                    .push(UpgradeHardBlocker::UnparseableObjectRecord {
                        check: "null_watermark_idempotency".into(),
                        namespace: ns,
                        kind: "idempotency".into(),
                        id: record_ref,
                        detail: "response failed strict JSON parsing".into(),
                    });
                continue;
            }
        };
        let mut paths = Vec::new();
        collect_null_watermark_paths(&value, "$", 0, &mut paths);
        for field_path in paths {
            report
                .confirmation_list
                .push(UpgradeConfirmationItem::NullWatermarkRecord {
                    namespace: ns.clone(),
                    source_table: "idempotency".into(),
                    record_ref: record_ref.clone(),
                    field_path,
                    consequence: NULL_WATERMARK_CONSEQUENCE.into(),
                });
        }
    }

    unknown_ns_read_failed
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParsedReleaseState {
    Approved,
    Canary,
    Active,
    Superseded,
    RolledBack,
    Revoked,
}

impl ParsedReleaseState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Canary => "canary",
            Self::Active => "active",
            Self::Superseded => "superseded",
            Self::RolledBack => "rolled_back",
            Self::Revoked => "revoked",
        }
    }
}

struct ParsedRelease {
    profile_id: String,
    candidate_id: String,
    bundle_digest: String,
    environment_digest: String,
    state: ParsedReleaseState,
}

struct ParsedPointer {
    pointer_id: String,
    profile_id: String,
    active_release_id: String,
}

#[derive(Clone)]
struct ParsedToolSourceSummary {
    domain: Option<String>,
    digest: Option<String>,
}

#[derive(Default)]
struct ObjectsScanSummary {
    rows_fetched: usize,
    tickets: BTreeMap<(String, String), ParsedTicket>,
    reports: Vec<(String, ParsedFormalReport)>,
    reports_by_ticket: BTreeSet<(String, String)>,
    redacted_candidates: BTreeSet<(String, String)>,
    redacted_releases: BTreeSet<(String, String)>,
    non_redacted_releases: BTreeSet<(String, String)>,
    candidates_by_bundle: BTreeMap<(String, String), String>,
    releases: BTreeMap<(String, String), ParsedRelease>,
    releases_by_candidate: BTreeSet<(String, String)>,
    releases_by_report: BTreeSet<(String, String)>,
    active_pointers: Vec<(String, ParsedPointer)>,
    pointer_for_release: BTreeMap<(String, String), String>,
    bundle_tool_sources: BTreeMap<(String, String), ParsedToolSourceSummary>,
    profile_selections: BTreeMap<(String, String), String>,
    profile_selections_by_id: BTreeMap<(String, String), String>,
    frozen_profiles_with_meter: BTreeSet<(String, String)>,
    frozen_profile_tool_sources_by_id: BTreeMap<(String, String), ParsedToolSourceSummary>,
    frozen_profile_tool_sources_by_env: BTreeMap<(String, String, String), ParsedToolSourceSummary>,
    unparseable_objects: BTreeSet<(String, String, String)>,
}

fn summarize_tool_source(
    tool_source: &Value,
    ns: &str,
    record_ref: &str,
    report: &mut UpgradeScanReport,
) -> ParsedToolSourceSummary {
    let domain = tool_source
        .get("domain")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let digest = match canonical_fingerprint(tool_source) {
        Ok(d) => Some(d),
        Err(_) => {
            push_read_failure(
                report,
                "tool_source_fingerprint",
                "objects",
                Some(ns.to_owned()),
                Some(record_ref.to_owned()),
                "failed to fingerprint stored tool_source",
            );
            None
        }
    };
    ParsedToolSourceSummary { domain, digest }
}

async fn next_object_row(
    tx: &mut Transaction<'_, Sqlite>,
    after_rowid: Option<i64>,
) -> std::result::Result<Option<sqlx::sqlite::SqliteRow>, sqlx::Error> {
    match after_rowid {
        None => {
            sqlx::query(
                "SELECT rowid,
                        typeof(namespace) AS ns_type, CAST(namespace AS BLOB) AS ns_blob,
                        typeof(kind) AS kind_type, CAST(kind AS BLOB) AS kind_blob,
                        typeof(id) AS id_type, CAST(id AS BLOB) AS id_blob,
                        typeof(body) AS body_type, CAST(body AS BLOB) AS body_blob
                 FROM objects ORDER BY rowid ASC LIMIT 1",
            )
            .fetch_optional(&mut **tx)
            .await
        }
        Some(cursor) => {
            sqlx::query(
                "SELECT rowid,
                        typeof(namespace) AS ns_type, CAST(namespace AS BLOB) AS ns_blob,
                        typeof(kind) AS kind_type, CAST(kind AS BLOB) AS kind_blob,
                        typeof(id) AS id_type, CAST(id AS BLOB) AS id_blob,
                        typeof(body) AS body_type, CAST(body AS BLOB) AS body_blob
                 FROM objects WHERE rowid > ? ORDER BY rowid ASC LIMIT 1",
            )
            .bind(cursor)
            .fetch_optional(&mut **tx)
            .await
        }
    }
}

async fn scan_objects_streaming(
    tx: &mut Transaction<'_, Sqlite>,
    tables: &BTreeSet<String>,
    missing_watermark_set: &BTreeSet<String>,
    ns_hard_refused: &mut BTreeSet<String>,
    report: &mut UpgradeScanReport,
) -> (ObjectsScanSummary, bool) {
    let mut summary = ObjectsScanSummary::default();
    if !tables.contains("objects") {
        return (summary, false);
    }

    let mut cursor: Option<i64> = None;
    let mut unknown_ns_read_failed = false;
    let mut missing_wm_redacted = BTreeSet::<String>::new();
    let mut missing_wm_revoke_jobs = BTreeMap::<String, BTreeSet<String>>::new();
    let mut non_terminal_jobs = Vec::<(String, String, String, String)>::new();

    loop {
        let row = match next_object_row(tx, cursor).await {
            Ok(Some(row)) => row,
            Ok(None) => break,
            Err(error) => {
                unknown_ns_read_failed = true;
                push_read_failure(
                    report,
                    "objects_scan",
                    "objects",
                    None,
                    None,
                    format_sqlx_error(&error),
                );
                break;
            }
        };
        summary.rows_fetched += 1;

        let rowid: i64 = match row.try_get("rowid") {
            Ok(id) => id,
            Err(error) => {
                unknown_ns_read_failed = true;
                push_read_failure(
                    report,
                    "objects_scan",
                    "objects",
                    None,
                    None,
                    format_sqlx_error(&error),
                );
                break;
            }
        };
        cursor = Some(rowid);

        let ns = match decode_text_blob_column(&row, "ns_type", "ns_blob", "namespace") {
            Ok(v) => v,
            Err(detail) => {
                unknown_ns_read_failed = true;
                push_read_failure(
                    report,
                    "objects_scan",
                    "objects",
                    None,
                    Some(format!("rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        let kind = match decode_text_blob_column(&row, "kind_type", "kind_blob", "kind") {
            Ok(v) => v,
            Err(detail) => {
                if missing_watermark_set.contains(&ns) {
                    ns_hard_refused.insert(ns.clone());
                }
                push_read_failure(
                    report,
                    "objects_scan",
                    "objects",
                    Some(ns),
                    Some(format!("rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        let id = match decode_text_blob_column(&row, "id_type", "id_blob", "id") {
            Ok(v) => v,
            Err(detail) => {
                if missing_watermark_set.contains(&ns) {
                    ns_hard_refused.insert(ns.clone());
                }
                push_read_failure(
                    report,
                    "objects_scan",
                    "objects",
                    Some(ns),
                    Some(format!("{kind}:rowid:{rowid}")),
                    detail,
                );
                continue;
            }
        };
        let raw = match decode_text_blob_column(&row, "body_type", "body_blob", "body") {
            Ok(v) => v,
            Err(detail) => {
                if missing_watermark_set.contains(&ns) {
                    ns_hard_refused.insert(ns.clone());
                }
                push_read_failure(
                    report,
                    "objects_scan",
                    "objects",
                    Some(ns),
                    Some(format!("{kind}:{id}")),
                    detail,
                );
                continue;
            }
        };

        let value = match parse_strict_json(&raw) {
            Ok(v) => v,
            Err(_) => {
                if missing_watermark_set.contains(&ns) {
                    ns_hard_refused.insert(ns.clone());
                }
                summary
                    .unparseable_objects
                    .insert((ns.clone(), kind.clone(), id.clone()));
                report
                    .hard_blockers
                    .push(UpgradeHardBlocker::UnparseableObjectRecord {
                        check: "objects_scan".into(),
                        namespace: ns,
                        kind,
                        id,
                        detail: "body failed strict JSON parsing".into(),
                    });
                continue;
            }
        };
        drop(raw);

        let schema = value
            .get("schema_version")
            .and_then(Value::as_str)
            .unwrap_or_default();

        // Missing-watermark Hard Refusal 3 (`rsia.redacted.v1`) and Category 6
        // (`watermark` / `revoke_watermark` == null).
        if missing_watermark_set.contains(&ns) {
            if schema == REDACTED_SCHEMA {
                ns_hard_refused.insert(ns.clone());
                missing_wm_redacted.insert(ns.clone());
            }
            let mut paths = Vec::new();
            collect_null_watermark_paths(&value, "$", 0, &mut paths);
            for field_path in paths {
                report
                    .confirmation_list
                    .push(UpgradeConfirmationItem::NullWatermarkRecord {
                        namespace: ns.clone(),
                        source_table: "objects".into(),
                        record_ref: format!("{kind}:{id}"),
                        field_path,
                        consequence: NULL_WATERMARK_CONSEQUENCE.into(),
                    });
            }
        }

        // Management job checks (Hard Refusal 4 + non-terminal management jobs).
        if kind == "job" {
            match classify_job_row(&value) {
                ParsedJobRow::Management { operation, state } => {
                    if missing_watermark_set.contains(&ns)
                        && operation == SOURCE_REVOKE_OPERATION
                        && state == "succeeded"
                    {
                        ns_hard_refused.insert(ns.clone());
                        missing_wm_revoke_jobs
                            .entry(ns.clone())
                            .or_default()
                            .insert(id.clone());
                    }
                    if !matches!(
                        state.as_str(),
                        "succeeded" | "failed" | "cancelled" | "blocked"
                    ) {
                        non_terminal_jobs.push((ns.clone(), id.clone(), operation, state));
                    }
                }
                ParsedJobRow::Redacted | ParsedJobRow::LegacyValidationJob => {}
                ParsedJobRow::Invalid { detail } => {
                    if missing_watermark_set.contains(&ns) {
                        ns_hard_refused.insert(ns.clone());
                    }
                    summary
                        .unparseable_objects
                        .insert((ns.clone(), kind.clone(), id.clone()));
                    report
                        .hard_blockers
                        .push(UpgradeHardBlocker::UnparseableObjectRecord {
                            check: "management_jobs".into(),
                            namespace: ns.clone(),
                            kind: kind.clone(),
                            id: id.clone(),
                            detail,
                        });
                }
            }
        }

        // Pinned source-run outgoing edges across all non-tombstone non-redacted objects.
        if kind != "tombstone" && schema != REDACTED_SCHEMA {
            let envelope_record_kind = (schema == TYPED_ARTIFACT_ENVELOPE_SCHEMA)
                .then(|| value.get("record_kind").and_then(Value::as_str))
                .flatten();
            collect_pinned_source_run_out_edges_in_value(
                &ns,
                &kind,
                &id,
                envelope_record_kind,
                &value,
                &mut report.confirmation_list,
            );
        }

        // Lifecycle, active pointer, external-service meter, and tool-source metadata.
        if schema == REDACTED_SCHEMA {
            match kind.as_str() {
                "artifact" | "candidate" => {
                    summary.redacted_candidates.insert((ns, id));
                }
                "release" => {
                    summary.redacted_releases.insert((ns, id));
                }
                _ => {}
            }
            continue;
        }
        if kind == "release" {
            summary
                .non_redacted_releases
                .insert((ns.clone(), id.clone()));
        }

        // Confirmation-list family parsing: candidates, tickets, formal reports,
        // releases, and pointers fail closed with `UnparseableObjectRecord` when
        // missing required fields, wrong field types, or unrecognized versions.
        // Unrelated artifacts are skipped cleanly.
        let mut record_unparseable = |check: &str, detail: String| {
            if missing_watermark_set.contains(&ns) {
                ns_hard_refused.insert(ns.clone());
            }
            summary
                .unparseable_objects
                .insert((ns.clone(), kind.clone(), id.clone()));
            report
                .hard_blockers
                .push(UpgradeHardBlocker::UnparseableObjectRecord {
                    check: check.to_owned(),
                    namespace: ns.clone(),
                    kind: kind.clone(),
                    id: id.clone(),
                    detail,
                });
        };

        let is_ordinary_skill_proposal = kind == "candidate"
            && value.get("schema_version").is_none()
            && value.get("proposal").is_some_and(Value::is_object);
        let is_candidate_family = (kind == "candidate" && !is_ordinary_skill_proposal)
            || (kind == "artifact" && schema.starts_with("rsia.release_candidate."));
        let is_release_family = kind == "release"
            || (kind == "artifact" && schema.starts_with("rsia.persistent_release."));
        let is_pointer_family = kind == "pointer"
            || (kind == "artifact" && schema.starts_with("rsia.profile_pointer."));
        let is_bare_ticket_family =
            kind == "artifact" && schema.starts_with("rsia.evaluation_ticket.");
        let is_bare_report_family = kind == "artifact"
            && (schema.starts_with("rsia.formal_evaluation.")
                || schema.starts_with("rsia.formal_judgment."));
        let is_envelope_family =
            kind == "artifact" && schema.starts_with("rsia.typed_artifact_envelope.");
        let has_family_record_kind_with_non_string_schema = kind == "artifact"
            && value.get("schema_version").is_some_and(|v| !v.is_string())
            && value
                .get("record_kind")
                .and_then(Value::as_str)
                .is_some_and(|rk| {
                    rk.starts_with("evaluation_ticket_v")
                        || rk.starts_with("formal_evaluation_v")
                        || rk.starts_with("formal_judgment_v")
                });

        if is_candidate_family {
            match parse_candidate_row(&value) {
                Ok(bundle_digest) => {
                    summary
                        .candidates_by_bundle
                        .entry((ns, bundle_digest))
                        .or_insert_with(|| id);
                }
                Err(detail) => record_unparseable("confirmation_candidates", detail),
            }
        } else if is_release_family {
            match parse_release_row(&value) {
                Ok((release_id, parsed, report_id)) => {
                    summary
                        .releases_by_candidate
                        .insert((ns.clone(), parsed.candidate_id.clone()));
                    if let Some(report_id) = report_id {
                        summary.releases_by_report.insert((ns.clone(), report_id));
                    }
                    summary.releases.insert((ns, release_id), parsed);
                }
                Err(detail) => record_unparseable("confirmation_releases", detail),
            }
        } else if is_pointer_family {
            match parse_pointer_row(&value) {
                Ok(Some(ptr)) => {
                    summary
                        .pointer_for_release
                        .entry((ns.clone(), ptr.active_release_id.clone()))
                        .or_insert_with(|| ptr.pointer_id.clone());
                    summary.active_pointers.push((ns, ptr));
                }
                Ok(None) => {}
                Err(detail) => record_unparseable("confirmation_pointers", detail),
            }
        } else if is_bare_ticket_family {
            record_unparseable(
                "confirmation_tickets",
                "unrecognized value for field schema_version".into(),
            );
        } else if is_bare_report_family {
            record_unparseable(
                "confirmation_reports",
                "unrecognized value for field schema_version".into(),
            );
        } else if has_family_record_kind_with_non_string_schema {
            record_unparseable(
                "confirmation_envelope",
                "invalid type for field schema_version".into(),
            );
        } else if is_envelope_family {
            if schema != TYPED_ARTIFACT_ENVELOPE_SCHEMA {
                record_unparseable(
                    "confirmation_envelope",
                    "unrecognized value for field schema_version".into(),
                );
            } else {
                let Some(obj) = value.as_object() else {
                    record_unparseable(
                        "confirmation_envelope",
                        "record body is not a JSON object".into(),
                    );
                    continue;
                };
                match require_non_empty_str(obj, "record_kind", "record_kind") {
                    Err(detail) => record_unparseable("confirmation_envelope", detail),
                    Ok(EVALUATION_TICKET_RECORD_KIND) => match obj.get("payload") {
                        Some(payload) => match parse_ticket_payload(&id, payload) {
                            Ok(ticket) => {
                                summary
                                    .tickets
                                    .insert((ns, ticket.ticket_id.clone()), ticket);
                            }
                            Err(detail) => record_unparseable("confirmation_tickets", detail),
                        },
                        None => record_unparseable(
                            "confirmation_tickets",
                            "missing required field payload".into(),
                        ),
                    },
                    Ok(rk) if rk.starts_with("evaluation_ticket_v") => record_unparseable(
                        "confirmation_tickets",
                        "unrecognized value for field record_kind".into(),
                    ),
                    Ok(FORMAL_EVALUATION_RECORD_KIND) => match obj.get("payload") {
                        Some(payload) => match parse_formal_report_payload(payload) {
                            Ok(parsed) => {
                                summary
                                    .reports_by_ticket
                                    .insert((ns.clone(), parsed.ticket_id.clone()));
                                summary.reports.push((ns, parsed));
                            }
                            Err(detail) => record_unparseable("confirmation_reports", detail),
                        },
                        None => record_unparseable(
                            "confirmation_reports",
                            "missing required field payload".into(),
                        ),
                    },
                    Ok(rk)
                        if rk.starts_with("formal_evaluation_v")
                            || rk.starts_with("formal_judgment_v") =>
                    {
                        record_unparseable(
                            "confirmation_reports",
                            "unrecognized value for field record_kind".into(),
                        );
                    }
                    Ok(_) => {
                        // Non-confirmation typed_artifact_envelope record_kind: skip cleanly.
                    }
                }
            }
        } else {
            match (kind.as_str(), schema) {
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
                        let ts_summary = summarize_tool_source(
                            tool_source,
                            &ns,
                            &format!("{kind}:{id}"),
                            report,
                        );
                        summary
                            .bundle_tool_sources
                            .entry((ns, bundle_digest.to_owned()))
                            .or_insert(ts_summary);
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
                        summary
                            .profile_selections_by_id
                            .insert((ns.clone(), id), registration_id.to_owned());
                        summary
                            .profile_selections
                            .insert((ns, profile_id.to_owned()), registration_id.to_owned());
                    }
                }
                ("artifact", FROZEN_PROFILE_V1_SCHEMA | FROZEN_PROFILE_V2_SCHEMA) => {
                    if value
                        .get("resource_instrumentation_id")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    {
                        summary
                            .frozen_profiles_with_meter
                            .insert((ns.clone(), id.clone()));
                    }
                    if schema == FROZEN_PROFILE_V2_SCHEMA
                        && let Some(tool_source) = value
                            .get("system_snapshot")
                            .and_then(|s| s.get("tool_source"))
                            .filter(|ts| ts.is_object())
                    {
                        let ts_summary = summarize_tool_source(
                            tool_source,
                            &ns,
                            &format!("{kind}:{id}"),
                            report,
                        );
                        summary
                            .frozen_profile_tool_sources_by_id
                            .insert((ns.clone(), id), ts_summary.clone());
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
                            summary
                                .frozen_profile_tool_sources_by_env
                                .entry((ns, profile_id.to_owned(), env_digest.to_owned()))
                                .or_insert(ts_summary);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for ns in missing_wm_redacted {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::MissingWatermarkHasRedactedObject { namespace: ns });
    }
    for (ns, job_ids) in missing_wm_revoke_jobs {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::MissingWatermarkHasSucceededRevokeJob {
                namespace: ns,
                job_ids: job_ids.into_iter().collect(),
            });
    }
    non_terminal_jobs.sort();
    for (namespace, job_id, operation, state) in non_terminal_jobs {
        report
            .hard_blockers
            .push(UpgradeHardBlocker::NonTerminalManagementJob {
                namespace,
                job_id,
                operation,
                state,
            });
    }

    (summary, unknown_ns_read_failed)
}

fn finalize_lifecycle_and_tool_confirmations(
    summary: &ObjectsScanSummary,
    current_tool_sources: &[ToolSourceV1],
    report: &mut UpgradeScanReport,
) {
    let out = &mut report.confirmation_list;

    // Category 1: issued evaluation ticket not completed.
    for ((ns, ticket_id), ticket) in &summary.tickets {
        let terminal_lifecycle = matches!(
            ticket.lifecycle.as_str(),
            "complete_batch" | "early_stopped" | "invalid"
        );
        let has_report = summary
            .reports_by_ticket
            .contains(&(ns.clone(), ticket_id.clone()));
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
    for (ns, formal_report) in &summary.reports {
        if !formal_report.is_complete_batch {
            continue;
        }
        if summary
            .releases_by_report
            .contains(&(ns.clone(), formal_report.report_id.clone()))
        {
            continue;
        }
        let ticket = summary
            .tickets
            .get(&(ns.clone(), formal_report.ticket_id.clone()));
        let candidate_id = ticket
            .and_then(|t| t.candidate_id.clone())
            .or_else(|| {
                formal_report
                    .candidate_bundle_digest
                    .as_ref()
                    .and_then(|d| {
                        summary
                            .candidates_by_bundle
                            .get(&(ns.clone(), d.clone()))
                            .cloned()
                    })
            })
            .or_else(|| {
                ticket
                    .and_then(|t| t.candidate_bundle_digest.as_ref())
                    .and_then(|d| {
                        summary
                            .candidates_by_bundle
                            .get(&(ns.clone(), d.clone()))
                            .cloned()
                    })
            })
            .or_else(|| ticket.and_then(|t| t.candidate_digest.clone()))
            .unwrap_or_else(|| formal_report.ticket_id.clone());

        if summary
            .redacted_candidates
            .contains(&(ns.clone(), candidate_id.clone()))
        {
            continue;
        }
        if summary
            .releases_by_candidate
            .contains(&(ns.clone(), candidate_id.clone()))
        {
            continue;
        }
        out.push(UpgradeConfirmationItem::ReportedCandidateUnapproved {
            namespace: ns.clone(),
            candidate_id,
            report_id: formal_report.report_id.clone(),
            ticket_id: formal_report.ticket_id.clone(),
            consequence: INVALIDATED_AFTER_REGISTRATION_APPEND_CONSEQUENCE.into(),
        });
    }

    // Category 3 (Approved/Canary not activated) & Category 4 (Active formal release).
    let mut emitted_active = BTreeSet::<(String, String)>::new();
    for ((ns, release_id), release) in &summary.releases {
        match release.state {
            ParsedReleaseState::Approved | ParsedReleaseState::Canary => {
                out.push(UpgradeConfirmationItem::ReleaseUnactivated {
                    namespace: ns.clone(),
                    release_id: release_id.clone(),
                    profile_id: release.profile_id.clone(),
                    candidate_id: release.candidate_id.clone(),
                    state: release.state.as_str().to_owned(),
                    consequence: INVALIDATED_AFTER_REGISTRATION_APPEND_CONSEQUENCE.into(),
                });
            }
            ParsedReleaseState::Active => {
                emitted_active.insert((ns.clone(), release_id.clone()));
                out.push(UpgradeConfirmationItem::ActiveFormalRelease {
                    namespace: ns.clone(),
                    profile_id: release.profile_id.clone(),
                    release_id: release_id.clone(),
                    pointer_id: summary
                        .pointer_for_release
                        .get(&(ns.clone(), release_id.clone()))
                        .cloned(),
                    consequence: ACTIVE_RELEASE_CONSEQUENCE.into(),
                });
            }
            ParsedReleaseState::Superseded
            | ParsedReleaseState::RolledBack
            | ParsedReleaseState::Revoked => {}
        }
    }
    for (ns, ptr) in &summary.active_pointers {
        let key = (ns.clone(), ptr.active_release_id.clone());
        if summary.releases.contains_key(&key) && emitted_active.insert(key) {
            out.push(UpgradeConfirmationItem::ActiveFormalRelease {
                namespace: ns.clone(),
                profile_id: ptr.profile_id.clone(),
                release_id: ptr.active_release_id.clone(),
                pointer_id: Some(ptr.pointer_id.clone()),
                consequence: ACTIVE_RELEASE_CONSEQUENCE.into(),
            });
        }
    }

    // Category 5: active pointers whose stored tool definitions differ from this
    // build, or whose tool definition source or domain cannot be resolved.
    let mut current_by_domain = BTreeMap::<&str, String>::new();
    let mut current_source_errors = Vec::<String>::new();
    for source in current_tool_sources {
        match serde_json::to_value(source).and_then(|v| {
            canonical_fingerprint(&v)
                .map_err(|_| serde_json::Error::io(std::io::Error::other("fp")))
        }) {
            Ok(digest) => {
                current_by_domain.insert(source.domain.as_str(), digest);
            }
            Err(_) => {
                current_source_errors.push(source.domain.clone());
            }
        }
    }

    for (ns, ptr) in &summary.active_pointers {
        let release_key = (ns.clone(), ptr.active_release_id.clone());
        if summary.redacted_releases.contains(&release_key) {
            continue;
        }
        let release = summary.releases.get(&release_key);
        let stored_summary = release
            .and_then(|r| {
                summary
                    .bundle_tool_sources
                    .get(&(ns.clone(), r.bundle_digest.clone()))
            })
            .or_else(|| {
                summary
                    .profile_selections
                    .get(&(ns.clone(), ptr.profile_id.clone()))
                    .and_then(|reg_id| {
                        summary
                            .frozen_profile_tool_sources_by_id
                            .get(&(ns.clone(), reg_id.clone()))
                    })
            })
            .or_else(|| {
                release.and_then(|r| {
                    summary.frozen_profile_tool_sources_by_env.get(&(
                        ns.clone(),
                        ptr.profile_id.clone(),
                        r.environment_digest.clone(),
                    ))
                })
            });

        match stored_summary {
            Some(ParsedToolSourceSummary {
                domain: Some(domain),
                digest: Some(stored_digest),
            }) => match current_by_domain.get(domain.as_str()) {
                Some(current_digest) if stored_digest != current_digest => {
                    out.push(UpgradeConfirmationItem::ToolDefinitionChanged {
                        namespace: ns.clone(),
                        pointer_id: ptr.pointer_id.clone(),
                        profile_id: ptr.profile_id.clone(),
                        release_id: ptr.active_release_id.clone(),
                        domain: domain.clone(),
                        stored_tool_source_digest: stored_digest.clone(),
                        current_tool_source_digest: current_digest.clone(),
                        consequence: TOOL_DEFINITION_CHANGED_CONSEQUENCE.into(),
                    });
                }
                Some(_) => {}
                None => {
                    out.push(UpgradeConfirmationItem::ToolDefinitionChanged {
                        namespace: ns.clone(),
                        pointer_id: ptr.pointer_id.clone(),
                        profile_id: ptr.profile_id.clone(),
                        release_id: ptr.active_release_id.clone(),
                        domain: domain.clone(),
                        stored_tool_source_digest: stored_digest.clone(),
                        current_tool_source_digest: "<unresolved>".into(),
                        consequence: TOOL_DEFINITION_SOURCE_UNRESOLVED_CONSEQUENCE.into(),
                    });
                }
            },
            Some(ParsedToolSourceSummary { domain, digest }) => {
                out.push(UpgradeConfirmationItem::ToolDefinitionChanged {
                    namespace: ns.clone(),
                    pointer_id: ptr.pointer_id.clone(),
                    profile_id: ptr.profile_id.clone(),
                    release_id: ptr.active_release_id.clone(),
                    domain: domain.clone().unwrap_or_else(|| "<unresolved>".into()),
                    stored_tool_source_digest: digest
                        .clone()
                        .unwrap_or_else(|| "<unresolved>".into()),
                    current_tool_source_digest: "<unresolved>".into(),
                    consequence: TOOL_DEFINITION_SOURCE_UNRESOLVED_CONSEQUENCE.into(),
                });
            }
            None => {
                out.push(UpgradeConfirmationItem::ToolDefinitionChanged {
                    namespace: ns.clone(),
                    pointer_id: ptr.pointer_id.clone(),
                    profile_id: ptr.profile_id.clone(),
                    release_id: ptr.active_release_id.clone(),
                    domain: "<unresolved>".into(),
                    stored_tool_source_digest: "<unresolved>".into(),
                    current_tool_source_digest: "<unresolved>".into(),
                    consequence: TOOL_DEFINITION_SOURCE_UNRESOLVED_CONSEQUENCE.into(),
                });
            }
        }
    }

    for bad_domain in current_source_errors {
        push_read_failure(
            report,
            "current_tool_sources",
            "options",
            None,
            Some(bad_domain),
            "failed to fingerprint current tool source",
        );
    }

    report.confirmation_list.sort();
    report.confirmation_list.dedup();
    match confirmation_list_digest(&report.confirmation_list) {
        Ok(digest) => report.confirmation_list_sha256 = digest,
        Err(_) => {
            report.confirmation_list_sha256 = None;
            push_read_failure(
                report,
                "confirmation_list_digest",
                "memory",
                None,
                None,
                "failed to compute confirmation list SHA-256",
            );
        }
    }
}

fn require_non_empty_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    field: &str,
    field_path: &str,
) -> std::result::Result<&'a str, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Err(format!("missing required field {field_path}")),
        Some(Value::String(s)) if !s.is_empty() => Ok(s.as_str()),
        Some(Value::String(_)) => Err(format!("empty string for field {field_path}")),
        Some(_) => Err(format!("invalid type for field {field_path}")),
    }
}

fn optional_non_empty_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    field: &str,
    field_path: &str,
) -> std::result::Result<Option<&'a str>, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.as_str())),
        Some(Value::String(_)) => Err(format!("empty string for field {field_path}")),
        Some(_) => Err(format!("invalid type for field {field_path}")),
    }
}

fn optional_present_non_empty_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    field: &str,
    field_path: &str,
) -> std::result::Result<Option<&'a str>, String> {
    match obj.get(field) {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.as_str())),
        Some(Value::String(_)) => Err(format!("empty string for field {field_path}")),
        Some(_) => Err(format!("invalid type for field {field_path}")),
    }
}

fn parse_candidate_row(value: &Value) -> std::result::Result<String, String> {
    let Some(obj) = value.as_object() else {
        return Err("record body is not a JSON object".into());
    };
    if obj.get("schema_version").is_none() && obj.get("proposal").is_some() {
        return Err("invalid type for field proposal".into());
    }
    let schema = require_non_empty_str(obj, "schema_version", "schema_version")?;
    if !matches!(
        schema,
        RELEASE_CANDIDATE_V1_SCHEMA | RELEASE_CANDIDATE_V2_SCHEMA
    ) {
        return Err("unrecognized value for field schema_version".into());
    }
    let _id = require_non_empty_str(obj, "id", "id")?;
    let bundle_digest = require_non_empty_str(obj, "bundle_digest", "bundle_digest")?;
    Ok(bundle_digest.to_owned())
}

fn parse_release_row(
    value: &Value,
) -> std::result::Result<(String, ParsedRelease, Option<String>), String> {
    let Some(obj) = value.as_object() else {
        return Err("record body is not a JSON object".into());
    };
    let schema = require_non_empty_str(obj, "schema_version", "schema_version")?;
    if schema != PERSISTENT_RELEASE_SCHEMA {
        return Err("unrecognized value for field schema_version".into());
    }
    let release_id = require_non_empty_str(obj, "id", "id")?.to_owned();
    let profile_id = require_non_empty_str(obj, "profile_id", "profile_id")?.to_owned();
    let candidate_id = require_non_empty_str(obj, "candidate_id", "candidate_id")?.to_owned();
    let state_str = require_non_empty_str(obj, "state", "state")?;
    let state = match state_str {
        "approved" => ParsedReleaseState::Approved,
        "canary" => ParsedReleaseState::Canary,
        "active" => ParsedReleaseState::Active,
        "superseded" => ParsedReleaseState::Superseded,
        "rolled_back" => ParsedReleaseState::RolledBack,
        "revoked" => ParsedReleaseState::Revoked,
        _ => return Err("unrecognized value for field state".into()),
    };
    let bundle_digest = optional_present_non_empty_str(obj, "bundle_digest", "bundle_digest")?
        .unwrap_or_default()
        .to_owned();
    let environment_digest =
        optional_present_non_empty_str(obj, "environment_digest", "environment_digest")?
            .unwrap_or_default()
            .to_owned();
    let report_id =
        optional_present_non_empty_str(obj, "report_id", "report_id")?.map(str::to_owned);
    Ok((
        release_id,
        ParsedRelease {
            profile_id,
            candidate_id,
            bundle_digest,
            environment_digest,
            state,
        },
        report_id,
    ))
}

fn parse_pointer_row(value: &Value) -> std::result::Result<Option<ParsedPointer>, String> {
    let Some(obj) = value.as_object() else {
        return Err("record body is not a JSON object".into());
    };
    let schema = require_non_empty_str(obj, "schema_version", "schema_version")?;
    if schema != PROFILE_POINTER_SCHEMA {
        return Err("unrecognized value for field schema_version".into());
    }
    let pointer_id = require_non_empty_str(obj, "id", "id")?.to_owned();
    let profile_id = require_non_empty_str(obj, "profile_id", "profile_id")?.to_owned();
    let active_release_id = match obj.get("active_release_id") {
        None => return Err("missing required field active_release_id".into()),
        Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::String(_)) => return Err("empty string for field active_release_id".into()),
        Some(_) => return Err("invalid type for field active_release_id".into()),
    };
    Ok(Some(ParsedPointer {
        pointer_id,
        profile_id,
        active_release_id,
    }))
}

fn parse_ticket_payload(
    physical_id: &str,
    payload: &Value,
) -> std::result::Result<ParsedTicket, String> {
    let Some(obj) = payload.as_object() else {
        return Err("invalid type for field payload".into());
    };
    let schema = require_non_empty_str(obj, "schema_version", "payload.schema_version")?;
    if !matches!(
        schema,
        EVALUATION_TICKET_V2_SCHEMA | EVALUATION_TICKET_V3_SCHEMA | EVALUATION_TICKET_V4_SCHEMA
    ) {
        return Err("unrecognized value for field payload.schema_version".into());
    }
    let ticket_id = require_non_empty_str(obj, "id", "payload.id")?.to_owned();
    let lifecycle = require_non_empty_str(obj, "lifecycle", "payload.lifecycle")?;
    if !matches!(
        lifecycle,
        "reserved"
            | "running"
            | "ready_for_final"
            | "stop_requested"
            | "draining"
            | "early_stopped"
            | "complete_batch"
            | "invalid"
    ) {
        return Err("unrecognized value for field payload.lifecycle".into());
    }
    let candidate_id = match obj.get("candidate_dependency_binding") {
        None | Some(Value::Null) => None,
        Some(Value::Object(binding)) => optional_non_empty_str(
            binding,
            "candidate_id",
            "payload.candidate_dependency_binding.candidate_id",
        )?
        .map(str::to_owned),
        Some(_) => {
            return Err("invalid type for field payload.candidate_dependency_binding".into());
        }
    };
    let candidate_digest =
        optional_non_empty_str(obj, "candidate_digest", "payload.candidate_digest")?
            .map(str::to_owned);
    let candidate_bundle_digest = optional_non_empty_str(
        obj,
        "candidate_bundle_digest",
        "payload.candidate_bundle_digest",
    )?
    .map(str::to_owned);
    Ok(ParsedTicket {
        physical_id: physical_id.to_owned(),
        ticket_id,
        lifecycle: lifecycle.to_owned(),
        candidate_id,
        candidate_digest,
        candidate_bundle_digest,
    })
}

fn parse_formal_report_payload(payload: &Value) -> std::result::Result<ParsedFormalReport, String> {
    let Some(obj) = payload.as_object() else {
        return Err("invalid type for field payload".into());
    };
    let (report_id, ticket_id, inner_obj, inner_prefix) = match obj.get("schema_version") {
        None => {
            let tid = require_non_empty_str(obj, "ticket_id", "payload.ticket_id")?.to_owned();
            (tid.clone(), tid, obj, "payload")
        }
        Some(Value::String(schema)) if schema == FORMAL_EVALUATION_V3_SCHEMA => {
            let Some(result) = obj.get("result").and_then(Value::as_object) else {
                return Err(match obj.get("result") {
                    None | Some(Value::Null) => "missing required field payload.result".into(),
                    Some(_) => "invalid type for field payload.result".into(),
                });
            };
            let tid =
                require_non_empty_str(result, "ticket_id", "payload.result.ticket_id")?.to_owned();
            (tid.clone(), tid, result, "payload.result")
        }
        Some(Value::String(schema)) if schema == FORMAL_JUDGMENT_V1_SCHEMA => {
            let Some(judgment) = obj.get("judgment").and_then(Value::as_object) else {
                return Err(match obj.get("judgment") {
                    None | Some(Value::Null) => "missing required field payload.judgment".into(),
                    Some(_) => "invalid type for field payload.judgment".into(),
                });
            };
            let rid = require_non_empty_str(obj, "report_id", "payload.report_id")?.to_owned();
            let tid = require_non_empty_str(obj, "source_ticket_id", "payload.source_ticket_id")?
                .to_owned();
            (rid, tid, judgment, "payload.judgment")
        }
        Some(Value::String(_)) => {
            return Err("unrecognized value for field payload.schema_version".into());
        }
        Some(_) => {
            return Err("invalid type for field payload.schema_version".into());
        }
    };
    let variant_path = format!("{inner_prefix}.variant");
    let variant = require_non_empty_str(inner_obj, "variant", &variant_path)?;
    if !matches!(variant, "complete_batch" | "early_stopped" | "invalid") {
        return Err(format!("unrecognized value for field {variant_path}"));
    }
    let is_complete_batch = variant == "complete_batch";
    let digest_path = format!("{inner_prefix}.candidate_bundle_digest");
    let candidate_bundle_digest =
        optional_non_empty_str(inner_obj, "candidate_bundle_digest", &digest_path)?
            .map(str::to_owned);
    Ok(ParsedFormalReport {
        report_id,
        ticket_id,
        is_complete_batch,
        candidate_bundle_digest,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streaming_object_and_audit_scanners_fetch_one_row_per_step() {
        let mut conn = SqliteConnectOptions::new()
            .filename(":memory:")
            .connect()
            .await
            .expect("in-memory sqlite");
        sqlx::query(
            "CREATE TABLE objects(namespace TEXT, kind TEXT, id TEXT, owner TEXT, body TEXT)",
        )
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::query(
            "CREATE TABLE audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, namespace TEXT, payload TEXT, previous_hash TEXT, digest TEXT)",
        )
        .execute(&mut conn)
        .await
        .unwrap();

        for i in 0..5 {
            sqlx::query("INSERT INTO objects VALUES('ns_s', 'artifact', ?, 'admin', ?)")
                .bind(format!("a-{i}"))
                .bind(format!(r#"{{"id":"a-{i}"}}"#))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        let mut prev = String::new();
        for seq in 1..=3 {
            let payload = format!(
                r#"{{"actor":"admin","role":"admin","operation":"op","entity":"e{seq}","timestamp":1}}"#
            );
            let digest = hash(format!("{prev}\n{payload}").as_bytes());
            sqlx::query("INSERT INTO audit(seq, namespace, payload, previous_hash, digest) VALUES(?, 'ns_s', ?, ?, ?)")
                .bind(seq)
                .bind(&payload)
                .bind(&prev)
                .bind(&digest)
                .execute(&mut conn)
                .await
                .unwrap();
            prev = digest;
        }

        let mut tx = conn.begin().await.unwrap();
        let tables: BTreeSet<String> = ["objects".into(), "audit".into()].into_iter().collect();
        let missing: BTreeSet<String> = ["ns_s".into()].into_iter().collect();
        let mut refused = BTreeSet::new();
        let mut report = UpgradeScanReport::default();

        let (summary, unknown_err) =
            scan_objects_streaming(&mut tx, &tables, &missing, &mut refused, &mut report).await;
        assert!(!unknown_err);
        assert_eq!(summary.rows_fetched, 5);
        assert!(report.hard_blockers.is_empty(), "{report:?}");

        let audit_fetched = verify_namespace_audit_chain_in_tx(&mut tx, "ns_s")
            .await
            .expect("valid audit chain");
        assert_eq!(audit_fetched, 3);
        tx.rollback().await.unwrap();
    }
}
