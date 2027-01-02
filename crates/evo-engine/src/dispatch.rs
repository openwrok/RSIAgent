//! Role-gated model and persistent management dispatch.
mod backup;
mod budget_amend;
mod command;
mod dev_channel;
mod findings_ack;
mod memory_bank;
mod memory_cleanup;
mod memory_policy;
mod memory_records_archive;
mod memory_records_correct;
mod memory_taint;
mod optimization_sources;
mod service_routing;
mod views;
use crate::exploration::ExplorationWorldV1;
use crate::revocation_gate;
use crate::streaming_evaluator::{
    IndependentEvaluationControl, IssueTicketRequest, ProtectedHoldoutRecord,
    ProtectedHoldoutRecordV2, RegisteredEvaluationControl, RegisteredEvaluationControlV3,
    StreamingEvaluationStatus,
};
pub use command::{
    CommandConfig, CommandError, CommandRefusal, ManagementOutcome, authorize_command,
    command_refusal,
};
use evo_core::contract::{MODEL_TOOLS, admin_ops, reject_admin_as_model_tool};
#[cfg(test)]
use evo_core::curriculum::ProbeTerminal;
use evo_core::replay::{ReplaySimulationProfile, WorldPartition};
use evo_core::strategy::{ElasticPolicyV1, ExplorationCapsV1};
use evo_core::{Context, Error, Result, Role, fingerprint, hash, identifier, now};
pub use evo_storage::memory::banks::InstanceKind;
use evo_storage::{Session, Store};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
pub use views::{VIEW_REQUEST_MAX_BYTES, ViewContext, is_view_wired};

const JOB_SCHEMA: &str = "rsia.management_job.v2";
const INPUT_SCHEMA: &str = "rsia.management_private_input.v1";
const INPUT_SCHEMA_V2: &str = "rsia.management_private_input.v2";
const OPTIMIZATION_STEP_V1_SCHEMA: &str = "rsia.management.optimization_step.v1";
/// Schema of the tombstone the revocation cleanup leaves in place of a record
/// whose source was revoked (plan §11.5, E08).
const REDACTED_SCHEMA: &str = "rsia.redacted.v1";
/// `ManagementJob::error_code` of a job that could not run because the cleanup
/// redacted its private input after a source of the request was revoked.
const SOURCE_REVOKED_CODE: &str = "source_revoked";
const REVOKE_WATERMARK_CHANGED_CODE: &str = "revoke_watermark_changed";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    ModelTool,
    Admin,
}

pub fn classify(name: &str) -> Result<Surface> {
    if MODEL_TOOLS.contains(&name) {
        return Ok(Surface::ModelTool);
    }
    if admin_ops().contains(&name) {
        return Ok(Surface::Admin);
    }
    Err(Error::Invalid("unknown operation".into()))
}

pub fn authorize(ctx: &Context, name: &str) -> Result<Surface> {
    match classify(name)? {
        Surface::ModelTool => {
            reject_admin_as_model_tool(name)?;
            ctx.require(&[Role::Agent, Role::Host])?;
            Ok(Surface::ModelTool)
        }
        Surface::Admin => {
            required_management_role(ctx, name)?;
            Ok(Surface::Admin)
        }
    }
}

fn required_management_role(ctx: &Context, operation: &str) -> Result<()> {
    match operation {
        "experiment.register" | "evaluation.start" | "evaluation.status" => {
            ctx.require(&[Role::Evaluator])
        }
        "exploration.start"
        | "replay.run"
        | "curriculum.step"
        | "meta.start"
        | "optimization.step"
        | "trace.export"
        | "backup.create"
        | "import.register"
        | "import.execute"
        | "asset.stage"
        | "asset.abort"
        | "asset.handoff"
        | "export.prepare"
        | "export.complete"
        | "export.abort"
        | "budget.root.authorize"
        | "budget.stage_plan.bind"
        | "budget.calls.list_open"
        | "budget.call.reconcile"
        | "seed.install"
        | "seed.reset_stage"
        // monitoring.environment.record stays on the unknown-operation default:
        // its Host entry and same-session registered-control source are not
        // implemented here. The drift administration itself is Admin-only.
        | "monitoring.drift.record"
        // consolidation.run stays unwired: only the claim-only trigger is.
        | "consolidation.trigger"
        // Failed cleanup retries are Admin-only (§6.1.2); the management face
        // of revocation is Admin for both operations.
        | "source.revoke"
        | "cleanup.continue"
        // C_probe_compose enable/disable facts are Admin-only (§6.7.5 Q-46).
        | "development.probe_compose.enable"
        | "development.probe_compose.disable"
        // Model service registration/retirement is Admin-only (plan2:AM-38).
        | "service.register"
        // Basic development control registration is Admin-only and additionally
        // forbids the Admin actor from acting as executor or grader (plan2:D-58).
        | "development.control.register"
        // Host surface and certification registration is Admin-only (plan2:D-57, plan2:AM-41).
        | "host_surface.register" => ctx.require(&[Role::Admin]),
        op if memory_records_archive::OPERATIONS.contains(&op) => {
            memory_records_archive::dispatch(ctx, op)
        }
        op if memory_cleanup::OPERATIONS.contains(&op) => memory_cleanup::dispatch(ctx, op),
        op if views::OPERATIONS.contains(&op) => views::dispatch(ctx, op),
        op if memory_taint::OPERATIONS.contains(&op) => memory_taint::dispatch(ctx, op),
        // Synchronous commands are not listed: `command.rs` runs them.
        _ => Err(Error::Invalid("management_operation_not_wired".into())),
    }
}

pub use evo_storage::{
    ManagementAssetExportResultV2, ManagementAssetExportState, ManagementBackupResultV2,
    ManagementBudgetResultV2, ManagementCancelArrival, ManagementConsolidationClaimState,
    ManagementConsolidationTriggerState, ManagementDevelopmentControlResultV2,
    ManagementDiagnostic, ManagementDiagnosticLedger, ManagementForeignLedgerCall,
    ManagementHostSurfaceResultV2, ManagementImportResultState, ManagementImportResultV2,
    ManagementImportStatusCounts, ManagementJob, ManagementJobState, ManagementJobV2,
    ManagementLedgerAmount, ManagementLedgerCallEvent, ManagementMemoryResultV2,
    ManagementMissingLedgerCall, ManagementMonitoringResultV2, ManagementOptimizationCallProducer,
    ManagementOptimizationCallRef, ManagementOptimizationProgressV2,
    ManagementOptimizationResultV2, ManagementOptimizationStageRef, ManagementPartialResultV2,
    ManagementPendingTerminalState, ManagementProbeComposeResultV2, ManagementResult,
    ManagementResultV2, ManagementRevocationResultV2, ManagementRevocationSourceKind,
    ManagementSeedClassification, ManagementSeedResultV2, ManagementServiceRegistrationResultV2,
    ManagementTraceExportResultV2, VersionedManagementJob,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateManagementInput {
    id: String,
    schema_version: String,
    operation: String,
    payload_digest: String,
    payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateManagementInputV2 {
    id: String,
    schema_version: String,
    operation: String,
    payload_digest: String,
    payload: Value,
    step_control_id: Option<String>,
    derived: Value,
}

#[derive(Debug, Clone)]
struct LoadedOptimizationStepV2 {
    request: crate::compiler_derivation::OptimizationStepManagementRequestV2,
    step_control_id: String,
    derived: crate::compiler_derivation::OptimizationStepDerivedV2,
}

impl LoadedOptimizationStepV2 {
    fn to_runtime_request(&self) -> OptimizationStepManagementRequest {
        OptimizationStepManagementRequest {
            schema_version: self.request.schema_version.clone(),
            request_key: self.request.request_key.clone(),
            compiler: self.derived.compiler.clone(),
            source_selection_ref: self.request.source_selection_ref.clone(),
            edit_template_ref: self.request.edit_template_ref.clone(),
            improver_patch_ref: self.request.improver_patch_ref.clone(),
            development_control_id: self.step_control_id.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct LoadedPrivateRequest {
    request: ParsedRequest,
    optimization_v2: Option<Box<LoadedOptimizationStepV2>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExperimentRegisterRequest {
    pub schema_version: String,
    pub request_key: String,
    pub control: RegisteredEvaluationControl,
    pub holdout: ProtectedHoldoutRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExperimentRegisterRequestV2 {
    pub schema_version: String,
    pub request_key: String,
    pub control: RegisteredEvaluationControlV3,
    pub holdout: ProtectedHoldoutRecordV2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationStartRequest {
    pub schema_version: String,
    pub request_key: String,
    pub ticket: IssueTicketRequestWire,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueTicketRequestWire {
    pub ticket_id: String,
    pub registration_id: String,
    pub holdout_id: String,
    pub issued_at_unix_seconds: i64,
}

impl IssueTicketRequestWire {
    fn engine_request(&self) -> IssueTicketRequest {
        IssueTicketRequest {
            ticket_id: self.ticket_id.clone(),
            registration_id: self.registration_id.clone(),
            holdout_id: self.holdout_id.clone(),
            issued_at_unix_seconds: self.issued_at_unix_seconds,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationStatusRequest {
    pub schema_version: String,
    pub request_key: String,
    pub ticket_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayRunRequest {
    pub schema_version: String,
    pub request_key: String,
    pub pool_digest: String,
    pub partition: WorldPartition,
    pub policy: ElasticPolicyV1,
    pub profile: ReplaySimulationProfile,
    pub caps: ExplorationCapsV1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurriculumStepRequest {
    pub schema_version: String,
    pub request_key: String,
    pub profile_id: String,
    pub state_id: String,
    pub root_budget_limit_micros: u64,
}

/// `exploration.start`: register an [`ExplorationWorldV1`] and take its
/// first pure decision. Identity comes from the authenticated caller; the
/// payload carries no actor, role or namespace.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorationStartRequest {
    pub schema_version: String,
    pub request_key: String,
    pub world: ExplorationWorldV1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedManagementRequest {
    pub schema_version: String,
    pub request_key: String,
}

/// `trace.export` prepare: the strict Admin request that freezes the exact
/// candidate. It carries no events, roles, exporter identity, coverage,
/// booleans or absolute paths — only single-segment identifiers of sources
/// the real authenticated loader already captured.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceExportPrepareRequest {
    pub schema_version: String,
    pub request_key: String,
    pub export_id: String,
    pub source_ids: Vec<String>,
}

/// `trace.export` publish: a new request key referencing the same export and
/// the exact frozen candidate digest. The candidate bytes are never sent, and
/// no regenerated candidate is ever accepted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceExportPublishRequest {
    pub schema_version: String,
    pub request_key: String,
    pub export_id: String,
    pub candidate_digest: String,
}

/// Ordinary data and original references; never a decoded claim or Context.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptimizationStepManagementRequest {
    pub schema_version: String,
    pub request_key: String,
    pub compiler: crate::formal_authority::CompilerInputRequest,
    pub source_selection_ref: String,
    pub edit_template_ref: String,
    pub improver_patch_ref: String,
    pub development_control_id: String,
}

const BUDGET_ROOT_AUTHORIZE_SCHEMA: &str = "rsia.management.budget_root_authorize.v1";
const BUDGET_STAGE_PLAN_BIND_SCHEMA: &str = "rsia.management.budget_stage_plan_bind.v1";
const BUDGET_CALLS_LIST_OPEN_SCHEMA: &str = "rsia.management.budget_calls_list_open.v1";
const BUDGET_CALL_RECONCILE_SCHEMA: &str = "rsia.management.budget_call_reconcile.v1";
const BUDGET_LIST_OPEN_DEFAULT_PAGE_SIZE: u16 = 50;

fn default_budget_list_open_page_size() -> u16 {
    BUDGET_LIST_OPEN_DEFAULT_PAGE_SIZE
}

/// The complete trusted root authorization minus its timestamp: `created_at`
/// is always sampled by the service in the writing Session. The body cannot
/// select an actor, role, namespace, time or lease.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetRootAuthorizeRequest {
    schema_version: String,
    request_key: String,
    root_budget_id: String,
    billing_scope: String,
    allowed_namespaces: Vec<String>,
    currency: String,
    pricing_version: String,
    payment_subject: String,
    authorization_receipt_digest: String,
    per_call_cap_micros: i64,
    total_limit_micros: i64,
}

/// One AG-141 root stage plan version bind. The plan type is the real
/// `RootStageBudgetPlanV1`; no second plan family is introduced.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetStagePlanBindManagementRequest {
    schema_version: String,
    request_key: String,
    billing_scope: String,
    expected_seq: i64,
    plan: evo_core::evaluation::RootStageBudgetPlanV1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetCallsListOpenRequest {
    schema_version: String,
    request_key: String,
    billing_scope: String,
    #[serde(default = "default_budget_list_open_page_size")]
    page_size: u16,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetCallReconcileRequest {
    schema_version: String,
    request_key: String,
    billing_scope: String,
    call_id: String,
    provider_request_id: String,
    usage_record_id: String,
    /// Absent or `null`: the bill is known but no output was received.
    #[serde(default)]
    output_digest: Option<String>,
    amount_micros: i64,
    currency: String,
    pricing_version: String,
}

const IMPORT_REGISTER_SCHEMA: &str = "rsia.management.import_register.v1";
const IMPORT_EXECUTE_SCHEMA: &str = "rsia.management.import_execute.v1";

/// One strict `import.register` source: a logical id, the digest of an
/// existing namespace-scoped registered blob and the pinned reader. Roots,
/// paths, purpose, retention, outbound flags, roles and owners are not part of
/// the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportRegisterSource {
    source_id: String,
    blob_digest: String,
    reader: crate::import::SourceFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportRegisterManagementRequest {
    schema_version: String,
    request_key: String,
    sources: Vec<ImportRegisterSource>,
}

/// `import.execute`: one existing selection of the caller's own namespace.
/// The result identity is derived from the selection, never sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportExecuteManagementRequest {
    schema_version: String,
    request_key: String,
    selection_id: String,
}

const MONITORING_DRIFT_RECORD_SCHEMA: &str = "rsia.management.monitoring_drift_record.v1";

/// `monitoring.drift.record`: the two existing environment origins, the stored
/// consolidation scope they invalidate and a bounded diagnostic reason. Every
/// environment snapshot, source, path, role, owner, namespace and authority
/// carrier is not part of the wire; the reason is an input only and is never
/// returned in the result.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MonitoringDriftRecordManagementRequest {
    schema_version: String,
    request_key: String,
    previous_environment_id: String,
    current_environment_id: String,
    scope_id: String,
    reason: String,
}

const SOURCE_REVOKE_SCHEMA: &str = "rsia.management.source_revoke.v1";

/// The fixed revocation reason of the management face. The tombstone keeps its
/// reason permanently and carries it into every backup anchor, and free text
/// cannot be checked for source content or secrets (§11.3.1), so the wire has
/// no reason field.
const SOURCE_REVOKE_REASON: &str = "management_source_revoke";

/// `source.revoke`: the one source whose watermark is raised. Actor, role,
/// namespace, time and watermark come from authentication and the store.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRevokeManagementRequest {
    schema_version: String,
    request_key: String,
    source_kind: ManagementRevocationSourceKind,
    source_id: String,
}

const CLEANUP_CONTINUE_SCHEMA: &str = "rsia.management.cleanup_continue.v1";

/// `cleanup.continue`: one persistent cleanup page of an existing revocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CleanupContinueManagementRequest {
    schema_version: String,
    request_key: String,
    cleanup_job_id: String,
    edge_page_limit: usize,
}

const CONSOLIDATION_TRIGGER_SCHEMA: &str = "rsia.management.consolidation_trigger.v1";

/// `consolidation.trigger`: the complete development-cycle request it closes,
/// then claims for. Actor, role, namespace and time come from authentication
/// and the store, never from the wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsolidationTriggerManagementRequest {
    schema_version: String,
    request_key: String,
    skill_id: String,
    profile_id: String,
    environment_id: String,
    development_manifest_digest: String,
    grader_digest: String,
    generation_strategy_digest: String,
    parent_skill_digest: String,
    parent_bundle_digest: String,
    billing_scope: String,
    root_budget_id: String,
    report_fact_id: String,
    source_ids: Vec<String>,
    revoke_watermark: u64,
}

const SEED_INSTALL_SCHEMA: &str = "rsia.management.seed_install.v1";

pub const DEVELOPMENT_PROBE_COMPOSE_ENABLE_SCHEMA: &str =
    "rsia.management.development_probe_compose_enable.v1";
pub const DEVELOPMENT_PROBE_COMPOSE_DISABLE_SCHEMA: &str =
    "rsia.management.development_probe_compose_disable.v1";
pub const DEVELOPMENT_CONTROL_REGISTER_SCHEMA: &str =
    "rsia.management.development_control_register.v1";
pub const HOST_SURFACE_REGISTER_SCHEMA: &str = "rsia.host_surface_register.v1";

const DEV_CONTROL_MAX_TASKS: usize = 64;
const DEV_PROPOSER_ACTOR: &str = "rsia-engine-worker";
const DEV_EXECUTOR_ACTOR: &str = "rsia-dev-executor";
const DEV_GRADER_ACTOR: &str = "rsia-dev-grader";
const FORMAL_EXECUTOR_ACTOR: &str = "rsia-engine-dev-executor";
const FORMAL_GRADER_ACTOR: &str = "rsia-engine-dev-grader";

fn deserialize_present_value<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

fn deserialize_optional_non_null_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

fn deserialize_optional_non_null_object<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Map::<String, Value>::deserialize(deserializer)
        .map(Value::Object)
        .map(Some)
}

/// `development.control.register` basic control payload (plan2:D-58, plan2:D-123).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevelopmentControlSpec {
    pub evaluator: String,
    pub id: String,
    pub billing_scope: String,
    pub root_budget_id: String,
    pub executor_actor: String,
    pub grader_actor: String,
    pub proposer_actor: String,
    pub manifest_id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_value"
    )]
    pub task_selectors: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_value"
    )]
    pub task_pool: Option<Value>,
    pub environment_digest: String,
    pub rules_digest: String,
    pub tools_digest: String,
}

/// `development.control.register` management request (plan2:D-58, plan2:D-123).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevelopmentControlRegisterRequest {
    pub schema_version: String,
    pub request_key: String,
    pub control: DevelopmentControlSpec,
}

/// `host_surface.register` request wire (`rsia.host_surface_register.v1`,
/// plan2:D-57, plan2:AM-41, plan2:H2-10, plan2:D-121). `source` is strictly the
/// five-key JSON object (never a JSON string) and optional fields reject
/// explicit `null`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSurfaceRegisterManagementRequest {
    pub schema: String,
    pub request_key: String,
    pub surface_id: String,
    pub source: evo_core::contract::ReviewedHostSourceEnvelopeV1,
    pub registration: evo_core::contract::HostSurfaceRegistrationV2,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub predecessor_surface_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_non_null_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub certification: Option<Value>,
}

/// `development.probe_compose.enable` (plan §6.7.5 Q-46, HS01).
/// Carries the E07 verified record reference, plan digest, projection_consumed
/// runner contract digest, implementation version, parameter caps, and the
/// controller's pre-enablement ledger entry id. Core validates syntax/format
/// and store-level `projection_consumed` registration only — never reads
/// derived index or ledger files at runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevelopmentProbeComposeEnableRequest {
    pub schema_version: String,
    pub request_key: String,
    pub e07_record_id: String,
    pub plan_sha256: String,
    pub runner_contract_digest: String,
    pub implementation_version: String,
    pub max_candidates_per_step: u32,
    pub repeat_count: u32,
    pub budget_cap_micros: u64,
    pub ledger_entry: String,
}

/// `development.probe_compose.disable` (plan §6.7.5 Q-46, HS01).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevelopmentProbeComposeDisableRequest {
    pub schema_version: String,
    pub request_key: String,
    pub reason: String,
    #[serde(default)]
    pub ledger_entry: Option<String>,
    #[serde(default)]
    pub withdrawn_record_id: Option<String>,
}

fn validate_probe_compose_token(value: &str, name: &str, max_bytes: usize) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes || trimmed.contains('\0') {
        return Err(Error::Invalid(format!(
            "{name} must be non-empty and <= {max_bytes} bytes"
        )));
    }
    Ok(())
}

fn validate_sha256_hex(value: &str, name: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Invalid(format!("{name} must be a lowercase sha256")));
    }
    Ok(())
}

/// `seed.install`: the first managed copy of one registered builtin catalog
/// entry. The wire carries only the request key, the transient input-blob
/// digest and the three material blob digests; a path, root, publisher, role,
/// owner, namespace, marker, verification flag, permission boolean, content or
/// body clock is not part of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedInstallManagementRequest {
    schema_version: String,
    request_key: String,
    install_input_blob_digest: String,
    baseline_blob_digest: String,
    local_blob_digest: String,
    upstream_blob_digest: String,
}

const SEED_RESET_STAGE_SCHEMA: &str = "rsia.management.seed_reset_stage.v1";

/// `seed.reset_stage`: one existing seed install and the live Host-written
/// run whose environment the reset is checked against. The current
/// environment digest is read from that run by the kernel; the wire carries
/// no environment or compiler label, path, root, role, owner, namespace or
/// content.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedResetStageManagementRequest {
    schema_version: String,
    request_key: String,
    install_id: String,
    run_id: String,
}

impl SeedResetStageManagementRequest {
    fn stage_id(&self, ctx: &Context) -> Result<String> {
        crate::packages::e16_storage_id(
            "staged-asset",
            ctx.namespace(),
            ctx.actor(),
            &self.request_key,
        )
    }
}

const ASSET_STAGE_SCHEMA: &str = "rsia.management.asset_stage.v1";
const ASSET_ABORT_SCHEMA: &str = "rsia.management.asset_abort.v1";
const ASSET_HANDOFF_SCHEMA: &str = "rsia.management.asset_handoff.v1";
const EXPORT_PREPARE_SCHEMA: &str = "rsia.management.export_prepare.v1";
const EXPORT_COMPLETE_SCHEMA: &str = "rsia.management.export_complete.v1";
const EXPORT_ABORT_SCHEMA: &str = "rsia.management.export_abort.v1";

/// `asset.stage`: the digest of one existing namespace-scoped controlled blob
/// holding the strict `rsia.management.asset_stage_input.v1` projection. No
/// physical root, destination, role, owner or authority boolean is accepted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetStageManagementRequest {
    schema_version: String,
    request_key: String,
    input_blob_digest: String,
}

/// `asset.abort`: one existing staged asset of the caller's namespace.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetAbortManagementRequest {
    schema_version: String,
    request_key: String,
    staged_asset_id: String,
}

/// `asset.handoff`: one staged asset and one existing Current candidate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetHandoffManagementRequest {
    schema_version: String,
    request_key: String,
    staged_asset_id: String,
    candidate_id: String,
}

/// `export.prepare`: the staged asset whose local projection is frozen. The
/// destination is always the server's fixed `local_namespace`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportPrepareManagementRequest {
    schema_version: String,
    request_key: String,
    staged_asset_id: String,
}

/// `export.complete` and `export.abort`: one existing v2 export attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportAttemptManagementRequest {
    schema_version: String,
    request_key: String,
    export_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRegisterManagementRequest {
    pub request_key: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "operation")]
enum ParsedRequest {
    ExperimentRegister(Box<ExperimentRegisterRequest>),
    #[serde(rename = "experiment_register")]
    ExperimentRegisterCurrent(Box<ExperimentRegisterRequestV2>),
    EvaluationStart(EvaluationStartRequest),
    EvaluationStatus(EvaluationStatusRequest),
    ReplayRun(Box<ReplayRunRequest>),
    CurriculumStep(CurriculumStepRequest),
    ExplorationStart(Box<ExplorationStartRequest>),
    Blocked(BlockedManagementRequest),
    OptimizationStep(Box<OptimizationStepManagementRequest>),
    #[serde(rename = "optimization_step")]
    OptimizationStepV2(Box<crate::compiler_derivation::OptimizationStepManagementRequestV2>),
    TraceExportPrepare(Box<TraceExportPrepareRequest>),
    TraceExportPublish(Box<TraceExportPublishRequest>),
    BackupCreate(backup::BackupCreateRequest),
    BudgetRootAuthorize(Box<BudgetRootAuthorizeRequest>),
    BudgetStagePlanBind(Box<BudgetStagePlanBindManagementRequest>),
    BudgetCallsListOpen(Box<BudgetCallsListOpenRequest>),
    BudgetCallReconcile(Box<BudgetCallReconcileRequest>),
    ImportRegister(Box<ImportRegisterManagementRequest>),
    ImportExecute(Box<ImportExecuteManagementRequest>),
    AssetStage(Box<AssetStageManagementRequest>),
    AssetAbort(Box<AssetAbortManagementRequest>),
    AssetHandoff(Box<AssetHandoffManagementRequest>),
    ExportPrepare(Box<ExportPrepareManagementRequest>),
    ExportComplete(Box<ExportAttemptManagementRequest>),
    ExportAbort(Box<ExportAttemptManagementRequest>),
    MonitoringDriftRecord(Box<MonitoringDriftRecordManagementRequest>),
    ConsolidationTrigger(Box<ConsolidationTriggerManagementRequest>),
    SeedInstall(Box<SeedInstallManagementRequest>),
    SeedResetStage(Box<SeedResetStageManagementRequest>),
    SourceRevoke(Box<SourceRevokeManagementRequest>),
    CleanupContinue(Box<CleanupContinueManagementRequest>),
    DevelopmentProbeComposeEnable(Box<DevelopmentProbeComposeEnableRequest>),
    DevelopmentProbeComposeDisable(Box<DevelopmentProbeComposeDisableRequest>),
    ServiceRegister(Box<ServiceRegisterManagementRequest>),
    DevelopmentControlRegister(Box<DevelopmentControlRegisterRequest>),
    HostSurfaceRegister(Box<HostSurfaceRegisterManagementRequest>),
    MemoryRecordsArchive(Box<memory_records_archive::MemoryRecordsArchiveRequest>),
    MemoryCleanupRun(Box<memory_cleanup::MemoryCleanupRunRequest>),
}

impl<'de> Deserialize<'de> for ParsedRequest {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let mut value = Value::deserialize(deserializer)?;
        if value["operation"].as_str() == Some("experiment_register") {
            value
                .as_object_mut()
                .ok_or_else(|| serde::de::Error::custom("invalid management payload"))?
                .remove("operation");
            return parse_request("experiment.register", value).map_err(serde::de::Error::custom);
        }
        if value["operation"].as_str() == Some("optimization_step") {
            value
                .as_object_mut()
                .ok_or_else(|| serde::de::Error::custom("invalid management payload"))?
                .remove("operation");
            return parse_request("optimization.step", value).map_err(serde::de::Error::custom);
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case", tag = "operation")]
        enum Other {
            EvaluationStart(EvaluationStartRequest),
            EvaluationStatus(EvaluationStatusRequest),
            ReplayRun(Box<ReplayRunRequest>),
            CurriculumStep(CurriculumStepRequest),
            ExplorationStart(Box<ExplorationStartRequest>),
            Blocked(BlockedManagementRequest),
            OptimizationStep(Box<OptimizationStepManagementRequest>),
            TraceExportPrepare(Box<TraceExportPrepareRequest>),
            TraceExportPublish(Box<TraceExportPublishRequest>),
            BackupCreate(backup::BackupCreateRequest),
            BudgetRootAuthorize(Box<BudgetRootAuthorizeRequest>),
            BudgetStagePlanBind(Box<BudgetStagePlanBindManagementRequest>),
            BudgetCallsListOpen(Box<BudgetCallsListOpenRequest>),
            BudgetCallReconcile(Box<BudgetCallReconcileRequest>),
            ImportRegister(Box<ImportRegisterManagementRequest>),
            ImportExecute(Box<ImportExecuteManagementRequest>),
            AssetStage(Box<AssetStageManagementRequest>),
            AssetAbort(Box<AssetAbortManagementRequest>),
            AssetHandoff(Box<AssetHandoffManagementRequest>),
            ExportPrepare(Box<ExportPrepareManagementRequest>),
            ExportComplete(Box<ExportAttemptManagementRequest>),
            ExportAbort(Box<ExportAttemptManagementRequest>),
            MonitoringDriftRecord(Box<MonitoringDriftRecordManagementRequest>),
            ConsolidationTrigger(Box<ConsolidationTriggerManagementRequest>),
            SeedInstall(Box<SeedInstallManagementRequest>),
            SeedResetStage(Box<SeedResetStageManagementRequest>),
            SourceRevoke(Box<SourceRevokeManagementRequest>),
            CleanupContinue(Box<CleanupContinueManagementRequest>),
            DevelopmentProbeComposeEnable(Box<DevelopmentProbeComposeEnableRequest>),
            DevelopmentProbeComposeDisable(Box<DevelopmentProbeComposeDisableRequest>),
            ServiceRegister(Box<ServiceRegisterManagementRequest>),
            DevelopmentControlRegister(Box<DevelopmentControlRegisterRequest>),
            HostSurfaceRegister(Box<HostSurfaceRegisterManagementRequest>),
            MemoryRecordsArchive(Box<memory_records_archive::MemoryRecordsArchiveRequest>),
            MemoryCleanupRun(Box<memory_cleanup::MemoryCleanupRunRequest>),
        }
        Ok(
            match serde_json::from_value::<Other>(value).map_err(serde::de::Error::custom)? {
                Other::EvaluationStart(value) => Self::EvaluationStart(value),
                Other::EvaluationStatus(value) => Self::EvaluationStatus(value),
                Other::ReplayRun(value) => Self::ReplayRun(value),
                Other::CurriculumStep(value) => Self::CurriculumStep(value),
                Other::ExplorationStart(value) => Self::ExplorationStart(value),
                Other::Blocked(value) => Self::Blocked(value),
                Other::OptimizationStep(value) => Self::OptimizationStep(value),
                Other::TraceExportPrepare(value) => Self::TraceExportPrepare(value),
                Other::TraceExportPublish(value) => Self::TraceExportPublish(value),
                Other::BackupCreate(value) => Self::BackupCreate(value),
                Other::BudgetRootAuthorize(value) => Self::BudgetRootAuthorize(value),
                Other::BudgetStagePlanBind(value) => Self::BudgetStagePlanBind(value),
                Other::BudgetCallsListOpen(value) => Self::BudgetCallsListOpen(value),
                Other::BudgetCallReconcile(value) => Self::BudgetCallReconcile(value),
                Other::ImportRegister(value) => Self::ImportRegister(value),
                Other::ImportExecute(value) => Self::ImportExecute(value),
                Other::AssetStage(value) => Self::AssetStage(value),
                Other::AssetAbort(value) => Self::AssetAbort(value),
                Other::AssetHandoff(value) => Self::AssetHandoff(value),
                Other::ExportPrepare(value) => Self::ExportPrepare(value),
                Other::ExportComplete(value) => Self::ExportComplete(value),
                Other::ExportAbort(value) => Self::ExportAbort(value),
                Other::MonitoringDriftRecord(value) => Self::MonitoringDriftRecord(value),
                Other::ConsolidationTrigger(value) => Self::ConsolidationTrigger(value),
                Other::SeedInstall(value) => Self::SeedInstall(value),
                Other::SeedResetStage(value) => Self::SeedResetStage(value),
                Other::SourceRevoke(value) => Self::SourceRevoke(value),
                Other::CleanupContinue(value) => Self::CleanupContinue(value),
                Other::DevelopmentProbeComposeEnable(value) => {
                    Self::DevelopmentProbeComposeEnable(value)
                }
                Other::DevelopmentProbeComposeDisable(value) => {
                    Self::DevelopmentProbeComposeDisable(value)
                }
                Other::ServiceRegister(value) => {
                    let parsed =
                        crate::service_registration::parse_service_register_request(&value.payload)
                            .map_err(serde::de::Error::custom)?;
                    if parsed.request_key() != value.request_key {
                        return Err(serde::de::Error::custom(
                            "service.register request_key mismatch",
                        ));
                    }
                    Self::ServiceRegister(value)
                }
                Other::DevelopmentControlRegister(value) => Self::DevelopmentControlRegister(value),
                Other::HostSurfaceRegister(value) => Self::HostSurfaceRegister(value),
                Other::MemoryRecordsArchive(value) => Self::MemoryRecordsArchive(value),
                Other::MemoryCleanupRun(value) => Self::MemoryCleanupRun(value),
            },
        )
    }
}

type ApprovalPresenceProvider =
    Arc<dyn Fn() -> crate::host_certification::ApprovalPresence + Send + Sync>;

#[derive(Clone)]
pub struct ManagementDispatcher {
    store: Store,
    trusted_contexts: Arc<Vec<Context>>,
    recovery_namespaces: Arc<BTreeSet<String>>,
    recovery_started: Arc<AtomicBool>,
    active_workers: Arc<Mutex<BTreeSet<String>>>,
    optimization_runtime: Option<Arc<OptimizationSource>>,
    /// The largest job record a ledger closing may write: the store's bound.
    record_limit: usize,
    command_config: CommandConfig,
    live_delivery_digests: crate::delivery_surface::LiveDeliveryDigestTable,
    before_ticket_issue_hook: Arc<std::sync::RwLock<Option<BeforeTicketIssueHook>>>,
    on_host_surface_registered: Arc<std::sync::RwLock<Option<HostSurfaceRegisteredHook>>>,
    host_surface_sync_barriers: Arc<Mutex<BTreeMap<String, tokio::sync::watch::Receiver<bool>>>>,
    smoke_transport: Arc<dyn crate::service_registration::SmokeTransport>,
    /// Single live evaluator for `approval_presence` shared with
    /// `GET /v2/health` (`self_approval_prevented`) and `host_surface.register`
    /// condition 8 (plan2:AM-41, plan2:H2-10).
    approval_presence_provider: ApprovalPresenceProvider,
}

/// Async callback invoked by the worker after a `host_surface.register` job
/// commits in `Succeeded` state so the HTTP server can refresh cached prepare
/// configs, delivery surface records, and `/v2/health` mismatches (plan2:MT-10).
type HostSurfaceRegisteredHook = Arc<
    dyn Fn(Context, String) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

type BeforeTicketIssueHook = Arc<
    dyn Fn(String) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
>;

/// Startup configuration for `rsia serve`'s per-job routed optimization
/// assembly (plan2:D-97, plan2:H2-09).
#[derive(Debug, Clone, Copy)]
struct ServeOptimizationConfig {
    dev_bootstrap_enabled: bool,
    lease_seconds: i64,
}

/// Where a claimed step takes its runtime from.
enum OptimizationSource {
    Fixed(Box<crate::optimization::ManagementOptimizationRuntime>),
    PerJob(Box<crate::optimization::RoutedRuntimeFactory>),
    Serve(ServeOptimizationConfig),
}

const JOB_RECORD_LIMIT: usize = 4 * 1024 * 1024;
/// The names a registered call is listed with when its row or reference differs.
mod ledger_mismatch {
    pub(super) const ROOT_BUDGET_ID: &str = "root_budget_id";
    pub(super) const NAMESPACE: &str = "namespace";
    pub(super) const DISPATCH_GROUP_ID: &str = "dispatch_group_id";
    pub(super) const REQUEST_SCHEMA: &str = "request_schema";
    pub(super) const REQUEST_DIGEST: &str = "request_digest";
    pub(super) const ACTUAL_INPUT_DIGEST: &str = "actual_input_digest";
    pub(super) const PREPARED_STAGE: &str = "prepared_stage";
    pub(super) const BUDGET_REF_OWNER: &str = "budget_ref_owner";
    pub(super) const BUDGET_REF_DIGEST: &str = "budget_ref_digest";
}
const RECORD_TOO_LARGE_CODE: &str = "management_record_too_large";
const LEDGER_MISSING_CODE: &str = "ledger_call_missing";
const FOREIGN_LEDGER_CODE: &str = "foreign_ledger_call";
const ZERO_SKILL_MISSING_CODE: &str = "zero_skill_bundle_missing";
const SKILL_CAPACITY_CONFLICT_CODE: &str = "step_error_conflict";

impl ManagementDispatcher {
    pub fn new(store: Store, trusted_contexts: Vec<Context>) -> Result<Self> {
        Self::with_optimization_runtime(store, trusted_contexts, None)
    }

    /// Fixed by trusted startup, never selected by the public payload.
    pub fn with_optimization_runtime(
        store: Store,
        trusted_contexts: Vec<Context>,
        runtime: Option<crate::optimization::ManagementOptimizationRuntime>,
    ) -> Result<Self> {
        let mut seen = BTreeSet::new();
        let mut unique = Vec::new();
        let mut recovery_namespaces = BTreeSet::new();
        for context in trusted_contexts {
            match context.role() {
                Role::Admin | Role::Evaluator => {
                    recovery_namespaces.insert(context.namespace().to_owned());
                    let key = format!(
                        "{}\0{}\0{:?}",
                        context.namespace(),
                        context.actor(),
                        context.role()
                    );
                    if seen.insert(key) {
                        unique.push(context);
                    }
                }
                Role::Worker => {
                    recovery_namespaces.insert(context.namespace().to_owned());
                }
                Role::Agent | Role::Host => return Err(Error::Forbidden),
            }
        }
        Ok(Self {
            store,
            trusted_contexts: Arc::new(unique),
            recovery_namespaces: Arc::new(recovery_namespaces),
            recovery_started: Arc::new(AtomicBool::new(false)),
            active_workers: Arc::new(Mutex::new(BTreeSet::new())),
            optimization_runtime: runtime
                .map(|runtime| Arc::new(OptimizationSource::Fixed(Box::new(runtime)))),
            record_limit: JOB_RECORD_LIMIT,
            command_config: CommandConfig::default(),
            live_delivery_digests: crate::delivery_surface::LiveDeliveryDigestTable::unconfigured(),
            before_ticket_issue_hook: Arc::new(std::sync::RwLock::new(None)),
            on_host_surface_registered: Arc::new(std::sync::RwLock::new(None)),
            host_surface_sync_barriers: Arc::new(Mutex::new(BTreeMap::new())),
            smoke_transport: Arc::new(crate::service_registration::BoundedChatSmokeTransport::new()),
            approval_presence_provider: Arc::new(|| {
                crate::host_certification::ApprovalPresence::Unenforced
            }),
        })
    }

    /// Updates the in-memory map of current delivery environment digests
    /// computed by `rsia serve` at startup or explicit refresh (plan2:MT-10).
    pub fn set_live_delivery_digests(&self, digests: BTreeMap<String, String>) {
        self.live_delivery_digests.set_all(digests);
    }

    /// Marks the in-memory delivery digest table unavailable while a refresh is
    /// in progress or after a failed/panicking post-`host_surface.register`
    /// refresh so every subsequent `evaluation.start` refuses with
    /// `delivery_surface_changed` until a later refresh succeeds or the process
    /// restarts (plan2:MT-10).
    pub fn mark_live_delivery_digests_unavailable(&self) {
        self.live_delivery_digests.mark_unavailable();
    }

    /// Returns a cloned snapshot of the current live delivery digest gate state.
    #[must_use]
    pub fn live_delivery_digests_snapshot(&self) -> crate::delivery_surface::LiveDeliveryDigests {
        self.live_delivery_digests.snapshot()
    }

    /// Test-only synchronization hook invoked after an `evaluation.start` job
    /// checkpoints `before_ticket_issue` and immediately before ticket
    /// issuance, enabling deterministic concurrency tests without sleeps.
    #[doc(hidden)]
    pub fn set_before_ticket_issue_hook<F, Fut>(&self, hook: F)
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let wrapped: BeforeTicketIssueHook = Arc::new(move |job_id| Box::pin(hook(job_id)));
        *self
            .before_ticket_issue_hook
            .write()
            .expect("before ticket issue hook lock poisoned") = Some(wrapped);
    }

    /// Clears the test-only `before_ticket_issue` hook.
    #[doc(hidden)]
    pub fn clear_before_ticket_issue_hook(&self) {
        *self
            .before_ticket_issue_hook
            .write()
            .expect("before ticket issue hook lock poisoned") = None;
    }

    /// Registers an async callback run after a `host_surface.register` job
    /// commits in `Succeeded` state so `evo-http` refreshes its cached prepare
    /// configs, delivery surfaces, and live mismatch digests (plan2:MT-10).
    pub fn set_on_host_surface_registered<F, Fut>(&self, hook: F)
    where
        F: Fn(Context, String) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let wrapped: HostSurfaceRegisteredHook =
            Arc::new(move |ctx, job_id| Box::pin(hook(ctx, job_id)));
        *self
            .on_host_surface_registered
            .write()
            .expect("host surface registered hook lock poisoned") = Some(wrapped);
    }

    /// Waits for any in-flight post-commit delivery-surface refresh triggered
    /// by an in-process `host_surface.register` job transition. Pure no-op for
    /// historical or already-synced jobs so read-only status polls never
    /// perform DB writes or mutate caches after a restart (plan2:MT-10).
    pub async fn wait_for_host_surface_sync(&self, job_id: &str) {
        let rx = {
            self.host_surface_sync_barriers
                .lock()
                .expect("host surface sync barriers lock poisoned")
                .get(job_id)
                .cloned()
        };
        if let Some(mut rx) = rx {
            let _ = rx.wait_for(|done| *done).await;
        }
    }

    /// Replaces the smoke transport used by non-loopback `service.register`
    /// jobs (plan2:H2-09). Production defaults to `BoundedChatSmokeTransport`.
    pub fn with_smoke_transport(
        mut self,
        transport: Arc<dyn crate::service_registration::SmokeTransport>,
    ) -> Self {
        self.smoke_transport = transport;
        self
    }

    /// Configures the dynamic evaluator used by both `GET /v2/health`
    /// (`self_approval_prevented`) and `host_surface.register` condition 8
    /// (plan2:AM-41, plan2:H2-10). Evaluated on demand rather than cached
    /// outside the startup dispatcher.
    pub fn with_approval_presence_provider(
        mut self,
        provider: impl Fn() -> crate::host_certification::ApprovalPresence + Send + Sync + 'static,
    ) -> Self {
        self.approval_presence_provider = Arc::new(provider);
        self
    }

    /// Configures a fixed `approval_presence` value shared with
    /// `GET /v2/health` (`self_approval_prevented`) and verified by
    /// `host_surface.register` condition 8 (plan2:AM-41, plan2:H2-10).
    pub fn with_approval_presence(
        self,
        approval_presence: crate::host_certification::ApprovalPresence,
    ) -> Self {
        self.with_approval_presence_provider(move || approval_presence)
    }

    /// Single point of truth for the current `approval_presence` shared by
    /// `host_surface.register` and `GET /v2/health` (plan2:AM-41, plan2:H2-10).
    pub fn current_approval_presence(&self) -> crate::host_certification::ApprovalPresence {
        (self.approval_presence_provider)()
    }
    /// Each step runs on the routing policy bound when it was accepted, built
    /// by `factory` when the job is claimed.
    pub fn with_optimization_runtime_factory(
        store: Store,
        trusted_contexts: Vec<Context>,
        factory: crate::optimization::RoutedRuntimeFactory,
    ) -> Result<Self> {
        let mut dispatcher = Self::with_optimization_runtime(store, trusted_contexts, None)?;
        dispatcher.optimization_runtime =
            Some(Arc::new(OptimizationSource::PerJob(Box::new(factory))));
        Ok(dispatcher)
    }

    /// Assembles a routed optimization runtime per claimed job from the job's
    /// bound routing policy, control record, and built-in serve identities
    /// (`plan2:D-97`, `plan2:H2-09`). New bindings take effect on the next
    /// submitted job without restarting the process.
    pub fn with_serve_optimization_runtime(
        store: Store,
        trusted_contexts: Vec<Context>,
        dev_bootstrap_enabled: bool,
    ) -> Result<Self> {
        let mut dispatcher = Self::with_optimization_runtime(store, trusted_contexts, None)?;
        dispatcher.optimization_runtime = Some(Arc::new(OptimizationSource::Serve(
            ServeOptimizationConfig {
                dev_bootstrap_enabled,
                lease_seconds: 180,
            },
        )));
        Ok(dispatcher)
    }

    /// Applies process-level configuration for synchronous management commands.
    pub fn with_command_config(mut self, config: CommandConfig) -> Self {
        self.command_config = config;
        self
    }

    /// Lets a test reach the oversized closing without millions of ledger rows.
    /// It only lowers the bound.
    #[doc(hidden)]
    pub fn with_management_record_limit(mut self, limit: usize) -> Self {
        self.record_limit = limit.min(JOB_RECORD_LIMIT);
        self
    }

    /// Called by the trusted startup path after its data-directory writer lock.
    /// Running/Draining records are reconciled, never passed to execute_request.
    pub async fn recover_pending(&self) -> Result<usize> {
        if self.recovery_started.swap(true, Ordering::AcqRel) {
            return Ok(0);
        }
        let result = self.recover_pending_once().await;
        if result.is_err() {
            self.recovery_started.store(false, Ordering::Release);
        }
        result
    }

    async fn recover_pending_once(&self) -> Result<usize> {
        let mut pending = Vec::new();
        let mut skipped_terminal_mismatches = 0_usize;
        let mut skipped_terminal_by_namespace: BTreeMap<String, usize> = BTreeMap::new();
        for namespace in self.recovery_namespaces.iter() {
            let probe = recovery_probe_context(namespace)?;
            let mut session = self.store.session().await?;
            let mut cursor = None;
            let mut seen = 0_usize;
            loop {
                let rows = session.object_rows_page(&probe, "job", cursor).await?;
                if rows.is_empty() {
                    break;
                }
                seen += rows.len();
                if seen > 10000 {
                    return Err(Error::Conflict("scope collection exceeds bounded scan; archive or add paginated query before continuing".into()));
                }
                for row in &rows {
                    let Some(record) =
                        evo_storage::decode_management_job_for_recovery(&row.id, &row.body)?
                    else {
                        continue;
                    };
                    let identity = record.identity();
                    if is_terminal(identity.state) {
                        if reconstruct_persisted_job_context(namespace, row, &identity, &row.id)
                            .is_err()
                        {
                            skipped_terminal_mismatches += 1;
                            *skipped_terminal_by_namespace
                                .entry(namespace.clone())
                                .or_insert(0) += 1;
                        }
                        continue;
                    }
                    let job_ctx =
                        reconstruct_persisted_job_context(namespace, row, &identity, &row.id)?;
                    if self
                        .active_workers
                        .lock()
                        .map_err(|_| Error::Internal)?
                        .contains(identity.id)
                    {
                        continue;
                    }
                    pending.push((job_ctx, record));
                }
                cursor = rows.last().map(|row| row.rowid);
            }
            session.commit().await?;
        }
        if skipped_terminal_mismatches > 0 {
            eprintln!(
                "{}",
                serde_json::json!({
                    "event": "management_recovery_skipped_terminal_binding_mismatches",
                    "skipped_count": skipped_terminal_mismatches,
                    "by_namespace": skipped_terminal_by_namespace,
                })
            );
        }
        let count = pending.len();
        for (ctx, record) in pending {
            let identity = record.identity();
            if self.require_trusted(&ctx).is_err() {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "event": "management_recovery_unconfigured_actor_job",
                        "namespace": ctx.namespace(),
                        "job_id": identity.id,
                        "owner_actor": identity.owner_actor,
                        "owner_role": identity.owner_role,
                        "operation": identity.operation,
                        "state": identity.state,
                    })
                );
            }
            if identity.state == ManagementJobState::Queued
                && record.generation() == 0
                && identity.lease_token.is_none()
                && record.result().is_none()
            {
                self.spawn_job(identity.id.to_owned())?;
            } else {
                // This fixed startup entry, not lease expiry or an empty call
                // query, establishes that the previous process has ended.
                let old = record.into_unfinished_v2()?;
                self.spawn_reconciliation(ctx, old, ObservedWorkerExit::Restarted)?;
            }
        }
        self.report_unconfigured_namespace_non_terminal_jobs().await;
        Ok(count)
    }

    async fn report_unconfigured_namespace_non_terminal_jobs(&self) {
        if let Some(report) =
            collect_unconfigured_namespace_job_report(&self.store, &self.recovery_namespaces).await
        {
            eprintln!("{report}");
        }
    }

    pub async fn submit(
        &self,
        ctx: &Context,
        operation: &str,
        payload: Value,
    ) -> Result<VersionedManagementJob> {
        self.submit_detailed(ctx, operation, payload)
            .await
            .map_err(command_error_to_engine)
    }

    async fn submit_detailed(
        &self,
        ctx: &Context,
        operation: &str,
        payload: Value,
    ) -> std::result::Result<VersionedManagementJob, CommandError> {
        self.require_trusted(ctx)?;
        let expected_step_billing = if operation == "optimization.step" {
            match self.optimization_runtime.as_deref() {
                Some(OptimizationSource::Fixed(runtime)) => {
                    match runtime.expected_budget_binding(ctx.namespace()).await {
                        Ok(binding) => ExpectedStepBilling::FixedBinding {
                            billing_scope: binding.billing_scope,
                            root_budget_id: binding.root_budget_id,
                        },
                        Err(_) => ExpectedStepBilling::AnyAuthorized,
                    }
                }
                Some(OptimizationSource::PerJob(factory)) => {
                    ExpectedStepBilling::FixedScope(factory.billing_scope().to_owned())
                }
                Some(OptimizationSource::Serve(_)) | None => ExpectedStepBilling::AnyAuthorized,
            }
        } else {
            ExpectedStepBilling::AnyAuthorized
        };
        let job = crate::boxed(|| {
            persist_management_with_approval_presence(
                ctx,
                &self.store,
                operation,
                payload,
                self.current_approval_presence(),
                &expected_step_billing,
            )
        })
        .await?;
        if !is_terminal(job.identity().state) {
            self.spawn_job(job.identity().id.to_owned())?;
        }
        Ok(job)
    }

    pub async fn status(&self, ctx: &Context, job_id: &str) -> Result<VersionedManagementJob> {
        self.require_trusted(ctx)?;
        let mut job = load_job_record(ctx, &self.store, job_id).await?;
        if job.identity().state == ManagementJobState::Succeeded {
            // A Succeeded job serves a result computed from its private input. If
            // the revocation cleanup redacted that input, a source of the request
            // was revoked (plan §11.5): the result is not served as live, whatever
            // the operation's own read-side check would make of the redacted
            // records behind it. The job itself is preserved as the record of the
            // action; only this read is refused.
            ensure_private_input_not_redacted_record(ctx, &self.store, &job).await?;
        }
        if job.identity().operation == "evaluation.status"
            && job.identity().state == ManagementJobState::Succeeded
        {
            let request = load_private_request_record(ctx, &self.store, &job)
                .await
                .map_err(InputFault::into_error)?;
            if let ParsedRequest::EvaluationStatus(request) = request {
                let status =
                    IndependentEvaluationControl::status(ctx, &self.store, &request.ticket_id)
                        .await?;
                // Only a formal terminal has report-read metadata to disclose;
                // without one the original public result is served unchanged.
                replace_read_result(
                    &mut job,
                    if status.formal.is_some() {
                        let report_read = crate::streaming_evaluator::formal_report_read_metadata(
                            ctx,
                            &self.store,
                            &status.ticket.id,
                        )
                        .await?;
                        public_evaluation_status_read(&status, report_read)?
                    } else {
                        public_evaluation_status(&status)
                    },
                );
            }
        }
        if job.identity().operation == "replay.run"
            && job.identity().state == ManagementJobState::Succeeded
        {
            if let Some(ManagementResult::ReplayStored {
                report_id,
                pool_digest,
                semantic_reports_digest,
            }) = job.original_result()
            {
                // A completed job is an audit fact. Legacy selection is refused
                // by new consumers, while status still returns this exact result.
                let read = crate::replay::query_replay_report_record(ctx, &self.store, report_id)
                    .await
                    .map_err(crate::replay::replay_read_isolation_for_existing_api)?;
                let binding = if let Some(old) = read.record.report() {
                    (
                        &old.report_id,
                        &old.pool_digest,
                        &old.semantic_reports_digest,
                    )
                } else if let Some(current) = read.record.current_report() {
                    (
                        &current.report_id,
                        &current.pool_digest,
                        &current.semantic_reports_digest,
                    )
                } else {
                    return Err(Error::Invalid("invalid replay audit record".into()));
                };
                if binding != (report_id, pool_digest, semantic_reports_digest) {
                    return Err(Error::Conflict("replay report view digest mismatch".into()));
                }
            } else {
                return Err(Error::Conflict(
                    "replay job succeeded without valid ReplayStored result".into(),
                ));
            }
        }
        if job.identity().operation == "curriculum.step"
            && job.identity().state == ManagementJobState::Succeeded
        {
            if let Some(ManagementResult::ProbeScheduled {
                probe_job_id,
                trigger_digest,
                terminal,
            }) = job.original_result()
            {
                let view =
                    crate::curriculum::verified_probe_job_view(ctx, &self.store, probe_job_id)
                        .await?;
                if &view.id != probe_job_id
                    || &view.trigger_digest != trigger_digest
                    || view.terminal != *terminal
                {
                    return Err(Error::Conflict(
                        "probe job view differs from the stored result".into(),
                    ));
                }
            } else {
                return Err(Error::Conflict(
                    "curriculum job succeeded without valid ProbeScheduled result".into(),
                ));
            }
        }
        if job.identity().operation == "exploration.start"
            && job.identity().state == ManagementJobState::Succeeded
        {
            if let Some(ManagementResult::ExplorationStarted {
                world_id,
                context_signature,
                prefix_digest,
                legal_actions_digest,
                policy_digest,
                caps_digest,
                action,
            }) = job.original_result()
            {
                // What a dispatch never changes is always compared: the world's
                // id, context and the digests of its frozen policy and caps,
                // read through the live source closure (which also re-checks
                // revocation).
                let registration = crate::exploration::verified_world_registration_view(
                    ctx,
                    &self.store,
                    world_id,
                )
                .await?;
                // The result is the first decision, a pure function over the
                // empty prefix of the world as registered (plan §7.1). While no
                // dispatch has started that is the stored world's own. Once the
                // stored world moved on (nodes, spent budget, waits), the live
                // decision is another decision, so the first one is recomputed
                // from the world this job requested, which its private input
                // still holds.
                let requested = if registration.started {
                    let request = load_private_request_record(ctx, &self.store, &job)
                        .await
                        .map_err(InputFault::into_error)?;
                    let ParsedRequest::ExplorationStart(request) = request else {
                        return Err(Error::Conflict(
                            "exploration job input is not an exploration.start request".into(),
                        ));
                    };
                    if &request.world.id != world_id {
                        return Err(Error::Conflict(
                            "exploration job input names a different world".into(),
                        ));
                    }
                    Some(request)
                } else {
                    None
                };
                let first = match &requested {
                    Some(request) => crate::exploration::first_decision(&request.world)?,
                    None => crate::exploration::first_decision(&registration.registered_world)?,
                };
                if &registration.registered_world.id != world_id
                    || &registration.context_signature != context_signature
                    || &registration.policy_digest != policy_digest
                    || &registration.caps_digest != caps_digest
                    || &first.world_id != world_id
                    || &first.prefix_digest != prefix_digest
                    || &first.legal_actions_digest != legal_actions_digest
                    || &first.policy_digest != policy_digest
                    || &first.caps_digest != caps_digest
                    || fingerprint(&first.action)? != fingerprint(action)?
                {
                    return Err(Error::Conflict(
                        "exploration decision view differs from the stored result".into(),
                    ));
                }
                // A started world's counters, nodes and waits have moved, but
                // what it was registered as cannot have: re-check it against the
                // requested world the way registration compares it (the
                // fingerprint of its immutable facts, and the budget it was
                // registered with, rebuilt from its dispatch facts).
                if let Some(request) = &requested {
                    crate::exploration::ensure_world_registered_as(
                        ctx,
                        &self.store,
                        &request.world,
                    )
                    .await?;
                }
            } else {
                return Err(Error::Conflict(
                    "exploration job succeeded without valid ExplorationStarted result".into(),
                ));
            }
        }
        if job.identity().operation == "trace.export"
            && job.identity().state == ManagementJobState::Succeeded
        {
            // A completed trace export job serves references only: the record
            // it names is re-read live with its source closure, and a delivered
            // result must still name the exact published tree. Private
            // material, tokens and paths never enter this view.
            let Some(ManagementResultV2::Trace(result)) = job.result() else {
                return Err(Error::Conflict(
                    "trace export job succeeded without valid trace result".into(),
                ));
            };
            crate::trace_export::verify_result_view(ctx, &self.store, &result).await?;
        }
        Ok(job)
    }

    pub async fn cancel(&self, ctx: &Context, job_id: &str) -> Result<VersionedManagementJob> {
        self.require_trusted(ctx)?;
        let record = cancel_job_atomic(ctx, &self.store, job_id).await?;
        if record.identity().operation == "optimization.step"
            && record.identity().state == ManagementJobState::Draining
        {
            self.optimization_budget_actions(ctx, job_id).await?;
            // A job no worker claimed has nobody else to close it.
            if record.generation() == 0 && record.identity().lease_token.is_none() {
                self.spawn_job(job_id.to_owned())?;
            }
        }
        Ok(record)
    }

    /// Executes a registered synchronous read-only view under `ctx` using a
    /// strictly read-only storage handle (`plan2:H1-02`, `plan2:H1-09`).
    pub async fn execute_view(
        &self,
        ctx: &ViewContext,
        operation: &str,
        request: &Value,
        request_bytes: usize,
    ) -> Result<Value> {
        let entry = evo_core::management_registry::lookup(operation)
            .ok_or_else(|| Error::Invalid("unknown_management_operation".into()))?;
        if entry.plane != evo_core::management_registry::Plane::Dispatch {
            return Err(Error::Invalid("management_operation_plane_mismatch".into()));
        }
        if entry.execution != evo_core::management_registry::ExecutionKind::SyncReadonlyView
            || entry.role != evo_core::management_registry::RoleRequirement::ViewReader
        {
            return Err(Error::Invalid(
                "management operation requires dedicated route".into(),
            ));
        }
        if !views::is_view_wired(entry.name) {
            return Err(Error::Invalid("management_operation_not_wired".into()));
        }
        let as_of_ms = self.store.now_millis()?;
        let readonly = evo_storage::views::ReadOnlyStore::from_store(&self.store);
        views::execute_view(ctx, &readonly, entry.name, request, request_bytes, as_of_ms).await
    }

    fn spawn_job(&self, job_id: String) -> Result<()> {
        if !self
            .active_workers
            .lock()
            .map_err(|_| Error::Internal)?
            .insert(job_id.clone())
        {
            return Ok(());
        }
        let dispatcher = self.clone();
        tokio::spawn(async move {
            loop {
                match dispatcher.run_job(&job_id).await {
                    Ok(()) => break,
                    Err(error @ (Error::ClockRegressed | Error::Internal)) => {
                        // A failed pre-claim storage/clock read has not proved
                        // a corrupt private input or a stopped worker. Keep the
                        // same supervisor alive and retry without a fake finish.
                        tracing::error!(job_id = %job_id, error = %error, "management supervisor awaits storage or clock recovery");
                        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                    }
                    Err(Error::Capacity(_)) => {
                        dispatcher.retry_claim_later(job_id.clone());
                        break;
                    }
                    Err(error) => {
                        tracing::error!(job_id = %job_id, error = %error, "management background supervisor failed");
                        if !matches!(&error, Error::Conflict(reason) if reason == "management job lease fence changed")
                        {
                            match dispatcher.record_background_error(&job_id, &error).await {
                                // It drains for its ledger rows: go on to close it.
                                Ok(true) => continue,
                                Ok(false) => {}
                                Err(record_error) => {
                                    tracing::error!(job_id = %job_id, error = %record_error, "management supervisor diagnostic unavailable");
                                }
                            }
                        }
                        break;
                    }
                }
            }
            if let Ok(mut active) = dispatcher.active_workers.lock() {
                active.remove(&job_id);
            }
        });
        Ok(())
    }

    fn spawn_reconciliation(
        &self,
        ctx: Context,
        job: ManagementJobV2,
        observed: ObservedWorkerExit,
    ) -> Result<()> {
        if !self
            .active_workers
            .lock()
            .map_err(|_| Error::Internal)?
            .insert(job.id.clone())
        {
            return Ok(());
        }
        let dispatcher = self.clone();
        tokio::spawn(async move {
            loop {
                match dispatcher
                    .finish_observed_worker(&ctx, &job, &observed)
                    .await
                {
                    Ok(state) if is_terminal(state) => break,
                    Ok(_) => {}
                    Err(Error::ClockRegressed | Error::Internal) => {}
                    Err(error) => {
                        tracing::error!(job_id = %job.id, error = %error, "management reconciliation refused");
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_secs(20)).await;
            }
            if let Ok(mut active) = dispatcher.active_workers.lock() {
                active.remove(&job.id);
            }
        });
        Ok(())
    }

    async fn run_job(&self, job_id: &str) -> Result<()> {
        let (ctx, claimed) = crate::boxed(|| self.claim_or_close(job_id)).await?;
        let job = match claimed {
            Claimed::Nothing => return Ok(()),
            // No worker ran, and none will: only the closing is left.
            Claimed::Close(job) => {
                self.finish_until_terminal(&ctx, &job, &ObservedWorkerExit::NeverStarted)
                    .await?;
                return Ok(());
            }
            Claimed::Run(job) => *job,
        };
        let store = self.store.clone();
        let worker_ctx = ctx.clone();
        let worker_job = job.clone();
        let control = WorkerControl::new();
        let worker_control = control.clone();
        let optimization_runtime = self.optimization_runtime.clone();
        let live_delivery_digests = self.live_delivery_digests.clone();
        let before_ticket_issue_hook = self
            .before_ticket_issue_hook
            .read()
            .expect("before ticket issue hook lock poisoned")
            .clone();
        let smoke_transport = self.smoke_transport.clone();
        let approval_presence_provider = Arc::clone(&self.approval_presence_provider);
        let mut handle = tokio::spawn(async move {
            let loaded =
                match crate::boxed(|| load_private_input(&worker_ctx, &store, &worker_job)).await {
                    Ok(loaded) => loaded,
                    Err(fault) => {
                        let step = match &fault {
                            InputFault::Redacted { .. } => "private_input_redacted",
                            InputFault::Other(_) => "private_input_invalid",
                        };
                        return ObservedWorkerExit::BeforeConsumerFailed(JobOutcome {
                            state: ManagementJobState::Failed,
                            step: step.into(),
                            result: None,
                            error_code: Some(fault.error_code().into()),
                        });
                    }
                };
            match crate::boxed(|| {
                execute_request_with_runtime(
                    &worker_ctx,
                    &store,
                    &worker_job,
                    loaded,
                    &worker_control,
                    WorkerRuntimeDeps {
                        optimization_runtime: optimization_runtime.as_deref(),
                        smoke_transport: smoke_transport.as_ref(),
                        approval_presence_provider: &approval_presence_provider,
                        live_delivery_digests: &live_delivery_digests,
                        before_ticket_issue_hook: before_ticket_issue_hook.as_ref(),
                    },
                )
            })
            .await
            .or_else(|error| {
                execution_outcome(worker_job, Err(error)).map(ObservedWorkerExit::Completed)
            }) {
                Ok(observed) => observed,
                Err(error) => ObservedWorkerExit::Failed(error_code(&error).into()),
            }
        });
        let mut ticks = tokio::time::interval(std::time::Duration::from_secs(20));
        crate::boxed(|| ticks.tick()).await;
        let observed = loop {
            tokio::select! {
                biased;
                result = &mut handle => {
                    break match result {
                        Ok(observed) => observed,
                        Err(_) => ObservedWorkerExit::Failed("management_worker_exited".into()),
                    };
                }
                _ = ticks.tick() => {
                    if let Err(error) = crate::boxed(|| renew_claim(&ctx, &self.store, &job)).await {
                        // The same actual handle remains owned and awaited.
                        // Time/storage failure stops future steps; it does not
                        // prove network completion, refund money or abort work.
                        tracing::error!(job_id = %job.id, error = %error, "management lease renewal refused; stopping new steps");
                        control.stop_with_error(error);
                    }
                }
            }
        };
        control.stop();
        // Register the in-process completion barrier BEFORE committing the
        // terminal `Succeeded` row so any status poller observing `Succeeded`
        // waits for the post-commit delivery-surface refresh without a race
        // window, while pre-restart historical jobs remain pure read-only polls.
        struct SyncBarrierGuard {
            barriers: Arc<Mutex<BTreeMap<String, tokio::sync::watch::Receiver<bool>>>>,
            job_id: String,
            tx: tokio::sync::watch::Sender<bool>,
        }
        impl Drop for SyncBarrierGuard {
            fn drop(&mut self) {
                let _ = self.tx.send(true);
                if let Ok(mut guard) = self.barriers.lock() {
                    guard.remove(&self.job_id);
                }
            }
        }
        let _barrier = if job.operation == "host_surface.register" {
            let (tx, rx) = tokio::sync::watch::channel(false);
            self.host_surface_sync_barriers
                .lock()
                .expect("host surface sync barriers lock poisoned")
                .insert(job.id.clone(), rx);
            Some(SyncBarrierGuard {
                barriers: Arc::clone(&self.host_surface_sync_barriers),
                job_id: job.id.clone(),
                tx,
            })
        } else {
            None
        };
        let final_state = self.finish_until_terminal(&ctx, &job, &observed).await?;
        if final_state == ManagementJobState::Succeeded && job.operation == "host_surface.register"
        {
            let hook = self
                .on_host_surface_registered
                .read()
                .expect("host surface registered hook lock poisoned")
                .clone();
            if let Some(hook) = hook {
                hook(ctx.clone(), job.id.clone()).await;
            }
        }
        drop(_barrier);
        Ok(())
    }

    async fn finish_until_terminal(
        &self,
        ctx: &Context,
        job: &ManagementJobV2,
        observed: &ObservedWorkerExit,
    ) -> Result<ManagementJobState> {
        loop {
            match crate::boxed(|| self.finish_observed_worker(ctx, job, observed)).await {
                Ok(state) if is_terminal(state) => return Ok(state),
                Ok(_) => {
                    crate::boxed(|| tokio::time::sleep(std::time::Duration::from_secs(20))).await
                }
                Err(error @ (Error::ClockRegressed | Error::Internal)) => {
                    tracing::error!(job_id = %job.id, error = %error, "observed management exit awaiting healthy clock/storage");
                    crate::boxed(|| tokio::time::sleep(std::time::Duration::from_secs(20))).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Legacy step name retained for reading previously capacity-deferred jobs.
    /// New capacity refusals leave the job, diagnostics and audit unchanged.
    pub const CAPACITY_WAIT_STEP: &'static str = "capacity_wait";
    /// Delay before a capacity-deferred claim is retried.
    pub const CAPACITY_WAIT_RETRY: std::time::Duration = std::time::Duration::from_millis(200);

    #[cfg(test)]
    async fn claim(&self, job_id: &str) -> Result<(Context, Option<ManagementJobV2>)> {
        let (ctx, claimed) = self.claim_or_close(job_id).await?;
        Ok(match claimed {
            Claimed::Run(job) => (ctx, Some(*job)),
            Claimed::Nothing | Claimed::Close(_) => (ctx, None),
        })
    }

    async fn claim_or_close(&self, job_id: &str) -> Result<(Context, Claimed)> {
        identifier(job_id)?;
        for namespace in self.recovery_namespaces.iter() {
            let probe = recovery_probe_context(namespace)?;
            let mut session = self.store.session().await?;
            let Some(row) = session.object_row(&probe, "job", job_id).await? else {
                session.commit().await?;
                continue;
            };
            let record = evo_storage::decode_management_job(&row.body)?;
            let identity = record.identity();
            let job_ctx = reconstruct_persisted_job_context(namespace, &row, &identity, job_id)?;
            if is_terminal(identity.state) {
                session.commit().await?;
                return Ok((job_ctx, Claimed::Nothing));
            }
            if identity.state != ManagementJobState::Queued {
                let draining = identity.state == ManagementJobState::Draining;
                // A step that was never claimed drains only for its ledger rows,
                // and has no worker whose exit would close it.
                if draining
                    && identity.operation == "optimization.step"
                    && record.generation() == 0
                    && identity.lease_token.is_none()
                {
                    let job = load_job_record_in_session(&job_ctx, &mut session, job_id)
                        .await?
                        .into_unfinished_v2()?;
                    if job_group_holds_rows(&job_ctx, &mut session, &job).await? {
                        session.commit().await?;
                        return Ok((job_ctx, Claimed::Close(Box::new(job))));
                    }
                }
                session.commit().await?;
                if draining {
                    consumer_progress_or_unknown(&job_ctx, &self.store, &record).await?;
                }
                // Without an observed exit/startup witness this caller may read
                // provenance, but it cannot assume the old worker has stopped.
                return Ok((job_ctx, Claimed::Nothing));
            }
            // Full stable physical/private identity is checked before any
            // capacity-wait, v1 continuation or fresh claim write.
            let record = load_job_record_in_session(&job_ctx, &mut session, job_id).await?;
            let identity = record.identity();
            // Both cancellation and a new consumer need this same untouched
            // origin, before claim overwrites the original phase and fence.
            let never_started = record.generation() == 0
                && identity.lease_token.is_none()
                && identity.lease_until == 0
                && record.result().is_none()
                && record.pending_terminal_state().is_none()
                && matches!(record.step(), "accepted" | Self::CAPACITY_WAIT_STEP)
                && !matches!(&record, VersionedManagementJob::V2(job) if job.optimization.is_some());
            if record.cancel_requested() && never_started {
                // Proven never-started cancellation is closure, not new use of
                // private content; revoked input cannot prevent this close.
                let job = record.into_unfinished_v2()?;
                session.commit().await?;
                return Ok((job_ctx, Claimed::Close(Box::new(job))));
            }
            // The physical read's Internal/Clock error propagates untouched.
            // Only an actually read missing/redacted/invalid private body is
            // the original private-input fault, not an inferred storage fault.
            let private = match private_input_body_in_session(
                &job_ctx,
                &mut session,
                identity.private_input_ref,
            )
            .await
            {
                Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                Err(error) => Err(InputFault::Other(error)),
                Ok(None) => Err(InputFault::Other(Error::NotFound)),
                Ok(Some(body)) if is_redacted(&body) => Err(InputFault::Redacted {
                    id: identity.private_input_ref.into(),
                }),
                Ok(Some(body)) => decode_private_input_fields(
                    body,
                    identity.private_input_ref,
                    identity.operation,
                    identity.payload_digest,
                )
                .map_err(InputFault::Other),
            };
            if !never_started {
                // Only an untouched accepted/capacity-wait origin may start a
                // new consumer. Historical phases, leases and saved work must
                // retain the existing exit/startup reconciliation path.
                let mut job = record.into_unfinished_v2()?;
                now()?;
                job.state = ManagementJobState::Draining;
                put_management_job(&mut session, &job_ctx, job_ctx.actor(), &mut job).await?;
                session
                    .audit(&job_ctx, "management.job.unknown_continuation", &job.id)
                    .await?;
                session.commit().await?;
                return Ok((job_ctx, Claimed::Nothing));
            }
            let loaded = match private {
                Ok(loaded) => loaded,
                Err(fault) => {
                    let code = fault.error_code();
                    let phase = match fault {
                        InputFault::Redacted { .. } => "private_input_redacted",
                        InputFault::Other(_) => "private_input_invalid",
                    };
                    let mut job = record.into_unfinished_v2()?;
                    let at = now()?;
                    if job_group_holds_rows(&job_ctx, &mut session, &job).await? {
                        return drain_for_closing(&job_ctx, session, job, code, at).await;
                    }
                    job.state = ManagementJobState::Failed;
                    job.step = phase.into();
                    job.error_code = Some(code.into());
                    put_management_job(&mut session, &job_ctx, job_ctx.actor(), &mut job).await?;
                    session
                        .audit(&job_ctx, "management.job.private_input_failed", &job.id)
                        .await?;
                    session.commit().await?;
                    return Ok((job_ctx, Claimed::Nothing));
                }
            };
            let pre_claim_opt_v1_blocked = if identity.operation == "optimization.step" {
                let admission = match required_management_role(&job_ctx, identity.operation)
                    .and_then(|()| validate_request_authority(&job_ctx, &loaded.request))
                {
                    Err(error) => Err(error),
                    Ok(()) => {
                        let dependencies =
                            private_dependencies_for_loaded(&job_ctx, &mut session, &loaded)
                                .await?;
                        crate::boxed(|| {
                            check_optimization_pre_claim_in_session(
                                &job_ctx,
                                &mut session,
                                &loaded,
                                &dependencies,
                            )
                        })
                        .await
                    }
                };
                match admission {
                    Ok(OptPreClaimStatus::Ready) => false,
                    Ok(OptPreClaimStatus::PreUpgradeV1Blocked) => true,
                    Err(error) => {
                        if matches!(error, Error::ClockRegressed | Error::Internal) {
                            return Err(error);
                        }
                        let code = optimization_named_error_code(&error);
                        let mut job = record.into_unfinished_v2()?;
                        let at = now()?;
                        if job_group_holds_rows(&job_ctx, &mut session, &job).await? {
                            return drain_for_closing(&job_ctx, session, job, code, at).await;
                        }
                        job.state = ManagementJobState::Failed;
                        job.step = "failed".into();
                        job.error_code = Some(code.into());
                        put_management_job(&mut session, &job_ctx, job_ctx.actor(), &mut job)
                            .await?;
                        session
                            .audit(&job_ctx, "management.job.admission_failed", &job.id)
                            .await?;
                        session.commit().await?;
                        return Ok((job_ctx, Claimed::Nothing));
                    }
                }
            } else {
                let admission = match required_management_role(&job_ctx, identity.operation)
                    .and_then(|()| validate_request_authority(&job_ctx, &loaded.request))
                {
                    Err(error) => Err(error),
                    Ok(()) => {
                        let dependencies =
                            private_dependencies_for_loaded(&job_ctx, &mut session, &loaded)
                                .await?;
                        ensure_dependencies_live(&job_ctx, &mut session, &dependencies).await
                    }
                };
                if let Err(error) = admission {
                    if matches!(error, Error::ClockRegressed | Error::Internal) {
                        return Err(error);
                    }
                    let mut job = record.into_unfinished_v2()?;
                    let at = now()?;
                    if job_group_holds_rows(&job_ctx, &mut session, &job).await? {
                        let code = error_code(&error);
                        return drain_for_closing(&job_ctx, session, job, code, at).await;
                    }
                    job.state = ManagementJobState::Failed;
                    job.step = "failed".into();
                    job.error_code = Some(error_code(&error).into());
                    put_management_job(&mut session, &job_ctx, job_ctx.actor(), &mut job).await?;
                    session
                        .audit(&job_ctx, "management.job.admission_failed", &job.id)
                        .await?;
                    session.commit().await?;
                    return Ok((job_ctx, Claimed::Nothing));
                }
                false
            };
            if pre_claim_opt_v1_blocked {
                let mut job = record.into_unfinished_v2()?;
                let at = now()?;
                if job_group_holds_rows(&job_ctx, &mut session, &job).await? {
                    return drain_for_closing(
                        &job_ctx,
                        session,
                        job,
                        "optimization_backend_unconfigured",
                        at,
                    )
                    .await;
                }
                job.state = ManagementJobState::Blocked;
                job.step = "optimization_backend_unconfigured".into();
                job.error_code = Some("optimization_backend_unconfigured".into());
                put_management_job(&mut session, &job_ctx, job_ctx.actor(), &mut job).await?;
                session
                    .audit(&job_ctx, "management.job.finish", &job.id)
                    .await?;
                session.commit().await?;
                return Ok((job_ctx, Claimed::Nothing));
            }
            let mut job = record.into_unfinished_v2()?;
            // One trusted clock observation precedes every new timing write.
            let at = now()?;
            let capacity_at = u64::try_from(at).map_err(|_| Error::ClockRegressed)?;
            let usage = session.capacity_usage_v41(capacity_at).await?;
            // Closure operations only close or list existing objects and derive
            // no new work: a Draining job holding the only dispatch slot must not
            // block the reconciliation that lets it finish (AG-207). Revocation
            // is protective: it raises the watermark before anything else may
            // generate, export or use the source (§11.3), so an unrelated stuck
            // job must not starve it, and its cleanup closes existing objects.
            if !matches!(
                job.operation.as_str(),
                "budget.call.reconcile"
                    | "budget.calls.list_open"
                    | "export.abort"
                    | "asset.abort"
                    | "source.revoke"
                    | "cleanup.continue"
            ) {
                evo_core::capacity::CapacityItem::ConcurrentManagementDispatch
                    .admit(usage.concurrent_dispatches, 1)?;
            }
            evo_core::capacity::CapacityItem::ActiveLease.admit(usage.active_leases, 1)?;
            // Before raising ConcurrentManagementDispatch above 1, claim-time
            // gating must also count claimed optimization jobs that have not
            // persisted `step_prepared` yet.
            const _: () = assert!(
                evo_core::capacity::CapacityItem::ConcurrentManagementDispatch.limit() == 1
            );
            if job.operation == "optimization.step" {
                let active_opt = session
                    .capacity_used(evo_core::capacity::CapacityItem::ConcurrentOptimizationJob)
                    .await?;
                evo_core::capacity::CapacityItem::ConcurrentOptimizationJob.admit(active_opt, 1)?;
            }
            let claim_at = now()?;
            job.generation = job
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::Conflict("management job generation overflow".into()))?;
            job.lease_token = Some(hash(
                format!("{}\0{}\0{}", job.id, job.generation, claim_at).as_bytes(),
            ));
            job.lease_until = claim_at
                .checked_add(60)
                .ok_or_else(|| Error::Invalid("management lease clock exceeds i64".into()))?;
            job.state = ManagementJobState::Running;
            job.step = "claimed".into();
            put_management_job(&mut session, &job_ctx, job_ctx.actor(), &mut job).await?;
            session
                .audit(&job_ctx, "management.job.claim", &job.id)
                .await?;
            session.commit().await?;
            return Ok((job_ctx, Claimed::Run(Box::new(job))));
        }
        Err(Error::Forbidden)
    }

    /// Re-run a capacity-deferred claim after `CAPACITY_WAIT_RETRY`. The loop
    /// ends when the job is claimed, cancelled, or otherwise terminal; a lost
    /// process simply leaves the job Queued for `recover_pending`.
    fn retry_claim_later(&self, job_id: String) {
        let dispatcher = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Self::CAPACITY_WAIT_RETRY).await;
            if let Err(error) = dispatcher.spawn_job(job_id.clone()) {
                tracing::error!(job_id = %job_id, error = %error, "management retry spawn failed");
            }
        });
    }

    // A diagnostic is not worker-exit evidence. Running jobs are closed only
    // by the owned JoinHandle path above; this preserves the old fault API.
    async fn record_background_error(&self, job_id: &str, error: &Error) -> Result<bool> {
        match error {
            Error::ClockRegressed => return Err(Error::ClockRegressed),
            Error::Internal => return Err(Error::Internal),
            _ => {}
        }
        for namespace in self.recovery_namespaces.iter() {
            let probe = recovery_probe_context(namespace)?;
            let mut session = self.store.session().await?;
            let Some(row) = session.object_row(&probe, "job", job_id).await? else {
                session.commit().await?;
                continue;
            };
            let record = evo_storage::decode_management_job(&row.body)?;
            let identity = record.identity();
            let job_ctx = reconstruct_persisted_job_context(namespace, &row, &identity, job_id)?;
            if is_terminal(identity.state) {
                session.commit().await?;
                return Ok(false);
            }
            // Error handling is a writer too: a rejected stable/private ID
            // must not escape through a diagnostic or a fresh Queued failure.
            let record = load_job_record_in_session(&job_ctx, &mut session, job_id).await?;
            let mut job = record.into_unfinished_v2()?;
            let code = match error {
                Error::Conflict(reason)
                    if reason
                        == &format!(
                            "management private input {} was redacted because its source was revoked",
                            job.private_input_ref
                        ) =>
                {
                    SOURCE_REVOKED_CODE
                }
                _ => error_code(error),
            };
            let at = now()?;
            push_diagnostic(&mut job, code, at);
            let mut close = false;
            if job.state == ManagementJobState::Queued {
                let unclaimed =
                    job.generation == 0 && job.lease_token.is_none() && job.result.is_none();
                if unclaimed {
                    close = job_group_holds_rows(&job_ctx, &mut session, &job).await?;
                }
                if unclaimed && !close {
                    job.state = ManagementJobState::Failed;
                    job.step = "background_failed".into();
                    job.error_code = Some(code.into());
                    job.lease_until = 0;
                } else {
                    job.state = ManagementJobState::Draining;
                }
            }
            put_management_job(&mut session, &job_ctx, job_ctx.actor(), &mut job).await?;
            session
                .audit(&job_ctx, "management.job.background_failed", &job.id)
                .await?;
            session.commit().await?;
            return Ok(close);
        }
        Err(Error::Forbidden)
    }

    fn require_trusted(&self, ctx: &Context) -> Result<()> {
        if self.trusted_contexts.iter().any(|trusted| {
            trusted.namespace() == ctx.namespace()
                && trusted.actor() == ctx.actor()
                && trusted.role() == ctx.role()
        }) {
            Ok(())
        } else {
            Err(Error::Forbidden)
        }
    }
}

fn recovery_probe_context(namespace: &str) -> Result<Context> {
    Context::new(namespace, "management-recovery-scope", Role::Worker)
}

fn reconstruct_persisted_job_context(
    namespace: &str,
    row: &evo_storage::ObjectRowSnapshot,
    identity: &evo_storage::ManagementJobIdentity<'_>,
    expected_id: &str,
) -> Result<Context> {
    let mismatch = || {
        Error::Conflict(format!(
            "management job physical binding differs (namespace={namespace}, job_id={expected_id})"
        ))
    };
    if row.owner != identity.owner_actor || identity.id != expected_id || row.id != expected_id {
        return Err(mismatch());
    }
    Context::new(namespace, identity.owner_actor, identity.owner_role).map_err(|_| mismatch())
}

impl ParsedRequest {
    fn request_key(&self) -> &str {
        match self {
            Self::ExperimentRegister(request) => &request.request_key,
            Self::ExperimentRegisterCurrent(request) => &request.request_key,
            Self::EvaluationStart(request) => &request.request_key,
            Self::EvaluationStatus(request) => &request.request_key,
            Self::ReplayRun(request) => &request.request_key,
            Self::CurriculumStep(request) => &request.request_key,
            Self::ExplorationStart(request) => &request.request_key,
            Self::Blocked(request) => &request.request_key,
            Self::OptimizationStep(request) => &request.request_key,
            Self::OptimizationStepV2(request) => &request.request_key,
            Self::TraceExportPrepare(request) => &request.request_key,
            Self::TraceExportPublish(request) => &request.request_key,
            Self::BackupCreate(request) => &request.request_key,
            Self::BudgetRootAuthorize(request) => &request.request_key,
            Self::BudgetStagePlanBind(request) => &request.request_key,
            Self::BudgetCallsListOpen(request) => &request.request_key,
            Self::BudgetCallReconcile(request) => &request.request_key,
            Self::ImportRegister(request) => &request.request_key,
            Self::ImportExecute(request) => &request.request_key,
            Self::AssetStage(request) => &request.request_key,
            Self::AssetAbort(request) => &request.request_key,
            Self::AssetHandoff(request) => &request.request_key,
            Self::ExportPrepare(request) => &request.request_key,
            Self::ExportComplete(request) => &request.request_key,
            Self::ExportAbort(request) => &request.request_key,
            Self::MonitoringDriftRecord(request) => &request.request_key,
            Self::ConsolidationTrigger(request) => &request.request_key,
            Self::SeedInstall(request) => &request.request_key,
            Self::SeedResetStage(request) => &request.request_key,
            Self::SourceRevoke(request) => &request.request_key,
            Self::CleanupContinue(request) => &request.request_key,
            Self::DevelopmentProbeComposeEnable(request) => &request.request_key,
            Self::DevelopmentProbeComposeDisable(request) => &request.request_key,
            Self::ServiceRegister(request) => &request.request_key,
            Self::DevelopmentControlRegister(request) => &request.request_key,
            Self::HostSurfaceRegister(request) => &request.request_key,
            Self::MemoryRecordsArchive(request) => &request.request_key,
            Self::MemoryCleanupRun(request) => &request.request_key,
        }
    }
}

fn command_error_to_engine(error: CommandError) -> Error {
    match error {
        CommandError::Engine(error) => error,
        CommandError::Refusal { code, .. } => Error::Invalid(code.into()),
    }
}

enum ExpectedStepBilling {
    AnyAuthorized,
    FixedScope(String),
    FixedBinding {
        billing_scope: String,
        root_budget_id: String,
    },
}

#[cfg_attr(not(test), allow(dead_code))]
async fn persist_management(
    ctx: &Context,
    store: &Store,
    operation: &str,
    payload: Value,
) -> Result<VersionedManagementJob> {
    persist_management_with_approval_presence(
        ctx,
        store,
        operation,
        payload,
        crate::host_certification::ApprovalPresence::Unenforced,
        &ExpectedStepBilling::AnyAuthorized,
    )
    .await
    .map_err(command_error_to_engine)
}

async fn persist_management_with_approval_presence(
    ctx: &Context,
    store: &Store,
    operation: &str,
    payload: Value,
    approval_presence: crate::host_certification::ApprovalPresence,
    expected_step_billing: &ExpectedStepBilling,
) -> std::result::Result<VersionedManagementJob, CommandError> {
    let entry = evo_core::management_registry::lookup(operation)
        .ok_or_else(|| Error::Invalid("unknown_management_operation".into()))?;
    if entry.plane != evo_core::management_registry::Plane::Dispatch {
        return Err(Error::Invalid("management_operation_plane_mismatch".into()).into());
    }
    // Phase-2 names are registered and not yet wired (plan2:A0A-10): refused
    // before payload parsing or any write. The views check the role first, so
    // that Agent and Host get `forbidden` (plan2:AM-27); wired views require
    // the synchronous read-only entry rather than async job submission.
    let wired_phase2_async = memory_records_archive::OPERATIONS.contains(&entry.name)
        || memory_cleanup::OPERATIONS.contains(&entry.name);
    if entry.plan2_clause.is_some() && !wired_phase2_async {
        if entry.role == evo_core::management_registry::RoleRequirement::ViewReader {
            ctx.require(&[Role::Admin, Role::Evaluator])?;
            if views::is_view_wired(entry.name) {
                return Err(
                    Error::Invalid("management operation requires dedicated route".into()).into(),
                );
            }
        }
        return Err(Error::Invalid("management_operation_not_wired".into()).into());
    }
    if entry.execution != evo_core::management_registry::ExecutionKind::AsyncJob {
        return Err(Error::Invalid("management operation requires dedicated route".into()).into());
    }
    required_management_role(ctx, operation)?;
    let request = parse_request(operation, payload)?;
    if let ParsedRequest::DevelopmentControlRegister(register) = &request {
        validate_development_control_submit_stateless(ctx, register)?;
    } else {
        validate_request_authority(ctx, &request)?;
    }
    identifier(request.request_key())?;
    let payload_digest = fingerprint(&request)?;
    let job_id = stable_id("management-job", ctx, operation, request.request_key());
    let private_id = stable_id("management-input", ctx, operation, request.request_key());
    let mut session = store.session().await?;
    if let Some(cached) = session
        .cached_management_job(ctx, operation, request.request_key(), &request)
        .await?
    {
        let old = cached.identity();
        if old.id != job_id
            || old.private_input_ref != private_id
            || old.payload_digest != payload_digest
        {
            return Err(
                Error::Conflict("cached management job differs from its request".into()).into(),
            );
        }
        let current = load_job_record_in_session(ctx, &mut session, &job_id).await?;
        let actual = current.identity();
        if actual.operation != operation
            || actual.request_key != request.request_key()
            || actual.payload_digest != payload_digest
            || actual.private_input_ref != private_id
        {
            return Err(
                Error::Conflict("persisted management payload digest changed".into()).into(),
            );
        }
        // Never rewrite an old terminal, its cached v1 response or its input.
        session.commit().await?;
        return Ok(current);
    }
    if matches!(&request, ParsedRequest::OptimizationStep(_)) {
        // New v1 optimization.step submissions without an existing job are
        // refused with 400 invalid_input and zero writes (plan2:D-122, plan2:H2-11).
        return Err(CommandError::refusal("invalid_input"));
    }
    if let ParsedRequest::OptimizationStepV2(step_v2) = &request {
        let job = crate::boxed(|| {
            admit_optimization_step_v2(
                session,
                ctx,
                &job_id,
                &private_id,
                &payload_digest,
                &request,
                step_v2,
                expected_step_billing,
            )
        })
        .await?;
        return Ok(VersionedManagementJob::V2(job));
    }
    if let ParsedRequest::DevelopmentControlRegister(register) = &request {
        validate_development_control_actors_in_session(&mut session, ctx, &register.control)
            .await?;
    }
    let dependencies = private_dependencies(ctx, &mut session, &request).await?;
    ensure_dependencies_live(ctx, &mut session, &dependencies).await?;
    // Only a first submission can consume an existing stage. The ordinary
    // gate above handles its revocations; the typed E16 check also rejects a
    // missing or redacted upstream run. Payload/state conflicts stay in the
    // kernel; a cached terminal job already returned above (§6.1.2, V102.b).
    if let ParsedRequest::SeedResetStage(reset) = &request {
        let id = reset.stage_id(ctx)?;
        if dependencies
            .iter()
            .any(|(kind, source)| kind == "artifact" && source == &id)
            && !session.seed_reset_closure_live(ctx, &id).await?
        {
            return Err(
                Error::Conflict("seed reset stage source closure is unavailable".into()).into(),
            );
        }
    }
    // §6.7.5 Q-46: invalid probe_compose.enable must fail closed BEFORE
    // creating any job record or consuming ManagementJobRecord capacity (zero
    // writes). Core checks only the store-registered projection_consumed runner
    // control and never reads derived index or ledger files.
    if let ParsedRequest::DevelopmentProbeComposeEnable(enable) = &request {
        crate::development::projection::verify_registered_projection_runner_control(
            &mut session,
            ctx,
            &enable.runner_contract_digest,
        )
        .await?;
    }
    // plan2:D-57, plan2:AM-41, plan2:H2-10, plan2:D-121: host_surface.register
    // evaluates uncertified / 12-condition certification admission AFTER
    // same-key replay and BEFORE reserving capacity or creating any job row
    // (zero writes on refusal).
    if let ParsedRequest::HostSurfaceRegister(register) = &request {
        crate::release_store::ReleaseStore::validate_host_surface_register_in_session(
            ctx,
            &mut session,
            &register.source,
            &register.registration,
            register.certification.as_ref(),
            approval_presence,
        )
        .await?;
    }
    if let ParsedRequest::MemoryRecordsArchive(archive) = &request {
        memory_records_archive::precheck_submit(ctx, &mut session, archive).await?;
    }
    if let ParsedRequest::MemoryCleanupRun(cleanup) = &request {
        memory_cleanup::precheck_submit(ctx, &mut session, cleanup).await?;
    }
    session
        .admit_capacity(&[(evo_core::capacity::CapacityItem::ManagementJobRecord, 1)])
        .await?;
    let private = PrivateManagementInput {
        id: private_id.clone(),
        schema_version: INPUT_SCHEMA.into(),
        operation: operation.into(),
        payload_digest: payload_digest.clone(),
        payload: serde_json::to_value(&request).map_err(|_| Error::Internal)?,
    };
    let development_control_id = match &request {
        ParsedRequest::OptimizationStep(step) => Some(step.development_control_id.clone()),
        _ => None,
    };
    // The route of a step is the one bound when the step is accepted.
    let route = match &request {
        ParsedRequest::OptimizationStep(_) => {
            crate::boxed(|| session.current_routing_binding(ctx)).await?
        }
        _ => None,
    };
    let (routing_policy_digest, routing_model_digest) = match route {
        Some(binding) => {
            let models = binding
                .services
                .into_iter()
                .map(|(id, service)| (id, service.model_digest))
                .collect();
            let models = evo_core::routing::model_digest(&binding.policy, &models)?;
            (Some(binding.policy_digest), Some(models))
        }
        None => (None, None),
    };
    let job = ManagementJobV2 {
        id: job_id.clone(),
        schema_version: JOB_SCHEMA.into(),
        operation: operation.into(),
        request_key: request.request_key().into(),
        payload_digest,
        owner_actor: ctx.actor().into(),
        owner_role: ctx.role(),
        state: ManagementJobState::Queued,
        step: "accepted".into(),
        private_input_ref: private_id.clone(),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: None,
        lease_until: 0,
        generation: 0,
        diagnostics: Vec::new(),
        created_at: now()?,
        finished_at: None,
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest,
        routing_model_digest,
        development_control_id,
    };
    session
        .put(ctx, "artifact", &private_id, ctx.actor(), &private)
        .await?;
    for (kind, id) in &dependencies {
        session
            .put_edge(ctx, "artifact", &private_id, kind, id)
            .await?;
    }
    session.put(ctx, "job", &job_id, ctx.actor(), &job).await?;
    session
        .put_edge(ctx, "job", &job_id, "artifact", &private_id)
        .await?;
    session
        .cache(
            ctx,
            operation,
            request.request_key(),
            &request,
            &job_id,
            &job,
        )
        .await?;
    session.audit(ctx, "management.accept", &job_id).await?;
    session.commit().await?;
    Ok(VersionedManagementJob::V2(job))
}

fn map_edit_template_scope_error(error: &Error) -> CommandError {
    let field = match error {
        Error::Invalid(msg) if msg == "unsupported_skill_edit_schema" => {
            "edit_template.schema_version".to_owned()
        }
        Error::Conflict(msg) if msg == "compiler_version_mismatch" => {
            "edit_template.compiler_version".to_owned()
        }
        Error::Invalid(msg) => {
            if let Some(name) = msg.strip_prefix("invalid_batch_scope:") {
                format!("edit_template.{name}")
            } else if msg.starts_with("batch input digest") {
                "edit_template.input_digest".to_owned()
            } else if msg.starts_with("batch approved parent digest") {
                "edit_template.approved_parent_digest".to_owned()
            } else if msg.starts_with("batch safe baseline digest") {
                "edit_template.safe_baseline_digest".to_owned()
            } else {
                "edit_template.schema_version".to_owned()
            }
        }
        Error::Conflict(msg) => {
            if let Some(name) = msg.strip_prefix("edit_scope_mismatch:") {
                format!("edit_template.{name}")
            } else {
                "edit_template.input_digest".to_owned()
            }
        }
        _ => "edit_template.schema_version".to_owned(),
    };
    CommandError::detailed(
        "step_inputs_mismatch",
        [("field", serde_json::json!(field))],
    )
}

/// Isolated validation of the base development control at `optimization.step`
/// v2 admission: absence, redaction, current-build code parity, non-nested
/// base check, Admin actor separation, empty `source_ids`, persisted root
/// budget & billing-scope parity, and active stage plan binding parity
/// (plan2:D-97, plan2:D-123).
async fn validate_base_control_for_step_v2(
    session: &mut Session,
    ctx: &Context,
    base_control_id: &str,
    expected_billing: &ExpectedStepBilling,
) -> std::result::Result<crate::step_control::ResolvedDevelopmentControl, CommandError> {
    if let Err(err) =
        crate::step_control::check_control_current_build_in_session(session, ctx, base_control_id)
            .await
    {
        return match err {
            Error::NotFound => Err(CommandError::detailed(
                "step_inputs_mismatch",
                [
                    ("field", serde_json::json!("control_sources")),
                    ("reason", serde_json::json!("not_found")),
                ],
            )),
            Error::Conflict(code) if code == SOURCE_REVOKED_CODE => {
                Err(CommandError::refusal(SOURCE_REVOKED_CODE))
            }
            Error::Conflict(code)
                if code == crate::compiler_derivation::DEVELOPMENT_CONTROL_CODE_CHANGED_CODE =>
            {
                Err(CommandError::refusal(
                    crate::compiler_derivation::DEVELOPMENT_CONTROL_CODE_CHANGED_CODE,
                ))
            }
            other => Err(other.into()),
        };
    }
    let base_resolved = crate::step_control::resolve_development_control_in_session(
        session,
        ctx,
        base_control_id,
        crate::step_control::ControlReadMode::AccountingReadOnly,
    )
    .await?;
    if base_resolved.step_control.is_some() {
        return Err(
            Error::Conflict("step control base cannot be another step control".into()).into(),
        );
    }
    if let Some((executor_actor, grader_actor, billing_scope, root_budget_id, base_sources)) =
        base_resolved.base.billing_and_actors()
    {
        if executor_actor == ctx.actor() || grader_actor == ctx.actor() {
            return Err(Error::Forbidden.into());
        }
        if !base_sources.is_empty() {
            return Err(CommandError::detailed(
                "step_inputs_mismatch",
                [("field", serde_json::json!("control_sources"))],
            ));
        }
        match expected_billing {
            ExpectedStepBilling::FixedScope(expected_scope) if billing_scope != expected_scope => {
                return Err(CommandError::detailed(
                    "step_inputs_mismatch",
                    [("field", serde_json::json!("control_billing_scope"))],
                ));
            }
            ExpectedStepBilling::FixedBinding {
                billing_scope: expected_scope,
                root_budget_id: expected_root,
            } if billing_scope != expected_scope || root_budget_id != expected_root => {
                return Err(CommandError::detailed(
                    "step_inputs_mismatch",
                    [("field", serde_json::json!("control_billing_scope"))],
                ));
            }
            _ => {}
        }
        let persisted_root = session.root_budget(ctx, billing_scope).await?;
        let root_matches = persisted_root.as_ref().is_some_and(|root| {
            root.billing_scope == billing_scope && root.root_budget_id == root_budget_id
        });
        if !root_matches {
            return Err(CommandError::detailed(
                "step_inputs_mismatch",
                [("field", serde_json::json!("control_billing_scope"))],
            ));
        }
        let active_plan = session.active_root_stage_plan(ctx, billing_scope).await?;
        let base_plan_ref = session
            .root_stage_plan_control_ref(ctx, crate::development::CONTROL_KIND, base_control_id)
            .await?;
        match (&active_plan, &base_plan_ref) {
            (Some(active), Some(rel))
                if rel.billing_scope == billing_scope
                    && rel.binding_seq == active.seq
                    && rel.plan_digest == active.plan_digest
                    && rel.control_digest == base_resolved.base_control_digest => {}
            (None, None) => {}
            _ => {
                return Err(CommandError::detailed(
                    "step_inputs_mismatch",
                    [("field", serde_json::json!("control_stage_plan"))],
                ));
            }
        }
    }
    Ok(base_resolved)
}

#[allow(clippy::too_many_arguments)]
async fn admit_optimization_step_v2(
    mut session: Session,
    ctx: &Context,
    job_id: &str,
    private_id: &str,
    payload_digest: &str,
    request: &ParsedRequest,
    step_v2: &crate::compiler_derivation::OptimizationStepManagementRequestV2,
    expected_step_billing: &ExpectedStepBilling,
) -> std::result::Result<ManagementJobV2, CommandError> {
    // 1. Server-side parent selection & CompilerInputRequest derivation
    //    (before the general revocation gate; zero writes on refusal).
    let derived = crate::boxed(|| {
        crate::compiler_derivation::derive_compiler_for_step_in_session(
            &mut session,
            ctx,
            &step_v2.profile_id,
            step_v2.parent.as_ref(),
            crate::compiler_derivation::ParentSelectionMode::OptimizationStep,
        )
    })
    .await?;

    // 2. General revocation gate on all known admission dependencies -> 409 source_revoked.
    let base_control_sid = crate::development::storage_id(
        crate::development::CONTROL_KIND,
        &step_v2.development_control_id,
    )?;
    let initial_deps = vec![
        ("artifact".to_owned(), step_v2.source_selection_ref.clone()),
        ("artifact".to_owned(), step_v2.edit_template_ref.clone()),
        ("artifact".to_owned(), step_v2.improver_patch_ref.clone()),
        ("artifact".to_owned(), base_control_sid.clone()),
        ("artifact".to_owned(), derived.profile_selection_id.clone()),
        ("artifact".to_owned(), derived.parent_record_id.clone()),
    ];
    if crate::revocation_gate::judge_upstream(ctx, &mut session, &initial_deps)
        .await?
        .is_some()
        || !session.revocation_sources_live(ctx, &initial_deps).await?
    {
        return Err(CommandError::refusal(SOURCE_REVOKED_CODE));
    }

    // 3. Load and verify source_selection_ref, run liveness, and per-step run/batch limits.
    let grant_row = session
        .object_row(ctx, "artifact", &step_v2.source_selection_ref)
        .await?
        .ok_or(Error::NotFound)?;
    let grant_val = evo_storage::lifecycle::parse_strict_json(&grant_row.body)
        .map_err(|_| Error::Conflict("source selection record is corrupt".into()))?;
    if is_redacted(&grant_val) {
        return Err(CommandError::refusal(SOURCE_REVOKED_CODE));
    }
    let selection: evo_core::evidence::SourceSelection =
        serde_json::from_value(grant_val).map_err(|_| CommandError::refusal("invalid_input"))?;
    if format!("optgrant-{}", fingerprint(&selection)?) != step_v2.source_selection_ref {
        return Err(Error::Conflict("source selection digest mismatch".into()).into());
    }
    if selection.run_ids.is_empty()
        || selection.run_ids.len() > crate::step_control::MAX_STEP_SOURCES
    {
        return Err(CommandError::detailed(
            "invalid_input",
            [
                (
                    "limit_name",
                    serde_json::json!(crate::step_control::StepLimit::StepSources.as_str()),
                ),
                (
                    "limit",
                    serde_json::json!(crate::step_control::MAX_STEP_SOURCES as u64),
                ),
                ("actual", serde_json::json!(selection.run_ids.len() as u64)),
            ],
        ));
    }
    selection
        .validate()
        .map_err(|_| CommandError::refusal("invalid_input"))?;
    if selection.purpose != evo_core::evidence::Purpose::Development
        || !selection.allow_model_excerpts
    {
        return Err(CommandError::refusal("invalid_input"));
    }
    if let Err(err) = crate::step_control::require_step_sources_live_in_session(
        &mut session,
        ctx,
        &selection.run_ids,
    )
    .await
    {
        return match err {
            Error::Conflict(code) if code == SOURCE_REVOKED_CODE => {
                Err(CommandError::refusal(SOURCE_REVOKED_CODE))
            }
            other => Err(other.into()),
        };
    }
    let mut trace_slots = Vec::with_capacity(selection.run_ids.len());
    for run_id in &selection.run_ids {
        let authority = match crate::evidence::load_stored_source(&mut session, ctx, run_id).await {
            Ok(authority) => authority,
            Err(Error::NotFound) => return Err(Error::NotFound.into()),
            Err(Error::Invalid(_) | Error::Forbidden) => {
                return Err(CommandError::refusal("invalid_input"));
            }
            Err(other) => return Err(other.into()),
        };
        trace_slots.push((
            authority.trace.outcome,
            authority.trace.diagnosis.as_ref().map(|d| d.kind),
        ));
    }
    if let Err(exceeded) = crate::step_control::judge_step_sources(&trace_slots) {
        return Err(CommandError::detailed(
            "invalid_input",
            [
                (
                    "limit_name",
                    serde_json::json!(exceeded.limit_name.as_str()),
                ),
                ("limit", serde_json::json!(exceeded.limit)),
                ("actual", serde_json::json!(exceeded.actual)),
            ],
        ));
    }

    // 4. Validate base development control (existence, current build, actors,
    //    empty source_ids, billing_scope/root_budget parity, active stage plan parity).
    let base_resolved = crate::boxed(|| {
        validate_base_control_for_step_v2(
            &mut session,
            ctx,
            &step_v2.development_control_id,
            expected_step_billing,
        )
    })
    .await?;

    // 5. Load and validate edit_template_ref (using validate_batch_scope) and
    //    improver_patch_ref.
    let template_row = session
        .object_row(ctx, "artifact", &step_v2.edit_template_ref)
        .await?
        .ok_or(Error::NotFound)?;
    let template_val = evo_storage::lifecycle::parse_strict_json(&template_row.body)
        .map_err(|_| Error::Conflict("edit template record is corrupt".into()))?;
    if is_redacted(&template_val) {
        return Err(CommandError::refusal(SOURCE_REVOKED_CODE));
    }
    let template: evo_core::skill_edit::SkillEditBatch = serde_json::from_value(template_val)
        .map_err(|_| {
            CommandError::detailed(
                "step_inputs_mismatch",
                [("field", serde_json::json!("edit_template.schema_version"))],
            )
        })?;
    if format!("edtpl-{}", fingerprint(&template)?) != step_v2.edit_template_ref {
        return Err(Error::Conflict("edit template digest mismatch".into()).into());
    }
    if identifier(&template.skill_id).is_err() {
        return Err(CommandError::detailed(
            "step_inputs_mismatch",
            [("field", serde_json::json!("edit_template.skill_id"))],
        ));
    }
    if identifier(&template.skill_version).is_err() {
        return Err(CommandError::detailed(
            "step_inputs_mismatch",
            [("field", serde_json::json!("edit_template.skill_version"))],
        ));
    }
    let trusted_ctx = evo_core::skill_edit::TrustedEditContext::new(
        ctx.namespace(),
        &step_v2.profile_id,
        &template.skill_id,
        &template.skill_version,
        &derived.compiler.profile.parent_digest,
        &derived.compiler.profile.baseline_digest,
        &derived.compiler.search_parent,
        [],
    )
    .map_err(|err| map_edit_template_scope_error(&err))?;
    if let Err(err) = evo_core::skill_edit::validate_batch_scope(
        &derived.compiler.search_parent,
        &trusted_ctx,
        &template,
    ) {
        return Err(map_edit_template_scope_error(&err));
    }

    let patch_row = session
        .object_row(ctx, "artifact", &step_v2.improver_patch_ref)
        .await?
        .ok_or(Error::NotFound)?;
    let patch_val = evo_storage::lifecycle::parse_strict_json(&patch_row.body)
        .map_err(|_| Error::Conflict("improver patch record is corrupt".into()))?;
    if is_redacted(&patch_val) {
        return Err(CommandError::refusal(SOURCE_REVOKED_CODE));
    }
    let patch: evo_core::contract::ImproverPatch =
        serde_json::from_value(patch_val).map_err(|_| {
            CommandError::detailed(
                "step_inputs_mismatch",
                [("field", serde_json::json!("improver_patch"))],
            )
        })?;
    if format!("imppatch-{}", fingerprint(&patch)?) != step_v2.improver_patch_ref {
        return Err(Error::Conflict("improver patch digest mismatch".into()).into());
    }

    // 5.5. Check stored `run -> service_run -> snapshot -> release/candidate`
    //      edges on ALL runs entering this step (`selection.run_ids ∪ binding_closure_runs`)
    //      before lineage bounds and before any writes or reservations (plan2:D-123).
    let mut in_use_check_runs = selection.run_ids.clone();
    in_use_check_runs.extend(derived.binding_closure_runs.iter().cloned());
    let in_use_sources = match crate::boxed(|| {
        crate::step_control::check_step_in_use_content_in_session(
            &mut session,
            ctx,
            &in_use_check_runs,
        )
    })
    .await
    {
        Ok(sources) => sources,
        Err(Error::Conflict(code)) if code == crate::step_control::TRACE_CONTENT_IN_USE_CODE => {
            return Err(CommandError::refusal(
                crate::step_control::TRACE_CONTENT_IN_USE_CODE,
            ));
        }
        Err(other) => return Err(other.into()),
    };

    // 6. Construct DevelopmentStepControlV1 from the 4-part union and enforce
    //    lineage depth (<= 16) and source count (<= 256) limits before writing.
    let parts = crate::step_control::StepSourceParts {
        run_ids: selection.run_ids.clone(),
        closure_sources: derived.binding_closure_runs.clone(),
        in_use_sources,
        parent_sources: derived.parent_source_set_l.clone(),
    };
    let step_control = crate::step_control::DevelopmentStepControlV1::build(
        ctx.namespace(),
        &step_v2.development_control_id,
        &base_resolved.base_control_digest,
        crate::step_control::StepControlOwner {
            kind: crate::step_control::StepOwnerKind::Job,
            id: job_id.to_owned(),
        },
        &parts,
    )?;
    if let Err(exceeded) =
        crate::step_control::judge_lineage(derived.parent_generation, step_control.source_ids.len())
    {
        return Err(CommandError::detailed(
            "lineage_limit_exceeded",
            [
                (
                    "limit_name",
                    serde_json::json!(exceeded.limit_name.as_str()),
                ),
                ("limit", serde_json::json!(exceeded.limit)),
                ("actual", serde_json::json!(exceeded.actual)),
            ],
        ));
    }
    if let Err(exceeded) = step_control.judge_admission() {
        return Err(CommandError::detailed(
            "lineage_limit_exceeded",
            [
                (
                    "limit_name",
                    serde_json::json!(exceeded.limit_name.as_str()),
                ),
                ("limit", serde_json::json!(exceeded.limit)),
                ("actual", serde_json::json!(exceeded.actual)),
            ],
        ));
    }
    if let Err(err) = crate::step_control::require_step_sources_live_in_session(
        &mut session,
        ctx,
        &step_control.source_ids,
    )
    .await
    {
        return match err {
            Error::Conflict(code) if code == SOURCE_REVOKED_CODE => {
                Err(CommandError::refusal(SOURCE_REVOKED_CODE))
            }
            other => Err(other.into()),
        };
    }

    // 7. Admit capacity and atomically persist step control, private input v2,
    //    exact 7 artifact dependency edges, job record (recording base control
    //    id per plan2:D-123), idempotency cache, and audit row.
    session
        .admit_capacity(&[(evo_core::capacity::CapacityItem::ManagementJobRecord, 1)])
        .await?;
    crate::boxed(|| {
        crate::step_control::register_step_control_in_session(&mut session, ctx, &step_control)
    })
    .await?;

    let private = PrivateManagementInputV2 {
        id: private_id.to_owned(),
        schema_version: INPUT_SCHEMA_V2.into(),
        operation: "optimization.step".into(),
        payload_digest: payload_digest.to_owned(),
        payload: serde_json::to_value(request).map_err(|_| Error::Internal)?,
        step_control_id: Some(step_control.id.clone()),
        derived: serde_json::to_value(&crate::compiler_derivation::OptimizationStepDerivedV2 {
            parent: derived.parent.clone(),
            compiler: derived.compiler.clone(),
        })
        .map_err(|_| Error::Internal)?,
    };
    let step_control_sid =
        crate::development::storage_id(crate::development::CONTROL_KIND, &step_control.id)?;
    let mut dependencies = vec![
        ("artifact".to_owned(), step_v2.source_selection_ref.clone()),
        ("artifact".to_owned(), step_v2.edit_template_ref.clone()),
        ("artifact".to_owned(), step_v2.improver_patch_ref.clone()),
        ("artifact".to_owned(), base_control_sid),
        ("artifact".to_owned(), step_control_sid),
        ("artifact".to_owned(), derived.profile_selection_id.clone()),
        ("artifact".to_owned(), derived.parent_record_id.clone()),
    ];
    dependencies.sort();
    dependencies.dedup();

    let route = crate::boxed(|| session.current_routing_binding(ctx)).await?;
    let (routing_policy_digest, routing_model_digest) = match route {
        Some(binding) => {
            let models = binding
                .services
                .into_iter()
                .map(|(id, service)| (id, service.model_digest))
                .collect();
            let models = evo_core::routing::model_digest(&binding.policy, &models)?;
            (Some(binding.policy_digest), Some(models))
        }
        None => (None, None),
    };
    let job = ManagementJobV2 {
        id: job_id.to_owned(),
        schema_version: JOB_SCHEMA.into(),
        operation: "optimization.step".into(),
        request_key: step_v2.request_key.clone(),
        payload_digest: payload_digest.to_owned(),
        owner_actor: ctx.actor().into(),
        owner_role: ctx.role(),
        state: ManagementJobState::Queued,
        step: "accepted".into(),
        private_input_ref: private_id.to_owned(),
        result: None,
        error_code: None,
        cancel_requested: false,
        lease_token: None,
        lease_until: 0,
        generation: 0,
        diagnostics: Vec::new(),
        created_at: now()?,
        finished_at: None,
        cancel_arrival: None,
        pending_terminal_state: None,
        optimization: None,
        backup: None,
        routing_policy_digest,
        routing_model_digest,
        development_control_id: Some(step_v2.development_control_id.clone()),
    };
    session
        .put(ctx, "artifact", private_id, ctx.actor(), &private)
        .await?;
    for (kind, id) in &dependencies {
        session
            .put_edge(ctx, "artifact", private_id, kind, id)
            .await?;
    }
    session.put(ctx, "job", job_id, ctx.actor(), &job).await?;
    session
        .put_edge(ctx, "job", job_id, "artifact", private_id)
        .await?;
    session
        .cache(
            ctx,
            "optimization.step",
            &step_v2.request_key,
            request,
            job_id,
            &job,
        )
        .await?;
    session.audit(ctx, "management.accept", job_id).await?;
    session.commit().await?;
    Ok(job)
}

enum OptPreClaimStatus {
    Ready,
    PreUpgradeV1Blocked,
}

async fn check_optimization_pre_claim_in_session(
    ctx: &Context,
    session: &mut Session,
    loaded: &LoadedPrivateRequest,
    dependencies: &[(String, String)],
) -> Result<OptPreClaimStatus> {
    // Source revocation gate takes precedence over revoke_watermark_changed and
    // pre-upgrade v1 blocking (plan2:D-122, plan2:D-123).
    if crate::revocation_gate::judge_upstream(ctx, session, dependencies)
        .await?
        .is_some()
        || !session.revocation_sources_live(ctx, dependencies).await?
    {
        return Err(Error::Conflict(SOURCE_REVOKED_CODE.into()));
    }
    match (&loaded.request, &loaded.optimization_v2) {
        (ParsedRequest::OptimizationStep(_), None) => Ok(OptPreClaimStatus::PreUpgradeV1Blocked),
        (ParsedRequest::OptimizationStepV2(_), Some(v2)) => {
            crate::step_control::load_required_step_control_in_session(
                session,
                ctx,
                &v2.step_control_id,
                crate::step_control::ControlReadMode::RequireLiveSources,
            )
            .await?;
            let watermark = session
                .watermark(ctx)
                .await?
                .ok_or_else(|| Error::Conflict("missing source revoke watermark".into()))?;
            let live_watermark = u64::try_from(watermark.0).map_err(|_| Error::Internal)?;
            if live_watermark != v2.derived.compiler.revoke_watermark {
                return Err(Error::Conflict(REVOKE_WATERMARK_CHANGED_CODE.into()));
            }
            crate::step_control::check_control_current_build_in_session(
                session,
                ctx,
                &v2.step_control_id,
            )
            .await?;
            Ok(OptPreClaimStatus::Ready)
        }
        _ => Err(Error::Conflict(
            "optimization.step private input is missing required v2 state".into(),
        )),
    }
}

/// What the submit check of a new request calls the thing it refuses (the words of
/// its `Conflict`).
const SUBMIT_SUBJECT: &str = "management request";

/// `Conflict` naming the first thing a new request depends on whose source was
/// revoked: the dependencies themselves, then everything above them. The judgement
/// is shared with the other writers of a new dependency (`revocation_gate`); the
/// request answers in its own words. It reads in the session that goes on to write,
/// before anything is written, so a refusal leaves no private input, job, edge,
/// idempotency row or audit record behind.
async fn ensure_dependencies_live(
    ctx: &Context,
    session: &mut Session,
    dependencies: &[(String, String)],
) -> Result<()> {
    revocation_gate::ensure_dependencies_live(ctx, session, dependencies, SUBMIT_SUBJECT).await
}

async fn load_job_record_in_session(
    ctx: &Context,
    session: &mut Session,
    job_id: &str,
) -> Result<VersionedManagementJob> {
    identifier(job_id)?;
    let row = session
        .object_row(ctx, "job", job_id)
        .await?
        .ok_or(Error::NotFound)?;
    let record = evo_storage::decode_management_job(&row.body)?;
    let job = record.identity();
    if row.owner != ctx.actor() {
        return Err(Error::NotFound);
    }
    match &record {
        VersionedManagementJob::V1(original) => ensure_owner(ctx, original)?,
        VersionedManagementJob::V2(current) => {
            if current.owner_actor != ctx.actor() || current.owner_role != ctx.role() {
                return Err(Error::NotFound);
            }
        }
    }
    if job.id != job_id
        || job.id != stable_id("management-job", ctx, job.operation, job.request_key)
        || job.private_input_ref
            != stable_id("management-input", ctx, job.operation, job.request_key)
    {
        return Err(Error::Conflict(
            "management job physical binding differs".into(),
        ));
    }
    Ok(record)
}

/// The job a status projection is built from, read in the session that reads the
/// rest of the projection. The worker may have moved the job since `status` read it
/// (a claim, a lease renewal, a checkpoint, the finish). That is not a refusal: the
/// caller answers from this record alone and drops the earlier one, so what
/// `status` checked on the earlier one is checked again on this one: identity, owner
/// and private-input redaction here, a replay report and result kind by the caller.
async fn load_job_for_projection(
    ctx: &Context,
    session: &mut Session,
    job_id: &str,
) -> Result<VersionedManagementJob> {
    let current = load_job_record_in_session(ctx, session, job_id).await?;
    let identity = current.identity();
    if identity.state == ManagementJobState::Succeeded
        && let Some(body) =
            private_input_body_in_session(ctx, session, identity.private_input_ref).await?
        && is_redacted(&body)
    {
        return Err(redacted_input_error(identity.private_input_ref));
    }
    Ok(current)
}

async fn load_job_record(
    ctx: &Context,
    store: &Store,
    job_id: &str,
) -> Result<VersionedManagementJob> {
    let mut session = store.session().await?;
    let record = load_job_record_in_session(ctx, &mut session, job_id).await?;
    session.commit().await?;
    Ok(record)
}

fn replace_read_result(record: &mut VersionedManagementJob, result: ManagementResult) {
    match record {
        VersionedManagementJob::V1(job) => job.result = Some(result),
        VersionedManagementJob::V2(job) => job.result = Some(ManagementResultV2::Original(result)),
    }
}

#[derive(Debug, Clone)]
struct JobOutcome {
    state: ManagementJobState,
    step: String,
    result: Option<ManagementResultV2>,
    error_code: Option<String>,
}

impl JobOutcome {
    fn has_committed_side_effect(&self) -> bool {
        // Both replays of an already committed business fact write nothing new.
        if self.step == "experiment_already_registered"
            || self.step == "call_already_reconciled"
            || self.step == "development_control_already_registered"
        {
            return false;
        }
        match self.result.as_ref() {
            Some(ManagementResultV2::Partial(ManagementPartialResultV2::ControlRegistered {
                ..
            })) => true,
            Some(ManagementResultV2::Original(
                ManagementResult::ExperimentRegistered { .. }
                | ManagementResult::EvaluationTicketBlocked { .. }
                | ManagementResult::ReplayStored { .. }
                | ManagementResult::ProbeScheduled { .. }
                | ManagementResult::ExplorationStarted { .. },
            )) => true,
            // This is an audit result; the operation's joined reader proves
            // actual compiled or dispatched effects independently.
            Some(ManagementResultV2::Optimization(_)) => false,
            Some(ManagementResultV2::Trace(_)) => true,
            Some(ManagementResultV2::Backup(_)) => true,
            // A listing writes only its own job/audit row; the other three
            // budget results are real authorization/accounting commits.
            Some(ManagementResultV2::Budget(ManagementBudgetResultV2::OpenCallsListed {
                ..
            })) => false,
            Some(ManagementResultV2::Budget(_)) => true,
            // Import registration commits real selection/source rows; import
            // execution commits the derived result and its edges.
            Some(ManagementResultV2::Import(_)) => true,
            // Staged/aborted/handed-off assets and prepared/completed/aborted
            // local exports all commit real business rows.
            Some(ManagementResultV2::AssetExport(_)) => true,
            // A recorded drift commits the drift fact, the scope invalidation
            // and its edges with the terminal job state.
            Some(ManagementResultV2::Monitoring(_)) => true,
            // A seed install commits the Prepared/Installed record, the three
            // registered blobs, the edges and the audit record (or replays an
            // already committed immutable image).
            Some(ManagementResultV2::Seed(_)) => true,
            // A revocation commits the watermark, tombstone and cleanup rows
            // (or replays them); a cleanup page commits its frontier progress.
            Some(ManagementResultV2::Revocation(_)) => true,
            // Probe-compose enable/disable facts commit the persisted
            // terminal management job state and audit record in one transaction.
            Some(ManagementResultV2::ProbeCompose(_)) => true,
            // Memory record archival and cleanup commit paged memory updates
            // and their terminal management job state and audit record.
            Some(ManagementResultV2::Memory(_)) => true,
            // Service registration/retirement commits a registration row and audit.
            Some(ManagementResultV2::ServiceRegistration(_)) => true,
            Some(ManagementResultV2::DevelopmentControl(_)) => true,
            // Host surface registration commits the surface record, optional
            // certification record, audit rows, and terminal job state together.
            Some(ManagementResultV2::HostSurface(_)) => true,
            Some(ManagementResultV2::Original(
                ManagementResult::EvaluationStatus { .. }
                | ManagementResult::EvaluationStatusReadV2 { .. },
            ))
            | None => false,
        }
    }
}

/// What a claim of a job leaves its supervisor to do.
enum Claimed {
    Nothing,
    Run(Box<ManagementJobV2>),
    Close(Box<ManagementJobV2>),
}

/// plan2:D-122: an optimization step whose dispatch group already holds ledger
/// rows is not ended by the write at hand; it drains into the ledger closing.
/// Read in the transaction that would write the end.
async fn job_group_holds_rows(
    ctx: &Context,
    session: &mut Session,
    job: &ManagementJobV2,
) -> Result<bool> {
    if job.operation != "optimization.step" {
        return Ok(false);
    }
    let producer = fingerprint(&(ctx.namespace(), ctx.actor(), &job.id))?;
    let episode = crate::optimization::management_episode_id(&producer);
    Ok(!optimization_group_rows(ctx, session, &episode)
        .await?
        .is_empty())
}

const DIAGNOSTIC_LIMIT: usize = 32;

/// The codes a job can end with, besides those of a step's terminal class, and
/// the two a ledger closing raises.
fn protected_diagnostic_code(code: &str) -> bool {
    matches!(
        code,
        "invalid_input"
            | "forbidden"
            | "not_found"
            | "conflict"
            | "budget_unavailable"
            | "cancelled"
            | "clock_regressed"
            | "occurrence_time_column_invalid"
            | "internal_error"
            | "blocked_partial_commit"
            | "management_worker_exited"
            | "optimization_backend_unconfigured"
            | "development_runner_identity_only"
            | ZERO_SKILL_MISSING_CODE
            | "routing_service_code_changed"
            | SOURCE_REVOKED_CODE
            | RECORD_TOO_LARGE_CODE
            | LEDGER_MISSING_CODE
    ) || crate::optimization::STEP_TERMINAL_CODES.contains(&code)
}

/// The only way a diagnostic is added to a job. A full record drops its oldest
/// entry that is not the latest one of a protected code.
fn push_diagnostic(job: &mut ManagementJobV2, code: &str, at: i64) {
    push_ledger_diagnostic(job, code, at, None);
}

fn push_ledger_diagnostic(
    job: &mut ManagementJobV2,
    code: &str,
    at: i64,
    ledger: Option<ManagementDiagnosticLedger>,
) {
    if job.diagnostics.len() >= DIAGNOSTIC_LIMIT {
        let entries = &job.diagnostics;
        let oldest = (0..entries.len())
            .find(|&index| {
                let held = &entries[index].code;
                !protected_diagnostic_code(held)
                    || held == code
                    || entries[index + 1..].iter().any(|later| later.code == *held)
            })
            .unwrap_or(0);
        job.diagnostics.remove(oldest);
    }
    job.diagnostics.push(ManagementDiagnostic {
        code: code.into(),
        observed_generation: job.generation,
        recorded_at: at,
        ledger,
    });
}

/// Keeps the code a job was to end with when its ledger ends it instead, once.
/// A cancellation that follows another recorded reason is not the original one.
fn keep_end_reason(job: &mut ManagementJobV2, code: &str, at: i64) {
    let kept = job.diagnostics.iter().any(|one| {
        one.code == code
            || (code == "cancelled"
                && one.code != RECORD_TOO_LARGE_CODE
                && one.code != LEDGER_MISSING_CODE)
    });
    if !kept {
        push_diagnostic(job, code, at);
    }
}

/// The code a job would have ended with had its ledger balanced.
struct EndReason {
    code: String,
    /// Concluded from the cancel flag or from the worker being gone, and not
    /// taken from an outcome: it gives way to anything already recorded.
    inferred: bool,
}

/// The first of these that concludes: the recorded code, the outcome of the
/// committed terminal facts, the observed exit's own outcome, and for a restart
/// the lost worker itself. A success has none.
fn original_end_code(
    job: &ManagementJobV2,
    committed: &ConsumerProgress,
    observed: &ObservedWorkerExit,
) -> Result<Option<EndReason>> {
    let reason = |code: String| EndReason {
        inferred: job.cancel_requested && code == "cancelled",
        code,
    };
    let of = |outcome: &JobOutcome| -> Result<Option<EndReason>> {
        let mut ended = job.clone();
        apply_completed_outcome(&mut ended, outcome)?;
        Ok(ended.error_code.map(reason))
    };
    if let Some(code) = &job.error_code {
        return Ok(Some(reason(code.clone())));
    }
    if let ConsumerProgress::Committed(outcome) = committed {
        return of(outcome);
    }
    let cancelled = job.cancel_requested.then(|| reason("cancelled".into()));
    Ok(match observed {
        ObservedWorkerExit::Completed(outcome)
        | ObservedWorkerExit::BeforeConsumerFailed(outcome)
        | ObservedWorkerExit::BeforeCommitFailed(outcome) => of(outcome)?,
        ObservedWorkerExit::Failed(code) => cancelled.or_else(|| Some(reason(code.clone()))),
        ObservedWorkerExit::NeverStarted => cancelled,
        ObservedWorkerExit::Restarted => cancelled.or_else(|| {
            Some(EndReason {
                code: "management_worker_exited".into(),
                inferred: true,
            })
        }),
    })
}

/// An inferred reason is kept only when the two ledger codes are all a job
/// has recorded so far.
fn keep_original_end(job: &mut ManagementJobV2, reason: &EndReason, at: i64) {
    let recorded = job
        .diagnostics
        .iter()
        .any(|one| one.code != RECORD_TOO_LARGE_CODE && one.code != LEDGER_MISSING_CODE);
    if !(reason.inferred && recorded) {
        keep_end_reason(job, &reason.code, at);
    }
}

async fn drain_for_closing(
    ctx: &Context,
    mut session: Session,
    mut job: ManagementJobV2,
    reason: &str,
    at: i64,
) -> Result<(Context, Claimed)> {
    keep_end_reason(&mut job, reason, at);
    job.state = ManagementJobState::Draining;
    put_management_job(&mut session, ctx, ctx.actor(), &mut job).await?;
    session
        .audit(ctx, "management.job.draining", &job.id)
        .await?;
    session.commit().await?;
    Ok((ctx.clone(), Claimed::Close(Box::new(job))))
}

/// Private carrier minted only after this dispatcher's real successful claim.
/// Its Context comes from authentication, never from the persisted request.
#[derive(Clone)]
pub(crate) struct ManagementOptimizationClaim {
    caller: Context,
    job: ManagementJobV2,
    model_context: evo_core::optimization::ModelRequestContext,
    billing_scope: String,
    root_budget_id: String,
    control: WorkerControl,
    routing_policy_digest: Option<String>,
    routing_model_digest: Option<String>,
}

/// Whether a terminal candidate may be staged on its job's ledger.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CandidateLedger {
    Equal,
    DoNotStage,
}

pub(crate) enum ManagementOptimizationCallSource<'a> {
    Model(&'a crate::model::ReadBoundModelRequest),
    Development(&'a crate::optimization::DevelopmentRunRequest),
}

impl ManagementOptimizationClaim {
    pub(crate) fn job_id(&self) -> &str {
        &self.job.id
    }

    pub(crate) async fn admit_new(&self, session: &mut Session) -> Result<ManagementJobV2> {
        self.caller.require(&[Role::Admin])?;
        let current =
            begin_management_step(&self.caller, session, &self.job, &self.control).await?;
        if current.operation != "optimization.step" {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        }
        let root = session
            .root_budget(&self.caller, &self.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        if root.root_budget_id != self.root_budget_id {
            return Err(Error::Conflict(
                "management_optimization_root_changed".into(),
            ));
        }
        // Original reserve/begin still decides stopped/root monetary refusals.
        // This guard adds job provenance, never a replacement budget decision.
        Ok(current)
    }

    /// plan2:D-122: a candidate is staged only on a ledger holding exactly the
    /// registered calls, judged in the transaction that writes the terminal
    /// candidate fact. An account that cannot be read stages nothing either.
    /// An unequal ledger leaves its audit; the job's closing decides how the
    /// job ends.
    pub(crate) async fn check_candidate_ledger(
        &self,
        session: &mut Session,
    ) -> Result<CandidateLedger> {
        let record = load_job_record_in_session(&self.caller, session, &self.job.id).await?;
        if optimization_accounting_or_unknown(&self.caller, session, &record)
            .await?
            .is_some()
        {
            return Ok(CandidateLedger::Equal);
        }
        session
            .audit(
                &self.caller,
                "management.optimization.candidate_ledger_unequal",
                &self.job.id,
            )
            .await?;
        Ok(CandidateLedger::DoNotStage)
    }

    fn check_stage_scope(&self, fact: &crate::optimization::StageFact) -> Result<()> {
        fact.validate()?;
        if fact.namespace != self.caller.namespace()
            || fact.episode_id != self.model_context.episode_id
            || fact.step != self.model_context.step
            || fact.attempt != self.model_context.attempt
        {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        }
        Ok(())
    }

    pub(crate) async fn require_stage(
        &self,
        session: &mut Session,
        fact: &crate::optimization::StageFact,
    ) -> Result<()> {
        self.check_stage_scope(fact)?;
        let record = load_job_record_in_session(&self.caller, session, &self.job.id).await?;
        let VersionedManagementJob::V2(job) = record else {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        };
        let fact_digest = optimization_stage_record_digest(fact)?;
        let owned = job.optimization.as_ref().is_some_and(|progress| {
            progress.stages.iter().any(|reference| {
                reference.artifact_id == fact.artifact_id
                    && reference.input_digest == fact.input_digest
                    && reference.generation == self.job.generation
                    && reference.record_digest == fact_digest
            })
        });
        if !owned {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        }
        Ok(())
    }

    pub(crate) async fn require_observation_origin(
        &self,
        session: &mut Session,
        fact: &crate::optimization::StageFact,
    ) -> Result<()> {
        self.check_stage_scope(fact)?;
        let record = load_job_record_in_session(&self.caller, session, &self.job.id).await?;
        let VersionedManagementJob::V2(job) = record else {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        };
        let progress = job
            .optimization
            .as_ref()
            .ok_or_else(|| Error::Conflict("management_optimization_origin_unknown".into()))?;
        for reference in &progress.stages {
            if reference.generation != self.job.generation {
                continue;
            }
            let row = session
                .object_row(&self.caller, "artifact", &reference.artifact_id)
                .await?
                .ok_or(Error::NotFound)?;
            if row.owner != progress.journal_actor
                || !optimization_stage_reference_matches(
                    &row.body,
                    reference,
                    self.caller.namespace(),
                    &self.model_context.episode_id,
                )?
            {
                continue;
            }
            let owns = match fact.kind {
                crate::optimization::StageFactKind::DispatchObserved => {
                    reference.kind == "dispatch_prepared"
                        && reference.request_id == fact.request_id
                        && reference.input_digest == fact.input_digest
                }
                crate::optimization::StageFactKind::StepCompleted => {
                    reference.kind == "step_prepared"
                        && reference.request_id == fact.request_id
                        && reference.input_digest == fact.input_digest
                }
                _ => reference.kind == "step_prepared",
            };
            if owns {
                return Ok(());
            }
        }
        Err(Error::Conflict(
            "management_optimization_origin_unknown".into(),
        ))
    }

    async fn initialize_progress(
        &self,
        session: &mut Session,
        job: &mut ManagementJobV2,
        journal_actor: &str,
    ) -> Result<()> {
        let row = session
            .object_row(&self.caller, "artifact", &job.private_input_ref)
            .await?
            .ok_or(Error::NotFound)?;
        if row.owner != self.caller.actor() {
            return Err(Error::NotFound);
        }
        let parsed = decode_private_input_fields(
            evo_storage::lifecycle::parse_strict_json(&row.body)?,
            &job.private_input_ref,
            &job.operation,
            &job.payload_digest,
        )?;
        let effective_control_id = match (&parsed.request, &parsed.optimization_v2) {
            (ParsedRequest::OptimizationStep(request), None) => &request.development_control_id,
            (ParsedRequest::OptimizationStepV2(_), Some(loaded)) => &loaded.step_control_id,
            _ => return Err(Error::Internal),
        };
        let control = crate::development::management_control_in_session(
            session,
            &self.caller,
            effective_control_id,
        )
        .await?;
        if control.proposer_actor != journal_actor
            || control.root_budget_id != self.root_budget_id
            || control.billing_scope != self.billing_scope
        {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        }
        // A routed job carries its route from acceptance on. A fixed runtime
        // names its own only for a job accepted without a binding.
        for (bound, running) in [
            (&mut job.routing_policy_digest, &self.routing_policy_digest),
            (&mut job.routing_model_digest, &self.routing_model_digest),
        ] {
            if bound.is_none() {
                bound.clone_from(running);
            } else if bound != running {
                return Err(Error::Conflict(
                    "management_optimization_origin_unknown".into(),
                ));
            }
        }
        let digest = hash(row.body.as_bytes());
        match &job.optimization {
            Some(progress)
                if progress.private_input_digest != digest
                    || progress.journal_actor != journal_actor =>
            {
                Err(Error::Conflict(
                    "management_optimization_origin_unknown".into(),
                ))
            }
            Some(_) => Ok(()),
            None => {
                job.optimization = Some(ManagementOptimizationProgressV2 {
                    private_input_digest: digest,
                    journal_actor: journal_actor.into(),
                    stages: Vec::new(),
                    calls: Vec::new(),
                });
                Ok(())
            }
        }
    }

    pub(crate) async fn record_prepared_stage(
        &self,
        session: &mut Session,
        fact: &crate::optimization::StageFact,
        journal_actor: &str,
    ) -> Result<()> {
        self.check_stage_scope(fact)?;
        let mut job = self.admit_new(session).await?;
        self.initialize_progress(session, &mut job, journal_actor)
            .await?;
        let progress = job.optimization.as_mut().ok_or(Error::Internal)?;
        if let Some(old) = progress
            .stages
            .iter()
            .find(|old| old.artifact_id == fact.artifact_id)
        {
            if old.input_digest != fact.input_digest
                || old.generation != self.job.generation
                || old.record_digest != optimization_stage_record_digest(fact)?
                || old.kind != optimization_stage_kind(fact.kind)?
                || old.request_id != fact.request_id
            {
                return Err(Error::Conflict(
                    "management_optimization_origin_unknown".into(),
                ));
            }
            return Ok(());
        }
        if session
            .object_row(&self.caller, "artifact", &fact.artifact_id)
            .await?
            .is_some()
        {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        }
        progress.stages.push(ManagementOptimizationStageRef {
            artifact_id: fact.artifact_id.clone(),
            kind: optimization_stage_kind(fact.kind)?,
            request_id: fact.request_id.clone(),
            record_digest: optimization_stage_record_digest(fact)?,
            dispatch_not_performed: optimization_stage_not_dispatched(fact),
            input_digest: fact.input_digest.clone(),
            generation: self.job.generation,
        });
        put_management_job(session, &self.caller, self.caller.actor(), &mut job).await?;
        session
            .put_edge(&self.caller, "job", &job.id, "artifact", &fact.artifact_id)
            .await?;
        session
            .audit(&self.caller, "management.optimization.stage", &job.id)
            .await
    }

    pub(crate) async fn record_observed_stage(
        &self,
        session: &mut Session,
        fact: &crate::optimization::StageFact,
        journal_actor: &str,
    ) -> Result<()> {
        self.require_observation_origin(session, fact).await?;
        let record = load_job_record_in_session(&self.caller, session, &self.job.id).await?;
        if is_terminal(record.identity().state) {
            return Ok(());
        }
        let mut job = record.into_unfinished_v2()?;
        // A late observation is not a new use. It must still belong to the
        // original physical generation and the real journal producer.
        if !same_claim_fields(&job, &self.job) {
            return Err(Error::Conflict("management job lease fence changed".into()));
        }
        let progress = job.optimization.as_mut().ok_or(Error::Internal)?;
        if progress.journal_actor != journal_actor {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        }
        let digest = optimization_stage_record_digest(fact)?;
        if let Some(old) = progress
            .stages
            .iter()
            .find(|old| old.artifact_id == fact.artifact_id)
        {
            if old.record_digest != digest || old.generation != self.job.generation {
                return Err(Error::Conflict(
                    "management_optimization_origin_unknown".into(),
                ));
            }
        } else {
            progress.stages.push(ManagementOptimizationStageRef {
                artifact_id: fact.artifact_id.clone(),
                kind: optimization_stage_kind(fact.kind)?,
                request_id: fact.request_id.clone(),
                record_digest: digest,
                dispatch_not_performed: optimization_stage_not_dispatched(fact),
                input_digest: fact.input_digest.clone(),
                generation: self.job.generation,
            });
        }
        if fact.kind == crate::optimization::StageFactKind::StepCompleted {
            let has_compiled = progress
                .stages
                .iter()
                .any(|reference| reference.kind == "edit_compiled");
            let outcome = optimization_terminal_outcome_with_compiled(fact, has_compiled)?;
            if !committed_result_is_preserved(job.result.as_ref(), outcome.result.as_ref())? {
                return Err(Error::Conflict(
                    "management_optimization_committed_result_changed".into(),
                ));
            }
            job.pending_terminal_state = pending_terminal(outcome.state);
            job.state = ManagementJobState::Draining;
            job.step = outcome.step;
            job.result = outcome.result;
            job.error_code = outcome.error_code;
        }
        put_management_job(session, &self.caller, self.caller.actor(), &mut job).await?;
        session
            .put_edge(&self.caller, "job", &job.id, "artifact", &fact.artifact_id)
            .await?;
        session
            .audit(&self.caller, "management.optimization.observed", &job.id)
            .await
    }

    async fn prepared_stage(
        &self,
        session: &mut Session,
        job: &ManagementJobV2,
        request_id: &str,
        input_digest: &str,
    ) -> Result<String> {
        let progress = job
            .optimization
            .as_ref()
            .ok_or_else(|| Error::Conflict("management_optimization_origin_unknown".into()))?;
        for reference in &progress.stages {
            if reference.generation != self.job.generation || reference.input_digest != input_digest
            {
                continue;
            }
            let fact: crate::optimization::StageFact = session
                .need(&self.caller, "artifact", &reference.artifact_id)
                .await?;
            self.check_stage_scope(&fact)?;
            if fact.artifact_id == reference.artifact_id
                && fact.input_digest == reference.input_digest
                && fact.request_id == request_id
                && fact.kind == crate::optimization::StageFactKind::DispatchPrepared
            {
                return Ok(fact.artifact_id);
            }
        }
        Err(Error::Conflict(
            "management_optimization_origin_unknown".into(),
        ))
    }

    pub(crate) async fn compiled_stages(
        &self,
        session: &mut Session,
    ) -> Result<Vec<crate::optimization::StageFact>> {
        let record = load_job_record_in_session(&self.caller, session, &self.job.id).await?;
        let VersionedManagementJob::V2(job) = record else {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        };
        let progress = job
            .optimization
            .as_ref()
            .ok_or_else(|| Error::Conflict("management_optimization_origin_unknown".into()))?;
        let mut compiled = Vec::new();
        for reference in &progress.stages {
            if reference.generation != self.job.generation {
                continue;
            }
            let fact: crate::optimization::StageFact = session
                .need(&self.caller, "artifact", &reference.artifact_id)
                .await?;
            self.check_stage_scope(&fact)?;
            if fact.artifact_id != reference.artifact_id
                || fact.input_digest != reference.input_digest
            {
                return Err(Error::Conflict(
                    "management_optimization_origin_unknown".into(),
                ));
            }
            if fact.kind == crate::optimization::StageFactKind::EditCompiled {
                compiled.push(fact);
            }
        }
        Ok(compiled)
    }

    pub(crate) async fn step_prepared(
        &self,
        session: &mut Session,
    ) -> Result<crate::optimization::StageFact> {
        let record = load_job_record_in_session(&self.caller, session, &self.job.id).await?;
        let VersionedManagementJob::V2(job) = record else {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        };
        let progress = job
            .optimization
            .as_ref()
            .ok_or_else(|| Error::Conflict("management_optimization_origin_unknown".into()))?;
        for reference in &progress.stages {
            if reference.generation != self.job.generation {
                continue;
            }
            let fact: crate::optimization::StageFact = session
                .need(&self.caller, "artifact", &reference.artifact_id)
                .await?;
            self.check_stage_scope(&fact)?;
            if fact.artifact_id == reference.artifact_id
                && fact.input_digest == reference.input_digest
                && fact.kind == crate::optimization::StageFactKind::StepPrepared
                && fact.request_id == self.model_context.request_id
            {
                return Ok(fact);
            }
        }
        Err(Error::Conflict(
            "management_optimization_origin_unknown".into(),
        ))
    }

    pub(crate) async fn require_call(
        &self,
        session: &mut Session,
        call: &evo_storage::budget::BudgetCallRecord,
        artifact: &evo_storage::budget::BudgetArtifact,
    ) -> Result<()> {
        let record = load_job_record_in_session(&self.caller, session, &self.job.id).await?;
        let VersionedManagementJob::V2(job) = record else {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        };
        let reference = job
            .optimization
            .as_ref()
            .and_then(|progress| {
                progress.calls.iter().find(|reference| {
                    reference.billing_scope == call.billing_scope
                        && reference.call_id == call.call_id
                })
            })
            .ok_or_else(|| Error::Conflict("management_optimization_origin_unknown".into()))?;
        if call.namespace != self.caller.namespace()
            || reference.generation != self.job.generation
            || reference.root_budget_id != self.root_budget_id
            || reference.billing_scope != self.billing_scope
            || reference.actual_input_digest != call.actual_input_digest
            || reference.request_schema != artifact.schema_version
            || reference.request_digest != artifact.digest
            || hash(artifact.body.as_bytes()) != artifact.digest
        {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        }
        let fact: crate::optimization::StageFact = session
            .need(&self.caller, "artifact", &reference.prepared_stage_id)
            .await?;
        self.require_stage(session, &fact).await?;
        Ok(())
    }

    pub(crate) async fn record_call(
        &self,
        session: &mut Session,
        producer_actor: &str,
        source: ManagementOptimizationCallSource<'_>,
        call: &evo_storage::budget::BudgetCallRecord,
        root: &evo_storage::budget::RootBudgetRecord,
        artifact: &evo_storage::budget::BudgetArtifact,
    ) -> Result<()> {
        let (producer, prepared_request_id, prepared_input_digest) = match source {
            ManagementOptimizationCallSource::Model(bound) => {
                if call.call_id != bound.request.request_id
                    || call.actual_input_digest != bound.request.cache_key_digest
                {
                    return Err(Error::Conflict(
                        "management_optimization_origin_unknown".into(),
                    ));
                }
                (
                    ManagementOptimizationCallProducer::Model,
                    bound.request.request_id.as_str(),
                    fingerprint(bound)?,
                )
            }
            ManagementOptimizationCallSource::Development(request) => (
                ManagementOptimizationCallProducer::Development,
                request.request_id.as_str(),
                fingerprint(request)?,
            ),
        };
        let mut job = self.admit_new(session).await?;
        if call.namespace != self.caller.namespace()
            || call.billing_scope != self.billing_scope
            || root.root_budget_id != self.root_budget_id
            || root.billing_scope != self.billing_scope
            || call.dispatch_group_id != self.model_context.episode_id
            || hash(artifact.body.as_bytes()) != artifact.digest
            || call.request_artifact.as_ref() != Some(artifact)
        {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        }
        let prepared_stage_id = self
            .prepared_stage(session, &job, prepared_request_id, &prepared_input_digest)
            .await?;
        if job.optimization.as_ref().is_some_and(|progress| {
            progress
                .calls
                .iter()
                .any(|old| old.billing_scope == call.billing_scope && old.call_id == call.call_id)
        }) {
            self.require_call(session, call, artifact).await?;
            let old = job
                .optimization
                .as_mut()
                .and_then(|progress| {
                    progress.calls.iter_mut().find(|old| {
                        old.billing_scope == call.billing_scope && old.call_id == call.call_id
                    })
                })
                .ok_or(Error::Internal)?;
            if old.lease_token != call.lease_token || old.lease_epoch != call.lease_epoch {
                old.lease_token = call.lease_token.clone();
                old.lease_epoch = call.lease_epoch;
                put_management_job(session, &self.caller, self.caller.actor(), &mut job).await?;
                session
                    .audit(
                        &self.caller,
                        "management.optimization.call_refence",
                        &job.id,
                    )
                    .await?;
            }
            return Ok(());
        }
        let budget_ref_id = optimization_budget_ref_id(
            self.caller.namespace(),
            &call.billing_scope,
            &call.call_id,
        )?;
        let budget_ref = session
            .object_row(&self.caller, "artifact", &budget_ref_id)
            .await?
            .ok_or(Error::NotFound)?;
        if budget_ref.owner != producer_actor {
            return Err(Error::Conflict(
                "management_optimization_origin_unknown".into(),
            ));
        }
        validate_optimization_budget_ref(
            &budget_ref.body,
            &budget_ref_id,
            self.caller.namespace(),
            &call.billing_scope,
            &call.call_id,
        )?;
        let reference = ManagementOptimizationCallRef {
            producer_actor: producer_actor.into(),
            budget_ref_digest: hash(budget_ref.body.as_bytes()),
            producer,
            prepared_stage_id,
            generation: self.job.generation,
            billing_scope: call.billing_scope.clone(),
            root_budget_id: root.root_budget_id.clone(),
            call_id: call.call_id.clone(),
            actual_input_digest: call.actual_input_digest.clone(),
            request_schema: artifact.schema_version.clone(),
            request_digest: artifact.digest.clone(),
            lease_token: call.lease_token.clone(),
            lease_epoch: call.lease_epoch,
        };
        job.optimization
            .as_mut()
            .ok_or(Error::Internal)?
            .calls
            .push(reference);
        put_management_job(session, &self.caller, self.caller.actor(), &mut job).await?;
        session
            .audit(&self.caller, "management.optimization.call", &job.id)
            .await
    }
}

#[derive(Clone)]
struct WorkerControl {
    stop_new_steps: Arc<AtomicBool>,
    stop_error: Arc<Mutex<Option<Error>>>,
    #[cfg(test)]
    backup_pause: Arc<Mutex<Option<backup::TestPause>>>,
    #[cfg(test)]
    dispatch_pause: Arc<Mutex<Option<claim_fixture::DispatchPause>>>,
}

impl WorkerControl {
    fn new() -> Self {
        Self {
            stop_new_steps: Arc::new(AtomicBool::new(false)),
            stop_error: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            backup_pause: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            dispatch_pause: Arc::new(Mutex::new(None)),
        }
    }
    fn stop(&self) {
        self.stop_new_steps.store(true, Ordering::Release);
    }
    fn stop_with_error(&self, error: Error) {
        if let Ok(mut reason) = self.stop_error.lock()
            && reason.is_none()
        {
            *reason = Some(error);
        }
        self.stop();
    }
    fn admit_step(&self) -> Result<()> {
        if self.stop_new_steps.load(Ordering::Acquire) {
            if let Some(error) = self.stop_error.lock().map_err(|_| Error::Internal)?.take() {
                return Err(error);
            }
            return Err(Error::Cancelled);
        }
        Ok(())
    }
}

// This evidence is private to an actually awaited handle or this startup's
// post-lock recovery entry. It cannot be supplied by request JSON or caller bool.
#[derive(Debug, Clone)]
enum ObservedWorkerExit {
    Completed(JobOutcome),
    BeforeConsumerFailed(JobOutcome),
    // An actual read-only refusal or business refusal from an atomic
    // non-dispatching writer, never an operation-name or empty-call guess.
    BeforeCommitFailed(JobOutcome),
    NeverStarted,
    Failed(String),
    Restarted,
}

struct WorkerRuntimeDeps<'a> {
    optimization_runtime: Option<&'a OptimizationSource>,
    smoke_transport: &'a dyn crate::service_registration::SmokeTransport,
    approval_presence_provider: &'a ApprovalPresenceProvider,
    live_delivery_digests: &'a crate::delivery_surface::LiveDeliveryDigestTable,
    before_ticket_issue_hook: Option<&'a BeforeTicketIssueHook>,
}

#[cfg_attr(not(test), allow(dead_code))]
async fn execute_request(
    ctx: &Context,
    store: &Store,
    claimed: &ManagementJobV2,
    loaded: LoadedPrivateRequest,
    control: &WorkerControl,
    optimization_runtime: Option<&OptimizationSource>,
) -> Result<ObservedWorkerExit> {
    let transport = crate::service_registration::BoundedChatSmokeTransport::new();
    let default_provider: ApprovalPresenceProvider =
        Arc::new(|| crate::host_certification::ApprovalPresence::Unenforced);
    let live_delivery_digests = crate::delivery_surface::LiveDeliveryDigestTable::unconfigured();
    execute_request_with_runtime(
        ctx,
        store,
        claimed,
        loaded,
        control,
        WorkerRuntimeDeps {
            optimization_runtime,
            smoke_transport: &transport,
            approval_presence_provider: &default_provider,
            live_delivery_digests: &live_delivery_digests,
            before_ticket_issue_hook: None,
        },
    )
    .await
}

async fn execute_request_with_runtime(
    ctx: &Context,
    store: &Store,
    claimed: &ManagementJobV2,
    loaded: LoadedPrivateRequest,
    control: &WorkerControl,
    deps: WorkerRuntimeDeps<'_>,
) -> Result<ObservedWorkerExit> {
    let WorkerRuntimeDeps {
        optimization_runtime,
        smoke_transport,
        approval_presence_provider,
        live_delivery_digests,
        before_ticket_issue_hook,
    } = deps;
    let mut job = claimed.clone();
    let optimization_v2 = loaded.optimization_v2;
    let result = match loaded.request {
        ParsedRequest::ExperimentRegister(request) => {
            return crate::boxed(|| run_experiment_register(ctx, store, job, *request, control))
                .await;
        }
        ParsedRequest::ExperimentRegisterCurrent(request) => {
            crate::boxed(|| {
                run_experiment_register_current(ctx, store, &mut job, *request, control)
            })
            .await
        }
        ParsedRequest::EvaluationStart(request) => {
            return crate::boxed(|| {
                run_evaluation_start(
                    ctx,
                    store,
                    job,
                    request,
                    control,
                    live_delivery_digests,
                    before_ticket_issue_hook,
                )
            })
            .await;
        }
        ParsedRequest::EvaluationStatus(request) => {
            return crate::boxed(|| run_evaluation_status(ctx, store, job, request, control)).await;
        }
        ParsedRequest::ReplayRun(request) => {
            crate::boxed(|| run_replay(ctx, store, &mut job, *request, control)).await
        }
        ParsedRequest::CurriculumStep(request) => {
            crate::boxed(|| run_curriculum_step(ctx, store, &mut job, request, control)).await
        }
        ParsedRequest::ExplorationStart(request) => {
            return crate::boxed(|| run_exploration_start(ctx, store, job, *request, control))
                .await;
        }
        ParsedRequest::OptimizationStep(_) => {
            job.state = ManagementJobState::Blocked;
            job.step = "optimization_backend_unconfigured".into();
            job.error_code = Some("optimization_backend_unconfigured".into());
            Ok(())
        }
        ParsedRequest::OptimizationStepV2(_) => match optimization_v2 {
            Some(v2) => {
                let runtime_request = v2.to_runtime_request();
                crate::boxed(|| {
                    run_optimization_management(
                        ctx,
                        store,
                        &mut job,
                        runtime_request,
                        control,
                        optimization_runtime,
                    )
                })
                .await
            }
            None => Err(Error::Conflict(
                "required development step control is missing".into(),
            )),
        },
        ParsedRequest::TraceExportPrepare(request) => {
            return crate::boxed(|| run_trace_export_prepare(ctx, store, job, *request, control))
                .await;
        }
        ParsedRequest::TraceExportPublish(request) => {
            return crate::boxed(|| run_trace_export_publish(ctx, store, job, *request, control))
                .await;
        }
        ParsedRequest::BackupCreate(request) => {
            return crate::boxed(|| backup::execute(ctx, store, claimed, request, control)).await;
        }
        ParsedRequest::BudgetRootAuthorize(request) => {
            return crate::boxed(|| {
                run_budget_root_authorize(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::BudgetStagePlanBind(request) => {
            return crate::boxed(|| {
                run_budget_stage_plan_bind(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::BudgetCallsListOpen(request) => {
            return crate::boxed(|| {
                run_budget_calls_list_open(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::BudgetCallReconcile(request) => {
            return crate::boxed(|| {
                run_budget_call_reconcile(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::ImportRegister(request) => {
            return crate::boxed(|| {
                run_import_register(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::ImportExecute(request) => {
            return crate::boxed(|| {
                run_import_execute(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::AssetStage(request) => {
            return crate::boxed(|| {
                run_asset_stage(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::AssetAbort(request) => {
            return crate::boxed(|| {
                run_asset_abort(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::AssetHandoff(request) => {
            return crate::boxed(|| {
                run_asset_handoff(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::ExportPrepare(request) => {
            return crate::boxed(|| {
                run_export_prepare(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::ExportComplete(request) => {
            return crate::boxed(|| {
                run_export_complete(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::ExportAbort(request) => {
            return crate::boxed(|| {
                run_export_abort(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::MonitoringDriftRecord(request) => {
            return crate::boxed(|| {
                run_monitoring_drift_record(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::ConsolidationTrigger(request) => {
            return crate::boxed(|| {
                run_consolidation_trigger(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::SeedInstall(request) => {
            return crate::boxed(|| {
                run_seed_install(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::SeedResetStage(request) => {
            return crate::boxed(|| {
                run_seed_reset_stage(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::SourceRevoke(request) => {
            return crate::boxed(|| {
                run_source_revoke(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::CleanupContinue(request) => {
            return crate::boxed(|| {
                run_cleanup_continue(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::DevelopmentProbeComposeEnable(request) => {
            return crate::boxed(|| {
                run_probe_compose_enable(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::DevelopmentProbeComposeDisable(request) => {
            return crate::boxed(|| {
                run_probe_compose_disable(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::ServiceRegister(request) => {
            return crate::boxed(|| {
                run_service_register(
                    ctx,
                    store,
                    claimed.clone(),
                    *request,
                    control,
                    smoke_transport,
                )
            })
            .await;
        }
        ParsedRequest::DevelopmentControlRegister(request) => {
            return crate::boxed(|| {
                run_development_control_register(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::HostSurfaceRegister(request) => {
            return crate::boxed(|| {
                run_host_surface_register(
                    ctx,
                    store,
                    claimed.clone(),
                    *request,
                    control,
                    approval_presence_provider,
                )
            })
            .await;
        }
        ParsedRequest::MemoryRecordsArchive(request) => {
            return crate::boxed(|| {
                memory_records_archive::execute(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::MemoryCleanupRun(request) => {
            return crate::boxed(|| {
                memory_cleanup::execute(ctx, store, claimed.clone(), *request, control)
            })
            .await;
        }
        ParsedRequest::Blocked(_) => {
            control.admit_step()?;
            job.state = ManagementJobState::Blocked;
            job.step = "blocked_feature".into();
            job.error_code = Some(format!("{}_consumer_unavailable", job.operation));
            Ok(())
        }
    };
    execution_outcome(job, result).map(ObservedWorkerExit::Completed)
}

enum ServeRuntimeResolution {
    Ready(Box<crate::optimization::ManagementOptimizationRuntime>),
    Blocked(&'static str),
}

/// Live actor-availability policy re-checked at runtime construction and before
/// every paid call under `rsia serve` so mid-job host/principal revocations or
/// formal-host insertions take effect before the next paid dispatch
/// (plan2:D-97, plan2:D-98, plan2:H2-09).
#[derive(Debug, Clone)]
pub(crate) struct ServeActorPolicy {
    pub(crate) dev_bootstrap_enabled: bool,
    pub(crate) proposer_actor: String,
    pub(crate) executor_actor: String,
    pub(crate) grader_actor: String,
}

pub(crate) async fn verify_serve_actor_policy_in_session(
    session: &mut Session,
    ctx: &Context,
    policy: &ServeActorPolicy,
) -> Result<bool> {
    let formal_host_count = session.count_formal_host_registrations_instance().await?;
    if formal_host_count == 0 {
        return Ok(policy.dev_bootstrap_enabled
            && policy.proposer_actor == DEV_PROPOSER_ACTOR
            && policy.executor_actor == DEV_EXECUTOR_ACTOR
            && policy.grader_actor == DEV_GRADER_ACTOR);
    }
    if policy.executor_actor != FORMAL_EXECUTOR_ACTOR || policy.grader_actor != FORMAL_GRADER_ACTOR
    {
        return Ok(false);
    }
    let formal_worker_actors = registered_formal_worker_actors_in_session(session, ctx).await?;
    Ok(formal_worker_actors.contains(&policy.proposer_actor))
}

async fn resolve_serve_optimization_runtime(
    ctx: &Context,
    store: &Store,
    policy_digest: &str,
    control_id: &str,
    config: ServeOptimizationConfig,
) -> Result<ServeRuntimeResolution> {
    use crate::development_evaluator::{SelectedEvaluator, select_evaluator};
    use evo_core::routing::{RoutingStage, StageRoute};

    let mut session = store.session().await?;
    let routed = session
        .routing_policy_with_services(ctx, policy_digest)
        .await?
        .ok_or(Error::Internal)?;
    session.commit().await?;

    // Stage table lookup via RoutingPolicy, not an HTTP route.
    let StageRoute::Service {
        service_id: reflection_service_id,
    } = evo_core::routing::RoutingPolicy::route(&routed.policy, RoutingStage::Reflection)
    else {
        return Ok(ServeRuntimeResolution::Blocked(
            "optimization_backend_unconfigured",
        ));
    };

    // Verify transport build digests and reflection retirement before reading
    // the control so build/service configuration changes keep their exact codes.
    crate::stage_router::StageBrokerRouter::verify_policy_for_build(
        ctx.namespace(),
        &routed.policy,
        &routed.services,
    )?;
    if routed
        .services
        .get(reflection_service_id)
        .is_some_and(|reg| reg.retired)
    {
        return Err(Error::Conflict("routing_service_retired".into()));
    }

    let selected = match select_evaluator(store, ctx, control_id).await {
        Ok(selected) => selected,
        Err(Error::NotFound) => {
            return Ok(ServeRuntimeResolution::Blocked(
                "optimization_backend_unconfigured",
            ));
        }
        Err(error) => return Err(error),
    };
    if let Some(code) = selected.terminal_code() {
        return Ok(ServeRuntimeResolution::Blocked(code));
    }

    let (billing_scope, proposer_actor, executor_actor, grader_actor) = match selected {
        SelectedEvaluator::ConfigProjection(control) => (
            control.billing_scope,
            control.proposer_actor,
            control.executor_actor,
            control.grader_actor,
        ),
        SelectedEvaluator::ModelProjection(control) => (
            control.billing_scope,
            control.proposer_actor,
            control.executor_actor,
            control.grader_actor,
        ),
        SelectedEvaluator::IdentityOnly(_) | SelectedEvaluator::OtherType => {
            return Ok(ServeRuntimeResolution::Blocked(
                "development_runner_identity_only",
            ));
        }
    };

    // Built-in evaluator/executor/proposer identities are internal to `serve`
    // and never depend on HTTP tokens such as `RSIA_EVALUATOR_TOKEN` (plan2:H2-09).
    let actor_policy = ServeActorPolicy {
        dev_bootstrap_enabled: config.dev_bootstrap_enabled,
        proposer_actor: proposer_actor.clone(),
        executor_actor: executor_actor.clone(),
        grader_actor: grader_actor.clone(),
    };
    let mut actor_session = store.session().await?;
    let actors_available =
        verify_serve_actor_policy_in_session(&mut actor_session, ctx, &actor_policy).await?;
    actor_session.commit().await?;
    if !actors_available {
        return Ok(ServeRuntimeResolution::Blocked(
            "optimization_backend_unconfigured",
        ));
    }

    let executor_ctx = Context::new(ctx.namespace(), &executor_actor, Role::Worker)?;
    let grader_ctx = Context::new(ctx.namespace(), &grader_actor, Role::Evaluator)?;
    let proposer_ctx = Context::new(ctx.namespace(), &proposer_actor, Role::Worker)?;
    let runner = Arc::new(
        crate::development::RegisteredDevelopmentRunner::new(
            store.clone(),
            executor_ctx,
            grader_ctx,
            control_id,
            config.lease_seconds,
        )?
        .with_serve_actor_policy(actor_policy.clone()),
    );
    let router = Arc::new(crate::stage_router::StageBrokerRouter::new_for_serve(
        store.clone(),
        ctx.namespace(),
        &routed.policy,
        &routed.services,
        crate::stage_router::StageBrokerAccount {
            billing_scope,
            actor: proposer_actor,
            lease_seconds: config.lease_seconds,
        },
        actor_policy,
    )?);
    let runtime = crate::optimization::ManagementOptimizationRuntime::routed(
        router,
        runner,
        proposer_ctx,
        crate::optimization::RoutedOptimizationSettings {
            max_suggestions: evo_core::optimization::MAX_SUGGESTIONS,
            protected_ranges: Vec::new(),
            allow_rank_call: true,
        },
    )?;
    Ok(ServeRuntimeResolution::Ready(Box::new(runtime)))
}

async fn run_optimization_management(
    ctx: &Context,
    store: &Store,
    job: &mut ManagementJobV2,
    request: OptimizationStepManagementRequest,
    control: &WorkerControl,
    source: Option<&OptimizationSource>,
) -> Result<()> {
    crate::boxed(|| checkpoint_claim(ctx, store, job, "before_optimization_resolve", control))
        .await?;
    let built;
    let runtime = match source {
        // A fixed runtime cannot stand in for the route a job is bound to.
        Some(OptimizationSource::Fixed(runtime))
            if job.routing_policy_digest.is_none()
                || (job.routing_policy_digest.as_deref() == runtime.routing_policy_digest()
                    && job.routing_model_digest.as_deref() == runtime.routing_model_digest()) =>
        {
            Some(runtime.as_ref())
        }
        Some(OptimizationSource::PerJob(factory)) => match &job.routing_policy_digest {
            Some(digest) => match crate::boxed(|| factory.runtime(ctx, store, digest)).await {
                Ok(runtime) => {
                    built = runtime;
                    built.as_ref()
                }
                // These two keep their names as the job's error code.
                Err(Error::Conflict(code))
                    if matches!(
                        code.as_str(),
                        "routing_service_retired" | "routing_service_code_changed"
                    ) =>
                {
                    job.state = ManagementJobState::Failed;
                    job.step = "failed".into();
                    job.error_code = Some(code);
                    return Ok(());
                }
                Err(error) => return Err(error),
            },
            None => None,
        },
        Some(OptimizationSource::Serve(config)) => match &job.routing_policy_digest {
            Some(digest) => match crate::boxed(|| {
                resolve_serve_optimization_runtime(
                    ctx,
                    store,
                    digest,
                    &request.development_control_id,
                    *config,
                )
            })
            .await
            {
                Ok(ServeRuntimeResolution::Ready(runtime)) => {
                    built = Some(*runtime);
                    built.as_ref()
                }
                Ok(ServeRuntimeResolution::Blocked(code)) => {
                    job.state = ManagementJobState::Blocked;
                    job.step = code.into();
                    job.error_code = Some(code.into());
                    return Ok(());
                }
                Err(Error::Conflict(code))
                    if matches!(
                        code.as_str(),
                        "routing_service_retired" | "routing_service_code_changed"
                    ) =>
                {
                    job.state = ManagementJobState::Failed;
                    job.step = "failed".into();
                    job.error_code = Some(code);
                    return Ok(());
                }
                Err(error) => return Err(error),
            },
            None => None,
        },
        _ => None,
    };
    let (runtime, evaluator, inputs, budget) =
        match crate::boxed(|| prepare_optimization(ctx, store, job, &request, runtime)).await {
            Ok(Ok(prepared)) => prepared,
            // Nothing has been reserved or sent.
            Ok(Err(code)) => {
                job.state = ManagementJobState::Blocked;
                job.step = code.into();
                job.error_code = Some(code.into());
                return Ok(());
            }
            Err(Error::Conflict(code))
                if matches!(
                    code.as_str(),
                    "routing_service_retired" | "routing_service_code_changed"
                ) =>
            {
                job.state = ManagementJobState::Failed;
                job.step = "failed".into();
                job.error_code = Some(code);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
    let claim = Arc::new(ManagementOptimizationClaim {
        caller: ctx.clone(),
        job: job.clone(),
        model_context: inputs.model_context().clone(),
        billing_scope: budget.billing_scope,
        root_budget_id: budget.root_budget_id,
        control: control.clone(),
        routing_policy_digest: runtime.routing_policy_digest().map(str::to_owned),
        routing_model_digest: runtime.routing_model_digest().map(str::to_owned),
    });
    let (completed, compiled) =
        crate::boxed(|| runtime.run_claimed(store, claim, &inputs, &evaluator)).await?;
    let outcome = optimization_terminal_outcome(&completed, &compiled)?;
    job.state = outcome.state;
    job.step = outcome.step;
    job.result = outcome.result;
    job.error_code = outcome.error_code;

    Ok(())
}

type PreparedOptimization<'a> = (
    &'a crate::optimization::ManagementOptimizationRuntime,
    crate::development::JobEvaluator,
    crate::optimization::OptimizationStepOwnedInputs,
    crate::broker::BudgetPortBinding,
);

/// Everything a step needs before its first reservation, or the code it is
/// blocked with when it cannot have it.
async fn prepare_optimization<'a>(
    ctx: &Context,
    store: &Store,
    job: &ManagementJobV2,
    request: &OptimizationStepManagementRequest,
    runtime: Option<&'a crate::optimization::ManagementOptimizationRuntime>,
) -> Result<std::result::Result<PreparedOptimization<'a>, &'static str>> {
    let Some(runtime) = runtime else {
        return Ok(Err("optimization_backend_unconfigured"));
    };
    {
        let mut session = store.session().await?;
        let parity = crate::step_control::check_control_current_build_in_session(
            &mut session,
            ctx,
            &request.development_control_id,
        )
        .await;
        session.commit().await?;
        match parity {
            Ok(()) | Err(Error::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    // The route is judged first: it needs nothing beyond the job and its policy.
    let evaluator =
        match crate::boxed(|| runtime.job_evaluator(&request.development_control_id)).await? {
            Ok(evaluator) => evaluator,
            Err(code) => return Ok(Err(code)),
        };
    match crate::boxed(|| runtime.resolve_inputs(ctx, store, &job.id, request, &evaluator.control))
        .await
    {
        Err(Error::Conflict(code)) if code == ZERO_SKILL_MISSING_CODE => {
            Ok(Err(ZERO_SKILL_MISSING_CODE))
        }
        resolved => {
            let (inputs, budget) = resolved?;
            if let Err(code) =
                probe_skill_capacity_before_first_reservation(ctx, store, job).await?
            {
                return Ok(Err(code));
            }
            Ok(Ok((runtime, evaluator, inputs, budget)))
        }
    }
}

/// Before the first reservation only, probe skill capacity read-only so a full
/// skill table blocks cleanly with zero spend (plan2:D-122, plan2:H2-11). Once
/// ledger rows already exist for the job's dispatch group, skip the probe so an
/// already-paid continuation settles through ledger reconciliation instead.
async fn probe_skill_capacity_before_first_reservation(
    ctx: &Context,
    store: &Store,
    job: &ManagementJobV2,
) -> Result<std::result::Result<(), &'static str>> {
    let mut session = store.session().await?;
    let capacity = if job_group_holds_rows(ctx, &mut session, job).await? {
        Ok(())
    } else {
        session
            .admit_capacity(&[(evo_core::capacity::CapacityItem::Skill, 1)])
            .await
    };
    session.commit().await?;
    match capacity {
        Ok(()) => Ok(Ok(())),
        Err(Error::Capacity(_)) => Ok(Err(SKILL_CAPACITY_CONFLICT_CODE)),
        Err(error) => Err(error),
    }
}

/// Whether `job` was blocked before it reserved anything.
fn blocked_before_reservation(job: &ManagementJobV2) -> bool {
    job.state == ManagementJobState::Blocked
        && matches!(
            job.step.as_str(),
            "optimization_backend_unconfigured"
                | "development_runner_identity_only"
                | ZERO_SKILL_MISSING_CODE
                | SKILL_CAPACITY_CONFLICT_CODE
        )
        && job.error_code.as_deref() == Some(job.step.as_str())
}

fn optimization_named_error_code(error: &Error) -> &'static str {
    match error {
        Error::Conflict(reason) if reason == SOURCE_REVOKED_CODE => SOURCE_REVOKED_CODE,
        Error::Conflict(reason) if reason == REVOKE_WATERMARK_CHANGED_CODE => {
            REVOKE_WATERMARK_CHANGED_CODE
        }
        Error::Conflict(reason)
            if reason == crate::compiler_derivation::DEVELOPMENT_CONTROL_CODE_CHANGED_CODE =>
        {
            crate::compiler_derivation::DEVELOPMENT_CONTROL_CODE_CHANGED_CODE
        }
        _ => error_code(error),
    }
}

fn execution_outcome(mut job: ManagementJobV2, result: Result<()>) -> Result<JobOutcome> {
    let result = match result {
        Err(error @ Error::ClockRegressed) => return Err(error),
        result => result,
    };
    if let Err(error) = result {
        let code = optimization_named_error_code(&error);
        job.state = ManagementJobState::Failed;
        job.step = if matches!(
            code,
            SOURCE_REVOKED_CODE
                | REVOKE_WATERMARK_CHANGED_CODE
                | crate::compiler_derivation::DEVELOPMENT_CONTROL_CODE_CHANGED_CODE
        ) {
            code.into()
        } else {
            "failed".into()
        };
        job.error_code = Some(code.into());
    }
    Ok(JobOutcome {
        state: job.state,
        step: job.step,
        result: job.result,
        error_code: job.error_code,
    })
}

async fn run_experiment_register(
    ctx: &Context,
    store: &Store,
    mut job: ManagementJobV2,
    request: ExperimentRegisterRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    if request.control.evaluator_actor != ctx.actor()
        || request.holdout.registration_id != request.control.id
    {
        return Err(Error::Forbidden);
    }
    let expected_control = request.control.digest()?;
    let expected_holdout = request.holdout.digest(&request.control)?;
    let mut progress = IndependentEvaluationControl::registration_progress(
        ctx,
        store,
        &request.control.id,
        &request.holdout.id,
    )
    .await?;
    if progress
        .control_digest
        .as_deref()
        .is_some_and(|digest| digest != expected_control)
        || progress
            .holdout_digest
            .as_deref()
            .is_some_and(|digest| digest != expected_holdout)
    {
        return Err(Error::Conflict(
            "registered experiment content differs".into(),
        ));
    }
    if progress.control_digest.is_some() {
        // This owned worker passed claim's never-started origin gate. The
        // matching C was only read, before this consumer's first writer.
        return execution_outcome(
            job,
            Err(Error::Conflict(
                "legacy registered control is not Current input".into(),
            )),
        )
        .map(ObservedWorkerExit::BeforeCommitFailed);
    }
    if progress.control_digest.is_none() {
        IndependentEvaluationControl::register_control(ctx, store, request.control.clone()).await?;
        job.step = "control_registered".into();
        checkpoint_claim(ctx, store, &job, "control_registered", control).await?;
        progress = IndependentEvaluationControl::registration_progress(
            ctx,
            store,
            &request.control.id,
            &request.holdout.id,
        )
        .await?;
    }
    if progress.holdout_digest.is_none() {
        checkpoint_claim(ctx, store, &job, "before_holdout_registration", control).await?;
        IndependentEvaluationControl::register_holdout(ctx, store, request.holdout.clone()).await?;
    }
    let final_progress = IndependentEvaluationControl::registration_progress(
        ctx,
        store,
        &request.control.id,
        &request.holdout.id,
    )
    .await?;
    if final_progress.control_digest.as_deref() != Some(expected_control.as_str())
        || final_progress.holdout_digest.as_deref() != Some(expected_holdout.as_str())
    {
        return Err(Error::Conflict(
            "experiment registration did not converge".into(),
        ));
    }
    job.state = ManagementJobState::Succeeded;
    job.step = "experiment_registered".into();
    job.result = Some(ManagementResultV2::Original(
        ManagementResult::ExperimentRegistered {
            control_id: request.control.id,
            control_digest: expected_control,
            holdout_id: request.holdout.id,
            holdout_digest: expected_holdout,
        },
    ));
    execution_outcome(job, Ok(())).map(ObservedWorkerExit::Completed)
}

async fn run_experiment_register_current(
    ctx: &Context,
    store: &Store,
    job: &mut ManagementJobV2,
    request: ExperimentRegisterRequestV2,
    control: &WorkerControl,
) -> Result<()> {
    if request.control.evaluator_actor != ctx.actor()
        || request.holdout.registration_id != request.control.id
    {
        return Err(Error::Forbidden);
    }
    let expected_control = request.control.digest()?;
    let expected_holdout = request.holdout.digest(&request.control)?;
    let mut session = store.session().await?;
    let mut current = begin_management_step(ctx, &mut session, job, control).await?;
    let progress = IndependentEvaluationControl::registration_progress_in_session(
        ctx,
        &mut session,
        &request.control.id,
        &request.holdout.id,
    )
    .await?;
    if progress
        .control_digest
        .as_deref()
        .is_some_and(|digest| digest != expected_control)
        || progress
            .holdout_digest
            .as_deref()
            .is_some_and(|digest| digest != expected_holdout)
    {
        return Err(Error::Conflict(
            "registered experiment content differs".into(),
        ));
    }
    if progress.control_digest.is_none() {
        return Err(Error::Conflict(
            "current control must be registered before candidate binding".into(),
        ));
    }
    let already_registered = progress.holdout_digest.is_some();
    if !already_registered {
        let digest = IndependentEvaluationControl::register_current_holdout_in_session(
            ctx,
            &mut session,
            request.holdout.clone(),
        )
        .await?;
        if digest != expected_holdout {
            return Err(Error::Conflict(
                "experiment registration did not converge".into(),
            ));
        }
        // A cancellation written by the transaction's actual producer hook
        // must retain the H and its complete same-job result.
        current = reload_same_claim_after_write(ctx, &mut session, job).await?;
    }
    current.step = if already_registered {
        "experiment_already_registered"
    } else {
        "current_holdout_registered"
    }
    .into();
    current.result = Some(ManagementResultV2::Original(
        ManagementResult::ExperimentRegistered {
            control_id: request.control.id.clone(),
            control_digest: expected_control.clone(),
            holdout_id: request.holdout.id.clone(),
            holdout_digest: expected_holdout.clone(),
        },
    ));
    if current.cancel_requested && !already_registered {
        current.cancel_arrival = Some(ManagementCancelArrival::AfterSideEffect);
    }
    put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
    session
        .audit(ctx, "management.job.checkpoint", &current.id)
        .await?;
    session.commit().await?;
    *job = current;
    job.state = ManagementJobState::Succeeded;
    Ok(())
}

/// Preserve the existing wire's real physical-ID lookup. Only a logical ID
/// that has no physical row enters the owner's canonical identity reader.
async fn evaluation_start_existing_status(
    ctx: &Context,
    store: &Store,
    request: &EvaluationStartRequest,
    stored_ticket_id: Option<&str>,
) -> Result<Option<StreamingEvaluationStatus>> {
    ctx.require(&[Role::Evaluator])?;
    let mut session = store.session().await?;
    let selected = if let Some(id) = stored_ticket_id {
        if session
            .object_row(
                ctx,
                "artifact",
                &e05_storage_id("evaluation_ticket_v2", id)?,
            )
            .await?
            .is_none()
        {
            return Err(Error::NotFound);
        }
        id.to_owned()
    } else if session
        .object_row(
            ctx,
            "artifact",
            &e05_storage_id("evaluation_ticket_v2", &request.ticket.ticket_id)?,
        )
        .await?
        .is_some()
    {
        request.ticket.ticket_id.clone()
    } else {
        let id = IndependentEvaluationControl::management_expected_ticket_id_in_session(
            ctx,
            &mut session,
            &request.ticket.engine_request(),
        )
        .await?;
        if session
            .object_row(
                ctx,
                "artifact",
                &e05_storage_id("evaluation_ticket_v2", &id)?,
            )
            .await?
            .is_none()
        {
            session.commit().await?;
            return Ok(None);
        }
        id
    };
    session.commit().await?;
    let existing = IndependentEvaluationControl::status(ctx, store, &selected).await?;
    if existing.ticket.id != selected
        || existing.ticket.registration_id != request.ticket.registration_id
        || existing.ticket.holdout_id != request.ticket.holdout_id
        || existing.ticket.issued_at_unix_seconds != request.ticket.issued_at_unix_seconds
        || existing.ticket.evaluator_actor != ctx.actor()
        || (selected != request.ticket.ticket_id
            && !existing
                .ticket
                .source_plan_binding
                .as_ref()
                .is_some_and(|binding| binding.logical_ticket_id == request.ticket.ticket_id))
    {
        return Err(Error::Conflict(
            "existing ticket differs from request".into(),
        ));
    }
    Ok(Some(existing))
}

async fn run_evaluation_start(
    ctx: &Context,
    store: &Store,
    mut job: ManagementJobV2,
    request: EvaluationStartRequest,
    control: &WorkerControl,
    live_delivery_digests: &crate::delivery_surface::LiveDeliveryDigestTable,
    before_ticket_issue_hook: Option<&BeforeTicketIssueHook>,
) -> Result<ObservedWorkerExit> {
    checkpoint_claim(ctx, store, &job, "before_ticket_issue", control).await?;
    if let Some(hook) = before_ticket_issue_hook {
        hook(job.id.clone()).await;
    }
    let issued = match IndependentEvaluationControl::issue_ticket_with_live_delivery_digests(
        ctx,
        store,
        request.ticket.engine_request(),
        live_delivery_digests,
    )
    .await
    {
        // Without an existing ticket the refusal keeps its own reason.
        Err(Error::Conflict(reason)) => {
            evaluation_start_existing_status(ctx, store, &request, None)
                .await
                .and_then(|existing| {
                    existing
                        .map(|status| status.ticket)
                        .ok_or(Error::Conflict(reason))
                })
        }
        result => result,
    };
    let ticket = match issued {
        Ok(ticket) => ticket,
        Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
        Err(error) => {
            // issue_ticket commits its business writes only in its final
            // transaction; this business refusal rolled them back. The
            // existing-ticket fallback above only reads, never dispatches.
            // Preserve the closed `formal_registration_stale` error code for
            // stale pinned formal profiles (plan2:UV-38, plan2:UV-39).
            let stale_registration = matches!(
                &error,
                Error::Conflict(reason)
                    if reason == crate::formal_authority::FORMAL_REGISTRATION_STALE_ERROR
            );
            let mut outcome = execution_outcome(job, Err(error))?;
            if stale_registration {
                outcome.error_code =
                    Some(crate::formal_authority::FORMAL_REGISTRATION_STALE_ERROR.into());
            }
            return Ok(ObservedWorkerExit::BeforeCommitFailed(outcome));
        }
    };
    job.state = ManagementJobState::Blocked;
    job.step = "ticket_issued_execution_blocked".into();
    job.error_code = Some("execution_provider_unconfigured".into());
    job.result = Some(ManagementResultV2::Original(
        ManagementResult::EvaluationTicketBlocked {
            ticket_id: ticket.id,
        },
    ));
    execution_outcome(job, Ok(())).map(ObservedWorkerExit::Completed)
}

async fn run_evaluation_status(
    ctx: &Context,
    store: &Store,
    mut job: ManagementJobV2,
    request: EvaluationStatusRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    checkpoint_claim(ctx, store, &job, "before_status_read", control).await?;
    let status = match IndependentEvaluationControl::status(ctx, store, &request.ticket_id).await {
        Ok(status) => status,
        Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
        Err(error) => {
            // The executed strict reader has no business writer or outbound
            // work and cannot own the historical ticket's provider calls.
            return execution_outcome(job, Err(error)).map(ObservedWorkerExit::BeforeCommitFailed);
        }
    };
    job.state = ManagementJobState::Succeeded;
    job.step = "status_read".into();
    job.result = Some(ManagementResultV2::Original(public_evaluation_status(
        &status,
    )));
    execution_outcome(job, Ok(())).map(ObservedWorkerExit::Completed)
}

fn public_evaluation_status(status: &StreamingEvaluationStatus) -> ManagementResult {
    let lifecycle = serde_json::to_value(status.ticket.lifecycle)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());
    ManagementResult::EvaluationStatus {
        ticket_id: status.ticket.id.clone(),
        lifecycle,
        planned_targets: status.ticket.targets.len(),
        has_formal_terminal: status.formal.is_some(),
    }
}

/// `trace.export` prepare, one Session and one transaction from the live fence
/// to the record write and the terminal job state: the claim and cancel fence,
/// the authenticated source loader and the storage put's own quota and
/// classification gates all commit together, and a refusal (including a
/// cancellation observed at the fence) rolls all of it back — no record, no
/// download surface, zero export side effect.
async fn run_trace_export_prepare(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: TraceExportPrepareRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    let mut session = store.session().await?;
    let finished =
        match trace_export_prepare_in_session(ctx, &mut session, &claimed, &request, control).await
        {
            Ok(finished) => finished,
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            Err(error) => {
                return execution_outcome(claimed, Err(error))
                    .map(ObservedWorkerExit::BeforeCommitFailed);
            }
        };
    session.commit().await?;
    Ok(ObservedWorkerExit::Completed(JobOutcome {
        state: ManagementJobState::Succeeded,
        step: finished.step,
        result: finished.result,
        error_code: None,
    }))
}

async fn trace_export_prepare_in_session(
    ctx: &Context,
    session: &mut Session,
    claimed: &ManagementJobV2,
    request: &TraceExportPrepareRequest,
    control: &WorkerControl,
) -> Result<ManagementJobV2> {
    let mut current = begin_management_step(ctx, session, claimed, control).await?;
    let started = now()?;
    let members = crate::trace_export::native_members(ctx, session, &request.source_ids).await?;
    let record = crate::trace_export::write_prepared_record(
        ctx,
        session,
        &request.export_id,
        &current.id,
        &members,
        started,
    )
    .await?;
    current.state = ManagementJobState::Succeeded;
    current.step = "trace_export_prepared".into();
    current.lease_token = None;
    current.lease_until = 0;
    current.result = Some(ManagementResultV2::Trace(
        ManagementTraceExportResultV2::TraceExportPrepared {
            export_id: record.export_id,
            record_id: record.id,
            candidate_digest: record.candidate_digest,
        },
    ));
    put_management_job(session, ctx, ctx.actor(), &mut current).await?;
    session
        .audit(ctx, "management.job.finish", &current.id)
        .await?;
    Ok(current)
}

/// `trace.export` publish in three steps. TX1, on the job's claim fence, is the
/// publish decision: the frozen digest, the record's one publish job and the
/// frozen members re-derived once through the authenticated loader (source
/// closure, license, recipient scope), moving the record to `reviewed`. The
/// candidate is then staged privately and renamed into its formal directory
/// under the storage publication fence, which re-checks the reviewed record
/// and its source closure — not the namespace watermark — with the database
/// write lock held across the rename. TX2 commits the delivery fact and the
/// terminal job state together on the same claim. A refusal before the rename
/// commits `aborted`; a failure after it is returned as an error, so recovery
/// completes `delivered` from the exact published tree instead of claiming a
/// zero-effect failure.
async fn run_trace_export_publish(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: TraceExportPublishRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    let started = now()?;
    let mut session = store.session().await?;
    let (record, files) = match trace_export_publish_decision(
        ctx,
        &mut session,
        &claimed,
        &request,
        control,
        started,
    )
    .await
    {
        Ok(decided) => decided,
        Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
        Err(error) => {
            return execution_outcome(claimed, Err(error))
                .map(ObservedWorkerExit::BeforeCommitFailed);
        }
    };
    session.commit().await?;
    let published = match store.stage_trace_export(ctx, &record.id, &files).await {
        Ok(staged) => store.publish_staged_trace_export(ctx, staged).await,
        Err(error) => Err(error),
    };
    let receipt = match published {
        Ok(receipt) => receipt,
        Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
        Err(error) => {
            return commit_trace_export_abort(ctx, store, claimed, &record, started, error).await;
        }
    };
    let mut session = store.session().await?;
    let mut current = reload_same_claim_after_write(ctx, &mut session, &claimed).await?;
    let delivered = crate::trace_export::finish_publication(
        ctx,
        &mut session,
        &record,
        Some(&receipt),
        started,
    )
    .await?;
    current.state = ManagementJobState::Succeeded;
    current.step = "trace_export_delivered".into();
    current.lease_token = None;
    current.lease_until = 0;
    if current.cancel_requested {
        // The bytes already left through the fenced publication; the
        // completion and the cancel arrival are both recorded honestly.
        current.cancel_arrival = Some(ManagementCancelArrival::AfterSideEffect);
    }
    current.result = Some(ManagementResultV2::Trace(
        ManagementTraceExportResultV2::TraceExportDelivered {
            export_id: delivered.export_id,
            record_id: delivered.id,
            candidate_digest: delivered.candidate_digest,
            receipt_digest: receipt.completion_receipt_digest,
        },
    ));
    put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
    session
        .audit(ctx, "management.job.finish", &current.id)
        .await?;
    session.commit().await?;
    Ok(ObservedWorkerExit::Completed(JobOutcome {
        state: current.state,
        step: current.step,
        result: current.result,
        error_code: None,
    }))
}

/// TX1 of the publish job: the claim fence, the visible `publishing` step and
/// the reviewed decision with the re-derived frozen bytes. No filesystem
/// effect happens here.
async fn trace_export_publish_decision(
    ctx: &Context,
    session: &mut Session,
    claimed: &ManagementJobV2,
    request: &TraceExportPublishRequest,
    control: &WorkerControl,
    started: i64,
) -> Result<(
    crate::trace_export::TraceExportRecord,
    Vec<evo_storage::LocalExportFile>,
)> {
    let mut current = begin_management_step(ctx, session, claimed, control).await?;
    let decided = crate::trace_export::review_frozen_candidate(
        ctx,
        session,
        &request.export_id,
        &current.id,
        &request.candidate_digest,
        started,
    )
    .await?;
    current.step = "trace_export_publishing".into();
    put_management_job(session, ctx, ctx.actor(), &mut current).await?;
    session
        .audit(ctx, "management.job.checkpoint", &current.id)
        .await?;
    Ok(decided)
}

/// A publication refused or failed before its formal rename: on the same
/// claim, the record's `aborted` phase and the job's terminal failure commit
/// together. The private staging was already released by its guard and
/// nothing was delivered. When the claim moved on or the record can no longer
/// be finished (a source revocation already redacted it), only the refusal is
/// reported.
async fn commit_trace_export_abort(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    record: &crate::trace_export::TraceExportRecord,
    started: i64,
    error: Error,
) -> Result<ObservedWorkerExit> {
    let outcome = execution_outcome(claimed.clone(), Err(error))?;
    let mut session = store.session().await?;
    match trace_export_abort_in_session(ctx, &mut session, &claimed, record, started, &outcome)
        .await
    {
        Ok(aborted) => {
            session.commit().await?;
            Ok(ObservedWorkerExit::BeforeCommitFailed(aborted))
        }
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(_) => Ok(ObservedWorkerExit::BeforeCommitFailed(outcome)),
    }
}

async fn trace_export_abort_in_session(
    ctx: &Context,
    session: &mut Session,
    claimed: &ManagementJobV2,
    record: &crate::trace_export::TraceExportRecord,
    started: i64,
    outcome: &JobOutcome,
) -> Result<JobOutcome> {
    let mut current = reload_same_claim_after_write(ctx, session, claimed).await?;
    crate::trace_export::finish_publication(ctx, session, record, None, started).await?;
    current.state = ManagementJobState::Failed;
    current.step = "trace_export_aborted".into();
    current.error_code = outcome.error_code.clone();
    current.lease_token = None;
    current.lease_until = 0;
    put_management_job(session, ctx, ctx.actor(), &mut current).await?;
    session
        .audit(ctx, "management.job.finish", &current.id)
        .await?;
    Ok(JobOutcome {
        state: current.state,
        step: current.step,
        result: None,
        error_code: current.error_code,
    })
}

/// Four budget management operations: each handler owns one Session from the
/// live claim fence through the real storage write, the terminal job state and
/// the audit row, committed together exactly once. A business refusal rolls all
/// of it back; only the already-terminal job reconciliation records the
/// refusal.
fn service_register_error_code(error: &Error) -> &'static str {
    match error {
        Error::Conflict(code) => match code.as_str() {
            "service_already_registered" => "service_already_registered",
            "service_already_retired" => "service_already_retired",
            "routing_capacity_exceeded" => "routing_capacity_exceeded",
            "smoke_budget_refused" => "smoke_budget_refused",
            "smoke_parent_exhausted" => "smoke_parent_exhausted",
            "smoke_failed" => "smoke_failed",
            "smoke_uncertain" => "smoke_uncertain",
            _ => "conflict",
        },
        other => error_code(other),
    }
}

fn service_register_failed_outcome(error: &Error) -> JobOutcome {
    JobOutcome {
        state: ManagementJobState::Failed,
        step: "service_register_failed".into(),
        result: None,
        error_code: Some(service_register_error_code(error).into()),
    }
}

async fn run_service_register(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: ServiceRegisterManagementRequest,
    control: &WorkerControl,
    smoke_transport: &dyn crate::service_registration::SmokeTransport,
) -> Result<ObservedWorkerExit> {
    use crate::service_registration::{
        ServiceRegisterRequest, apply_loopback_request, begin_smoke_test,
        execute_opened_smoke_root, parse_service_register_request, registration_record,
        transport_code_digest,
    };

    let parsed = parse_service_register_request(&request.payload)?;
    match &parsed {
        ServiceRegisterRequest::Retire(retirement) => {
            let mut session = store.session().await?;
            let finished = async {
                let mut current =
                    begin_management_step(ctx, &mut session, &claimed, control).await?;
                let now_ms = store.now_millis()?;
                apply_loopback_request(&mut session, ctx, &parsed, now_ms).await?;
                let stored = session
                    .registration_by_request_key(
                        ctx,
                        retirement.service_id(),
                        2,
                        retirement.request_key(),
                        retirement.request_sha256(),
                    )
                    .await?
                    .ok_or(Error::Internal)?;
                let outcome = JobOutcome {
                    state: ManagementJobState::Succeeded,
                    step: "service_retired".into(),
                    result: Some(ManagementResultV2::ServiceRegistration(
                        ManagementServiceRegistrationResultV2::ServiceRetired {
                            service_id: retirement.service_id().to_owned(),
                            revision: 2,
                            registration_digest: stored.registration_digest,
                        },
                    )),
                    error_code: None,
                };
                apply_completed_outcome(&mut current, &outcome)?;
                put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
                session
                    .audit(ctx, "management.job.finish", &current.id)
                    .await?;
                Ok::<JobOutcome, Error>(outcome)
            }
            .await;
            match finished {
                Ok(outcome) => {
                    session.commit().await?;
                    Ok(ObservedWorkerExit::Completed(outcome))
                }
                Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
                Err(error) => Ok(ObservedWorkerExit::BeforeCommitFailed(
                    service_register_failed_outcome(&error),
                )),
            }
        }
        ServiceRegisterRequest::Register(description) if !description.is_remote() => {
            let mut session = store.session().await?;
            let finished = async {
                let mut current =
                    begin_management_step(ctx, &mut session, &claimed, control).await?;
                let now_ms = store.now_millis()?;
                apply_loopback_request(&mut session, ctx, &parsed, now_ms).await?;
                let record =
                    registration_record(ctx.namespace(), description, &transport_code_digest())?;
                let outcome = JobOutcome {
                    state: ManagementJobState::Succeeded,
                    step: "service_registered".into(),
                    result: Some(ManagementResultV2::ServiceRegistration(
                        ManagementServiceRegistrationResultV2::ServiceRegistered {
                            service_id: description.service_id().to_owned(),
                            revision: 1,
                            registration_digest: record.registration_digest,
                            model_digest: record.model_digest,
                            pricing_version: record.pricing_version,
                            smoke_billing_scope: None,
                        },
                    )),
                    error_code: None,
                };
                apply_completed_outcome(&mut current, &outcome)?;
                put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
                session
                    .audit(ctx, "management.job.finish", &current.id)
                    .await?;
                Ok::<JobOutcome, Error>(outcome)
            }
            .await;
            match finished {
                Ok(outcome) => {
                    session.commit().await?;
                    Ok(ObservedWorkerExit::Completed(outcome))
                }
                Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
                Err(error) => Ok(ObservedWorkerExit::BeforeCommitFailed(
                    service_register_failed_outcome(&error),
                )),
            }
        }
        ServiceRegisterRequest::Register(description) => {
            // TX 1 verifies the job lease fence and cancellation atomically
            // with opening the one-off smoke root (plan2:AM-38, plan2:H2-09).
            let opened = {
                let mut session = store.session().await?;
                let step = async {
                    begin_management_step(ctx, &mut session, &claimed, control).await?;
                    let start_now = store.now()?;
                    begin_smoke_test(&mut session, ctx, &parsed, start_now).await
                }
                .await;
                match step {
                    Ok(root) => {
                        session.commit().await?;
                        Ok(root)
                    }
                    Err(error) => Err(error),
                }
            };
            let root = match opened {
                Ok(root) => root,
                Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
                Err(error) => {
                    return Ok(ObservedWorkerExit::BeforeCommitFailed(
                        service_register_failed_outcome(&error),
                    ));
                }
            };
            match execute_opened_smoke_root(store, ctx, &parsed, &root, smoke_transport).await {
                Ok(record) => Ok(ObservedWorkerExit::Completed(JobOutcome {
                    state: ManagementJobState::Succeeded,
                    step: "service_registered".into(),
                    result: Some(ManagementResultV2::ServiceRegistration(
                        ManagementServiceRegistrationResultV2::ServiceRegistered {
                            service_id: description.service_id().to_owned(),
                            revision: 1,
                            registration_digest: record.registration_digest,
                            model_digest: record.model_digest,
                            pricing_version: record.pricing_version,
                            smoke_billing_scope: Some(root.billing_scope),
                        },
                    )),
                    error_code: None,
                })),
                Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
                Err(error) => Ok(ObservedWorkerExit::Completed(
                    service_register_failed_outcome(&error),
                )),
            }
        }
    }
}

async fn run_budget_root_authorize(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: BudgetRootAuthorizeRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        // The persisted authorization time is the service's trusted clock,
        // sampled before the first business write; the request never carries it.
        let created_at = now()?;
        let authorization = evo_storage::budget::RootBudgetAuthorization {
            root_budget_id: request.root_budget_id,
            billing_scope: request.billing_scope,
            allowed_namespaces: request.allowed_namespaces,
            currency: request.currency,
            pricing_version: request.pricing_version,
            payment_subject: request.payment_subject,
            authorization_receipt_digest: request.authorization_receipt_digest,
            per_call_cap_micros: request.per_call_cap_micros,
            total_limit_micros: request.total_limit_micros,
            created_at,
        };
        let root = session.authorize_root_budget(ctx, &authorization).await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "root_authorized".into(),
            result: Some(ManagementResultV2::Budget(
                ManagementBudgetResultV2::RootAuthorized {
                    root: Box::new(root),
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    match finished {
        Ok(outcome) => {
            session.commit().await?;
            Ok(ObservedWorkerExit::Completed(outcome))
        }
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(error) => {
            execution_outcome(claimed, Err(error)).map(ObservedWorkerExit::BeforeCommitFailed)
        }
    }
}

async fn run_budget_stage_plan_bind(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: BudgetStagePlanBindManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let binding = session
            .bind_root_stage_plan(
                ctx,
                &evo_storage::budget::RootStagePlanBindRequest {
                    billing_scope: request.billing_scope,
                    expected_seq: request.expected_seq,
                    plan: request.plan,
                },
            )
            .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "stage_plan_bound".into(),
            result: Some(ManagementResultV2::Budget(
                ManagementBudgetResultV2::StagePlanBound {
                    binding: Box::new(binding),
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    match finished {
        Ok(outcome) => {
            session.commit().await?;
            Ok(ObservedWorkerExit::Completed(outcome))
        }
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(error) => {
            execution_outcome(claimed, Err(error)).map(ObservedWorkerExit::BeforeCommitFailed)
        }
    }
}

async fn run_budget_calls_list_open(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: BudgetCallsListOpenRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        // Read-only over budget/call/root/execution facts; the only writes are
        // this management job and its audit row.
        let page = session
            .list_open_budget_calls(
                ctx,
                &request.billing_scope,
                request.page_size,
                request.cursor.as_deref(),
            )
            .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "open_calls_listed".into(),
            result: Some(ManagementResultV2::Budget(
                ManagementBudgetResultV2::OpenCallsListed {
                    page: Box::new(page),
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    match finished {
        Ok(outcome) => {
            session.commit().await?;
            Ok(ObservedWorkerExit::Completed(outcome))
        }
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(error) => {
            execution_outcome(claimed, Err(error)).map(ObservedWorkerExit::BeforeCommitFailed)
        }
    }
}

/// A persisted charge identity may only be reconciled with the same actual
/// facts. The finalized case keeps the kernel's own six-field conflict; the
/// dispatched/uncertain case refuses to overwrite a preserved overflow charge.
/// A preserved charge (known amount) fixes its output, received or not; an
/// output a worker already stored must be repeated.
fn ensure_budget_charge_matches_persisted(
    call: &evo_storage::budget::BudgetCallRecord,
    charge: &evo_storage::budget::UsageCharge,
) -> Result<()> {
    if call.state == evo_storage::budget::BudgetCallState::Finalized {
        return Ok(());
    }
    let same = |stored: Option<&str>, incoming: &str| stored.is_none_or(|value| value == incoming);
    if !same(
        call.provider_request_id.as_deref(),
        &charge.provider_request_id,
    ) || !same(call.usage_record_id.as_deref(), &charge.usage_record_id)
        || ((call.actual_cost_micros.is_some() || call.output_digest.is_some())
            && call.output_digest != charge.output_digest)
        || !same(call.actual_currency.as_deref(), &charge.currency)
        || !same(
            call.actual_pricing_version.as_deref(),
            &charge.pricing_version,
        )
        || call
            .actual_cost_micros
            .is_some_and(|amount| amount != charge.amount_micros)
    {
        return Err(Error::Conflict(
            "reconcile_charge_differs_from_persisted_call".into(),
        ));
    }
    Ok(())
}

async fn run_budget_call_reconcile(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: BudgetCallReconcileRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let charge = evo_storage::budget::UsageCharge {
            amount_micros: request.amount_micros,
            currency: request.currency,
            pricing_version: request.pricing_version,
            provider_request_id: request.provider_request_id,
            usage_record_id: request.usage_record_id,
            output_digest: request.output_digest,
        };
        let call = session
            .budget_call(ctx, &request.billing_scope, &request.call_id)
            .await?
            .ok_or(Error::NotFound)?;
        ensure_budget_charge_matches_persisted(&call, &charge)?;
        let reconciled_at = now()?;
        let outcome = session
            .reconcile_budget_call_cost(
                ctx,
                &request.billing_scope,
                &request.call_id,
                &charge,
                reconciled_at,
            )
            .await?;
        let root = session
            .root_budget(ctx, &request.billing_scope)
            .await?
            .ok_or(Error::NotFound)?;
        let (state, step, error_code, accounting_overflow, call) = match outcome {
            evo_storage::budget::BudgetReconcileOutcome::Applied(call) => (
                ManagementJobState::Succeeded,
                "call_reconciled",
                None,
                false,
                call,
            ),
            evo_storage::budget::BudgetReconcileOutcome::AlreadyFinalized(call) => (
                ManagementJobState::Succeeded,
                "call_already_reconciled",
                None,
                false,
                call,
            ),
            // The overflow preservation writes are already in this transaction:
            // the terminal state reports the block while the result keeps the
            // real uncertain call, amounts and stopped root as committed facts.
            evo_storage::budget::BudgetReconcileOutcome::PreservedAccountingOverflow(call) => (
                ManagementJobState::Blocked,
                "cost_accounting_overflow",
                Some("cost_accounting_overflow".to_owned()),
                true,
                call,
            ),
        };
        let outcome = JobOutcome {
            state,
            step: step.into(),
            result: Some(ManagementResultV2::Budget(
                ManagementBudgetResultV2::CallReconciled {
                    call: Box::new(evo_storage::budget::BudgetCallSettlementView::new(
                        &call, &root,
                    )),
                    accounting_overflow,
                    provider_source_verified: false,
                },
            )),
            error_code,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    match finished {
        Ok(outcome) => {
            session.commit().await?;
            Ok(ObservedWorkerExit::Completed(outcome))
        }
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(error) => {
            execution_outcome(claimed, Err(error)).map(ObservedWorkerExit::BeforeCommitFailed)
        }
    }
}

async fn run_import_register(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: ImportRegisterManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let service = crate::import::PersistentImportService::new(store.clone());
    let sources: Vec<(String, String, crate::import::SourceFormat)> = request
        .sources
        .iter()
        .map(|source| {
            (
                source.source_id.clone(),
                source.blob_digest.clone(),
                source.reader,
            )
        })
        .collect();
    // Blob reads and format checks happen outside the job transaction.
    let prepared = service
        .prepare_management_registration(ctx, &request.request_key, &sources)
        .await?;
    let mut session = store.registered_blob_write_session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        // The same transaction re-verifies every pinned blob under the held
        // publication lock and writes the selection, its sources, edges,
        // idempotency row and audit record.
        let (selection, statuses) = service
            .register_in_session(ctx, &mut session, &prepared)
            .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "import_registered".into(),
            result: Some(ManagementResultV2::Import(
                ManagementImportResultV2::ImportRegistered {
                    selection_id: selection.id.clone(),
                    selection_digest: fingerprint(&selection)?,
                    source_count: selection.payload.import_source_ids.len() as u64,
                    statuses,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    match finished {
        Ok(outcome) => {
            session.commit().await?;
            Ok(ObservedWorkerExit::Completed(outcome))
        }
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(error) => {
            execution_outcome(claimed, Err(error)).map(ObservedWorkerExit::BeforeCommitFailed)
        }
    }
}

async fn run_import_execute(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: ImportExecuteManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let service = crate::import::PersistentImportService::new(store.clone());
    // The live selection and pinned blobs are read and derived outside the
    // job transaction.
    let prepared = service
        .prepare_management_execution(ctx, &request.selection_id)
        .await?;
    let mut session = store.registered_blob_write_session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        // The same transaction rechecks the live closure and watermark,
        // re-verifies every ready blob and writes the result below the
        // instance event capacity with the terminal job state.
        let result = service
            .execute_in_session(ctx, &mut session, &prepared)
            .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "import_completed".into(),
            result: Some(ManagementResultV2::Import(
                ManagementImportResultV2::ImportCompleted {
                    selection_id: result.payload.selection_id.clone(),
                    result_id: result.id.clone(),
                    result_digest: fingerprint(&result)?,
                    state: import_management_result_state(result.payload.state),
                    total_events: result.payload.aggregate_summary.total_events as u64,
                    total_sources: result.payload.aggregate_summary.total_sources as u64,
                    locator_count: result.payload.locators.len() as u64,
                    event_record_count: result.payload.event_records.len() as u64,
                    native_trace_count: result.payload.native_traces.len() as u64,
                    coverage: Box::new(evo_storage::ManagementImportCoverage::V3(
                        result.payload.import_coverage.clone(),
                    )),
                    reader_version: result.payload.reader_version.clone(),
                    normalization_version: result.payload.normalization_version.clone(),
                    generation_status: result.payload.generation_status.clone(),
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    match finished {
        Ok(outcome) => {
            session.commit().await?;
            Ok(ObservedWorkerExit::Completed(outcome))
        }
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(error) => {
            execution_outcome(claimed, Err(error)).map(ObservedWorkerExit::BeforeCommitFailed)
        }
    }
}

fn asset_export_result_state(
    state: crate::packages::StagedAssetState,
) -> ManagementAssetExportState {
    match state {
        crate::packages::StagedAssetState::Staged => ManagementAssetExportState::Staged,
        crate::packages::StagedAssetState::Quarantined => ManagementAssetExportState::Quarantined,
        crate::packages::StagedAssetState::Aborted
        | crate::packages::StagedAssetState::Prepared
        | crate::packages::StagedAssetState::Failed => ManagementAssetExportState::Aborted,
    }
}

fn staged_result(
    staged: &crate::packages::E16Envelope<crate::packages::StagedAssetPayload>,
) -> ManagementAssetExportResultV2 {
    ManagementAssetExportResultV2::AssetStaged {
        staged_asset_id: staged.id.clone(),
        manifest_digest: staged.payload.manifest_digest.clone(),
        content_blob_digest: staged.payload.content_blob_digest.clone(),
        content_bytes: staged.payload.content_bytes,
        state: asset_export_result_state(staged.payload.state),
    }
}

fn export_completed_outcome(completion: &crate::packages::ExportCompletion) -> Result<JobOutcome> {
    let delivery_audit_id = completion.audit.id.clone();
    Ok(JobOutcome {
        state: ManagementJobState::Succeeded,
        step: "export_completed".into(),
        result: Some(ManagementResultV2::AssetExport(
            ManagementAssetExportResultV2::ExportCompleted {
                export_id: completion.attempt.id.clone(),
                staged_asset_id: completion.attempt.payload.staged_asset_id.clone(),
                package_tree_digest: completion.receipt.package_tree_digest.clone(),
                delivered_bytes: completion.receipt.delivered_bytes,
                receipt_digest: completion.receipt.completion_receipt_digest.clone(),
                delivery_audit_id,
            },
        )),
        error_code: None,
    })
}

async fn commit_management_outcome(
    session: Session,
    claimed: ManagementJobV2,
    finished: Result<JobOutcome>,
) -> Result<ObservedWorkerExit> {
    match finished {
        Ok(outcome) => {
            session.commit().await?;
            Ok(ObservedWorkerExit::Completed(outcome))
        }
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(error) => {
            execution_outcome(claimed, Err(error)).map(ObservedWorkerExit::BeforeCommitFailed)
        }
    }
}

async fn run_asset_stage(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: AssetStageManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    // The controlled input blob is read and the whole projection is decoded,
    // validated and hashed outside the job transaction.
    let input = store
        .verified_blob_input(
            ctx,
            &request.input_blob_digest,
            crate::packages::MAX_PERSISTENT_PROJECTION,
        )
        .await?;
    let (stage_request, projection) =
        crate::packages::decode_asset_stage_input(&input.bytes, &request.request_key)?;
    let mut session = store.registered_blob_write_session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        // The same transaction re-checks watermark, sources, dependencies,
        // capacity and the existing key image, then publishes the projection
        // blob and writes the finalized staged asset.
        let staged = crate::packages::PersistentPackageStore::stage_package_in_session(
            ctx,
            &mut session,
            &stage_request,
            &projection,
        )
        .await?;
        if !matches!(
            staged.payload.state,
            crate::packages::StagedAssetState::Staged
                | crate::packages::StagedAssetState::Quarantined
        ) {
            return Err(Error::Conflict("staged asset is terminal".into()));
        }
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "asset_staged".into(),
            result: Some(ManagementResultV2::AssetExport(staged_result(&staged))),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_asset_abort(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: AssetAbortManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let staged = crate::packages::PersistentPackageStore::abort_staged_in_session(
            ctx,
            &mut session,
            &request.staged_asset_id,
        )
        .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "asset_aborted".into(),
            result: Some(ManagementResultV2::AssetExport(
                ManagementAssetExportResultV2::AssetAborted {
                    staged_asset_id: staged.id.clone(),
                    state: ManagementAssetExportState::Aborted,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_asset_handoff(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: AssetHandoffManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let staged =
        crate::packages::PersistentPackageStore::read_staged(ctx, store, &request.staged_asset_id)
            .await?;
    if staged.owner_actor != ctx.actor()
        || staged.payload.state != crate::packages::StagedAssetState::Staged
    {
        return Err(Error::Forbidden);
    }
    if staged.payload.package_schema_version != crate::packages::PACKAGE_SCHEMA_V1 {
        return Err(Error::Invalid(
            "candidate handoff requires a validated package projection".into(),
        ));
    }
    if staged.payload.candidate_material.is_none() {
        return Err(Error::Invalid(
            "staged asset has no candidate material binding".into(),
        ));
    }
    if staged.payload.package_kind != "skill" {
        return Err(Error::Invalid(
            "candidate handoff only supports skill packages".into(),
        ));
    }
    let projection = crate::packages::load_staged_projection(ctx, store, &staged).await?;
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        // The same transaction re-reads the staged asset, the Current
        // candidate and the whole material/source closure, then writes only
        // the candidate ref, edge and audit record.
        let handed = crate::packages::PersistentPackageStore::handoff_in_session(
            ctx,
            &mut session,
            &staged,
            &request.candidate_id,
            &projection,
        )
        .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "asset_handed_off".into(),
            result: Some(ManagementResultV2::AssetExport(
                ManagementAssetExportResultV2::AssetHandedOff {
                    staged_asset_id: handed.id.clone(),
                    candidate_id: request.candidate_id.clone(),
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_export_prepare(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: ExportPrepareManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let staged =
        crate::packages::PersistentPackageStore::read_staged(ctx, store, &request.staged_asset_id)
            .await?;
    if staged.owner_actor != ctx.actor()
        || staged.payload.state != crate::packages::StagedAssetState::Staged
    {
        return Err(Error::Forbidden);
    }
    if staged.payload.package_schema_version != crate::packages::PACKAGE_SCHEMA_V1 {
        return Err(Error::Invalid(
            "only validated package projections can be exported".into(),
        ));
    }
    let projection = crate::packages::load_staged_projection(ctx, store, &staged).await?;
    let files = crate::packages::local_export_files(&projection)?;
    let (package_tree_digest, delivered_bytes) = evo_storage::local_export_tree_digest(&files)?;
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        // The fixed local destination, the staged watermark/source closure
        // and one replayable intent per request key commit with the job.
        let attempt = crate::packages::PersistentPackageStore::prepare_export_in_session(
            ctx,
            &mut session,
            &request.request_key,
            &staged,
            &files,
            &package_tree_digest,
            delivered_bytes,
            None,
        )
        .await?;
        if attempt.payload.state != crate::packages::ExportAttemptState::Prepared {
            return Err(Error::Conflict("export attempt is not prepared".into()));
        }
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "export_prepared".into(),
            result: Some(ManagementResultV2::AssetExport(
                ManagementAssetExportResultV2::ExportPrepared {
                    export_id: attempt.id.clone(),
                    staged_asset_id: attempt.payload.staged_asset_id.clone(),
                    package_tree_digest: attempt.payload.package_tree_digest.clone(),
                    delivered_bytes: attempt.payload.delivered_bytes,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_export_complete(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: ExportAttemptManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    // All blob and directory reads, the tree derivation and the dependency
    // preflight happen before the job transaction.
    match crate::packages::PersistentPackageStore::prepare_export_completion(
        ctx,
        store,
        &request.export_id,
    )
    .await?
    {
        crate::packages::ExportCompletionPreparation::Completed(_, completion) => {
            let mut session = store.session().await?;
            let finished = async {
                let mut current =
                    begin_management_step(ctx, &mut session, &claimed, control).await?;
                let outcome = export_completed_outcome(&completion)?;
                apply_completed_outcome(&mut current, &outcome)?;
                put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
                session
                    .audit(ctx, "management.job.finish", &current.id)
                    .await?;
                Ok::<JobOutcome, Error>(outcome)
            }
            .await;
            commit_management_outcome(session, claimed, finished).await
        }
        crate::packages::ExportCompletionPreparation::Ready(prepared) => {
            let mut session = store.registered_blob_write_session().await?;
            let finished = async {
                let mut current =
                    begin_management_step(ctx, &mut session, &claimed, control).await?;
                let completion = {
                    let lease = current.lease_token.clone().ok_or(Error::Internal)?;
                    let fence = evo_storage::ManagementJobFence {
                        job_id: &current.id,
                        operation: "export.complete",
                        generation: current.generation,
                        lease_token: &lease,
                    };
                    crate::packages::PersistentPackageStore::complete_export_in_session(
                        ctx,
                        store,
                        &mut session,
                        &request.export_id,
                        &prepared,
                        Some(&fence),
                    )
                    .await?
                };
                let outcome = export_completed_outcome(&completion)?;
                apply_completed_outcome(&mut current, &outcome)?;
                put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
                session
                    .audit(ctx, "management.job.finish", &current.id)
                    .await?;
                Ok::<JobOutcome, Error>(outcome)
            }
            .await;
            commit_management_outcome(session, claimed, finished).await
        }
    }
}

async fn run_export_abort(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: ExportAttemptManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut session = store.registered_blob_write_session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        {
            let lease = current.lease_token.clone().ok_or(Error::Internal)?;
            let fence = evo_storage::ManagementJobFence {
                job_id: &current.id,
                operation: "export.abort",
                generation: current.generation,
                lease_token: &lease,
            };
            crate::packages::PersistentPackageStore::abort_export_in_session(
                ctx,
                store,
                &mut session,
                &request.export_id,
                Some(&fence),
            )
            .await?;
        }
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "export_aborted".into(),
            result: Some(ManagementResultV2::AssetExport(
                ManagementAssetExportResultV2::ExportAborted {
                    export_id: request.export_id.clone(),
                    state: ManagementAssetExportState::Aborted,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_monitoring_drift_record(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: MonitoringDriftRecordManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut session = store.session().await?;
    let finished = async {
        // The same transaction re-reads the job's private input, its role and
        // dependencies, both live environments with their actual run/
        // application/execution source closures, the namespace revoke
        // watermark, the scope index and its namespace; then it writes the
        // drift, the scope invalidation, the edges, the audit record and the
        // terminal job state in one commit.
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let drift = crate::monitoring::MonitoringCoordinator::record_environment_drift_in_session(
            ctx,
            &mut session,
            &request.previous_environment_id,
            &request.current_environment_id,
            &request.scope_id,
            &request.reason,
        )
        .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "environment_drift_recorded".into(),
            result: Some(ManagementResultV2::Monitoring(
                ManagementMonitoringResultV2::EnvironmentDriftRecorded {
                    drift_id: drift.id.clone(),
                    previous_environment_id: drift.previous_environment_id.clone(),
                    current_environment_id: drift.current_environment_id.clone(),
                    invalidated_scope_id: drift.invalidated_scope_id.clone(),
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_consolidation_trigger(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: ConsolidationTriggerManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut session = store.session().await?;
    let finished = async {
        // One transaction closes the cycle, claims the newest generation (and
        // settles every older one) and writes the terminal job state, so a claim
        // failure rolls the cycle back. It only claims and records (plan L802):
        // no budget is reserved and nothing is dispatched, so the job has no
        // unresolved effect to drain.
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let cycle = crate::monitoring::MonitoringCoordinator::close_development_cycle_in_session(
            ctx,
            &mut session,
            crate::monitoring::CompleteDevelopmentCycleRequest {
                skill_id: request.skill_id,
                profile_id: request.profile_id,
                environment_id: request.environment_id,
                development_manifest_digest: request.development_manifest_digest,
                grader_digest: request.grader_digest,
                generation_strategy_digest: request.generation_strategy_digest,
                parent_skill_digest: request.parent_skill_digest,
                parent_bundle_digest: request.parent_bundle_digest,
                billing_scope: request.billing_scope,
                root_budget_id: request.root_budget_id,
                report_fact_id: request.report_fact_id,
                source_ids: request.source_ids,
                revoke_watermark: request.revoke_watermark,
            },
        )
        .await?;
        let claimed_generation =
            crate::monitoring::MonitoringCoordinator::claim_consolidation_in_session(
                ctx,
                &mut session,
                &cycle.scope_id,
            )
            .await?;
        let (trigger_state, claim) = match claimed_generation.outcome {
            crate::monitoring::ClaimOutcome::NotEligible { .. } => {
                (ManagementConsolidationTriggerState::NotEligible, None)
            }
            crate::monitoring::ClaimOutcome::Claimed(claim) => {
                (ManagementConsolidationTriggerState::Claimed, Some(claim))
            }
            crate::monitoring::ClaimOutcome::AlreadyClaimed(claim) => (
                ManagementConsolidationTriggerState::AlreadyClaimed,
                Some(claim),
            ),
        };
        let claim_state = claim.as_ref().map(|claim| {
            use crate::monitoring::ConsolidationClaimState as State;
            use ManagementConsolidationClaimState as Reported;
            match claim.state {
                State::Claimed => Reported::Claimed,
                State::NoContrast => Reported::NoContrast,
                State::Running => Reported::Running,
                State::CompletedNoChange => Reported::CompletedNoChange,
                State::CompletedCandidate => Reported::CompletedCandidate,
                State::CompletedRejected => Reported::CompletedRejected,
                State::CompletedUncertain => Reported::CompletedUncertain,
                State::CompletedRevoked => Reported::CompletedRevoked,
                State::BlockedBudget => Reported::BlockedBudget,
                State::GenerationExpired => Reported::GenerationExpired,
            }
        });
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "consolidation_triggered".into(),
            result: Some(ManagementResultV2::Monitoring(
                ManagementMonitoringResultV2::ConsolidationTriggered {
                    cycle_id: cycle.id,
                    scope_id: cycle.scope_id,
                    completed_cycles: claimed_generation.completed_cycles as u64,
                    trigger_state,
                    claim_id: claim.map(|claim| claim.id),
                    claim_state,
                    terminated_generations: claimed_generation.terminated_generations,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_probe_compose_enable(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: DevelopmentProbeComposeEnableRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        // Re-verify live projection_consumed control in the commit transaction
        // so revocation between submit and worker execution fails closed.
        crate::development::projection::verify_registered_projection_runner_control(
            &mut session,
            ctx,
            &request.runner_contract_digest,
        )
        .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "probe_compose_enabled".into(),
            result: Some(ManagementResultV2::ProbeCompose(
                ManagementProbeComposeResultV2::ProbeComposeEnabled {
                    e07_record_id: request.e07_record_id,
                    plan_sha256: request.plan_sha256,
                    runner_contract_digest: request.runner_contract_digest,
                    implementation_version: request.implementation_version,
                    max_candidates_per_step: request.max_candidates_per_step,
                    repeat_count: request.repeat_count,
                    budget_cap_micros: request.budget_cap_micros,
                    ledger_entry: request.ledger_entry,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_probe_compose_disable(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: DevelopmentProbeComposeDisableRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "probe_compose_disabled".into(),
            result: Some(ManagementResultV2::ProbeCompose(
                ManagementProbeComposeResultV2::ProbeComposeDisabled {
                    reason: request.reason,
                    ledger_entry: request.ledger_entry,
                    withdrawn_record_id: request.withdrawn_record_id,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

fn invalid_field(field: &'static str) -> CommandError {
    CommandError::detailed("invalid_input", [("field", serde_json::json!(field))])
}

fn validate_development_control_selectors_with<T, K, F>(
    value: &Value,
    mut parse_and_validate: F,
) -> std::result::Result<Vec<T>, CommandError>
where
    K: Ord,
    F: FnMut(&Value) -> std::result::Result<(K, T), CommandError>,
{
    let Some(items) = value.as_array() else {
        return Err(invalid_field("task_selectors"));
    };
    if items.is_empty() || items.len() > DEV_CONTROL_MAX_TASKS {
        return Err(invalid_field("task_selectors"));
    }
    let mut seen = BTreeSet::new();
    let mut resolved = Vec::with_capacity(items.len());
    for item in items {
        let (key, parsed) = parse_and_validate(item)?;
        if !seen.insert(key) {
            return Err(invalid_field("task_selectors"));
        }
        resolved.push(parsed);
    }
    Ok(resolved)
}

fn validate_development_control_selectors(
    value: &Value,
) -> std::result::Result<
    Vec<(
        evo_core::evaluation::config_precedence_generator::ClosedCaseSelector,
        Value,
    )>,
    CommandError,
> {
    use evo_core::evaluation::DataUse;
    use evo_core::evaluation::config_precedence_generator::{
        ClosedCaseSelector, Layers, generate_case, parse_case_selector,
    };
    validate_development_control_selectors_with(value, |item| {
        let parsed = parse_case_selector(item).map_err(|_| invalid_field("task_selectors"))?;
        let ClosedCaseSelector::Task {
            template,
            layer_count,
            key_type,
            placement,
            seed,
        } = parsed
        else {
            return Err(invalid_field("task_selectors"));
        };
        let key = (
            template.code(),
            layer_count.code(),
            key_type.code(),
            placement.code(),
            seed.number(),
        );
        let case = generate_case(parsed).map_err(|_| invalid_field("task_selectors"))?;
        if case.data_use() != DataUse::Development {
            return Err(invalid_field("task_selectors"));
        }
        let layers_num: u64 = match layer_count {
            Layers::L2 => 2,
            Layers::L3 => 3,
            // Registration takes only the current catalog's two layer sets.
            Layers::Extended(_) => return Err(invalid_field("task_selectors")),
        };
        let canonical = serde_json::json!({
            "template": template.code(),
            "layer_count": layers_num,
            "key_type": key_type.code(),
            "placement": placement.code(),
            "seed": seed.number(),
        });
        Ok((key, (parsed, canonical)))
    })
}

fn validate_development_control_submit_stateless(
    ctx: &Context,
    request: &DevelopmentControlRegisterRequest,
) -> std::result::Result<(), CommandError> {
    ctx.require(&[Role::Admin])?;
    if request.schema_version != DEVELOPMENT_CONTROL_REGISTER_SCHEMA {
        return Err(CommandError::refusal("invalid_input"));
    }
    let c = &request.control;
    identifier(&request.request_key)?;
    for value in [&c.id, &c.billing_scope, &c.root_budget_id, &c.manifest_id] {
        identifier(value)?;
    }
    for (field, actor) in [
        ("executor_actor", &c.executor_actor),
        ("grader_actor", &c.grader_actor),
        ("proposer_actor", &c.proposer_actor),
    ] {
        if identifier(actor).is_err() {
            return Err(invalid_field(field));
        }
    }
    if ctx.actor() == c.executor_actor || ctx.actor() == c.grader_actor {
        return Err(Error::Forbidden.into());
    }
    validate_sha256_hex(&c.environment_digest, "environment_digest")?;
    validate_sha256_hex(&c.rules_digest, "rules_digest")?;
    validate_sha256_hex(&c.tools_digest, "tools_digest")?;

    let Some(evaluator) = crate::development_evaluator::evaluator_by_name(&c.evaluator) else {
        return Err(invalid_field("evaluator"));
    };
    if evaluator.consumption != crate::development::CandidateConsumption::ProjectionConsumed {
        return Err(invalid_field("evaluator"));
    }
    if c.executor_actor == c.grader_actor {
        return Err(invalid_field("grader_actor"));
    }
    if c.proposer_actor == c.executor_actor || c.proposer_actor == c.grader_actor {
        return Err(invalid_field("proposer_actor"));
    }
    match (&c.task_selectors, &c.task_pool) {
        (Some(selectors), None) => {
            validate_development_control_selectors(selectors)?;
        }
        (None, Some(_)) => {
            return Err(invalid_field("task_pool"));
        }
        _ => {
            return Err(CommandError::refusal("invalid_input"));
        }
    }
    Ok(())
}

/// Collects verified `principals.worker.actor` values from formal hosts and
/// their witnessed principal-set observations in `ctx.namespace()` (plan2:D-98,
/// plan2:D-123). Unwitnessed or tampered observations are ignored (fail-closed).
async fn registered_formal_worker_actors_in_session(
    session: &mut Session,
    ctx: &Context,
) -> Result<BTreeSet<String>> {
    use crate::formal_authority::{
        HOST_SCHEMA, HOST_SCHEMA_V2, HOST_SCHEMA_V3, LoadedRegisteredFormalHost,
        PRINCIPAL_SET_OBSERVATION_SCHEMA_V2, PRINCIPALS_SCHEMA, RegisteredPrincipalSet,
        content_digest, require_content_witness,
    };

    let mut actors = BTreeSet::new();
    for schema in [HOST_SCHEMA, HOST_SCHEMA_V2, HOST_SCHEMA_V3] {
        for (host_id, host_body) in session.artifacts_by_schema(ctx, schema).await? {
            if require_content_witness(session, ctx, "artifact", &host_id, &host_body, Role::Admin)
                .await
                .is_err()
            {
                continue;
            }
            let Ok(host) = serde_json::from_value::<LoadedRegisteredFormalHost>(host_body) else {
                continue;
            };
            if host.id != host_id || host.namespace != ctx.namespace() {
                continue;
            }
            let obs_id = format!("formal-principals-{}", host.id);
            if !session
                .revocation_sources_live(
                    ctx,
                    &[
                        ("artifact".to_owned(), host_id.clone()),
                        ("artifact".to_owned(), obs_id.clone()),
                    ],
                )
                .await?
            {
                continue;
            }
            let Some(obs_body) = session.get::<Value>(ctx, "artifact", &obs_id).await? else {
                continue;
            };
            if require_content_witness(session, ctx, "artifact", &obs_id, &obs_body, Role::Admin)
                .await
                .is_err()
            {
                continue;
            }
            let Ok(host_digest) = fingerprint(&host) else {
                continue;
            };
            if obs_body.get("id").and_then(Value::as_str) != Some(obs_id.as_str())
                || obs_body.get("namespace").and_then(Value::as_str) != Some(ctx.namespace())
                || obs_body.get("host_digest").and_then(Value::as_str) != Some(host_digest.as_str())
            {
                continue;
            }
            let Some(principals_val) = obs_body.get("principals").cloned() else {
                continue;
            };
            let Ok(principals) = serde_json::from_value::<RegisteredPrincipalSet>(principals_val)
            else {
                continue;
            };
            if principals.schema_version != PRINCIPALS_SCHEMA {
                continue;
            }
            if let Some(serving_host) = host.serving() {
                if obs_body.get("schema_version").and_then(Value::as_str)
                    != Some(PRINCIPAL_SET_OBSERVATION_SCHEMA_V2)
                {
                    continue;
                }
                let serving = &serving_host.serving_principal;
                let Some(row) = session.object_row(ctx, "artifact", &obs_id).await? else {
                    continue;
                };
                if row.owner != serving.actor {
                    continue;
                }
                let Ok(obs_op) = fingerprint(&(ctx.namespace(), "artifact", obs_id.as_str()))
                    .map(|fp| format!("formal.serving.content.v1.{fp}"))
                else {
                    continue;
                };
                let Ok(obs_digest) = content_digest(&obs_body) else {
                    continue;
                };
                let Ok(obs_ent) =
                    fingerprint(&(ctx.namespace(), "artifact", obs_id.as_str(), obs_digest))
                else {
                    continue;
                };
                if !session
                    .has_role_audit_witness(ctx, Role::Worker, &obs_op, &obs_ent)
                    .await?
                {
                    continue;
                }
                if obs_body.get("serving_uid").and_then(Value::as_u64)
                    != Some(u64::from(serving.uid))
                    || obs_body
                        .get("serving_executable_digest")
                        .and_then(Value::as_str)
                        != Some(serving.code_digest.as_str())
                    || obs_body.get("serving_workspace").and_then(Value::as_str)
                        != Some(serving.workspace.as_str())
                    || obs_body
                        .get("serving_pid")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        == 0
                {
                    continue;
                }
                if principals.validate_serving_host(serving_host).is_err() {
                    continue;
                }
                actors.insert(principals.worker.actor);
            } else {
                if obs_body.get("schema_version").and_then(Value::as_str)
                    != Some("rsia.formal_principal_set_observation.v1")
                {
                    continue;
                }
                if require_content_witness(
                    session,
                    ctx,
                    "artifact",
                    &obs_id,
                    &obs_body,
                    Role::Evaluator,
                )
                .await
                .is_err()
                {
                    continue;
                }
                if obs_body.get("grader_uid").and_then(Value::as_u64)
                    != Some(u64::from(host.grader_uid))
                    || obs_body
                        .get("grader_executable_digest")
                        .and_then(Value::as_str)
                        != Some(host.grader_code_digest.as_str())
                    || obs_body.get("grader_workspace").and_then(Value::as_str)
                        != Some(host.grader_workspace.as_str())
                    || obs_body
                        .get("grader_pid")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        == 0
                {
                    continue;
                }
                let valid = if let Some(v2) = host.complete() {
                    principals.validate_complete_host(v2).is_ok()
                } else if let Some(v1) = host.legacy() {
                    principals.validate(v1).is_ok()
                } else {
                    false
                };
                if valid {
                    actors.insert(principals.worker.actor);
                }
            }
        }
    }
    Ok(actors)
}

async fn validate_development_control_actors_in_session(
    session: &mut Session,
    ctx: &Context,
    control: &DevelopmentControlSpec,
) -> std::result::Result<(), CommandError> {
    let formal_host_count = session.count_formal_host_registrations_instance().await?;
    if formal_host_count == 0 {
        if control.executor_actor != DEV_EXECUTOR_ACTOR {
            return Err(invalid_field("executor_actor"));
        }
        if control.grader_actor != DEV_GRADER_ACTOR {
            return Err(invalid_field("grader_actor"));
        }
        if control.proposer_actor != DEV_PROPOSER_ACTOR {
            return Err(invalid_field("proposer_actor"));
        }
        return Ok(());
    }
    if control.executor_actor != FORMAL_EXECUTOR_ACTOR {
        return Err(invalid_field("executor_actor"));
    }
    if control.grader_actor != FORMAL_GRADER_ACTOR {
        return Err(invalid_field("grader_actor"));
    }
    let worker_actors = registered_formal_worker_actors_in_session(session, ctx).await?;
    if !worker_actors.contains(&control.proposer_actor) {
        return Err(invalid_field("proposer_actor"));
    }
    Ok(())
}

async fn run_development_control_register(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: DevelopmentControlRegisterRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    use crate::development::model_projection::{
        MODEL_PROJECTION_TARGET, ModelProjectionControlV1, ModelProjectionTaskV1,
        register_model_projection_control_from_management_in_session,
    };
    use crate::development::projection::{
        CONFIG_PROJECTION_TARGET, ConfigProjectionControlV1, ConfigProjectionTaskV1,
        register_config_projection_control_from_management_in_session,
    };
    use evo_core::evaluation::config_precedence_generator::{
        build_descriptive_catalog, generate_case,
    };

    ctx.require(&[Role::Admin])?;
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        validate_development_control_submit_stateless(ctx, &request)
            .map_err(command_error_to_engine)?;
        validate_development_control_actors_in_session(&mut session, ctx, &request.control)
            .await
            .map_err(|err| match err {
                CommandError::Refusal { .. } => Error::Conflict(
                    "development control actors no longer match instance formal host state".into(),
                ),
                CommandError::Engine(e) => e,
            })?;
        let spec = &request.control;
        let selectors = spec
            .task_selectors
            .as_ref()
            .ok_or_else(|| Error::Invalid("missing task_selectors".into()))?;
        let parsed_selectors =
            validate_development_control_selectors(selectors).map_err(command_error_to_engine)?;
        let (profile, materials) = build_descriptive_catalog()?;
        let (control_digest, already_registered) = match spec.evaluator.as_str() {
            CONFIG_PROJECTION_TARGET => {
                let mut tasks = Vec::with_capacity(parsed_selectors.len());
                for (parsed, canonical_selector) in parsed_selectors {
                    let case = generate_case(parsed)?;
                    let cluster_id =
                        profile.registered_cluster_id_against(&materials, case.task_id())?;
                    tasks.push(ConfigProjectionTaskV1::registered(
                        cluster_id,
                        canonical_selector,
                    )?);
                }
                let record = ConfigProjectionControlV1::registered(
                    spec.id.clone(),
                    ctx.namespace().to_owned(),
                    spec.billing_scope.clone(),
                    spec.root_budget_id.clone(),
                    spec.executor_actor.clone(),
                    spec.grader_actor.clone(),
                    spec.proposer_actor.clone(),
                    spec.manifest_id.clone(),
                    tasks,
                    spec.environment_digest.clone(),
                    spec.rules_digest.clone(),
                    spec.tools_digest.clone(),
                    Vec::new(),
                    now()?,
                )?;
                register_config_projection_control_from_management_in_session(
                    &mut session,
                    ctx,
                    record,
                )
                .await?
            }
            MODEL_PROJECTION_TARGET => {
                let mut tasks = Vec::with_capacity(parsed_selectors.len());
                for (parsed, canonical_selector) in parsed_selectors {
                    let case = generate_case(parsed)?;
                    let cluster_id =
                        profile.registered_cluster_id_against(&materials, case.task_id())?;
                    tasks.push(ModelProjectionTaskV1::registered(
                        cluster_id,
                        canonical_selector,
                    )?);
                }
                let record = ModelProjectionControlV1::registered(
                    spec.id.clone(),
                    ctx.namespace().to_owned(),
                    spec.billing_scope.clone(),
                    spec.root_budget_id.clone(),
                    spec.executor_actor.clone(),
                    spec.grader_actor.clone(),
                    spec.proposer_actor.clone(),
                    spec.manifest_id.clone(),
                    tasks,
                    spec.environment_digest.clone(),
                    spec.rules_digest.clone(),
                    spec.tools_digest.clone(),
                    Vec::new(),
                    now()?,
                )?;
                register_model_projection_control_from_management_in_session(
                    &mut session,
                    ctx,
                    record,
                )
                .await?
            }
            _ => return Err(Error::Invalid("unsupported development evaluator".into())),
        };
        let step = if already_registered {
            "development_control_already_registered"
        } else {
            "development_control_registered"
        };
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: step.into(),
            result: Some(ManagementResultV2::DevelopmentControl(
                ManagementDevelopmentControlResultV2::DevelopmentControlRegistered {
                    control_id: spec.id.clone(),
                    control_digest,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_host_surface_register(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: HostSurfaceRegisterManagementRequest,
    control: &WorkerControl,
    approval_presence_provider: &ApprovalPresenceProvider,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut session = store.session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let (record, certification_id) = match &request.certification {
            None => {
                // Re-check uncertified registerability inside the write
                // transaction before writing (plan2:D-121 item 2).
                let (manifest, _) = evo_core::contract::host_surface_v2_from_source(
                    &request.source,
                    &request.registration,
                )?;
                crate::hosts::validate_registerable_host_v2(&manifest.host, &manifest.host_version)
                    .map_err(|_| {
                        Error::Conflict(crate::host_certification::HOST_SURFACE_REJECTED.into())
                    })?;
                let record =
                    crate::release_store::ReleaseStore::register_host_surface_from_source_in_session(
                        ctx,
                        &mut session,
                        &request.surface_id,
                        request.source,
                        request.registration,
                        request.predecessor_surface_id,
                    )
                    .await?;
                (record, None)
            }
            Some(cert_value) => {
                let approval_presence = (approval_presence_provider)();
                let (record, cert) =
                    crate::release_store::ReleaseStore::register_certified_host_surface_in_session(
                        ctx,
                        &mut session,
                        &request.surface_id,
                        request.source,
                        request.registration,
                        request.predecessor_surface_id,
                        cert_value,
                        approval_presence,
                        false,
                    )
                    .await?;
                (record, Some(cert.id))
            }
        };
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "host_surface_registered".into(),
            result: Some(ManagementResultV2::HostSurface(
                ManagementHostSurfaceResultV2::HostSurfaceRegistered {
                    surface_id: record.id,
                    host: record.manifest.host,
                    host_version: record.manifest.host_version,
                    manifest_digest: record.manifest_digest,
                    certification_id,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    match finished {
        Err(Error::Conflict(code))
            if code == crate::host_certification::HOST_SURFACE_REJECTED
                || code == crate::host_certification::HOST_CERTIFICATION_INVALID =>
        {
            drop(session);
            Ok(ObservedWorkerExit::BeforeCommitFailed(JobOutcome {
                state: ManagementJobState::Failed,
                step: "failed".into(),
                result: None,
                error_code: Some(code),
            }))
        }
        other => commit_management_outcome(session, claimed, other).await,
    }
}

async fn run_source_revoke(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: SourceRevokeManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut session = store.session().await?;
    let finished = async {
        // One transaction raises the watermark, writes the tombstone, the
        // pending cleanup row, its frontier and event, and the terminal job
        // state. Revoking an already revoked source writes nothing and returns
        // its existing cleanup job. No budget call is made, so the job has no
        // unresolved effect to drain.
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let source = evo_storage::lifecycle::TypedObjectRef {
            kind: match request.source_kind {
                ManagementRevocationSourceKind::Run => "run",
                ManagementRevocationSourceKind::Artifact => "artifact",
                ManagementRevocationSourceKind::MemoryRecord => "memory_record",
            }
            .into(),
            id: request.source_id,
        };
        let status = evo_storage::lifecycle::LifecycleStore::begin_revoke_in_session(
            ctx,
            &mut session,
            source,
            SOURCE_REVOKE_REASON,
            now()?,
        )
        .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "source_revoked".into(),
            result: Some(ManagementResultV2::Revocation(
                ManagementRevocationResultV2::SourceRevoked {
                    source_kind: request.source_kind,
                    source_id: status.source.id,
                    cleanup_job_id: status.job_id,
                    watermark_seq: status.watermark_seq,
                    cleanup_state: status.state,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

async fn run_cleanup_continue(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: CleanupContinueManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    // A cleanup page deletes local export directories and blobs with its rows.
    let mut session = store.registered_blob_write_session().await?;
    let finished = async {
        // Exactly one cleanup page and the terminal job state share one
        // transaction, so no page is ever partially committed. Succeeded means
        // this page committed; the result reports whether the cleanup is still
        // pending. An Admin page over a failed cleanup starts one new
        // verification round.
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let status = evo_storage::lifecycle::LifecycleStore::cleanup_step_in_session(
            ctx,
            store,
            &mut session,
            &request.cleanup_job_id,
            request.edge_page_limit,
            now()?,
        )
        .await?;
        // The stored cleanup row names one of the revocable kinds.
        let source_kind = match status.source.kind.as_str() {
            "run" => ManagementRevocationSourceKind::Run,
            "artifact" => ManagementRevocationSourceKind::Artifact,
            "memory_record" => ManagementRevocationSourceKind::MemoryRecord,
            _ => return Err(Error::Internal),
        };
        // A page that met an unknown scope commits the kernel's `failed`
        // state; the job reports the fixed code, never the kernel's
        // diagnostic text (it may quote stored schema strings).
        let failed = status.state == evo_storage::lifecycle::CleanupState::Failed;
        let outcome = JobOutcome {
            state: if failed {
                ManagementJobState::Blocked
            } else {
                ManagementJobState::Succeeded
            },
            step: "cleanup_continued".into(),
            result: Some(ManagementResultV2::Revocation(
                ManagementRevocationResultV2::CleanupContinued {
                    cleanup_job_id: status.job_id,
                    source_kind,
                    source_id: status.source.id,
                    watermark_seq: status.watermark_seq,
                    cleanup_state: status.state,
                    processed_nodes: status.processed_nodes,
                    pending_nodes: status.pending_nodes,
                },
            )),
            error_code: failed.then(|| "blocked_unknown_scope".into()),
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

/// Only a successful seed comparison class has a management wire value. The
/// error classes never reach a success result; an adapter that sees one refuses
/// instead of inventing a classification.
pub fn management_seed_classification(
    class: crate::seeds::SeedClass,
) -> Option<ManagementSeedClassification> {
    match class {
        crate::seeds::SeedClass::Unmodified => Some(ManagementSeedClassification::Unmodified),
        crate::seeds::SeedClass::LocallyEdited => Some(ManagementSeedClassification::LocallyEdited),
        crate::seeds::SeedClass::UpstreamNewer => Some(ManagementSeedClassification::UpstreamNewer),
        crate::seeds::SeedClass::BothChanged => Some(ManagementSeedClassification::BothChanged),
        crate::seeds::SeedClass::IdenticalToUpstream => {
            Some(ManagementSeedClassification::IdenticalToUpstream)
        }
        crate::seeds::SeedClass::SameNameDifferentPublisher
        | crate::seeds::SeedClass::MissingMarker
        | crate::seeds::SeedClass::CorruptBaseline
        | crate::seeds::SeedClass::Unknown => None,
    }
}

async fn run_seed_install(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: SeedInstallManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    // The transient controlled input is read and decoded before the job
    // transaction. It only selects one registered builtin catalog entry and
    // carries the source closure, environment material and compiler label.
    // Historical v1 blobs remain readable but cannot authorize a new write,
    // including when a queued install is resumed after an upgrade.
    let input = store
        .verified_blob_input(
            ctx,
            &request.install_input_blob_digest,
            crate::seeds::SEED_INSTALL_INPUT_MAX_BYTES,
        )
        .await?;
    let install_input = crate::seeds::decode_seed_install_input_v2(&input.bytes)?;
    // Publisher, asset id, kind, version, path, content digest and license are
    // derived from the compiled-in audited catalog; the wire cannot self-award
    // any of them.
    let entry = crate::seeds::builtin_entry_by_asset_id(&install_input.catalog_asset_id)?;
    let identity = crate::seeds::SeedIdentity {
        publisher: entry.publisher.clone(),
        asset_id: entry.asset_id.clone(),
        kind: entry.kind.clone(),
    };
    let mut session = store.registered_blob_write_session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        // Require the original input edge of this actor's accepted job, then
        // re-read under the held blob lock: the environment cannot be supplied
        // independently of the exact selector, compiler and source bytes.
        if !session
            .dependency_edges(ctx, "artifact", &current.private_input_ref)
            .await?
            .iter()
            .any(|(kind, id)| kind == "blob" && id == &request.install_input_blob_digest)
        {
            return Err(Error::NotFound);
        }
        let input_now = session
            .reverify_blob_input(
                ctx,
                &request.install_input_blob_digest,
                crate::seeds::SEED_INSTALL_INPUT_MAX_BYTES,
            )
            .await?;
        if input_now != input.bytes {
            return Err(Error::Conflict("seed install input changed".into()));
        }
        let environment_digest = install_input.environment.digest()?;
        // The three referenced material blobs come from the server-derived
        // namespace paths (`blobs/<hash(namespace)>/<digest>`); each must be
        // exactly one registered I0 content. The kernel then re-checks the
        // catalog identity before it publishes any byte.
        let mut material = Vec::with_capacity(3);
        for digest in [
            &request.baseline_blob_digest,
            &request.local_blob_digest,
            &request.upstream_blob_digest,
        ] {
            let bytes = session
                .reverify_blob_input(ctx, digest, crate::packages::MAX_FILE as usize)
                .await?;
            if hash(&bytes) != entry.content_sha256 {
                return Err(Error::Invalid("seed_catalog_mismatch".into()));
            }
            material.push(bytes);
        }
        let upstream_bytes = material.pop().ok_or(Error::Internal)?;
        let local_bytes = material.pop().ok_or(Error::Internal)?;
        let baseline_bytes = material.pop().ok_or(Error::Internal)?;
        let seed_request = crate::seeds::InstallCurrentSeedRequest {
            request_key: request.request_key.clone(),
            baseline_identity: Some(identity.clone()),
            local_identity: Some(identity),
            local_marked: true,
            baseline_bytes: Some(baseline_bytes),
            local_bytes: Some(local_bytes),
            upstream: Some(crate::seeds::SeedUpstream {
                path: entry.path.clone(),
                content_digest: entry.content_sha256.clone(),
                bytes: upstream_bytes,
            }),
            environment_digest,
            source_refs: install_input.source_refs.clone(),
            compiler_version: install_input.compiler_version.clone(),
            confirmed_bytes: None,
        };
        // Prepared, the three registered blobs, Installed, the edges, the
        // audits and the terminal job state share this one transaction.
        let installed = crate::seeds::PersistentSeedStore::install_in_session(
            ctx,
            &mut session,
            seed_request,
            true,
        )
        .await?;
        let classification = management_seed_classification(installed.class)
            .ok_or_else(|| Error::Invalid("seed_comparison_unknown".into()))?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: if installed.replayed_installed {
                "seed_install_replayed".into()
            } else {
                "seed_installed".into()
            },
            result: Some(ManagementResultV2::Seed(
                ManagementSeedResultV2::SeedInstalled {
                    install_id: installed.install_id.clone(),
                    classification,
                    baseline_digest: installed.baseline_digest.clone(),
                    local_digest: installed.local_digest.clone(),
                    upstream_digest: installed.upstream_digest.clone(),
                    staged_asset_id: installed.staged_asset_id.clone(),
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

/// `seed.reset_stage`: the staged asset, its edge, its audit record and the
/// terminal job state share one registered write session. The handler
/// requires Admin and the kernel reads the install and the live run inside
/// that session.
async fn run_seed_reset_stage(
    ctx: &Context,
    store: &Store,
    claimed: ManagementJobV2,
    request: SeedResetStageManagementRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    ctx.require(&[Role::Admin])?;
    let mut session = store.registered_blob_write_session().await?;
    let finished = async {
        let mut current = begin_management_step(ctx, &mut session, &claimed, control).await?;
        let staged = crate::seeds::PersistentSeedStore::stage_reset_managed_in_session(
            ctx,
            &mut session,
            &request.install_id,
            &request.request_key,
            &request.run_id,
            &current.private_input_ref,
        )
        .await?;
        let outcome = JobOutcome {
            state: ManagementJobState::Succeeded,
            step: "seed_reset_staged".into(),
            result: Some(ManagementResultV2::Seed(
                ManagementSeedResultV2::SeedResetStaged {
                    install_id: request.install_id,
                    staged_asset_id: staged.id,
                    baseline_digest: staged.payload.baseline_digest,
                },
            )),
            error_code: None,
        };
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        Ok::<JobOutcome, Error>(outcome)
    }
    .await;
    commit_management_outcome(session, claimed, finished).await
}

fn import_management_result_state(
    state: crate::import::ImportResultState,
) -> ManagementImportResultState {
    match state {
        crate::import::ImportResultState::Complete => ManagementImportResultState::Complete,
        crate::import::ImportResultState::Partial => ManagementImportResultState::Partial,
        crate::import::ImportResultState::Failed => ManagementImportResultState::Failed,
    }
}

async fn run_replay(
    ctx: &Context,
    store: &Store,
    job: &mut ManagementJobV2,
    request: ReplayRunRequest,
    control: &WorkerControl,
) -> Result<()> {
    checkpoint_claim(ctx, store, job, "before_replay_run", control).await?;
    let stored = crate::replay::run_and_persist_pool_replay(
        ctx,
        store,
        &request.pool_digest,
        request.partition,
        &request.policy,
        &request.profile,
        &request.caps,
    )
    .await?;
    job.state = ManagementJobState::Succeeded;
    job.step = "replay_stored".into();
    job.result = Some(ManagementResultV2::Original(
        ManagementResult::ReplayStored {
            report_id: stored.report_id,
            pool_digest: stored.pool_digest,
            semantic_reports_digest: stored.semantic_reports_digest,
        },
    ));
    Ok(())
}

async fn run_curriculum_step(
    ctx: &Context,
    store: &Store,
    job: &mut ManagementJobV2,
    request: CurriculumStepRequest,
    control: &WorkerControl,
) -> Result<()> {
    checkpoint_claim(ctx, store, job, "before_curriculum_step", control).await?;
    let coordinator = crate::curriculum::PersistentCurriculumCoordinator::new(
        store.clone(),
        ctx.clone(),
        ctx.actor(),
    )?;
    // The management job id is the idempotency key: a crash re-run of the
    // same job reloads the recorded probe job instead of re-triggering.
    let probe = coordinator
        .schedule_probe_idempotent(
            &job.id,
            &request.profile_id,
            &request.state_id,
            request.root_budget_limit_micros,
        )
        .await?;
    job.state = ManagementJobState::Succeeded;
    job.step = "probe_scheduled".into();
    job.result = Some(ManagementResultV2::Original(
        ManagementResult::ProbeScheduled {
            probe_job_id: probe.id,
            trigger_digest: probe.trigger_digest,
            terminal: probe.terminal,
        },
    ));
    Ok(())
}

async fn run_exploration_start(
    ctx: &Context,
    store: &Store,
    mut job: ManagementJobV2,
    request: ExplorationStartRequest,
    control: &WorkerControl,
) -> Result<ObservedWorkerExit> {
    checkpoint_claim(ctx, store, &job, "before_exploration_start", control).await?;
    let coordinator =
        crate::exploration::PersistentCoordinator::new(store.clone(), ctx.clone(), ctx.actor())?;
    let world_id = request.world.id.clone();
    let context_signature = request.world.context_signature.clone();
    // Registration is idempotent on the world's immutable registration facts and
    // on the budget it was registered with: a crash re-run of this job, or the
    // same world under another request key, converges on the world it already
    // persisted (plan §6.7.4) instead of failing on its own earlier commit, also
    // after the world dispatched.
    match coordinator
        .register_world_idempotent(request.world.clone())
        .await
    {
        Ok(_) => {}
        // Storage/clock errors do not establish the transaction's outcome.
        Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
        Err(error) => {
            // Every business write of this non-dispatching producer is in this
            // transaction. A business refusal rolled it back, even if another
            // job's stored world cannot pass a later observation read.
            return execution_outcome(job, Err(error)).map(ObservedWorkerExit::BeforeCommitFailed);
        }
    }
    // The first decision is a pure function over the empty prefix of the world as
    // requested (plan §7.1), not the live decision: once a dispatch moved the
    // stored world on, the live decision is another one. No node is dispatched
    // by the management adapter.
    let decision = crate::exploration::first_decision(&request.world)?;
    if decision.world_id != world_id {
        return Err(Error::Conflict(
            "exploration decision belongs to a different world".into(),
        ));
    }
    job.state = ManagementJobState::Succeeded;
    job.step = "exploration_started".into();
    job.result = Some(ManagementResultV2::Original(
        ManagementResult::ExplorationStarted {
            world_id,
            context_signature,
            prefix_digest: decision.prefix_digest,
            legal_actions_digest: decision.legal_actions_digest,
            policy_digest: decision.policy_digest,
            caps_digest: decision.caps_digest,
            action: decision.action,
        },
    ));
    execution_outcome(job, Ok(())).map(ObservedWorkerExit::Completed)
}

fn validate_request_authority(ctx: &Context, request: &ParsedRequest) -> Result<()> {
    match request {
        ParsedRequest::ExperimentRegister(request) => {
            if request.control.evaluator_actor != ctx.actor()
                || request.holdout.registration_id != request.control.id
            {
                return Err(Error::Forbidden);
            }
        }
        ParsedRequest::ExperimentRegisterCurrent(request) => {
            if request.control.evaluator_actor != ctx.actor()
                || request.holdout.registration_id != request.control.id
            {
                return Err(Error::Forbidden);
            }
        }
        ParsedRequest::OptimizationStep(_)
        | ParsedRequest::OptimizationStepV2(_)
        | ParsedRequest::BackupCreate(_)
        | ParsedRequest::ReplayRun(_)
        | ParsedRequest::CurriculumStep(_)
        | ParsedRequest::ExplorationStart(_)
        | ParsedRequest::BudgetRootAuthorize(_)
        | ParsedRequest::BudgetStagePlanBind(_)
        | ParsedRequest::BudgetCallsListOpen(_)
        | ParsedRequest::BudgetCallReconcile(_) => {
            ctx.require(&[Role::Admin])?;
        }
        ParsedRequest::ImportRegister(request) => {
            ctx.require(&[Role::Admin])?;
            validate_import_register_request(request)?;
        }
        ParsedRequest::ImportExecute(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.selection_id)?;
        }
        ParsedRequest::AssetStage(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.request_key)?;
            crate::packages::validate_digest(&request.input_blob_digest, "asset stage input blob")?;
        }
        ParsedRequest::AssetAbort(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.staged_asset_id)?;
        }
        ParsedRequest::AssetHandoff(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.staged_asset_id)?;
            identifier(&request.candidate_id)?;
        }
        ParsedRequest::ExportPrepare(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.staged_asset_id)?;
        }
        ParsedRequest::ExportComplete(request) | ParsedRequest::ExportAbort(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.export_id)?;
        }
        ParsedRequest::MonitoringDriftRecord(request) => {
            ctx.require(&[Role::Admin])?;
            for value in [
                &request.previous_environment_id,
                &request.current_environment_id,
                &request.scope_id,
            ] {
                identifier(value)?;
            }
            if request.reason.is_empty() || request.reason.len() > 512 {
                return Err(Error::Invalid("drift reason must be 1..=512 bytes".into()));
            }
        }
        ParsedRequest::ConsolidationTrigger(request) => {
            ctx.require(&[Role::Admin])?;
            // The ids below become dependency rows at submit; the remaining
            // fields are checked by the cycle close before its first write.
            identifier(&request.report_fact_id)?;
            identifier(&request.environment_id)?;
            for source_id in &request.source_ids {
                identifier(source_id)?;
            }
        }
        ParsedRequest::SourceRevoke(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.source_id)?;
        }
        ParsedRequest::CleanupContinue(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.cleanup_job_id)?;
            if request.edge_page_limit == 0
                || request.edge_page_limit > evo_storage::lifecycle::MAX_CLEANUP_EDGE_PAGE
            {
                return Err(Error::Invalid(
                    "cleanup edge page limit must be 1..=1000".into(),
                ));
            }
        }
        ParsedRequest::DevelopmentProbeComposeEnable(request) => {
            ctx.require(&[Role::Admin])?;
            validate_probe_compose_token(&request.e07_record_id, "e07_record_id", 256)?;
            if !request.e07_record_id.starts_with("E07.") {
                return Err(Error::Invalid(
                    "e07_record_id must reference an E07 verification record".into(),
                ));
            }
            validate_sha256_hex(&request.plan_sha256, "plan_sha256")?;
            validate_sha256_hex(&request.runner_contract_digest, "runner_contract_digest")?;
            validate_probe_compose_token(
                &request.implementation_version,
                "implementation_version",
                128,
            )?;
            validate_probe_compose_token(&request.ledger_entry, "ledger_entry", 256)?;
            if request.max_candidates_per_step == 0
                || request.max_candidates_per_step > evo_core::optimization::MAX_SUGGESTIONS as u32
            {
                return Err(Error::Invalid(
                    "max_candidates_per_step must be within 1..=8".into(),
                ));
            }
            if request.repeat_count == 0 || request.repeat_count > 16 {
                return Err(Error::Invalid("repeat_count must be within 1..=16".into()));
            }
            if request.budget_cap_micros == 0 {
                return Err(Error::Invalid(
                    "budget_cap_micros must be greater than zero".into(),
                ));
            }
        }
        ParsedRequest::DevelopmentProbeComposeDisable(request) => {
            ctx.require(&[Role::Admin])?;
            validate_probe_compose_token(&request.reason, "reason", 512)?;
            if let Some(ledger_entry) = &request.ledger_entry {
                validate_probe_compose_token(ledger_entry, "ledger_entry", 256)?;
            }
            if let Some(withdrawn_record_id) = &request.withdrawn_record_id {
                validate_probe_compose_token(withdrawn_record_id, "withdrawn_record_id", 256)?;
            }
        }
        ParsedRequest::DevelopmentControlRegister(request) => {
            validate_development_control_submit_stateless(ctx, request)
                .map_err(command_error_to_engine)?;
        }
        ParsedRequest::HostSurfaceRegister(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.surface_id)?;
            if request.surface_id == evo_storage::INSTANCE_KIND_RECORD_ID {
                return Err(Error::Invalid("surface_id is reserved".into()));
            }
            if let Some(predecessor) = &request.predecessor_surface_id {
                identifier(predecessor)?;
            }
            // Syntactically validate source envelope + registration shape
            // before opening a session (400 invalid_input, zero writes).
            let _ = evo_core::contract::host_surface_v2_from_source(
                &request.source,
                &request.registration,
            )?;
        }
        ParsedRequest::MemoryRecordsArchive(request) => {
            memory_records_archive::validate(ctx, request)?;
        }
        ParsedRequest::MemoryCleanupRun(request) => {
            memory_cleanup::validate(ctx, request)?;
        }
        ParsedRequest::SeedInstall(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.request_key)?;
            for digest in [
                &request.install_input_blob_digest,
                &request.baseline_blob_digest,
                &request.local_blob_digest,
                &request.upstream_blob_digest,
            ] {
                crate::packages::validate_digest(digest, "seed install blob")?;
            }
        }
        ParsedRequest::SeedResetStage(request) => {
            ctx.require(&[Role::Admin])?;
            identifier(&request.request_key)?;
            // These ids identify the install and its environment snapshot.
            // The kernel judges their identity and live authority.
            identifier(&request.install_id)?;
            identifier(&request.run_id)?;
        }
        ParsedRequest::TraceExportPrepare(request) => {
            ctx.require(&[Role::Admin])?;
            validate_trace_export_prepare_request(request)?;
        }
        ParsedRequest::TraceExportPublish(request) => {
            ctx.require(&[Role::Admin])?;
            validate_trace_export_publish_request(request)?;
        }
        ParsedRequest::ServiceRegister(request) => {
            ctx.require(&[Role::Admin])?;
            let parsed =
                crate::service_registration::parse_service_register_request(&request.payload)?;
            if parsed.request_key() != request.request_key {
                return Err(Error::Invalid("invalid_input".into()));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Trace export identifiers are exact single-segment identifiers: an `id` of
/// the caller's choosing with no dotted or colon-separated compound inside.
fn trace_export_segment_identifier(value: &str) -> Result<()> {
    identifier(value)?;
    if value.contains(['.', ':']) {
        return Err(Error::Invalid(
            "trace export identifiers are single segment".into(),
        ));
    }
    Ok(())
}

fn validate_trace_export_prepare_request(request: &TraceExportPrepareRequest) -> Result<()> {
    trace_export_segment_identifier(&request.export_id)?;
    if request.source_ids.is_empty() || request.source_ids.len() > crate::packages::MAX_FILES - 2 {
        return Err(Error::Invalid(
            "trace export source count is invalid".into(),
        ));
    }
    let mut seen = BTreeSet::new();
    for id in &request.source_ids {
        trace_export_segment_identifier(id)?;
        if !seen.insert(id.as_str()) {
            return Err(Error::Invalid("duplicate trace export source".into()));
        }
    }
    Ok(())
}

fn validate_trace_export_publish_request(request: &TraceExportPublishRequest) -> Result<()> {
    trace_export_segment_identifier(&request.export_id)?;
    crate::packages::validate_digest(&request.candidate_digest, "trace export candidate digest")
}

fn validate_import_register_request(request: &ImportRegisterManagementRequest) -> Result<()> {
    identifier(&request.request_key)?;
    if request.sources.is_empty()
        || request.sources.len() > evo_core::evidence::MAX_DISCOVERED_FILES
    {
        return Err(Error::Invalid("import requires 1..=200 sources".into()));
    }
    let mut seen = BTreeSet::new();
    for source in &request.sources {
        identifier(&source.source_id)?;
        crate::packages::validate_digest(&source.blob_digest, "import blob digest")?;
        if !seen.insert(source.source_id.as_str()) {
            return Err(Error::Conflict("duplicate import source id".into()));
        }
    }
    Ok(())
}

/// Why a job's private input could not be turned into a request.
#[derive(Debug)]
enum InputFault {
    /// The revocation cleanup replaced the input with an `rsia.redacted.v1`
    /// tombstone: a source of the request was revoked (plan §11.5). Expected
    /// after a revocation, not corruption.
    Redacted { id: String },
    /// Anything else: absent, damaged, differing from its job, not decodable.
    Other(Error),
}

impl From<Error> for InputFault {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

impl InputFault {
    /// The error a caller reports. A redacted input is a `Conflict` that names
    /// the input and the revocation, never `Internal`.
    fn into_error(self) -> Error {
        match self {
            Self::Redacted { id } => redacted_input_error(&id),
            Self::Other(error) => error,
        }
    }

    /// The `error_code` a job that hit this fault is recorded with.
    fn error_code(&self) -> &'static str {
        match self {
            Self::Redacted { .. } => SOURCE_REVOKED_CODE,
            Self::Other(error) => error_code(error),
        }
    }
}

fn redacted_input_error(id: &str) -> Error {
    Error::Conflict(format!(
        "management private input {id} was redacted because its source was revoked"
    ))
}

/// The stored body of a job's private input, `None` when it is absent.
///
/// The body is read as plain JSON so that the two expected shapes (the input
/// itself, or the cleanup's tombstone in its place) are told apart before any
/// typed decoding; the tombstone is not an input, and decoding it as one would
/// surface as `Internal` and raise the storage layer's "database operation
/// failed" error log for an expected state.
async fn private_input_body_ref(
    ctx: &Context,
    store: &Store,
    private_input_ref: &str,
) -> Result<Option<Value>> {
    let mut session = store.session().await?;
    let result = private_input_body_in_session(ctx, &mut session, private_input_ref).await?;
    session.commit().await?;
    Ok(result)
}

async fn private_input_body_in_session(
    ctx: &Context,
    session: &mut Session,
    private_input_ref: &str,
) -> Result<Option<Value>> {
    let Some(row) = session
        .object_row(ctx, "artifact", private_input_ref)
        .await?
    else {
        return Ok(None);
    };
    if row.owner != ctx.actor() {
        return Err(Error::NotFound);
    }
    let value = evo_storage::lifecycle::parse_strict_json(&row.body)
        .map_err(|_| Error::Invalid("management_private_input_invalid_json".into()))?;
    Ok(Some(value))
}

fn is_redacted(body: &Value) -> bool {
    body.get("schema_version").and_then(Value::as_str) == Some(REDACTED_SCHEMA)
}

/// `Conflict` when the job's private input was redacted by the cleanup. An
/// absent or ordinary input passes: this gate names one expected state and
/// decides nothing else.
async fn ensure_private_input_not_redacted_record(
    ctx: &Context,
    store: &Store,
    job: &VersionedManagementJob,
) -> Result<()> {
    match private_input_body_ref(ctx, store, job.identity().private_input_ref).await? {
        Some(body) if is_redacted(&body) => {
            Err(redacted_input_error(job.identity().private_input_ref))
        }
        _ => Ok(()),
    }
}

async fn load_private_request_record(
    ctx: &Context,
    store: &Store,
    job: &VersionedManagementJob,
) -> std::result::Result<ParsedRequest, InputFault> {
    let identity = job.identity();
    let body = private_input_body_ref(ctx, store, identity.private_input_ref)
        .await?
        .ok_or(Error::NotFound)?;
    if is_redacted(&body) {
        return Err(InputFault::Redacted {
            id: identity.private_input_ref.into(),
        });
    }
    Ok(decode_private_request_fields(
        body,
        identity.private_input_ref,
        identity.operation,
        identity.payload_digest,
    )?)
}

async fn load_private_request(
    ctx: &Context,
    store: &Store,
    job: &ManagementJobV2,
) -> std::result::Result<ParsedRequest, InputFault> {
    let body = private_input_body_ref(ctx, store, &job.private_input_ref)
        .await?
        .ok_or(Error::NotFound)?;
    if is_redacted(&body) {
        return Err(InputFault::Redacted {
            id: job.private_input_ref.clone(),
        });
    }
    Ok(decode_private_request(body, job)?)
}

async fn load_private_input(
    ctx: &Context,
    store: &Store,
    job: &ManagementJobV2,
) -> std::result::Result<LoadedPrivateRequest, InputFault> {
    let body = private_input_body_ref(ctx, store, &job.private_input_ref)
        .await?
        .ok_or(Error::NotFound)?;
    if is_redacted(&body) {
        return Err(InputFault::Redacted {
            id: job.private_input_ref.clone(),
        });
    }
    Ok(decode_private_input(body, job)?)
}

fn decode_private_input(body: Value, job: &ManagementJobV2) -> Result<LoadedPrivateRequest> {
    decode_private_input_fields(
        body,
        &job.private_input_ref,
        &job.operation,
        &job.payload_digest,
    )
}

fn is_valid_step_control_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("devstepctl-") else {
        return false;
    };
    rest.len() == 32
        && rest
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

fn decode_private_input_fields(
    body: Value,
    private_input_ref: &str,
    operation: &str,
    payload_digest: &str,
) -> Result<LoadedPrivateRequest> {
    let schema_version = body
        .get("schema_version")
        .and_then(Value::as_str)
        .unwrap_or("");
    if schema_version == INPUT_SCHEMA_V2 {
        let private: PrivateManagementInputV2 = serde_json::from_value(body).map_err(|_| {
            Error::Conflict("stored management private input v2 does not decode".into())
        })?;
        if private.id != private_input_ref
            || private.schema_version != INPUT_SCHEMA_V2
            || private.operation != operation
            || private.payload_digest != payload_digest
        {
            return Err(Error::Conflict(
                "private management input differs from job".into(),
            ));
        }
        let request: ParsedRequest = serde_json::from_value(private.payload)
            .map_err(|_| Error::Invalid("invalid persisted management input".into()))?;
        if fingerprint(&request)? != payload_digest {
            return Err(Error::Conflict(
                "persisted management payload digest changed".into(),
            ));
        }
        return match (operation, &request) {
            ("optimization.step", ParsedRequest::OptimizationStepV2(step_v2)) => {
                let Some(step_control_id) = private.step_control_id else {
                    return Err(Error::Conflict(
                        "required development step control is missing".into(),
                    ));
                };
                if !is_valid_step_control_id(&step_control_id) {
                    return Err(Error::Conflict(
                        "invalid development step control identifier".into(),
                    ));
                }
                let derived: crate::compiler_derivation::OptimizationStepDerivedV2 =
                    serde_json::from_value(private.derived).map_err(|_| {
                        Error::Conflict(
                            "private management input v2 derived state is corrupt".into(),
                        )
                    })?;
                derived.parent.validate().map_err(|_| {
                    Error::Conflict("private management input v2 parent is invalid".into())
                })?;
                if derived.compiler.expected_parent_strategy_digest.is_some()
                    || derived.compiler.profile.id != step_v2.profile_id
                    || !derived.compiler.profile.evolution_enabled
                    || derived.compiler.purpose != evo_core::evidence::Purpose::Development
                {
                    return Err(Error::Conflict(
                        "private management input v2 compiler derivation is invalid".into(),
                    ));
                }
                let loaded = LoadedOptimizationStepV2 {
                    request: (**step_v2).clone(),
                    step_control_id,
                    derived,
                };
                Ok(LoadedPrivateRequest {
                    request,
                    optimization_v2: Some(Box::new(loaded)),
                })
            }
            _ => Err(Error::Conflict(
                "private management input v2 does not match operation".into(),
            )),
        };
    }
    let private: PrivateManagementInput = match serde_json::from_value(body) {
        Ok(private) => private,
        Err(error) => {
            tracing::error!(%error, id = %private_input_ref, "stored management private input does not decode");
            return Err(Error::Internal);
        }
    };
    if private.id != private_input_ref
        || private.schema_version != INPUT_SCHEMA
        || private.operation != operation
        || private.payload_digest != payload_digest
    {
        return Err(Error::Conflict(
            "private management input differs from job".into(),
        ));
    }
    let request: ParsedRequest = serde_json::from_value(private.payload)
        .map_err(|_| Error::Invalid("invalid persisted management input".into()))?;
    if matches!(&request, ParsedRequest::OptimizationStepV2(_)) {
        return Err(Error::Conflict(
            "v2 optimization request stored under v1 private input".into(),
        ));
    }
    if fingerprint(&request)? != payload_digest {
        return Err(Error::Conflict(
            "persisted management payload digest changed".into(),
        ));
    }
    Ok(LoadedPrivateRequest {
        request,
        optimization_v2: None,
    })
}

/// Decodes and cross-checks a stored (not redacted) private input against its job.
fn decode_private_request(body: Value, job: &ManagementJobV2) -> Result<ParsedRequest> {
    decode_private_request_fields(
        body,
        &job.private_input_ref,
        &job.operation,
        &job.payload_digest,
    )
}

// Both raw versioned reads use the same original private-input/ParsedRequest
// verifier, without converting an admitted job back through Value or inventing
// a v1 job under the new schema.
fn decode_private_request_fields(
    body: Value,
    private_input_ref: &str,
    operation: &str,
    payload_digest: &str,
) -> Result<ParsedRequest> {
    decode_private_input_fields(body, private_input_ref, operation, payload_digest)
        .map(|loaded| loaded.request)
}

fn same_claim_fields(current: &ManagementJobV2, claimed: &ManagementJobV2) -> bool {
    current.id == claimed.id
        && current.owner_actor == claimed.owner_actor
        && current.owner_role == claimed.owner_role
        && current.operation == claimed.operation
        && current.request_key == claimed.request_key
        && current.payload_digest == claimed.payload_digest
        && current.private_input_ref == claimed.private_input_ref
        && current.generation == claimed.generation
        && current.lease_token == claimed.lease_token
}

async fn begin_management_step(
    ctx: &Context,
    session: &mut Session,
    claimed: &ManagementJobV2,
    control: &WorkerControl,
) -> Result<ManagementJobV2> {
    let record = load_job_record_in_session(ctx, session, &claimed.id).await?;
    if is_terminal(record.identity().state) {
        return Err(Error::Conflict("management job lease fence changed".into()));
    }
    let current = record.into_unfinished_v2()?;
    // Multi-page memory maintenance jobs record committed pages atomically in
    // `current.result`; when `cancel_job_atomic` moves such a running job to
    // `Draining` with `cancel_requested = true`, surface `Error::Cancelled`
    // before `ensure_fence` rejects `state != Running` so the worker closes on
    // `Cancelled` with its partial result intact.
    if current.cancel_requested
        && matches!(
            current.operation.as_str(),
            "memory.cleanup.run" | "memory.records.archive"
        )
        && current.state == ManagementJobState::Draining
        && same_claim_fields(&current, claimed)
    {
        return Err(Error::Cancelled);
    }
    ensure_fence(&current, claimed)?;
    control.admit_step()?;
    if current.cancel_requested {
        return Err(Error::Cancelled);
    }
    let body = private_input_body_in_session(ctx, session, &current.private_input_ref)
        .await?
        .ok_or(Error::NotFound)?;
    if is_redacted(&body) {
        return Err(redacted_input_error(&current.private_input_ref));
    }
    let loaded = decode_private_input(body, &current)?;
    validate_request_authority(ctx, &loaded.request)?;
    let dependencies = private_dependencies_for_loaded(ctx, session, &loaded).await?;
    if current.operation == "optimization.step" {
        if crate::revocation_gate::judge_upstream(ctx, session, &dependencies)
            .await?
            .is_some()
            || !session.revocation_sources_live(ctx, &dependencies).await?
        {
            return Err(Error::Conflict(SOURCE_REVOKED_CODE.into()));
        }
        if let Some(v2) = &loaded.optimization_v2 {
            crate::step_control::load_required_step_control_in_session(
                session,
                ctx,
                &v2.step_control_id,
                crate::step_control::ControlReadMode::RequireLiveSources,
            )
            .await?;
            crate::step_control::check_control_current_build_in_session(
                session,
                ctx,
                &v2.step_control_id,
            )
            .await?;
        }
    } else {
        ensure_dependencies_live(ctx, session, &dependencies).await?;
    }
    Ok(current)
}

async fn reload_same_claim_after_write(
    ctx: &Context,
    session: &mut Session,
    claimed: &ManagementJobV2,
) -> Result<ManagementJobV2> {
    let record = load_job_record_in_session(ctx, session, &claimed.id).await?;
    if is_terminal(record.identity().state) {
        return Err(Error::Conflict("management job lease fence changed".into()));
    }
    let current = record.into_unfinished_v2()?;
    if !same_claim_fields(&current, claimed) {
        return Err(Error::Conflict("management job lease fence changed".into()));
    }
    Ok(current)
}

async fn checkpoint_claim(
    ctx: &Context,
    store: &Store,
    claimed: &ManagementJobV2,
    step: &str,
    control: &WorkerControl,
) -> Result<()> {
    let mut session = store.session().await?;
    let mut current = begin_management_step(ctx, &mut session, claimed, control).await?;
    current.step = step.into();
    put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
    session
        .audit(ctx, "management.job.checkpoint", &current.id)
        .await?;
    session.commit().await
}

#[derive(Clone)]
struct OwnedOptimizationCall {
    reference: ManagementOptimizationCallRef,
    call: evo_storage::budget::BudgetCallRecord,
}

struct OptimizationAccounting {
    /// Registered calls whose ledger row holds what was registered.
    calls: Vec<OwnedOptimizationCall>,
    /// Rows of the job's group that no registration accounts for.
    foreign: Vec<(evo_storage::budget::BudgetCallRecord, Option<Vec<String>>)>,
    /// Registered calls the ledger does not hold.
    missing: Vec<(ManagementOptimizationCallRef, Option<Vec<String>>)>,
    terminal: Option<crate::optimization::StageFact>,
    compiled: Vec<crate::optimization::StageFact>,
    historical_compiled: Vec<ManagementOptimizationStageRef>,
    historical_terminal: bool,
    known_none: bool,
}

/// A reservation that never left and whose lease has run out. The lease still
/// covers its last instant.
fn expired_undispatched_reservation(call: &evo_storage::budget::BudgetCallRecord, at: i64) -> bool {
    call.state == evo_storage::budget::BudgetCallState::Reserved
        && call.dispatch_id.is_none()
        && at > call.lease_until
}

fn ledger_row_open(call: &evo_storage::budget::BudgetCallRecord) -> bool {
    matches!(
        call.state,
        evo_storage::budget::BudgetCallState::Reserved
            | evo_storage::budget::BudgetCallState::Dispatched
            | evo_storage::budget::BudgetCallState::Uncertain
    ) || (call.dispatch_id.is_some() && !call.execution_closed)
}

impl OptimizationAccounting {
    /// The ledger rows of the group are exactly the registered calls.
    fn balanced(&self) -> bool {
        self.foreign.is_empty() && self.missing.is_empty()
    }
    fn rows(&self) -> impl Iterator<Item = &evo_storage::budget::BudgetCallRecord> {
        let owned = self.calls.iter().map(|owned| &owned.call);
        owned.chain(self.foreign.iter().map(|(call, _)| call))
    }
    fn pending(&self) -> bool {
        self.calls.iter().any(|owned| ledger_row_open(&owned.call))
    }
    fn dispatched(&self) -> bool {
        self.calls
            .iter()
            .any(|owned| owned.call.dispatch_id.is_some())
    }
    fn has_business_side_effect(&self) -> bool {
        self.dispatched() || !self.compiled.is_empty() || !self.historical_compiled.is_empty()
    }
    fn views(&self) -> Vec<ManagementFeeCallView> {
        self.calls
            .iter()
            .map(|owned| ManagementFeeCallView {
                billing_scope: owned.call.billing_scope.clone(),
                call_id: owned.call.call_id.clone(),
                state: owned.call.state,
                actual_cost_micros: owned.call.actual_cost_micros,
                reserved_micros: owned.call.reserved_micros,
                actual_currency: owned.call.actual_currency.clone(),
                actual_pricing_version: owned.call.actual_pricing_version.clone(),
                execution_closed: owned.call.execution_closed,
            })
            .collect()
    }
    fn pending_views(&self) -> Vec<ManagementFeeCallView> {
        self.calls
            .iter()
            .filter(|owned| ledger_row_open(&owned.call))
            .map(|owned| ManagementFeeCallView {
                billing_scope: owned.call.billing_scope.clone(),
                call_id: owned.call.call_id.clone(),
                state: owned.call.state,
                actual_cost_micros: owned.call.actual_cost_micros,
                reserved_micros: owned.call.reserved_micros,
                actual_currency: owned.call.actual_currency.clone(),
                actual_pricing_version: owned.call.actual_pricing_version.clone(),
                execution_closed: owned.call.execution_closed,
            })
            .collect()
    }
}

type LedgerRows = BTreeMap<(String, String), evo_storage::budget::BudgetCallRecord>;

/// Every ledger row of one job's dispatch group, keyed by (billing scope, call id).
async fn optimization_group_rows(
    ctx: &Context,
    session: &mut Session,
    episode: &str,
) -> Result<LedgerRows> {
    let mut rows = LedgerRows::new();
    for scope in session.budget_call_scopes_for_group(ctx, episode).await? {
        for call in session.budget_calls_for_group(ctx, &scope, episode).await? {
            rows.insert((call.billing_scope.clone(), call.call_id.clone()), call);
        }
    }
    Ok(rows)
}

/// The row of a registered call: from the group, else by its own key. A row
/// that left the group or the namespace is still that call, with different
/// content, and not a missing one.
async fn registered_row(
    ctx: &Context,
    session: &mut Session,
    rows: &mut LedgerRows,
    reference: &ManagementOptimizationCallRef,
) -> Result<Option<evo_storage::budget::BudgetCallRecord>> {
    let key = (reference.billing_scope.clone(), reference.call_id.clone());
    if let Some(call) = rows.remove(&key) {
        return Ok(Some(call));
    }
    session
        .budget_call(ctx, &reference.billing_scope, &reference.call_id)
        .await
}

/// A job that registered nothing owns no row of its group.
fn unregistered_accounting(rows: LedgerRows) -> OptimizationAccounting {
    OptimizationAccounting {
        calls: Vec::new(),
        foreign: rows.into_values().map(|call| (call, None)).collect(),
        missing: Vec::new(),
        terminal: None,
        compiled: Vec::new(),
        historical_compiled: Vec::new(),
        historical_terminal: false,
        known_none: false,
    }
}

/// One read Session joins physical job/private input, original prepared facts,
/// actual root and the full original ledger. No query result grants new work.
async fn optimization_live_accounting_in_session(
    ctx: &Context,
    session: &mut Session,
    record: &VersionedManagementJob,
) -> Result<Option<OptimizationAccounting>> {
    let identity = record.identity();
    if identity.operation != "optimization.step" {
        return Ok(None);
    }
    let body = private_input_body_in_session(ctx, session, identity.private_input_ref)
        .await?
        .ok_or(Error::NotFound)?;
    if is_redacted(&body) {
        return Ok(None);
    }
    let loaded = decode_private_input_fields(
        body,
        identity.private_input_ref,
        identity.operation,
        identity.payload_digest,
    )?;
    let (effective_control_id, expected_compiler) = match (&loaded.request, &loaded.optimization_v2)
    {
        (ParsedRequest::OptimizationStep(request), None) => {
            (&request.development_control_id, &request.compiler)
        }
        (ParsedRequest::OptimizationStepV2(_), Some(v2)) => {
            (&v2.step_control_id, &v2.derived.compiler)
        }
        _ => return Ok(None),
    };
    let VersionedManagementJob::V2(job) = record else {
        return Ok(None);
    };
    let producer_identity = fingerprint(&(ctx.namespace(), ctx.actor(), &job.id))?;
    let episode = crate::optimization::management_episode_id(&producer_identity);
    let step_request = format!("management-opt-{producer_identity}");
    let mut rows = optimization_group_rows(ctx, session, &episode).await?;
    if job.optimization.is_none() {
        if !rows.is_empty() {
            return Ok(Some(unregistered_accounting(rows)));
        }
        // This is the real producer's never-entered phase, not an empty-query
        // assertion: every later step/call must append its reference atomically.
        let before = (job.state == ManagementJobState::Queued
            && job.generation == 0
            && job.lease_token.is_none())
            || matches!(job.step.as_str(), "claimed" | "before_optimization_resolve")
            || (job.state == ManagementJobState::Cancelled
                && job.generation == 0
                && job.lease_token.is_none()
                && job.step == "cancelled_before_claim")
            || blocked_before_reservation(job);
        return Ok(before.then(|| OptimizationAccounting {
            known_none: true,
            ..unregistered_accounting(rows)
        }));
    }
    let progress = job.optimization.as_ref().ok_or(Error::Internal)?;
    let control =
        crate::development::management_control_in_session(session, ctx, effective_control_id)
            .await?;
    let mut facts = std::collections::BTreeMap::new();
    let mut step = None;
    for reference in &progress.stages {
        if reference.generation == 0 || reference.generation > job.generation {
            return Ok(None);
        }
        let row = session
            .object_row(ctx, "artifact", &reference.artifact_id)
            .await?
            .ok_or(Error::NotFound)?;
        if row.owner != control.proposer_actor {
            return Ok(None);
        }
        let fact: crate::optimization::StageFact =
            serde_json::from_value(evo_storage::lifecycle::parse_strict_json(&row.body)?)
                .map_err(|_| Error::Conflict("management_optimization_origin_unknown".into()))?;
        fact.validate()?;
        if fact.artifact_id != reference.artifact_id
            || fact.input_digest != reference.input_digest
            || fact.namespace != ctx.namespace()
            || fact.episode_id != episode
            || fact.step != 0
            || fact.attempt != 0
        {
            return Ok(None);
        }
        if fact.kind == crate::optimization::StageFactKind::StepPrepared {
            if fact.request_id != step_request || step.is_some() {
                return Ok(None);
            }
            let original: crate::formal_authority::CompilerInputRequest = serde_json::from_value(
                fact.payload
                    .get("compiler_request")
                    .cloned()
                    .ok_or(Error::NotFound)?,
            )
            .map_err(|_| Error::Conflict("management_optimization_origin_unknown".into()))?;
            let binding: crate::formal_authority::CurrentFormalCompilerInputBinding =
                serde_json::from_value(
                    fact.payload
                        .get("compiler_binding")
                        .cloned()
                        .ok_or(Error::NotFound)?,
                )
                .map_err(|_| Error::Conflict("management_optimization_origin_unknown".into()))?;
            if fingerprint(&original)? != fingerprint(expected_compiler)? {
                return Ok(None);
            }
            let mut input = fact.payload.clone();
            let object = input.as_object_mut().ok_or(Error::NotFound)?;
            object.remove("compiler_request");
            object.remove("compiler_binding");
            if fact.schema_version == crate::optimization::OPTIMIZATION_STAGE_FACT_SCHEMA_V2 {
                object.remove("job_scope");
            }
            if fact.input_digest != fingerprint(&(fingerprint(&input)?, &binding))? {
                return Ok(None);
            }
            step = Some(fact.clone());
        }
        if facts.insert(fact.artifact_id.clone(), fact).is_some() {
            return Ok(None);
        }
    }
    let Some(step) = step else { return Ok(None) };
    let terminal_id = crate::optimization::management_completed_stage_id(&step)?;
    let terminal = if let Some(row) = session.object_row(ctx, "artifact", &terminal_id).await? {
        if row.owner != control.proposer_actor {
            return Ok(None);
        }
        let fact: crate::optimization::StageFact =
            serde_json::from_value(evo_storage::lifecycle::parse_strict_json(&row.body)?)
                .map_err(|_| Error::Conflict("management_optimization_origin_unknown".into()))?;
        fact.validate()?;
        if fact.artifact_id != terminal_id
            || fact.input_digest != step.input_digest
            || fact.namespace != ctx.namespace()
            || fact.episode_id != episode
            || fact.request_id != step_request
        {
            return Ok(None);
        }
        crate::optimization::management_completed_outcome(&fact)?;
        Some(fact)
    } else {
        None
    };
    let mut owned = Vec::new();
    let mut foreign = Vec::new();
    let mut missing = Vec::new();
    let mut referenced = BTreeSet::new();
    for reference in &progress.calls {
        if reference.generation == 0
            || reference.generation > job.generation
            || !referenced.insert((reference.billing_scope.clone(), reference.call_id.clone()))
        {
            return Ok(None);
        }
        let root = session
            .root_budget(ctx, &reference.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        let prepared = facts
            .get(&reference.prepared_stage_id)
            .ok_or(Error::NotFound)?;
        let producer = progress
            .stages
            .iter()
            .find(|stage| stage.artifact_id == reference.prepared_stage_id)
            .ok_or(Error::NotFound)?;
        if producer.generation != reference.generation
            || prepared.kind != crate::optimization::StageFactKind::DispatchPrepared
        {
            return Ok(None);
        }
        let Some(call) = registered_row(ctx, session, &mut rows, reference).await? else {
            missing.push((reference.clone(), None));
            continue;
        };
        // A redacted request is judged by its original digest, historically.
        if call
            .request_artifact
            .as_ref()
            .is_some_and(|artifact| artifact.schema_version == REDACTED_SCHEMA)
        {
            return Ok(None);
        }
        let mut differs = BTreeSet::new();
        if root.root_budget_id != reference.root_budget_id
            || root.root_budget_id != control.root_budget_id
            || root.billing_scope != control.billing_scope
        {
            differs.insert(ledger_mismatch::ROOT_BUDGET_ID);
        }
        if call.namespace != ctx.namespace() {
            differs.insert(ledger_mismatch::NAMESPACE);
        }
        if call.dispatch_group_id != episode {
            differs.insert(ledger_mismatch::DISPATCH_GROUP_ID);
        }
        if call.actual_input_digest != reference.actual_input_digest {
            differs.insert(ledger_mismatch::ACTUAL_INPUT_DIGEST);
        }
        // A row that keeps no request cannot be shown to carry this one.
        match &call.request_artifact {
            None => {
                differs.insert(ledger_mismatch::REQUEST_DIGEST);
            }
            Some(artifact) => {
                if artifact.schema_version != reference.request_schema {
                    differs.insert(ledger_mismatch::REQUEST_SCHEMA);
                }
                if artifact.digest != reference.request_digest
                    || hash(artifact.body.as_bytes()) != artifact.digest
                {
                    differs.insert(ledger_mismatch::REQUEST_DIGEST);
                }
            }
        }
        // The prepared fact is compared only with a row that is otherwise the
        // registered one; another row would differ from it for those reasons.
        if differs.is_empty()
            && let Some(artifact) = &call.request_artifact
        {
            match reference.producer {
                ManagementOptimizationCallProducer::Model => {
                    let bound: crate::model::ReadBoundModelRequest = serde_json::from_value(
                        evo_storage::lifecycle::parse_strict_json(&artifact.body)?,
                    )
                    .map_err(|_| {
                        Error::Conflict("management_optimization_origin_unknown".into())
                    })?;
                    bound.validate()?;
                    if bound.schema_version != crate::model::CURRENT_BOUND_MODEL_SCHEMA
                        || !bound.compiler_use.is_current()
                        || bound.request.namespace != ctx.namespace()
                        || bound.request.episode_id != episode
                        || bound.request.request_id != call.call_id
                        || bound.request.cache_key_digest != call.actual_input_digest
                        || prepared.request_id != call.call_id
                        || prepared.input_digest != fingerprint(&bound)?
                        || fingerprint(&bound.compiler_use.request)?
                            != fingerprint(expected_compiler)?
                        || fingerprint(&prepared.payload)?
                            != fingerprint(
                                &serde_json::to_value(&bound).map_err(|_| Error::Internal)?,
                            )?
                    {
                        differs.insert(ledger_mismatch::PREPARED_STAGE);
                    }
                }
                ManagementOptimizationCallProducer::Development => {
                    let original: crate::optimization::DevelopmentRunRequest =
                        serde_json::from_value(prepared.payload.clone()).map_err(|_| {
                            Error::Conflict("management_optimization_origin_unknown".into())
                        })?;
                    if prepared.request_id != original.request_id
                        || prepared.input_digest != fingerprint(&original)?
                    {
                        return Ok(None);
                    }
                    match crate::development::verify_management_budget_call(
                        session, ctx, &call, &original,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(Error::Conflict(code))
                            if code == "management_optimization_origin_unknown" =>
                        {
                            differs.insert(ledger_mismatch::PREPARED_STAGE);
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        if !compare_optimization_budget_ref(ctx, session, reference, &mut differs).await? {
            return Ok(None);
        }
        if differs.is_empty() {
            owned.push(OwnedOptimizationCall {
                reference: reference.clone(),
                call,
            });
        } else {
            let differs: Vec<String> = differs.into_iter().map(str::to_owned).collect();
            foreign.push((call, Some(differs.clone())));
            missing.push((reference.clone(), Some(differs)));
        }
    }
    foreign.extend(rows.into_values().map(|call| (call, None)));
    let compiled = facts
        .values()
        .filter(|fact| fact.kind == crate::optimization::StageFactKind::EditCompiled)
        .cloned()
        .collect();
    if !foreign.is_empty() || !missing.is_empty() {
        return Ok(Some(OptimizationAccounting {
            calls: owned,
            foreign,
            missing,
            terminal,
            compiled,
            historical_compiled: Vec::new(),
            historical_terminal: false,
            known_none: false,
        }));
    }
    // A no-call completion also needs the actual terminal and every attempted
    // model dispatch's original NotDispatched observation. Empty refs are insufficient.
    let mut proved_no_dispatch = terminal.is_some();
    for prepared in facts
        .values()
        .filter(|fact| fact.kind == crate::optimization::StageFactKind::DispatchPrepared)
    {
        if progress
            .calls
            .iter()
            .any(|reference| reference.prepared_stage_id == prepared.artifact_id)
        {
            continue;
        }
        let observed_id = crate::optimization::management_observed_stage_id(prepared)?;
        let Some(row) = session.object_row(ctx, "artifact", &observed_id).await? else {
            proved_no_dispatch = false;
            continue;
        };
        let observed: crate::optimization::StageFact =
            serde_json::from_value(evo_storage::lifecycle::parse_strict_json(&row.body)?)
                .map_err(|_| Error::Conflict("management_optimization_origin_unknown".into()))?;
        observed.validate()?;
        let response: crate::model::ModelResponse =
            match serde_json::from_value(observed.payload.clone()) {
                Ok(response) => response,
                Err(_) => {
                    proved_no_dispatch = false;
                    continue;
                }
            };
        if row.owner != control.proposer_actor
            || observed.artifact_id != observed_id
            || observed.input_digest != prepared.input_digest
            || !matches!(
                response,
                crate::model::ModelResponse::Rejected {
                    dispatch: crate::model::RejectedDispatch::NotDispatched,
                    ..
                }
            )
        {
            proved_no_dispatch = false;
        }
    }
    let known_none = owned.is_empty() && proved_no_dispatch;
    if owned.is_empty() && !known_none {
        return Ok(None);
    }
    Ok(Some(OptimizationAccounting {
        calls: owned,
        foreign,
        missing,
        terminal,
        compiled,
        historical_compiled: Vec::new(),
        historical_terminal: false,
        known_none,
    }))
}

fn optimization_terminal_outcome(
    fact: &crate::optimization::StageFact,
    compiled: &[crate::optimization::StageFact],
) -> Result<JobOutcome> {
    optimization_terminal_outcome_with_compiled(fact, !compiled.is_empty())
}

fn optimization_terminal_outcome_with_compiled(
    fact: &crate::optimization::StageFact,
    has_compiled: bool,
) -> Result<JobOutcome> {
    let outcome = crate::optimization::management_completed_outcome(fact)?;
    let stopped_after_compile = has_compiled
        && match &outcome {
            crate::optimization::OptimizationStepOutcome::Uncertain { .. } => true,
            crate::optimization::OptimizationStepOutcome::Rejected { class } => !matches!(
                class,
                crate::optimization::StepTerminalClass::KeepIncumbentNotImproved { .. }
                    | crate::optimization::StepTerminalClass::KeepIncumbentRetentionBroken { .. }
            ),
            _ => false,
        };
    if stopped_after_compile {
        return Ok(optimization_partial_outcome());
    }
    let (state, error_code) = match outcome {
        // Failed, not blocked: a retirement is a change of the service
        // configuration, not a verdict on the step (plan2:RV-133). Earlier
        // calls of the job may already have been paid for.
        crate::optimization::OptimizationStepOutcome::Rejected {
            class: class @ crate::optimization::StepTerminalClass::RoutingServiceRetired,
        } => (ManagementJobState::Failed, Some(class.code().into())),
        crate::optimization::OptimizationStepOutcome::Rejected { class }
        | crate::optimization::OptimizationStepOutcome::Uncertain { class } => {
            (ManagementJobState::Blocked, Some(class.code().into()))
        }
        _ => (ManagementJobState::Succeeded, None),
    };
    Ok(JobOutcome {
        state,
        step: "optimization_completed".into(),
        result: Some(ManagementResultV2::Optimization(
            ManagementOptimizationResultV2::OptimizationStepCompleted {
                stage_fact_id: fact.artifact_id.clone(),
                input_digest: fact.input_digest.clone(),
            },
        )),
        error_code,
    })
}

fn optimization_partial_outcome() -> JobOutcome {
    JobOutcome {
        state: ManagementJobState::Blocked,
        step: "optimization_partial_commit".into(),
        result: None,
        error_code: Some("blocked_partial_commit".into()),
    }
}

fn optimization_stage_kind(kind: crate::optimization::StageFactKind) -> Result<String> {
    serde_json::to_value(kind)
        .map_err(|_| Error::Internal)?
        .as_str()
        .map(str::to_owned)
        .ok_or(Error::Internal)
}

fn optimization_stage_not_dispatched(fact: &crate::optimization::StageFact) -> bool {
    matches!(
        fact.kind,
        crate::optimization::StageFactKind::DispatchObserved
    ) && matches!(
        serde_json::from_value::<crate::model::ModelResponse>(fact.payload.clone()),
        Ok(crate::model::ModelResponse::Rejected {
            dispatch: crate::model::RejectedDispatch::NotDispatched,
            ..
        })
    )
}

fn optimization_stage_record_digest(fact: &crate::optimization::StageFact) -> Result<String> {
    // Exactly Session::put and commit_redacted's encoding, in original field order.
    Ok(hash(
        serde_json::to_string(fact)
            .map_err(|_| Error::Internal)?
            .as_bytes(),
    ))
}

fn optimization_budget_ref_id(namespace: &str, scope: &str, call_id: &str) -> Result<String> {
    let digest = fingerprint(&("rsia.budget_call_ref.v1", namespace, scope, call_id))?;
    Ok(format!("budget-ref-{}", &digest[..32]))
}

fn validate_optimization_budget_ref(
    body: &str,
    id: &str,
    namespace: &str,
    scope: &str,
    call_id: &str,
) -> Result<()> {
    let reference: evo_storage::budget::BudgetCallRef =
        serde_json::from_value(evo_storage::lifecycle::parse_strict_json(body)?)
            .map_err(|_| Error::Conflict("management_optimization_origin_unknown".into()))?;
    if reference.id != id
        || reference.schema_version != "rsia.budget_call_ref.v1"
        || reference.namespace != namespace
        || reference.billing_scope != scope
        || reference.call_id != call_id
        || reference
            .source_ids
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(Error::Conflict(
            "management_optimization_origin_unknown".into(),
        ));
    }
    Ok(())
}

/// Adds what differs in the call's budget reference to `differs`. `false` when
/// the reference was redacted, which proves neither way.
async fn compare_optimization_budget_ref(
    ctx: &Context,
    session: &mut Session,
    reference: &ManagementOptimizationCallRef,
    differs: &mut BTreeSet<&'static str>,
) -> Result<bool> {
    let id = optimization_budget_ref_id(
        ctx.namespace(),
        &reference.billing_scope,
        &reference.call_id,
    )?;
    let Some(row) = session.object_row(ctx, "artifact", &id).await? else {
        differs.insert(ledger_mismatch::BUDGET_REF_DIGEST);
        return Ok(true);
    };
    let owner = row.owner != reference.producer_actor;
    let digest = hash(row.body.as_bytes()) != reference.budget_ref_digest;
    if owner || digest {
        if is_redacted(&evo_storage::lifecycle::parse_strict_json(&row.body)?) {
            return Ok(false);
        }
        if owner {
            differs.insert(ledger_mismatch::BUDGET_REF_OWNER);
        }
        if digest {
            differs.insert(ledger_mismatch::BUDGET_REF_DIGEST);
        }
        return Ok(true);
    }
    validate_optimization_budget_ref(
        &row.body,
        &id,
        ctx.namespace(),
        &reference.billing_scope,
        &reference.call_id,
    )?;
    Ok(true)
}

// Exactly lifecycle's existing object redaction, with its original raw TEXT
// digest. These checks authorize historical reads only, never a new source use.
fn optimization_object_redaction_matches(
    value: &Value,
    id: &str,
    schema: &str,
    original_digest: &str,
) -> bool {
    value.as_object().is_some_and(|object| object.len() == 7)
        && value["schema_version"].as_str() == Some(REDACTED_SCHEMA)
        && value["state"].as_str() == Some("source_revoked")
        && value["original_kind"].as_str() == Some("artifact")
        && value["id"].as_str() == Some(id)
        && value["original_schema"].as_str() == Some(schema)
        && value["original_digest"].as_str() == Some(original_digest)
        && value["metadata"].is_object()
}

fn optimization_stage_reference_matches(
    body: &str,
    reference: &ManagementOptimizationStageRef,
    namespace: &str,
    episode: &str,
) -> Result<bool> {
    let value = evo_storage::lifecycle::parse_strict_json(body)?;
    if is_redacted(&value) {
        let schema = match value["original_schema"].as_str() {
            Some(crate::optimization::OPTIMIZATION_STAGE_FACT_SCHEMA) => {
                crate::optimization::OPTIMIZATION_STAGE_FACT_SCHEMA
            }
            Some(crate::optimization::OPTIMIZATION_STAGE_FACT_SCHEMA_V2)
                if reference.kind == "step_prepared" =>
            {
                crate::optimization::OPTIMIZATION_STAGE_FACT_SCHEMA_V2
            }
            _ => return Ok(false),
        };
        return Ok(optimization_object_redaction_matches(
            &value,
            &reference.artifact_id,
            schema,
            &reference.record_digest,
        ) && value["metadata"]["artifact_id"].as_str()
            == Some(reference.artifact_id.as_str())
            && value["metadata"]["kind"].as_str() == Some(reference.kind.as_str())
            && value["metadata"]["request_id"].as_str() == Some(reference.request_id.as_str())
            && value["metadata"]["namespace"].as_str() == Some(namespace)
            && value["metadata"]["episode_id"].as_str() == Some(episode)
            && value["metadata"]["step"].as_u64() == Some(0)
            && value["metadata"]["attempt"].as_u64() == Some(0)
            && value["metadata"]["input_digest"].as_str()
                == Some(reference.input_digest.as_str()));
    }
    let fact: crate::optimization::StageFact = serde_json::from_value(value)
        .map_err(|_| Error::Conflict("management_optimization_origin_unknown".into()))?;
    fact.validate()?;
    Ok(hash(body.as_bytes()) == reference.record_digest
        && fact.artifact_id == reference.artifact_id
        && optimization_stage_kind(fact.kind)? == reference.kind
        && fact.request_id == reference.request_id
        && optimization_stage_not_dispatched(&fact) == reference.dispatch_not_performed
        && fact.input_digest == reference.input_digest
        && fact.namespace == namespace
        && fact.episode_id == episode
        && fact.step == 0
        && fact.attempt == 0)
}

fn optimization_request_history_matches(
    artifact: &evo_storage::budget::BudgetArtifact,
    reference: &ManagementOptimizationCallRef,
) -> Result<bool> {
    if hash(artifact.body.as_bytes()) != artifact.digest {
        return Ok(false);
    }
    if artifact.schema_version == reference.request_schema
        && artifact.digest == reference.request_digest
    {
        return Ok(true);
    }
    let value = evo_storage::lifecycle::parse_strict_json(&artifact.body)?;
    Ok(artifact.schema_version == REDACTED_SCHEMA
        && value.as_object().is_some_and(|object| object.len() == 5)
        && value["schema_version"].as_str() == Some(REDACTED_SCHEMA)
        && value["state"].as_str() == Some("source_revoked")
        && matches!(
            value["reason"].as_str(),
            Some("source_revoked" | "budget_sources_unverifiable" | "e16_source_unavailable")
        )
        && value["original_schema"].as_str() == Some(reference.request_schema.as_str())
        && value["original_digest"].as_str() == Some(reference.request_digest.as_str()))
}

/// The same already-produced references after legal redaction. No request body,
/// Current authority or money is reconstructed. A missing or changed witness is
/// unknown; an empty call query cannot prove a no-call history here.
async fn optimization_historical_accounting_in_session(
    ctx: &Context,
    session: &mut Session,
    record: &VersionedManagementJob,
) -> Result<Option<OptimizationAccounting>> {
    let VersionedManagementJob::V2(job) = record else {
        return Ok(None);
    };
    if job.operation != "optimization.step" {
        return Ok(None);
    }
    let Some(progress) = &job.optimization else {
        let producer = fingerprint(&(ctx.namespace(), ctx.actor(), &job.id))?;
        let episode = crate::optimization::management_episode_id(&producer);
        let rows = optimization_group_rows(ctx, session, &episode).await?;
        return Ok((!rows.is_empty()).then(|| unregistered_accounting(rows)));
    };
    if progress.private_input_digest.is_empty() || progress.journal_actor.is_empty() {
        return Ok(None);
    }
    let private = session
        .object_row(ctx, "artifact", &job.private_input_ref)
        .await?
        .ok_or(Error::NotFound)?;
    if private.owner != job.owner_actor || private.owner != ctx.actor() {
        return Ok(None);
    }
    let body = evo_storage::lifecycle::parse_strict_json(&private.body)?;
    if is_redacted(&body) {
        if !optimization_object_redaction_matches(
            &body,
            &job.private_input_ref,
            INPUT_SCHEMA,
            &progress.private_input_digest,
        ) && !optimization_object_redaction_matches(
            &body,
            &job.private_input_ref,
            INPUT_SCHEMA_V2,
            &progress.private_input_digest,
        ) {
            return Ok(None);
        }
    } else {
        if hash(private.body.as_bytes()) != progress.private_input_digest {
            return Ok(None);
        }
        let parsed = decode_private_input_fields(
            body,
            &job.private_input_ref,
            &job.operation,
            &job.payload_digest,
        )?;
        if !matches!(
            parsed.request,
            ParsedRequest::OptimizationStep(_) | ParsedRequest::OptimizationStepV2(_)
        ) {
            return Ok(None);
        }
    }
    let producer = fingerprint(&(ctx.namespace(), ctx.actor(), &job.id))?;
    let episode = crate::optimization::management_episode_id(&producer);
    let step_request = format!("management-opt-{producer}");
    let mut facts = std::collections::BTreeMap::new();
    let mut step = None;
    let mut completed = None;
    let mut compiled_refs = Vec::new();
    for reference in &progress.stages {
        if reference.generation == 0
            || reference.generation > job.generation
            || facts
                .insert(reference.artifact_id.clone(), reference)
                .is_some()
        {
            return Ok(None);
        }
        let row = session
            .object_row(ctx, "artifact", &reference.artifact_id)
            .await?
            .ok_or(Error::NotFound)?;
        if row.owner != progress.journal_actor
            || !optimization_stage_reference_matches(
                &row.body,
                reference,
                ctx.namespace(),
                &episode,
            )?
        {
            return Ok(None);
        }
        if reference.kind == "step_prepared"
            && (reference.request_id != step_request || step.replace(reference).is_some())
        {
            return Ok(None);
        }
        if reference.kind == "step_completed"
            && (reference.request_id != step_request || completed.replace(reference).is_some())
        {
            return Ok(None);
        }
        if reference.kind == "edit_compiled" {
            compiled_refs.push(reference.clone());
        }
    }
    let Some(step) = step else { return Ok(None) };
    if let Some(completed) = completed {
        if completed.generation != step.generation || completed.input_digest != step.input_digest {
            return Ok(None);
        }
        // The original observational writer committed this result/target in
        // the very transaction that retained this terminal's original digest.
        if job.pending_terminal_state.is_none() {
            return Ok(None);
        }
        match job.result.as_ref() {
            Some(ManagementResultV2::Optimization(
                ManagementOptimizationResultV2::OptimizationStepCompleted {
                    stage_fact_id,
                    input_digest,
                },
            )) if stage_fact_id == &completed.artifact_id
                && input_digest == &completed.input_digest => {}
            None if !compiled_refs.is_empty()
                && job.step == "optimization_partial_commit"
                && job.error_code.as_deref() == Some("blocked_partial_commit") => {}
            _ => return Ok(None),
        }
    }
    let mut rows = optimization_group_rows(ctx, session, &episode).await?;
    let mut owned = Vec::new();
    let mut foreign = Vec::new();
    let mut missing = Vec::new();
    let mut referenced = BTreeSet::new();
    for reference in &progress.calls {
        if reference.generation == 0
            || reference.generation > job.generation
            || !referenced.insert((reference.billing_scope.clone(), reference.call_id.clone()))
        {
            return Ok(None);
        }
        let prepared = facts
            .get(&reference.prepared_stage_id)
            .ok_or(Error::NotFound)?;
        if prepared.kind != "dispatch_prepared"
            || prepared.generation != reference.generation
            || reference.generation != step.generation
        {
            return Ok(None);
        }
        let root = session
            .root_budget(ctx, &reference.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        let Some(call) = registered_row(ctx, session, &mut rows, reference).await? else {
            missing.push((reference.clone(), None));
            continue;
        };
        let mut differs = BTreeSet::new();
        if root.root_budget_id != reference.root_budget_id
            || root.billing_scope != reference.billing_scope
            || (root.authorizing_namespace != ctx.namespace()
                && !root
                    .allowed_namespaces
                    .iter()
                    .any(|ns| ns == ctx.namespace()))
        {
            differs.insert(ledger_mismatch::ROOT_BUDGET_ID);
        }
        if call.namespace != ctx.namespace() {
            differs.insert(ledger_mismatch::NAMESPACE);
        }
        if call.dispatch_group_id != episode {
            differs.insert(ledger_mismatch::DISPATCH_GROUP_ID);
        }
        if call.actual_input_digest != reference.actual_input_digest {
            differs.insert(ledger_mismatch::ACTUAL_INPUT_DIGEST);
        }
        match &call.request_artifact {
            None => {
                differs.insert(ledger_mismatch::REQUEST_DIGEST);
            }
            Some(artifact) if !optimization_request_history_matches(artifact, reference)? => {
                differs.insert(
                    if artifact.schema_version != reference.request_schema
                        && artifact.schema_version != REDACTED_SCHEMA
                    {
                        ledger_mismatch::REQUEST_SCHEMA
                    } else {
                        ledger_mismatch::REQUEST_DIGEST
                    },
                );
            }
            Some(_) => {}
        }
        if !compare_optimization_budget_ref(ctx, session, reference, &mut differs).await? {
            return Ok(None);
        }
        if differs.is_empty() {
            owned.push(OwnedOptimizationCall {
                reference: reference.clone(),
                call,
            });
        } else {
            let differs: Vec<String> = differs.into_iter().map(str::to_owned).collect();
            foreign.push((call, Some(differs.clone())));
            missing.push((reference.clone(), Some(differs)));
        }
    }
    foreign.extend(rows.into_values().map(|call| (call, None)));
    if !foreign.is_empty() || !missing.is_empty() {
        return Ok(Some(OptimizationAccounting {
            calls: owned,
            foreign,
            missing,
            terminal: None,
            compiled: Vec::new(),
            historical_compiled: compiled_refs,
            historical_terminal: completed.is_some(),
            known_none: false,
        }));
    }
    // Exact immutable observational refs, recorded by the real journal in its
    // producer transaction, prove every attempted dispatch never entered I/O.
    // An empty call query alone never grants this historical fact.
    let no_call_proof = completed.is_some()
        && progress
            .stages
            .iter()
            .filter(|reference| reference.kind == "dispatch_prepared")
            .all(|prepared| {
                progress.stages.iter().any(|observed| {
                    observed.kind == "dispatch_observed"
                        && observed.dispatch_not_performed
                        && observed.generation == prepared.generation
                        && observed.request_id == prepared.request_id
                        && observed.input_digest == prepared.input_digest
                })
            });
    let known_none = owned.is_empty() && no_call_proof;
    if owned.is_empty() && !known_none {
        return Ok(None);
    }
    Ok(Some(OptimizationAccounting {
        calls: owned,
        foreign,
        missing,
        terminal: None,
        compiled: Vec::new(),
        historical_compiled: compiled_refs,
        historical_terminal: completed.is_some(),
        known_none,
    }))
}

async fn optimization_accounting_in_session(
    ctx: &Context,
    session: &mut Session,
    record: &VersionedManagementJob,
) -> Result<Option<OptimizationAccounting>> {
    match optimization_live_accounting_in_session(ctx, session, record).await {
        Ok(Some(facts)) => Ok(Some(facts)),
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Ok(None) | Err(_) => {
            optimization_historical_accounting_in_session(ctx, session, record).await
        }
    }
}

fn optimization_accounting_progress(
    facts: &OptimizationAccounting,
    record: &VersionedManagementJob,
) -> Result<ConsumerProgress> {
    if let Some(terminal) = &facts.terminal {
        return Ok(ConsumerProgress::Committed(Box::new(
            optimization_terminal_outcome(terminal, &facts.compiled)?,
        )));
    }
    if facts.historical_terminal {
        let VersionedManagementJob::V2(job) = record else {
            return Ok(ConsumerProgress::Unknown);
        };
        let Some(target) = job.pending_terminal_state else {
            return Ok(ConsumerProgress::Unknown);
        };
        return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
            state: restored_terminal(target),
            step: job.step.clone(),
            result: job.result.clone(),
            error_code: job.error_code.clone(),
        })));
    }
    if !facts.compiled.is_empty() || !facts.historical_compiled.is_empty() {
        return Ok(ConsumerProgress::Committed(Box::new(
            optimization_partial_outcome(),
        )));
    }
    Ok(ConsumerProgress::NotCommitted)
}

/// The account of a job whose ledger holds exactly its registered calls; an
/// unbalanced ledger reports no account, like one that cannot be read.
async fn optimization_accounting_or_unknown(
    ctx: &Context,
    session: &mut Session,
    record: &VersionedManagementJob,
) -> Result<Option<OptimizationAccounting>> {
    let facts = optimization_ledger_or_unknown(ctx, session, record).await?;
    Ok(facts.filter(OptimizationAccounting::balanced))
}

async fn optimization_ledger_or_unknown(
    ctx: &Context,
    session: &mut Session,
    record: &VersionedManagementJob,
) -> Result<Option<OptimizationAccounting>> {
    match optimization_accounting_in_session(ctx, session, record).await {
        Ok(facts) => Ok(facts),
        Err(error @ (Error::ClockRegressed | Error::Internal)) => Err(error),
        Err(_) => Ok(None),
    }
}

#[derive(Debug)]
enum ConsumerProgress {
    NotCommitted,
    Committed(Box<JobOutcome>),
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagementCurriculumEnvelope<T> {
    schema_version: String,
    id: String,
    record_kind: String,
    payload: T,
}

/// Read the real existing seven adapters, not an operation-name/empty-call
/// shortcut. No producer or method that can dispatch a model is invoked here.
async fn consumer_progress(
    ctx: &Context,
    store: &Store,
    record: &VersionedManagementJob,
) -> Result<ConsumerProgress> {
    if record.identity().operation == "backup.create" {
        return backup::consumer_progress(ctx, store, record).await;
    }
    if matches!(
        record.identity().operation,
        "import.register" | "import.execute"
    ) {
        // Each import handler writes every business row, the terminal job state
        // and the result in one transaction. A non-terminal record therefore
        // proves no import effect; a terminal one is its own committed outcome.
        if is_terminal(record.identity().state)
            && matches!(record.result(), Some(ManagementResultV2::Import(_)))
        {
            return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: record.identity().state,
                step: record.step().into(),
                result: record.result(),
                error_code: record.error_code().map(str::to_owned),
            })));
        }
        return Ok(ConsumerProgress::NotCommitted);
    }
    if matches!(
        record.identity().operation,
        "asset.stage" | "asset.abort" | "asset.handoff" | "export.prepare" | "export.abort"
    ) {
        // Each of these handlers writes every business row and the terminal job
        // state in one transaction. A non-terminal record proves no effect; a
        // terminal one with its bound result is its own committed outcome.
        if is_terminal(record.identity().state)
            && matches!(record.result(), Some(ManagementResultV2::AssetExport(_)))
        {
            return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: record.identity().state,
                step: record.step().into(),
                result: record.result(),
                error_code: record.error_code().map(str::to_owned),
            })));
        }
        return Ok(ConsumerProgress::NotCommitted);
    }
    if matches!(
        record.identity().operation,
        "monitoring.drift.record"
            | "consolidation.trigger"
            | "development.probe_compose.enable"
            | "development.probe_compose.disable"
    ) {
        // The drift handler writes the drift record, the scope invalidation,
        // its two environment edges, the audit record and the terminal job
        // state in one transaction; the trigger likewise commits the cycle, the
        // claims, the scope index, their audit records and the terminal job
        // state together. A non-terminal record therefore proves no effect (it
        // is never Unknown, so neither job drains); a terminal one with its
        // bound result is its own committed outcome. The reason text is never
        // re-derived here.
        if is_terminal(record.identity().state)
            && matches!(record.result(), Some(ManagementResultV2::Monitoring(_)))
        {
            return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: record.identity().state,
                step: record.step().into(),
                result: record.result(),
                error_code: record.error_code().map(str::to_owned),
            })));
        }
        return Ok(ConsumerProgress::NotCommitted);
    }
    if record.identity().operation == "development.control.register" {
        if is_terminal(record.identity().state)
            && matches!(
                record.result(),
                Some(ManagementResultV2::DevelopmentControl(_))
            )
        {
            return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: record.identity().state,
                step: record.step().into(),
                result: record.result(),
                error_code: record.error_code().map(str::to_owned),
            })));
        }
        return Ok(ConsumerProgress::NotCommitted);
    }
    if record.identity().operation == "host_surface.register" {
        if is_terminal(record.identity().state)
            && matches!(record.result(), Some(ManagementResultV2::HostSurface(_)))
        {
            return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: record.identity().state,
                step: record.step().into(),
                result: record.result(),
                error_code: record.error_code().map(str::to_owned),
            })));
        }
        return Ok(ConsumerProgress::NotCommitted);
    }
    if matches!(
        record.identity().operation,
        "memory.records.archive" | "memory.cleanup.run"
    ) {
        if is_terminal(record.identity().state)
            && matches!(record.result(), Some(ManagementResultV2::Memory(_)))
        {
            return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: record.identity().state,
                step: record.step().into(),
                result: record.result(),
                error_code: record.error_code().map(str::to_owned),
            })));
        }
        if matches!(
            record.result(),
            Some(ManagementResultV2::Memory(
                ManagementMemoryResultV2::MemoryCleanupPartial { .. }
                    | ManagementMemoryResultV2::MemoryRecordsArchivePartial { .. }
            ))
        ) {
            // Every page commits its SQLite changes and cumulative partial
            // counts atomically in the same transaction (with JSONL fsynced
            // before commit for receipts), so the persisted partial result is
            // the authoritative committed state for crash/failure recovery.
            let is_cleanup = record.identity().operation == "memory.cleanup.run";
            let (state, step, code) = if record.cancel_requested() {
                (
                    ManagementJobState::Cancelled,
                    if is_cleanup {
                        "memory_cleanup_cancelled_partial"
                    } else {
                        "memory_records_archive_cancelled_partial"
                    },
                    "cancelled",
                )
            } else {
                (
                    ManagementJobState::Failed,
                    if is_cleanup {
                        "memory_cleanup_failed_partial"
                    } else {
                        "memory_records_archive_failed_partial"
                    },
                    "management_worker_exited",
                )
            };
            return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state,
                step: step.into(),
                result: record.result(),
                error_code: Some(code.into()),
            })));
        }
        return Ok(ConsumerProgress::NotCommitted);
    }
    if matches!(
        record.identity().operation,
        "source.revoke" | "cleanup.continue"
    ) {
        // Each handler writes the revocation (watermark, tombstone, cleanup
        // rows) or one cleanup page together with the terminal job state in
        // one transaction and makes no budget call. A non-terminal record
        // therefore proves no effect (it is never Unknown); a terminal one with
        // its bound result is its own committed outcome. The handlers never set
        // Draining themselves: a cancel of a running job passes through Draining
        // on the generic cancel path and recovery lands it on Cancelled.
        if is_terminal(record.identity().state)
            && matches!(record.result(), Some(ManagementResultV2::Revocation(_)))
        {
            return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: record.identity().state,
                step: record.step().into(),
                result: record.result(),
                error_code: record.error_code().map(str::to_owned),
            })));
        }
        return Ok(ConsumerProgress::NotCommitted);
    }
    if matches!(
        record.identity().operation,
        "seed.install" | "seed.reset_stage"
    ) {
        // Each seed handler writes its business rows, the edges, the audit
        // records and the terminal job state in one transaction and makes no
        // budget call. A non-terminal record therefore proves no seed effect
        // (it is never Unknown, so neither job drains, not even after a
        // revocation redacted its private input); a terminal one with its
        // bound result is its own committed outcome.
        if is_terminal(record.identity().state)
            && matches!(record.result(), Some(ManagementResultV2::Seed(_)))
        {
            return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: record.identity().state,
                step: record.step().into(),
                result: record.result(),
                error_code: record.error_code().map(str::to_owned),
            })));
        }
        return Ok(ConsumerProgress::NotCommitted);
    }
    if record.identity().operation == "export.complete"
        && is_terminal(record.identity().state)
        && matches!(
            record.result(),
            Some(ManagementResultV2::AssetExport(
                ManagementAssetExportResultV2::ExportCompleted { .. }
            ))
        )
    {
        return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
            state: record.identity().state,
            step: record.step().into(),
            result: record.result(),
            error_code: record.error_code().map(str::to_owned),
        })));
    }
    if let VersionedManagementJob::V2(job) = record
        && job.operation == "experiment.register"
        && job.step == "current_holdout_registered"
    {
        let Some(ManagementResult::ExperimentRegistered {
            control_id,
            control_digest,
            holdout_id,
            holdout_digest,
        }) = record.original_result()
        else {
            return Ok(ConsumerProgress::Unknown);
        };
        // This actual producer checkpoint saved the Full references with its
        // H commit. Historical verification does not reuse the private source.
        let mut session = store.session().await?;
        let progress = IndependentEvaluationControl::registration_progress_in_session(
            ctx,
            &mut session,
            control_id,
            holdout_id,
        )
        .await?;
        session.commit().await?;
        if progress.control_digest.as_ref() != Some(control_digest)
            || progress.holdout_digest.as_ref() != Some(holdout_digest)
        {
            return Ok(ConsumerProgress::Unknown);
        }
        return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
            state: ManagementJobState::Succeeded,
            step: job.step.clone(),
            result: job.result.clone(),
            error_code: None,
        })));
    }
    if record.identity().operation == "optimization.step" {
        let mut session = store.session().await?;
        let current = load_job_record_in_session(ctx, &mut session, record.identity().id).await?;
        let facts = optimization_accounting_or_unknown(ctx, &mut session, &current).await?;
        let progress = match facts {
            Some(facts) => optimization_accounting_progress(&facts, &current)?,
            None => ConsumerProgress::Unknown,
        };
        session.commit().await?;
        return Ok(progress);
    }
    let request = load_private_request_record(ctx, store, record)
        .await
        .map_err(InputFault::into_error)?;
    validate_request_authority(ctx, &request)?;
    if !matches!(&request, ParsedRequest::ReplayRun(_)) {
        let mut sources = store.session().await?;
        let dependencies = private_dependencies(ctx, &mut sources, &request).await?;
        ensure_dependencies_live(ctx, &mut sources, &dependencies).await?;
        sources.commit().await?;
    }
    match request {
        ParsedRequest::ExperimentRegister(request) => {
            let mut session = store.session().await?;
            let progress = IndependentEvaluationControl::registration_progress_in_session(
                ctx,
                &mut session,
                &request.control.id,
                &request.holdout.id,
            )
            .await?;
            let c = request.control.digest()?;
            let h = request.holdout.digest(&request.control)?;
            if progress.control_digest.as_deref().is_some_and(|v| v != c)
                || progress.holdout_digest.as_deref().is_some_and(|v| v != h)
            {
                return Err(Error::Conflict(
                    "registered experiment content differs".into(),
                ));
            }
            session.commit().await?;
            // In the known legacy writer these phases were reached only after
            // this job's control commit. A bare matching pre-existing C does
            // not prove that this request created it.
            let recorded_control = record.generation() > 0
                && matches!(
                    record.step(),
                    "control_registered" | "before_holdout_registration" | "experiment_registered"
                );
            let saved_control = match record.result() {
                Some(ManagementResultV2::Partial(
                    ManagementPartialResultV2::ControlRegistered {
                        control_id,
                        control_digest,
                    },
                )) => control_id == request.control.id && control_digest == c,
                Some(ManagementResultV2::Original(ManagementResult::ExperimentRegistered {
                    control_id,
                    control_digest,
                    ..
                })) => control_id == request.control.id && control_digest == c,
                _ => false,
            };
            if progress.control_digest.is_some() && !recorded_control && !saved_control {
                return Ok(ConsumerProgress::Unknown);
            }
            match (progress.control_digest, progress.holdout_digest) {
                (None, None) => Ok(ConsumerProgress::NotCommitted),
                (Some(control_digest), None) => {
                    Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                        state: ManagementJobState::Blocked,
                        step: "control_registered".into(),
                        result: Some(ManagementResultV2::Partial(
                            ManagementPartialResultV2::ControlRegistered {
                                control_id: request.control.id,
                                control_digest,
                            },
                        )),
                        error_code: Some("blocked_partial_commit".into()),
                    })))
                }
                (Some(control_digest), Some(holdout_digest)) => {
                    Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                        state: ManagementJobState::Succeeded,
                        step: "experiment_registered".into(),
                        result: Some(ManagementResultV2::Original(
                            ManagementResult::ExperimentRegistered {
                                control_id: request.control.id,
                                control_digest,
                                holdout_id: request.holdout.id,
                                holdout_digest,
                            },
                        )),
                        error_code: None,
                    })))
                }
                _ => Err(Error::Conflict(
                    "holdout exists without its registered control".into(),
                )),
            }
        }
        ParsedRequest::ExperimentRegisterCurrent(request) => {
            let mut session = store.session().await?;
            let progress = IndependentEvaluationControl::registration_progress_in_session(
                ctx,
                &mut session,
                &request.control.id,
                &request.holdout.id,
            )
            .await?;
            let c = request.control.digest()?;
            let h = request.holdout.digest(&request.control)?;
            if progress.control_digest.as_deref().is_some_and(|v| v != c)
                || progress.holdout_digest.as_deref().is_some_and(|v| v != h)
            {
                return Err(Error::Conflict(
                    "registered experiment content differs".into(),
                ));
            }
            session.commit().await?;
            match (progress.control_digest, progress.holdout_digest) {
                (None, None) => Ok(ConsumerProgress::NotCommitted),
                // C is an input, while H and its checkpoint commit together.
                // Only the actual never-started or pre-H claimed phases prove
                // that this job has not committed H.
                (Some(_), None)
                    if (record.generation() == 0
                        && record.identity().lease_token.is_none()
                        && record.result().is_none())
                        || (record.step() == "claimed"
                            && matches!(
                                record.identity().state,
                                ManagementJobState::Running | ManagementJobState::Draining
                            )) =>
                {
                    Ok(ConsumerProgress::NotCommitted)
                }
                (Some(_), None) => Ok(ConsumerProgress::Unknown),
                (Some(control_digest), Some(holdout_digest)) => {
                    let owned_result = matches!(record.original_result(),
                        Some(ManagementResult::ExperimentRegistered {control_id,control_digest: saved_c,holdout_id,holdout_digest: saved_h})
                        if control_id == &request.control.id && saved_c == &control_digest
                            && holdout_id == &request.holdout.id && saved_h == &holdout_digest);
                    if record.identity().schema_version == evo_storage::MANAGEMENT_JOB_V2_SCHEMA
                        && record.identity().state == ManagementJobState::Cancelled
                        && !owned_result
                    {
                        return Ok(ConsumerProgress::NotCommitted);
                    }
                    if !owned_result
                        && !matches!(
                            record.step(),
                            "experiment_registered" | "experiment_already_registered"
                        )
                    {
                        return Ok(ConsumerProgress::Unknown);
                    }
                    Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                        state: ManagementJobState::Succeeded,
                        step: if record.identity().schema_version
                            == evo_storage::MANAGEMENT_JOB_V2_SCHEMA
                            && record.step() == "experiment_already_registered"
                        {
                            "experiment_already_registered"
                        } else {
                            "experiment_registered"
                        }
                        .into(),
                        result: Some(ManagementResultV2::Original(
                            ManagementResult::ExperimentRegistered {
                                control_id: request.control.id,
                                control_digest,
                                holdout_id: request.holdout.id,
                                holdout_digest,
                            },
                        )),
                        error_code: None,
                    })))
                }
                _ => Err(Error::Conflict(
                    "holdout exists without its registered control".into(),
                )),
            }
        }
        ParsedRequest::EvaluationStart(request) => {
            let stored_ticket_id = match record.original_result() {
                Some(ManagementResult::EvaluationTicketBlocked { ticket_id }) => {
                    Some(ticket_id.as_str())
                }
                _ => None,
            };
            let Some(current) =
                evaluation_start_existing_status(ctx, store, &request, stored_ticket_id).await?
            else {
                return Ok(ConsumerProgress::NotCommitted);
            };
            Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: ManagementJobState::Blocked,
                step: "ticket_issued_execution_blocked".into(),
                result: Some(ManagementResultV2::Original(
                    ManagementResult::EvaluationTicketBlocked {
                        ticket_id: current.ticket.id,
                    },
                )),
                error_code: Some("execution_provider_unconfigured".into()),
            })))
        }
        ParsedRequest::EvaluationStatus(request) => {
            // This is the real full read-only consumer. It does not claim the
            // historical ticket's own provider calls for this management job.
            match IndependentEvaluationControl::status(ctx, store, &request.ticket_id).await {
                Ok(_) | Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
            // This concrete adapter only reads. A missing ticket cannot start
            // or own any of the historical ticket's provider calls.
            Ok(ConsumerProgress::NotCommitted)
        }
        ParsedRequest::ReplayRun(request) => {
            let policy = fingerprint(&request.policy)?;
            let profile = fingerprint(&request.profile)?;
            let caps = fingerprint(&request.caps)?;
            let ids = if let Some(ManagementResult::ReplayStored { report_id, .. }) =
                record.original_result()
            {
                vec![report_id.clone()]
            } else {
                [
                    evo_core::replay::ReplayReportIdentityVersion::LegacyV2,
                    evo_core::replay::ReplayReportIdentityVersion::NextV3,
                ]
                .into_iter()
                .map(|version| {
                    evo_core::replay::replay_report_id_for_version(
                        version,
                        ctx.namespace(),
                        request.partition,
                        &request.pool_digest,
                        &policy,
                        &profile,
                        &caps,
                    )
                })
                .collect::<Result<Vec<_>>>()?
            };
            for id in ids {
                let mut session = store.session().await?;
                let present = match evo_storage::replay::replay_report_version_in_session(
                    &mut session,
                    ctx,
                    &id,
                )
                .await
                {
                    Ok(Some(_)) => true,
                    Err(evo_core::replay::ReplayReadIsolation::Source(Error::NotFound)) => false,
                    Ok(None) => return Ok(ConsumerProgress::Unknown),
                    Err(error) => {
                        return Err(crate::replay::replay_read_isolation_for_existing_api(error));
                    }
                };
                session.commit().await?;
                if !present {
                    continue;
                }
                let read = crate::replay::query_replay_report_record(ctx, store, &id)
                    .await
                    .map_err(crate::replay::replay_read_isolation_for_existing_api)?;
                let (actual_id, pool, semantic, actual_policy, actual_profile, actual_caps) =
                    if let Some(old) = read.record.report() {
                        (
                            &old.report_id,
                            &old.pool_digest,
                            &old.semantic_reports_digest,
                            &old.policy_digest,
                            &old.profile_digest,
                            &old.caps_digest,
                        )
                    } else if let Some(current) = read.record.current_report() {
                        (
                            &current.report_id,
                            &current.pool_digest,
                            &current.semantic_reports_digest,
                            &current.policy_digest,
                            &current.profile_digest,
                            &current.caps_digest,
                        )
                    } else {
                        return Err(Error::Invalid("invalid replay audit record".into()));
                    };
                if actual_id != &id
                    || pool != &request.pool_digest
                    || actual_policy != &policy
                    || actual_profile != &profile
                    || actual_caps != &caps
                {
                    return Err(Error::Conflict("replay report view digest mismatch".into()));
                }
                return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                    state: ManagementJobState::Succeeded,
                    step: "replay_stored".into(),
                    result: Some(ManagementResultV2::Original(
                        ManagementResult::ReplayStored {
                            report_id: id,
                            pool_digest: pool.clone(),
                            semantic_reports_digest: semantic.clone(),
                        },
                    )),
                    error_code: None,
                })));
            }
            // The bound private request and both exact producer report reads
            // prove no report commit. This adapter only recomputes locally and
            // writes that report in one final transaction; it has no provider
            // execution to drain. Its new-use pool/source gates remain in the
            // producer, not in this historical effect lookup.
            Ok(ConsumerProgress::NotCommitted)
        }
        ParsedRequest::CurriculumStep(request) => {
            let logical = crate::curriculum::probe_schedule_receipt_id(record.identity().id)?;
            let physical = format!(
                "e12-{}",
                fingerprint(&("probe_schedule_receipt_v1", &logical))?
            );
            let mut session = store.session().await?;
            let Some(row) = session.object_row(ctx, "artifact", &physical).await? else {
                session.commit().await?;
                return Ok(ConsumerProgress::NotCommitted);
            };
            if row.owner != ctx.actor() {
                return Err(Error::Forbidden);
            }
            let value = evo_storage::lifecycle::parse_strict_json(&row.body)?;
            let envelope: ManagementCurriculumEnvelope<crate::curriculum::ProbeScheduleReceiptV1> =
                serde_json::from_value(value).map_err(|_| {
                    Error::Conflict("probe schedule receipt differs from the request".into())
                })?;
            let receipt = envelope.payload;
            if envelope.schema_version != "rsia.curriculum_artifact_envelope.v1"
                || envelope.id != physical
                || envelope.record_kind != "probe_schedule_receipt_v1"
                || receipt.schema_version != crate::curriculum::ProbeScheduleReceiptV1::SCHEMA
                || receipt.id != logical
                || receipt.idempotency_key != record.identity().id
                || receipt.profile_id != request.profile_id
                || receipt.state_id != request.state_id
                || receipt.root_budget_limit_micros != request.root_budget_limit_micros
            {
                return Err(Error::Conflict(
                    "probe schedule receipt differs from the request".into(),
                ));
            }
            let profile_id = crate::curriculum::curriculum_profile_storage_id(&receipt.profile_id)?;
            let profile_row = session
                .object_row(ctx, "artifact", &profile_id)
                .await?
                .ok_or(Error::NotFound)?;
            let profile_value = evo_storage::lifecycle::parse_strict_json(&profile_row.body)?;
            let profile_envelope: ManagementCurriculumEnvelope<
                evo_core::curriculum::CurriculumControlProfileV1,
            > = serde_json::from_value(profile_value)
                .map_err(|_| Error::Conflict("curriculum artifact envelope mismatch".into()))?;
            if profile_envelope.schema_version != "rsia.curriculum_artifact_envelope.v1"
                || profile_envelope.id != profile_id
                || profile_envelope.record_kind != "curriculum_profile_v1"
            {
                return Err(Error::Conflict(
                    "curriculum artifact envelope mismatch".into(),
                ));
            }
            if profile_envelope.payload.profile_id != receipt.profile_id {
                return Err(Error::Conflict(
                    "curriculum artifact envelope mismatch".into(),
                ));
            }
            profile_envelope.payload.validate()?;
            let expected_edges: BTreeSet<_> = [
                (
                    "artifact".into(),
                    crate::curriculum::curriculum_probe_job_storage_id(&receipt.probe_job_id)?,
                ),
                (
                    "artifact".into(),
                    crate::curriculum::curriculum_state_storage_id(&receipt.state_id)?,
                ),
                ("artifact".into(), profile_id),
            ]
            .into_iter()
            .collect();
            if session
                .dependency_edges(ctx, "artifact", &physical)
                .await?
                .into_iter()
                .collect::<BTreeSet<_>>()
                != expected_edges
            {
                return Err(Error::Conflict(
                    "recorded probe job differs from its schedule receipt".into(),
                ));
            }
            session.commit().await?;
            let probe =
                crate::curriculum::verified_probe_job_view(ctx, store, &receipt.probe_job_id)
                    .await?;
            if probe.profile_id != receipt.profile_id
                || probe.state_id != receipt.state_id
                || probe.trigger_digest != receipt.trigger_digest
                || probe.root_budget_limit_micros != receipt.root_budget_limit_micros
                || probe.effective_monetary_limit_micros != 0
                || probe.provider_dispatch_count != 0
                || !probe.attempts.is_empty()
                || profile_envelope.payload.runtime_status
                    != evo_core::curriculum::CurriculumRuntimeStatus::Disabled
            {
                return Ok(ConsumerProgress::Unknown);
            }
            Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: ManagementJobState::Succeeded,
                step: "probe_scheduled".into(),
                result: Some(ManagementResultV2::Original(
                    ManagementResult::ProbeScheduled {
                        probe_job_id: probe.id,
                        trigger_digest: probe.trigger_digest,
                        terminal: probe.terminal,
                    },
                )),
                error_code: None,
            })))
        }
        ParsedRequest::ExplorationStart(request) => {
            let physical = crate::exploration::exploration_world_storage_id(&request.world.id)?;
            let mut session = store.session().await?;
            let present = session
                .object_row(ctx, "artifact", &physical)
                .await?
                .is_some();
            session.commit().await?;
            if !present {
                return Ok(ConsumerProgress::NotCommitted);
            }
            let registration =
                crate::exploration::verified_world_registration_view(ctx, store, &request.world.id)
                    .await?;
            crate::exploration::ensure_world_registered_as(ctx, store, &request.world).await?;
            let first = crate::exploration::first_decision(&request.world)?;
            if registration.context_signature != request.world.context_signature
                || registration.policy_digest != first.policy_digest
                || registration.caps_digest != first.caps_digest
            {
                return Err(Error::Conflict(
                    "exploration decision view differs from the stored result".into(),
                ));
            }
            Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: ManagementJobState::Succeeded,
                step: "exploration_started".into(),
                result: Some(ManagementResultV2::Original(
                    ManagementResult::ExplorationStarted {
                        world_id: request.world.id,
                        context_signature: request.world.context_signature,
                        prefix_digest: first.prefix_digest,
                        legal_actions_digest: first.legal_actions_digest,
                        policy_digest: first.policy_digest,
                        caps_digest: first.caps_digest,
                        action: first.action,
                    },
                )),
                error_code: None,
            })))
        }
        ParsedRequest::TraceExportPrepare(request) => {
            // Crash reconciliation: the record and the terminal job state were
            // written by one transaction, so this job's own record is the
            // proof its prepare committed.
            let job_id = record.identity().id;
            let mut session = store.session().await?;
            let record =
                crate::trace_export::load_live_record(ctx, &mut session, &request.export_id)
                    .await?;
            session.commit().await?;
            match record {
                Some(record) if record.prepare_job_id == job_id => {
                    Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                        state: ManagementJobState::Succeeded,
                        step: "trace_export_prepared".into(),
                        result: Some(ManagementResultV2::Trace(
                            ManagementTraceExportResultV2::TraceExportPrepared {
                                export_id: record.export_id,
                                record_id: record.id,
                                candidate_digest: record.candidate_digest,
                            },
                        )),
                        error_code: None,
                    })))
                }
                _ => Ok(ConsumerProgress::NotCommitted),
            }
        }
        ParsedRequest::TraceExportPublish(request) => {
            // Crash reconciliation anchored on the record: only this job's
            // reviewed record whose formal tree is exactly the frozen members
            // completes `delivered`; a missing or differing tree proves no
            // publication, and nothing is republished here.
            match crate::trace_export::reconcile_publication(
                ctx,
                store,
                &request.export_id,
                record.identity().id,
            )
            .await?
            {
                Some(delivered) => Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                    state: ManagementJobState::Succeeded,
                    step: "trace_export_delivered".into(),
                    result: Some(ManagementResultV2::Trace(
                        ManagementTraceExportResultV2::TraceExportDelivered {
                            receipt_digest: delivered
                                .delivery
                                .ok_or(Error::Internal)?
                                .receipt_digest,
                            export_id: delivered.export_id,
                            record_id: delivered.id,
                            candidate_digest: delivered.candidate_digest,
                        },
                    )),
                    error_code: None,
                }))),
                None => Ok(ConsumerProgress::NotCommitted),
            }
        }
        ParsedRequest::BudgetRootAuthorize(_)
        | ParsedRequest::BudgetStagePlanBind(_)
        | ParsedRequest::BudgetCallsListOpen(_)
        | ParsedRequest::BudgetCallReconcile(_) => {
            // These handlers write their business effect and the terminal job
            // state in one transaction. A stored terminal Budget result is
            // therefore the committed outcome; without one nothing was
            // committed by this job.
            let identity = record.identity();
            let result = record.result();
            if matches!(
                identity.state,
                ManagementJobState::Succeeded | ManagementJobState::Blocked
            ) && matches!(result, Some(ManagementResultV2::Budget(_)))
            {
                Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                    state: identity.state,
                    step: record.step().into(),
                    result,
                    error_code: record.error_code().map(str::to_owned),
                })))
            } else {
                Ok(ConsumerProgress::NotCommitted)
            }
        }
        // Unreachable: the import short-circuit above owns both operations.
        // The arms keep this match total without a wildcard.
        ParsedRequest::ImportRegister(_) | ParsedRequest::ImportExecute(_) => {
            Ok(ConsumerProgress::NotCommitted)
        }
        // Unreachable: the asset/export short-circuits above own these five.
        ParsedRequest::AssetStage(_)
        | ParsedRequest::AssetAbort(_)
        | ParsedRequest::AssetHandoff(_)
        | ParsedRequest::ExportPrepare(_)
        | ParsedRequest::ExportAbort(_) => Ok(ConsumerProgress::NotCommitted),
        // Unreachable: the monitoring short-circuit above owns these two.
        ParsedRequest::MonitoringDriftRecord(_) | ParsedRequest::ConsolidationTrigger(_) => {
            Ok(ConsumerProgress::NotCommitted)
        }
        // Unreachable: the seed short-circuit above owns both operations.
        ParsedRequest::SeedInstall(_) | ParsedRequest::SeedResetStage(_) => {
            Ok(ConsumerProgress::NotCommitted)
        }
        // Unreachable: the revocation short-circuit above owns these two.
        ParsedRequest::SourceRevoke(_)
        | ParsedRequest::CleanupContinue(_)
        | ParsedRequest::DevelopmentProbeComposeEnable(_)
        | ParsedRequest::DevelopmentProbeComposeDisable(_)
        | ParsedRequest::HostSurfaceRegister(_)
        | ParsedRequest::MemoryRecordsArchive(_)
        | ParsedRequest::MemoryCleanupRun(_) => Ok(ConsumerProgress::NotCommitted),
        ParsedRequest::ExportComplete(request) => {
            // A published tree whose SQL completion did not commit is an
            // exact-effect question, never an empty-failure guess: only the
            // full attempt/input/source/watermark/tree/bytes/dependency and
            // actual-directory agreement completes; a differing tree that
            // exists stays Unknown (Draining); an absent tree proves no
            // delivery.
            match crate::packages::PersistentPackageStore::inspect_export_completion_recovery(
                ctx,
                store,
                &request.export_id,
            )
            .await?
            {
                crate::packages::ExportCompletionInspection::Completed(_, completion) => Ok(
                    ConsumerProgress::Committed(Box::new(export_completed_outcome(&completion)?)),
                ),
                crate::packages::ExportCompletionInspection::Ready(_)
                | crate::packages::ExportCompletionInspection::PublishedUnverified => {
                    Ok(ConsumerProgress::Unknown)
                }
                crate::packages::ExportCompletionInspection::NotPublished => {
                    Ok(ConsumerProgress::NotCommitted)
                }
            }
        }
        ParsedRequest::OptimizationStep(_)
        | ParsedRequest::OptimizationStepV2(_)
        | ParsedRequest::BackupCreate(_)
        | ParsedRequest::DevelopmentControlRegister(_) => Err(Error::Internal),
        ParsedRequest::ServiceRegister(request) => {
            use crate::service_registration::{
                ServiceRegisterRequest, parse_service_register_request, registration_record,
                smoke_billing_scope, smoke_call_id, transport_code_digest,
            };
            let parsed = parse_service_register_request(&request.payload)?;
            let mut session = store.session().await?;
            match &parsed {
                ServiceRegisterRequest::Retire(retirement) => {
                    let stored = session
                        .registration_by_request_key(
                            ctx,
                            retirement.service_id(),
                            2,
                            retirement.request_key(),
                            retirement.request_sha256(),
                        )
                        .await?;
                    session.commit().await?;
                    match stored {
                        Some(stored) => Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                            state: ManagementJobState::Succeeded,
                            step: "service_retired".into(),
                            result: Some(ManagementResultV2::ServiceRegistration(
                                ManagementServiceRegistrationResultV2::ServiceRetired {
                                    service_id: retirement.service_id().to_owned(),
                                    revision: 2,
                                    registration_digest: stored.registration_digest,
                                },
                            )),
                            error_code: None,
                        }))),
                        None => Ok(ConsumerProgress::NotCommitted),
                    }
                }
                ServiceRegisterRequest::Register(description) => {
                    let stored = session
                        .registration_by_request_key(
                            ctx,
                            description.service_id(),
                            1,
                            description.request_key(),
                            description.request_sha256(),
                        )
                        .await?;
                    if let Some(stored) = stored {
                        let scope = if description.is_remote() {
                            Some(smoke_billing_scope(
                                ctx.namespace(),
                                ctx.actor(),
                                description.service_id(),
                                description.request_key(),
                            )?)
                        } else {
                            None
                        };
                        let derived = registration_record(
                            ctx.namespace(),
                            description,
                            &transport_code_digest(),
                        )?;
                        session.commit().await?;
                        return Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                            state: ManagementJobState::Succeeded,
                            step: "service_registered".into(),
                            result: Some(ManagementResultV2::ServiceRegistration(
                                ManagementServiceRegistrationResultV2::ServiceRegistered {
                                    service_id: description.service_id().to_owned(),
                                    revision: 1,
                                    registration_digest: stored.registration_digest,
                                    model_digest: stored.model_digest,
                                    pricing_version: derived.pricing_version,
                                    smoke_billing_scope: scope,
                                },
                            )),
                            error_code: None,
                        })));
                    }
                    if description.is_remote() {
                        let scope = smoke_billing_scope(
                            ctx.namespace(),
                            ctx.actor(),
                            description.service_id(),
                            description.request_key(),
                        )?;
                        let call_id = smoke_call_id(&scope);
                        let call = session.budget_call(ctx, &scope, &call_id).await?;
                        session.commit().await?;
                        if call.is_some_and(|call| {
                            call.state == evo_storage::budget::BudgetCallState::Dispatched
                        }) {
                            return Ok(ConsumerProgress::Unknown);
                        }
                    } else {
                        session.commit().await?;
                    }
                    Ok(ConsumerProgress::NotCommitted)
                }
            }
        }
        ParsedRequest::Blocked(request) => {
            if record.identity().operation != "meta.start"
                || request.schema_version != "rsia.management.meta_start.v1"
            {
                return Ok(ConsumerProgress::Unknown);
            }
            // This admitted concrete adapter has no business writer or
            // outbound work. Restore its exact terminal without executing it
            // again; result=None does not replace any accounting lookup.
            Ok(ConsumerProgress::Committed(Box::new(JobOutcome {
                state: ManagementJobState::Blocked,
                step: "blocked_feature".into(),
                result: None,
                error_code: Some(format!(
                    "{}_consumer_unavailable",
                    record.identity().operation
                )),
            })))
        }
    }
}

// A physical consumer may currently prove less than this authenticated job
// already committed. That is uncertainty, never permission to erase refs.
fn committed_result_is_preserved(
    stored: Option<&ManagementResultV2>,
    actual: Option<&ManagementResultV2>,
) -> Result<bool> {
    if !stored_result_has_side_effect(stored) {
        return Ok(true);
    }
    let (Some(stored), Some(actual)) = (stored, actual) else {
        return Ok(false);
    };
    if fingerprint(stored)? == fingerprint(actual)? {
        return Ok(true);
    }
    match (stored, actual) {
        (
            ManagementResultV2::Partial(ManagementPartialResultV2::ControlRegistered {
                control_id,
                control_digest,
            }),
            ManagementResultV2::Original(ManagementResult::ExperimentRegistered {
                control_id: actual_id,
                control_digest: actual_digest,
                ..
            }),
        ) => Ok(control_id == actual_id && control_digest == actual_digest),
        (
            ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryCleanupPartial {
                snapshots_deleted: s_snaps,
                receipts_deleted: s_rcpts,
                postings_deleted: s_postings,
                runs_archived: s_runs,
                records_archived: s_recs,
                export_file: s_export,
            }),
            ManagementResultV2::Memory(
                ManagementMemoryResultV2::MemoryCleanupPartial {
                    snapshots_deleted: a_snaps,
                    receipts_deleted: a_rcpts,
                    postings_deleted: a_postings,
                    runs_archived: a_runs,
                    records_archived: a_recs,
                    export_file: a_export,
                }
                | ManagementMemoryResultV2::MemoryCleanupCompleted {
                    snapshots_deleted: a_snaps,
                    receipts_deleted: a_rcpts,
                    postings_deleted: a_postings,
                    runs_archived: a_runs,
                    records_archived: a_recs,
                    export_file: a_export,
                },
            ),
        ) => Ok(a_snaps >= s_snaps
            && a_rcpts >= s_rcpts
            && a_postings >= s_postings
            && a_runs >= s_runs
            && a_recs >= s_recs
            && (s_export.is_none() || a_export == s_export)),
        (
            ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryRecordsArchivePartial {
                archived: s_archived,
                not_active: s_not_active,
            }),
            ManagementResultV2::Memory(
                ManagementMemoryResultV2::MemoryRecordsArchivePartial {
                    archived: a_archived,
                    not_active: a_not_active,
                }
                | ManagementMemoryResultV2::MemoryRecordsArchived {
                    archived: a_archived,
                    not_active: a_not_active,
                },
            ),
        ) => Ok(a_archived >= s_archived
            && a_not_active.len() >= s_not_active.len()
            && a_not_active.starts_with(s_not_active)),
        _ => Ok(false),
    }
}

fn progress_preserves_committed_result(
    stored: Option<&ManagementResultV2>,
    progress: &ConsumerProgress,
) -> Result<bool> {
    match progress {
        ConsumerProgress::Unknown => Ok(true),
        ConsumerProgress::NotCommitted => Ok(!stored_result_has_side_effect(stored)),
        ConsumerProgress::Committed(outcome) => {
            committed_result_is_preserved(stored, outcome.result.as_ref())
        }
    }
}

async fn consumer_progress_or_unknown(
    ctx: &Context,
    store: &Store,
    record: &VersionedManagementJob,
) -> Result<ConsumerProgress> {
    match consumer_progress(ctx, store, record).await {
        Ok(progress) => {
            if progress_preserves_committed_result(record.result().as_ref(), &progress)? {
                Ok(progress)
            } else {
                Ok(ConsumerProgress::Unknown)
            }
        }
        Err(
            error @ (Error::ClockRegressed | Error::OccurrenceTimeColumnInvalid | Error::Internal),
        ) => Err(error),
        Err(
            Error::Invalid(_)
            | Error::Forbidden
            | Error::NotFound
            | Error::Conflict(_)
            | Error::Capacity(_)
            | Error::Budget
            | Error::Cancelled,
        ) => Ok(ConsumerProgress::Unknown),
    }
}

fn pending_terminal(state: ManagementJobState) -> Option<ManagementPendingTerminalState> {
    match state {
        ManagementJobState::Succeeded => Some(ManagementPendingTerminalState::Succeeded),
        ManagementJobState::Failed => Some(ManagementPendingTerminalState::Failed),
        ManagementJobState::Cancelled => Some(ManagementPendingTerminalState::Cancelled),
        ManagementJobState::Blocked => Some(ManagementPendingTerminalState::Blocked),
        _ => None,
    }
}

fn restored_terminal(state: ManagementPendingTerminalState) -> ManagementJobState {
    match state {
        ManagementPendingTerminalState::Succeeded => ManagementJobState::Succeeded,
        ManagementPendingTerminalState::Failed => ManagementJobState::Failed,
        ManagementPendingTerminalState::Cancelled => ManagementJobState::Cancelled,
        ManagementPendingTerminalState::Blocked => ManagementJobState::Blocked,
    }
}

fn apply_completed_outcome(current: &mut ManagementJobV2, outcome: &JobOutcome) -> Result<()> {
    if pending_terminal(outcome.state).is_none() {
        return Err(Error::Conflict(
            "management worker did not return a terminal outcome".into(),
        ));
    }
    if !committed_result_is_preserved(current.result.as_ref(), outcome.result.as_ref())? {
        current.state = ManagementJobState::Draining;
        return Ok(());
    }
    let partial_control = matches!(
        outcome.result.as_ref(),
        Some(ManagementResultV2::Partial(_))
    );
    let partial =
        partial_control || outcome.error_code.as_deref() == Some("blocked_partial_commit");
    let committed = outcome.has_committed_side_effect()
        || partial
        || (current.operation == "optimization.step"
            && current.cancel_arrival == Some(ManagementCancelArrival::AfterSideEffect));
    if partial {
        current.state = ManagementJobState::Blocked;
        current.step = if partial_control {
            "control_registered".into()
        } else {
            outcome.step.clone()
        };
        current.result = outcome.result.clone();
        current.error_code = Some("blocked_partial_commit".into());
    } else if current.cancel_requested && !committed {
        current.state = ManagementJobState::Cancelled;
        current.step = "cancelled".into();
        current.result = if current.operation == "optimization.step" {
            outcome.result.clone()
        } else {
            None
        };
        current.error_code = Some("cancelled".into());
    } else {
        current.state = outcome.state;
        current.step = outcome
            .step
            .strip_suffix(":cancel_after_side_effect")
            .unwrap_or(&outcome.step)
            .to_owned();
        current.result = outcome.result.clone();
        current.error_code = outcome.error_code.clone();
    }
    if current.cancel_requested {
        current.cancel_arrival = Some(
            if committed || current.cancel_arrival == Some(ManagementCancelArrival::AfterSideEffect)
            {
                ManagementCancelArrival::AfterSideEffect
            } else {
                ManagementCancelArrival::BeforeSideEffect
            },
        );
    }
    current.pending_terminal_state = None;
    current.lease_token = None;
    current.lease_until = 0;
    Ok(())
}

/// The original live-fence writer is still strict, including terminal/stale
/// early-return. Its sole production caller has actually awaited the worker.
async fn finish_claim(
    ctx: &Context,
    store: &Store,
    claimed: &ManagementJobV2,
    outcome: JobOutcome,
) -> Result<()> {
    let mut session = store.session().await?;
    let record = load_job_record_in_session(ctx, &mut session, &claimed.id).await?;
    if is_terminal(record.identity().state) {
        session.commit().await?;
        return Ok(());
    }
    let mut current = record.into_unfinished_v2()?;
    ensure_fence(&current, claimed)?;
    apply_completed_outcome(&mut current, &outcome)?;
    put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
    session
        .audit(ctx, "management.job.finish", &current.id)
        .await?;
    session.commit().await
}

impl ManagementDispatcher {
    /// Invoked after the job's cancel commit or after an actual worker exit.
    /// The reader transaction is released before the original Store wrappers.
    async fn optimization_budget_actions(&self, ctx: &Context, job_id: &str) -> Result<()> {
        let mut session = self.store.session().await?;
        let record = load_job_record_in_session(ctx, &mut session, job_id).await?;
        let requested = record.cancel_requested();
        let facts = optimization_ledger_or_unknown(ctx, &mut session, &record).await?;
        session.commit().await?;
        let Some(facts) = facts else { return Ok(()) };
        for owned in facts.calls {
            let call = &owned.call;
            let cancel = match call.state {
                evo_storage::budget::BudgetCallState::Reserved => {
                    // A newer Reserved fence is not ours to release.
                    call.lease_token == owned.reference.lease_token
                        && call.lease_epoch == owned.reference.lease_epoch
                }
                evo_storage::budget::BudgetCallState::Dispatched => requested,
                _ => false,
            };
            if !cancel {
                continue;
            }
            let fence = evo_storage::budget::BudgetCallFence {
                billing_scope: call.billing_scope.clone(),
                call_id: call.call_id.clone(),
                actual_input_digest: call.actual_input_digest.clone(),
                lease_token: call.lease_token.clone(),
                lease_epoch: call.lease_epoch,
                now: now()?,
            };
            // Only original budget semantics: proven Reserved release;
            // Dispatched -> Uncertain; no refund/re-dispatch/automatic charge.
            self.store
                .cancel_budget_call(ctx, &fence, "management_job_stopped")
                .await?;
        }
        Ok(())
    }
}

impl ManagementDispatcher {
    /// Own the `export.complete` crash reconciliation. `Some` means this path
    /// decided the job (recovered, already completed, failed with no tree left
    /// behind, or an unverified tree kept Draining); `None` means the formal
    /// tree is absent and the generic NotCommitted path answers honestly.
    async fn finish_export_complete(
        &self,
        ctx: &Context,
        claimed: &ManagementJobV2,
        _observed: &ObservedWorkerExit,
    ) -> Result<Option<ManagementJobState>> {
        let request = match load_private_request(ctx, &self.store, claimed).await {
            Ok(ParsedRequest::ExportComplete(request)) => request,
            Ok(_) => {
                return Err(Error::Conflict(
                    "export completion job input differs".into(),
                ));
            }
            // A revocation tombstone hides the export id, but the dependency
            // edge written at submit still names it.
            Err(InputFault::Redacted { .. }) => {
                let mut session = self.store.session().await?;
                let edges = session
                    .dependency_edges(ctx, "artifact", &claimed.private_input_ref)
                    .await?;
                session.commit().await?;
                let [(_, export_id)] = edges.as_slice() else {
                    // Not expected: without the id nothing can be proven.
                    return self
                        .mark_export_complete_draining(ctx, claimed, None)
                        .await
                        .map(Some);
                };
                let revoked = JobOutcome {
                    state: ManagementJobState::Failed,
                    step: "private_input_redacted".into(),
                    result: None,
                    error_code: Some(SOURCE_REVOKED_CODE.into()),
                };
                return self
                    .export_tree_unverified(ctx, claimed, export_id, Some(revoked))
                    .await;
            }
            Err(InputFault::Other(error @ (Error::ClockRegressed | Error::Internal))) => {
                return Err(error);
            }
            // Absent/damaged input without a recoverable export id: the
            // generic NotCommitted path answers honestly.
            Err(InputFault::Other(_)) => return Ok(None),
        };
        let inspection =
            crate::packages::PersistentPackageStore::inspect_export_completion_recovery(
                ctx,
                &self.store,
                &request.export_id,
            )
            .await;
        let inspection = match inspection {
            Ok(inspection) => inspection,
            Err(error @ (Error::ClockRegressed | Error::Internal)) => return Err(error),
            // The stored attempt or its closure cannot be read as the exact
            // preimage (absent, foreign or redacted).
            Err(error) => {
                let failed = JobOutcome {
                    state: ManagementJobState::Failed,
                    step: "failed".into(),
                    result: None,
                    error_code: Some(error_code(&error).into()),
                };
                return self
                    .export_tree_unverified(ctx, claimed, &request.export_id, Some(failed))
                    .await;
            }
        };
        match inspection {
            crate::packages::ExportCompletionInspection::NotPublished => Ok(None),
            crate::packages::ExportCompletionInspection::PublishedUnverified => {
                self.export_tree_unverified(ctx, claimed, &request.export_id, None)
                    .await
            }
            crate::packages::ExportCompletionInspection::Ready(_)
            | crate::packages::ExportCompletionInspection::Completed(_, _) => self
                .recover_export_complete(ctx, claimed, &request.export_id, &inspection)
                .await
                .map(Some),
        }
    }

    /// The tree cannot be verified. The formal directory is the only residue a
    /// worker can leave and the worker is gone: while it exists the job stays
    /// Draining for an operator (nothing is deleted here); once it is gone the
    /// job left nothing behind and `failed`, if any, is its end.
    async fn export_tree_unverified(
        &self,
        ctx: &Context,
        claimed: &ManagementJobV2,
        export_id: &str,
        failed: Option<JobOutcome>,
    ) -> Result<Option<ManagementJobState>> {
        let directory = self.store.local_export_directory(ctx, export_id)?;
        match tokio::fs::symlink_metadata(&directory).await {
            Ok(_) => self
                .mark_export_complete_draining(
                    ctx,
                    claimed,
                    Some("export_tree_unverified_operator_action"),
                )
                .await
                .map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(outcome) = failed else {
                    return Ok(None);
                };
                let mut session = self.store.session().await?;
                let record = load_job_record_in_session(ctx, &mut session, &claimed.id).await?;
                if is_terminal(record.identity().state) {
                    let state = record.identity().state;
                    session.commit().await?;
                    return Ok(Some(state));
                }
                let mut current = record.into_unfinished_v2()?;
                if !same_claim_fields(&current, claimed) {
                    return Err(Error::Conflict("management job lease fence changed".into()));
                }
                apply_completed_outcome(&mut current, &outcome)?;
                now()?;
                put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
                session
                    .audit(ctx, "management.job.finish", &current.id)
                    .await?;
                session.commit().await?;
                Ok(Some(current.state))
            }
            Err(_) => Err(Error::Internal),
        }
    }

    /// Draining writes only when the state or a given `step` changes.
    async fn mark_export_complete_draining(
        &self,
        ctx: &Context,
        claimed: &ManagementJobV2,
        step: Option<&str>,
    ) -> Result<ManagementJobState> {
        let mut session = self.store.session().await?;
        let record = load_job_record_in_session(ctx, &mut session, &claimed.id).await?;
        if is_terminal(record.identity().state) {
            let state = record.identity().state;
            session.commit().await?;
            return Ok(state);
        }
        let mut current = record.into_unfinished_v2()?;
        if !same_claim_fields(&current, claimed) {
            return Err(Error::Conflict("management job lease fence changed".into()));
        }
        if current.state != ManagementJobState::Draining
            || step.is_some_and(|step| current.step != step)
        {
            current.state = ManagementJobState::Draining;
            if let Some(step) = step {
                current.step = step.into();
            }
            now()?;
            put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
            session
                .audit(ctx, "management.job.draining", &current.id)
                .await?;
        }
        session.commit().await?;
        Ok(ManagementJobState::Draining)
    }

    async fn recover_export_complete(
        &self,
        ctx: &Context,
        claimed: &ManagementJobV2,
        export_id: &str,
        inspection: &crate::packages::ExportCompletionInspection,
    ) -> Result<ManagementJobState> {
        let mut session = self.store.registered_blob_write_session().await?;
        let record = load_job_record_in_session(ctx, &mut session, &claimed.id).await?;
        if is_terminal(record.identity().state) {
            let state = record.identity().state;
            session.commit().await?;
            return Ok(state);
        }
        let mut current = record.into_unfinished_v2()?;
        if !same_claim_fields(&current, claimed) {
            return Err(Error::Conflict("management job lease fence changed".into()));
        }
        // Only the SQL completion is written in this transaction; the published
        // tree is verified, never staged, renamed or rewritten.
        let completion =
            crate::packages::PersistentPackageStore::recover_export_completion_in_session(
                ctx,
                &self.store,
                &mut session,
                export_id,
                inspection,
            )
            .await?;
        let outcome = export_completed_outcome(&completion)?;
        apply_completed_outcome(&mut current, &outcome)?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        session.commit().await?;
        Ok(ManagementJobState::Succeeded)
    }
}

impl ManagementDispatcher {
    /// The outcome of a step that was running when the process ended and whose
    /// route this build must not send on (plan2:H2-09). `None` leaves the
    /// restart as it was observed. What was already sent settles as stored.
    async fn route_of_another_build(
        &self,
        ctx: &Context,
        claimed: &ManagementJobV2,
        observed: &ObservedWorkerExit,
    ) -> Result<Option<ObservedWorkerExit>> {
        if !matches!(observed, ObservedWorkerExit::Restarted)
            || claimed.operation != "optimization.step"
            || claimed.state != ManagementJobState::Running
            || claimed.cancel_requested
            || claimed.error_code.is_some()
        {
            return Ok(None);
        }
        let Some(digest) = &claimed.routing_policy_digest else {
            return Ok(None);
        };
        let checked = match self.optimization_runtime.as_deref() {
            Some(OptimizationSource::PerJob(factory)) => {
                factory.runtime(ctx, &self.store, digest).await.map(|_| ())
            }
            Some(OptimizationSource::Serve(_)) => {
                let mut session = self.store.session().await?;
                let routed = session.routing_policy_with_services(ctx, digest).await?;
                session.commit().await?;
                match routed {
                    Some(routed) => {
                        crate::stage_router::StageBrokerRouter::verify_policy_for_build(
                            ctx.namespace(),
                            &routed.policy,
                            &routed.services,
                        )
                    }
                    None => Ok(()),
                }
            }
            _ => return Ok(None),
        };
        match checked {
            Err(Error::Conflict(code)) if code == "routing_service_code_changed" => {
                Ok(Some(ObservedWorkerExit::Completed(JobOutcome {
                    state: ManagementJobState::Failed,
                    step: "failed".into(),
                    result: None,
                    error_code: Some(code),
                })))
            }
            _ => Ok(None),
        }
    }

    /// Reconciles `service.register` on worker exit or restart without ever
    /// re-sending a smoke request or re-deducting the parent budget
    /// (plan2:AM-38, plan2:H2-09).
    async fn finish_service_register(
        &self,
        ctx: &Context,
        claimed: &ManagementJobV2,
        observed: &ObservedWorkerExit,
    ) -> Result<Option<ManagementJobState>> {
        use crate::service_registration::{
            ServiceRegisterRequest, SmokeOutcome, abort_smoke_test, finish_smoke_test,
            parse_service_register_request, registration_record, smoke_billing_scope,
            smoke_call_id, transport_code_digest,
        };
        use evo_storage::budget::{BudgetCallFence, BudgetCallState};

        if matches!(
            observed,
            ObservedWorkerExit::BeforeConsumerFailed(_)
                | ObservedWorkerExit::BeforeCommitFailed(_)
                | ObservedWorkerExit::NeverStarted
        ) {
            return Ok(None);
        }
        let ParsedRequest::ServiceRegister(request) =
            (match load_private_request(ctx, &self.store, claimed).await {
                Ok(req) => req,
                Err(InputFault::Other(error @ (Error::ClockRegressed | Error::Internal))) => {
                    return Err(error);
                }
                Err(_) => return Ok(None),
            })
        else {
            return Ok(None);
        };
        let parsed = parse_service_register_request(&request.payload)?;
        let ServiceRegisterRequest::Register(description) = &parsed else {
            return Ok(None);
        };
        if !description.is_remote() {
            return Ok(None);
        }
        let scope = smoke_billing_scope(
            ctx.namespace(),
            ctx.actor(),
            description.service_id(),
            description.request_key(),
        )?;
        let call_id = smoke_call_id(&scope);

        let (stored_row, root, call) = {
            let mut session = self.store.session().await?;
            let stored = session
                .registration_by_request_key(
                    ctx,
                    description.service_id(),
                    1,
                    description.request_key(),
                    description.request_sha256(),
                )
                .await?;
            let root = session.root_budget(ctx, &scope).await?;
            let call = session.budget_call(ctx, &scope, &call_id).await?;
            session.commit().await?;
            (stored, root, call)
        };

        if let Some(stored) = stored_row {
            if let Some(call) = &call
                && !call.execution_closed
                && let Some(dispatch_id) = &call.dispatch_id
            {
                let close_now = self.store.now()?;
                self.store
                    .close_budget_call_execution(
                        ctx,
                        &scope,
                        &call_id,
                        dispatch_id,
                        "smoke_registered_recovery",
                        close_now,
                    )
                    .await?;
            }
            let derived =
                registration_record(ctx.namespace(), description, &transport_code_digest())?;
            let outcome = JobOutcome {
                state: ManagementJobState::Succeeded,
                step: "service_registered".into(),
                result: Some(ManagementResultV2::ServiceRegistration(
                    ManagementServiceRegistrationResultV2::ServiceRegistered {
                        service_id: description.service_id().to_owned(),
                        revision: 1,
                        registration_digest: stored.registration_digest,
                        model_digest: stored.model_digest,
                        pricing_version: derived.pricing_version,
                        smoke_billing_scope: Some(scope),
                    },
                )),
                error_code: None,
            };
            let mut session = self.store.session().await?;
            let actual = load_job_record_in_session(ctx, &mut session, &claimed.id).await?;
            if is_terminal(actual.identity().state) {
                let state = actual.identity().state;
                session.commit().await?;
                return Ok(Some(state));
            }
            let mut current = actual.into_unfinished_v2()?;
            if !same_claim_fields(&current, claimed) {
                return Err(Error::Conflict("management job lease fence changed".into()));
            }
            apply_completed_outcome(&mut current, &outcome)?;
            put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
            session
                .audit(ctx, "management.job.finish", &current.id)
                .await?;
            let state = current.state;
            session.commit().await?;
            return Ok(Some(state));
        }

        let Some(root) = root else {
            return Ok(None);
        };

        let mut inferred_code = "smoke_failed";
        let mut was_dispatched_at_recovery = false;
        match call {
            None => {
                if !root.stopped {
                    let abort_now = self.store.now()?;
                    let mut session = self.store.session().await?;
                    abort_smoke_test(&mut session, ctx, &parsed, None, abort_now).await?;
                    session.commit().await?;
                }
            }
            Some(call) => match call.state {
                BudgetCallState::Reserved => {
                    let abort_now = self.store.now()?;
                    let fence = BudgetCallFence {
                        billing_scope: call.billing_scope.clone(),
                        call_id: call.call_id.clone(),
                        actual_input_digest: call.actual_input_digest.clone(),
                        lease_token: call.lease_token.clone(),
                        lease_epoch: call.lease_epoch,
                        now: abort_now,
                    };
                    let mut session = self.store.session().await?;
                    abort_smoke_test(&mut session, ctx, &parsed, Some(&fence), abort_now).await?;
                    session.commit().await?;
                }
                BudgetCallState::Dispatched => {
                    was_dispatched_at_recovery = true;
                    inferred_code = "smoke_uncertain";
                    let end_now = self.store.now()?;
                    let end_now_ms = self.store.now_millis()?;
                    let fence = BudgetCallFence {
                        billing_scope: call.billing_scope.clone(),
                        call_id: call.call_id.clone(),
                        actual_input_digest: call.actual_input_digest.clone(),
                        lease_token: call.lease_token.clone(),
                        lease_epoch: call.lease_epoch,
                        now: end_now,
                    };
                    let mut session = self.store.session().await?;
                    finish_smoke_test(
                        &mut session,
                        ctx,
                        &parsed,
                        &fence,
                        &SmokeOutcome::Uncertain,
                        end_now_ms,
                    )
                    .await?;
                    session.commit().await?;
                    if let Some(dispatch_id) = &call.dispatch_id {
                        self.store
                            .close_budget_call_execution(
                                ctx,
                                &scope,
                                &call_id,
                                dispatch_id,
                                "smoke_uncertain_recovery",
                                end_now,
                            )
                            .await?;
                    }
                }
                BudgetCallState::Uncertain => {
                    inferred_code = "smoke_uncertain";
                    if !root.stopped {
                        let abort_now = self.store.now()?;
                        let mut session = self.store.session().await?;
                        abort_smoke_test(&mut session, ctx, &parsed, None, abort_now).await?;
                        session.commit().await?;
                    }
                    if !call.execution_closed
                        && let Some(dispatch_id) = &call.dispatch_id
                    {
                        let close_now = self.store.now()?;
                        self.store
                            .close_budget_call_execution(
                                ctx,
                                &scope,
                                &call_id,
                                dispatch_id,
                                "smoke_uncertain_recovery",
                                close_now,
                            )
                            .await?;
                    }
                }
                BudgetCallState::Finalized
                | BudgetCallState::Cancelled
                | BudgetCallState::Released => {
                    if !root.stopped {
                        let abort_now = self.store.now()?;
                        let mut session = self.store.session().await?;
                        abort_smoke_test(&mut session, ctx, &parsed, None, abort_now).await?;
                        session.commit().await?;
                    }
                    if !call.execution_closed
                        && let Some(dispatch_id) = &call.dispatch_id
                    {
                        let close_now = self.store.now()?;
                        self.store
                            .close_budget_call_execution(
                                ctx,
                                &scope,
                                &call_id,
                                dispatch_id,
                                "smoke_failed_recovery",
                                close_now,
                            )
                            .await?;
                    }
                }
            },
        }

        let final_code = if !was_dispatched_at_recovery
            && let ObservedWorkerExit::Completed(outcome) = observed
            && outcome.state == ManagementJobState::Failed
            && let Some(code) = &outcome.error_code
        {
            code.clone()
        } else {
            inferred_code.to_owned()
        };

        let mut session = self.store.session().await?;
        let actual = load_job_record_in_session(ctx, &mut session, &claimed.id).await?;
        if is_terminal(actual.identity().state) {
            let state = actual.identity().state;
            session.commit().await?;
            return Ok(Some(state));
        }
        let mut current = actual.into_unfinished_v2()?;
        if !same_claim_fields(&current, claimed) {
            return Err(Error::Conflict("management job lease fence changed".into()));
        }
        if current.cancel_requested {
            current.cancel_arrival = Some(ManagementCancelArrival::AfterSideEffect);
        }
        current.state = ManagementJobState::Failed;
        current.step = "service_register_failed".into();
        current.result = None;
        current.error_code = Some(final_code);
        current.pending_terminal_state = None;
        current.lease_token = None;
        current.lease_until = 0;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(ctx, "management.job.finish", &current.id)
            .await?;
        let state = current.state;
        session.commit().await?;
        Ok(Some(state))
    }

    async fn finish_observed_worker(
        &self,
        ctx: &Context,
        claimed: &ManagementJobV2,
        observed: &ObservedWorkerExit,
    ) -> Result<ManagementJobState> {
        if claimed.operation == "backup.create" {
            return backup::finish_observed(ctx, &self.store, claimed, observed).await;
        }
        let lost = crate::boxed(|| self.route_of_another_build(ctx, claimed, observed)).await?;
        let observed = lost.as_ref().unwrap_or(observed);
        if claimed.operation == "optimization.step" {
            let current = load_job_record(ctx, &self.store, &claimed.id).await?;
            if is_terminal(current.identity().state) {
                return Ok(current.identity().state);
            }
            // This entry owns a real exit/startup witness. Budget work happens
            // outside the subsequent management writer transaction.
            self.optimization_budget_actions(ctx, &claimed.id).await?;
            if let Some(state) =
                crate::boxed(|| self.close_unbalanced_optimization(ctx, claimed, observed)).await?
            {
                return Ok(state);
            }
        }
        if claimed.operation == "export.complete"
            && !matches!(
                observed,
                ObservedWorkerExit::Completed(outcome)
                    if outcome.state != ManagementJobState::Failed
            )
            && let Some(state) = self.finish_export_complete(ctx, claimed, observed).await?
        {
            return Ok(state);
        }
        if claimed.operation == "service.register"
            && let Some(state) = self.finish_service_register(ctx, claimed, observed).await?
        {
            return Ok(state);
        }
        if let ObservedWorkerExit::Completed(outcome) = observed
            && outcome.state != ManagementJobState::Failed
            && claimed.operation != "optimization.step"
        {
            match finish_claim(ctx, &self.store, claimed, outcome.clone()).await {
                Ok(()) => {
                    return Ok(load_job_record(ctx, &self.store, &claimed.id)
                        .await?
                        .identity()
                        .state);
                }
                Err(Error::Conflict(reason)) if reason == "management job lease fence changed" => {}
                Err(error) => return Err(error),
            }
        }
        // One actual worker has exited, or startup owns the data directory.
        // Ordinary old workers never reach this expired-lease reconciliation.
        let _at = now()?;
        let record = load_job_record(ctx, &self.store, &claimed.id).await?;
        if is_terminal(record.identity().state) {
            return Ok(record.identity().state);
        }
        let progress = match observed {
            // An owned pre-consumer/never-started exit or an executed reader/
            // rolled-back producer proves no new business commit, not an empty query.
            ObservedWorkerExit::BeforeConsumerFailed(_)
            | ObservedWorkerExit::BeforeCommitFailed(_)
            | ObservedWorkerExit::NeverStarted => ConsumerProgress::NotCommitted,
            ObservedWorkerExit::Completed(outcome)
                if outcome.state != ManagementJobState::Failed =>
            {
                ConsumerProgress::NotCommitted
            }
            // Normal failures retain their outcome, but may still follow a C/H
            // commit or unresolved execution. Reload the actual progress.
            ObservedWorkerExit::Completed(_)
            | ObservedWorkerExit::Failed(_)
            | ObservedWorkerExit::Restarted => {
                consumer_progress_or_unknown(ctx, &self.store, &record).await?
            }
        };
        let mut session = self.store.session().await?;
        let actual = load_job_record_in_session(ctx, &mut session, &claimed.id).await?;
        if is_terminal(actual.identity().state) {
            let state = actual.identity().state;
            session.commit().await?;
            return Ok(state);
        }
        let mut current = actual.into_unfinished_v2()?;
        let before = fingerprint(&current)?;
        if !same_claim_fields(&current, claimed) {
            return Err(Error::Conflict("management job lease fence changed".into()));
        }
        let progress = if progress_preserves_committed_result(current.result.as_ref(), &progress)? {
            progress
        } else {
            ConsumerProgress::Unknown
        };
        if current.operation == "optimization.step" {
            let current_record = VersionedManagementJob::V2(current.clone());
            let accounting =
                optimization_accounting_or_unknown(ctx, &mut session, &current_record).await?;
            if current.cancel_requested
                && accounting
                    .as_ref()
                    .is_some_and(|facts| facts.has_business_side_effect())
            {
                current.cancel_arrival = Some(ManagementCancelArrival::AfterSideEffect);
            }
            if let Some(facts) = &accounting {
                let actual = optimization_accounting_progress(facts, &current_record)?;
                if let ConsumerProgress::Committed(outcome) = actual
                    && progress_preserves_committed_result(
                        current.result.as_ref(),
                        &ConsumerProgress::Committed(outcome.clone()),
                    )?
                    && (facts.terminal.is_some() || facts.historical_terminal)
                {
                    let original_token = current.lease_token.clone();
                    let original_until = current.lease_until;
                    apply_completed_outcome(&mut current, &outcome)?;
                    if facts.pending() {
                        current.pending_terminal_state = pending_terminal(current.state);
                        current.state = ManagementJobState::Draining;
                        current.lease_token = original_token;
                        current.lease_until = original_until;
                    }
                    if fingerprint(&current)? != before {
                        now()?;
                        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
                        session
                            .audit(
                                ctx,
                                if current.state == ManagementJobState::Draining {
                                    "management.job.draining"
                                } else {
                                    "management.job.finish"
                                },
                                &current.id,
                            )
                            .await?;
                    }
                    let state = current.state;
                    session.commit().await?;
                    return Ok(state);
                }
            }
            let pre_consumer_exit = matches!(
                observed,
                ObservedWorkerExit::BeforeConsumerFailed(_) | ObservedWorkerExit::NeverStarted
            ) && current.optimization.is_none();
            let unresolved =
                !pre_consumer_exit && accounting.as_ref().is_none_or(|facts| facts.pending());
            if current.cancel_requested
                && accounting
                    .as_ref()
                    .is_some_and(|facts| facts.has_business_side_effect())
            {
                current.cancel_arrival = Some(ManagementCancelArrival::AfterSideEffect);
            }
            if unresolved {
                let original_token = current.lease_token.clone();
                let original_until = current.lease_until;
                if let ObservedWorkerExit::Completed(outcome)
                | ObservedWorkerExit::BeforeConsumerFailed(outcome) = observed
                {
                    apply_completed_outcome(&mut current, outcome)?;
                    if let Some(target) = pending_terminal(current.state) {
                        current.pending_terminal_state = Some(target);
                    }
                    current.lease_token = original_token;
                    current.lease_until = original_until;
                }
                let failure = match observed {
                    ObservedWorkerExit::Failed(code) => Some(code),
                    ObservedWorkerExit::Completed(outcome)
                        if outcome.state == ManagementJobState::Failed =>
                    {
                        outcome.error_code.as_ref()
                    }
                    _ => None,
                };
                if let Some(code) = failure
                    && let Some(facts) = &accounting
                {
                    if !facts.compiled.is_empty() || !facts.historical_compiled.is_empty() {
                        current.pending_terminal_state =
                            Some(ManagementPendingTerminalState::Blocked);
                        current.step = "optimization_partial_commit".into();
                        current.error_code = Some("blocked_partial_commit".into());
                    } else if facts.terminal.is_none()
                        && !facts.historical_terminal
                        && !stored_result_has_side_effect(current.result.as_ref())
                    {
                        current.pending_terminal_state = Some(if current.cancel_requested {
                            ManagementPendingTerminalState::Cancelled
                        } else {
                            ManagementPendingTerminalState::Failed
                        });
                        current.step = if current.cancel_requested {
                            "cancelled".into()
                        } else {
                            "worker_exited_before_commit".into()
                        };
                        current.error_code = Some(if current.cancel_requested {
                            "cancelled".into()
                        } else {
                            code.clone()
                        });
                    }
                }
                current.state = ManagementJobState::Draining;
                if current.cancel_requested
                    && accounting
                        .as_ref()
                        .is_some_and(|facts| facts.has_business_side_effect())
                {
                    current.cancel_arrival = Some(ManagementCancelArrival::AfterSideEffect);
                }
                if fingerprint(&current)? != before {
                    now()?;
                    put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
                    session
                        .audit(ctx, "management.job.draining", &current.id)
                        .await?;
                }
                session.commit().await?;
                return Ok(ManagementJobState::Draining);
            }
        }
        match observed {
            ObservedWorkerExit::Completed(outcome)
                if outcome.state != ManagementJobState::Failed =>
            {
                apply_completed_outcome(&mut current, outcome)?;
            }
            ObservedWorkerExit::BeforeConsumerFailed(outcome)
            | ObservedWorkerExit::BeforeCommitFailed(outcome) => {
                // These private outcomes came from an owned pre-consumer exit
                // or an actual reader/rolled-back producer, not request data.
                apply_completed_outcome(&mut current, outcome)?;
            }
            _ => match progress {
                ConsumerProgress::Unknown => {
                    current.state = ManagementJobState::Draining;
                    // Existing step/result/error/refs stay intact. No guessed
                    // terminal, no new dispatch and no empty-fee completion.
                    let failure = match observed {
                        ObservedWorkerExit::Completed(outcome) => outcome.error_code.as_ref(),
                        ObservedWorkerExit::Failed(code) => Some(code),
                        _ => None,
                    };
                    if let Some(code) = failure
                        && !current.diagnostics.last().is_some_and(|last| {
                            last.code == *code && last.observed_generation == current.generation
                        })
                    {
                        push_diagnostic(&mut current, code, _at);
                    }
                }
                ConsumerProgress::Committed(mut outcome) => {
                    if let Some(state) = current.pending_terminal_state {
                        outcome.state = restored_terminal(state);
                        outcome.step = current.step.clone();
                        outcome.result = current.result.clone();
                        outcome.error_code = current.error_code.clone();
                    } else if matches!(
                        outcome.result.as_ref(),
                        Some(ManagementResultV2::Memory(
                            ManagementMemoryResultV2::MemoryCleanupPartial { .. }
                                | ManagementMemoryResultV2::MemoryRecordsArchivePartial { .. }
                        ))
                    ) && !current.cancel_requested
                        && let ObservedWorkerExit::Failed(code) = observed
                    {
                        outcome.error_code = Some(code.clone());
                    }
                    apply_completed_outcome(&mut current, &outcome)?;
                }
                ConsumerProgress::NotCommitted
                    if current.step != "experiment_already_registered"
                        && stored_result_has_side_effect(current.result.as_ref()) =>
                {
                    // Re-read current is authoritative even if it acquired a
                    // committed reference after the earlier progress read.
                    current.state = ManagementJobState::Draining;
                }
                ConsumerProgress::NotCommitted if current.pending_terminal_state.is_some() => {
                    let outcome = JobOutcome {
                        state: restored_terminal(
                            current.pending_terminal_state.ok_or(Error::Internal)?,
                        ),
                        step: current.step.clone(),
                        result: current.result.clone(),
                        error_code: current.error_code.clone(),
                    };
                    apply_completed_outcome(&mut current, &outcome)?;
                }
                ConsumerProgress::NotCommitted => {
                    let outcome = if let ObservedWorkerExit::Completed(outcome) = observed {
                        outcome.clone()
                    } else {
                        let (step, code) = if current.cancel_requested {
                            ("cancelled", "cancelled".to_owned())
                        } else {
                            let code = match observed {
                                ObservedWorkerExit::Failed(code) => code.clone(),
                                _ => "management_worker_exited".into(),
                            };
                            let step = if current.operation == "replay.run"
                                && current.step == "before_replay_run"
                                && matches!(observed, ObservedWorkerExit::Failed(code) if code == "not_found")
                            {
                                // NotCommitted already proved both exact report
                                // identities absent for this offline producer.
                                "failed"
                            } else {
                                "worker_exited_before_commit"
                            };
                            (step, code)
                        };
                        JobOutcome {
                            state: if current.cancel_requested {
                                ManagementJobState::Cancelled
                            } else {
                                ManagementJobState::Failed
                            },
                            step: step.into(),
                            result: None,
                            error_code: Some(code),
                        }
                    };
                    apply_completed_outcome(&mut current, &outcome)?;
                }
            },
        }
        if fingerprint(&current)? == before {
            let state = current.state;
            session.commit().await?;
            return Ok(state);
        }
        now()?;
        put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
        session
            .audit(
                ctx,
                if current.state == ManagementJobState::Draining {
                    "management.job.draining"
                } else {
                    "management.job.finish"
                },
                &current.id,
            )
            .await?;
        session.commit().await?;
        Ok(current.state)
    }
}

impl ManagementDispatcher {
    /// Ends an optimization job whose ledger rows are not its registered calls
    /// (plan2:D-122). `None` when the ledger is balanced or cannot be read. The
    /// releases, the root stop, the audit and the terminal are one transaction.
    async fn close_unbalanced_optimization(
        &self,
        ctx: &Context,
        claimed: &ManagementJobV2,
        observed: &ObservedWorkerExit,
    ) -> Result<Option<ManagementJobState>> {
        let mut session = self.store.session().await?;
        let record = load_job_record_in_session(ctx, &mut session, &claimed.id).await?;
        if is_terminal(record.identity().state) {
            let state = record.identity().state;
            session.commit().await?;
            return Ok(Some(state));
        }
        let facts = optimization_ledger_or_unknown(ctx, &mut session, &record).await?;
        let Some(mut facts) = facts.filter(|facts| !facts.balanced()) else {
            session.commit().await?;
            return Ok(None);
        };
        // What the committed facts end with, read before the rows are changed.
        let committed = optimization_accounting_progress(&facts, &record)?;
        let mut current = record.into_unfinished_v2()?;
        if !same_claim_fields(&current, claimed) {
            return Err(Error::Conflict("management job lease fence changed".into()));
        }
        let before = fingerprint(&current)?;
        let at = now()?;
        // Reconciliation takes no Reserved row, so one that was never
        // dispatched is released once its lease has run out.
        for (call, _) in &mut facts.foreign {
            if !expired_undispatched_reservation(call, at) {
                continue;
            }
            let fence = evo_storage::budget::BudgetCallFence {
                billing_scope: call.billing_scope.clone(),
                call_id: call.call_id.clone(),
                actual_input_digest: call.actual_input_digest.clone(),
                lease_token: call.lease_token.clone(),
                lease_epoch: call.lease_epoch,
                now: at,
            };
            *call = session
                .release_undispatched_budget_call(ctx, &fence, "management_job_stopped")
                .await?;
        }
        if current.cancel_requested {
            let effect = !facts.compiled.is_empty()
                || !facts.historical_compiled.is_empty()
                || facts.rows().any(|call| call.dispatch_id.is_some());
            if effect {
                current.cancel_arrival = Some(ManagementCancelArrival::AfterSideEffect);
            } else {
                current
                    .cancel_arrival
                    .get_or_insert(ManagementCancelArrival::BeforeSideEffect);
            }
        }
        // In the same write that drains or ends the job for its ledger.
        if let Some(reason) = original_end_code(&current, &committed, observed)? {
            keep_original_end(&mut current, &reason, at);
        }
        if facts.rows().any(ledger_row_open) {
            current.state = ManagementJobState::Draining;
            if fingerprint(&current)? != before {
                put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
                session
                    .audit(ctx, "management.job.draining", &current.id)
                    .await?;
            }
            session.commit().await?;
            return Ok(Some(ManagementJobState::Draining));
        }

        facts.foreign.sort_by(|(a, _), (b, _)| {
            (&a.billing_scope, &a.call_id).cmp(&(&b.billing_scope, &b.call_id))
        });
        facts.missing.sort_by(|(a, _), (b, _)| {
            (&a.billing_scope, &a.call_id).cmp(&(&b.billing_scope, &b.call_id))
        });
        let foreign_calls: Vec<_> = facts
            .foreign
            .into_iter()
            .map(|(call, mismatch)| ManagementForeignLedgerCall {
                billing_scope: call.billing_scope,
                call_id: call.call_id,
                state: call.state,
                reserved_micros: call.reserved_micros,
                actual_cost_micros: call.actual_cost_micros,
                mismatch,
            })
            .collect();
        let mut missing_calls = Vec::new();
        let mut roots = BTreeSet::new();
        for (reference, mismatch) in facts.missing {
            let last_event = session
                .last_budget_call_event(ctx, &reference.billing_scope, &reference.call_id)
                .await?
                .map(ledger_call_event)
                .transpose()?;
            roots.insert(reference.billing_scope.clone());
            missing_calls.push(ManagementMissingLedgerCall {
                billing_scope: reference.billing_scope,
                call_id: reference.call_id,
                root_budget_id: reference.root_budget_id,
                request_digest: reference.request_digest,
                producer: reference.producer,
                amount: ManagementLedgerAmount::Unknown,
                last_event,
                mismatch,
            });
        }
        let code = if missing_calls.is_empty() {
            FOREIGN_LEDGER_CODE
        } else {
            LEDGER_MISSING_CODE
        };
        let limit_bytes = u64::try_from(self.record_limit).map_err(|_| Error::Internal)?;
        let ledger = ledger_summary(&foreign_calls, &missing_calls, limit_bytes)?;
        let mut terminal = current.clone();
        terminal.state = ManagementJobState::Blocked;
        terminal.step = "optimization_ledger_unbalanced".into();
        terminal.result = Some(ManagementResultV2::Optimization(
            ManagementOptimizationResultV2::OptimizationLedgerUnbalanced {
                foreign_calls,
                missing_calls,
            },
        ));
        terminal.error_code = Some(code.into());
        terminal.pending_terminal_state = None;
        terminal.lease_token = None;
        terminal.lease_until = 0;
        terminal.finished_at = terminal.finished_at.or(Some(at));
        let fits = serde_json::to_string(&terminal)
            .map_err(|_| Error::Internal)?
            .len()
            <= self.record_limit;
        // A missing call that could not be written down is remembered apart
        // from the overflow, which foreign rows alone may have raised first.
        let missing_audited = current
            .diagnostics
            .iter()
            .any(|one| one.code == LEDGER_MISSING_CODE);
        // The lists may not fit, but a missing call still stops its root.
        for scope in &roots {
            session
                .stop_root_budget(ctx, scope, LEDGER_MISSING_CODE, at)
                .await?;
        }
        let audit = format!("management.optimization.{code}");
        if fits {
            if !(missing_audited && code == LEDGER_MISSING_CODE) {
                session.audit(ctx, &audit, &terminal.id).await?;
            }
            put_management_job(&mut session, ctx, ctx.actor(), &mut terminal).await?;
            session
                .audit(ctx, "management.job.finish", &terminal.id)
                .await?;
            session.commit().await?;
            return Ok(Some(ManagementJobState::Blocked));
        }
        current.state = ManagementJobState::Draining;
        let mut raised = Vec::new();
        if code == LEDGER_MISSING_CODE && !missing_audited {
            session.audit(ctx, &audit, &current.id).await?;
            raised.push((LEDGER_MISSING_CODE, None));
        }
        // One entry holds the lists' summary and follows them as they change.
        match current
            .diagnostics
            .iter_mut()
            .find(|one| one.code == RECORD_TOO_LARGE_CODE)
        {
            Some(held) if held.ledger.as_ref() == Some(&ledger) => {}
            Some(held) => {
                held.observed_generation = current.generation;
                held.recorded_at = at;
                held.ledger = Some(ledger);
            }
            None => raised.push((RECORD_TOO_LARGE_CODE, Some(ledger))),
        }
        for (code, ledger) in raised {
            push_ledger_diagnostic(&mut current, code, at, ledger);
        }
        if fingerprint(&current)? != before {
            put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
            session
                .audit(ctx, "management.job.draining", &current.id)
                .await?;
        }
        session.commit().await?;
        Ok(Some(ManagementJobState::Draining))
    }
}

/// What is kept of two call lists that do not fit: how long each is, and the
/// size and digest of their canonical JSON.
fn ledger_summary(
    foreign_calls: &[ManagementForeignLedgerCall],
    missing_calls: &[ManagementMissingLedgerCall],
    limit_bytes: u64,
) -> Result<ManagementDiagnosticLedger> {
    // A `Value` object keeps its keys sorted, at every depth.
    let lists = serde_json::json!({
        "foreign_calls": foreign_calls,
        "missing_calls": missing_calls,
    });
    let bytes = serde_json::to_vec(&lists).map_err(|_| Error::Internal)?;
    let count = |len: usize| u64::try_from(len).map_err(|_| Error::Internal);
    Ok(ManagementDiagnosticLedger {
        foreign_calls: count(foreign_calls.len())?,
        missing_calls: count(missing_calls.len())?,
        list_bytes: count(bytes.len())?,
        list_sha256: hash(&bytes),
        limit_bytes,
        terminal_list: false,
    })
}

/// The kind and, where the event records one, the amount of a ledger event.
fn ledger_call_event(
    event: evo_storage::budget::RootBudgetLedgerEvent,
) -> Result<ManagementLedgerCallEvent> {
    let details: Value = serde_json::from_str(&event.details).map_err(|_| Error::Internal)?;
    let amount_micros = [
        "amount_micros",
        "raw_amount_micros",
        "reserved_micros",
        "released_micros",
    ]
    .iter()
    .find_map(|key| details.get(key).and_then(Value::as_i64));
    Ok(ManagementLedgerCallEvent {
        kind: event.event_kind,
        amount_micros,
    })
}

async fn cancel_job_atomic(
    ctx: &Context,
    store: &Store,
    job_id: &str,
) -> Result<VersionedManagementJob> {
    identifier(job_id)?;
    let mut session = store.session().await?;
    let record = load_job_record_in_session(ctx, &mut session, job_id).await?;
    if let VersionedManagementJob::V2(saved) = &record
        && is_terminal(saved.state)
        && !saved.cancel_requested
        && ((saved.operation == "backup.create"
            && matches!(saved.result, Some(ManagementResultV2::Backup(_))))
            || (matches!(
                saved.operation.as_str(),
                "import.register" | "import.execute"
            ) && matches!(saved.result, Some(ManagementResultV2::Import(_))))
            || (matches!(
                saved.operation.as_str(),
                "asset.stage"
                    | "asset.abort"
                    | "asset.handoff"
                    | "export.prepare"
                    | "export.complete"
                    | "export.abort"
            ) && matches!(saved.result, Some(ManagementResultV2::AssetExport(_))))
            || (matches!(
                saved.operation.as_str(),
                "monitoring.drift.record" | "consolidation.trigger"
            ) && matches!(saved.result, Some(ManagementResultV2::Monitoring(_))))
            || (matches!(
                saved.operation.as_str(),
                "seed.install" | "seed.reset_stage"
            ) && matches!(saved.result, Some(ManagementResultV2::Seed(_))))
            || (matches!(
                saved.operation.as_str(),
                "source.revoke" | "cleanup.continue"
            ) && matches!(saved.result, Some(ManagementResultV2::Revocation(_))))
            || (matches!(
                saved.operation.as_str(),
                "development.probe_compose.enable" | "development.probe_compose.disable"
            ) && matches!(saved.result, Some(ManagementResultV2::ProbeCompose(_))))
            || (saved.operation == "service.register"
                && matches!(
                    saved.result,
                    Some(ManagementResultV2::ServiceRegistration(_))
                ))
            || (saved.operation == "development.control.register"
                && matches!(
                    saved.result,
                    Some(ManagementResultV2::DevelopmentControl(_))
                ))
            || (matches!(
                saved.operation.as_str(),
                "memory.records.archive" | "memory.cleanup.run"
            ) && matches!(saved.result, Some(ManagementResultV2::Memory(_)))))
    {
        let mut job = saved.clone();
        now()?;
        job.cancel_requested = true;
        job.cancel_arrival = Some(ManagementCancelArrival::AfterSideEffect);
        // Already terminal: preserve existing finished_at (including None on legacy records).
        session.put(ctx, "job", &job.id, ctx.actor(), &job).await?;
        session.audit(ctx, "management.job.cancel", &job.id).await?;
        session.commit().await?;
        return Ok(VersionedManagementJob::V2(job));
    }
    if is_terminal(record.identity().state) || record.cancel_requested() {
        // Includes old terminal v1 and already-requested Running/Draining:
        // logical zero-write, no new audit/revision/arrival and no migration.
        session.commit().await?;
        return Ok(record);
    }
    let optimization_effect = if record.identity().operation == "optimization.step" {
        optimization_accounting_or_unknown(ctx, &mut session, &record)
            .await?
            .map(|facts| facts.has_business_side_effect())
    } else {
        None
    };
    let mut job = record.into_unfinished_v2()?;
    let _at = now()?;
    let never_claimed = job.state == ManagementJobState::Queued
        && job.generation == 0
        && job.lease_token.is_none()
        && job.result.is_none();
    job.cancel_requested = true;
    if never_claimed && job_group_holds_rows(ctx, &mut session, &job).await? {
        keep_end_reason(&mut job, "cancelled", _at);
        job.state = ManagementJobState::Draining;
    } else if never_claimed {
        job.state = ManagementJobState::Cancelled;
        job.step = "cancelled_before_claim".into();
        job.error_code = Some("cancelled".into());
        job.cancel_arrival = Some(ManagementCancelArrival::BeforeSideEffect);
        job.lease_until = 0;
    } else {
        // Cancellation prevents future checkpoints. Execution or fees may
        // still be in flight, so the actual worker exit/reconciler owns closure.
        job.state = if job.operation == "backup.create" {
            ManagementJobState::Running
        } else {
            ManagementJobState::Draining
        };
        if job.operation == "optimization.step" {
            if let Some(after) = optimization_effect {
                job.cancel_arrival = Some(
                    if after || job.cancel_arrival == Some(ManagementCancelArrival::AfterSideEffect)
                    {
                        ManagementCancelArrival::AfterSideEffect
                    } else {
                        ManagementCancelArrival::BeforeSideEffect
                    },
                );
            }
        } else if job.operation == "backup.create" {
            job.cancel_arrival = Some(if stored_result_has_side_effect(job.result.as_ref()) {
                ManagementCancelArrival::AfterSideEffect
            } else {
                ManagementCancelArrival::BeforeSideEffect
            });
        } else if job.step == "experiment_already_registered" {
            job.cancel_arrival = Some(ManagementCancelArrival::BeforeSideEffect);
        } else if stored_result_has_side_effect(job.result.as_ref()) {
            job.cancel_arrival = Some(ManagementCancelArrival::AfterSideEffect);
        }
    }
    put_management_job(&mut session, ctx, ctx.actor(), &mut job).await?;
    session.audit(ctx, "management.job.cancel", &job.id).await?;
    session.commit().await?;
    Ok(VersionedManagementJob::V2(job))
}

async fn renew_claim(ctx: &Context, store: &Store, claimed: &ManagementJobV2) -> Result<()> {
    let mut session = store.session().await?;
    let record = load_job_record_in_session(ctx, &mut session, &claimed.id).await?;
    if is_terminal(record.identity().state) {
        session.commit().await?;
        return Ok(());
    }
    let at = now()?;
    let mut current = record.into_unfinished_v2()?;
    if current.state != ManagementJobState::Running
        || current.cancel_requested
        || !same_claim_fields(&current, claimed)
        || current.lease_until <= at
    {
        return Err(Error::Conflict("management job lease fence changed".into()));
    }
    current.lease_until = at
        .checked_add(60)
        .ok_or_else(|| Error::Invalid("management lease clock exceeds i64".into()))?;
    put_management_job(&mut session, ctx, ctx.actor(), &mut current).await?;
    session
        .audit(ctx, "management.job.renew", &current.id)
        .await?;
    session.commit().await
}

fn stored_result_has_side_effect(result: Option<&ManagementResultV2>) -> bool {
    match result {
        Some(ManagementResultV2::Partial(_)) => true,
        Some(ManagementResultV2::Optimization(_)) => true,
        Some(ManagementResultV2::Trace(_)) => true,
        Some(ManagementResultV2::Backup(_)) => true,
        Some(ManagementResultV2::Budget(ManagementBudgetResultV2::OpenCallsListed { .. })) => false,
        Some(ManagementResultV2::Budget(_)) => true,
        Some(ManagementResultV2::Import(_)) => true,
        Some(ManagementResultV2::AssetExport(_)) => true,
        Some(ManagementResultV2::Monitoring(_)) => true,
        Some(ManagementResultV2::Seed(_)) => true,
        Some(ManagementResultV2::Revocation(_)) => true,
        Some(ManagementResultV2::ProbeCompose(_)) => true,
        Some(ManagementResultV2::ServiceRegistration(_)) => true,
        Some(ManagementResultV2::DevelopmentControl(_)) => true,
        Some(ManagementResultV2::HostSurface(_)) => true,
        Some(ManagementResultV2::Memory(_)) => true,
        Some(ManagementResultV2::Original(
            ManagementResult::EvaluationStatus { .. }
            | ManagementResult::EvaluationStatusReadV2 { .. },
        ))
        | None => false,
        Some(ManagementResultV2::Original(_)) => true,
    }
}

fn ensure_fence(current: &ManagementJobV2, claimed: &ManagementJobV2) -> Result<()> {
    if current.state != ManagementJobState::Running
        || !same_claim_fields(current, claimed)
        || current.lease_until <= now()?
    {
        return Err(Error::Conflict("management job lease fence changed".into()));
    }
    Ok(())
}

fn is_terminal(state: ManagementJobState) -> bool {
    matches!(
        state,
        ManagementJobState::Succeeded
            | ManagementJobState::Failed
            | ManagementJobState::Cancelled
            | ManagementJobState::Blocked
    )
}

/// Persists a management job record and stamps `finished_at` on the first write
/// of any terminal state (`plan2:H1-02`).
pub(super) async fn put_management_job(
    session: &mut Session,
    ctx: &Context,
    owner: &str,
    job: &mut ManagementJobV2,
) -> Result<()> {
    if is_terminal(job.state) && job.finished_at.is_none() {
        job.finished_at = Some(now()?);
    }
    session.put(ctx, "job", &job.id, owner, &*job).await
}

fn ensure_owner(ctx: &Context, job: &ManagementJob) -> Result<()> {
    if job.schema_version != evo_storage::MANAGEMENT_JOB_V1_SCHEMA
        || job.owner_actor != ctx.actor()
        || job.owner_role != ctx.role()
    {
        return Err(Error::NotFound);
    }
    Ok(())
}

fn parse_request(operation: &str, payload: Value) -> Result<ParsedRequest> {
    let invalid = || Error::Invalid("invalid management payload".into());
    let parsed = match operation {
        "experiment.register" => match payload["schema_version"].as_str() {
            Some("rsia.management.experiment_register.v1") => ParsedRequest::ExperimentRegister(
                Box::new(serde_json::from_value(payload).map_err(|_| invalid())?),
            ),
            Some("rsia.management.experiment_register.v2") => {
                ParsedRequest::ExperimentRegisterCurrent(Box::new(
                    serde_json::from_value(payload).map_err(|_| invalid())?,
                ))
            }
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "evaluation.start" => {
            ParsedRequest::EvaluationStart(serde_json::from_value(payload).map_err(|_| invalid())?)
        }
        "evaluation.status" => {
            ParsedRequest::EvaluationStatus(serde_json::from_value(payload).map_err(|_| invalid())?)
        }
        "replay.run" => ParsedRequest::ReplayRun(Box::new(
            serde_json::from_value(payload).map_err(|_| invalid())?,
        )),
        "curriculum.step" => {
            ParsedRequest::CurriculumStep(serde_json::from_value(payload).map_err(|_| invalid())?)
        }
        "exploration.start" => ParsedRequest::ExplorationStart(Box::new(
            serde_json::from_value(payload).map_err(|_| invalid())?,
        )),
        "optimization.step" => match payload["schema_version"].as_str() {
            Some(OPTIMIZATION_STEP_V1_SCHEMA) => ParsedRequest::OptimizationStep(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            Some(crate::compiler_derivation::OPTIMIZATION_STEP_V2_SCHEMA) => {
                ParsedRequest::OptimizationStepV2(Box::new(
                    crate::compiler_derivation::parse_optimization_step_v2(&payload)?,
                ))
            }
            _ => return Err(Error::Invalid("invalid_input".into())),
        },
        "trace.export" => match payload["schema_version"].as_str() {
            Some("rsia.management.trace_export.prepare.v1") => ParsedRequest::TraceExportPrepare(
                Box::new(serde_json::from_value(payload).map_err(|_| invalid())?),
            ),
            Some("rsia.management.trace_export.publish.v1") => ParsedRequest::TraceExportPublish(
                Box::new(serde_json::from_value(payload).map_err(|_| invalid())?),
            ),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "backup.create" => {
            ParsedRequest::BackupCreate(serde_json::from_value(payload).map_err(|_| invalid())?)
        }
        "budget.root.authorize" => match payload["schema_version"].as_str() {
            Some(BUDGET_ROOT_AUTHORIZE_SCHEMA) => ParsedRequest::BudgetRootAuthorize(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "budget.stage_plan.bind" => match payload["schema_version"].as_str() {
            Some(BUDGET_STAGE_PLAN_BIND_SCHEMA) => ParsedRequest::BudgetStagePlanBind(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "budget.calls.list_open" => match payload["schema_version"].as_str() {
            Some(BUDGET_CALLS_LIST_OPEN_SCHEMA) => ParsedRequest::BudgetCallsListOpen(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "budget.call.reconcile" => match payload["schema_version"].as_str() {
            Some(BUDGET_CALL_RECONCILE_SCHEMA) => ParsedRequest::BudgetCallReconcile(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "import.register" => match payload["schema_version"].as_str() {
            Some(IMPORT_REGISTER_SCHEMA) => ParsedRequest::ImportRegister(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "import.execute" => match payload["schema_version"].as_str() {
            Some(IMPORT_EXECUTE_SCHEMA) => ParsedRequest::ImportExecute(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "asset.stage" => match payload["schema_version"].as_str() {
            Some(ASSET_STAGE_SCHEMA) => ParsedRequest::AssetStage(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "asset.abort" => match payload["schema_version"].as_str() {
            Some(ASSET_ABORT_SCHEMA) => ParsedRequest::AssetAbort(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "asset.handoff" => match payload["schema_version"].as_str() {
            Some(ASSET_HANDOFF_SCHEMA) => ParsedRequest::AssetHandoff(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "export.prepare" => match payload["schema_version"].as_str() {
            Some(EXPORT_PREPARE_SCHEMA) => ParsedRequest::ExportPrepare(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "export.complete" => match payload["schema_version"].as_str() {
            Some(EXPORT_COMPLETE_SCHEMA) => ParsedRequest::ExportComplete(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "export.abort" => match payload["schema_version"].as_str() {
            Some(EXPORT_ABORT_SCHEMA) => ParsedRequest::ExportAbort(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "monitoring.drift.record" => match payload["schema_version"].as_str() {
            Some(MONITORING_DRIFT_RECORD_SCHEMA) => ParsedRequest::MonitoringDriftRecord(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "consolidation.trigger" => match payload["schema_version"].as_str() {
            Some(CONSOLIDATION_TRIGGER_SCHEMA) => ParsedRequest::ConsolidationTrigger(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "source.revoke" => match payload["schema_version"].as_str() {
            Some(SOURCE_REVOKE_SCHEMA) => ParsedRequest::SourceRevoke(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "cleanup.continue" => match payload["schema_version"].as_str() {
            Some(CLEANUP_CONTINUE_SCHEMA) => ParsedRequest::CleanupContinue(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "seed.install" => match payload["schema_version"].as_str() {
            Some(SEED_INSTALL_SCHEMA) => ParsedRequest::SeedInstall(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "seed.reset_stage" => match payload["schema_version"].as_str() {
            Some(SEED_RESET_STAGE_SCHEMA) => ParsedRequest::SeedResetStage(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "development.probe_compose.enable" => match payload["schema_version"].as_str() {
            Some(DEVELOPMENT_PROBE_COMPOSE_ENABLE_SCHEMA) => {
                ParsedRequest::DevelopmentProbeComposeEnable(Box::new(
                    serde_json::from_value(payload).map_err(|_| invalid())?,
                ))
            }
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "development.probe_compose.disable" => match payload["schema_version"].as_str() {
            Some(DEVELOPMENT_PROBE_COMPOSE_DISABLE_SCHEMA) => {
                ParsedRequest::DevelopmentProbeComposeDisable(Box::new(
                    serde_json::from_value(payload).map_err(|_| invalid())?,
                ))
            }
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "service.register" => {
            let parsed = crate::service_registration::parse_service_register_request(&payload)?;
            return Ok(ParsedRequest::ServiceRegister(Box::new(
                ServiceRegisterManagementRequest {
                    request_key: parsed.request_key().to_owned(),
                    payload,
                },
            )));
        }
        "development.control.register" => match payload["schema_version"].as_str() {
            Some(DEVELOPMENT_CONTROL_REGISTER_SCHEMA) => ParsedRequest::DevelopmentControlRegister(
                Box::new(serde_json::from_value(payload).map_err(|_| invalid())?),
            ),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "host_surface.register" => match payload["schema"].as_str() {
            Some(HOST_SURFACE_REGISTER_SCHEMA) => ParsedRequest::HostSurfaceRegister(Box::new(
                serde_json::from_value(payload).map_err(|_| invalid())?,
            )),
            _ => {
                return Err(Error::Invalid(
                    "unsupported management payload schema".into(),
                ));
            }
        },
        "meta.start" => {
            ParsedRequest::Blocked(serde_json::from_value(payload).map_err(|_| invalid())?)
        }
        "memory.records.archive" => {
            return Ok(ParsedRequest::MemoryRecordsArchive(Box::new(
                serde_json::from_value(payload)
                    .map_err(|_| Error::Invalid("invalid_input".into()))?,
            )));
        }
        "memory.cleanup.run" => {
            return Ok(ParsedRequest::MemoryCleanupRun(Box::new(
                serde_json::from_value(payload)
                    .map_err(|_| Error::Invalid("invalid_input".into()))?,
            )));
        }
        _ => return Err(Error::Invalid("unknown management operation".into())),
    };
    let expected = match &parsed {
        ParsedRequest::ExperimentRegisterCurrent(_) => {
            "rsia.management.experiment_register.v2".into()
        }
        ParsedRequest::OptimizationStepV2(_) => {
            crate::compiler_derivation::OPTIMIZATION_STEP_V2_SCHEMA.into()
        }
        ParsedRequest::TraceExportPrepare(_) => "rsia.management.trace_export.prepare.v1".into(),
        ParsedRequest::TraceExportPublish(_) => "rsia.management.trace_export.publish.v1".into(),
        ParsedRequest::HostSurfaceRegister(_) => HOST_SURFACE_REGISTER_SCHEMA.into(),
        _ => format!("rsia.management.{}.v1", operation.replace('.', "_")),
    };
    let actual = match &parsed {
        ParsedRequest::ExperimentRegister(request) => &request.schema_version,
        ParsedRequest::ExperimentRegisterCurrent(request) => &request.schema_version,
        ParsedRequest::EvaluationStart(request) => &request.schema_version,
        ParsedRequest::EvaluationStatus(request) => &request.schema_version,
        ParsedRequest::ReplayRun(request) => &request.schema_version,
        ParsedRequest::CurriculumStep(request) => &request.schema_version,
        ParsedRequest::ExplorationStart(request) => &request.schema_version,
        ParsedRequest::Blocked(request) => &request.schema_version,
        ParsedRequest::OptimizationStep(request) => &request.schema_version,
        ParsedRequest::OptimizationStepV2(request) => &request.schema_version,
        ParsedRequest::TraceExportPrepare(request) => &request.schema_version,
        ParsedRequest::TraceExportPublish(request) => &request.schema_version,
        ParsedRequest::BackupCreate(request) => &request.schema_version,
        ParsedRequest::BudgetRootAuthorize(request) => &request.schema_version,
        ParsedRequest::BudgetStagePlanBind(request) => &request.schema_version,
        ParsedRequest::BudgetCallsListOpen(request) => &request.schema_version,
        ParsedRequest::BudgetCallReconcile(request) => &request.schema_version,
        ParsedRequest::ImportRegister(request) => &request.schema_version,
        ParsedRequest::ImportExecute(request) => &request.schema_version,
        ParsedRequest::AssetStage(request) => &request.schema_version,
        ParsedRequest::AssetAbort(request) => &request.schema_version,
        ParsedRequest::AssetHandoff(request) => &request.schema_version,
        ParsedRequest::ExportPrepare(request) => &request.schema_version,
        ParsedRequest::ExportComplete(request) => &request.schema_version,
        ParsedRequest::ExportAbort(request) => &request.schema_version,
        ParsedRequest::MonitoringDriftRecord(request) => &request.schema_version,
        ParsedRequest::ConsolidationTrigger(request) => &request.schema_version,
        ParsedRequest::SeedInstall(request) => &request.schema_version,
        ParsedRequest::SeedResetStage(request) => &request.schema_version,
        ParsedRequest::SourceRevoke(request) => &request.schema_version,
        ParsedRequest::CleanupContinue(request) => &request.schema_version,
        ParsedRequest::DevelopmentProbeComposeEnable(request) => &request.schema_version,
        ParsedRequest::DevelopmentProbeComposeDisable(request) => &request.schema_version,
        ParsedRequest::ServiceRegister(_) => unreachable!("service.register returns early"),
        ParsedRequest::DevelopmentControlRegister(request) => &request.schema_version,
        ParsedRequest::HostSurfaceRegister(request) => &request.schema,
        ParsedRequest::MemoryRecordsArchive(_) | ParsedRequest::MemoryCleanupRun(_) => {
            return Ok(parsed);
        }
    };
    if actual != &expected {
        return Err(Error::Invalid(
            "unsupported management payload schema".into(),
        ));
    }
    Ok(parsed)
}

fn stable_id(prefix: &str, ctx: &Context, operation: &str, request_key: &str) -> String {
    let digest = hash(
        format!(
            "{}\0{}\0{}\0{}",
            ctx.namespace(),
            ctx.actor(),
            operation,
            request_key
        )
        .as_bytes(),
    );
    format!("{prefix}-{}", &digest[..24])
}

async fn private_dependencies_for_loaded(
    ctx: &Context,
    session: &mut Session,
    loaded: &LoadedPrivateRequest,
) -> Result<Vec<(String, String)>> {
    if let (ParsedRequest::OptimizationStepV2(step_v2), Some(v2)) =
        (&loaded.request, &loaded.optimization_v2)
    {
        let mut dependencies = vec![
            ("artifact".to_owned(), step_v2.source_selection_ref.clone()),
            ("artifact".to_owned(), step_v2.edit_template_ref.clone()),
            ("artifact".to_owned(), step_v2.improver_patch_ref.clone()),
            (
                "artifact".to_owned(),
                crate::development::storage_id(
                    crate::development::CONTROL_KIND,
                    &step_v2.development_control_id,
                )?,
            ),
            (
                "artifact".to_owned(),
                crate::development::storage_id(
                    crate::development::CONTROL_KIND,
                    &v2.step_control_id,
                )?,
            ),
            (
                "artifact".to_owned(),
                format!("formal-profile-{}", step_v2.profile_id),
            ),
        ];
        match &v2.derived.parent {
            crate::compiler_derivation::StepParentRef::EmptyRoot { id } => {
                dependencies.push(("artifact".to_owned(), id.clone()));
            }
            crate::compiler_derivation::StepParentRef::DevCandidate { candidate_id } => {
                dependencies.push(("artifact".to_owned(), candidate_id.clone()));
            }
            crate::compiler_derivation::StepParentRef::ApprovedRelease { release_id } => {
                dependencies.push(("release".to_owned(), release_id.clone()));
            }
        }
        dependencies.sort();
        dependencies.dedup();
        return Ok(dependencies);
    }
    private_dependencies(ctx, session, &loaded.request).await
}

async fn private_dependencies(
    ctx: &Context,
    session: &mut Session,
    request: &ParsedRequest,
) -> Result<Vec<(String, String)>> {
    let mut dependencies = Vec::new();
    match request {
        ParsedRequest::ExperimentRegister(request) => {
            dependencies.push((
                "artifact".into(),
                e05_storage_id("registered_evaluation_control_v41", &request.control.id)?,
            ));
            dependencies.push((
                "artifact".into(),
                e05_storage_id("protected_holdout_v41", &request.holdout.id)?,
            ));
            for input in request
                .holdout
                .rotating_inputs
                .iter()
                .chain(&request.holdout.anchor_inputs)
            {
                dependencies.push(("artifact".into(), input.input_artifact_id.clone()));
            }
        }
        ParsedRequest::ExperimentRegisterCurrent(request) => {
            dependencies.push((
                "artifact".into(),
                e05_storage_id("registered_evaluation_control_v41", &request.control.id)?,
            ));
            dependencies.push((
                "artifact".into(),
                e05_storage_id("protected_holdout_v41", &request.holdout.id)?,
            ));
            for input in request
                .holdout
                .rotating_inputs
                .iter()
                .chain(&request.holdout.anchor_inputs)
            {
                dependencies.push(("artifact".into(), input.input_artifact_id.clone()));
            }
        }
        ParsedRequest::EvaluationStart(request) => {
            dependencies.push((
                "artifact".into(),
                e05_storage_id(
                    "registered_evaluation_control_v41",
                    &request.ticket.registration_id,
                )?,
            ));
            dependencies.push((
                "artifact".into(),
                e05_storage_id("protected_holdout_v41", &request.ticket.holdout_id)?,
            ));
        }
        ParsedRequest::EvaluationStatus(request) => dependencies.push((
            "artifact".into(),
            e05_storage_id("evaluation_ticket_v2", &request.ticket_id)?,
        )),
        ParsedRequest::ReplayRun(request) => {
            dependencies.push((
                "artifact".into(),
                evo_storage::replay::replay_pool_storage_id(&request.pool_digest)?,
            ));
        }
        ParsedRequest::CurriculumStep(request) => {
            dependencies.push((
                "artifact".into(),
                crate::curriculum::curriculum_profile_storage_id(&request.profile_id)?,
            ));
            dependencies.push((
                "artifact".into(),
                crate::curriculum::curriculum_state_storage_id(&request.state_id)?,
            ));
        }
        ParsedRequest::ExplorationStart(request) => {
            // The private input depends on every trusted run of the world's
            // source closure and on the world envelope it will register, so a
            // revoked run or a rewritten world is visible from the job.
            for dependency in &request.world.dependencies {
                if dependency.kind != "run" {
                    return Err(Error::Invalid(
                        "exploration source closure must reference trusted runs".into(),
                    ));
                }
                identifier(&dependency.id)?;
                dependencies.push(("run".into(), dependency.id.clone()));
            }
            dependencies.push((
                "artifact".into(),
                crate::exploration::exploration_world_storage_id(&request.world.id)?,
            ));
        }
        ParsedRequest::OptimizationStep(request) => {
            for id in [
                &request.source_selection_ref,
                &request.edit_template_ref,
                &request.improver_patch_ref,
            ] {
                identifier(id)?;
                dependencies.push(("artifact".into(), id.clone()));
            }
            dependencies.push((
                "artifact".into(),
                crate::development::storage_id(
                    crate::development::CONTROL_KIND,
                    &request.development_control_id,
                )?,
            ));
            dependencies.push((
                "artifact".into(),
                format!("formal-profile-{}", request.compiler.profile.id),
            ));
        }
        ParsedRequest::OptimizationStepV2(_) => {
            return Err(Error::Internal);
        }
        ParsedRequest::Blocked(_)
        | ParsedRequest::BackupCreate(_)
        | ParsedRequest::BudgetRootAuthorize(_)
        | ParsedRequest::BudgetStagePlanBind(_)
        | ParsedRequest::BudgetCallsListOpen(_)
        | ParsedRequest::BudgetCallReconcile(_) => {}
        ParsedRequest::ImportRegister(request) => {
            // Every registered blob is a physical input of the future
            // selection; its digest is content-addressed and carries no
            // caller-selected path.
            for source in &request.sources {
                dependencies.push(("blob".into(), source.blob_digest.clone()));
            }
        }
        ParsedRequest::ImportExecute(request) => {
            // A revoked selection refuses the execute request before its
            // first write (and before any blob read).
            dependencies.push(("artifact".into(), request.selection_id.clone()));
        }
        ParsedRequest::AssetStage(request) => {
            // The transient input blob is a physical input of the future
            // staged asset; its digest is content-addressed, not a path.
            dependencies.push(("blob".into(), request.input_blob_digest.clone()));
        }
        // Abort is closure: it must remain possible after a source revocation
        // and never opens a new use of the cancelled material. Revocation and
        // its cleanup likewise must never be refused because a source is
        // already revoked, and must not redact their own private input.
        ParsedRequest::AssetAbort(_)
        | ParsedRequest::ExportAbort(_)
        | ParsedRequest::SourceRevoke(_)
        | ParsedRequest::CleanupContinue(_)
        | ParsedRequest::DevelopmentProbeComposeEnable(_)
        | ParsedRequest::DevelopmentProbeComposeDisable(_)
        | ParsedRequest::HostSurfaceRegister(_)
        | ParsedRequest::MemoryRecordsArchive(_)
        | ParsedRequest::MemoryCleanupRun(_) => {}
        ParsedRequest::AssetHandoff(request) => {
            dependencies.push(("artifact".into(), request.staged_asset_id.clone()));
            dependencies.push(("artifact".into(), request.candidate_id.clone()));
        }
        ParsedRequest::ExportPrepare(request) => {
            dependencies.push(("artifact".into(), request.staged_asset_id.clone()));
        }
        ParsedRequest::ExportComplete(request) => {
            dependencies.push(("artifact".into(), request.export_id.clone()));
        }
        ParsedRequest::MonitoringDriftRecord(request) => {
            // Both existing environment origins and the stored consolidation
            // scope are the physical inputs of the drift write; the same
            // session re-checks their liveness and upstream closure.
            dependencies.push(("artifact".into(), request.previous_environment_id.clone()));
            dependencies.push(("artifact".into(), request.current_environment_id.clone()));
            dependencies.push(("artifact".into(), request.scope_id.clone()));
        }
        ParsedRequest::ConsolidationTrigger(request) => {
            // The report fact, the environment and every cycle source are the
            // physical inputs of the cycle the trigger closes.
            dependencies.push(("artifact".into(), request.report_fact_id.clone()));
            dependencies.push(("artifact".into(), request.environment_id.clone()));
            for source_id in &request.source_ids {
                dependencies.push(("run".into(), source_id.clone()));
            }
        }
        ParsedRequest::SeedInstall(request) => {
            // The transient install input and the three material blobs are the
            // physical inputs of the first managed copy; every digest is
            // content-addressed and carries no caller-selected path.
            for digest in [
                &request.install_input_blob_digest,
                &request.baseline_blob_digest,
                &request.local_blob_digest,
                &request.upstream_blob_digest,
            ] {
                dependencies.push(("blob".into(), digest.clone()));
            }
        }
        ParsedRequest::SeedResetStage(request) => {
            dependencies.push(("artifact".into(), request.install_id.clone()));
            // A public reset can already have staged this exact key. Its
            // additional sources are dependencies too, not a future output.
            let stage_id = request.stage_id(ctx)?;
            if session
                .object_row(ctx, "artifact", &stage_id)
                .await?
                .is_some()
            {
                dependencies.push(("artifact".into(), stage_id));
            }
            // Bind the stored Host snapshot, including a redacted row, so
            // admission can check its source closure before the kernel reads it.
            for complete in [false, true] {
                let id = crate::release_store::run_snapshot_storage_id(&request.run_id, complete);
                if session.object_row(ctx, "artifact", &id).await?.is_some() {
                    dependencies.push(("artifact".into(), id));
                }
            }
        }
        ParsedRequest::TraceExportPrepare(request) => {
            // The private input depends on every captured source run, so a
            // revoked source redacts the request with the job that holds it.
            for id in &request.source_ids {
                dependencies.push(("run".into(), id.clone()));
            }
        }
        ParsedRequest::TraceExportPublish(request) => {
            dependencies.push((
                "artifact".into(),
                crate::trace_export::trace_export_record_id(&request.export_id)?,
            ));
        }
        ParsedRequest::ServiceRegister(_) | ParsedRequest::DevelopmentControlRegister(_) => {}
    }
    dependencies.sort();
    dependencies.dedup();
    Ok(dependencies)
}

fn e05_storage_id(record_kind: &str, id: &str) -> Result<String> {
    identifier(record_kind)?;
    identifier(id)?;
    Ok(format!("e05-{}", fingerprint(&(record_kind, id))?))
}

fn error_code(error: &Error) -> &'static str {
    match error {
        Error::Invalid(_) => "invalid_input",
        Error::Forbidden => "forbidden",
        Error::NotFound => "not_found",
        Error::Conflict(reason) if reason == "formal_episode_root_mismatch" => {
            "formal_episode_root_mismatch"
        }
        Error::Conflict(reason)
            if reason == crate::delivery_surface::DELIVERY_SURFACE_CHANGED_CODE =>
        {
            crate::delivery_surface::DELIVERY_SURFACE_CHANGED_CODE
        }
        Error::Conflict(_) | Error::Capacity(_) => "conflict",
        Error::Budget => "budget_unavailable",
        Error::Cancelled => "cancelled",
        Error::ClockRegressed => "clock_regressed",
        Error::OccurrenceTimeColumnInvalid => "occurrence_time_column_invalid",
        Error::Internal => "internal_error",
    }
}

/// Admin-only internal bridge; it does not expose private inputs to Worker or
/// Evaluator, accept a caller-selected job, create a Context, or open a Session.
pub(crate) async fn management_replay_registration_images_in_session(
    session: &mut evo_storage::Session,
    ctx: &Context,
    exploration_world_id: &str,
) -> Result<(
    evo_storage::replay::ValidatedReplayRootSource,
    Vec<ExplorationWorldV1>,
)> {
    ctx.require(&[Role::Admin])?;
    // Strict physical JSON admission happens before ANY legacy Value/typed read.
    // Storage also proves every incoming job that this bridge visits. No write
    // or second Session separates the raw gate from the old ParsedRequest guard.
    let material = evo_storage::replay::capture_replay_root_source_in_session(
        session,
        ctx,
        exploration_world_id,
    )
    .await?;
    let world_id = crate::exploration::exploration_world_storage_id(exploration_world_id)?;
    let mut inputs = session.dependents(ctx, "artifact", &world_id).await?;
    inputs.sort();
    inputs.dedup();
    let mut originals = Vec::new();
    for (kind, input_id) in inputs {
        if kind != "artifact" || !input_id.starts_with("management-input-") {
            continue;
        }
        let body: Value = session.need(ctx, "artifact", &input_id).await?;
        if is_redacted(&body) {
            return Err(redacted_input_error(&input_id));
        }
        let mut owners = session.dependents(ctx, "artifact", &input_id).await?;
        owners.sort();
        owners.dedup();
        let mut matched = false;
        for (job_kind, job_id) in owners {
            if job_kind != "job" {
                continue;
            }
            let row = session
                .object_row(ctx, "job", &job_id)
                .await?
                .ok_or(Error::NotFound)?;
            let record = evo_storage::decode_management_job(&row.body)?;
            let job = record.identity();
            if row.owner != job.owner_actor
                || job.id != job_id
                || job.private_input_ref != input_id
                || job.operation != "exploration.start"
                || job.id != stable_id("management-job", ctx, job.operation, job.request_key)
                || input_id != stable_id("management-input", ctx, job.operation, job.request_key)
            {
                return Err(Error::Conflict("replay_root_source_unproven".into()));
            }
            if job.owner_actor != ctx.actor() || job.owner_role != ctx.role() {
                return Err(Error::NotFound);
            }
            let ParsedRequest::ExplorationStart(request) = decode_private_request_fields(
                body.clone(),
                job.private_input_ref,
                job.operation,
                job.payload_digest,
            )?
            else {
                return Err(Error::Conflict("replay_root_source_unproven".into()));
            };
            if request.world.id != exploration_world_id || request.request_key != job.request_key {
                return Err(Error::Conflict("replay_root_source_unproven".into()));
            }
            originals.push(request.world);
            matched = true;
        }
        if !matched {
            return Err(Error::Conflict("replay_root_source_unproven".into()));
        }
    }
    Ok((material, originals))
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagementJobReadView {
    #[serde(flatten)]
    pub job: VersionedManagementJob,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay_read_view: Option<crate::replay::ReplayReportAuditView>,
}
impl ManagementDispatcher {
    /// Adds a non-persistent read projection only for replay.run. Original job,
    /// result, cancellation, owner and private-input revocation checks remain.
    pub async fn status_with_replay_read_view(
        &self,
        ctx: &Context,
        job_id: &str,
    ) -> Result<ManagementJobReadView> {
        let job = self.status(ctx, job_id).await?;
        if job.identity().operation != "replay.run" {
            return Ok(ManagementJobReadView {
                job,
                replay_read_view: None,
            });
        }
        let mut session = self.store.session().await?;
        let current = load_job_for_projection(ctx, &mut session, job_id).await?;
        let replay_read_view = match current.original_result() {
            Some(ManagementResult::ReplayStored {
                report_id,
                pool_digest,
                semantic_reports_digest,
            }) => {
                let read = crate::replay::query_replay_report_record_in_session(
                    &mut session,
                    ctx,
                    report_id,
                )
                .await
                .map_err(crate::replay::replay_read_isolation_for_existing_api)?;
                let binding = if let Some(old) = read.record.report() {
                    (
                        &old.report_id,
                        &old.pool_digest,
                        &old.semantic_reports_digest,
                    )
                } else if let Some(current) = read.record.current_report() {
                    (
                        &current.report_id,
                        &current.pool_digest,
                        &current.semantic_reports_digest,
                    )
                } else {
                    return Err(Error::Invalid("invalid replay audit record".into()));
                };
                if binding != (report_id, pool_digest, semantic_reports_digest) {
                    return Err(Error::Conflict(
                        "replay read projection binding mismatch".into(),
                    ));
                }
                Some(read)
            }
            _ if current.identity().state == ManagementJobState::Succeeded => {
                return Err(Error::Conflict(
                    "replay job succeeded without valid ReplayStored result".into(),
                ));
            }
            _ => None,
        };
        session.commit().await?;
        Ok(ManagementJobReadView {
            job: current,
            replay_read_view,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "state", content = "calls")]
pub enum ManagementFeeKnowledge {
    KnownNone,
    TrustedCalls(Vec<ManagementFeeCallView>),
    UnknownProvenance,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagementFeeCallView {
    pub billing_scope: String,
    pub call_id: String,
    pub state: evo_storage::budget::BudgetCallState,
    pub actual_cost_micros: Option<i64>,
    pub reserved_micros: i64,
    pub actual_currency: Option<String>,
    pub actual_pricing_version: Option<String>,
    pub execution_closed: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ManagementCommittedEffect {
    Backup {
        relative_name: evo_storage::lifecycle::BackupName,
        manifest_sha256: String,
        durability: evo_storage::lifecycle::BackupDurability,
    },
    Control {
        control_id: String,
        control_digest: String,
    },
    OptimizationStep {
        stage_fact_id: String,
        input_digest: String,
    },
    OptimizationCompiled {
        stage_fact_id: String,
        input_digest: String,
    },
    Holdout {
        holdout_id: String,
        holdout_digest: String,
    },
    Ticket {
        ticket_id: String,
    },
    ReplayReport {
        report_id: String,
        pool_digest: String,
        semantic_reports_digest: String,
    },
    Probe {
        probe_job_id: String,
        trigger_digest: String,
    },
    World {
        world_id: String,
        context_signature: String,
        prefix_digest: String,
        legal_actions_digest: String,
        policy_digest: String,
        caps_digest: String,
    },
    TraceExport {
        export_id: String,
        record_id: String,
        candidate_digest: String,
        phase: String,
    },
    BudgetRoot {
        billing_scope: String,
        root_budget_id: String,
    },
    BudgetBinding {
        billing_scope: String,
        binding_seq: i64,
        plan_digest: String,
    },
    BudgetReconciliation {
        billing_scope: String,
        call_id: String,
        accounting_overflow: bool,
    },
    ImportSelection {
        selection_id: String,
        selection_digest: String,
    },
    ImportResult {
        selection_id: String,
        result_id: String,
        result_digest: String,
    },
    AssetStaged {
        staged_asset_id: String,
        manifest_digest: String,
        content_blob_digest: String,
    },
    AssetAborted {
        staged_asset_id: String,
    },
    AssetHandedOff {
        staged_asset_id: String,
        candidate_id: String,
    },
    ExportPrepared {
        export_id: String,
        package_tree_digest: String,
    },
    ExportCompleted {
        export_id: String,
        receipt_digest: String,
        delivery_audit_id: String,
    },
    ExportAborted {
        export_id: String,
    },
    EnvironmentDrift {
        drift_id: String,
        previous_environment_id: String,
        current_environment_id: String,
        invalidated_scope_id: String,
    },
    ConsolidationTriggered {
        cycle_id: String,
        scope_id: String,
        claim_id: Option<String>,
    },
    SeedInstalled {
        install_id: String,
        baseline_digest: String,
        local_digest: String,
    },
    SeedResetStaged {
        install_id: String,
        staged_asset_id: String,
        baseline_digest: String,
    },
    SourceRevoked {
        source_kind: ManagementRevocationSourceKind,
        source_id: String,
        cleanup_job_id: String,
        watermark_seq: u64,
    },
    CleanupContinued {
        cleanup_job_id: String,
        processed_nodes: u64,
        pending_nodes: u64,
    },
    ProbeComposeEnabled {
        e07_record_id: String,
        runner_contract_digest: String,
        implementation_version: String,
        ledger_entry: String,
    },
    ProbeComposeDisabled {
        reason: String,
        ledger_entry: Option<String>,
        withdrawn_record_id: Option<String>,
    },
    ServiceRegistered {
        service_id: String,
        revision: u32,
        registration_digest: String,
        model_digest: String,
        pricing_version: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        smoke_billing_scope: Option<String>,
    },
    ServiceRetired {
        service_id: String,
        revision: u32,
        registration_digest: String,
    },
    HostSurfaceRegistered {
        surface_id: String,
        host: String,
        host_version: String,
        manifest_digest: String,
        certification_id: Option<String>,
    },
    MemoryRecordsArchived {
        archived: u64,
        not_active_count: u64,
    },
    MemoryRecordsArchivePartial {
        archived: u64,
        not_active_count: u64,
    },
    MemoryCleanupCompleted {
        snapshots_deleted: u64,
        receipts_deleted: u64,
        postings_deleted: u64,
        runs_archived: u64,
        records_archived: u64,
        export_file: Option<String>,
    },
    MemoryCleanupPartial {
        snapshots_deleted: u64,
        receipts_deleted: u64,
        postings_deleted: u64,
        runs_archived: u64,
        records_archived: u64,
        export_file: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagementJobStatusV1 {
    pub schema_version: &'static str,
    pub job_schema_version: String,
    pub id: String,
    pub operation: String,
    pub request_key: String,
    pub payload_digest: String,
    pub owner_actor: String,
    pub owner_role: Role,
    pub state: ManagementJobState,
    pub step: String,
    pub private_input_ref: String,
    pub result: Option<ManagementResultV2>,
    pub error_code: Option<String>,
    pub cancel_requested: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancel_arrival: Option<ManagementCancelArrival>,
    pub lease_until: i64,
    pub generation: u64,
    pub diagnostics: Vec<ManagementDiagnostic>,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_terminal_state: Option<ManagementPendingTerminalState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optimization_stage_refs: Option<Vec<ManagementOptimizationStageRef>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<backup::BackupStatus>,
    // None means unproven, not a proved empty list/zero amount.
    pub committed_side_effects: Option<Vec<ManagementCommittedEffect>>,
    pub fee_knowledge: ManagementFeeKnowledge,
    pub pending_fees: Option<Vec<ManagementFeeCallView>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay_read_view: Option<crate::replay::ReplayReportAuditView>,
}

fn committed_effects(result: Option<&ManagementResultV2>) -> Vec<ManagementCommittedEffect> {
    match result {
        Some(ManagementResultV2::Backup(ManagementBackupResultV2::BackupCreated {
            relative_name,
            manifest_sha256,
            durability,
        })) => vec![ManagementCommittedEffect::Backup {
            relative_name: relative_name.clone(),
            manifest_sha256: manifest_sha256.clone(),
            durability: *durability,
        }],
        Some(ManagementResultV2::Partial(ManagementPartialResultV2::ControlRegistered {
            control_id,
            control_digest,
        })) => vec![ManagementCommittedEffect::Control {
            control_id: control_id.clone(),
            control_digest: control_digest.clone(),
        }],
        Some(ManagementResultV2::Original(ManagementResult::ExperimentRegistered {
            control_id,
            control_digest,
            holdout_id,
            holdout_digest,
        })) => vec![
            ManagementCommittedEffect::Control {
                control_id: control_id.clone(),
                control_digest: control_digest.clone(),
            },
            ManagementCommittedEffect::Holdout {
                holdout_id: holdout_id.clone(),
                holdout_digest: holdout_digest.clone(),
            },
        ],
        Some(ManagementResultV2::Original(ManagementResult::EvaluationTicketBlocked {
            ticket_id,
        })) => vec![ManagementCommittedEffect::Ticket {
            ticket_id: ticket_id.clone(),
        }],
        Some(ManagementResultV2::Original(ManagementResult::ReplayStored {
            report_id,
            pool_digest,
            semantic_reports_digest,
        })) => vec![ManagementCommittedEffect::ReplayReport {
            report_id: report_id.clone(),
            pool_digest: pool_digest.clone(),
            semantic_reports_digest: semantic_reports_digest.clone(),
        }],
        Some(ManagementResultV2::Original(ManagementResult::ProbeScheduled {
            probe_job_id,
            trigger_digest,
            ..
        })) => vec![ManagementCommittedEffect::Probe {
            probe_job_id: probe_job_id.clone(),
            trigger_digest: trigger_digest.clone(),
        }],
        Some(ManagementResultV2::Original(ManagementResult::ExplorationStarted {
            world_id,
            context_signature,
            prefix_digest,
            legal_actions_digest,
            policy_digest,
            caps_digest,
            ..
        })) => vec![ManagementCommittedEffect::World {
            world_id: world_id.clone(),
            context_signature: context_signature.clone(),
            prefix_digest: prefix_digest.clone(),
            legal_actions_digest: legal_actions_digest.clone(),
            policy_digest: policy_digest.clone(),
            caps_digest: caps_digest.clone(),
        }],
        Some(ManagementResultV2::Optimization(
            ManagementOptimizationResultV2::OptimizationStepCompleted {
                stage_fact_id,
                input_digest,
            },
        )) => vec![ManagementCommittedEffect::OptimizationStep {
            stage_fact_id: stage_fact_id.clone(),
            input_digest: input_digest.clone(),
        }],
        // The ledger is not accounted for, so no step is reported as committed.
        Some(ManagementResultV2::Optimization(
            ManagementOptimizationResultV2::OptimizationLedgerUnbalanced { .. },
        )) => Vec::new(),
        Some(ManagementResultV2::Trace(ManagementTraceExportResultV2::TraceExportPrepared {
            export_id,
            record_id,
            candidate_digest,
        })) => vec![ManagementCommittedEffect::TraceExport {
            export_id: export_id.clone(),
            record_id: record_id.clone(),
            candidate_digest: candidate_digest.clone(),
            phase: "prepared".into(),
        }],
        Some(ManagementResultV2::Trace(ManagementTraceExportResultV2::TraceExportDelivered {
            export_id,
            record_id,
            candidate_digest,
            ..
        })) => vec![ManagementCommittedEffect::TraceExport {
            export_id: export_id.clone(),
            record_id: record_id.clone(),
            candidate_digest: candidate_digest.clone(),
            phase: "delivered".into(),
        }],
        Some(ManagementResultV2::Budget(ManagementBudgetResultV2::RootAuthorized { root })) => {
            vec![ManagementCommittedEffect::BudgetRoot {
                billing_scope: root.billing_scope.clone(),
                root_budget_id: root.root_budget_id.clone(),
            }]
        }
        Some(ManagementResultV2::Budget(ManagementBudgetResultV2::StagePlanBound { binding })) => {
            vec![ManagementCommittedEffect::BudgetBinding {
                billing_scope: binding.billing_scope.clone(),
                binding_seq: binding.seq,
                plan_digest: binding.plan_digest.clone(),
            }]
        }
        Some(ManagementResultV2::Budget(ManagementBudgetResultV2::CallReconciled {
            call,
            accounting_overflow,
            ..
        })) => vec![ManagementCommittedEffect::BudgetReconciliation {
            billing_scope: call.billing_scope.clone(),
            call_id: call.call_id.clone(),
            accounting_overflow: *accounting_overflow,
        }],
        // The listing commits only its own job and audit row, not a business
        // fact of the root or its calls.
        Some(ManagementResultV2::Budget(ManagementBudgetResultV2::OpenCallsListed { .. })) => {
            Vec::new()
        }
        Some(ManagementResultV2::Import(ManagementImportResultV2::ImportRegistered {
            selection_id,
            selection_digest,
            ..
        })) => vec![ManagementCommittedEffect::ImportSelection {
            selection_id: selection_id.clone(),
            selection_digest: selection_digest.clone(),
        }],
        Some(ManagementResultV2::Import(ManagementImportResultV2::ImportCompleted {
            selection_id,
            result_id,
            result_digest,
            ..
        })) => vec![ManagementCommittedEffect::ImportResult {
            selection_id: selection_id.clone(),
            result_id: result_id.clone(),
            result_digest: result_digest.clone(),
        }],
        Some(ManagementResultV2::AssetExport(ManagementAssetExportResultV2::AssetStaged {
            staged_asset_id,
            manifest_digest,
            content_blob_digest,
            ..
        })) => vec![ManagementCommittedEffect::AssetStaged {
            staged_asset_id: staged_asset_id.clone(),
            manifest_digest: manifest_digest.clone(),
            content_blob_digest: content_blob_digest.clone(),
        }],
        Some(ManagementResultV2::AssetExport(ManagementAssetExportResultV2::AssetAborted {
            staged_asset_id,
            ..
        })) => vec![ManagementCommittedEffect::AssetAborted {
            staged_asset_id: staged_asset_id.clone(),
        }],
        Some(ManagementResultV2::AssetExport(ManagementAssetExportResultV2::AssetHandedOff {
            staged_asset_id,
            candidate_id,
        })) => vec![ManagementCommittedEffect::AssetHandedOff {
            staged_asset_id: staged_asset_id.clone(),
            candidate_id: candidate_id.clone(),
        }],
        Some(ManagementResultV2::AssetExport(ManagementAssetExportResultV2::ExportPrepared {
            export_id,
            package_tree_digest,
            ..
        })) => vec![ManagementCommittedEffect::ExportPrepared {
            export_id: export_id.clone(),
            package_tree_digest: package_tree_digest.clone(),
        }],
        Some(ManagementResultV2::AssetExport(ManagementAssetExportResultV2::ExportCompleted {
            export_id,
            receipt_digest,
            delivery_audit_id,
            ..
        })) => vec![ManagementCommittedEffect::ExportCompleted {
            export_id: export_id.clone(),
            receipt_digest: receipt_digest.clone(),
            delivery_audit_id: delivery_audit_id.clone(),
        }],
        Some(ManagementResultV2::AssetExport(ManagementAssetExportResultV2::ExportAborted {
            export_id,
            ..
        })) => vec![ManagementCommittedEffect::ExportAborted {
            export_id: export_id.clone(),
        }],
        Some(ManagementResultV2::Monitoring(
            ManagementMonitoringResultV2::EnvironmentDriftRecorded {
                drift_id,
                previous_environment_id,
                current_environment_id,
                invalidated_scope_id,
            },
        )) => vec![ManagementCommittedEffect::EnvironmentDrift {
            drift_id: drift_id.clone(),
            previous_environment_id: previous_environment_id.clone(),
            current_environment_id: current_environment_id.clone(),
            invalidated_scope_id: invalidated_scope_id.clone(),
        }],
        Some(ManagementResultV2::Monitoring(
            ManagementMonitoringResultV2::ConsolidationTriggered {
                cycle_id,
                scope_id,
                claim_id,
                ..
            },
        )) => vec![ManagementCommittedEffect::ConsolidationTriggered {
            cycle_id: cycle_id.clone(),
            scope_id: scope_id.clone(),
            claim_id: claim_id.clone(),
        }],
        Some(ManagementResultV2::Seed(ManagementSeedResultV2::SeedInstalled {
            install_id,
            baseline_digest,
            local_digest,
            ..
        })) => vec![ManagementCommittedEffect::SeedInstalled {
            install_id: install_id.clone(),
            baseline_digest: baseline_digest.clone(),
            local_digest: local_digest.clone(),
        }],
        Some(ManagementResultV2::Seed(ManagementSeedResultV2::SeedResetStaged {
            install_id,
            staged_asset_id,
            baseline_digest,
        })) => vec![ManagementCommittedEffect::SeedResetStaged {
            install_id: install_id.clone(),
            staged_asset_id: staged_asset_id.clone(),
            baseline_digest: baseline_digest.clone(),
        }],
        Some(ManagementResultV2::Revocation(ManagementRevocationResultV2::SourceRevoked {
            source_kind,
            source_id,
            cleanup_job_id,
            watermark_seq,
            ..
        })) => vec![ManagementCommittedEffect::SourceRevoked {
            source_kind: *source_kind,
            source_id: source_id.clone(),
            cleanup_job_id: cleanup_job_id.clone(),
            watermark_seq: *watermark_seq,
        }],
        Some(ManagementResultV2::Revocation(ManagementRevocationResultV2::CleanupContinued {
            cleanup_job_id,
            processed_nodes,
            pending_nodes,
            ..
        })) => vec![ManagementCommittedEffect::CleanupContinued {
            cleanup_job_id: cleanup_job_id.clone(),
            processed_nodes: *processed_nodes,
            pending_nodes: *pending_nodes,
        }],
        Some(ManagementResultV2::ProbeCompose(
            ManagementProbeComposeResultV2::ProbeComposeEnabled {
                e07_record_id,
                runner_contract_digest,
                implementation_version,
                ledger_entry,
                ..
            },
        )) => vec![ManagementCommittedEffect::ProbeComposeEnabled {
            e07_record_id: e07_record_id.clone(),
            runner_contract_digest: runner_contract_digest.clone(),
            implementation_version: implementation_version.clone(),
            ledger_entry: ledger_entry.clone(),
        }],
        Some(ManagementResultV2::ProbeCompose(
            ManagementProbeComposeResultV2::ProbeComposeDisabled {
                reason,
                ledger_entry,
                withdrawn_record_id,
            },
        )) => vec![ManagementCommittedEffect::ProbeComposeDisabled {
            reason: reason.clone(),
            ledger_entry: ledger_entry.clone(),
            withdrawn_record_id: withdrawn_record_id.clone(),
        }],
        Some(ManagementResultV2::ServiceRegistration(
            ManagementServiceRegistrationResultV2::ServiceRegistered {
                service_id,
                revision,
                registration_digest,
                model_digest,
                pricing_version,
                smoke_billing_scope,
            },
        )) => vec![ManagementCommittedEffect::ServiceRegistered {
            service_id: service_id.clone(),
            revision: *revision,
            registration_digest: registration_digest.clone(),
            model_digest: model_digest.clone(),
            pricing_version: pricing_version.clone(),
            smoke_billing_scope: smoke_billing_scope.clone(),
        }],
        Some(ManagementResultV2::ServiceRegistration(
            ManagementServiceRegistrationResultV2::ServiceRetired {
                service_id,
                revision,
                registration_digest,
            },
        )) => vec![ManagementCommittedEffect::ServiceRetired {
            service_id: service_id.clone(),
            revision: *revision,
            registration_digest: registration_digest.clone(),
        }],
        Some(ManagementResultV2::DevelopmentControl(
            ManagementDevelopmentControlResultV2::DevelopmentControlRegistered {
                control_id,
                control_digest,
            },
        )) => vec![ManagementCommittedEffect::Control {
            control_id: control_id.clone(),
            control_digest: control_digest.clone(),
        }],
        Some(ManagementResultV2::HostSurface(
            ManagementHostSurfaceResultV2::HostSurfaceRegistered {
                surface_id,
                host,
                host_version,
                manifest_digest,
                certification_id,
            },
        )) => vec![ManagementCommittedEffect::HostSurfaceRegistered {
            surface_id: surface_id.clone(),
            host: host.clone(),
            host_version: host_version.clone(),
            manifest_digest: manifest_digest.clone(),
            certification_id: certification_id.clone(),
        }],
        Some(ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryRecordsArchived {
            archived,
            not_active,
        })) => vec![ManagementCommittedEffect::MemoryRecordsArchived {
            archived: *archived,
            not_active_count: not_active.len() as u64,
        }],
        Some(ManagementResultV2::Memory(
            ManagementMemoryResultV2::MemoryRecordsArchivePartial {
                archived,
                not_active,
            },
        )) => vec![ManagementCommittedEffect::MemoryRecordsArchivePartial {
            archived: *archived,
            not_active_count: not_active.len() as u64,
        }],
        Some(ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryCleanupCompleted {
            snapshots_deleted,
            receipts_deleted,
            postings_deleted,
            runs_archived,
            records_archived,
            export_file,
        })) => vec![ManagementCommittedEffect::MemoryCleanupCompleted {
            snapshots_deleted: *snapshots_deleted,
            receipts_deleted: *receipts_deleted,
            postings_deleted: *postings_deleted,
            runs_archived: *runs_archived,
            records_archived: *records_archived,
            export_file: export_file.clone(),
        }],
        Some(ManagementResultV2::Memory(ManagementMemoryResultV2::MemoryCleanupPartial {
            snapshots_deleted,
            receipts_deleted,
            postings_deleted,
            runs_archived,
            records_archived,
            export_file,
        })) => vec![ManagementCommittedEffect::MemoryCleanupPartial {
            snapshots_deleted: *snapshots_deleted,
            receipts_deleted: *receipts_deleted,
            postings_deleted: *postings_deleted,
            runs_archived: *runs_archived,
            records_archived: *records_archived,
            export_file: export_file.clone(),
        }],
        Some(ManagementResultV2::Original(
            ManagementResult::EvaluationStatus { .. }
            | ManagementResult::EvaluationStatusReadV2 { .. },
        ))
        | None => Vec::new(),
    }
}

fn project_management_status(
    record: &VersionedManagementJob,
    effects: Option<Vec<ManagementCommittedEffect>>,
    fee_knowledge: ManagementFeeKnowledge,
    pending_fees: Option<Vec<ManagementFeeCallView>>,
    replay_read_view: Option<crate::replay::ReplayReportAuditView>,
) -> ManagementJobStatusV1 {
    let job = record.identity();
    let (diagnostics, created_at) = match record {
        VersionedManagementJob::V1(original) => (original.diagnostics.clone(), original.created_at),
        VersionedManagementJob::V2(current) => (current.diagnostics.clone(), current.created_at),
    };
    ManagementJobStatusV1 {
        schema_version: "rsia.management_job_status.v1",
        job_schema_version: job.schema_version.into(),
        id: job.id.into(),
        operation: job.operation.into(),
        request_key: job.request_key.into(),
        payload_digest: job.payload_digest.into(),
        owner_actor: job.owner_actor.into(),
        owner_role: job.owner_role,
        state: job.state,
        step: record.step().into(),
        private_input_ref: job.private_input_ref.into(),
        result: record.result(),
        error_code: record.error_code().map(str::to_owned),
        cancel_requested: record.cancel_requested(),
        cancel_arrival: record.cancel_arrival(),
        lease_until: job.lease_until,
        generation: record.generation(),
        diagnostics,
        created_at,
        pending_terminal_state: record.pending_terminal_state(),
        optimization_stage_refs: match record {
            VersionedManagementJob::V2(current) => current
                .optimization
                .as_ref()
                .map(|progress| progress.stages.clone()),
            VersionedManagementJob::V1(_) => None,
        },
        backup: backup::status(record),
        committed_side_effects: effects,
        fee_knowledge,
        pending_fees,
        replay_read_view,
    }
}

impl ManagementDispatcher {
    /// Render the real committed acceptance snapshot returned by submit. It
    /// retains the original Queued acceptance contract; later GETs read current
    /// worker state through the same one versioned projection below.
    pub async fn submit_status_view(
        &self,
        ctx: &Context,
        operation: &str,
        payload: Value,
    ) -> Result<ManagementJobStatusV1> {
        self.submit_status_view_detailed(ctx, operation, payload)
            .await
            .map_err(command_error_to_engine)
    }

    pub(super) async fn submit_status_view_detailed(
        &self,
        ctx: &Context,
        operation: &str,
        payload: Value,
    ) -> std::result::Result<ManagementJobStatusV1, CommandError> {
        let record = crate::boxed(|| self.submit_detailed(ctx, operation, payload)).await?;
        let identity = record.identity();
        if identity.state == ManagementJobState::Queued
            && record.generation() == 0
            && identity.lease_token.is_none()
            && record.result().is_none()
            && !record.cancel_requested()
        {
            return Ok(project_management_status(
                &record,
                Some(Vec::new()),
                ManagementFeeKnowledge::KnownNone,
                Some(Vec::new()),
                None,
            ));
        }
        Ok(crate::boxed(|| self.status_view(ctx, identity.id)).await?)
    }

    /// Shared projection of actual store-backed lifecycle reads. Never renews,
    /// claims, audits, cancels calls or performs reconciliation as a side effect.
    pub async fn status_view(&self, ctx: &Context, job_id: &str) -> Result<ManagementJobStatusV1> {
        let mut read = self.status_with_replay_read_view(ctx, job_id).await?;
        let optimization = if read.job.identity().operation == "optimization.step" {
            let mut session = self.store.session().await?;
            read.job = load_job_for_projection(ctx, &mut session, job_id).await?;
            let facts = optimization_accounting_or_unknown(ctx, &mut session, &read.job).await?;
            session.commit().await?;
            Some(facts)
        } else {
            None
        };
        let record = &read.job;
        let job = record.identity();
        let progress = if let Some(facts) = &optimization {
            match facts {
                Some(facts) => optimization_accounting_progress(facts, record)?,
                _ => ConsumerProgress::Unknown,
            }
        } else if job.state == ManagementJobState::Queued
            && record.generation() == 0
            && record.result().is_none()
            && job.lease_token.is_none()
        {
            // The fresh, never-claimed queue is producer phase evidence only
            // after its real private request and source bindings are admitted.
            let request = load_private_request_record(ctx, &self.store, record)
                .await
                .map_err(InputFault::into_error)?;
            validate_request_authority(ctx, &request)?;
            let mut session = self.store.session().await?;
            let dependencies = private_dependencies(ctx, &mut session, &request).await?;
            ensure_dependencies_live(ctx, &mut session, &dependencies).await?;
            session.commit().await?;
            ConsumerProgress::NotCommitted
        } else {
            consumer_progress_or_unknown(ctx, &self.store, record).await?
        };
        let progress = if progress_preserves_committed_result(record.result().as_ref(), &progress)?
        {
            progress
        } else {
            ConsumerProgress::Unknown
        };
        let (mut effects, mut fee_knowledge, mut pending_fees) = match progress {
            _ if matches!(record, VersionedManagementJob::V2(current) if current.operation == "experiment.register"
                && current.step == "experiment_already_registered") =>
            {
                (
                    Some(Vec::new()),
                    ManagementFeeKnowledge::KnownNone,
                    Some(Vec::new()),
                )
            }
            ConsumerProgress::Unknown => {
                let prior = record.result();
                let lower_bound = if matches!(record, VersionedManagementJob::V2(current)
                    if current.operation == "experiment.register"
                        && current.step == "current_holdout_registered")
                {
                    None
                } else {
                    stored_result_has_side_effect(prior.as_ref())
                        .then(|| committed_effects(prior.as_ref()))
                };
                (lower_bound, ManagementFeeKnowledge::UnknownProvenance, None)
            }
            ConsumerProgress::NotCommitted => (
                Some(Vec::new()),
                ManagementFeeKnowledge::KnownNone,
                Some(Vec::new()),
            ),
            ConsumerProgress::Committed(ref outcome)
                if matches!(record, VersionedManagementJob::V2(current)
                    if current.operation == "experiment.register"
                        && current.step == "current_holdout_registered") =>
            {
                let mut effects = committed_effects(outcome.result.as_ref());
                effects
                    .retain(|effect| matches!(effect, ManagementCommittedEffect::Holdout { .. }));
                (
                    Some(effects),
                    ManagementFeeKnowledge::KnownNone,
                    Some(Vec::new()),
                )
            }
            ConsumerProgress::Committed(ref outcome) => (
                Some(if outcome.has_committed_side_effect() {
                    committed_effects(outcome.result.as_ref())
                } else {
                    Vec::new()
                }),
                ManagementFeeKnowledge::KnownNone,
                Some(Vec::new()),
            ),
        };
        if let Some(facts) = &optimization {
            match facts {
                Some(facts) => {
                    fee_knowledge = if facts.known_none {
                        ManagementFeeKnowledge::KnownNone
                    } else {
                        ManagementFeeKnowledge::TrustedCalls(facts.views())
                    };
                    pending_fees = Some(facts.pending_views());
                    for fact in &facts.compiled {
                        effects.get_or_insert_with(Vec::new).push(
                            ManagementCommittedEffect::OptimizationCompiled {
                                stage_fact_id: fact.artifact_id.clone(),
                                input_digest: fact.input_digest.clone(),
                            },
                        );
                    }
                    for reference in &facts.historical_compiled {
                        effects.get_or_insert_with(Vec::new).push(
                            ManagementCommittedEffect::OptimizationCompiled {
                                stage_fact_id: reference.artifact_id.clone(),
                                input_digest: reference.input_digest.clone(),
                            },
                        );
                    }
                }
                None => {
                    fee_knowledge = ManagementFeeKnowledge::UnknownProvenance;
                    pending_fees = None;
                }
            }
        }
        if job.operation == "backup.create" {
            fee_knowledge = ManagementFeeKnowledge::KnownNone;
            pending_fees = Some(Vec::new());
        }
        if job.operation == "service.register"
            && let Ok(ParsedRequest::ServiceRegister(req)) =
                load_private_request_record(ctx, &self.store, record).await
            && let Ok(crate::service_registration::ServiceRegisterRequest::Register(description)) =
                crate::service_registration::parse_service_register_request(&req.payload)
            && description.is_remote()
        {
            let scope = crate::service_registration::smoke_billing_scope(
                ctx.namespace(),
                ctx.actor(),
                description.service_id(),
                description.request_key(),
            )?;
            let call_id = crate::service_registration::smoke_call_id(&scope);
            let mut session = self.store.session().await?;
            let call = session.budget_call(ctx, &scope, &call_id).await?;
            session.commit().await?;
            if let Some(call) = call {
                let is_pending = matches!(
                    call.state,
                    evo_storage::budget::BudgetCallState::Reserved
                        | evo_storage::budget::BudgetCallState::Dispatched
                        | evo_storage::budget::BudgetCallState::Uncertain
                );
                let view = ManagementFeeCallView {
                    billing_scope: call.billing_scope,
                    call_id: call.call_id,
                    state: call.state,
                    actual_cost_micros: call.actual_cost_micros,
                    reserved_micros: call.reserved_micros,
                    actual_currency: call.actual_currency,
                    actual_pricing_version: call.actual_pricing_version,
                    execution_closed: call.execution_closed,
                };
                pending_fees = Some(if is_pending {
                    vec![view.clone()]
                } else {
                    Vec::new()
                });
                fee_knowledge = ManagementFeeKnowledge::TrustedCalls(vec![view]);
            }
        }
        Ok(project_management_status(
            record,
            effects,
            fee_knowledge,
            pending_fees,
            read.replay_read_view,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn development_control_selector_limit_accepts_64_distinct_and_refuses_65_distinct() {
        let parse_id = |item: &Value| {
            let id = item
                .as_u64()
                .ok_or_else(|| invalid_field("task_selectors"))?;
            Ok((id, id))
        };
        assert!(matches!(
            validate_development_control_selectors_with(&serde_json::json!([]), parse_id),
            Err(CommandError::Refusal {
                code: "invalid_input",
                details: Some(map),
            }) if map.get("field") == Some(&serde_json::json!("task_selectors"))
        ));
        let sixty_four = Value::Array((0u64..64).map(|i| serde_json::json!(i)).collect());
        let ok = validate_development_control_selectors_with(&sixty_four, parse_id).unwrap();
        assert_eq!(ok.len(), 64);

        let sixty_five = Value::Array((0u64..65).map(|i| serde_json::json!(i)).collect());
        assert!(matches!(
            validate_development_control_selectors_with(&sixty_five, parse_id),
            Err(CommandError::Refusal {
                code: "invalid_input",
                details: Some(map),
            }) if map.get("field") == Some(&serde_json::json!("task_selectors"))
        ));
    }

    #[test]
    fn new_operation_families_are_disjoint_stubs() {
        let families: [&[&str]; 12] = [
            &memory_bank::OPERATIONS,
            &memory_records_archive::OPERATIONS,
            &memory_cleanup::OPERATIONS,
            &views::OPERATIONS,
            &memory_records_correct::OPERATIONS,
            &memory_taint::OPERATIONS,
            &budget_amend::OPERATIONS,
            &service_routing::OPERATIONS,
            &optimization_sources::OPERATIONS,
            &memory_policy::OPERATIONS,
            &dev_channel::OPERATIONS,
            &findings_ack::OPERATIONS,
        ];
        let names: Vec<&str> = families.concat();
        assert_eq!(names.len(), 30);
        assert_eq!(names.iter().collect::<BTreeSet<_>>().len(), 30);
        let admin = Context::new("admin", "namespace", Role::Admin).unwrap();
        let wired_async = [
            memory_records_archive::OPERATIONS[0],
            memory_cleanup::OPERATIONS[0],
        ];
        for name in names {
            if wired_async.contains(&name) {
                assert!(required_management_role(&admin, name).is_ok(), "{name}");
                let agent = Context::new("agent", "namespace", Role::Agent).unwrap();
                assert!(matches!(
                    required_management_role(&agent, name),
                    Err(Error::Forbidden)
                ));
            } else {
                assert!(
                    matches!(
                        required_management_role(&admin, name),
                        Err(Error::Invalid(code)) if code == "management_operation_not_wired"
                    ),
                    "{name}"
                );
            }
        }
    }

    fn unit_current_job(record: VersionedManagementJob) -> ManagementJobV2 {
        match record {
            VersionedManagementJob::V2(job) => job,
            VersionedManagementJob::V1(_) => panic!("expected the current test job wire"),
        }
    }

    #[test]
    fn ledger_summary_matches_a_vector_computed_outside_the_engine() {
        use evo_storage::budget::BudgetCallState;
        let foreign = |id: &str, state, reserved, actual, mismatch: Option<&str>| {
            ManagementForeignLedgerCall {
                billing_scope: "shop-scope".into(),
                call_id: id.into(),
                state,
                reserved_micros: reserved,
                actual_cost_micros: actual,
                mismatch: mismatch.map(|name| vec![name.to_owned()]),
            }
        };
        let summary = ledger_summary(
            &[
                foreign("stray-row-1", BudgetCallState::Finalized, 7, Some(3), None),
                foreign(
                    "stray-row-2",
                    BudgetCallState::Cancelled,
                    5,
                    None,
                    Some("request_digest"),
                ),
            ],
            &[ManagementMissingLedgerCall {
                billing_scope: "shop-scope".into(),
                call_id: "lost-row-é".into(),
                root_budget_id: "shop-root".into(),
                request_digest: "abc123".into(),
                producer: evo_storage::ManagementOptimizationCallProducer::Development,
                amount: ManagementLedgerAmount::Unknown,
                last_event: Some(ManagementLedgerCallEvent {
                    kind: "call_reserved".into(),
                    amount_micros: Some(9),
                }),
                mismatch: None,
            }],
            64,
        )
        .unwrap();
        assert_eq!((summary.foreign_calls, summary.missing_calls), (2, 1));
        assert_eq!(summary.list_bytes, 516);
        assert_eq!(
            summary.list_sha256,
            "d213b0ca5b4123006a635207b94a3ec115a7dbd26cddd77594908dd5964d31ff"
        );
    }

    fn diagnostic_job(operation: &str) -> ManagementJobV2 {
        let mut job = ag129_unit_job(ManagementJobState::Running);
        job.operation = operation.into();
        job.diagnostics.clear();
        job
    }

    #[test]
    fn a_full_record_keeps_the_latest_of_each_protected_code() {
        let mut job = diagnostic_job("optimization.step");
        for at in 0..32 {
            push_diagnostic(&mut job, "noise", at);
        }
        keep_end_reason(&mut job, "keep_incumbent_not_improved", 100);
        push_diagnostic(&mut job, LEDGER_MISSING_CODE, 101);
        push_diagnostic(&mut job, RECORD_TOO_LARGE_CODE, 102);
        for at in 200..300 {
            push_diagnostic(&mut job, "noise", at);
        }
        assert_eq!(job.diagnostics.len(), 32);
        let held = |code: &str| {
            job.diagnostics
                .iter()
                .filter(|one| one.code == code)
                .map(|one| one.recorded_at)
                .collect::<Vec<_>>()
        };
        assert_eq!(held("keep_incumbent_not_improved"), [100]);
        assert_eq!(held(LEDGER_MISSING_CODE), [101]);
        assert_eq!(held(RECORD_TOO_LARGE_CODE), [102]);
        assert_eq!(job.diagnostics.last().unwrap().recorded_at, 299);

        // Only the latest entry of a protected code is held.
        let mut job = diagnostic_job("optimization.step");
        for at in 0..100 {
            push_diagnostic(&mut job, "conflict", at);
        }
        let times: Vec<i64> = job.diagnostics.iter().map(|one| one.recorded_at).collect();
        assert_eq!(times, (68..100).collect::<Vec<_>>());
    }

    #[test]
    fn an_ending_reason_is_kept_once_and_a_later_cancel_does_not_add_one() {
        let mut job = diagnostic_job("optimization.step");
        keep_end_reason(&mut job, "not_found", 1);
        keep_end_reason(&mut job, "not_found", 2);
        keep_end_reason(&mut job, "cancelled", 3);
        let codes: Vec<&str> = job
            .diagnostics
            .iter()
            .map(|one| one.code.as_str())
            .collect();
        assert_eq!(codes, ["not_found"]);
    }

    #[test]
    fn the_original_end_is_the_pending_code_else_the_observed_exit() {
        let mut job = diagnostic_job("optimization.step");
        let code = |job: &ManagementJobV2, observed| {
            original_end_code(job, &ConsumerProgress::NotCommitted, &observed)
                .unwrap()
                .map(|reason| reason.code)
        };
        assert_eq!(
            code(&job, ObservedWorkerExit::Restarted),
            Some("management_worker_exited".into())
        );
        assert_eq!(
            code(&job, ObservedWorkerExit::Failed("not_found".into())),
            Some("not_found".into())
        );
        job.error_code = Some("no_edit_suggestions".into());
        assert_eq!(
            code(&job, ObservedWorkerExit::Restarted),
            Some("no_edit_suggestions".into())
        );
    }

    #[test]
    fn committed_facts_come_before_the_observed_exit() {
        let job = diagnostic_job("optimization.step");
        let ends = |state, error_code: Option<&str>| {
            ConsumerProgress::Committed(Box::new(JobOutcome {
                state,
                step: "optimization_completed".into(),
                result: None,
                error_code: error_code.map(str::to_owned),
            }))
        };
        let lost = ObservedWorkerExit::Failed("not_found".into());
        let rejected = ends(ManagementJobState::Blocked, Some("no_edit_suggestions"));
        assert_eq!(
            original_end_code(&job, &rejected, &lost)
                .unwrap()
                .map(|reason| reason.code),
            Some("no_edit_suggestions".into())
        );
        // A success ends the search: the exit adds no reason of its own.
        let succeeded = ends(ManagementJobState::Succeeded, None);
        for observed in [lost, ObservedWorkerExit::Restarted] {
            assert!(
                original_end_code(&job, &succeeded, &observed)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn an_inferred_reason_gives_way_to_anything_but_the_ledger_codes() {
        let reason = |job: &ManagementJobV2| {
            original_end_code(
                job,
                &ConsumerProgress::NotCommitted,
                &ObservedWorkerExit::Restarted,
            )
            .unwrap()
            .unwrap()
        };
        let codes = |job: &ManagementJobV2| {
            job.diagnostics
                .iter()
                .map(|one| one.code.clone())
                .collect::<Vec<_>>()
        };
        for cancelled in [false, true] {
            let inferred = if cancelled {
                "cancelled"
            } else {
                "management_worker_exited"
            };
            let mut job = diagnostic_job("optimization.step");
            job.cancel_requested = cancelled;
            push_diagnostic(&mut job, RECORD_TOO_LARGE_CODE, 1);
            push_diagnostic(&mut job, LEDGER_MISSING_CODE, 2);
            let end = reason(&job);
            keep_original_end(&mut job, &end, 3);
            keep_original_end(&mut job, &end, 4);
            assert_eq!(
                codes(&job),
                [RECORD_TOO_LARGE_CODE, LEDGER_MISSING_CODE, inferred]
            );

            let mut job = diagnostic_job("optimization.step");
            job.cancel_requested = cancelled;
            push_diagnostic(&mut job, "conflict", 1);
            let end = reason(&job);
            keep_original_end(&mut job, &end, 2);
            assert_eq!(codes(&job), ["conflict"]);
        }
    }

    #[test]
    fn a_reservation_is_releasable_only_once_its_lease_is_over() {
        use evo_storage::budget::{BudgetCallRecord, BudgetCallState, BudgetStage};
        let reserved = BudgetCallRecord {
            billing_scope: "scope".into(),
            call_id: "call".into(),
            dispatch_group_id: "group".into(),
            namespace: "n".into(),
            stage: BudgetStage::Reflection,
            actual_input_digest: "a".repeat(64),
            request_artifact: None,
            reserved_micros: 1,
            state: BudgetCallState::Reserved,
            lease_token: "lease".into(),
            lease_epoch: 1,
            lease_until: 700,
            dispatch_id: None,
            provider_request_id: None,
            usage_record_id: None,
            output_digest: None,
            actual_cost_micros: None,
            actual_currency: None,
            actual_pricing_version: None,
            execution_provenance: None,
            actual_model_digest: None,
            transport_artifact: None,
            response_artifact: None,
            response_usable: None,
            response_block_reason: None,
            execution_closed: false,
            execution_closed_at: None,
            execution_close_reason: None,
            terminal_reason: None,
            created_at: 100,
            dispatched_at: None,
            finalized_at: None,
        };
        assert!(!expired_undispatched_reservation(&reserved, 699));
        assert!(!expired_undispatched_reservation(&reserved, 700));
        assert!(expired_undispatched_reservation(&reserved, 701));
        let mut sent = reserved.clone();
        sent.dispatch_id = Some("dispatch".into());
        assert!(!expired_undispatched_reservation(&sent, 701));
        let mut closed = reserved;
        closed.state = BudgetCallState::Released;
        assert!(!expired_undispatched_reservation(&closed, 701));
    }

    #[test]
    fn every_protected_code_outlives_a_flood_of_other_diagnostics() {
        // Written out so that a code dropped from the list is noticed here.
        const JOB_CODES: [&str; 17] = [
            "invalid_input",
            "forbidden",
            "not_found",
            "conflict",
            "budget_unavailable",
            "cancelled",
            "clock_regressed",
            "occurrence_time_column_invalid",
            "internal_error",
            "blocked_partial_commit",
            "management_worker_exited",
            "optimization_backend_unconfigured",
            "source_revoked",
            "management_record_too_large",
            "ledger_call_missing",
            "routing_service_code_changed",
            // Also a step code; written out because the job can end with it.
            "routing_service_retired",
        ];
        let step_codes = crate::optimization::STEP_TERMINAL_CODES;
        assert!(!step_codes.is_empty());
        for code in JOB_CODES.iter().chain(step_codes) {
            let mut job = diagnostic_job("optimization.step");
            push_diagnostic(&mut job, code, 1);
            for at in 0..40 {
                push_diagnostic(&mut job, &format!("other_{at}"), 2 + at);
            }
            assert_eq!(job.diagnostics.len(), 32, "{code}");
            assert!(
                job.diagnostics.iter().any(|one| one.code == *code),
                "{code}"
            );
        }
    }

    #[test]
    fn a_repeated_code_displaces_its_own_entry_before_any_other() {
        let count = |job: &ManagementJobV2, code: &str| {
            job.diagnostics
                .iter()
                .filter(|one| one.code == code)
                .count()
        };
        let mut job = diagnostic_job("optimization.step");
        for (at, code) in ["not_found", "forbidden", "invalid_input"]
            .into_iter()
            .enumerate()
        {
            push_diagnostic(&mut job, code, at as i64);
        }
        for at in 0..40 {
            push_diagnostic(&mut job, "conflict", 10 + at);
        }
        assert_eq!(job.diagnostics.len(), 32);
        for code in ["not_found", "forbidden", "invalid_input"] {
            assert_eq!(count(&job, code), 1, "{code}");
        }

        // The only older entry of the incoming code goes, not another one.
        let mut job = diagnostic_job("optimization.step");
        push_diagnostic(&mut job, "conflict", 1);
        for at in 0..31 {
            push_diagnostic(&mut job, "noise", 2 + at);
        }
        push_diagnostic(&mut job, "conflict", 100);
        assert_eq!(count(&job, "conflict"), 1);
        assert_eq!(count(&job, "noise"), 31);
    }

    #[tokio::test]
    async fn diagnostics_of_other_operations_carry_no_ledger_field() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("plain.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        for operation in [
            "experiment.register",
            "evaluation.start",
            "release.activate",
        ] {
            let mut job = diagnostic_job(operation);
            job.request_key = "plain".into();
            job.id = stable_id("management-job", &admin, operation, "plain");
            job.private_input_ref = stable_id("management-input", &admin, operation, "plain");
            job.owner_actor = admin.actor().into();
            job.owner_role = Role::Admin;
            let mut session = store.session().await.unwrap();
            session
                .put(&admin, "job", &job.id, admin.actor(), &job)
                .await
                .unwrap();
            session.commit().await.unwrap();
            dispatcher
                .record_background_error(&job.id, &Error::Conflict("stale fence".into()))
                .await
                .unwrap();
            let mut session = store.session().await.unwrap();
            let row = session
                .object_row(&admin, "job", &job.id)
                .await
                .unwrap()
                .unwrap();
            session.commit().await.unwrap();
            let body: Value = serde_json::from_str(&row.body).unwrap();
            let diagnostics = body["diagnostics"].as_array().unwrap();
            assert_eq!(diagnostics.len(), 1, "{operation}");
            assert!(diagnostics[0].get("ledger").is_none(), "{operation}");
        }
    }

    #[test]
    fn model_and_management_surfaces_remain_separate() {
        let agent = Context::new("n", "agent", Role::Agent).unwrap();
        let evaluator = Context::new("n", "evaluator", Role::Evaluator).unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        assert!(authorize(&agent, "experiment.register").is_err());
        assert!(authorize(&agent, "evo_prepare").is_ok());
        assert!(authorize(&evaluator, "evaluation.start").is_ok());
        assert!(authorize(&admin, "evaluation.start").is_err());
        assert!(authorize(&admin, "replay.run").is_ok());
        assert!(reject_admin_as_model_tool("evaluation.start").is_err());
    }

    #[test]
    fn expired_lease_cannot_checkpoint_or_finish_without_a_new_claim() {
        let job = ManagementJobV2 {
            id: "management-job-expired".into(),
            schema_version: JOB_SCHEMA.into(),
            operation: "meta.start".into(),
            request_key: "expired".into(),
            payload_digest: "a".repeat(64),
            owner_actor: "admin".into(),
            owner_role: Role::Admin,
            state: ManagementJobState::Running,
            step: "claimed".into(),
            private_input_ref: "management-input-expired".into(),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: Some("lease".into()),
            lease_until: 0,
            generation: 1,
            diagnostics: vec![],
            created_at: 1,
            finished_at: None,
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        };
        assert!(matches!(ensure_fence(&job, &job), Err(Error::Conflict(_))));
    }

    #[tokio::test]
    async fn running_background_error_is_persisted_without_overwriting_lease() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("diagnostic.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        let mut job = ManagementJobV2 {
            id: stable_id("management-job", &admin, "meta.start", "diagnostic"),
            schema_version: JOB_SCHEMA.into(),
            operation: "meta.start".into(),
            request_key: "diagnostic".into(),
            payload_digest: "a".repeat(64),
            owner_actor: "admin".into(),
            owner_role: Role::Admin,
            state: ManagementJobState::Running,
            step: "claimed".into(),
            private_input_ref: stable_id("management-input", &admin, "meta.start", "diagnostic"),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: Some("active-lease".into()),
            lease_until: now().unwrap().saturating_add(60),
            generation: 2,
            diagnostics: vec![],
            created_at: 1,
            finished_at: None,
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        };
        let mut session = store.session().await.unwrap();
        session
            .put(&admin, "job", &job.id, admin.actor(), &job)
            .await
            .unwrap();
        session.commit().await.unwrap();
        dispatcher
            .record_background_error(&job.id, &Error::Conflict("stale fence".into()))
            .await
            .unwrap();
        job = unit_current_job(dispatcher.status(&admin, &job.id).await.unwrap());
        assert_eq!(job.state, ManagementJobState::Running);
        assert_eq!(job.lease_token.as_deref(), Some("active-lease"));
        assert_eq!(job.diagnostics.len(), 1);
        assert_eq!(job.diagnostics[0].code, "conflict");
    }

    #[tokio::test]
    async fn a_tombstone_judges_a_dependency_only_for_a_source_of_its_own_kind() {
        use evo_storage::lifecycle::{REVOKE_TOMBSTONE_SCHEMA, RevokeTombstone};
        use serde_json::json;

        /// What sits under the dependency's id in the `tombstone` kind. A
        /// tombstone is keyed by the source id alone, so a run and an artifact of
        /// one id share it and `source_kind` says which of them it was written for.
        #[derive(Clone, Copy)]
        enum Under {
            Nothing,
            /// A tombstone as `begin_revoke` writes it, for a source of this kind.
            Source(&'static str),
            /// A body `begin_revoke` never writes.
            Corrupt,
        }
        /// The stored body of the dependency itself.
        #[derive(Clone, Copy)]
        enum Stored {
            Absent,
            Live,
            Redacted,
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Verdict {
            Accepted,
            Revoked,
            Unreadable,
            BodyRedacted,
        }
        use {Stored::*, Under::*, Verdict::*};

        // Ids are unique across the rows: a tombstone is keyed by the id alone.
        const RUN: &str = "run";
        const ART: &str = "artifact";
        const OTHER: &str = "release";
        let cases = [
            // A tombstone of the dependency's own kind refuses it.
            (RUN, "run-revoked", Source(RUN), Absent, Revoked),
            (ART, "art-revoked", Source(ART), Live, Revoked),
            // A tombstone of the other kind belongs to a different object, ...
            (ART, "shared-run", Source(RUN), Live, Accepted),
            (RUN, "shared-art", Source(ART), Absent, Accepted),
            // ... and the body check still applies to the artifact.
            (ART, "shared-red", Source(RUN), Redacted, BodyRedacted),
            // Without a tombstone: live, absent and redacted dependencies as before.
            (RUN, "run-live", Nothing, Absent, Accepted),
            (ART, "art-live", Nothing, Live, Accepted),
            (ART, "art-none", Nothing, Absent, Accepted),
            (ART, "art-red", Nothing, Redacted, BodyRedacted),
            // A tombstone `begin_revoke` never writes fails closed, for a run and
            // for an artifact alike (an unknown source kind is one of them).
            (RUN, "run-bad", Corrupt, Absent, Unreadable),
            (ART, "art-bad", Corrupt, Live, Unreadable),
            (ART, "art-odd", Source(OTHER), Live, Unreadable),
            // Another dependency kind is not judged by a tombstone, whatever it
            // says or whether it can be read; only the redacted-body check applies.
            (OTHER, "oth-run", Source(RUN), Live, Accepted),
            (OTHER, "oth-art", Source(ART), Live, Accepted),
            (OTHER, "oth-bad", Corrupt, Live, Accepted),
            (OTHER, "oth-red", Source(RUN), Redacted, BodyRedacted),
        ];

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("tombstone-kind.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let mut session = store.session().await.unwrap();
        for (kind, id, under, stored, _) in cases {
            let tombstone = match under {
                Nothing => None,
                Source(source_kind) => Some(
                    serde_json::to_value(RevokeTombstone {
                        id: id.into(),
                        schema_version: REVOKE_TOMBSTONE_SCHEMA.into(),
                        source_kind: source_kind.into(),
                        reason: "test".into(),
                        watermark_seq: 1,
                        watermark_digest: "a".repeat(64),
                        created_at: 1,
                    })
                    .unwrap(),
                ),
                Corrupt => Some(json!({"id": id})),
            };
            if let Some(tombstone) = tombstone {
                session
                    .put(&admin, "tombstone", id, admin.actor(), &tombstone)
                    .await
                    .unwrap();
            }
            let body = match stored {
                Absent => None,
                Live => Some(json!({"id": id, "schema_version": "fixture.live.v1"})),
                Redacted => Some(json!({"id": id, "schema_version": REDACTED_SCHEMA})),
            };
            if let Some(body) = body {
                session
                    .put(&admin, kind, id, admin.actor(), &body)
                    .await
                    .unwrap();
            }
        }
        session.commit().await.unwrap();

        for (kind, id, _, _, verdict) in cases {
            let mut session = store.session().await.unwrap();
            let outcome = ensure_dependencies_live(
                &admin,
                &mut session,
                &[(kind.to_string(), id.to_string())],
            )
            .await;
            session.commit().await.unwrap();
            let prefix = format!("management request depends on {kind} {id}, ");
            let expected = match verdict {
                Accepted => None,
                Revoked => Some("whose source was revoked"),
                Unreadable => Some(
                    "whose revocation tombstone cannot be read; the source is treated as revoked",
                ),
                BodyRedacted => Some("which was redacted because its source was revoked"),
            };
            match (expected, outcome) {
                (None, Ok(())) => {}
                (Some(tail), Err(Error::Conflict(message))) => {
                    assert_eq!(message, format!("{prefix}{tail}"), "{kind} {id}");
                }
                (_, outcome) => panic!("{kind} {id}: expected {verdict:?}, got {outcome:?}"),
            }
        }

        // The first dependency that fails decides, in the order they are given.
        let mut session = store.session().await.unwrap();
        let outcome = ensure_dependencies_live(
            &admin,
            &mut session,
            &[
                (ART.to_string(), "shared-run".to_string()),
                (RUN.to_string(), "run-revoked".to_string()),
                (ART.to_string(), "art-red".to_string()),
            ],
        )
        .await;
        match outcome {
            Err(Error::Conflict(message)) => {
                assert!(message.contains("run run-revoked"), "{message}")
            }
            other => panic!("expected the revoked run to refuse the set, got {other:?}"),
        }
    }

    fn ag129_r7_sqlite_snapshot(path: &std::path::Path) -> serde_json::Value {
        let script = r#"import json,sqlite3,struct,sys
from pathlib import Path
con=sqlite3.connect(Path(sys.argv[1]).resolve().as_uri()+'?mode=ro',uri=True)
con.text_factory=bytes
con.execute('PRAGMA query_only=ON')
con.execute('BEGIN')
def quoted(name):
    return '"'+name.replace('"','""')+'"'
def cell(kind,value):
    kind=kind.decode('ascii')
    if kind in ('text','blob'):
        data=value.hex()
    elif kind=='integer':
        data=str(value)
    elif kind=='real':
        data=struct.pack('>d',value).hex()
    elif kind=='null':
        data=''
    else:
        raise ValueError('unknown SQLite storage class')
    return [kind,data]
result={}
for (raw_name,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
    name=raw_name.decode('utf-8')
    columns=[row[1].decode('utf-8') for row in con.execute('PRAGMA table_info('+quoted(name)+')')]
    projection=','.join('typeof('+quoted(column)+'),'+quoted(column) for column in columns)
    rows=con.execute('SELECT '+projection+' FROM '+quoted(name)).fetchall()
    result[name]={'columns':columns,'rows':sorted([[cell(row[i],row[i+1]) for i in range(0,len(row),2)] for row in rows])}
con.rollback()
con.close()
print(json.dumps(result,sort_keys=True))
"#;
        let output = std::process::Command::new("python3")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg("-c")
            .arg(script)
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn ag129_unit_clock_error() -> Error {
        // Trusted input-level conversion only; this never changes the host clock.
        evo_core::clock::unix_seconds_at(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1))
            .unwrap_err()
    }

    fn ag129_unit_job(state: ManagementJobState) -> ManagementJobV2 {
        let ctx = Context::new("n", "admin", Role::Admin).unwrap();
        ManagementJobV2 {
            id: stable_id("management-job", &ctx, "meta.start", "clock-boundary"),
            schema_version: JOB_SCHEMA.into(),
            operation: "meta.start".into(),
            request_key: "clock-boundary".into(),
            payload_digest: "a".repeat(64),
            owner_actor: "admin".into(),
            owner_role: Role::Admin,
            state,
            step: "claimed".into(),
            private_input_ref: stable_id("management-input", &ctx, "meta.start", "clock-boundary"),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: Some("original-lease".into()),
            lease_until: 100,
            generation: 2,
            diagnostics: vec![],
            created_at: 1,
            finished_at: None,
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        }
    }

    #[test]
    fn ag129_private_outcome_propagates_clock_and_keeps_other_failure_diagnostics() {
        let clock = ag129_unit_clock_error();
        let refused =
            execution_outcome(ag129_unit_job(ManagementJobState::Running), Err(clock)).unwrap_err();
        assert_eq!(refused.to_string(), "clock_regressed");
        for (error, code) in [
            (Error::Internal, "internal_error"),
            (Error::Forbidden, "forbidden"),
            (Error::Budget, "budget_unavailable"),
            (Error::Conflict("old refusal".into()), "conflict"),
            (Error::Cancelled, "cancelled"),
            (Error::NotFound, "not_found"),
            (Error::Invalid("old invalid".into()), "invalid_input"),
        ] {
            let result =
                execution_outcome(ag129_unit_job(ManagementJobState::Running), Err(error)).unwrap();
            assert_eq!(result.state, ManagementJobState::Failed);
            assert_eq!(result.step, "failed");
            assert_eq!(result.error_code.as_deref(), Some(code));
            assert!(result.result.is_none());
        }
    }

    #[tokio::test]
    async fn ag129_clock_background_error_keeps_queued_and_running_job_tables() {
        for state in [ManagementJobState::Queued, ManagementJobState::Running] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("clock-job.sqlite3");
            let store = Store::open(&path).await.unwrap();
            let admin = Context::new("n", "admin", Role::Admin).unwrap();
            let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
            let job = ag129_unit_job(state);
            let mut session = store.session().await.unwrap();
            session
                .put(&admin, "job", &job.id, admin.actor(), &job)
                .await
                .unwrap();
            session.commit().await.unwrap();
            let before = ag129_r7_sqlite_snapshot(&path);
            let error = dispatcher
                .record_background_error(&job.id, &ag129_unit_clock_error())
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "clock_regressed");
            assert_eq!(ag129_r7_sqlite_snapshot(&path), before);
            let mut session = store.session().await.unwrap();
            let after: ManagementJobV2 = session.need(&admin, "job", &job.id).await.unwrap();
            session.commit().await.unwrap();
            assert_eq!(
                serde_json::to_value(after).unwrap(),
                serde_json::to_value(job).unwrap()
            );
            store.close().await;
        }
    }

    #[test]
    fn delivery_surface_changed_maps_to_its_own_job_error_code() {
        assert_eq!(
            error_code(&Error::Conflict(
                crate::delivery_surface::DELIVERY_SURFACE_CHANGED_CODE.into()
            )),
            crate::delivery_surface::DELIVERY_SURFACE_CHANGED_CODE
        );
        assert_eq!(
            error_code(&Error::Conflict("other conflict".into())),
            "conflict"
        );
    }

    #[tokio::test]
    async fn put_management_job_stamps_finished_at_only_on_first_terminal_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("finished-at-unit.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();

        for non_terminal in [
            ManagementJobState::Queued,
            ManagementJobState::Running,
            ManagementJobState::Draining,
        ] {
            let mut job = ag129_unit_job(non_terminal);
            job.id = format!("non-terminal-{non_terminal:?}");
            let mut session = store.session().await.unwrap();
            put_management_job(&mut session, &admin, admin.actor(), &mut job)
                .await
                .unwrap();
            let row = session
                .object_row(&admin, "job", &job.id)
                .await
                .unwrap()
                .unwrap();
            session.commit().await.unwrap();
            assert_eq!(job.finished_at, None);
            assert!(!row.body.contains("finished_at"));
        }

        for terminal in [
            ManagementJobState::Succeeded,
            ManagementJobState::Failed,
            ManagementJobState::Cancelled,
            ManagementJobState::Blocked,
        ] {
            let mut job = ag129_unit_job(terminal);
            job.id = format!("terminal-{terminal:?}");
            let mut session = store.session().await.unwrap();
            put_management_job(&mut session, &admin, admin.actor(), &mut job)
                .await
                .unwrap();
            session.commit().await.unwrap();
            let first_ts = job
                .finished_at
                .expect("terminal state must stamp finished_at");
            assert!(first_ts >= job.created_at);

            // Re-persisting with an existing finished_at preserves the earlier timestamp.
            let pinned = first_ts - 10;
            job.finished_at = Some(pinned);
            let mut session = store.session().await.unwrap();
            put_management_job(&mut session, &admin, admin.actor(), &mut job)
                .await
                .unwrap();
            let reloaded: ManagementJobV2 = session.need(&admin, "job", &job.id).await.unwrap();
            session.commit().await.unwrap();
            assert_eq!(reloaded.finished_at, Some(pinned));
        }
        store.close().await;
    }

    #[test]
    fn protected_diagnostic_codes_preserve_evaluator_selection_and_zero_skill_codes() {
        let mut job = ag129_unit_job(ManagementJobState::Blocked);
        push_diagnostic(&mut job, "development_runner_identity_only", 1);
        push_diagnostic(&mut job, ZERO_SKILL_MISSING_CODE, 2);
        for index in 0..DIAGNOSTIC_LIMIT {
            push_diagnostic(
                &mut job,
                &format!("non_protected_probe_{index}"),
                3 + index as i64,
            );
        }
        assert_eq!(job.diagnostics.len(), DIAGNOSTIC_LIMIT);
        assert!(
            job.diagnostics
                .iter()
                .any(|entry| entry.code == "development_runner_identity_only")
        );
        assert!(
            job.diagnostics
                .iter()
                .any(|entry| entry.code == ZERO_SKILL_MISSING_CODE)
        );
    }

    #[test]
    fn execution_outcome_preserves_source_revoked_and_separates_conflict() {
        let base_job = ManagementJobV2 {
            id: "management-job-rev-outcome".into(),
            schema_version: "rsia.management_job.v2".into(),
            operation: "optimization.step".into(),
            request_key: "req-rev-outcome".into(),
            payload_digest: hash(b"payload"),
            owner_actor: "admin".into(),
            owner_role: Role::Admin,
            state: ManagementJobState::Running,
            step: "running".into(),
            private_input_ref: "management-input-rev-outcome".into(),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: None,
            lease_until: 0,
            generation: 1,
            diagnostics: vec![],
            created_at: 1,
            finished_at: None,
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        };
        let revoked = execution_outcome(
            base_job.clone(),
            Err(Error::Conflict(SOURCE_REVOKED_CODE.into())),
        )
        .unwrap();
        assert_eq!(revoked.state, ManagementJobState::Failed);
        assert_eq!(revoked.step, SOURCE_REVOKED_CODE);
        assert_eq!(revoked.error_code.as_deref(), Some(SOURCE_REVOKED_CODE));

        let corrupt = execution_outcome(
            base_job,
            Err(Error::Conflict(
                "step control base_control_digest mismatch".into(),
            )),
        )
        .unwrap();
        assert_eq!(corrupt.state, ManagementJobState::Failed);
        assert_eq!(corrupt.step, "failed");
        assert_eq!(corrupt.error_code.as_deref(), Some("conflict"));
    }

    #[tokio::test]
    async fn direct_missing_control_job_blocks_before_reservation_with_zero_calls() {
        use evo_core::contract::{HostCapabilities, Profile, SkillSnapshot};
        use evo_core::evidence::Purpose;
        use evo_core::routing::RoutingPolicy;
        use evo_storage::routing::parse_routing_bind_request;
        use std::collections::BTreeSet;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("direct-missing-ctl.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let _listener_thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stream.is_ok() {
                    hits_bg.fetch_add(1, AtomicOrdering::SeqCst);
                }
            }
        });

        let service_id = "svc-direct-missing-ctl-reflection";
        let crate::service_registration::ServiceRegisterRequest::Register(description) =
            crate::service_registration::parse_service_register_request(&serde_json::json!({
                "request_key": "reg-direct-missing-ctl",
                "service_id": service_id,
                "protocol": "chat_completions_nonstream_v1",
                "endpoint": endpoint,
                "model": "fixture-model",
                "credential_kind": "local_loopback",
                "credential_environment_key": null,
                "credential_principal": "fixture-account",
                "max_output_tokens": 128,
                "timeout_ms": 5_000,
                "price": {
                    "currency": "USD",
                    "input_micros_per_mtok": 1_500_000,
                    "output_micros_per_mtok": 2_000_000,
                },
                "sampling_support": ["temperature_zero_v1"],
                "declared_default_effort": null,
            }))
            .unwrap()
        else {
            panic!("registration expected");
        };
        let build = crate::service_registration::transport_code_digest();
        let rec =
            crate::service_registration::registration_record("n", &description, &build).unwrap();
        let mut stages = serde_json::Map::new();
        for stage in [
            "history_collection",
            "reflection",
            "merge",
            "ranking",
            "development_execution",
            "development_scoring",
            "practice",
            "consolidation",
            "guidance",
            "curriculum",
            "candidate_generation",
        ] {
            let route = if stage == "reflection" {
                serde_json::json!({"mode": "service", "service_id": service_id})
            } else {
                serde_json::json!({"mode": "none"})
            };
            stages.insert(stage.into(), route);
        }
        let policy_json = serde_json::json!({
            "schema": "rsia.model_routing_policy.v1",
            "namespace": "n",
            "sampling_profile": "temperature_zero_v1",
            "stages": stages,
        });
        let policy = RoutingPolicy::parse(&policy_json, "n").unwrap();
        let policy_digest = policy.digest().unwrap();
        let bind_req = parse_routing_bind_request(&serde_json::json!({
            "request_key": "bind-direct-missing-ctl",
            "expected_current_binding_seq": 0,
            "policy": policy_json,
        }))
        .unwrap();

        let runtime_request = OptimizationStepManagementRequest {
            schema_version: OPTIMIZATION_STEP_V1_SCHEMA.into(),
            request_key: "direct-missing-ctl".into(),
            compiler: crate::formal_authority::CompilerInputRequest {
                profile: Profile {
                    id: "default".into(),
                    evolution_enabled: true,
                    parent_digest: hash(b"parent"),
                    baseline_digest: hash(b"baseline"),
                },
                search_parent: SkillSnapshot::empty(),
                baseline: SkillSnapshot::empty(),
                search_parent_strategy: evo_core::Strategy::default(),
                expected_parent_strategy_digest: None,
                baseline_strategy: evo_core::Strategy::default(),
                capabilities: HostCapabilities {
                    available: BTreeSet::new(),
                    granted: BTreeSet::new(),
                },
                environment_digest: hash(b"env"),
                purpose: Purpose::Development,
                revoke_watermark: 0,
            },
            source_selection_ref: format!("optgrant-{}", "a".repeat(64)),
            edit_template_ref: format!("edtpl-{}", "b".repeat(64)),
            improver_patch_ref: format!("imppatch-{}", "c".repeat(64)),
            development_control_id: "absent-runtime-control".into(),
        };
        let parsed = ParsedRequest::OptimizationStep(Box::new(runtime_request.clone()));
        let payload_digest = fingerprint(&parsed).unwrap();
        let private_id = stable_id(
            "management-input",
            &admin,
            "optimization.step",
            "direct-missing-ctl",
        );
        let private_input = PrivateManagementInput {
            id: private_id.clone(),
            schema_version: INPUT_SCHEMA.into(),
            operation: "optimization.step".into(),
            payload_digest: payload_digest.clone(),
            payload: serde_json::to_value(&parsed).unwrap(),
        };

        let claim_at = now().unwrap();
        let mut job = ManagementJobV2 {
            id: stable_id(
                "management-job",
                &admin,
                "optimization.step",
                "direct-missing-ctl",
            ),
            schema_version: JOB_SCHEMA.into(),
            operation: "optimization.step".into(),
            request_key: "direct-missing-ctl".into(),
            payload_digest,
            owner_actor: admin.actor().into(),
            owner_role: admin.role(),
            state: ManagementJobState::Running,
            step: "claimed".into(),
            private_input_ref: private_id.clone(),
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: Some("direct-missing-ctl-lease".into()),
            lease_until: claim_at + 60,
            generation: 1,
            diagnostics: vec![],
            created_at: claim_at,
            finished_at: None,
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: Some(policy_digest),
            routing_model_digest: None,
            development_control_id: Some("absent-runtime-control".into()),
        };

        let mut session = store.session().await.unwrap();
        session
            .insert_service_registration(
                &admin,
                service_id,
                &rec.registration_json,
                &rec.registration_digest,
                "reg-direct-missing-ctl",
                &hash(b"reg-direct-missing-ctl"),
                1,
            )
            .await
            .unwrap();
        session
            .bind_routing_policy(&admin, &bind_req, &build, 2)
            .await
            .unwrap();
        session
            .put(
                &admin,
                "artifact",
                &private_id,
                admin.actor(),
                &private_input,
            )
            .await
            .unwrap();
        session
            .put(&admin, "job", &job.id, admin.actor(), &job)
            .await
            .unwrap();
        session.commit().await.unwrap();

        let source = OptimizationSource::Serve(ServeOptimizationConfig {
            dev_bootstrap_enabled: false,
            lease_seconds: 60,
        });
        run_optimization_management(
            &admin,
            &store,
            &mut job,
            runtime_request,
            &WorkerControl::new(),
            Some(&source),
        )
        .await
        .unwrap();

        assert_eq!(job.state, ManagementJobState::Blocked, "{job:?}");
        assert_eq!(job.step, "optimization_backend_unconfigured");
        assert_eq!(
            job.error_code.as_deref(),
            Some("optimization_backend_unconfigured")
        );
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 0);

        let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        let budget_rows: i64 =
            evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
                .fetch_one(&pool)
                .await
                .unwrap();
        pool.close().await;
        assert_eq!(budget_rows, 0);
        store.close().await;
    }

    #[tokio::test]
    async fn skill_capacity_probe_only_blocks_before_first_reservation() {
        use crate::broker::{
            BrokerConfig, ModelTransport, PersistentModelBroker, TransportCompletion,
        };
        use crate::compiler::compile_current_in_session;
        use crate::development::RegisteredDevelopmentRunner;
        use crate::development::projection::{
            ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
        };
        use crate::evidence::{
            StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
        };
        use crate::formal_authority::CompilerInputRequest;
        use crate::model::ModelExecutionProvenance;
        use crate::optimization::{ManagementOptimizationRuntime, ManagementOptimizationSettings};
        use async_trait::async_trait;
        use evo_core::contract::{HostCapabilities, ImproverPatch, SkillPatch, SkillSnapshot};
        use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
        use evo_core::optimization::{ModelRequest, OptimizationTrace, TraceOutcome};
        use evo_core::skill_edit::{
            EvidenceClosure, SKILL_EDIT_COMPILER_VERSION, SKILL_EDIT_SCHEMA, SkillEditBatch,
            skill_snapshot_digest,
        };
        use evo_storage::budget::RootBudgetAuthorization;
        use std::collections::BTreeSet;
        use std::time::{Duration, Instant};

        struct RealDispatchProbeTransport;

        #[async_trait]
        impl ModelTransport for RealDispatchProbeTransport {
            fn provenance(&self) -> Option<ModelExecutionProvenance> {
                Some(ModelExecutionProvenance::Fixture)
            }

            async fn execute(
                &self,
                request: &ModelRequest,
                dispatch_id: &str,
            ) -> Result<TransportCompletion> {
                Ok(TransportCompletion {
                    response_id: format!("resp-{dispatch_id}"),
                    provider_request_id: format!("prov-{dispatch_id}"),
                    usage_record_id: format!("usage-{dispatch_id}"),
                    actual_model_digest: request.model_digest.clone(),
                    output: "[]".into(),
                    actual_cost_micros: 10,
                    currency: "USD".into(),
                    pricing_version: "probe-price-v1".into(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("probe.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let host = Context::new("n", "host", Role::Host).unwrap();
        let journal = Context::new("n", "optimizer", Role::Worker).unwrap();
        let env_digest = hash(b"probe-env");

        // Run one real optimization.step v2 job while skill capacity is available so
        // production dispatch + broker reservation writes real root_budget_calls rows
        // without the test computing any dispatch_group_id formula.
        let caps = HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        };
        let fixture = super::late_cancel_tests::compiler_fixture::inputs(
            "n",
            "probe-profile",
            SkillSnapshot::empty(),
            evo_core::Strategy::default(),
            caps.clone(),
            &env_digest,
        );
        super::late_cancel_tests::compiler_fixture::install(&store, &fixture)
            .await
            .unwrap();
        let compiler = CompilerInputRequest {
            profile: fixture.profile.clone(),
            search_parent: fixture.root.skill.clone(),
            baseline: fixture.frozen.baseline_skill.clone(),
            search_parent_strategy: fixture.root.strategy.clone(),
            expected_parent_strategy_digest: None,
            baseline_strategy: fixture.frozen.baseline_strategy.clone(),
            capabilities: caps,
            environment_digest: env_digest.clone(),
            purpose: Purpose::Development,
            revoke_watermark: 1,
        };
        let trace_bytes = b"probe real dispatch trace".to_vec();
        store_trace_authority(
            &store,
            &host,
            &StoredTraceAuthority {
                schema_version: "rsia.optimization.source.v1".into(),
                record: StoredRunRecord {
                    id: "run-probe-failure".into(),
                    body: trace_bytes.clone(),
                    parent_family: "family-a".into(),
                    task_origin: TaskOrigin::TrustedRun,
                    execution_attestation: ExecutionAttestation::TrustedHost,
                    purpose: Purpose::Development,
                },
                trace: OptimizationTrace {
                    run_id: "run-probe-failure".into(),
                    parent_family: "family-a".into(),
                    source_digest: hash(&trace_bytes),
                    purpose: Purpose::Development,
                    outcome: TraceOutcome::Success,
                    diagnosis: None,
                    excerpt: String::from_utf8(trace_bytes.clone()).unwrap(),
                    seed: 1,
                },
                excerpt_start: 0,
                excerpt_end: trace_bytes.len(),
            },
        )
        .await
        .unwrap();
        let selection = SourceSelection {
            roots: vec![],
            run_ids: vec!["run-probe-failure".into()],
            purpose: Purpose::Development,
            allow_model_excerpts: true,
        };
        store_source_selection(&store, &host, &selection)
            .await
            .unwrap();
        let template = SkillEditBatch {
            schema_version: SKILL_EDIT_SCHEMA.into(),
            compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
            namespace: "n".into(),
            profile_id: compiler.profile.id.clone(),
            skill_id: "skill-a".into(),
            skill_version: "v1".into(),
            input_digest: skill_snapshot_digest(&compiler.search_parent).unwrap(),
            approved_parent_digest: compiler.profile.parent_digest.clone(),
            safe_baseline_digest: compiler.profile.baseline_digest.clone(),
            evidence: EvidenceClosure {
                support: vec![],
                counterexamples: vec![],
                dependencies: vec![],
            },
            edits: vec![],
        };
        let template_ref = format!("edtpl-{}", fingerprint(&template).unwrap());
        let patch_ref = format!(
            "imppatch-{}",
            fingerprint(&ImproverPatch::default()).unwrap()
        );
        let source_selection_ref = format!("optgrant-{}", fingerprint(&selection).unwrap());
        {
            let mut s = store.session().await.unwrap();
            s.bump_watermark(&admin, &hash(b"probe-watermark"))
                .await
                .unwrap();
            s.put(&admin, "artifact", &template_ref, admin.actor(), &template)
                .await
                .unwrap();
            s.put(
                &admin,
                "artifact",
                &patch_ref,
                admin.actor(),
                &ImproverPatch::default(),
            )
            .await
            .unwrap();
            compile_current_in_session(
                &mut s,
                &admin,
                &compiler,
                &SkillPatch::default(),
                &ImproverPatch::default(),
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "probe-root".into(),
                    billing_scope: "probe-scope".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: "probe-price-v1".into(),
                    payment_subject: "fixture".into(),
                    authorization_receipt_digest: hash(b"auth"),
                    per_call_cap_micros: 1_000,
                    total_limit_micros: 10_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        let control = ConfigProjectionControlV1::registered(
            "probe-control",
            "n",
            "probe-scope",
            "probe-root",
            "dev-executor",
            "dev-grader",
            "optimizer",
            "probe-manifest",
            vec![
                ConfigProjectionTaskV1::registered(
                    "family-a",
                    serde_json::json!({
                        "template": "F",
                        "layer_count": 2,
                        "key_type": "B",
                        "placement": "E",
                        "seed": 1,
                    }),
                )
                .unwrap(),
            ],
            env_digest,
            hash(b"rules"),
            hash(b"tools"),
            vec![],
            1,
        )
        .unwrap();
        register_config_projection_control(&admin, &store, control)
            .await
            .unwrap();

        let broker = Arc::new(
            PersistentModelBroker::new(
                store.clone(),
                RealDispatchProbeTransport,
                BrokerConfig {
                    billing_scope: "probe-scope".into(),
                    actor: "optimizer".into(),
                    currency: "USD".into(),
                    pricing_version: "probe-price-v1".into(),
                    max_cost_micros: 100,
                    lease_seconds: 60,
                },
            )
            .unwrap(),
        );
        let runner = Arc::new(
            RegisteredDevelopmentRunner::new(
                store.clone(),
                Context::new("n", "dev-executor", Role::Worker).unwrap(),
                Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
                "probe-control",
                60,
            )
            .unwrap(),
        );
        let runtime = ManagementOptimizationRuntime::new(
            broker,
            runner,
            journal,
            ManagementOptimizationSettings {
                model_digest: hash(b"fixture-model"),
                sampling_digest: hash(b"sampling"),
                max_suggestions: 1,
                protected_ranges: vec![],
                allow_rank_call: false,
            },
        )
        .unwrap();
        let dispatcher = ManagementDispatcher::with_optimization_runtime(
            store.clone(),
            vec![admin.clone()],
            Some(runtime),
        )
        .unwrap();
        let submitted = dispatcher
            .submit(
                &admin,
                "optimization.step",
                serde_json::json!({
                    "schema_version": crate::compiler_derivation::OPTIMIZATION_STEP_V2_SCHEMA,
                    "request_key": "real-paid-step",
                    "profile_id": compiler.profile.id,
                    "source_selection_ref": source_selection_ref,
                    "edit_template_ref": template_ref,
                    "improver_patch_ref": patch_ref,
                    "development_control_id": "probe-control",
                }),
            )
            .await
            .unwrap();
        let paid_job_id = submitted.identity().id.to_owned();
        let start = Instant::now();
        let done_view = loop {
            let view = dispatcher.status_view(&admin, &paid_job_id).await.unwrap();
            if matches!(
                view.state,
                ManagementJobState::Succeeded
                    | ManagementJobState::Failed
                    | ManagementJobState::Blocked
                    | ManagementJobState::Cancelled
            ) {
                break view;
            }
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "real probe dispatch job {paid_job_id} did not settle: {view:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(
            done_view.state,
            ManagementJobState::Succeeded,
            "{done_view:?}"
        );
        assert_eq!(done_view.step, "optimization_completed", "{done_view:?}");
        assert!(
            matches!(
                done_view.fee_knowledge,
                ManagementFeeKnowledge::TrustedCalls(ref calls) if calls.len() == 1
            ),
            "expected 1 settled TrustedCalls entry after real Reflection dispatch, got {done_view:?}"
        );

        let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        let real_calls: i64 =
            evo_storage::sqlx::query_scalar("SELECT COUNT(*) FROM root_budget_calls")
                .fetch_one(&pool)
                .await
                .unwrap();
        pool.close().await;
        assert!(
            real_calls >= 1,
            "real optimization.step dispatch must write >= 1 root_budget_calls row, got {real_calls}"
        );

        let paid_job: ManagementJobV2 = {
            let mut s = store.session().await.unwrap();
            let loaded: ManagementJobV2 = s.need(&admin, "job", &paid_job_id).await.unwrap();
            s.commit().await.unwrap();
            loaded
        };
        assert!(paid_job.optimization.is_some());

        // Now fill skill capacity to 1000/1000.
        let limit = evo_core::capacity::CapacityItem::Skill.limit();
        let mut session = store.session().await.unwrap();
        for i in 0..limit {
            session
                .put(
                    &admin,
                    "candidate",
                    &format!("fill-skill-slot-{i}"),
                    admin.actor(),
                    &serde_json::json!({ "proposal": { "kind": "skill" } }),
                )
                .await
                .unwrap();
        }
        session.commit().await.unwrap();

        let mut job = diagnostic_job("optimization.step");
        job.id = "management-job-probe-guard".into();

        // 1. Fresh job before any reservation -> blocked with literal "step_error_conflict".
        let blocked = probe_skill_capacity_before_first_reservation(&admin, &store, &job)
            .await
            .unwrap();
        assert_eq!(blocked, Err("step_error_conflict"));

        // 2. Unpaid continuation carrying optimization progress and zero real ledger
        //    rows -> must still probe and block with literal "step_error_conflict".
        let mut started = job.clone();
        started.optimization = Some(ManagementOptimizationProgressV2 {
            private_input_digest: hash(b"input"),
            journal_actor: "optimizer".into(),
            stages: vec![],
            calls: vec![],
        });
        assert_eq!(
            probe_skill_capacity_before_first_reservation(&admin, &store, &started)
                .await
                .unwrap(),
            Err("step_error_conflict")
        );

        // 3. Real dispatched job whose root_budget_calls rows were produced by actual
        //    ManagementDispatcher + PersistentModelBroker execution -> probe is skipped
        //    regardless of job.optimization so ledger reconciliation handles it.
        let mut paid_without_progress = paid_job.clone();
        paid_without_progress.optimization = None;
        assert_eq!(
            probe_skill_capacity_before_first_reservation(&admin, &store, &paid_without_progress)
                .await
                .unwrap(),
            Ok(())
        );
        assert_eq!(
            probe_skill_capacity_before_first_reservation(&admin, &store, &paid_job)
                .await
                .unwrap(),
            Ok(())
        );

        // 4. Even if a decoy ledger row exists under the naive un-fingerprinted job id,
        //    an unpaid continuation still blocks with literal "step_error_conflict".
        store
            .reserve_budget_call(
                &host,
                &evo_storage::budget::BudgetCallReservation {
                    billing_scope: "probe-scope".into(),
                    call_id: "decoy-naive-group-call".into(),
                    dispatch_group_id: crate::optimization::management_episode_id(&started.id),
                    stage: evo_storage::budget::BudgetStage::Reflection,
                    actual_input_digest: hash(b"decoy-naive-group-call"),
                    max_cost_micros: 100,
                    lease_token: "decoy-lease-1".into(),
                    lease_until: 1_000,
                    request_artifact: None,
                    now: 10,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            probe_skill_capacity_before_first_reservation(&admin, &store, &started)
                .await
                .unwrap(),
            Err("step_error_conflict")
        );

        store.close().await;
    }

    #[tokio::test]
    async fn unconfigured_namespace_report_counts_database_read_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unconf-read-err.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let recovery_namespaces = BTreeSet::from(["configured-ns".to_owned()]);

        // Persist one valid non-terminal job in a healthy unconfigured namespace.
        let good_ctx = Context::new("unconf-good", "admin", Role::Admin).unwrap();
        let mut good_job = ag129_unit_job(ManagementJobState::Queued);
        good_job.id = stable_id("management-job", &good_ctx, "meta.start", "good-key");
        good_job.request_key = "good-key".into();
        good_job.private_input_ref =
            stable_id("management-input", &good_ctx, "meta.start", "good-key");
        let mut setup = store.session().await.unwrap();
        setup
            .put(&good_ctx, "job", &good_job.id, good_ctx.actor(), &good_job)
            .await
            .unwrap();
        setup.commit().await.unwrap();

        // 1. Per-namespace scan read error on "unconf-bad" (invalid UTF-8 bytes
        //    in `owner` cause `scan_unconfigured_job_rows_by_namespace` to fail
        //    row decoding while `object_namespaces_by_kind("job")` still succeeds
        //    and sibling namespace "unconf-good" is still counted).
        let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        evo_storage::sqlx::query(
            "INSERT INTO objects (namespace, kind, id, owner, body)
             VALUES ('unconf-bad', 'job', 'job-bad-owner', X'ff', ?)",
        )
        .bind(r#"{"id":"job-bad-owner","state":"queued"}"#)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let per_ns_report = collect_unconfigured_namespace_job_report(&store, &recovery_namespaces)
            .await
            .expect("per-namespace read error must emit unconfigured-namespace report");
        assert_eq!(
            per_ns_report["event"],
            "management_recovery_unconfigured_namespace_jobs"
        );
        assert_eq!(per_ns_report["total_non_terminal"], 1);
        assert_eq!(per_ns_report["namespaces"]["unconf-good"]["queued"], 1);
        assert!(per_ns_report["namespaces"].get("unconf-bad").is_none());
        assert_eq!(per_ns_report["truncated"], false);
        assert_eq!(per_ns_report["read_errors"], 1);
        assert_eq!(per_ns_report["decode_errors"], 0);

        // 2. Session-open error after store close also reports read_errors == 1.
        store.close().await;
        let closed_report = collect_unconfigured_namespace_job_report(&store, &recovery_namespaces)
            .await
            .expect("session open error must emit unconfigured-namespace report");
        assert_eq!(closed_report["total_non_terminal"], 0);
        assert_eq!(closed_report["truncated"], false);
        assert_eq!(closed_report["read_errors"], 1);
        assert_eq!(closed_report["decode_errors"], 0);
    }

    #[tokio::test]
    async fn unconfigured_namespace_report_counts_duplicate_state_key_decode_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unconf-dup-state-report.sqlite3");
        let store = Store::open(&path).await.unwrap();
        let recovery_namespaces = BTreeSet::from(["configured-ns".to_owned()]);

        let dup_ctx = Context::new("unconf-dup", "admin", Role::Admin).unwrap();
        let mut dup_job = ag129_unit_job(ManagementJobState::Running);
        dup_job.id = stable_id("management-job", &dup_ctx, "meta.start", "dup-key");
        dup_job.request_key = "dup-key".into();
        dup_job.private_input_ref =
            stable_id("management-input", &dup_ctx, "meta.start", "dup-key");
        let dup_raw = serde_json::to_string(&dup_job).unwrap().replacen(
            r#""state":"running""#,
            r#""state":"succeeded","state":"running""#,
            1,
        );
        assert!(dup_raw.contains(r#""state":"succeeded","state":"running""#));

        let mut clean_job = ag129_unit_job(ManagementJobState::Succeeded);
        clean_job.id = stable_id("management-job", &dup_ctx, "meta.start", "clean-key");
        clean_job.request_key = "clean-key".into();
        clean_job.private_input_ref =
            stable_id("management-input", &dup_ctx, "meta.start", "clean-key");
        let clean_raw = serde_json::to_string(&clean_job).unwrap();

        let pool = evo_storage::sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        evo_storage::sqlx::query(
            "INSERT INTO objects (namespace, kind, id, owner, body)
             VALUES ('unconf-dup', 'job', ?, 'admin', ?)",
        )
        .bind(&dup_job.id)
        .bind(&dup_raw)
        .execute(&pool)
        .await
        .unwrap();
        evo_storage::sqlx::query(
            "INSERT INTO objects (namespace, kind, id, owner, body)
             VALUES ('unconf-dup', 'job', ?, 'admin', ?)",
        )
        .bind(&clean_job.id)
        .bind(&clean_raw)
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let report = collect_unconfigured_namespace_job_report(&store, &recovery_namespaces)
            .await
            .expect("duplicate state key row must emit decode_errors in report");
        assert_eq!(
            report["event"],
            "management_recovery_unconfigured_namespace_jobs"
        );
        assert_eq!(report["total_non_terminal"], 0);
        assert_eq!(report["truncated"], false);
        assert_eq!(report["read_errors"], 0);
        assert_eq!(report["decode_errors"], 1);
        store.close().await;
    }

    #[tokio::test]
    async fn optimization_step_queues_in_accepted_at_claim_when_optimization_slot_busy_and_runs_after_release()
     {
        use crate::broker::{
            BrokerConfig, ModelTransport, PersistentModelBroker, TransportCompletion,
        };
        use crate::compiler::compile_current_in_session;
        use crate::development::RegisteredDevelopmentRunner;
        use crate::development::projection::{
            ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
        };
        use crate::evidence::{
            StoredRunRecord, StoredTraceAuthority, store_source_selection, store_trace_authority,
        };
        use crate::formal_authority::CompilerInputRequest;
        use crate::model::ModelExecutionProvenance;
        use crate::optimization::{
            ManagementOptimizationRuntime, ManagementOptimizationSettings,
            OPTIMIZATION_STAGE_FACT_SCHEMA_V2,
        };
        use async_trait::async_trait;
        use evo_core::capacity::CapacityItem;
        use evo_core::contract::{HostCapabilities, ImproverPatch, SkillPatch, SkillSnapshot};
        use evo_core::evidence::{ExecutionAttestation, Purpose, SourceSelection, TaskOrigin};
        use evo_core::optimization::{ModelRequest, OptimizationTrace, TraceOutcome};
        use evo_core::skill_edit::{
            EvidenceClosure, SKILL_EDIT_COMPILER_VERSION, SKILL_EDIT_SCHEMA, SkillEditBatch,
            skill_snapshot_digest,
        };
        use evo_storage::budget::RootBudgetAuthorization;
        use std::collections::BTreeSet;
        use std::time::{Duration, Instant};

        struct ImmediateNoSuggestionTransport;
        #[async_trait]
        impl ModelTransport for ImmediateNoSuggestionTransport {
            fn provenance(&self) -> Option<ModelExecutionProvenance> {
                Some(ModelExecutionProvenance::Fixture)
            }

            async fn execute(
                &self,
                request: &ModelRequest,
                dispatch_id: &str,
            ) -> Result<TransportCompletion> {
                Ok(TransportCompletion {
                    response_id: format!("resp-{dispatch_id}"),
                    provider_request_id: format!("provider-{dispatch_id}"),
                    usage_record_id: format!("usage-{dispatch_id}"),
                    actual_model_digest: request.model_digest.clone(),
                    output: "[]".into(),
                    actual_cost_micros: 1,
                    currency: "USD".into(),
                    pricing_version: "claim-gate-price-v1".into(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("claim-gate.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let host = Context::new("n", "trusted-host", Role::Host).unwrap();
        let worker = Context::new("n", "optimizer", Role::Worker).unwrap();
        let journal = worker.clone();

        let env_digest = hash(b"claim-gate-env");
        let caps = HostCapabilities {
            available: BTreeSet::new(),
            granted: BTreeSet::new(),
        };
        let fixture = super::late_cancel_tests::compiler_fixture::inputs(
            "n",
            "claim-gate-profile",
            SkillSnapshot::empty(),
            evo_core::Strategy::default(),
            caps.clone(),
            &env_digest,
        );
        super::late_cancel_tests::compiler_fixture::install(&store, &fixture)
            .await
            .unwrap();
        let compiler = CompilerInputRequest {
            profile: fixture.profile.clone(),
            search_parent: fixture.root.skill.clone(),
            baseline: fixture.frozen.baseline_skill.clone(),
            search_parent_strategy: fixture.root.strategy.clone(),
            expected_parent_strategy_digest: None,
            baseline_strategy: fixture.frozen.baseline_strategy.clone(),
            capabilities: caps,
            environment_digest: env_digest.clone(),
            purpose: Purpose::Development,
            revoke_watermark: 1,
        };
        let trace_bytes = b"claim gate trace".to_vec();
        store_trace_authority(
            &store,
            &host,
            &StoredTraceAuthority {
                schema_version: "rsia.optimization.source.v1".into(),
                record: StoredRunRecord {
                    id: "run-claim-gate".into(),
                    body: trace_bytes.clone(),
                    parent_family: "family-a".into(),
                    task_origin: TaskOrigin::TrustedRun,
                    execution_attestation: ExecutionAttestation::TrustedHost,
                    purpose: Purpose::Development,
                },
                trace: OptimizationTrace {
                    run_id: "run-claim-gate".into(),
                    parent_family: "family-a".into(),
                    source_digest: hash(&trace_bytes),
                    purpose: Purpose::Development,
                    outcome: TraceOutcome::Success,
                    diagnosis: None,
                    excerpt: String::from_utf8(trace_bytes.clone()).unwrap(),
                    seed: 1,
                },
                excerpt_start: 0,
                excerpt_end: trace_bytes.len(),
            },
        )
        .await
        .unwrap();
        let selection = SourceSelection {
            roots: vec![],
            run_ids: vec!["run-claim-gate".into()],
            purpose: Purpose::Development,
            allow_model_excerpts: true,
        };
        store_source_selection(&store, &host, &selection)
            .await
            .unwrap();
        let template = SkillEditBatch {
            schema_version: SKILL_EDIT_SCHEMA.into(),
            compiler_version: SKILL_EDIT_COMPILER_VERSION.into(),
            namespace: "n".into(),
            profile_id: compiler.profile.id.clone(),
            skill_id: "skill-a".into(),
            skill_version: "v1".into(),
            input_digest: skill_snapshot_digest(&compiler.search_parent).unwrap(),
            approved_parent_digest: compiler.profile.parent_digest.clone(),
            safe_baseline_digest: compiler.profile.baseline_digest.clone(),
            evidence: EvidenceClosure {
                support: vec![],
                counterexamples: vec![],
                dependencies: vec![],
            },
            edits: vec![],
        };
        let template_ref = format!("edtpl-{}", fingerprint(&template).unwrap());
        let patch_ref = format!(
            "imppatch-{}",
            fingerprint(&ImproverPatch::default()).unwrap()
        );
        let source_selection_ref = format!("optgrant-{}", fingerprint(&selection).unwrap());
        {
            let mut s = store.session().await.unwrap();
            s.bump_watermark(&admin, &hash(b"claim-gate-wm"))
                .await
                .unwrap();
            s.put(&admin, "artifact", &template_ref, admin.actor(), &template)
                .await
                .unwrap();
            s.put(
                &admin,
                "artifact",
                &patch_ref,
                admin.actor(),
                &ImproverPatch::default(),
            )
            .await
            .unwrap();
            compile_current_in_session(
                &mut s,
                &admin,
                &compiler,
                &SkillPatch::default(),
                &ImproverPatch::default(),
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }
        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "claim-gate-root".into(),
                    billing_scope: "claim-gate-scope".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version: "claim-gate-price-v1".into(),
                    payment_subject: "fixture".into(),
                    authorization_receipt_digest: hash(b"auth"),
                    per_call_cap_micros: 1_000,
                    total_limit_micros: 10_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();
        let control = ConfigProjectionControlV1::registered(
            "claim-gate-control",
            "n",
            "claim-gate-scope",
            "claim-gate-root",
            "dev-executor",
            "dev-grader",
            "optimizer",
            "claim-gate-manifest",
            vec![
                ConfigProjectionTaskV1::registered(
                    "family-a",
                    serde_json::json!({
                        "template": "F",
                        "layer_count": 2,
                        "key_type": "B",
                        "placement": "E",
                        "seed": 1,
                    }),
                )
                .unwrap(),
            ],
            env_digest,
            hash(b"rules"),
            hash(b"tools"),
            vec![],
            1,
        )
        .unwrap();
        register_config_projection_control(&admin, &store, control)
            .await
            .unwrap();

        // Occupy ConcurrentOptimizationJob with an active persisted step_prepared claim.
        let busy_input_digest = hash(b"busy-opt-input");
        let busy_prepared_id = format!(
            "optstage-{}",
            fingerprint(&(
                OPTIMIZATION_STAGE_FACT_SCHEMA_V2,
                "n",
                "busy-ep",
                0_u64,
                0_u64,
                "merge",
                "step_prepared",
                "busy-req",
            ))
            .unwrap()
        );
        let busy_scope = serde_json::json!({
            "job_id": format!("optjob-{}", hash(b"busy-opt-job")),
            "groups": [{
                "episode_id": "busy-ep",
                "request_id": "busy-req",
                "step": 0_u64,
                "attempt": 0_u64,
                "input_digest": busy_input_digest,
            }],
        });
        {
            let mut s = store.session().await.unwrap();
            s.put(
                &worker,
                "artifact",
                &busy_prepared_id,
                worker.actor(),
                &serde_json::json!({
                    "schema_version": OPTIMIZATION_STAGE_FACT_SCHEMA_V2,
                    "artifact_id": busy_prepared_id,
                    "namespace": "n",
                    "episode_id": "busy-ep",
                    "step": 0_u64,
                    "attempt": 0_u64,
                    "stage": "merge",
                    "kind": "step_prepared",
                    "request_id": "busy-req",
                    "input_digest": busy_input_digest,
                    "output_digest": null,
                    "dependencies": [],
                    "payload": {"job_scope": busy_scope},
                }),
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }

        let broker = Arc::new(
            PersistentModelBroker::new(
                store.clone(),
                ImmediateNoSuggestionTransport,
                BrokerConfig {
                    billing_scope: "claim-gate-scope".into(),
                    actor: "optimizer".into(),
                    currency: "USD".into(),
                    pricing_version: "claim-gate-price-v1".into(),
                    max_cost_micros: 100,
                    lease_seconds: 60,
                },
            )
            .unwrap(),
        );
        let runner = Arc::new(
            RegisteredDevelopmentRunner::new(
                store.clone(),
                Context::new("n", "dev-executor", Role::Worker).unwrap(),
                Context::new("n", "dev-grader", Role::Evaluator).unwrap(),
                "claim-gate-control",
                60,
            )
            .unwrap(),
        );
        let runtime = ManagementOptimizationRuntime::new(
            broker,
            runner,
            journal,
            ManagementOptimizationSettings {
                model_digest: hash(b"fixture-model"),
                sampling_digest: hash(b"sampling"),
                max_suggestions: 1,
                protected_ranges: vec![],
                allow_rank_call: false,
            },
        )
        .unwrap();
        let dispatcher = ManagementDispatcher::with_optimization_runtime(
            store.clone(),
            vec![admin.clone()],
            Some(runtime),
        )
        .unwrap();

        let step_payload = serde_json::json!({
            "schema_version": crate::compiler_derivation::OPTIMIZATION_STEP_V2_SCHEMA,
            "request_key": "claim-gate-queued-step",
            "profile_id": compiler.profile.id,
            "source_selection_ref": source_selection_ref,
            "edit_template_ref": template_ref,
            "improver_patch_ref": patch_ref,
            "development_control_id": "claim-gate-control",
        });

        // 1. Direct claim_or_close refuses with Capacity(ConcurrentOptimizationJob)
        //    and leaves the persisted job untouched in Queued / accepted.
        let persisted =
            persist_management(&admin, &store, "optimization.step", step_payload.clone())
                .await
                .unwrap();
        let job_id = persisted.identity().id.to_owned();
        let claim_err = match dispatcher.claim_or_close(&job_id).await {
            Err(err) => err,
            Ok(_) => panic!("expected ConcurrentOptimizationJob capacity deferral"),
        };
        assert!(
            matches!(
                claim_err,
                Error::Capacity(ref c)
                    if c.item == CapacityItem::ConcurrentOptimizationJob
                        && c.used == 1
                        && c.limit == 1
                        && c.delta == 1
            ),
            "expected ConcurrentOptimizationJob capacity deferral, got {claim_err:?}"
        );
        let untouched: ManagementJobV2 = {
            let mut s = store.session().await.unwrap();
            let j: ManagementJobV2 = s.need(&admin, "job", &job_id).await.unwrap();
            s.commit().await.unwrap();
            j
        };
        assert_eq!(untouched.state, ManagementJobState::Queued);
        assert_eq!(untouched.step, "accepted");
        assert_eq!(untouched.generation, 0);
        assert!(untouched.lease_token.is_none());
        assert!(untouched.diagnostics.is_empty());
        assert!(untouched.error_code.is_none());

        // 2. Submitting through ManagementDispatcher keeps the job in Queued/accepted
        //    while the slot is busy (via retry_claim_later), never failing with conflict.
        let replayed = dispatcher
            .submit(&admin, "optimization.step", step_payload)
            .await
            .unwrap();
        assert_eq!(replayed.identity().id, job_id);
        tokio::time::sleep(Duration::from_millis(350)).await;
        let still_queued = dispatcher.status_view(&admin, &job_id).await.unwrap();
        assert_eq!(still_queued.state, ManagementJobState::Queued);
        assert_eq!(still_queued.step, "accepted");
        assert!(still_queued.error_code.is_none());

        // 3. Once step_prepared closes, an unclosed Running sibling still occupies
        //    ConcurrentManagementDispatch (limit == 1), blocking direct claim_or_close
        //    before any second optimization job can enter the pre-step_prepared window.
        let sibling_id = stable_id(
            "management-job",
            &admin,
            "optimization.step",
            "busy-sibling",
        );
        let sibling_priv = stable_id(
            "management-input",
            &admin,
            "optimization.step",
            "busy-sibling",
        );
        let mut sibling_job = ManagementJobV2 {
            id: sibling_id.clone(),
            schema_version: evo_storage::MANAGEMENT_JOB_V2_SCHEMA.into(),
            operation: "optimization.step".into(),
            request_key: "busy-sibling".into(),
            payload_digest: hash(b"sibling"),
            owner_actor: admin.actor().into(),
            owner_role: admin.role(),
            state: ManagementJobState::Running,
            step: "claimed".into(),
            private_input_ref: sibling_priv,
            result: None,
            error_code: None,
            cancel_requested: false,
            lease_token: Some(hash(b"sibling-lease")),
            lease_until: now().unwrap() + 60,
            generation: 1,
            diagnostics: vec![],
            created_at: 10,
            finished_at: None,
            cancel_arrival: None,
            pending_terminal_state: None,
            optimization: None,
            backup: None,
            routing_policy_digest: None,
            routing_model_digest: None,
            development_control_id: None,
        };
        {
            let mut s = store.session().await.unwrap();
            let completed_id = format!("optstage-{}", hash(b"busy-completed"));
            s.put(
                &worker,
                "artifact",
                &completed_id,
                worker.actor(),
                &serde_json::json!({
                    "schema_version": "rsia.optimization.stage_fact.v1",
                    "artifact_id": completed_id,
                    "namespace": "n",
                    "episode_id": "busy-ep",
                    "step": 0_u64,
                    "attempt": 0_u64,
                    "stage": "merge",
                    "kind": "step_completed",
                    "request_id": "busy-req",
                    "input_digest": busy_input_digest,
                    "output_digest": null,
                    "dependencies": [],
                    "payload": {"status": "completed"},
                }),
            )
            .await
            .unwrap();
            s.put(&admin, "job", &sibling_id, admin.actor(), &sibling_job)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }
        let sibling_claim_err = match dispatcher.claim_or_close(&job_id).await {
            Err(err) => err,
            Ok(_) => panic!("expected ConcurrentManagementDispatch capacity deferral"),
        };
        assert!(
            matches!(
                sibling_claim_err,
                Error::Capacity(ref c)
                    if c.item == CapacityItem::ConcurrentManagementDispatch
                        && c.used == 1
                        && c.limit == 1
                        && c.delta == 1
            ),
            "expected ConcurrentManagementDispatch capacity deferral, got {sibling_claim_err:?}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        let still_queued_for_sibling = dispatcher.status_view(&admin, &job_id).await.unwrap();
        assert_eq!(still_queued_for_sibling.state, ManagementJobState::Queued);
        assert_eq!(still_queued_for_sibling.step, "accepted");

        // 4. Releasing the sibling lets retry_claim_later claim and finish the queued job.
        sibling_job.state = ManagementJobState::Failed;
        sibling_job.step = "worker_exited_before_commit".into();
        sibling_job.error_code = Some("management_worker_exited".into());
        sibling_job.lease_token = None;
        sibling_job.lease_until = 0;
        {
            let mut s = store.session().await.unwrap();
            s.put(&admin, "job", &sibling_id, admin.actor(), &sibling_job)
                .await
                .unwrap();
            s.commit().await.unwrap();
        }

        let start = Instant::now();
        let settled = loop {
            let view = dispatcher.status_view(&admin, &job_id).await.unwrap();
            if is_terminal(view.state) {
                break view;
            }
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "queued optimization.step did not run after slot release: {view:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(settled.state, ManagementJobState::Succeeded, "{settled:?}");
        assert_eq!(settled.step, "optimization_completed", "{settled:?}");

        store.close().await;
    }

    #[tokio::test]
    async fn exploration_step_unwired_tripwire_requires_claim_time_optimization_slot_gate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("exploration-tripwire.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let dispatcher = ManagementDispatcher::new(store.clone(), vec![admin.clone()]).unwrap();
        let res = dispatcher
            .submit(
                &admin,
                "exploration.step",
                serde_json::json!({
                    "request_key": "tripwire-exploration-step",
                }),
            )
            .await;
        assert!(
            matches!(
                res,
                Err(Error::Invalid(ref code)) if code == "management_operation_not_wired"
            ),
            "exploration.step is now wired; before enabling it, add exploration.step to the claim-time ConcurrentOptimizationJob capacity gate in claim_or_close (got {res:?})"
        );
        store.close().await;
    }
    #[tokio::test]
    async fn serve_runtime_resolution_blocks_unconfigured_zero_host_and_absent_control() {
        use crate::development::projection::{
            ConfigProjectionControlV1, ConfigProjectionTaskV1, register_config_projection_control,
        };
        use crate::service_registration::{
            ServiceRegisterRequest, parse_service_register_request, registration_record,
            transport_code_digest,
        };
        use evo_core::evaluation::config_precedence_generator::{
            build_descriptive_catalog, generate_case, parse_case_selector,
        };
        use evo_core::routing::{ServicePrice, price_set_version};
        use evo_storage::budget::RootBudgetAuthorization;
        use evo_storage::routing::parse_routing_bind_request;
        use std::collections::BTreeMap;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("serve-res.sqlite3"))
            .await
            .unwrap();
        let admin = Context::new("n", "admin", Role::Admin).unwrap();
        let svc_id = "svc-reflection";
        let ServiceRegisterRequest::Register(description) =
            parse_service_register_request(&serde_json::json!({
                "request_key": "reg-svc-reflection",
                "service_id": svc_id,
                "protocol": "chat_completions_nonstream_v1",
                "endpoint": "http://127.0.0.1:1/v1/chat/completions",
                "model": "fixture-reflection",
                "credential_kind": "local_loopback",
                "credential_environment_key": null,
                "credential_principal": "fixture-account",
                "max_output_tokens": 64,
                "timeout_ms": 5_000,
                "price": {
                    "currency": "USD",
                    "input_micros_per_mtok": 1_500_000,
                    "output_micros_per_mtok": 2_000_000
                },
                "sampling_support": ["temperature_zero_v1"],
                "declared_default_effort": null,
            }))
            .unwrap()
        else {
            panic!("registration expected");
        };
        let build = transport_code_digest();
        let record = registration_record("n", &description, &build).unwrap();
        let mut prices = BTreeMap::new();
        prices.insert(
            svc_id.to_owned(),
            ServicePrice {
                input_micros_per_mtok: 1_500_000,
                output_micros_per_mtok: 2_000_000,
            },
        );
        let stages: BTreeMap<&str, serde_json::Value> = [
            "history_collection",
            "reflection",
            "merge",
            "ranking",
            "development_execution",
            "development_scoring",
            "practice",
            "consolidation",
            "guidance",
            "curriculum",
            "candidate_generation",
        ]
        .into_iter()
        .map(|stage| {
            let route = if stage == "reflection" {
                serde_json::json!({ "mode": "service", "service_id": svc_id })
            } else {
                serde_json::json!({ "mode": "none" })
            };
            (stage, route)
        })
        .collect();
        let policy_json = serde_json::json!({
            "schema": "rsia.model_routing_policy.v1",
            "namespace": "n",
            "sampling_profile": "temperature_zero_v1",
            "stages": stages,
        });
        let policy = evo_core::routing::RoutingPolicy::parse(&policy_json, "n").unwrap();
        let bind_req = parse_routing_bind_request(&serde_json::json!({
            "request_key": "bind-serve-res-0",
            "expected_current_binding_seq": 0,
            "policy": serde_json::to_value(&policy).unwrap(),
        }))
        .unwrap();
        let pricing_version = price_set_version(&policy, &prices).unwrap();

        let mut session = store.session().await.unwrap();
        session
            .insert_service_registration(
                &admin,
                svc_id,
                &record.registration_json,
                &record.registration_digest,
                svc_id,
                &hash(svc_id.as_bytes()),
                1,
            )
            .await
            .unwrap();
        session
            .bind_routing_policy(&admin, &bind_req, &build, 10)
            .await
            .unwrap();
        let binding = session
            .current_routing_binding(&admin)
            .await
            .unwrap()
            .expect("routing binding");
        assert_eq!(
            session
                .count_formal_host_registrations_instance()
                .await
                .unwrap(),
            0
        );
        session.commit().await.unwrap();

        store
            .authorize_root_budget(
                &admin,
                &RootBudgetAuthorization {
                    root_budget_id: "dev-root".into(),
                    billing_scope: "dev-scope".into(),
                    allowed_namespaces: vec!["n".into()],
                    currency: "USD".into(),
                    pricing_version,
                    payment_subject: "dev-fixture".into(),
                    authorization_receipt_digest: hash(b"dev-receipt"),
                    per_call_cap_micros: 100_000,
                    total_limit_micros: 2_000_000,
                    created_at: 1,
                },
            )
            .await
            .unwrap();

        let selector = serde_json::json!({
            "template": "F",
            "layer_count": 2,
            "key_type": "B",
            "placement": "E",
            "seed": 1,
        });
        let (profile, materials) = build_descriptive_catalog().unwrap();
        let case = generate_case(parse_case_selector(&selector).unwrap()).unwrap();
        let cluster_id = profile
            .registered_cluster_id_against(&materials, case.task_id())
            .unwrap();
        for (ctl_id, proposer) in [
            ("dev-ctl", DEV_PROPOSER_ACTOR),
            ("non-dev-ctl", "other-worker"),
        ] {
            let control = ConfigProjectionControlV1::registered(
                ctl_id,
                "n",
                "dev-scope",
                "dev-root",
                DEV_EXECUTOR_ACTOR,
                DEV_GRADER_ACTOR,
                proposer,
                format!("manifest-{ctl_id}"),
                vec![
                    ConfigProjectionTaskV1::registered(cluster_id.clone(), selector.clone())
                        .unwrap(),
                ],
                hash(b"env"),
                hash(b"rules"),
                hash(b"tools"),
                vec![],
                1,
            )
            .unwrap();
            register_config_projection_control(&admin, &store, control)
                .await
                .unwrap();
        }

        // 1. Zero formal hosts + dev_bootstrap_enabled = false -> Blocked/optimization_backend_unconfigured.
        let blocked_zero = resolve_serve_optimization_runtime(
            &admin,
            &store,
            &binding.policy_digest,
            "dev-ctl",
            ServeOptimizationConfig {
                dev_bootstrap_enabled: false,
                lease_seconds: 180,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            blocked_zero,
            ServeRuntimeResolution::Blocked("optimization_backend_unconfigured")
        ));

        // 2. Zero formal hosts + dev_bootstrap_enabled = true + built-in dev actors -> Ready.
        let ready_dev = resolve_serve_optimization_runtime(
            &admin,
            &store,
            &binding.policy_digest,
            "dev-ctl",
            ServeOptimizationConfig {
                dev_bootstrap_enabled: true,
                lease_seconds: 180,
            },
        )
        .await
        .unwrap();
        assert!(matches!(ready_dev, ServeRuntimeResolution::Ready(_)));

        // 3. Zero formal hosts + dev_bootstrap_enabled = true + non-dev proposer -> Blocked.
        let blocked_non_dev = resolve_serve_optimization_runtime(
            &admin,
            &store,
            &binding.policy_digest,
            "non-dev-ctl",
            ServeOptimizationConfig {
                dev_bootstrap_enabled: true,
                lease_seconds: 180,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            blocked_non_dev,
            ServeRuntimeResolution::Blocked("optimization_backend_unconfigured")
        ));

        // 4. Absent development_control_id -> select_evaluator NotFound maps to
        //    Blocked/optimization_backend_unconfigured (defense-in-depth unit proof).
        let blocked_absent = resolve_serve_optimization_runtime(
            &admin,
            &store,
            &binding.policy_digest,
            "absent-control-id",
            ServeOptimizationConfig {
                dev_bootstrap_enabled: false,
                lease_seconds: 180,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            blocked_absent,
            ServeRuntimeResolution::Blocked("optimization_backend_unconfigured")
        ));

        store.close().await;
    }

    #[tokio::test]
    async fn verify_serve_actor_policy_enforces_formal_executor_and_grader_names() {
        use crate::formal_authority::{
            HOST_SCHEMA_V2, PRINCIPALS_SCHEMA, RegisteredFormalHostV2, RegisteredPrincipal,
            RegisteredPrincipalSet, content_digest,
        };
        use evo_core::{fingerprint, hash};

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rsia.sqlite3")).await.unwrap();
        let ns = "n";
        let admin = Context::new(ns, "admin", Role::Admin).unwrap();
        let worker_actor = "registered-formal-worker";
        let mut host_json = serde_json::json!({
            "id": "",
            "schema_version": HOST_SCHEMA_V2,
            "namespace": ns,
            "host_id": "formal-fixture-host",
            "host_version": "1.0.0",
            "code_digest": "a".repeat(64),
            "grader_code_digest": "b".repeat(64),
            "host_uid": 20001,
            "grader_uid": 20002,
            "administrator_uid": 20003,
            "host_workspace": "/tmp/formal-host-ws",
            "grader_workspace": "/tmp/formal-grader-ws",
            "grader_credential_environment_key": "RSIA_FIXTURE_GRADER_KEY",
            "host_principal": hash(b"host-principal-id"),
            "grader_principal": hash(b"grader-principal-id"),
            "administrator_principal": hash(b"admin-principal-id"),
            "worker_principal": hash(b"worker-principal-id"),
            "credential_binding_digest": "0".repeat(64),
            "isolated_workspace_digest": hash(b"/tmp/formal-host-ws"),
            "grader_workspace_digest": hash(b"/tmp/formal-grader-ws"),
            "snapshot": {
                "schema_version": "rsia.system_snapshot.v3",
                "profile_id": "default",
                "host_id": "formal-fixture-host",
                "host_version": "1.0.0",
                "model_id": "disabled",
                "mandatory_context_digest": "c".repeat(64),
                "tools": [],
                "tool_source": evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
            },
            "capabilities": { "available": [], "granted": [] },
            "host_surface_digest": "d".repeat(64),
            "adapter_digest": "e".repeat(64),
            "authorized_by": admin.actor(),
        });
        let mut host: RegisteredFormalHostV2 = serde_json::from_value(host_json.take()).unwrap();
        let mut set = RegisteredPrincipalSet {
            id: String::new(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: ns.into(),
            host_registration_id: String::new(),
            version: 1,
            host: RegisteredPrincipal {
                uid: host.host_uid,
                actor: "host-principal-actor".into(),
                principal: host.host_principal.clone(),
                credential_digest: hash(b"host-fixture-secret-32-bytes-min!!"),
            },
            grader: RegisteredPrincipal {
                uid: host.grader_uid,
                actor: "formal-grader-actor".into(),
                principal: host.grader_principal.clone(),
                credential_digest: hash(b"grader-fixture-secret-32-bytes-m!!"),
            },
            administrator: RegisteredPrincipal {
                uid: host.administrator_uid,
                actor: admin.actor().into(),
                principal: host.administrator_principal.clone(),
                credential_digest: hash(b"admin-fixture-secret-32-bytes-mi!!"),
            },
            worker: RegisteredPrincipal {
                uid: 20004,
                actor: worker_actor.into(),
                principal: host.worker_principal.clone(),
                credential_digest: hash(b"worker-fixture-secret-32-bytes-m!!"),
            },
        };
        host.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
        host.id = host.recompute_id().unwrap();
        set.host_registration_id = host.id.clone();
        set.id = format!("formal-principals-{}", host.id);
        set.validate_complete_host(&host).unwrap();
        let obs = serde_json::json!({
            "id": set.id,
            "schema_version": "rsia.formal_principal_set_observation.v1",
            "namespace": ns,
            "host_digest": fingerprint(&host).unwrap(),
            "principals": set,
            "grader_pid": 42,
            "grader_uid": host.grader_uid,
            "grader_executable_digest": host.grader_code_digest,
            "grader_workspace": host.grader_workspace,
        });
        let mut s = store.session().await.unwrap();
        s.put(&admin, "artifact", &host.id, admin.actor(), &host)
            .await
            .unwrap();
        let host_op = format!(
            "formal.admin.content.v1.{}",
            fingerprint(&(ns, "artifact", host.id.as_str())).unwrap()
        );
        let host_ent = fingerprint(&(
            ns,
            "artifact",
            host.id.as_str(),
            content_digest(&host).unwrap(),
        ))
        .unwrap();
        s.audit(&admin, &host_op, &host_ent).await.unwrap();
        s.put(&admin, "artifact", &set.id, admin.actor(), &obs)
            .await
            .unwrap();
        let obs_fp = fingerprint(&(ns, "artifact", set.id.as_str())).unwrap();
        let obs_op = format!("formal.admin.content.v1.{obs_fp}");
        let obs_ent = fingerprint(&(
            ns,
            "artifact",
            set.id.as_str(),
            content_digest(&obs).unwrap(),
        ))
        .unwrap();
        s.audit(&admin, &obs_op, &obs_ent).await.unwrap();
        let grader = Context::new(ns, "formal-grader-actor", Role::Evaluator).unwrap();
        s.audit(
            &grader,
            &format!("formal.evaluator.content.v1.{obs_fp}"),
            &obs_ent,
        )
        .await
        .unwrap();
        let ok_policy = ServeActorPolicy {
            dev_bootstrap_enabled: false,
            proposer_actor: worker_actor.into(),
            executor_actor: FORMAL_EXECUTOR_ACTOR.into(),
            grader_actor: FORMAL_GRADER_ACTOR.into(),
        };
        assert!(
            verify_serve_actor_policy_in_session(&mut s, &admin, &ok_policy)
                .await
                .unwrap()
        );
        for bad_policy in [
            ServeActorPolicy {
                executor_actor: DEV_EXECUTOR_ACTOR.into(),
                ..ok_policy.clone()
            },
            ServeActorPolicy {
                grader_actor: DEV_GRADER_ACTOR.into(),
                ..ok_policy.clone()
            },
            ServeActorPolicy {
                executor_actor: FORMAL_GRADER_ACTOR.into(),
                grader_actor: FORMAL_GRADER_ACTOR.into(),
                ..ok_policy.clone()
            },
            ServeActorPolicy {
                executor_actor: FORMAL_EXECUTOR_ACTOR.into(),
                grader_actor: FORMAL_EXECUTOR_ACTOR.into(),
                ..ok_policy
            },
        ] {
            assert!(
                !verify_serve_actor_policy_in_session(&mut s, &admin, &bad_policy)
                    .await
                    .unwrap(),
                "formal executor/grader name mismatch must be rejected: {bad_policy:?}"
            );
        }
        s.commit().await.unwrap();
        store.close().await;
    }
}

const UNCONFIGURED_NAMESPACE_SCAN_LIMIT: usize = 10_000;

async fn collect_unconfigured_namespace_job_report(
    store: &Store,
    recovery_namespaces: &BTreeSet<String>,
) -> Option<Value> {
    let mut by_namespace: BTreeMap<String, BTreeMap<&'static str, usize>> = BTreeMap::new();
    let mut total_non_terminal = 0_usize;
    let mut truncated = false;
    let mut read_errors = 0_usize;
    let mut decode_errors = 0_usize;

    match store.session().await {
        Err(_) => {
            read_errors += 1;
        }
        Ok(mut session) => {
            match session.object_namespaces_by_kind("job").await {
                Err(_) => {
                    read_errors += 1;
                }
                Ok(namespaces) => {
                    for namespace in namespaces {
                        if recovery_namespaces.contains(&namespace) {
                            continue;
                        }
                        let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
                        match session
                            .scan_unconfigured_job_rows_by_namespace(
                                &namespace,
                                UNCONFIGURED_NAMESPACE_SCAN_LIMIT,
                                |_priority, row| {
                                    match evo_storage::decode_management_job_for_recovery(
                                        &row.id, &row.body,
                                    ) {
                                        Err(_) => {
                                            decode_errors += 1;
                                        }
                                        Ok(None) => {}
                                        Ok(Some(record)) => {
                                            let identity = record.identity();
                                            if reconstruct_persisted_job_context(
                                                &namespace, &row, &identity, &row.id,
                                            )
                                            .is_err()
                                            {
                                                decode_errors += 1;
                                                return Ok(());
                                            }
                                            let state = identity.state;
                                            if is_terminal(state) {
                                                return Ok(());
                                            }
                                            let state_label = match state {
                                                ManagementJobState::Queued => "queued",
                                                ManagementJobState::Running => "running",
                                                ManagementJobState::Draining => "draining",
                                                _ => return Ok(()),
                                            };
                                            *counts.entry(state_label).or_insert(0) += 1;
                                            total_non_terminal += 1;
                                        }
                                    }
                                    Ok(())
                                },
                            )
                            .await
                        {
                            Ok(ns_truncated) => {
                                if ns_truncated {
                                    truncated = true;
                                }
                            }
                            Err(_) => {
                                read_errors += 1;
                            }
                        }
                        if !counts.is_empty() {
                            by_namespace.insert(namespace, counts);
                        }
                    }
                }
            }
            let _ = session.commit().await;
        }
    }

    if total_non_terminal > 0 || truncated || read_errors > 0 || decode_errors > 0 {
        Some(serde_json::json!({
            "event": "management_recovery_unconfigured_namespace_jobs",
            "total_non_terminal": total_non_terminal,
            "namespaces": by_namespace,
            "truncated": truncated,
            "read_errors": read_errors,
            "decode_errors": decode_errors,
        }))
    } else {
        None
    }
}

#[cfg(test)]
#[path = "dispatch_late_cancel_tests.rs"]
mod late_cancel_tests;

#[cfg(test)]
#[path = "dispatch_claim_fixture.rs"]
pub(crate) mod claim_fixture;

// The original public_evaluation_status and worker durable result stay unchanged.
fn public_evaluation_status_read(
    status: &StreamingEvaluationStatus,
    report_read: crate::streaming_evaluator::FormalReportReadMetadata,
) -> Result<ManagementResult> {
    let lifecycle = serde_json::to_value(status.ticket.lifecycle)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());
    Ok(ManagementResult::EvaluationStatusReadV2 {
        ticket_id: status.ticket.id.clone(),
        lifecycle,
        planned_targets: status.ticket.targets.len(),
        has_formal_terminal: status.formal.is_some(),
        report_read: serde_json::to_value(report_read).map_err(|_| Error::Internal)?,
    })
}
