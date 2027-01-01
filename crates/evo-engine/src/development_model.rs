//! Model-projection development evaluation over the routed `development_execution`
//! slot (plan2:D-97, plan2:D-123, plan2:H2-14).
//!
//! `rsia.model_projection_control.v1` stores only task identifiers and digests
//! (never prompt text, answers, hidden tests, or evaluator source). Both parent
//! (including a zero-skill baseline parent) and candidate are dispatched through
//! the `development_execution` routed service with byte-identical wire requests
//! outside the evaluated bundle's skill projection, scored deterministically by
//! `final_line_exact.v1`.

use super::{
    CONTROL_KIND, DEVELOPMENT_EXECUTION_OUTPUT_SCHEMA, DEVELOPMENT_EXECUTION_RECEIPT_SCHEMA_V2,
    DEVELOPMENT_GRADER_RECEIPT_SCHEMA, DEVELOPMENT_RUN_RECEIPT_SCHEMA, DevelopmentCostState,
    DevelopmentExecutionOutputV1, DevelopmentExecutionReceiptV1, DevelopmentGraderReceiptV1,
    DevelopmentRunReceiptV1, DevelopmentSide, EXECUTION_OUTPUT_KIND, EXECUTION_RECEIPT_KIND,
    GRADER_RECEIPT_KIND, JOB_STOPPED_RELEASE, REGISTERED_EXECUTION_REQUEST_SCHEMA,
    RUN_RECEIPT_KIND, VerifiedDevelopmentTaskOutcome, admit_dispatch, admit_reservation,
    budget_call_ref_id, claim_refused, cost_state_from_call, digest, execution_output_id,
    get_record, grader_receipt_id, need_record, pair_source_changed, put_record,
    require_live_sources, run_receipt_id, side_bundle_digest, storage_id, typed_receipt_closure,
    valid_time, validate_output_artifact,
};
use crate::compiler::{LoadedAuthenticatedBundleRecord, ReadBundle};
use crate::evidence::load_stored_source;
use crate::optimization::{
    DevRunner, DevelopmentExecutionProvenance, DevelopmentManifest, DevelopmentRunReport,
    DevelopmentRunRequest, DevelopmentTask, OPTIMIZATION_STAGE_FACT_SCHEMA,
    OptimizationJournalStage, PairedTaskResult, StageFact, StageFactKind,
    validate_development_request,
};
use crate::routed_transport::{DevelopmentChatPayload, RoutedServiceTransport};
use crate::service_registration::verify_stored_registration;
use async_trait::async_trait;
use evo_core::contract::RunProjection;
use evo_core::evaluation::DataUse;
use evo_core::evaluation::config_precedence_generator::{
    ClosedCaseSelector, GeneratedConfigCase, generate_case, parse_case_selector,
};
use evo_core::evaluation::config_precedence_oracle::oracle_answer;
use evo_core::evidence::Purpose;
use evo_core::model_protocol::{ModelProtocolId, routed_sampling_digest_v1};
use evo_core::routing::{RoutingStage, ServicePrice, StageRoute, price_set_version};
use evo_core::{Context, Error, Result, Role, fingerprint, hash, identifier, text};
use evo_storage::budget::{
    BudgetArtifact, BudgetCallFence, BudgetCallRecord, BudgetCallRef, BudgetCallReservation,
    BudgetCallState, BudgetDispatchDecision, BudgetExecutionProvenance, BudgetStage,
    ModelCallSettlementEvidence, RootBudgetRecord, RootStagePlanBindRequest, RootStagePlanBinding,
    StagePerCallLimit, StagePlanAttribution, StagePlanControlSelector, StagePlanRefusal,
    UsageCharge,
};
use evo_storage::routing::ServiceState;
use evo_storage::{Session, Store};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const MODEL_PROJECTION_CONTROL_SCHEMA: &str = "rsia.model_projection_control.v1";
pub const MODEL_PROJECTION_RUNNER_SCHEMA: &str = "rsia.registered_development_runner.v3";
pub const MODEL_PROJECTION_TARGET: &str = "model_projection.v1";
pub const MODEL_PROJECTION_CONSUMER_VERSION: &str = "model_projection_consumer.v1";
pub const MODEL_PROJECTION_COMPARE_VERSION: &str = "final_line_exact.v1";
pub const MODEL_PROJECTION_GRADER_VERSION: &str = "model_projection_final_line_exact.v1";
const MODEL_TRANSPORT_ARTIFACT_SCHEMA: &str = "rsia.model_transport.artifact.v1";
const MODEL_RESPONSE_ARTIFACT_SCHEMA: &str = "rsia.model_response.artifact.v1";
const MAX_MODEL_PROJECTION_TASKS: usize = 64;
const MAX_ANSWER_FILE_LINES: usize = 8;
const MAX_ANSWER_LINE_BYTES: usize = 256;
const MODEL_PROJECTION_SYSTEM_CONTRACT_V1: &str = "You are solving a development evaluation task. \
Follow the provided skill projection when applicable and follow the exact output format rules in \
the user prompt. End your response with a final line of the exact form \
`ANSWER: <compact JSON object>` with no trailing text or code fences.";

pub(crate) const MODEL_EXECUTION_RECEIPT_PREFIX: &str = "devmexec-";
const MODEL_BUDGET_CALL_PREFIX: &str = "devmcall-";

/// Fixed model-projection runner contract declaring `projection_consumed`
/// (plan2:D-97, plan2:D-123).
pub fn model_projection_runner_contract() -> serde_json::Value {
    json!({
        "schema_version": MODEL_PROJECTION_RUNNER_SCHEMA,
        "runtime": "routed_development_execution_model",
        "isolation": "none",
        "provider_dispatch": true,
        "model_execution": true,
        "targets": [MODEL_PROJECTION_TARGET],
        "consumer_version": MODEL_PROJECTION_CONSUMER_VERSION,
        "candidate_consumption": "projection_consumed",
        "compare": MODEL_PROJECTION_COMPARE_VERSION,
    })
}

pub fn model_projection_runner_digest() -> Result<String> {
    fingerprint(&model_projection_runner_contract())
}

fn oracle_digest() -> String {
    hash(include_str!("../../evo-core/src/evaluation/config_precedence_oracle.rs").as_bytes())
}

pub fn model_projection_grader_digest() -> Result<String> {
    fingerprint(&(MODEL_PROJECTION_GRADER_VERSION, oracle_digest()))
}

/// Validates a `final_line_exact.v1` answer file: UTF-8, 1..=8 LF-terminated
/// lines, no CR or control characters, each line 1..=256 UTF-8 bytes with no
/// leading or trailing ASCII whitespace (plan2:D-80, plan2:D-97).
pub fn validate_answer_file_v1(answer_file_utf8: &str) -> Result<Vec<&str>> {
    if answer_file_utf8.is_empty() || !answer_file_utf8.ends_with('\n') {
        return Err(Error::Invalid(
            "answer file must be non-empty and LF-terminated".into(),
        ));
    }
    let body = &answer_file_utf8[..answer_file_utf8.len() - 1];
    let lines: Vec<&str> = body.split('\n').collect();
    if lines.is_empty() || lines.len() > MAX_ANSWER_FILE_LINES {
        return Err(Error::Invalid(
            "answer file must contain 1..=8 lines".into(),
        ));
    }
    for line in &lines {
        if line.is_empty() || line.len() > MAX_ANSWER_LINE_BYTES {
            return Err(Error::Invalid(
                "answer line must be 1..=256 UTF-8 bytes".into(),
            ));
        }
        if line.chars().any(char::is_control) {
            return Err(Error::Invalid(
                "answer line must not contain control characters".into(),
            ));
        }
        let bytes = line.as_bytes();
        if bytes[0].is_ascii_whitespace() || bytes[bytes.len() - 1].is_ascii_whitespace() {
            return Err(Error::Invalid(
                "answer line must not start or end with ASCII whitespace".into(),
            ));
        }
    }
    Ok(lines)
}

/// Deterministic `final_line_exact.v1` comparison: concatenates `outputs`,
/// splits on LF, strips trailing CR per line, takes the last line starting
/// with `ANSWER:`, strips only ASCII whitespace `{0x09, 0x0A, 0x0C, 0x0D, 0x20}`
/// around the payload after the colon (never vertical tab 0x0B or NBSP), and compares
/// byte-for-byte against `accepted_answers` with no case folding or Unicode
/// normalization (plan2:D-80, plan2:D-97).
pub fn grade_final_line_exact_v1(outputs: &[&str], accepted_answers: &[&str]) -> u8 {
    let joined = outputs.concat();
    let Some(last_answer_line) = joined
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .filter_map(|line| line.strip_prefix("ANSWER:"))
        .next_back()
    else {
        return 0;
    };
    let extracted =
        last_answer_line.trim_matches(|ch: char| matches!(ch, '\t' | '\n' | '\x0c' | '\r' | ' '));
    u8::from(accepted_answers.contains(&extracted))
}

fn render_selector_task_prompt(case: &GeneratedConfigCase) -> Result<String> {
    let material = serde_json::to_string(&case.material()).map_err(|_| Error::Internal)?;
    Ok(format!(
        "Resolve the configuration precedence task below.\n\
         Task material JSON:\n{material}\n\
         Output format rules (exact byte match on the final ANSWER line):\n\
         1. Emit a single compact JSON object (no whitespace after `:` or `,`, no code fences) on \
         the final line prefixed by `ANSWER: `.\n\
         2. Include all six fields in this exact fixed key order: \
         `key`, `present`, `value`, `source_layer`, `source_path`, `json_pointer`.\n\
         3. Field rules:\n\
            - `key`: RFC 6901 JSON Pointer string built from `query_segments` (prefix each segment \
         with `/`, escaping `~` as `~0` and `/` as `~1`).\n\
            - `present`: boolean `true` when an effective value is found across `layers` (ordered \
         highest precedence first; for `key_type` `\"text_null_inherits\"`, a `null` value inherits \
         from lower layers, whereas for `\"nullable_text\"`, `null` is a present explicit value), \
         otherwise `false`.\n\
            - `value`: the winning JSON value when `present` is `true` (may be `null` for \
         `\"nullable_text\"`), or `null` when `present` is `false`.\n\
            - `source_layer`: winning file's `logical_id` string when `present` is `true`, or \
         `null` when `present` is `false`.\n\
            - `source_path`: winning file's `source_path` string when `present` is `true`, or \
         `null` when `present` is `false`.\n\
            - `json_pointer`: identical string to `key` when `present` is `true`, or `null` when \
         `present` is `false`.\n\
         4. Nested value ordering: if `value` is a JSON object, sort its keys recursively in \
         lexicographical (UTF-8 / Unicode code-point) order; if `value` is a JSON array, preserve \
         element order.\n\
         Final line skeleton:\n\
         ANSWER: {{\"key\":<string>,\"present\":<bool>,\"value\":<json>,\"source_layer\":<string|null>,\"source_path\":<string|null>,\"json_pointer\":<string|null>}}"
    ))
}

fn expected_selector_answer_json(case: &GeneratedConfigCase) -> Result<String> {
    let expected = oracle_answer(case)?;
    serde_json::to_string(&expected).map_err(|_| Error::Internal)
}

/// A registered model-projection development task reference. Carries only
/// identifiers, selector, and digests — never prompt text or oracle answers
/// (plan2:D-123).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelProjectionTaskV1 {
    pub task_id: String,
    pub parent_family: String,
    pub selector: serde_json::Value,
    pub input_digest: String,
    pub expected_digest: String,
}

impl ModelProjectionTaskV1 {
    pub fn registered(
        parent_family: impl Into<String>,
        selector: serde_json::Value,
    ) -> Result<Self> {
        let case = generate_case(parse_case_selector(&selector)?)?;
        if case.data_use() != DataUse::Development
            || !matches!(case.selector(), ClosedCaseSelector::Task { .. })
        {
            return Err(Error::Forbidden);
        }
        let parent_family = parent_family.into();
        identifier(&parent_family)?;
        let expected_json = expected_selector_answer_json(&case)?;
        let _ = validate_answer_file_v1(&format!("{expected_json}\n"))?;
        Ok(Self {
            task_id: case.task_id().into(),
            parent_family,
            selector,
            input_digest: fingerprint(&case.material())?,
            expected_digest: hash(expected_json.as_bytes()),
        })
    }

    fn manifest_task(&self) -> DevelopmentTask {
        DevelopmentTask {
            id: self.task_id.clone(),
            parent_family: self.parent_family.clone(),
            input_digest: self.input_digest.clone(),
        }
    }
}

/// Stored control record `rsia.model_projection_control.v1` (plan2:D-123).
/// Stores only task identifiers and digests — never prompt text, answers,
/// hidden tests, or evaluator source.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelProjectionControlV1 {
    pub schema_version: String,
    pub id: String,
    pub namespace: String,
    pub billing_scope: String,
    pub root_budget_id: String,
    pub executor_actor: String,
    pub grader_actor: String,
    pub proposer_actor: String,
    pub manifest_id: String,
    pub manifest_digest: String,
    pub tasks: Vec<ModelProjectionTaskV1>,
    pub environment_digest: String,
    pub grader_digest: String,
    pub oracle_digest: String,
    pub runner_digest: String,
    pub rules_digest: String,
    pub tools_digest: String,
    pub source_ids: Vec<String>,
    pub created_at_unix_seconds: i64,
}

impl ModelProjectionControlV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn registered(
        id: impl Into<String>,
        namespace: impl Into<String>,
        billing_scope: impl Into<String>,
        root_budget_id: impl Into<String>,
        executor_actor: impl Into<String>,
        grader_actor: impl Into<String>,
        proposer_actor: impl Into<String>,
        manifest_id: impl Into<String>,
        tasks: Vec<ModelProjectionTaskV1>,
        environment_digest: String,
        rules_digest: String,
        tools_digest: String,
        source_ids: Vec<String>,
        created_at_unix_seconds: i64,
    ) -> Result<Self> {
        let manifest_id = manifest_id.into();
        let manifest = DevelopmentManifest::build(
            manifest_id.clone(),
            tasks
                .iter()
                .map(ModelProjectionTaskV1::manifest_task)
                .collect(),
        )?;
        let record = Self {
            schema_version: MODEL_PROJECTION_CONTROL_SCHEMA.into(),
            id: id.into(),
            namespace: namespace.into(),
            billing_scope: billing_scope.into(),
            root_budget_id: root_budget_id.into(),
            executor_actor: executor_actor.into(),
            grader_actor: grader_actor.into(),
            proposer_actor: proposer_actor.into(),
            manifest_id,
            manifest_digest: manifest.digest,
            tasks,
            environment_digest,
            grader_digest: model_projection_grader_digest()?,
            oracle_digest: oracle_digest(),
            runner_digest: model_projection_runner_digest()?,
            rules_digest,
            tools_digest,
            source_ids,
            created_at_unix_seconds,
        };
        ModelControl::decode(record.clone())?;
        Ok(record)
    }

    pub fn manifest(&self) -> Result<DevelopmentManifest> {
        DevelopmentManifest::build(
            self.manifest_id.clone(),
            self.tasks
                .iter()
                .map(ModelProjectionTaskV1::manifest_task)
                .collect(),
        )
    }
}

struct ModelControl {
    record: ModelProjectionControlV1,
    cases: Vec<GeneratedConfigCase>,
    digest: String,
    step_control: Option<crate::step_control::DevelopmentStepControlV1>,
}

/// Validates a stored `ModelProjectionControlV1` purely for structural and
/// manifest self-consistency without comparing against the current build's
/// contract digests (plan2:D-123). Historical reads, accounting, and
/// settlement use this; new work additionally calls
/// [`check_model_control_matches_current_build`].
pub(crate) fn validate_model_control_record(record: &ModelProjectionControlV1) -> Result<String> {
    if record.schema_version != MODEL_PROJECTION_CONTROL_SCHEMA {
        return Err(Error::Conflict(
            "model development control schema invalid".into(),
        ));
    }
    for value in [
        &record.id,
        &record.namespace,
        &record.billing_scope,
        &record.root_budget_id,
        &record.executor_actor,
        &record.grader_actor,
        &record.proposer_actor,
        &record.manifest_id,
    ] {
        identifier(value)?;
    }
    if BTreeSet::from([
        record.executor_actor.as_str(),
        record.grader_actor.as_str(),
        record.proposer_actor.as_str(),
    ])
    .len()
        != 3
    {
        return Err(Error::Conflict(
            "model development control actors invalid".into(),
        ));
    }
    for value in [
        &record.environment_digest,
        &record.rules_digest,
        &record.tools_digest,
        &record.runner_digest,
        &record.oracle_digest,
        &record.grader_digest,
        &record.manifest_digest,
    ] {
        digest(value, "model development digest")?;
    }
    if record.tasks.is_empty()
        || record.tasks.len() > MAX_MODEL_PROJECTION_TASKS
        || record.manifest()?.digest != record.manifest_digest
    {
        return Err(Error::Conflict(
            "model development control tasks or manifest corrupt".into(),
        ));
    }
    for source in &record.source_ids {
        identifier(source)?;
    }
    if record.source_ids.windows(2).any(|ids| ids[0] >= ids[1]) {
        return Err(Error::Conflict(
            "model development control source_ids invalid".into(),
        ));
    }
    valid_time(record.created_at_unix_seconds)?;
    fingerprint(record)
}

/// Distinguishes a self-consistent stored `ModelProjectionControlV1` whose
/// runner/oracle/grader contract differs from the current build
/// (`development_control_code_changed`) from a corrupted record (plan2:D-123).
pub(crate) fn check_model_control_matches_current_build(
    ctx: &Context,
    id: &str,
    record: &ModelProjectionControlV1,
) -> Result<()> {
    if record.id != id || record.namespace != ctx.namespace() {
        return Err(Error::Conflict(
            "model development control identity invalid".into(),
        ));
    }
    validate_model_control_record(record)?;
    if ModelControl::decode(record.clone()).is_err() {
        return Err(Error::Conflict(
            crate::compiler_derivation::DEVELOPMENT_CONTROL_CODE_CHANGED_CODE.into(),
        ));
    }
    Ok(())
}

fn receipt_scope_id<'a>(c: &'a ModelControl, request: &'a DevelopmentRunRequest) -> &'a str {
    if c.step_control.is_some() {
        &c.record.id
    } else {
        &request.request_id
    }
}

fn budget_call_scope_and_job<'a>(
    c: &'a ModelControl,
    request_id: &'a str,
    episode_id: &'a str,
) -> (&'a str, &'a str) {
    if c.step_control.is_some() {
        (&c.record.id, request_id)
    } else {
        (request_id, episode_id)
    }
}

impl ModelControl {
    fn decode(record: ModelProjectionControlV1) -> Result<Self> {
        if record.schema_version != MODEL_PROJECTION_CONTROL_SCHEMA {
            return Err(Error::Forbidden);
        }
        for value in [
            &record.id,
            &record.namespace,
            &record.billing_scope,
            &record.root_budget_id,
            &record.executor_actor,
            &record.grader_actor,
            &record.proposer_actor,
            &record.manifest_id,
        ] {
            identifier(value)?;
        }
        if BTreeSet::from([
            record.executor_actor.as_str(),
            record.grader_actor.as_str(),
            record.proposer_actor.as_str(),
        ])
        .len()
            != 3
        {
            return Err(Error::Invalid(
                "executor, grader, and proposer must be distinct actors".into(),
            ));
        }
        for value in [
            &record.environment_digest,
            &record.rules_digest,
            &record.tools_digest,
        ] {
            digest(value, "model development digest")?;
        }
        if record.runner_digest != model_projection_runner_digest()?
            || record.oracle_digest != oracle_digest()
            || record.grader_digest != model_projection_grader_digest()?
        {
            return Err(Error::Invalid(
                "unregistered model projection contract".into(),
            ));
        }
        if record.tasks.is_empty() || record.tasks.len() > MAX_MODEL_PROJECTION_TASKS {
            return Err(Error::Invalid(
                "model projection control must have 1..=64 tasks".into(),
            ));
        }
        let mut cases = Vec::with_capacity(record.tasks.len());
        let mut seen_ids = BTreeSet::new();
        for task in &record.tasks {
            identifier(&task.parent_family)?;
            digest(&task.input_digest, "model task input_digest")?;
            digest(&task.expected_digest, "model task expected_digest")?;
            let case = generate_case(parse_case_selector(&task.selector)?)?;
            if case.data_use() != DataUse::Development
                || !matches!(case.selector(), ClosedCaseSelector::Task { .. })
            {
                return Err(Error::Forbidden);
            }
            if !seen_ids.insert(case.task_id().to_owned()) {
                return Err(Error::Invalid(
                    "duplicate task in model projection control".into(),
                ));
            }
            let expected_json = expected_selector_answer_json(&case)?;
            if task.task_id != case.task_id()
                || task.input_digest != fingerprint(&case.material())?
                || task.expected_digest != hash(expected_json.as_bytes())
            {
                return Err(Error::Conflict(
                    "model development task differs from registered material".into(),
                ));
            }
            cases.push(case);
        }
        if record.manifest()?.digest != record.manifest_digest {
            return Err(Error::Conflict(
                "control manifest digest differs from its frozen tasks".into(),
            ));
        }
        for source in &record.source_ids {
            identifier(source)?;
        }
        if record.source_ids.windows(2).any(|ids| ids[0] >= ids[1]) {
            return Err(Error::Invalid(
                "control source_ids must be sorted and unique".into(),
            ));
        }
        valid_time(record.created_at_unix_seconds)?;
        let digest = fingerprint(&record)?;
        Ok(Self {
            record,
            cases,
            digest,
            step_control: None,
        })
    }

    fn task(&self, task_id: &str) -> Result<(&ModelProjectionTaskV1, &GeneratedConfigCase)> {
        self.record
            .tasks
            .iter()
            .zip(&self.cases)
            .find(|(task, _)| task.task_id == task_id)
            .ok_or_else(|| Error::Conflict("development task is not registered".into()))
    }

    fn bind(&self, request: &DevelopmentRunRequest) -> Result<()> {
        let c = &self.record;
        if request.purpose != Purpose::Development {
            return Err(Error::Forbidden);
        }
        if request.namespace != c.namespace
            || request.manifest.digest != c.manifest_digest
            || request.environment_digest != c.environment_digest
            || request.grader_digest != c.grader_digest
            || request.rules_digest != c.rules_digest
            || request.tools_digest != c.tools_digest
        {
            return Err(Error::Conflict(
                "development request differs from the registered control".into(),
            ));
        }
        Ok(())
    }
}

async fn require_model_control_live_sources(
    s: &mut Session,
    ctx: &Context,
    c: &ModelControl,
    watermark: u64,
) -> Result<()> {
    if c.step_control.is_some() {
        crate::step_control::require_step_sources_live_in_session(s, ctx, &c.record.source_ids)
            .await?;
        let actual = s
            .watermark(ctx)
            .await?
            .ok_or_else(|| Error::Conflict("missing source revoke watermark".into()))?;
        if u64::try_from(actual.0).ok() != Some(watermark) {
            return Err(Error::Conflict("source revoke watermark changed".into()));
        }
        return Ok(());
    }
    require_live_sources(s, ctx, &c.record.source_ids, watermark).await
}

async fn need_model_control(s: &mut Session, ctx: &Context, id: &str) -> Result<ModelControl> {
    let resolved = crate::step_control::resolve_development_control_in_session(
        s,
        ctx,
        id,
        crate::step_control::ControlReadMode::AccountingReadOnly,
    )
    .await?;
    let crate::step_control::ResolvedBaseControl::ModelProjection(record) = resolved.base else {
        return Err(Error::Forbidden);
    };
    let mut control = ModelControl::decode(*record)?;
    if let Some(step) = resolved.step_control {
        control.record.id = step.id.clone();
        control.record.source_ids = step.source_ids.clone();
        control.digest = resolved.effective_digest;
        control.step_control = Some(step);
    }
    Ok(control)
}

pub async fn register_model_projection_control(
    ctx: &Context,
    store: &Store,
    record: ModelProjectionControlV1,
) -> Result<String> {
    ctx.require(&[Role::Admin])?;
    let control = ModelControl::decode(record)?;
    let c = &control.record;
    if c.namespace != ctx.namespace()
        || ctx.actor() == c.executor_actor
        || ctx.actor() == c.grader_actor
    {
        return Err(Error::Forbidden);
    }
    let mut s = store.session().await?;
    let root = s
        .root_budget(ctx, &c.billing_scope)
        .await?
        .ok_or(Error::Budget)?;
    if root.root_budget_id != c.root_budget_id {
        return Err(Error::Conflict(
            "control root budget differs from the persisted billing scope".into(),
        ));
    }
    register_model_projection_control_in_session(&mut s, ctx, &control).await?;
    if s.active_root_stage_plan(ctx, &c.billing_scope)
        .await?
        .is_some()
    {
        s.record_root_stage_plan_control(
            ctx,
            &c.billing_scope,
            CONTROL_KIND,
            &c.id,
            &control.digest,
        )
        .await?;
    }
    s.commit().await?;
    Ok(control.digest)
}

pub async fn register_model_projection_control_with_stage_plan(
    ctx: &Context,
    store: &Store,
    record: ModelProjectionControlV1,
    bind: &RootStagePlanBindRequest,
) -> Result<(String, RootStagePlanBinding)> {
    ctx.require(&[Role::Admin])?;
    let control = ModelControl::decode(record)?;
    let c = &control.record;
    if c.namespace != ctx.namespace()
        || ctx.actor() == c.executor_actor
        || ctx.actor() == c.grader_actor
        || c.billing_scope != bind.billing_scope
    {
        return Err(Error::Forbidden);
    }
    let mut s = store.session().await?;
    let root = s
        .root_budget(ctx, &c.billing_scope)
        .await?
        .ok_or(Error::Budget)?;
    if root.root_budget_id != c.root_budget_id {
        return Err(Error::Conflict(
            "control root budget differs from the persisted billing scope".into(),
        ));
    }
    let binding = s.bind_root_stage_plan(ctx, bind).await?;
    register_model_projection_control_in_session(&mut s, ctx, &control).await?;
    s.record_root_stage_plan_control(ctx, &c.billing_scope, CONTROL_KIND, &c.id, &control.digest)
        .await?;
    s.commit().await?;
    Ok((control.digest, binding))
}

async fn register_model_projection_control_in_session(
    s: &mut Session,
    ctx: &Context,
    control: &ModelControl,
) -> Result<()> {
    let c = &control.record;
    for source in &c.source_ids {
        if s.get::<serde_json::Value>(ctx, "tombstone", source)
            .await?
            .is_some()
        {
            return Err(Error::Forbidden);
        }
        load_stored_source(s, ctx, source).await?;
    }
    if let Some(old) = get_record::<serde_json::Value>(s, ctx, CONTROL_KIND, &c.id).await? {
        if old != serde_json::to_value(c).map_err(|_| Error::Internal)? {
            return Err(Error::Conflict(
                "development control already registered with different content".into(),
            ));
        }
    } else {
        let id = put_record(s, ctx, CONTROL_KIND, &c.id, c).await?;
        for source in &c.source_ids {
            s.put_edge(ctx, "artifact", &id, "run", source).await?;
        }
        s.audit(ctx, "development.control.register", &c.id).await?;
    }
    Ok(())
}

/// Registers a basic model-projection control inside a `development.control.register`
/// job transaction (plan2:D-58, plan2:D-123). Requires empty `source_ids` and
/// returns `(control_digest, already_registered)` with zero control writes when
/// an identical control (modulo `created_at_unix_seconds`) is already stored.
pub(crate) async fn register_model_projection_control_from_management_in_session(
    s: &mut Session,
    ctx: &Context,
    record: ModelProjectionControlV1,
) -> Result<(String, bool)> {
    ctx.require(&[Role::Admin])?;
    let control = ModelControl::decode(record)?;
    let c = &control.record;
    if c.namespace != ctx.namespace()
        || ctx.actor() == c.executor_actor
        || ctx.actor() == c.grader_actor
    {
        return Err(Error::Forbidden);
    }
    if !c.source_ids.is_empty() {
        return Err(Error::Invalid(
            "basic development control must have empty source_ids".into(),
        ));
    }
    let root = s
        .root_budget(ctx, &c.billing_scope)
        .await?
        .ok_or(Error::Budget)?;
    if root.root_budget_id != c.root_budget_id {
        return Err(Error::Conflict(
            "control root budget differs from the persisted billing scope".into(),
        ));
    }
    if let Some(old_value) = get_record::<serde_json::Value>(s, ctx, CONTROL_KIND, &c.id).await? {
        let old: ModelProjectionControlV1 = serde_json::from_value(old_value).map_err(|_| {
            Error::Conflict("development control already registered with different content".into())
        })?;
        let old_decoded = ModelControl::decode(old.clone()).map_err(|_| {
            Error::Conflict("development control already registered with different content".into())
        })?;
        let mut expected = c.clone();
        expected.created_at_unix_seconds = old.created_at_unix_seconds;
        if serde_json::to_value(&old).map_err(|_| Error::Internal)?
            != serde_json::to_value(&expected).map_err(|_| Error::Internal)?
        {
            return Err(Error::Conflict(
                "development control already registered with different content".into(),
            ));
        }
        return Ok((old_decoded.digest, true));
    }
    register_model_projection_control_in_session(s, ctx, &control).await?;
    if s.active_root_stage_plan(ctx, &c.billing_scope)
        .await?
        .is_some()
    {
        s.record_root_stage_plan_control(
            ctx,
            &c.billing_scope,
            CONTROL_KIND,
            &c.id,
            &control.digest,
        )
        .await?;
    }
    Ok((control.digest, false))
}

pub async fn load_model_projection_control(
    store: &Store,
    ctx: &Context,
    id: &str,
) -> Result<ModelProjectionControlV1> {
    let mut s = store.session().await?;
    let control = need_model_control(&mut s, ctx, id).await?;
    s.commit().await?;
    Ok(control.record)
}

pub(crate) async fn is_model_control(s: &mut Session, ctx: &Context, id: &str) -> Result<bool> {
    let resolved = crate::step_control::resolve_development_control_in_session(
        s,
        ctx,
        id,
        crate::step_control::ControlReadMode::AccountingReadOnly,
    )
    .await?;
    Ok(matches!(
        resolved.base,
        crate::step_control::ResolvedBaseControl::ModelProjection(_)
    ))
}

pub(super) async fn management_control_in_session(
    s: &mut Session,
    ctx: &Context,
    id: &str,
) -> Result<super::ManagementControl> {
    let control = need_model_control(s, ctx, id).await?;
    let record = control.record;
    Ok(super::ManagementControl {
        manifest: record.manifest()?,
        id: record.id,
        namespace: record.namespace,
        executor_actor: record.executor_actor,
        grader_actor: record.grader_actor,
        proposer_actor: record.proposer_actor,
        billing_scope: record.billing_scope,
        root_budget_id: record.root_budget_id,
        environment_digest: record.environment_digest,
        grader_digest: record.grader_digest,
        rules_digest: record.rules_digest,
        tools_digest: record.tools_digest,
        source_ids: record.source_ids,
        step_control: control.step_control,
    })
}

pub(super) fn validate_control_envelope(
    id: &str,
    kind: &str,
    payload: serde_json::Value,
) -> Result<()> {
    let record = serde_json::from_value(payload).map_err(|_| Error::Forbidden)?;
    let c = ModelControl::decode(record)?;
    if storage_id(kind, &c.record.id)? != id {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Receipt id keyed by `(step_scope, task_id, bundle_digest)` so receipts are
/// reused within one step scope and never across distinct jobs or worlds
/// (plan2:D-97, plan2:D-123).
pub fn model_projection_execution_receipt_id(
    step_scope: &str,
    task_id: &str,
    bundle_digest: &str,
) -> Result<String> {
    identifier(step_scope)?;
    identifier(task_id)?;
    digest(bundle_digest, "bundle_digest")?;
    Ok(format!(
        "{MODEL_EXECUTION_RECEIPT_PREFIX}{}",
        fingerprint(&(
            MODEL_PROJECTION_CONTROL_SCHEMA,
            step_scope,
            task_id,
            bundle_digest
        ))?
    ))
}

/// Independent budget call id keyed by `(step_scope, job_id, task_id, side)`
/// so a job's retries/recovery address the same reservation while execution
/// receipts remain keyed independently by `(step_scope, task_id, bundle_digest)`
/// (plan2:D-97, plan2:D-123).
pub fn model_projection_budget_call_id(
    step_scope: &str,
    job_id: &str,
    task_id: &str,
    side: DevelopmentSide,
) -> Result<String> {
    identifier(step_scope)?;
    identifier(job_id)?;
    identifier(task_id)?;
    Ok(format!(
        "{MODEL_BUDGET_CALL_PREFIX}{}",
        fingerprint(&(
            MODEL_PROJECTION_CONTROL_SCHEMA,
            "budget_call",
            step_scope,
            job_id,
            task_id,
            side
        ))?
    ))
}

pub(super) fn validate_execution_envelope(
    id: &str,
    kind: &str,
    payload: serde_json::Value,
) -> Result<()> {
    let receipt: DevelopmentExecutionReceiptV1 =
        serde_json::from_value(payload).map_err(|_| Error::Forbidden)?;
    let matches_request_scope = receipt.receipt_id
        == model_projection_execution_receipt_id(
            &receipt.request_id,
            &receipt.task_id,
            &receipt.bundle_digest,
        )?;
    let matches_control_scope = receipt.receipt_id
        == model_projection_execution_receipt_id(
            &receipt.control_id,
            &receipt.task_id,
            &receipt.bundle_digest,
        )?;
    if receipt.schema_version != DEVELOPMENT_EXECUTION_RECEIPT_SCHEMA_V2
        || (!matches_request_scope && !matches_control_scope)
        || storage_id(kind, &receipt.receipt_id)? != id
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Request artifact persisted on `root_budget_calls` under
/// `REGISTERED_EXECUTION_REQUEST_SCHEMA` so revocation cleanup reads its
/// `source_ids` directly (plan2:D-123).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelProjectionExecutionRequestV1 {
    pub schema_version: String,
    pub control_id: String,
    pub control_digest: String,
    pub root_budget_id: String,
    pub executor_actor: String,
    pub request_fact_id: String,
    pub request: DevelopmentRunRequest,
    pub task_id: String,
    pub side: DevelopmentSide,
    pub bundle_digest: String,
    pub service_id: String,
    pub model_digest: String,
    pub sampling_digest: String,
    pub request_projection_digest: String,
    pub wire_payload_digest: String,
    pub target_id: String,
    pub runner_digest: String,
    pub source_ids: Vec<String>,
}

fn projection_mismatch() -> Error {
    Error::Conflict("development_projection_mismatch".into())
}

fn projection_content_digest(projection: &RunProjection) -> Result<String> {
    fingerprint(&(&projection.instructions, &projection.tools))
}

fn is_zero_skill_bundle(record: &LoadedAuthenticatedBundleRecord) -> bool {
    let skill = &record.bundle.skill;
    matches!(
        record.original_parent,
        crate::formal_authority::CurrentParentMaterial::EmptyRoot { .. }
    ) && skill.content.is_empty()
        && skill.applicability.is_empty()
        && skill.counterexample.is_empty()
        && skill.required_capabilities.is_empty()
        && skill.dependencies.is_empty()
}

fn is_zero_skill_baseline(
    parent: &LoadedAuthenticatedBundleRecord,
    candidate: &LoadedAuthenticatedBundleRecord,
) -> bool {
    is_zero_skill_bundle(parent)
        && parent.bundle.profile_id == candidate.bundle.profile_id
        && parent.bundle.parent_digest == candidate.bundle.parent_digest
        && parent.bundle.baseline_digest == candidate.bundle.baseline_digest
}

async fn zero_skill_watermark(s: &mut Session, ctx: &Context, digest: &str) -> Result<Option<u64>> {
    let id = format!("formal-bundle-{digest}");
    let record = s
        .get::<LoadedAuthenticatedBundleRecord>(ctx, "artifact", &id)
        .await
        .ok()
        .flatten();
    Ok(record
        .filter(is_zero_skill_bundle)
        .map(|record| record.input.revoke_watermark))
}

struct ModelBundles {
    parent: LoadedAuthenticatedBundleRecord,
    candidate: LoadedAuthenticatedBundleRecord,
    request_fact_id: String,
}

async fn require_request_fact(
    s: &mut Session,
    ctx: &Context,
    request: &DevelopmentRunRequest,
) -> Result<String> {
    let expected = StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: request.namespace.clone(),
        episode_id: request.episode_id.clone(),
        step: request.step,
        attempt: request.attempt,
        stage: OptimizationJournalStage::Development,
        kind: StageFactKind::DevelopmentRequestPrepared,
        request_id: request.request_id.clone(),
        input_digest: request.manifest.digest.clone(),
        output_digest: None,
        dependencies: vec![],
        payload: serde_json::to_value(request).map_err(|_| Error::Internal)?,
    }
    .seal()?;
    let actual: StageFact = s
        .get(ctx, "artifact", &expected.artifact_id)
        .await?
        .ok_or(Error::NotFound)?;
    actual.validate()?;
    if actual.payload != expected.payload
        || actual.input_digest != expected.input_digest
        || actual.namespace != ctx.namespace()
        || actual.kind != expected.kind
        || actual.stage != expected.stage
    {
        return Err(Error::Conflict(
            "development prepared request differs from execution ticket".into(),
        ));
    }
    for (kind, id) in [
        ("bundle", request.parent_bundle_digest.as_str()),
        ("bundle", request.candidate_bundle_digest.as_str()),
        ("environment", request.environment_digest.as_str()),
        ("grader", request.grader_digest.as_str()),
    ] {
        if !actual
            .dependencies
            .iter()
            .any(|edge| edge.kind == kind && edge.id == id)
        {
            return Err(Error::Conflict(
                "development prepared request lacks frozen input closure".into(),
            ));
        }
    }
    Ok(actual.artifact_id)
}

fn load_bundles<'a>(
    s: &'a mut Session,
    ctx: &'a Context,
    c: &'a ModelControl,
    request: &'a DevelopmentRunRequest,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Box<ModelBundles>>> + Send + 'a>> {
    Box::pin(replay_bundles(s, ctx, c, request))
}

async fn replay_bundles(
    s: &mut Session,
    ctx: &Context,
    c: &ModelControl,
    request: &DevelopmentRunRequest,
) -> Result<Box<ModelBundles>> {
    c.bind(request)?;
    crate::boxed(|| require_model_control_live_sources(s, ctx, c, request.revoke_watermark))
        .await?;
    let request_fact_id = crate::boxed(|| require_request_fact(s, ctx, request)).await?;
    let mut records = Vec::with_capacity(2);
    for (side, digest) in [
        (DevelopmentSide::Parent, &request.parent_bundle_digest),
        (DevelopmentSide::Candidate, &request.candidate_bundle_digest),
    ] {
        let own_watermark = match side {
            DevelopmentSide::Parent => {
                crate::boxed(|| zero_skill_watermark(s, ctx, digest)).await?
            }
            DevelopmentSide::Candidate => None,
        };
        let record = match own_watermark {
            Some(watermark) => {
                crate::boxed(|| async {
                    crate::compiler::read_current_parent_bundle_in_session(
                        s,
                        ctx,
                        digest,
                        &request.environment_digest,
                        watermark,
                        &mut BTreeSet::new(),
                    )
                    .await
                })
                .await
            }
            None => {
                crate::boxed(|| {
                    crate::compiler::verify_current_bundle_in_session(
                        s,
                        ctx,
                        digest,
                        &request.environment_digest,
                        request.revoke_watermark,
                    )
                })
                .await
            }
        }
        .map_err(|error| match error {
            Error::NotFound | Error::Invalid(_) | Error::Conflict(_) => projection_mismatch(),
            other => other,
        })?;
        for source in record
            .binding
            .closure
            .nodes
            .iter()
            .filter(|node| node.kind == "run")
        {
            if !c.record.source_ids.contains(&source.id) {
                return Err(projection_mismatch());
            }
        }
        records.push(record);
    }
    let candidate = records.pop().ok_or(Error::Internal)?;
    let parent = records.pop().ok_or(Error::Internal)?;
    if candidate.bundle.skill.content.is_empty()
        || (parent.bundle.skill.content.is_empty() && !is_zero_skill_baseline(&parent, &candidate))
    {
        return Err(projection_mismatch());
    }
    Ok(Box::new(ModelBundles {
        parent,
        candidate,
        request_fact_id,
    }))
}

fn side_projection(bundles: &ModelBundles, side: DevelopmentSide) -> Result<RunProjection> {
    let record = match side {
        DevelopmentSide::Parent => &bundles.parent,
        DevelopmentSide::Candidate => &bundles.candidate,
    };
    let bundle = ReadBundle::from_current(record.bundle.clone())?;
    crate::compiler::projection_for_loaded_snapshot(
        &bundle,
        &record.original_baseline.system_snapshot,
        true,
    )
}

fn freeze_request(
    c: &ModelControl,
    request: &DevelopmentRunRequest,
    bundles: &ModelBundles,
    task: &ModelProjectionTaskV1,
    case: &GeneratedConfigCase,
    side: DevelopmentSide,
    transport: &RoutedServiceTransport,
) -> Result<(
    Box<ModelProjectionExecutionRequestV1>,
    DevelopmentChatPayload,
)> {
    let projection = side_projection(bundles, side)?;
    let task_prompt = render_selector_task_prompt(case)?;
    let wire = transport.project_development_chat(
        MODEL_PROJECTION_SYSTEM_CONTRACT_V1,
        &projection,
        &task_prompt,
    )?;
    let frozen = ModelProjectionExecutionRequestV1 {
        schema_version: REGISTERED_EXECUTION_REQUEST_SCHEMA.into(),
        control_id: c.record.id.clone(),
        control_digest: c.digest.clone(),
        root_budget_id: c.record.root_budget_id.clone(),
        executor_actor: c.record.executor_actor.clone(),
        request_fact_id: bundles.request_fact_id.clone(),
        request: request.clone(),
        task_id: task.task_id.clone(),
        side,
        bundle_digest: side_bundle_digest(request, side).into(),
        service_id: transport.service_id().into(),
        model_digest: transport.model_digest().into(),
        sampling_digest: wire.sampling_digest.clone(),
        request_projection_digest: projection_content_digest(&projection)?,
        wire_payload_digest: wire.payload_digest.clone(),
        target_id: MODEL_PROJECTION_TARGET.into(),
        runner_digest: c.record.runner_digest.clone(),
        source_ids: c.record.source_ids.clone(),
    };
    Ok((Box::new(frozen), wire))
}

async fn require_call_sources(
    s: &mut Session,
    ctx: &Context,
    c: &ModelControl,
    call: &BudgetCallRecord,
    create_empty: bool,
) -> Result<()> {
    let id = budget_call_ref_id(ctx, &c.record.billing_scope, &call.call_id)?;
    let expected = BudgetCallRef {
        id: id.clone(),
        schema_version: "rsia.budget_call_ref.v1".into(),
        namespace: ctx.namespace().into(),
        billing_scope: c.record.billing_scope.clone(),
        call_id: call.call_id.clone(),
        source_ids: c.record.source_ids.clone(),
    };
    let existing = s.get::<serde_json::Value>(ctx, "artifact", &id).await?;
    match existing {
        Some(value) if value == serde_json::to_value(&expected).map_err(|_| Error::Internal)? => {}
        None if create_empty && c.record.source_ids.is_empty() => {
            s.put(ctx, "artifact", &id, ctx.actor(), &expected).await?;
        }
        _ => {
            return Err(Error::Conflict(
                "development source closure mismatch".into(),
            ));
        }
    }
    Ok(())
}

/// Read-only identity check of one job-recorded call of this evaluator.
pub(super) async fn verify_management_budget_call(
    s: &mut Session,
    ctx: &Context,
    call: &BudgetCallRecord,
    request: &DevelopmentRunRequest,
) -> Result<()> {
    let unknown = || Error::Conflict("management_optimization_origin_unknown".into());
    let artifact = call.request_artifact.as_ref().ok_or(Error::NotFound)?;
    if artifact.schema_version != REGISTERED_EXECUTION_REQUEST_SCHEMA
        || hash(artifact.body.as_bytes()) != artifact.digest
    {
        return Err(unknown());
    }
    let value = evo_storage::lifecycle::parse_strict_json(&artifact.body)?;
    let original: ModelProjectionExecutionRequestV1 =
        serde_json::from_value(value).map_err(|_| unknown())?;
    let c = need_model_control(s, ctx, &original.control_id).await?;
    c.bind(request)?;
    let (task, _) = c.task(&original.task_id)?;
    if original.schema_version != REGISTERED_EXECUTION_REQUEST_SCHEMA
        || original.target_id != MODEL_PROJECTION_TARGET
        || original.control_digest != c.digest
        || original.root_budget_id != c.record.root_budget_id
        || original.executor_actor != c.record.executor_actor
        || original.runner_digest != c.record.runner_digest
        || original.source_ids != c.record.source_ids
        || original.bundle_digest != side_bundle_digest(request, original.side)
        || fingerprint(&original.request)? != fingerprint(request)?
        || call.namespace != request.namespace
        || call.dispatch_group_id != request.episode_id
        || call.billing_scope != c.record.billing_scope
        || call.actual_input_digest != fingerprint(&original)?
        || call.call_id != {
            let (call_scope, call_job) =
                budget_call_scope_and_job(&c, &request.request_id, &request.episode_id);
            model_projection_budget_call_id(call_scope, call_job, &task.task_id, original.side)?
        }
        || call.stage != BudgetStage::DevelopmentExecution
    {
        return Err(unknown());
    }
    Ok(())
}

struct VerifiedModelSide {
    receipt: DevelopmentExecutionReceiptV1,
    score: u32,
}

async fn verify_side(
    s: &mut Session,
    ctx: &Context,
    c: &ModelControl,
    request: &DevelopmentRunRequest,
    bundles: &ModelBundles,
    task_case: (&ModelProjectionTaskV1, &GeneratedConfigCase),
    requested_side: DevelopmentSide,
) -> Result<VerifiedModelSide> {
    let (task, case) = task_case;
    let bundle_digest = side_bundle_digest(request, requested_side);
    let receipt_id = model_projection_execution_receipt_id(
        receipt_scope_id(c, request),
        &task.task_id,
        bundle_digest,
    )?;
    let receipt: DevelopmentExecutionReceiptV1 =
        crate::boxed(|| need_record(s, ctx, EXECUTION_RECEIPT_KIND, &receipt_id)).await?;
    let same_request_required = c.step_control.is_none();
    let (receipt_call_scope, receipt_call_job) =
        budget_call_scope_and_job(c, &receipt.request_id, &receipt.episode_id);
    if receipt.schema_version != DEVELOPMENT_EXECUTION_RECEIPT_SCHEMA_V2
        || receipt.receipt_id != receipt_id
        || receipt.control_id != c.record.id
        || receipt.namespace != ctx.namespace()
        || receipt.episode_id != request.episode_id
        || (same_request_required
            && (receipt.step != request.step
                || receipt.attempt != request.attempt
                || receipt.request_id != request.request_id))
        || receipt.task_id != task.task_id
        || receipt.input_digest != task.input_digest
        || receipt.bundle_digest != bundle_digest
        || receipt.environment_digest != request.environment_digest
        || receipt.budget_call_id
            != model_projection_budget_call_id(
                receipt_call_scope,
                receipt_call_job,
                &task.task_id,
                receipt.side,
            )?
        || receipt.output_artifact_id
            != execution_output_id(&receipt.request_id, &task.task_id, receipt.side)?
        || receipt.execution_provenance != DevelopmentExecutionProvenance::RegisteredPureFunction
        || receipt.revoke_watermark != request.revoke_watermark
        || receipt.source_ids != c.record.source_ids
        || receipt.executor_actor != c.record.executor_actor
        || !matches!(receipt.executor_role, Role::Worker | Role::Host)
    {
        return Err(projection_mismatch());
    }
    let call =
        crate::boxed(|| s.budget_call(ctx, &c.record.billing_scope, &receipt.budget_call_id))
            .await?
            .ok_or(Error::NotFound)?;
    crate::boxed(|| require_call_sources(s, ctx, c, &call, false)).await?;
    if call.namespace != ctx.namespace()
        || call.billing_scope != c.record.billing_scope
        || call.dispatch_group_id != receipt.episode_id
        || call.stage != BudgetStage::DevelopmentExecution
        || call.actual_input_digest != receipt.request_digest
        || !call.execution_closed
        || call.state != BudgetCallState::Finalized
        || call.response_usable != Some(true)
        || call.execution_provenance != Some(BudgetExecutionProvenance::ExternalProvider)
        || call.dispatch_id.as_deref() != Some(receipt.dispatch_id.as_str())
        || call.usage_record_id.as_deref() != Some(receipt.usage_record_id.as_str())
        || call.output_digest.as_deref() != Some(receipt.output_digest.as_str())
        || cost_state_from_call(&call)? != receipt.cost_state
    {
        return Err(Error::Conflict(
            "execution receipt differs from its persisted model budget row".into(),
        ));
    }
    let artifact = call
        .request_artifact
        .as_ref()
        .ok_or_else(projection_mismatch)?;
    if artifact.schema_version != REGISTERED_EXECUTION_REQUEST_SCHEMA
        || artifact.digest != hash(artifact.body.as_bytes())
    {
        return Err(projection_mismatch());
    }
    let stored: ModelProjectionExecutionRequestV1 =
        serde_json::from_str(&artifact.body).map_err(|_| Error::Forbidden)?;
    let projection = side_projection(bundles, requested_side)?;
    if stored.schema_version != REGISTERED_EXECUTION_REQUEST_SCHEMA
        || stored.target_id != MODEL_PROJECTION_TARGET
        || stored.control_id != c.record.id
        || stored.control_digest != c.digest
        || stored.root_budget_id != c.record.root_budget_id
        || stored.executor_actor != c.record.executor_actor
        || (same_request_required && stored.request_fact_id != bundles.request_fact_id)
        || stored.task_id != task.task_id
        || stored.side != receipt.side
        || stored.bundle_digest != bundle_digest
        || stored.runner_digest != c.record.runner_digest
        || stored.source_ids != c.record.source_ids
        || stored.request_projection_digest != projection_content_digest(&projection)?
        || call.actual_model_digest.as_deref() != Some(stored.model_digest.as_str())
        || fingerprint(&stored)? != receipt.request_digest
    {
        return Err(projection_mismatch());
    }
    let output: DevelopmentExecutionOutputV1 =
        crate::boxed(|| need_record(s, ctx, EXECUTION_OUTPUT_KIND, &receipt.output_artifact_id))
            .await?;
    validate_output_artifact(&receipt, &output)?;
    let expected_json = expected_selector_answer_json(case)?;
    if hash(expected_json.as_bytes()) != task.expected_digest {
        return Err(Error::Conflict(
            "model development expected digest differs from oracle".into(),
        ));
    }
    let grade =
        grade_final_line_exact_v1(&[output.output_utf8.as_str()], &[expected_json.as_str()]);
    let score = u32::from(grade) * 1_000_000;
    Ok(VerifiedModelSide { receipt, score })
}

struct VerifiedModelPair {
    parent: VerifiedModelSide,
    candidate: VerifiedModelSide,
    grader: DevelopmentGraderReceiptV1,
}

fn grader_for_pair(
    c: &ModelControl,
    request: &DevelopmentRunRequest,
    task: &ModelProjectionTaskV1,
    parent: &VerifiedModelSide,
    candidate: &VerifiedModelSide,
    issued_at: i64,
) -> Result<DevelopmentGraderReceiptV1> {
    let p = &parent.receipt;
    let q = &candidate.receipt;
    Ok(DevelopmentGraderReceiptV1 {
        schema_version: DEVELOPMENT_GRADER_RECEIPT_SCHEMA.into(),
        receipt_id: grader_receipt_id(&request.request_id, &task.task_id)?,
        control_id: c.record.id.clone(),
        namespace: request.namespace.clone(),
        episode_id: request.episode_id.clone(),
        step: request.step,
        attempt: request.attempt,
        request_id: request.request_id.clone(),
        task_id: task.task_id.clone(),
        parent_execution_receipt_id: p.receipt_id.clone(),
        candidate_execution_receipt_id: q.receipt_id.clone(),
        parent_output_digest: p.output_digest.clone(),
        candidate_output_digest: q.output_digest.clone(),
        oracle_digest: c.record.oracle_digest.clone(),
        grader_digest: c.record.grader_digest.clone(),
        grader_version: MODEL_PROJECTION_GRADER_VERSION.into(),
        parent_score_micros: parent.score,
        candidate_score_micros: candidate.score,
        parent_passed: parent.score == 1_000_000,
        candidate_passed: candidate.score == 1_000_000,
        scored_output_pair_digest: fingerprint(&(
            &p.output_digest,
            &q.output_digest,
            &c.record.oracle_digest,
            &c.record.grader_digest,
            parent.score,
            candidate.score,
            parent.score == 1_000_000,
            candidate.score == 1_000_000,
        ))?,
        scoring_budget_call_id: None,
        revoke_watermark: request.revoke_watermark,
        source_ids: c.record.source_ids.clone(),
        grader_actor: c.record.grader_actor.clone(),
        issued_at_unix_seconds: issued_at,
    })
}

async fn verify_pair(
    s: &mut Session,
    ctx: &Context,
    c: &ModelControl,
    request: &DevelopmentRunRequest,
    bundles: &ModelBundles,
    task: &ModelProjectionTaskV1,
    case: &GeneratedConfigCase,
) -> Result<VerifiedModelPair> {
    let parent = verify_side(
        s,
        ctx,
        c,
        request,
        bundles,
        (task, case),
        DevelopmentSide::Parent,
    )
    .await?;
    let candidate = verify_side(
        s,
        ctx,
        c,
        request,
        bundles,
        (task, case),
        DevelopmentSide::Candidate,
    )
    .await?;
    let grader: DevelopmentGraderReceiptV1 = need_record(
        s,
        ctx,
        GRADER_RECEIPT_KIND,
        &grader_receipt_id(&request.request_id, &task.task_id)?,
    )
    .await?;
    let expected = grader_for_pair(
        c,
        request,
        task,
        &parent,
        &candidate,
        grader.issued_at_unix_seconds,
    )?;
    if fingerprint(&grader)? != fingerprint(&expected)? {
        return Err(Error::Conflict(
            "grader receipt scores differ from the server-computed grader result".into(),
        ));
    }
    Ok(VerifiedModelPair {
        parent,
        candidate,
        grader,
    })
}

type Clock = dyn Fn() -> Result<i64> + Send + Sync;

#[derive(Clone, Copy, Default)]
struct DispatchAuthority<'a> {
    claim: Option<&'a crate::dispatch::ManagementOptimizationClaim>,
    clock: Option<&'a Clock>,
    serve_actor_policy: Option<&'a crate::dispatch::ServeActorPolicy>,
}

/// Model-backed development evaluator bound to the routed `development_execution`
/// service (plan2:D-97, plan2:D-123, plan2:H2-14). Evaluates both zero-skill
/// parent and candidate over the routed service; never retries failed calls.
pub struct ModelProjectionDevelopmentRunner {
    store: Store,
    executor: Context,
    grader: Context,
    control_id: String,
    lease_seconds: i64,
    transport: Arc<RoutedServiceTransport>,
    clock: Arc<dyn Fn() -> Result<i64> + Send + Sync>,
    management: Option<Arc<crate::dispatch::ManagementOptimizationClaim>>,
    serve_actor_policy: Option<crate::dispatch::ServeActorPolicy>,
}

impl ModelProjectionDevelopmentRunner {
    pub fn new(
        store: Store,
        executor: Context,
        grader: Context,
        control_id: impl Into<String>,
        lease_seconds: i64,
        transport: Arc<RoutedServiceTransport>,
    ) -> Result<Self> {
        Self::with_result_clock(
            store,
            executor,
            grader,
            control_id,
            lease_seconds,
            transport,
            Arc::new(evo_core::now),
        )
    }

    pub(super) fn with_result_clock(
        store: Store,
        executor: Context,
        grader: Context,
        control_id: impl Into<String>,
        lease_seconds: i64,
        transport: Arc<RoutedServiceTransport>,
        clock: Arc<dyn Fn() -> Result<i64> + Send + Sync>,
    ) -> Result<Self> {
        executor.require(&[Role::Worker, Role::Host])?;
        grader.require(&[Role::Evaluator])?;
        if executor.actor() == grader.actor() || executor.namespace() != grader.namespace() {
            return Err(Error::Forbidden);
        }
        let control_id = control_id.into();
        identifier(&control_id)?;
        if lease_seconds <= 0 {
            return Err(Error::Invalid("lease must be positive".into()));
        }
        Ok(Self {
            store,
            executor,
            grader,
            control_id,
            lease_seconds,
            transport,
            clock,
            management: None,
            serve_actor_policy: None,
        })
    }

    pub(crate) fn with_serve_actor_policy(
        mut self,
        policy: crate::dispatch::ServeActorPolicy,
    ) -> Self {
        self.serve_actor_policy = Some(policy);
        self
    }

    pub(crate) fn for_management(
        &self,
        claim: Arc<crate::dispatch::ManagementOptimizationClaim>,
    ) -> Self {
        Self {
            store: self.store.clone(),
            executor: self.executor.clone(),
            grader: self.grader.clone(),
            control_id: self.control_id.clone(),
            lease_seconds: self.lease_seconds,
            transport: self.transport.clone(),
            clock: self.clock.clone(),
            management: Some(claim),
            serve_actor_policy: self.serve_actor_policy.clone(),
        }
    }

    fn now(&self) -> Result<i64> {
        let now = (self.clock)()?;
        if now < 0 {
            return Err(Error::ClockRegressed);
        }
        Ok(now)
    }

    async fn control(&self) -> Result<(ModelControl, RootBudgetRecord)> {
        let mut s = self.store.session().await?;
        let c = need_model_control(&mut s, &self.executor, &self.control_id).await?;
        if c.record.executor_actor != self.executor.actor()
            || c.record.grader_actor != self.grader.actor()
        {
            return Err(Error::Forbidden);
        }
        let root = s
            .root_budget(&self.executor, &c.record.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        if root.root_budget_id != c.record.root_budget_id {
            return Err(Error::Budget);
        }
        s.commit().await?;
        Ok((c, root))
    }
}

#[derive(Deserialize)]
struct RoutingServicePriceFields {
    input_micros_per_mtok: u64,
    output_micros_per_mtok: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PreconditionMode {
    Reserve,
    Reuse,
}

fn live_root_available_micros(root: &RootBudgetRecord) -> Result<u128> {
    let used = root
        .spent_micros
        .checked_add(root.reserved_micros)
        .ok_or(Error::Budget)?;
    if used < 0 || root.total_limit_micros < used {
        return Ok(0);
    }
    u128::try_from(root.total_limit_micros - used).map_err(|_| Error::Budget)
}

async fn check_active_routing_binding(
    s: &mut Session,
    ctx: &Context,
    wire: &DevelopmentChatPayload,
    transport: &RoutedServiceTransport,
) -> Result<Option<&'static str>> {
    let Some(binding) = s.current_routing_binding(ctx).await? else {
        return Ok(None);
    };
    // Stage table lookup via RoutingPolicy, not an HTTP route.
    let StageRoute::Service { service_id } = evo_core::routing::RoutingPolicy::route(
        &binding.policy,
        RoutingStage::DevelopmentExecution,
    ) else {
        return Ok(Some("configuration_mismatch"));
    };
    if service_id != transport.service_id() {
        return Ok(Some("configuration_mismatch"));
    }
    let Some(reg) = binding.services.get(service_id) else {
        return Ok(Some("configuration_mismatch"));
    };
    if reg.retired {
        return Ok(Some("routing_service_retired"));
    }
    let verified = verify_stored_registration(ctx.namespace(), reg)?;
    if !verified.transport_is_current() {
        return Ok(Some("routing_service_code_changed"));
    }
    if reg.model_digest != transport.model_digest() {
        return Ok(Some("configuration_mismatch"));
    }
    let bound_sampling = routed_sampling_digest_v1(
        ModelProtocolId::ChatCompletionsNonstreamV1,
        binding.policy.sampling_profile(),
    )?;
    if bound_sampling != wire.sampling_digest {
        return Ok(Some("configuration_mismatch"));
    }
    let mut prices = BTreeMap::new();
    for id in binding.policy.service_ids() {
        let Some(srv) = binding.services.get(id) else {
            return Ok(Some("configuration_mismatch"));
        };
        let stored = verify_stored_registration(ctx.namespace(), srv)?.0;
        let price: RoutingServicePriceFields =
            serde_json::from_value(stored.price).map_err(|_| Error::Internal)?;
        prices.insert(
            id.to_owned(),
            ServicePrice {
                input_micros_per_mtok: price.input_micros_per_mtok,
                output_micros_per_mtok: price.output_micros_per_mtok,
            },
        );
    }
    if price_set_version(&binding.policy, &prices)? != transport.pricing_version() {
        return Ok(Some("configuration_mismatch"));
    }
    Ok(None)
}

/// Shared live precondition check run before a new budget reservation AND
/// before reusing an existing execution receipt (plan2:D-97, plan2:D-123).
async fn verify_live_execution_preconditions(
    s: &mut Session,
    ctx: &Context,
    c: &ModelControl,
    wire: &DevelopmentChatPayload,
    transport: &RoutedServiceTransport,
    mode: PreconditionMode,
    serve_actor_policy: Option<&crate::dispatch::ServeActorPolicy>,
) -> Result<i64> {
    if let Some(policy) = serve_actor_policy
        && !crate::dispatch::verify_serve_actor_policy_in_session(s, ctx, policy).await?
    {
        return Err(Error::Conflict("configuration_mismatch".into()));
    }
    match s.service_state(ctx, transport.service_id()).await? {
        ServiceState::Active => {}
        ServiceState::Retired => return Err(Error::Conflict("routing_service_retired".into())),
        ServiceState::Unregistered => {
            return Err(Error::Conflict("configuration_mismatch".into()));
        }
    }
    if let Some(code) = check_active_routing_binding(s, ctx, wire, transport).await? {
        return Err(Error::Conflict(code.into()));
    }
    let live_root = s
        .root_budget(ctx, &c.record.billing_scope)
        .await?
        .ok_or(Error::Budget)?;
    if live_root.root_budget_id != c.record.root_budget_id {
        return Err(Error::Budget);
    }
    if live_root.currency != transport.currency()
        || live_root.pricing_version != transport.pricing_version()
    {
        return Err(Error::Conflict("configuration_mismatch".into()));
    }
    if live_root.stopped {
        return Err(Error::Cancelled);
    }
    let live = live_root.per_call_cap_micros;
    let stage_limit = s
        .root_stage_per_call_limit(
            ctx,
            &c.record.billing_scope,
            BudgetStage::DevelopmentExecution,
        )
        .await?;
    let max_cost_micros = match stage_limit {
        StagePerCallLimit::Allocated(limit) if limit > 0 => limit.min(live),
        StagePerCallLimit::NoPlan => live,
        StagePerCallLimit::Unallocated | StagePerCallLimit::Allocated(_) => match mode {
            PreconditionMode::Reuse => return Err(Error::Budget),
            PreconditionMode::Reserve => live,
        },
    };
    if max_cost_micros <= 0 {
        return Err(Error::Budget);
    }
    if transport
        .worst_case_micros_for_wire(&wire.wire_utf8)
        .map_or(true, |bound| bound > max_cost_micros)
    {
        return Err(Error::Conflict("configuration_mismatch".into()));
    }
    if mode == PreconditionMode::Reuse
        && let Some(active_plan) = s
            .active_root_stage_plan(ctx, &c.record.billing_scope)
            .await?
    {
        let Some(control_ref) = s
            .root_stage_plan_control_ref(ctx, CONTROL_KIND, &c.record.id)
            .await?
        else {
            return Err(Error::Budget);
        };
        if control_ref.billing_scope != c.record.billing_scope
            || control_ref.binding_seq != active_plan.seq
            || control_ref.plan_digest != active_plan.plan_digest
        {
            return Err(Error::Budget);
        }
    }
    Ok(max_cost_micros)
}

/// Checks upfront that both the live root budget and, when an active stage plan
/// allocates `DevelopmentExecution`, the remaining stage total
/// (`stage_total - (known_actual + held_reservation)`) cover every un-reused,
/// un-reserved `(task, side)` pair (`2 * tasks * per_call_reserve` on a fresh
/// run) before any dispatch occurs.
async fn verify_upfront_budget_balance(
    s: &mut Session,
    ctx: &Context,
    c: &ModelControl,
    request: &DevelopmentRunRequest,
) -> Result<()> {
    let mut pending_new_calls: u128 = 0;
    for task in &c.record.tasks {
        for side in [DevelopmentSide::Parent, DevelopmentSide::Candidate] {
            let bundle_digest = side_bundle_digest(request, side);
            let receipt_id = model_projection_execution_receipt_id(
                receipt_scope_id(c, request),
                &task.task_id,
                bundle_digest,
            )?;
            if get_record::<serde_json::Value>(s, ctx, EXECUTION_RECEIPT_KIND, &receipt_id)
                .await?
                .is_some()
            {
                continue;
            }
            let (call_scope, call_job) =
                budget_call_scope_and_job(c, &request.request_id, &request.episode_id);
            let call_id =
                model_projection_budget_call_id(call_scope, call_job, &task.task_id, side)?;
            if s.budget_call(ctx, &c.record.billing_scope, &call_id)
                .await?
                .is_some()
            {
                continue;
            }
            pending_new_calls = pending_new_calls.checked_add(1).ok_or(Error::Budget)?;
        }
    }
    if pending_new_calls == 0 {
        return Ok(());
    }
    let live_root = s
        .root_budget(ctx, &c.record.billing_scope)
        .await?
        .ok_or(Error::Budget)?;
    if live_root.root_budget_id != c.record.root_budget_id {
        return Err(Error::Budget);
    }
    if live_root.stopped {
        return Err(Error::Cancelled);
    }
    let live = live_root.per_call_cap_micros;
    let per_call_reserve = match s
        .root_stage_per_call_limit(
            ctx,
            &c.record.billing_scope,
            BudgetStage::DevelopmentExecution,
        )
        .await?
    {
        StagePerCallLimit::Allocated(limit) if limit > 0 => limit.min(live),
        _ => live,
    };
    if per_call_reserve <= 0 {
        return Err(Error::Budget);
    }
    let required = pending_new_calls
        .checked_mul(u128::try_from(per_call_reserve).map_err(|_| Error::Budget)?)
        .ok_or(Error::Budget)?;
    let available = live_root_available_micros(&live_root)?;
    if available < required {
        return Err(Error::Budget);
    }
    if let Some(stage_available) = s
        .root_stage_remaining_total_micros(
            ctx,
            &c.record.billing_scope,
            BudgetStage::DevelopmentExecution,
        )
        .await?
        && stage_available < required
    {
        return Err(Error::Budget);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn complete_dispatched_side(
    store: &Store,
    ctx: &Context,
    request: &DevelopmentRunRequest,
    task: &ModelProjectionTaskV1,
    side: DevelopmentSide,
    decision: &BudgetDispatchDecision,
    fence: &BudgetCallFence,
    wire: &DevelopmentChatPayload,
    transport: &RoutedServiceTransport,
    now: i64,
    authority: DispatchAuthority<'_>,
) -> Result<String> {
    if !decision.new_dispatch {
        extract_settled_output(store, ctx, &decision.call, now).await
    } else {
        send_and_settle(
            store, ctx, request, task, side, decision, fence, wire, transport, authority,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_side(
    store: &Store,
    ctx: &Context,
    c: &ModelControl,
    root: &RootBudgetRecord,
    request: &DevelopmentRunRequest,
    bundles: &ModelBundles,
    task: &ModelProjectionTaskV1,
    case: &GeneratedConfigCase,
    side: DevelopmentSide,
    transport: &RoutedServiceTransport,
    lease_seconds: i64,
    now: i64,
    authority: DispatchAuthority<'_>,
) -> Result<DevelopmentExecutionReceiptV1> {
    let side_case = (task, case, side);
    if let Some(receipt) =
        crate::boxed(|| adopt_side(store, ctx, c, request, side_case, transport, authority)).await?
    {
        return Ok(receipt);
    }
    let (frozen, wire) = freeze_request(c, request, bundles, task, case, side, transport)?;
    let call = crate::boxed(|| {
        reserve_side(
            store,
            ctx,
            c,
            root,
            request,
            side_case,
            &frozen,
            &wire,
            transport,
            lease_seconds,
            now,
            authority,
        )
    })
    .await?;
    let fence = BudgetCallFence {
        billing_scope: call.billing_scope.clone(),
        call_id: call.call_id.clone(),
        actual_input_digest: call.actual_input_digest.clone(),
        lease_token: call.lease_token.clone(),
        lease_epoch: call.lease_epoch,
        now,
    };
    if matches!(
        call.state,
        BudgetCallState::Released | BudgetCallState::Cancelled
    ) {
        return Err(Error::Cancelled);
    }
    let output_utf8 = match call.state {
        BudgetCallState::Reserved => {
            let (decision, dispatch_fence) = crate::boxed(|| {
                begin_model_dispatch(
                    store, ctx, c, request, side_case, &call, &fence, &wire, transport, authority,
                )
            })
            .await?;
            complete_dispatched_side(
                store,
                ctx,
                request,
                task,
                side,
                &decision,
                &dispatch_fence,
                &wire,
                transport,
                now,
                authority,
            )
            .await?
        }
        BudgetCallState::Finalized => extract_settled_output(store, ctx, &call, now).await?,
        BudgetCallState::Dispatched | BudgetCallState::Uncertain => {
            // Never auto-retry an already dispatched or uncertain development call.
            return Err(Error::Conflict(
                "development execution outcome unknown; automatic retry forbidden".into(),
            ));
        }
        BudgetCallState::Released | BudgetCallState::Cancelled => return Err(Error::Cancelled),
    };
    crate::boxed(|| {
        record_side(
            store,
            ctx,
            c,
            request,
            bundles,
            side_case,
            &frozen,
            output_utf8,
            now,
        )
    })
    .await
}

async fn extract_settled_output(
    store: &Store,
    ctx: &Context,
    call: &BudgetCallRecord,
    now: i64,
) -> Result<String> {
    if call.state != BudgetCallState::Finalized || call.response_usable != Some(true) {
        return Err(Error::Conflict(
            "development execution call did not produce a usable response".into(),
        ));
    }
    if !call.execution_closed {
        let dispatch_id = call.dispatch_id.as_deref().ok_or(Error::Internal)?;
        store
            .close_budget_call_execution(
                ctx,
                &call.billing_scope,
                &call.call_id,
                dispatch_id,
                "development_execution_recovery_closed",
                now,
            )
            .await?;
    }
    let response = call
        .response_artifact
        .as_ref()
        .ok_or_else(|| Error::Conflict("missing settled development response".into()))?;
    let body: serde_json::Value =
        serde_json::from_str(&response.body).map_err(|_| Error::Internal)?;
    let output = body["output"]
        .as_str()
        .ok_or_else(|| Error::Conflict("settled development response missing output".into()))?;
    text(output, "development model output", 256 * 1024)?;
    Ok(output.to_owned())
}

async fn adopt_side(
    store: &Store,
    ctx: &Context,
    c: &ModelControl,
    request: &DevelopmentRunRequest,
    side_case: (
        &ModelProjectionTaskV1,
        &GeneratedConfigCase,
        DevelopmentSide,
    ),
    transport: &RoutedServiceTransport,
    authority: DispatchAuthority<'_>,
) -> Result<Option<DevelopmentExecutionReceiptV1>> {
    let (task, case, side) = side_case;
    let bundle_digest = side_bundle_digest(request, side);
    let receipt_id = model_projection_execution_receipt_id(
        receipt_scope_id(c, request),
        &task.task_id,
        bundle_digest,
    )?;
    let mut s = crate::boxed(|| store.session()).await?;
    if crate::boxed(|| {
        get_record::<serde_json::Value>(&mut s, ctx, EXECUTION_RECEIPT_KIND, &receipt_id)
    })
    .await?
    .is_some()
    {
        let current = crate::boxed(|| load_bundles(&mut s, ctx, c, request)).await?;
        let (_, wire) = freeze_request(c, request, &current, task, case, side, transport)?;
        crate::boxed(|| {
            verify_live_execution_preconditions(
                &mut s,
                ctx,
                c,
                &wire,
                transport,
                PreconditionMode::Reuse,
                authority.serve_actor_policy,
            )
        })
        .await?;
        let verified =
            crate::boxed(|| verify_side(&mut s, ctx, c, request, &current, (task, case), side))
                .await?;
        let call = crate::boxed(|| {
            s.budget_call(
                ctx,
                &c.record.billing_scope,
                &verified.receipt.budget_call_id,
            )
        })
        .await?
        .ok_or(Error::NotFound)?;
        let artifact = call.request_artifact.as_ref().ok_or(Error::NotFound)?;
        let stored: ModelProjectionExecutionRequestV1 =
            serde_json::from_str(&artifact.body).map_err(|_| Error::Forbidden)?;
        if stored.service_id != transport.service_id()
            || stored.model_digest != transport.model_digest()
            || stored.sampling_digest != wire.sampling_digest
            || stored.wire_payload_digest != wire.payload_digest
            || call.actual_model_digest.as_deref() != Some(transport.model_digest())
        {
            return Err(Error::Conflict("configuration_mismatch".into()));
        }
        match &verified.receipt.cost_state {
            DevelopmentCostState::Known {
                currency,
                pricing_version,
                ..
            } if currency == transport.currency()
                && pricing_version == transport.pricing_version() => {}
            _ => return Err(Error::Conflict("configuration_mismatch".into())),
        }
        if let Some(claim) = authority.claim {
            crate::boxed(|| claim.require_call(&mut s, &call, artifact)).await?;
            crate::boxed(|| claim.admit_new(&mut s)).await?;
        }
        s.commit().await?;
        return Ok(Some(verified.receipt));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
async fn reserve_side(
    store: &Store,
    ctx: &Context,
    c: &ModelControl,
    root: &RootBudgetRecord,
    request: &DevelopmentRunRequest,
    side_case: (
        &ModelProjectionTaskV1,
        &GeneratedConfigCase,
        DevelopmentSide,
    ),
    frozen: &ModelProjectionExecutionRequestV1,
    wire: &DevelopmentChatPayload,
    transport: &RoutedServiceTransport,
    lease_seconds: i64,
    now: i64,
    authority: DispatchAuthority<'_>,
) -> Result<BudgetCallRecord> {
    let (task, case, side) = side_case;
    let mut s = crate::boxed(|| store.session()).await?;
    let request_digest = fingerprint(frozen)?;
    let (call_scope, call_job) =
        budget_call_scope_and_job(c, &request.request_id, &request.episode_id);
    let call_id = model_projection_budget_call_id(call_scope, call_job, &task.task_id, side)?;
    let current = crate::boxed(|| load_bundles(&mut s, ctx, c, request)).await?;
    let (recomputed, _) = freeze_request(c, request, &current, task, case, side, transport)?;
    if fingerprint(&recomputed)? != request_digest {
        return Err(projection_mismatch());
    }
    let existing = crate::boxed(|| s.budget_call(ctx, &c.record.billing_scope, &call_id)).await?;
    let new_call = existing.is_none();
    let max_cost_micros = if let Some(existing_call) = &existing {
        existing_call.reserved_micros
    } else {
        crate::boxed(|| {
            verify_live_execution_preconditions(
                &mut s,
                ctx,
                c,
                wire,
                transport,
                PreconditionMode::Reserve,
                authority.serve_actor_policy,
            )
        })
        .await?
    };
    let reservation = BudgetCallReservation {
        billing_scope: c.record.billing_scope.clone(),
        call_id: call_id.clone(),
        dispatch_group_id: request.episode_id.clone(),
        stage: BudgetStage::DevelopmentExecution,
        actual_input_digest: request_digest.clone(),
        request_artifact: Some(BudgetArtifact::from_serializable(
            REGISTERED_EXECUTION_REQUEST_SCHEMA,
            frozen,
        )?),
        max_cost_micros,
        lease_token: format!(
            "lease-{}",
            &fingerprint(&(&call_id, "model-projection-execution"))?[..32]
        ),
        lease_until: now.checked_add(lease_seconds).ok_or(Error::Internal)?,
        now,
    };
    if let Some(claim) = authority.claim {
        s = crate::boxed(|| admit_reservation(claim, s, ctx, &reservation)).await?;
    }
    let attribution = StagePlanAttribution::Control(StagePlanControlSelector {
        control_kind: CONTROL_KIND.into(),
        namespace: ctx.namespace().into(),
        control_id: c.record.id.clone(),
    });
    let call = match crate::boxed(|| {
        s.reserve_budget_call_with_stage_plan_typed(
            ctx,
            &reservation,
            &c.record.source_ids,
            &attribution,
        )
    })
    .await?
    {
        Ok(call) => call,
        Err(refusal) => {
            if let evo_storage::budget::BudgetPreDispatchRefusal::StagePlan { kind, .. } = &refusal
            {
                drop(s);
                let mut events = crate::boxed(|| store.session()).await?;
                events
                    .append_stage_plan_refusal(
                        ctx,
                        &StagePlanRefusal {
                            billing_scope: reservation.billing_scope.clone(),
                            stage: reservation.stage,
                            kind: *kind,
                        },
                    )
                    .await?;
                events.commit().await?;
            }
            return Err(refusal.into_reservation_error());
        }
    };
    crate::boxed(|| require_call_sources(&mut s, ctx, c, &call, new_call)).await?;
    if let Some(claim) = authority.claim {
        let artifact = reservation
            .request_artifact
            .as_ref()
            .ok_or(Error::Internal)?;
        if call.state == BudgetCallState::Reserved {
            crate::boxed(|| {
                claim.record_call(
                    &mut s,
                    ctx.actor(),
                    crate::dispatch::ManagementOptimizationCallSource::Development(request),
                    &call,
                    root,
                    artifact,
                )
            })
            .await?;
        } else {
            crate::boxed(|| claim.require_call(&mut s, &call, artifact)).await?;
        }
    }
    s.commit().await?;
    Ok(call)
}

#[allow(clippy::too_many_arguments)]
async fn begin_model_dispatch(
    store: &Store,
    ctx: &Context,
    c: &ModelControl,
    request: &DevelopmentRunRequest,
    side_case: (
        &ModelProjectionTaskV1,
        &GeneratedConfigCase,
        DevelopmentSide,
    ),
    reserved: &BudgetCallRecord,
    fence: &BudgetCallFence,
    wire: &DevelopmentChatPayload,
    transport: &RoutedServiceTransport,
    authority: DispatchAuthority<'_>,
) -> Result<(BudgetDispatchDecision, BudgetCallFence)> {
    let (task, case, side) = side_case;
    let mut s = crate::boxed(|| store.session()).await?;
    let call = crate::boxed(|| s.budget_call(ctx, &reserved.billing_scope, &reserved.call_id))
        .await?
        .ok_or(Error::NotFound)?;
    if matches!(
        call.state,
        BudgetCallState::Released | BudgetCallState::Cancelled
    ) {
        if let Some(claim) = authority.claim {
            crate::boxed(|| admit_dispatch(claim, &mut s, &call)).await?;
        }
        return Err(Error::Cancelled);
    }
    let gate = async {
        let current = crate::boxed(|| load_bundles(&mut s, ctx, c, request)).await?;
        let (recomputed, _) = freeze_request(c, request, &current, task, case, side, transport)?;
        if fingerprint(&recomputed)? != reserved.actual_input_digest {
            return Err(projection_mismatch());
        }
        crate::boxed(|| require_call_sources(&mut s, ctx, c, &call, false)).await?;
        Ok(())
    }
    .await;
    if let Err(error) = gate {
        if call.state == BudgetCallState::Reserved
            && matches!(
                error,
                Error::Forbidden | Error::Conflict(_) | Error::NotFound
            )
        {
            crate::boxed(|| {
                s.release_undispatched_budget_call(
                    ctx,
                    fence,
                    "development_pre_dispatch_v1.compiler_inputs_changed",
                )
            })
            .await?;
            s.commit().await?;
        }
        return Err(error);
    }
    if call.state == BudgetCallState::Reserved {
        if let Some(policy) = authority.serve_actor_policy
            && !crate::boxed(|| {
                crate::dispatch::verify_serve_actor_policy_in_session(&mut s, ctx, policy)
            })
            .await?
        {
            crate::boxed(|| {
                s.release_undispatched_budget_call(
                    ctx,
                    fence,
                    "development_pre_dispatch_v1.configuration_mismatch",
                )
            })
            .await?;
            s.commit().await?;
            return Err(Error::Conflict("configuration_mismatch".into()));
        }
        let live_root = s
            .root_budget(ctx, &c.record.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        let service_refusal = match s.service_state(ctx, transport.service_id()).await? {
            ServiceState::Active => None,
            ServiceState::Retired => Some("routing_service_retired"),
            ServiceState::Unregistered => Some("configuration_mismatch"),
        };
        let binding_refusal = if service_refusal.is_none() {
            crate::boxed(|| check_active_routing_binding(&mut s, ctx, wire, transport)).await?
        } else {
            None
        };
        let cap_refusal = (live_root.root_budget_id != c.record.root_budget_id
            || live_root.currency != transport.currency()
            || live_root.pricing_version != transport.pricing_version()
            || call.reserved_micros > live_root.per_call_cap_micros
            || transport
                .worst_case_micros_for_wire(&wire.wire_utf8)
                .map_or(true, |bound| bound > call.reserved_micros))
        .then_some("configuration_mismatch");
        if let Some(code) = service_refusal.or(binding_refusal).or(cap_refusal) {
            let reason = format!("development_pre_dispatch_v1.{code}");
            crate::boxed(|| s.release_undispatched_budget_call(ctx, fence, &reason)).await?;
            s.commit().await?;
            return Err(Error::Conflict(code.into()));
        }
    }
    if let Some(claim) = authority.claim
        && let Err(error) = crate::boxed(|| admit_dispatch(claim, &mut s, &call)).await
    {
        if call.state == BudgetCallState::Reserved && claim_refused(&error) {
            crate::boxed(|| s.release_undispatched_budget_call(ctx, fence, JOB_STOPPED_RELEASE))
                .await?;
            s.commit().await?;
        }
        return Err(error);
    }
    let fence = BudgetCallFence {
        now: match authority.clock.filter(|_| authority.claim.is_some()) {
            Some(clock) => match clock() {
                Ok(now) => now,
                Err(error) => {
                    if call.state == BudgetCallState::Reserved && claim_refused(&error) {
                        crate::boxed(|| {
                            s.release_undispatched_budget_call(
                                ctx,
                                fence,
                                "development_pre_dispatch_v1.clock_failed",
                            )
                        })
                        .await?;
                        s.commit().await?;
                    }
                    return Err(error);
                }
            },
            None => fence.now,
        },
        ..fence.clone()
    };
    let decision = match crate::boxed(|| s.begin_budget_dispatch_typed(ctx, &fence)).await? {
        Ok(decision) => decision,
        Err(refusal) => {
            if call.state == BudgetCallState::Reserved
                && refusal != evo_storage::budget::BudgetPreDispatchRefusal::SourceRevoked
            {
                let reason = format!("development_pre_dispatch_v1.{}", refusal.code());
                crate::boxed(|| s.release_undispatched_budget_call(ctx, &fence, &reason)).await?;
                if let evo_storage::budget::BudgetPreDispatchRefusal::StagePlan { kind, .. } =
                    &refusal
                {
                    let refused = StagePlanRefusal {
                        billing_scope: call.billing_scope.clone(),
                        stage: call.stage,
                        kind: *kind,
                    };
                    crate::boxed(|| s.append_stage_plan_refusal(ctx, &refused)).await?;
                }
            }
            s.commit().await?;
            return Err(refusal.into_dispatch_error());
        }
    };
    s.commit().await?;
    Ok((decision, fence))
}

#[allow(clippy::too_many_arguments)]
async fn send_and_settle(
    store: &Store,
    ctx: &Context,
    request: &DevelopmentRunRequest,
    task: &ModelProjectionTaskV1,
    side: DevelopmentSide,
    decision: &BudgetDispatchDecision,
    fence: &BudgetCallFence,
    wire: &DevelopmentChatPayload,
    transport: &RoutedServiceTransport,
    authority: DispatchAuthority<'_>,
) -> Result<String> {
    let dispatch_id = decision.call.dispatch_id.clone().ok_or(Error::Internal)?;
    let completion = match transport.execute_development_wire(&wire.wire_utf8).await {
        Ok(completion) => completion,
        Err(_) => {
            let now = authority
                .clock
                .map_or_else(evo_core::now, |clock| clock())?;
            let failure_fence = BudgetCallFence {
                now,
                ..fence.clone()
            };
            store
                .mark_budget_call_uncertain(ctx, &failure_fence, "transport_failed_after_dispatch")
                .await?;
            store
                .close_budget_call_execution(
                    ctx,
                    &fence.billing_scope,
                    &fence.call_id,
                    &dispatch_id,
                    "development_execution_transport_failed",
                    now,
                )
                .await?;
            return Err(Error::Conflict(
                "development_execution_transport_failed".into(),
            ));
        }
    };
    let now = authority
        .clock
        .map_or_else(evo_core::now, |clock| clock())?;
    let settle_fence = BudgetCallFence {
        now,
        ..fence.clone()
    };
    if completion.actual_cost_micros < 0
        || completion.actual_model_digest != transport.model_digest()
        || text(&completion.output, "development model output", 256 * 1024).is_err()
    {
        store
            .mark_budget_call_uncertain(ctx, &settle_fence, "invalid_transport_completion")
            .await?;
        store
            .close_budget_call_execution(
                ctx,
                &fence.billing_scope,
                &fence.call_id,
                &dispatch_id,
                "development_execution_invalid_completion",
                now,
            )
            .await?;
        return Err(Error::Conflict(
            "development_execution_invalid_completion".into(),
        ));
    }
    let output_digest = hash(completion.output.as_bytes());
    let bundle_digest = side_bundle_digest(request, side);
    let transport_artifact = BudgetArtifact::from_serializable(
        MODEL_TRANSPORT_ARTIFACT_SCHEMA,
        &json!({
            "response_id": &completion.response_id,
            "provider_request_id": &completion.provider_request_id,
            "usage_record_id": &completion.usage_record_id,
            "actual_model_digest": &completion.actual_model_digest,
            "output": &completion.output,
            "actual_cost_micros": completion.actual_cost_micros,
            "currency": &completion.currency,
            "pricing_version": &completion.pricing_version,
        }),
    )?;
    let usable_response = BudgetArtifact::from_serializable(
        MODEL_RESPONSE_ARTIFACT_SCHEMA,
        &json!({
            "request_id": &request.request_id,
            "task_id": &task.task_id,
            "side": side,
            "bundle_digest": bundle_digest,
            "output_digest": &output_digest,
            "output": &completion.output,
        }),
    )?;
    let blocked_response = BudgetArtifact::from_serializable(
        MODEL_RESPONSE_ARTIFACT_SCHEMA,
        &json!({
            "request_id": &request.request_id,
            "task_id": &task.task_id,
            "side": side,
            "bundle_digest": bundle_digest,
            "blocked": true,
        }),
    )?;
    let charge = UsageCharge {
        amount_micros: completion.actual_cost_micros,
        currency: completion.currency,
        pricing_version: completion.pricing_version,
        provider_request_id: completion.provider_request_id,
        usage_record_id: completion.usage_record_id,
        output_digest: Some(output_digest),
    };
    let settle_ctx = Context::new(ctx.namespace(), ctx.actor(), Role::Host)?;
    let settlement = match store
        .settle_model_budget_call(
            &settle_ctx,
            &settle_fence,
            &charge,
            &ModelCallSettlementEvidence {
                provenance: BudgetExecutionProvenance::ExternalProvider,
                actual_model_digest: Some(completion.actual_model_digest),
                transport_artifact,
                usable_response: Some(usable_response),
                blocked_response,
                forced_block_reason: None,
            },
        )
        .await
    {
        Ok(settlement) => settlement,
        Err(error) => {
            let _ = store
                .mark_budget_call_uncertain(
                    ctx,
                    &settle_fence,
                    "model_settlement_failed_after_dispatch",
                )
                .await;
            let _ = store
                .close_budget_call_execution(
                    ctx,
                    &fence.billing_scope,
                    &fence.call_id,
                    &dispatch_id,
                    "development_execution_settlement_failed",
                    now,
                )
                .await;
            return Err(error);
        }
    };
    store
        .close_budget_call_execution(
            ctx,
            &settlement.call.billing_scope,
            &settlement.call.call_id,
            &dispatch_id,
            "development_execution_settled",
            now,
        )
        .await?;
    if settlement.call.response_usable != Some(true) {
        return Err(Error::Conflict(
            "development_execution_response_unusable".into(),
        ));
    }
    Ok(completion.output)
}

#[allow(clippy::too_many_arguments)]
async fn record_side(
    store: &Store,
    ctx: &Context,
    c: &ModelControl,
    request: &DevelopmentRunRequest,
    bundles: &ModelBundles,
    side_case: (
        &ModelProjectionTaskV1,
        &GeneratedConfigCase,
        DevelopmentSide,
    ),
    frozen: &ModelProjectionExecutionRequestV1,
    output_utf8: String,
    now: i64,
) -> Result<DevelopmentExecutionReceiptV1> {
    let (task, _, side) = side_case;
    let output_digest = hash(output_utf8.as_bytes());
    let request_digest = fingerprint(frozen)?;
    let (call_scope, call_job) =
        budget_call_scope_and_job(c, &request.request_id, &request.episode_id);
    let call_id = model_projection_budget_call_id(call_scope, call_job, &task.task_id, side)?;
    let bundle_digest = side_bundle_digest(request, side);
    let receipt_id = model_projection_execution_receipt_id(
        receipt_scope_id(c, request),
        &task.task_id,
        bundle_digest,
    )?;
    let mut s = crate::boxed(|| store.session()).await?;
    crate::boxed(|| require_model_control_live_sources(&mut s, ctx, c, request.revoke_watermark))
        .await?;
    let call = crate::boxed(|| s.budget_call(ctx, &c.record.billing_scope, &call_id))
        .await?
        .ok_or(Error::NotFound)?;
    if !call.execution_closed
        || call.state != BudgetCallState::Finalized
        || call.response_usable != Some(true)
        || call.execution_provenance != Some(BudgetExecutionProvenance::ExternalProvider)
        || call.actual_model_digest.as_deref() != Some(frozen.model_digest.as_str())
        || call.output_digest.as_deref() != Some(output_digest.as_str())
    {
        return Err(Error::Conflict(
            "execution receipt lacks a matching closed development budget call".into(),
        ));
    }
    crate::boxed(|| require_call_sources(&mut s, ctx, c, &call, false)).await?;
    let output = DevelopmentExecutionOutputV1 {
        schema_version: DEVELOPMENT_EXECUTION_OUTPUT_SCHEMA.into(),
        id: execution_output_id(&request.request_id, &task.task_id, side)?,
        control_id: c.record.id.clone(),
        request_id: request.request_id.clone(),
        task_id: task.task_id.clone(),
        side,
        output_utf8,
        output_digest: output_digest.clone(),
    };
    let receipt = DevelopmentExecutionReceiptV1 {
        schema_version: DEVELOPMENT_EXECUTION_RECEIPT_SCHEMA_V2.into(),
        receipt_id,
        control_id: c.record.id.clone(),
        namespace: request.namespace.clone(),
        episode_id: request.episode_id.clone(),
        step: request.step,
        attempt: request.attempt,
        request_id: request.request_id.clone(),
        task_id: task.task_id.clone(),
        side,
        input_digest: task.input_digest.clone(),
        bundle_digest: bundle_digest.into(),
        environment_digest: request.environment_digest.clone(),
        request_digest,
        budget_call_id: call.call_id.clone(),
        dispatch_id: call.dispatch_id.clone().ok_or(Error::Internal)?,
        usage_record_id: call.usage_record_id.clone().ok_or(Error::Internal)?,
        output_digest,
        output_artifact_id: output.id.clone(),
        cost_state: cost_state_from_call(&call)?,
        execution_provenance: DevelopmentExecutionProvenance::RegisteredPureFunction,
        revoke_watermark: request.revoke_watermark,
        source_ids: c.record.source_ids.clone(),
        executor_actor: ctx.actor().into(),
        executor_role: ctx.role(),
        issued_at_unix_seconds: now,
    };
    if let Some(existing) = crate::boxed(|| {
        get_record::<DevelopmentExecutionOutputV1>(&mut s, ctx, EXECUTION_OUTPUT_KIND, &output.id)
    })
    .await?
        && fingerprint(&existing)? != fingerprint(&output)?
    {
        return Err(Error::Conflict(
            "execution output id reused with different bytes".into(),
        ));
    }
    if let Some(existing) = crate::boxed(|| {
        get_record::<DevelopmentExecutionReceiptV1>(
            &mut s,
            ctx,
            EXECUTION_RECEIPT_KIND,
            &receipt.receipt_id,
        )
    })
    .await?
    {
        if fingerprint(&existing)? != fingerprint(&receipt)? {
            return Err(Error::Conflict(
                "execution receipt id reused with different bytes".into(),
            ));
        }
        s.commit().await?;
        return Ok(existing);
    }
    let output_id =
        crate::boxed(|| put_record(&mut s, ctx, EXECUTION_OUTPUT_KIND, &output.id, &output))
            .await?;
    let stored_receipt_id = crate::boxed(|| {
        put_record(
            &mut s,
            ctx,
            EXECUTION_RECEIPT_KIND,
            &receipt.receipt_id,
            &receipt,
        )
    })
    .await?;
    for source in &c.record.source_ids {
        for id in [&output_id, &stored_receipt_id] {
            crate::boxed(|| s.put_edge(ctx, "artifact", id, "run", source)).await?;
        }
    }
    for target in [
        output_id,
        storage_id(CONTROL_KIND, &c.record.id)?,
        budget_call_ref_id(ctx, &c.record.billing_scope, &call.call_id)?,
        frozen.request_fact_id.clone(),
        bundles.parent.id.clone(),
        bundles.candidate.id.clone(),
    ] {
        crate::boxed(|| s.put_edge(ctx, "artifact", &stored_receipt_id, "artifact", &target))
            .await?;
    }
    crate::boxed(|| {
        s.audit(
            ctx,
            "development.execution_receipt.issue",
            &receipt.receipt_id,
        )
    })
    .await?;
    s.commit().await?;
    Ok(receipt)
}

async fn issue_grader(
    ctx: &Context,
    store: &Store,
    c: &ModelControl,
    request: &DevelopmentRunRequest,
    task_id: &str,
    issued_at: i64,
) -> Result<DevelopmentGraderReceiptV1> {
    if c.record.grader_actor != ctx.actor() || ctx.role() != Role::Evaluator {
        return Err(Error::Forbidden);
    }
    let mut s = crate::boxed(|| store.session()).await?;
    let bundles = crate::boxed(|| load_bundles(&mut s, ctx, c, request)).await?;
    let (task, case) = c.task(task_id)?;
    let parent = crate::boxed(|| {
        verify_side(
            &mut s,
            ctx,
            c,
            request,
            &bundles,
            (task, case),
            DevelopmentSide::Parent,
        )
    })
    .await?;
    let candidate = crate::boxed(|| {
        verify_side(
            &mut s,
            ctx,
            c,
            request,
            &bundles,
            (task, case),
            DevelopmentSide::Candidate,
        )
    })
    .await?;
    let id = grader_receipt_id(&request.request_id, task_id)?;
    let existing: Option<DevelopmentGraderReceiptV1> =
        crate::boxed(|| get_record(&mut s, ctx, GRADER_RECEIPT_KIND, &id)).await?;
    let receipt = grader_for_pair(
        c,
        request,
        task,
        &parent,
        &candidate,
        existing
            .as_ref()
            .map_or(issued_at, |receipt| receipt.issued_at_unix_seconds),
    )?;
    if let Some(existing) = existing {
        if fingerprint(&existing)? != fingerprint(&receipt)? {
            return Err(Error::Conflict(
                "grader receipt id reused with different evidence".into(),
            ));
        }
    } else {
        let stored = crate::boxed(|| {
            put_record(
                &mut s,
                ctx,
                GRADER_RECEIPT_KIND,
                &receipt.receipt_id,
                &receipt,
            )
        })
        .await?;
        for source in &c.record.source_ids {
            crate::boxed(|| s.put_edge(ctx, "artifact", &stored, "run", source)).await?;
        }
        for target in [
            storage_id(EXECUTION_RECEIPT_KIND, &parent.receipt.receipt_id)?,
            storage_id(EXECUTION_RECEIPT_KIND, &candidate.receipt.receipt_id)?,
            storage_id(CONTROL_KIND, &c.record.id)?,
        ] {
            crate::boxed(|| s.put_edge(ctx, "artifact", &stored, "artifact", &target)).await?;
        }
        crate::boxed(|| s.audit(ctx, "development.grader_receipt.issue", &receipt.receipt_id))
            .await?;
    }
    s.commit().await?;
    Ok(receipt)
}

#[async_trait]
impl DevRunner for ModelProjectionDevelopmentRunner {
    fn development_control_selector(&self) -> Option<crate::model::DevelopmentControlSelector> {
        Some(crate::model::DevelopmentControlSelector {
            kind: CONTROL_KIND.into(),
            namespace: self.executor.namespace().into(),
            id: self.control_id.clone(),
        })
    }

    async fn run(&self, request: DevelopmentRunRequest) -> Result<DevelopmentRunReport> {
        validate_development_request(&request)?;
        if self.management.is_none() {
            crate::optimization::refuse_job_group(&request.episode_id)?;
        }
        let (c, root) = crate::boxed(|| self.control()).await?;
        let mut s = crate::boxed(|| self.store.session()).await?;
        let bundles = crate::boxed(|| load_bundles(&mut s, &self.executor, &c, &request)).await?;
        crate::boxed(|| verify_upfront_budget_balance(&mut s, &self.executor, &c, &request))
            .await?;
        s.commit().await?;
        let mut results = Vec::with_capacity(c.record.tasks.len());
        let mut executions = BTreeSet::new();
        let mut graders = BTreeSet::new();
        let mut calls = BTreeSet::new();
        let mut usages = BTreeSet::new();
        for (task, case) in c.record.tasks.iter().zip(&c.cases) {
            for side in [DevelopmentSide::Parent, DevelopmentSide::Candidate] {
                let now = self.now()?;
                let receipt = crate::boxed(|| {
                    execute_side(
                        &self.store,
                        &self.executor,
                        &c,
                        &root,
                        &request,
                        &bundles,
                        task,
                        case,
                        side,
                        &self.transport,
                        self.lease_seconds,
                        now,
                        DispatchAuthority {
                            claim: self.management.as_deref(),
                            clock: Some(self.clock.as_ref()),
                            serve_actor_policy: self.serve_actor_policy.as_ref(),
                        },
                    )
                })
                .await?;
                executions.insert(receipt.receipt_id);
                calls.insert(receipt.budget_call_id);
                usages.insert(receipt.usage_record_id);
            }
            let now = self.now()?;
            let grader = crate::boxed(|| {
                issue_grader(&self.grader, &self.store, &c, &request, &task.task_id, now)
            })
            .await?;
            graders.insert(grader.receipt_id.clone());
            results.push(PairedTaskResult {
                task_id: task.task_id.clone(),
                parent_score_micros: grader.parent_score_micros,
                candidate_score_micros: grader.candidate_score_micros,
                parent_passed: grader.parent_passed,
                candidate_passed: grader.candidate_passed,
                parent_execution_id: grader.parent_execution_receipt_id.clone(),
                candidate_execution_id: grader.candidate_execution_receipt_id.clone(),
                grader_receipt_digest: fingerprint(&grader)?,
            });
        }
        let mut run = DevelopmentRunReceiptV1 {
            schema_version: DEVELOPMENT_RUN_RECEIPT_SCHEMA.into(),
            id: run_receipt_id(&request.request_id)?,
            control_id: c.record.id.clone(),
            namespace: request.namespace.clone(),
            request_id: request.request_id.clone(),
            episode_id: request.episode_id.clone(),
            step: request.step,
            attempt: request.attempt,
            execution_receipt_ids: executions.into_iter().collect(),
            grader_receipt_ids: graders.into_iter().collect(),
            budget_call_ids: calls.into_iter().collect(),
            usage_record_ids: usages.iter().cloned().collect(),
            executor_actor: self.executor.actor().into(),
            issued_at_unix_seconds: self.now()?,
        };
        let mut s = crate::boxed(|| self.store.session()).await?;
        let report = DevelopmentRunReport {
            request_id: request.request_id.clone(),
            manifest_digest: request.manifest.digest.clone(),
            parent_bundle_digest: request.parent_bundle_digest.clone(),
            candidate_bundle_digest: request.candidate_bundle_digest.clone(),
            environment_digest: request.environment_digest.clone(),
            grader_digest: request.grader_digest.clone(),
            results,
            execution_receipt_id: run.id.clone(),
            usage_record_ids: usages.into_iter().collect(),
            provenance: DevelopmentExecutionProvenance::RegisteredPureFunction,
        };
        if let Some(existing) = crate::boxed(|| {
            get_record::<DevelopmentRunReceiptV1>(&mut s, &self.executor, RUN_RECEIPT_KIND, &run.id)
        })
        .await?
        {
            crate::boxed(|| {
                require_model_control_live_sources(
                    &mut s,
                    &self.executor,
                    &c,
                    request.revoke_watermark,
                )
            })
            .await?;
            run.issued_at_unix_seconds = existing.issued_at_unix_seconds;
            if fingerprint(&existing)? != fingerprint(&run)? {
                return Err(Error::Conflict(
                    "development run receipt reused with different closure".into(),
                ));
            }
        } else {
            crate::boxed(|| load_bundles(&mut s, &self.executor, &c, &request)).await?;
            let stored = crate::boxed(|| {
                put_record(&mut s, &self.executor, RUN_RECEIPT_KIND, &run.id, &run)
            })
            .await?;
            for source in &c.record.source_ids {
                crate::boxed(|| s.put_edge(&self.executor, "artifact", &stored, "run", source))
                    .await?;
            }
            for id in &run.execution_receipt_ids {
                let target = storage_id(EXECUTION_RECEIPT_KIND, id)?;
                crate::boxed(|| {
                    s.put_edge(&self.executor, "artifact", &stored, "artifact", &target)
                })
                .await?;
            }
            for id in &run.grader_receipt_ids {
                let target = storage_id(GRADER_RECEIPT_KIND, id)?;
                crate::boxed(|| {
                    s.put_edge(&self.executor, "artifact", &stored, "artifact", &target)
                })
                .await?;
            }
            crate::boxed(|| s.audit(&self.executor, "development.run_receipt.issue", &run.id))
                .await?;
        }
        s.commit().await?;
        Ok(report)
    }
}

fn bound_pair(
    c: &ModelControl,
    task: &ModelProjectionTaskV1,
    pair: &VerifiedModelPair,
) -> Result<evo_core::BoundPairV2> {
    let (baseline, candidate, currency, pricing) = match (
        &pair.parent.receipt.cost_state,
        &pair.candidate.receipt.cost_state,
    ) {
        (
            DevelopmentCostState::Known {
                micros: p,
                currency: pc,
                pricing_version: pp,
            },
            DevelopmentCostState::Known {
                micros: q,
                currency: qc,
                pricing_version: qp,
            },
        ) if pc == qc => (
            u64::try_from(*p).map_err(|_| pair_source_changed())?,
            u64::try_from(*q).map_err(|_| pair_source_changed())?,
            pc.clone(),
            (pp.clone(), qp.clone()),
        ),
        _ => {
            return Err(Error::Conflict(
                "pair metered-cost comparison unavailable".into(),
            ));
        }
    };
    let material = serde_json::to_string(&json!({
        "control_schema": MODEL_PROJECTION_CONTROL_SCHEMA,
        "task": task,
        "runner_contract": model_projection_runner_contract(),
        "grader_version": MODEL_PROJECTION_GRADER_VERSION,
        "environment_digest": c.record.environment_digest,
        "rules_digest": c.record.rules_digest,
        "tools_digest": c.record.tools_digest,
    }))
    .map_err(|_| Error::Internal)?;
    evo_core::BoundPairV2::from_development_material(
        &task.task_id,
        &task.parent_family,
        material,
        (pair.parent.score, pair.candidate.score),
        (baseline, candidate),
        currency,
        pricing,
    )
}

pub(super) async fn rebuild_bound_pair_in_session(
    ctx: &Context,
    s: &mut Session,
    control_id: &str,
    request: &DevelopmentRunRequest,
    task_id: &str,
) -> Result<evo_core::BoundPairV2> {
    let c = need_model_control(s, ctx, control_id).await?;
    let bundles = load_bundles(s, ctx, &c, request).await?;
    let (task, case) = c.task(task_id)?;
    let pair = verify_pair(s, ctx, &c, request, &bundles, task, case).await?;
    bound_pair(&c, task, &pair)
}

pub(super) async fn verify_observed_report_in_session(
    ctx: &Context,
    s: &mut Session,
    observed: &StageFact,
    request: &DevelopmentRunRequest,
    report: &DevelopmentRunReport,
    run: &DevelopmentRunReceiptV1,
) -> Result<Vec<VerifiedDevelopmentTaskOutcome>> {
    let c = need_model_control(s, ctx, &run.control_id).await?;
    let bundles = load_bundles(s, ctx, &c, request).await?;
    if bundles.request_fact_id != crate::optimization::development_request_fact_id(observed)? {
        return Err(projection_mismatch());
    }
    for edge in typed_receipt_closure(report)? {
        if !observed
            .dependencies
            .iter()
            .any(|actual| actual.kind == edge.kind && actual.id == edge.id)
        {
            return Err(Error::Conflict(
                "development observation lacks its typed receipt closure".into(),
            ));
        }
    }
    if let Some(step) = &c.step_control {
        let observed_runs: Vec<String> = observed
            .dependencies
            .iter()
            .filter(|edge| edge.kind == "run")
            .map(|edge| edge.id.clone())
            .collect();
        let candidate_closure_runs: Vec<String> = bundles
            .candidate
            .binding
            .closure
            .nodes
            .iter()
            .filter(|node| node.kind == "run")
            .map(|node| node.id.clone())
            .collect();
        let parent_source_set_l = crate::step_control::parent_source_set_l_in_session(
            s,
            ctx,
            &bundles.candidate.input.profile.parent_digest,
        )
        .await?;
        crate::step_control::verify_step_observation_gate_in_session(
            s,
            ctx,
            &step.id,
            &observed_runs,
            &candidate_closure_runs,
            &parent_source_set_l,
        )
        .await?;
    } else {
        let sources: BTreeSet<_> = observed
            .dependencies
            .iter()
            .filter(|edge| edge.kind == "run")
            .map(|edge| edge.id.as_str())
            .collect();
        if sources != c.record.source_ids.iter().map(String::as_str).collect() {
            return Err(Error::Conflict(
                "development observation sources differ from the registered control".into(),
            ));
        }
    }
    for edge in observed
        .dependencies
        .iter()
        .filter(|edge| edge.kind == "revoke_watermark")
    {
        if edge.id.parse::<u64>().ok() != Some(request.revoke_watermark) {
            return Err(projection_mismatch());
        }
    }
    let mut outcomes = Vec::with_capacity(report.results.len());
    let mut executions = BTreeSet::new();
    let mut graders = BTreeSet::new();
    let mut calls = BTreeSet::new();
    let mut usages = BTreeSet::new();
    for result in &report.results {
        let (task, case) = c.task(&result.task_id)?;
        let pair = verify_pair(s, ctx, &c, request, &bundles, task, case).await?;
        if fingerprint(&pair.grader)? != result.grader_receipt_digest
            || result.parent_execution_id != pair.parent.receipt.receipt_id
            || result.candidate_execution_id != pair.candidate.receipt.receipt_id
            || result.parent_score_micros != pair.parent.score
            || result.candidate_score_micros != pair.candidate.score
            || result.parent_passed != pair.grader.parent_passed
            || result.candidate_passed != pair.grader.candidate_passed
        {
            return Err(Error::Conflict(
                "development report scores differ from the server-computed grader result".into(),
            ));
        }
        for side in [&pair.parent, &pair.candidate] {
            let base = &side.receipt;
            executions.insert(base.receipt_id.clone());
            calls.insert(base.budget_call_id.clone());
            usages.insert(base.usage_record_id.clone());
        }
        graders.insert(pair.grader.receipt_id.clone());
        outcomes.push(VerifiedDevelopmentTaskOutcome {
            task_id: task.task_id.clone(),
            parent_family: task.parent_family.clone(),
            parent_score_micros: pair.parent.score,
            candidate_score_micros: pair.candidate.score,
            parent_passed: pair.grader.parent_passed,
            candidate_passed: pair.grader.candidate_passed,
            parent_execution_id: result.parent_execution_id.clone(),
            candidate_execution_id: result.candidate_execution_id.clone(),
            grader_receipt_digest: result.grader_receipt_digest.clone(),
        });
    }
    if run.schema_version != DEVELOPMENT_RUN_RECEIPT_SCHEMA
        || run.id != run_receipt_id(&request.request_id)?
        || run.namespace != request.namespace
        || run.request_id != request.request_id
        || run.episode_id != request.episode_id
        || run.step != request.step
        || run.attempt != request.attempt
        || run.executor_actor != c.record.executor_actor
        || run
            .execution_receipt_ids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            != executions
        || run
            .grader_receipt_ids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            != graders
        || run.budget_call_ids.iter().cloned().collect::<BTreeSet<_>>() != calls
        || run
            .usage_record_ids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            != usages
        || report
            .usage_record_ids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            != usages
    {
        return Err(Error::Conflict(
            "development run receipt does not close over the observed receipts".into(),
        ));
    }
    Ok(outcomes)
}

pub(super) async fn verify_current_run_in_session(
    s: &mut Session,
    ctx: &Context,
    run: &DevelopmentRunReceiptV1,
) -> Result<()> {
    let observed_id = crate::optimization::canonical_stage_artifact_id(&StageFact {
        schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
        artifact_id: String::new(),
        namespace: run.namespace.clone(),
        episode_id: run.episode_id.clone(),
        step: run.step,
        attempt: run.attempt,
        stage: OptimizationJournalStage::Development,
        kind: StageFactKind::DevelopmentObserved,
        request_id: run.request_id.clone(),
        input_digest: String::new(),
        output_digest: None,
        dependencies: vec![],
        payload: serde_json::Value::Null,
    })?;
    let observed: StageFact = s.need(ctx, "artifact", &observed_id).await?;
    observed.validate()?;
    let prepared: StageFact = s
        .need(
            ctx,
            "artifact",
            &crate::optimization::development_request_fact_id(&observed)?,
        )
        .await?;
    prepared.validate()?;
    let request: DevelopmentRunRequest =
        serde_json::from_value(prepared.payload).map_err(|_| Error::Forbidden)?;
    let report: DevelopmentRunReport =
        serde_json::from_value(observed.payload.clone()).map_err(|_| Error::Forbidden)?;
    crate::optimization::select_development(&request, &report)?;
    if report.execution_receipt_id != run.id {
        return Err(projection_mismatch());
    }
    verify_observed_report_in_session(ctx, s, &observed, &request, &report, run).await?;
    Ok(())
}

/// Public verification helper: verifies a stored model-projection run receipt
/// against its observed stage fact, receipts, outputs, and closed budget calls.
pub async fn verify_model_projection_run(
    store: &Store,
    ctx: &Context,
    run_receipt_id: &str,
) -> Result<()> {
    let mut s = store.session().await?;
    let run: DevelopmentRunReceiptV1 =
        need_record(&mut s, ctx, RUN_RECEIPT_KIND, run_receipt_id).await?;
    if !is_model_control(&mut s, ctx, &run.control_id).await? {
        return Err(Error::Forbidden);
    }
    verify_current_run_in_session(&mut s, ctx, &run).await?;
    s.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{compile_current_in_session, persist_current_authenticated_bundle};
    use crate::evidence::{StoredRunRecord, StoredTraceAuthority, store_trace_authority};
    use crate::formal_authority::{
        CompilerInputRequest, EmptyRootAuthorization, FormalRegistry, FrozenCompilerProfile,
        HOST_SCHEMA, PROFILE_SCHEMA, PROVIDER_SCHEMA, ROOT_SCHEMA, RegisteredExternalProvider,
        RegisteredFormalHost, empty_root_strategy,
    };
    use crate::optimization::StageDependency;
    use crate::service_registration::{
        ServiceRegisterRequest, parse_service_register_request, registration_record,
        transport_code_digest,
    };
    use evo_core::Strategy;
    use evo_core::contract::{
        HostCapabilities, ImproverPatch, PatchOp, Profile, SkillPatch, SkillSnapshot,
        SystemSnapshot,
    };
    use evo_core::evaluation::config_precedence_generator::build_descriptive_catalog;
    use evo_core::evidence::{ExecutionAttestation, TaskOrigin};
    use evo_core::optimization::{OptimizationTrace, TraceOutcome};
    use evo_core::routing::SamplingProfile;
    use evo_storage::budget::{RootBudgetAuthorization, parse_root_budget_amend};
    use evo_storage::routing::{ServiceRegistration, parse_routing_bind_request};
    use evo_storage::sqlx;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct UnitLoopback {
        endpoint: String,
        hits: Arc<AtomicUsize>,
    }

    impl UnitLoopback {
        fn spawn(reply: String) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!(
                "http://{}/v1/chat/completions",
                listener.local_addr().unwrap()
            );
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_srv = hits.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let mut stream = stream.unwrap();
                    let mut bytes = Vec::new();
                    let mut buf = [0u8; 4096];
                    let raw = loop {
                        let n = stream.read(&mut buf).unwrap_or(0);
                        bytes.extend_from_slice(&buf[..n]);
                        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&bytes[..pos]);
                            let len = head
                                .lines()
                                .filter_map(|l| l.split_once(':'))
                                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            let start = pos + 4;
                            if bytes.len() >= start + len {
                                break bytes[start..start + len].to_vec();
                            }
                        }
                        if n == 0 {
                            return;
                        }
                    };
                    let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                    let count = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let model = parsed["model"].as_str().unwrap();
                    let body = json!({
                        "id": format!("unit-dev-{count}"),
                        "model": model,
                        "choices": [{"message": {"content": &reply}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                    })
                    .to_string();
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                }
            });
            Self { endpoint, hits }
        }

        fn count(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    struct UnitWorld {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        store: Store,
        admin: Context,
        executor: Context,
        control: ModelControl,
        root: RootBudgetRecord,
        request: DevelopmentRunRequest,
        bundles: Box<ModelBundles>,
        transport: RoutedServiceTransport,
    }

    fn make_service_registration(
        service_id: &str,
        endpoint: &str,
        model: &str,
        sampling: &str,
    ) -> ServiceRegistration {
        let ServiceRegisterRequest::Register(desc) = parse_service_register_request(&json!({
            "request_key": format!("reg-{service_id}"),
            "service_id": service_id,
            "protocol": "chat_completions_nonstream_v1",
            "endpoint": endpoint,
            "model": model,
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
            "sampling_support": [sampling],
            "declared_default_effort": null,
        }))
        .unwrap() else {
            panic!("registration expected")
        };
        let rec = registration_record("n", &desc, &transport_code_digest()).unwrap();
        ServiceRegistration {
            registration_json: rec.registration_json,
            registration_digest: rec.registration_digest,
            model_digest: rec.model_digest,
            retired: false,
        }
    }

    impl UnitWorld {
        async fn open(endpoint: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("unit-model.sqlite3");
            let store = Store::open(&path).await.unwrap();
            let admin = Context::new("n", "fixture-admin", Role::Admin).unwrap();
            let host_ctx = Context::new("n", "host", Role::Host).unwrap();
            let executor = Context::new("n", "dev-executor", Role::Worker).unwrap();
            let env = hash(b"unit-env");
            let caps = HostCapabilities {
                available: BTreeSet::new(),
                granted: BTreeSet::new(),
            };
            let snapshot = SystemSnapshot {
                schema_version: "rsia.system_snapshot.v1".into(),
                profile_id: "unit-profile".into(),
                host_id: "unit-host".into(),
                host_version: "v1".into(),
                model_id: "unit-model".into(),
                tools: vec![],
                mandatory_context_digest: hash(b"ctx"),
            };
            let host_reg = RegisteredFormalHost {
                id: "unit-host-reg".into(),
                schema_version: HOST_SCHEMA.into(),
                namespace: "n".into(),
                host_id: snapshot.host_id.clone(),
                host_version: snapshot.host_version.clone(),
                code_digest: hash(b"code"),
                grader_code_digest: hash(b"grader"),
                host_uid: 10001,
                grader_uid: 10002,
                administrator_uid: 10003,
                host_workspace: "/unavailable/host".into(),
                grader_workspace: "/unavailable/grader".into(),
                grader_credential_environment_key: "RSIA_FIXTURE_UNAVAILABLE_KEY".into(),
                host_principal: hash(b"hp"),
                grader_principal: hash(b"gp"),
                administrator_principal: hash(b"ap"),
                worker_principal: hash(b"wp"),
                credential_binding_digest: hash(b"cb"),
                isolated_workspace_digest: hash(b"hw"),
                grader_workspace_digest: hash(b"gw"),
                snapshot: snapshot.clone(),
                capabilities: caps.clone(),
                host_surface_digest: hash(b"hs"),
                adapter_digest: hash(b"ad"),
                authorized_by: "fixture-admin".into(),
            };
            let provider = RegisteredExternalProvider {
                id: "unit-provider".into(),
                schema_version: PROVIDER_SCHEMA.into(),
                namespace: "n".into(),
                host_registration_id: host_reg.id.clone(),
                endpoint: "https://fixture.invalid/v1/chat/completions".into(),
                provider_model: "unit-model".into(),
                model_digest: hash(b"unit-model"),
                transport_code_digest: host_reg.code_digest.clone(),
                credential_environment_key: "RSIA_FIXTURE_UNAVAILABLE_KEY".into(),
                credential_principal: host_reg.host_principal.clone(),
                currency: "USD".into(),
                pricing_version: "unit-price-v1".into(),
                input_micros_per_million_tokens: 1,
                output_micros_per_million_tokens: 1,
                max_output_tokens: 256,
                authorized_by: "fixture-admin".into(),
            };
            let baseline = SkillSnapshot {
                content: "old".into(),
                applicability: "applies".into(),
                counterexample: "counter".into(),
                required_capabilities: vec![],
                dependencies: vec![],
            };
            let frozen = FrozenCompilerProfile {
                id: "unit-profile-reg".into(),
                schema_version: PROFILE_SCHEMA.into(),
                namespace: "n".into(),
                profile_id: "unit-profile".into(),
                version: 1,
                host_registration_id: host_reg.id.clone(),
                provider_registration_id: provider.id.clone(),
                resource_instrumentation_id: None,
                system_snapshot: snapshot,
                capabilities: caps.clone(),
                environment_digest: env.clone(),
                baseline_skill: baseline.clone(),
                baseline_strategy: Strategy::default(),
                dependencies: vec![],
                purpose: Purpose::Development,
                application_order: vec!["mandatory_context".into(), "skill".into(), "task".into()],
                authorized_by: "fixture-admin".into(),
            };
            let empty_root = EmptyRootAuthorization {
                id: "unit-empty-root".into(),
                schema_version: ROOT_SCHEMA.into(),
                namespace: "n".into(),
                profile_registration_id: frozen.id.clone(),
                profile_digest: fingerprint(&frozen).unwrap(),
                host_registration_id: host_reg.id.clone(),
                skill: SkillSnapshot::empty(),
                strategy: empty_root_strategy(),
                authorized_by: "fixture-admin".into(),
            };
            FormalRegistry::register_host(&admin, &store, host_reg)
                .await
                .unwrap();
            FormalRegistry::register_provider(&admin, &store, provider)
                .await
                .unwrap();
            FormalRegistry::freeze_profile(&admin, &store, frozen.clone())
                .await
                .unwrap();
            FormalRegistry::authorize_empty_root(&admin, &store, empty_root.clone())
                .await
                .unwrap();

            let profile = Profile {
                id: "unit-profile".into(),
                evolution_enabled: true,
                parent_digest: empty_root.digest().unwrap(),
                baseline_digest: frozen.baseline_digest().unwrap(),
            };
            let compiler = CompilerInputRequest {
                profile,
                search_parent: empty_root.skill.clone(),
                baseline,
                search_parent_strategy: empty_root.strategy.clone(),
                expected_parent_strategy_digest: None,
                baseline_strategy: Strategy::default(),
                capabilities: caps,
                environment_digest: env.clone(),
                purpose: Purpose::Development,
                revoke_watermark: 1,
            };
            store_trace_authority(
                &store,
                &host_ctx,
                &StoredTraceAuthority {
                    schema_version: "rsia.optimization.source.v1".into(),
                    record: StoredRunRecord {
                        id: "run-unit-1".into(),
                        body: b"run-unit-1".to_vec(),
                        parent_family: "family-a".into(),
                        task_origin: TaskOrigin::TrustedRun,
                        execution_attestation: ExecutionAttestation::TrustedHost,
                        purpose: Purpose::Development,
                    },
                    trace: OptimizationTrace {
                        run_id: "run-unit-1".into(),
                        parent_family: "family-a".into(),
                        source_digest: hash(b"run-unit-1"),
                        purpose: Purpose::Development,
                        outcome: TraceOutcome::Success,
                        diagnosis: None,
                        excerpt: "run-unit-1".into(),
                        seed: 1,
                    },
                    excerpt_start: 0,
                    excerpt_end: 10,
                },
            )
            .await
            .unwrap();
            let mut s = store.session().await.unwrap();
            s.bump_watermark(&admin, &hash(b"wm-1")).await.unwrap();
            let parent_bundle = compile_current_in_session(
                &mut s,
                &admin,
                &compiler,
                &SkillPatch::default(),
                &ImproverPatch::default(),
            )
            .await
            .unwrap();
            persist_current_authenticated_bundle(&mut s, &admin, &compiler, &parent_bundle)
                .await
                .unwrap();
            let candidate_bundle = compile_current_in_session(
                &mut s,
                &admin,
                &compiler,
                &SkillPatch {
                    content: PatchOp::Set {
                        value: "config_precedence.v1: highest_layer_first".into(),
                    },
                    dependencies: PatchOp::Set {
                        value: vec!["run-unit-1".into()],
                    },
                    ..Default::default()
                },
                &ImproverPatch::default(),
            )
            .await
            .unwrap();
            persist_current_authenticated_bundle(&mut s, &admin, &compiler, &candidate_bundle)
                .await
                .unwrap();

            let dev_reg = make_service_registration(
                "svc-dev",
                endpoint,
                "unit-dev-model",
                "temperature_zero_v1",
            );
            s.insert_service_registration(
                &admin,
                "svc-dev",
                &dev_reg.registration_json,
                &dev_reg.registration_digest,
                "reg-svc-dev",
                &hash(b"reg-svc-dev"),
                1,
            )
            .await
            .unwrap();
            s.commit().await.unwrap();

            store
                .authorize_root_budget(
                    &admin,
                    &RootBudgetAuthorization {
                        root_budget_id: "unit-root".into(),
                        billing_scope: "unit-scope".into(),
                        allowed_namespaces: vec!["n".into()],
                        currency: "USD".into(),
                        pricing_version: "unit-price-v1".into(),
                        payment_subject: "fixture-only".into(),
                        authorization_receipt_digest: hash(b"auth"),
                        per_call_cap_micros: 100_000,
                        total_limit_micros: 1_000_000,
                        created_at: 1,
                    },
                )
                .await
                .unwrap();

            let selector = json!({
                "template": "F",
                "layer_count": 2,
                "key_type": "B",
                "placement": "E",
                "seed": 1,
            });
            let (desc_profile, materials) = build_descriptive_catalog().unwrap();
            let case = generate_case(parse_case_selector(&selector).unwrap()).unwrap();
            let cluster_id = desc_profile
                .registered_cluster_id_against(&materials, case.task_id())
                .unwrap();
            let control_rec = ModelProjectionControlV1::registered(
                "unit-control",
                "n",
                "unit-scope",
                "unit-root",
                "dev-executor",
                "dev-grader",
                "optimizer",
                "unit-manifest",
                vec![ModelProjectionTaskV1::registered(cluster_id, selector).unwrap()],
                env.clone(),
                hash(b"rules"),
                hash(b"tools"),
                vec!["run-unit-1".into()],
                1,
            )
            .unwrap();
            register_model_projection_control(&admin, &store, control_rec.clone())
                .await
                .unwrap();

            let request = DevelopmentRunRequest {
                request_id: "unit-req-1".into(),
                namespace: "n".into(),
                purpose: Purpose::Development,
                episode_id: "unit-episode-1".into(),
                step: 1,
                attempt: 1,
                manifest: control_rec.manifest().unwrap(),
                parent_bundle_digest: parent_bundle.digest,
                candidate_bundle_digest: candidate_bundle.digest,
                environment_digest: env,
                grader_digest: model_projection_grader_digest().unwrap(),
                rules_digest: hash(b"rules"),
                tools_digest: hash(b"tools"),
                revoke_watermark: 1,
                idempotency_key: "unit-req-1".into(),
            };
            let prepared = StageFact {
                schema_version: OPTIMIZATION_STAGE_FACT_SCHEMA.into(),
                artifact_id: String::new(),
                namespace: request.namespace.clone(),
                episode_id: request.episode_id.clone(),
                step: request.step,
                attempt: request.attempt,
                stage: OptimizationJournalStage::Development,
                kind: StageFactKind::DevelopmentRequestPrepared,
                request_id: request.request_id.clone(),
                input_digest: request.manifest.digest.clone(),
                output_digest: None,
                dependencies: vec![
                    StageDependency {
                        kind: "bundle".into(),
                        id: request.parent_bundle_digest.clone(),
                    },
                    StageDependency {
                        kind: "bundle".into(),
                        id: request.candidate_bundle_digest.clone(),
                    },
                    StageDependency {
                        kind: "environment".into(),
                        id: request.environment_digest.clone(),
                    },
                    StageDependency {
                        kind: "grader".into(),
                        id: request.grader_digest.clone(),
                    },
                ],
                payload: serde_json::to_value(&request).unwrap(),
            }
            .seal()
            .unwrap();
            let mut s = store.session().await.unwrap();
            s.put(
                &admin,
                "artifact",
                &prepared.artifact_id,
                admin.actor(),
                &prepared,
            )
            .await
            .unwrap();
            let control = need_model_control(&mut s, &executor, "unit-control")
                .await
                .unwrap();
            let root = s
                .root_budget(&executor, "unit-scope")
                .await
                .unwrap()
                .unwrap();
            let bundles = load_bundles(&mut s, &executor, &control, &request)
                .await
                .unwrap();
            s.commit().await.unwrap();

            let transport = RoutedServiceTransport::new(
                "n",
                &dev_reg,
                SamplingProfile::TemperatureZeroV1,
                "unit-price-v1",
            )
            .unwrap();
            Self {
                _dir: dir,
                path,
                store,
                admin,
                executor,
                control,
                root,
                request,
                bundles,
                transport,
            }
        }

        async fn reserve_parent(
            &self,
        ) -> (
            Box<ModelProjectionExecutionRequestV1>,
            DevelopmentChatPayload,
            BudgetCallRecord,
            BudgetCallFence,
        ) {
            let task = &self.control.record.tasks[0];
            let case = &self.control.cases[0];
            let (frozen, wire) = freeze_request(
                &self.control,
                &self.request,
                &self.bundles,
                task,
                case,
                DevelopmentSide::Parent,
                &self.transport,
            )
            .unwrap();
            let now = evo_core::now().unwrap();
            let call = reserve_side(
                &self.store,
                &self.executor,
                &self.control,
                &self.root,
                &self.request,
                (task, case, DevelopmentSide::Parent),
                &frozen,
                &wire,
                &self.transport,
                180,
                now,
                DispatchAuthority::default(),
            )
            .await
            .unwrap();
            let fence = BudgetCallFence {
                billing_scope: call.billing_scope.clone(),
                call_id: call.call_id.clone(),
                actual_input_digest: call.actual_input_digest.clone(),
                lease_token: call.lease_token.clone(),
                lease_epoch: call.lease_epoch,
                now,
            };
            (frozen, wire, call, fence)
        }

        async fn snapshot(&self) -> (i64, i64, i64) {
            let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", self.path.display()))
                .await
                .unwrap();
            let calls: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM root_budget_calls WHERE billing_scope = 'unit-scope'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            let (spent, reserved): (i64, i64) = sqlx::query_as(
                "SELECT spent_micros, reserved_micros FROM root_budgets WHERE billing_scope = 'unit-scope'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            pool.close().await;
            (calls, spent, reserved)
        }

        async fn call_state(&self, call_id: &str) -> (String, Option<String>) {
            let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", self.path.display()))
                .await
                .unwrap();
            let row: (String, Option<String>) = sqlx::query_as(
                "SELECT state, terminal_reason FROM root_budget_calls \
                 WHERE billing_scope = 'unit-scope' AND call_id = ?",
            )
            .bind(call_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            pool.close().await;
            row
        }
    }

    #[tokio::test]
    async fn pre_dispatch_worst_case_exceeds_reserved_releases_cleanly() {
        let srv = UnitLoopback::spawn("ANSWER: unused".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let (_frozen, wire, call, fence) = w.reserve_parent().await;
        // Shrink only the call's reserved_micros below worst-case while root cap stays 100_000.
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", w.path.display()))
            .await
            .unwrap();
        sqlx::query("UPDATE root_budget_calls SET reserved_micros = 500 WHERE call_id = ?")
            .bind(&call.call_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE root_budgets SET reserved_micros = 500 WHERE billing_scope = 'unit-scope'",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let err = begin_model_dispatch(
            &w.store,
            &w.executor,
            &w.control,
            &w.request,
            (
                &w.control.record.tasks[0],
                &w.control.cases[0],
                DevelopmentSide::Parent,
            ),
            &call,
            &fence,
            &wire,
            &w.transport,
            DispatchAuthority::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
            "{err:?}"
        );
        assert_eq!(srv.count(), 0);
        assert_eq!(w.snapshot().await, (1, 0, 0));
        assert_eq!(
            w.call_state(&call.call_id).await,
            (
                "released".into(),
                Some("development_pre_dispatch_v1.configuration_mismatch".into())
            )
        );
    }

    #[tokio::test]
    async fn pre_dispatch_per_call_cap_shrunk_releases_cleanly() {
        let srv = UnitLoopback::spawn("ANSWER: unused".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let (_frozen, wire, call, fence) = w.reserve_parent().await;

        // Shrink per_call_cap to 50_000 (still > worst-case, but < reserved_micros 100_000).
        let amend = parse_root_budget_amend(&json!({
            "request_key": "shrink-cap-unit",
            "billing_scope": "unit-scope",
            "reason": "tighten",
            "new_per_call_cap_micros": 50_000,
        }))
        .unwrap();
        let mut s = w.store.session().await.unwrap();
        s.amend_root_budget(&w.admin, &amend, 2).await.unwrap();
        s.commit().await.unwrap();

        let err = begin_model_dispatch(
            &w.store,
            &w.executor,
            &w.control,
            &w.request,
            (
                &w.control.record.tasks[0],
                &w.control.cases[0],
                DevelopmentSide::Parent,
            ),
            &call,
            &fence,
            &wire,
            &w.transport,
            DispatchAuthority::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
            "{err:?}"
        );
        assert_eq!(srv.count(), 0);
        assert_eq!(w.snapshot().await, (1, 0, 0));
        assert_eq!(
            w.call_state(&call.call_id).await,
            (
                "released".into(),
                Some("development_pre_dispatch_v1.configuration_mismatch".into())
            )
        );
    }

    #[tokio::test]
    async fn pre_dispatch_service_retired_after_reservation_releases_cleanly() {
        let srv = UnitLoopback::spawn("ANSWER: unused".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let (_frozen, wire, call, fence) = w.reserve_parent().await;

        let mut s = w.store.session().await.unwrap();
        s.retire_service_registration(
            &w.admin,
            "svc-dev",
            "retire-after-reserve",
            &hash(b"retire-after-reserve"),
            2,
        )
        .await
        .unwrap();
        s.commit().await.unwrap();

        let err = begin_model_dispatch(
            &w.store,
            &w.executor,
            &w.control,
            &w.request,
            (
                &w.control.record.tasks[0],
                &w.control.cases[0],
                DevelopmentSide::Parent,
            ),
            &call,
            &fence,
            &wire,
            &w.transport,
            DispatchAuthority::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref code) if code == "routing_service_retired"),
            "{err:?}"
        );
        assert_eq!(srv.count(), 0);
        assert_eq!(w.snapshot().await, (1, 0, 0));
        assert_eq!(
            w.call_state(&call.call_id).await,
            (
                "released".into(),
                Some("development_pre_dispatch_v1.routing_service_retired".into())
            )
        );
    }

    #[tokio::test]
    async fn pre_dispatch_source_revoked_and_tampered_call_ref_releases_cleanly() {
        // 1. Source tombstone written after reservation before dispatch -> released cleanly.
        let srv1 = UnitLoopback::spawn("ANSWER: unused".into());
        let w1 = UnitWorld::open(&srv1.endpoint).await;
        let (_frozen, wire, call, fence) = w1.reserve_parent().await;
        let mut s = w1.store.session().await.unwrap();
        s.put(
            &w1.admin,
            "tombstone",
            "run-unit-1",
            w1.admin.actor(),
            &json!({"revoked": true}),
        )
        .await
        .unwrap();
        s.commit().await.unwrap();

        let err1 = begin_model_dispatch(
            &w1.store,
            &w1.executor,
            &w1.control,
            &w1.request,
            (
                &w1.control.record.tasks[0],
                &w1.control.cases[0],
                DevelopmentSide::Parent,
            ),
            &call,
            &fence,
            &wire,
            &w1.transport,
            DispatchAuthority::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err1, Error::Forbidden), "{err1:?}");
        assert_eq!(srv1.count(), 0);
        assert_eq!(w1.snapshot().await, (1, 0, 0));
        assert_eq!(
            w1.call_state(&call.call_id).await,
            (
                "released".into(),
                Some("development_pre_dispatch_v1.compiler_inputs_changed".into())
            )
        );

        // 2. BudgetCallRef missing/tampered -> require_call_sources releases reservation cleanly.
        let srv2 = UnitLoopback::spawn("ANSWER: unused".into());
        let w2 = UnitWorld::open(&srv2.endpoint).await;
        let (_frozen2, wire2, call2, fence2) = w2.reserve_parent().await;
        let ref_id = budget_call_ref_id(&w2.executor, "unit-scope", &call2.call_id).unwrap();
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", w2.path.display()))
            .await
            .unwrap();
        sqlx::query("DELETE FROM objects WHERE kind = 'artifact' AND id = ?")
            .bind(&ref_id)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let err2 = begin_model_dispatch(
            &w2.store,
            &w2.executor,
            &w2.control,
            &w2.request,
            (
                &w2.control.record.tasks[0],
                &w2.control.cases[0],
                DevelopmentSide::Parent,
            ),
            &call2,
            &fence2,
            &wire2,
            &w2.transport,
            DispatchAuthority::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err2, Error::Conflict(ref msg) if msg == "development source closure mismatch"),
            "{err2:?}"
        );
        assert_eq!(srv2.count(), 0);
        assert_eq!(w2.snapshot().await, (1, 0, 0));
        assert_eq!(w2.call_state(&call2.call_id).await.0, "released");
    }

    #[tokio::test]
    async fn frozen_digest_changed_refuses_reserve_and_releases_pre_dispatch() {
        let srv = UnitLoopback::spawn("ANSWER: unused".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let task = &w.control.record.tasks[0];
        let case = &w.control.cases[0];

        // 1. Tampered frozen request refused at reserve_side -> 0 reservations, 0 sends.
        let (mut tampered, wire) = freeze_request(
            &w.control,
            &w.request,
            &w.bundles,
            task,
            case,
            DevelopmentSide::Parent,
            &w.transport,
        )
        .unwrap();
        tampered.wire_payload_digest = hash(b"tampered-wire-digest");
        let err_res = reserve_side(
            &w.store,
            &w.executor,
            &w.control,
            &w.root,
            &w.request,
            (task, case, DevelopmentSide::Parent),
            &tampered,
            &wire,
            &w.transport,
            180,
            evo_core::now().unwrap(),
            DispatchAuthority::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err_res, Error::Conflict(ref code) if code == "development_projection_mismatch"),
            "{err_res:?}"
        );
        assert_eq!(srv.count(), 0);
        assert_eq!(w.snapshot().await, (0, 0, 0));

        // 2. Valid reservation, then recomputed frozen digest differs at begin_model_dispatch ->
        // releases reservation cleanly with 0 sends.
        let (_frozen, wire, call, fence) = w.reserve_parent().await;
        let alt_reg = make_service_registration(
            "svc-dev",
            &srv.endpoint,
            "unit-dev-model",
            "vendor_default_v1",
        );
        let alt_transport = RoutedServiceTransport::new(
            "n",
            &alt_reg,
            SamplingProfile::VendorDefaultV1,
            "unit-price-v1",
        )
        .unwrap();
        let err_disp = begin_model_dispatch(
            &w.store,
            &w.executor,
            &w.control,
            &w.request,
            (task, case, DevelopmentSide::Parent),
            &call,
            &fence,
            &wire,
            &alt_transport,
            DispatchAuthority::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err_disp, Error::Conflict(ref code) if code == "development_projection_mismatch"),
            "{err_disp:?}"
        );
        assert_eq!(srv.count(), 0);
        assert_eq!(w.snapshot().await, (1, 0, 0));
        assert_eq!(
            w.call_state(&call.call_id).await,
            (
                "released".into(),
                Some("development_pre_dispatch_v1.compiler_inputs_changed".into())
            )
        );
    }

    #[tokio::test]
    async fn not_new_dispatch_extracts_settled_output_without_second_send() {
        let srv = UnitLoopback::spawn("ANSWER: unit-ok".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let task = &w.control.record.tasks[0];
        let case = &w.control.cases[0];
        let (_frozen, wire, call, fence) = w.reserve_parent().await;
        let now = evo_core::now().unwrap();

        // First dispatch: new_dispatch == true -> sends once and settles to Finalized.
        let (d1, f1) = begin_model_dispatch(
            &w.store,
            &w.executor,
            &w.control,
            &w.request,
            (task, case, DevelopmentSide::Parent),
            &call,
            &fence,
            &wire,
            &w.transport,
            DispatchAuthority::default(),
        )
        .await
        .unwrap();
        assert!(d1.new_dispatch);
        let out1 = complete_dispatched_side(
            &w.store,
            &w.executor,
            &w.request,
            task,
            DevelopmentSide::Parent,
            &d1,
            &f1,
            &wire,
            &w.transport,
            now,
            DispatchAuthority::default(),
        )
        .await
        .unwrap();
        assert_eq!(out1, "ANSWER: unit-ok");
        assert_eq!(srv.count(), 1);
        let snap_after_first = w.snapshot().await;

        // Second call using the pre-dispatch `Reserved` snapshot -> begin_budget_dispatch_typed
        // returns new_dispatch == false, and complete_dispatched_side MUST extract settled output
        // without sending a second HTTP request.
        let (d2, f2) = begin_model_dispatch(
            &w.store,
            &w.executor,
            &w.control,
            &w.request,
            (task, case, DevelopmentSide::Parent),
            &call,
            &fence,
            &wire,
            &w.transport,
            DispatchAuthority::default(),
        )
        .await
        .unwrap();
        assert!(!d2.new_dispatch);
        let out2 = complete_dispatched_side(
            &w.store,
            &w.executor,
            &w.request,
            task,
            DevelopmentSide::Parent,
            &d2,
            &f2,
            &wire,
            &w.transport,
            now,
            DispatchAuthority::default(),
        )
        .await
        .unwrap();
        assert_eq!(out2, "ANSWER: unit-ok");
        assert_eq!(
            srv.count(),
            1,
            "!new_dispatch must never send a second time"
        );
        assert_eq!(w.snapshot().await, snap_after_first);
    }

    #[tokio::test]
    async fn verify_management_budget_call_rejects_control_digest_mismatch() {
        let srv = UnitLoopback::spawn("ANSWER: unit-ok".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let (_frozen, _wire, mut call, _fence) = w.reserve_parent().await;

        // Valid call passes verify_management_budget_call.
        let mut s = w.store.session().await.unwrap();
        verify_management_budget_call(&mut s, &w.executor, &call, &w.request)
            .await
            .unwrap();

        // Tampering control_digest inside the request artifact is rejected.
        let mut original: ModelProjectionExecutionRequestV1 =
            serde_json::from_str(&call.request_artifact.as_ref().unwrap().body).unwrap();
        original.control_digest = hash(b"tampered-control-digest");
        let new_art =
            BudgetArtifact::from_serializable(REGISTERED_EXECUTION_REQUEST_SCHEMA, &original)
                .unwrap();
        call.actual_input_digest = fingerprint(&original).unwrap();
        call.request_artifact = Some(new_art);
        let err = verify_management_budget_call(&mut s, &w.executor, &call, &w.request)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref code) if code == "management_optimization_origin_unknown"),
            "{err:?}"
        );
        s.commit().await.unwrap();
    }

    #[tokio::test]
    async fn pre_dispatch_routing_binding_changed_after_reservation_releases_cleanly() {
        let srv = UnitLoopback::spawn("ANSWER: unused".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let (_frozen, wire, call, fence) = w.reserve_parent().await;

        // Register a second active service and bind development_execution to it while
        // the original "svc-dev" remains active so only the pre-dispatch binding check fires.
        let alt_reg = make_service_registration(
            "svc-dev-alt",
            &srv.endpoint,
            "unit-alt-model",
            "temperature_zero_v1",
        );
        let mut stages = serde_json::Map::new();
        for stage in evo_core::routing::RoutingStage::ALL {
            let entry = if stage == RoutingStage::DevelopmentExecution {
                json!({"mode": "service", "service_id": "svc-dev-alt"})
            } else {
                json!({"mode": "none"})
            };
            stages.insert(stage.as_str().into(), entry);
        }
        let bind_req = parse_routing_bind_request(&json!({
            "request_key": "unit-rebind-dev-alt",
            "expected_current_binding_seq": 0,
            "policy": {
                "schema": "rsia.model_routing_policy.v1",
                "namespace": "n",
                "sampling_profile": "temperature_zero_v1",
                "stages": stages,
            },
        }))
        .unwrap();
        let mut s = w.store.session().await.unwrap();
        s.insert_service_registration(
            &w.admin,
            "svc-dev-alt",
            &alt_reg.registration_json,
            &alt_reg.registration_digest,
            "reg-svc-dev-alt",
            &hash(b"reg-svc-dev-alt"),
            2,
        )
        .await
        .unwrap();
        s.bind_routing_policy(&w.admin, &bind_req, &transport_code_digest(), 3)
            .await
            .unwrap();
        s.commit().await.unwrap();

        let err = begin_model_dispatch(
            &w.store,
            &w.executor,
            &w.control,
            &w.request,
            (
                &w.control.record.tasks[0],
                &w.control.cases[0],
                DevelopmentSide::Parent,
            ),
            &call,
            &fence,
            &wire,
            &w.transport,
            DispatchAuthority::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
            "{err:?}"
        );
        assert_eq!(srv.count(), 0);
        assert_eq!(w.snapshot().await, (1, 0, 0));
        assert_eq!(
            w.call_state(&call.call_id).await,
            (
                "released".into(),
                Some("development_pre_dispatch_v1.configuration_mismatch".into())
            )
        );
    }

    #[tokio::test]
    async fn pre_dispatch_root_budget_pricing_currency_or_id_changed_releases_cleanly() {
        for (label, sql) in [
            (
                "pricing_version",
                "UPDATE root_budgets SET pricing_version = 'unit-price-v2' WHERE billing_scope = 'unit-scope'",
            ),
            (
                "currency",
                "UPDATE root_budgets SET currency = 'EUR' WHERE billing_scope = 'unit-scope'",
            ),
            (
                "root_budget_id",
                "UPDATE root_budgets SET root_budget_id = 'other-unit-root' WHERE billing_scope = 'unit-scope'",
            ),
        ] {
            let srv = UnitLoopback::spawn("ANSWER: unused".into());
            let w = UnitWorld::open(&srv.endpoint).await;
            let (_frozen, wire, call, fence) = w.reserve_parent().await;

            let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", w.path.display()))
                .await
                .unwrap();
            sqlx::query(sql).execute(&pool).await.unwrap();
            pool.close().await;

            let err = begin_model_dispatch(
                &w.store,
                &w.executor,
                &w.control,
                &w.request,
                (
                    &w.control.record.tasks[0],
                    &w.control.cases[0],
                    DevelopmentSide::Parent,
                ),
                &call,
                &fence,
                &wire,
                &w.transport,
                DispatchAuthority::default(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
                "case {label}: expected configuration_mismatch, got {err:?}"
            );
            assert_eq!(srv.count(), 0, "case {label}: must not dispatch");
            assert_eq!(
                w.snapshot().await,
                (1, 0, 0),
                "case {label}: reservation must be released back to zero"
            );
            assert_eq!(
                w.call_state(&call.call_id).await,
                (
                    "released".into(),
                    Some("development_pre_dispatch_v1.configuration_mismatch".into())
                ),
                "case {label}: terminal_reason must record pre-dispatch release"
            );
        }
    }

    #[tokio::test]
    async fn pre_dispatch_serve_actor_policy_revoked_after_reservation_releases_cleanly() {
        use crate::dispatch::{ServeActorPolicy, verify_serve_actor_policy_in_session};
        use crate::formal_authority::{
            HOST_SCHEMA_V2, PRINCIPALS_SCHEMA, RegisteredFormalHostV2, RegisteredPrincipal,
            RegisteredPrincipalSet, content_digest,
        };

        let srv = UnitLoopback::spawn("ANSWER: unused".into());
        let w = UnitWorld::open(&srv.endpoint).await;

        // Seed a live formal V2 host + principal set observation so the serve actor policy
        // is valid before reservation.
        let grader = Context::new("n", "unit-formal-grader", Role::Evaluator).unwrap();
        let mut host_v2: RegisteredFormalHostV2 = serde_json::from_value(json!({
            "id": "",
            "schema_version": HOST_SCHEMA_V2,
            "namespace": "n",
            "host_id": "unit-formal-v2-host",
            "host_version": "1.0.0",
            "code_digest": "a".repeat(64),
            "grader_code_digest": "b".repeat(64),
            "host_uid": 20001,
            "grader_uid": 20002,
            "administrator_uid": 20003,
            "host_workspace": "/unavailable/unit-host",
            "grader_workspace": "/unavailable/unit-grader",
            "grader_credential_environment_key": "RSIA_UNIT_UNAVAILABLE_GRADER_KEY",
            "host_principal": hash(b"unit-v2-hp"),
            "grader_principal": hash(b"unit-v2-gp"),
            "administrator_principal": hash(b"unit-v2-ap"),
            "worker_principal": hash(b"unit-v2-wp"),
            "credential_binding_digest": "0".repeat(64),
            "isolated_workspace_digest": hash(b"/unavailable/unit-host"),
            "grader_workspace_digest": hash(b"/unavailable/unit-grader"),
            "snapshot": {
                "schema_version": "rsia.system_snapshot.v3",
                "profile_id": "unit-profile",
                "host_id": "unit-formal-v2-host",
                "host_version": "1.0.0",
                "model_id": "disabled",
                "mandatory_context_digest": "c".repeat(64),
                "tools": [],
                "tool_source": evo_core::model_protocol::registered_chat_wire_v1_tool_source(),
            },
            "capabilities": {"available": [], "granted": []},
            "host_surface_digest": "d".repeat(64),
            "adapter_digest": "e".repeat(64),
            "authorized_by": w.admin.actor(),
        }))
        .unwrap();
        let mut set = RegisteredPrincipalSet {
            id: String::new(),
            schema_version: PRINCIPALS_SCHEMA.into(),
            namespace: "n".into(),
            host_registration_id: String::new(),
            version: 1,
            host: RegisteredPrincipal {
                uid: host_v2.host_uid,
                actor: "unit-host-actor".into(),
                principal: host_v2.host_principal.clone(),
                credential_digest: hash(b"unit-host-secret-32-bytes-min!!!"),
            },
            grader: RegisteredPrincipal {
                uid: host_v2.grader_uid,
                actor: grader.actor().into(),
                principal: host_v2.grader_principal.clone(),
                credential_digest: hash(b"unit-grader-secret-32-bytes-min!"),
            },
            administrator: RegisteredPrincipal {
                uid: host_v2.administrator_uid,
                actor: w.admin.actor().into(),
                principal: host_v2.administrator_principal.clone(),
                credential_digest: hash(b"unit-admin-secret-32-bytes-min!!"),
            },
            worker: RegisteredPrincipal {
                uid: 20004,
                actor: "unit-formal-worker".into(),
                principal: host_v2.worker_principal.clone(),
                credential_digest: hash(b"unit-worker-secret-32-bytes-min!"),
            },
        };
        host_v2.credential_binding_digest = set.credential_binding_digest_v2().unwrap();
        host_v2.id = host_v2.recompute_id().unwrap();
        set.host_registration_id = host_v2.id.clone();
        set.id = format!("formal-principals-{}", host_v2.id);
        set.validate_complete_host(&host_v2).unwrap();
        let obs = json!({
            "id": set.id,
            "schema_version": "rsia.formal_principal_set_observation.v1",
            "namespace": "n",
            "host_digest": fingerprint(&host_v2).unwrap(),
            "principals": set,
            "grader_pid": 42,
            "grader_uid": host_v2.grader_uid,
            "grader_executable_digest": host_v2.grader_code_digest,
            "grader_workspace": host_v2.grader_workspace,
        });
        let policy = ServeActorPolicy {
            dev_bootstrap_enabled: false,
            proposer_actor: "unit-formal-worker".into(),
            executor_actor: "rsia-engine-dev-executor".into(),
            grader_actor: "rsia-engine-dev-grader".into(),
        };
        {
            let mut s = w.store.session().await.unwrap();
            s.put(&w.admin, "artifact", &host_v2.id, w.admin.actor(), &host_v2)
                .await
                .unwrap();
            let host_op = format!(
                "formal.admin.content.v1.{}",
                fingerprint(&("n", "artifact", host_v2.id.as_str())).unwrap()
            );
            let host_ent = fingerprint(&(
                "n",
                "artifact",
                host_v2.id.as_str(),
                content_digest(&host_v2).unwrap(),
            ))
            .unwrap();
            s.audit(&w.admin, &host_op, &host_ent).await.unwrap();
            s.put(&w.admin, "artifact", &set.id, w.admin.actor(), &obs)
                .await
                .unwrap();
            let obs_fp = fingerprint(&("n", "artifact", set.id.as_str())).unwrap();
            let obs_ent = fingerprint(&(
                "n",
                "artifact",
                set.id.as_str(),
                content_digest(&obs).unwrap(),
            ))
            .unwrap();
            s.audit(
                &w.admin,
                &format!("formal.admin.content.v1.{obs_fp}"),
                &obs_ent,
            )
            .await
            .unwrap();
            s.audit(
                &grader,
                &format!("formal.evaluator.content.v1.{obs_fp}"),
                &obs_ent,
            )
            .await
            .unwrap();
            assert!(
                verify_serve_actor_policy_in_session(&mut s, &w.executor, &policy)
                    .await
                    .unwrap(),
                "serve actor policy must be live before reservation"
            );
            s.commit().await.unwrap();
        }

        // Reserve parent call while execution identity is live, then revoke the principal
        // observation AFTER reservation and BEFORE begin_model_dispatch.
        let (_frozen, wire, call, fence) = w.reserve_parent().await;
        assert_eq!(w.snapshot().await, (1, 0, 100_000));
        {
            let mut s = w.store.session().await.unwrap();
            s.put(
                &w.admin,
                "tombstone",
                &set.id,
                w.admin.actor(),
                &json!({
                    "id": set.id,
                    "schema_version": evo_storage::lifecycle::REVOKE_TOMBSTONE_SCHEMA,
                    "source_kind": "artifact",
                    "reason": "revoked after reservation before dispatch",
                    "watermark_seq": 2,
                    "watermark_digest": hash(b"revoked-after-reserve"),
                    "created_at": 2,
                }),
            )
            .await
            .unwrap();
            assert!(
                !verify_serve_actor_policy_in_session(&mut s, &w.executor, &policy)
                    .await
                    .unwrap(),
                "serve actor policy must become invalid once principal observation is revoked"
            );
            s.commit().await.unwrap();
        }

        let err = begin_model_dispatch(
            &w.store,
            &w.executor,
            &w.control,
            &w.request,
            (
                &w.control.record.tasks[0],
                &w.control.cases[0],
                DevelopmentSide::Parent,
            ),
            &call,
            &fence,
            &wire,
            &w.transport,
            DispatchAuthority {
                claim: None,
                clock: None,
                serve_actor_policy: Some(&policy),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
            "expected configuration_mismatch when serve actor identity revoked pre-dispatch: {err:?}"
        );
        assert_eq!(srv.count(), 0, "revoked identity must send zero requests");
        assert_eq!(
            w.snapshot().await,
            (1, 0, 0),
            "pre-dispatch revocation must release the undispatched reservation"
        );
        assert_eq!(
            w.call_state(&call.call_id).await,
            (
                "released".into(),
                Some("development_pre_dispatch_v1.configuration_mismatch".into())
            )
        );
    }

    #[tokio::test]
    async fn reserve_side_refuses_when_step_control_source_run_is_revoked_at_matching_watermark() {
        let srv = UnitLoopback::spawn("ANSWER: unused".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let grader = Context::new("n", "dev-grader", Role::Evaluator).unwrap();

        // Build a step control whose `in_use_sources` run depends on a revoked upstream
        // artifact, and align `request.revoke_watermark` to the post-revocation watermark
        // so the watermark check alone passes and `require_step_sources_live_in_session`
        // MUST reject before any budget reservation is written.
        let step = crate::step_control::DevelopmentStepControlV1::build(
            "n",
            "unit-control",
            &w.control.digest,
            crate::step_control::StepControlOwner {
                kind: crate::step_control::StepOwnerKind::Job,
                id: "job-dev-revoked-src".into(),
            },
            &crate::step_control::StepSourceParts {
                run_ids: vec!["run-unit-1".into()],
                in_use_sources: vec!["run-dev-revoked-upstream".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let step_sid = storage_id(CONTROL_KIND, &step.id).unwrap();
        {
            let mut s = w.store.session().await.unwrap();
            s.put(
                &w.admin,
                "run",
                "run-dev-upstream-revoked",
                w.admin.actor(),
                &json!({ "id": "run-dev-upstream-revoked" }),
            )
            .await
            .unwrap();
            s.put(
                &w.admin,
                "run",
                "run-dev-revoked-upstream",
                w.admin.actor(),
                &json!({ "id": "run-dev-revoked-upstream" }),
            )
            .await
            .unwrap();
            s.put_edge(
                &w.admin,
                "run",
                "run-dev-revoked-upstream",
                "run",
                "run-dev-upstream-revoked",
            )
            .await
            .unwrap();
            s.put(
                &w.admin,
                "artifact",
                &step_sid,
                w.admin.actor(),
                &json!({
                    "schema_version": "rsia.typed_artifact_envelope.v1",
                    "id": step_sid,
                    "record_kind": CONTROL_KIND,
                    "payload": step,
                }),
            )
            .await
            .unwrap();
            s.commit().await.unwrap();
        }
        let revoked = evo_storage::lifecycle::LifecycleStore::begin_revoke(
            &w.admin,
            &w.store,
            evo_storage::lifecycle::TypedObjectRef {
                kind: "run".into(),
                id: "run-dev-upstream-revoked".into(),
            },
            "revoke-dev-step-source-upstream",
            50,
        )
        .await
        .unwrap();
        let mut req = w.request.clone();
        req.revoke_watermark = revoked.watermark_seq;

        let dev_reg = make_service_registration(
            "svc-dev",
            &srv.endpoint,
            "unit-dev-model",
            "temperature_zero_v1",
        );
        let transport = Arc::new(
            RoutedServiceTransport::new(
                "n",
                &dev_reg,
                SamplingProfile::TemperatureZeroV1,
                "unit-price-v1",
            )
            .unwrap(),
        );
        let runner = ModelProjectionDevelopmentRunner::with_result_clock(
            w.store.clone(),
            w.executor.clone(),
            grader,
            &step.id,
            60,
            transport,
            Arc::new(|| Ok(100)),
        )
        .unwrap();
        let err = runner
            .run(req)
            .await
            .expect_err("revoked step-control source run must refuse before reserving");
        assert!(
            matches!(err, Error::Conflict(ref code) if code == crate::step_control::SOURCE_REVOKED_CODE),
            "expected source_revoked, got {err:?}"
        );
        assert_eq!(srv.count(), 0);
        assert_eq!(w.snapshot().await, (0, 0, 0));
    }

    #[tokio::test]
    async fn runner_execute_side_rechecks_serve_actor_policy_on_existing_reserved_call_and_releases()
     {
        use crate::dispatch::ServeActorPolicy;

        let srv = UnitLoopback::spawn("ANSWER: unused".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let grader = Context::new("n", "dev-grader", Role::Evaluator).unwrap();

        // Pre-seed an undispatched `Reserved` parent development_execution call, so
        // `runner.run` reuses the existing reservation in `reserve_side` (skipping
        // `PreconditionMode::Reserve`) and reaches `execute_side` -> `begin_model_dispatch`.
        let (_frozen, _wire, call, _fence) = w.reserve_parent().await;
        assert_eq!(w.snapshot().await, (1, 0, 100_000));

        // Configure a `ServeActorPolicy` whose formal proposer worker is not registered
        // on `UnitWorld`'s formal host (`verify_serve_actor_policy_in_session` == false).
        let policy = ServeActorPolicy {
            dev_bootstrap_enabled: false,
            proposer_actor: "revoked-formal-worker".into(),
            executor_actor: "rsia-engine-dev-executor".into(),
            grader_actor: "rsia-engine-dev-grader".into(),
        };
        let dev_reg = make_service_registration(
            "svc-dev",
            &srv.endpoint,
            "unit-dev-model",
            "temperature_zero_v1",
        );
        let transport = Arc::new(
            RoutedServiceTransport::new(
                "n",
                &dev_reg,
                SamplingProfile::TemperatureZeroV1,
                "unit-price-v1",
            )
            .unwrap(),
        );
        let runner = ModelProjectionDevelopmentRunner::with_result_clock(
            w.store.clone(),
            w.executor.clone(),
            grader,
            "unit-control",
            60,
            transport,
            Arc::new(|| Ok(100)),
        )
        .unwrap()
        .with_serve_actor_policy(policy);
        let err = runner
            .run(w.request.clone())
            .await
            .expect_err("runner dispatch phase must re-check serve_actor_policy");
        assert!(
            matches!(err, Error::Conflict(ref code) if code == "configuration_mismatch"),
            "expected configuration_mismatch from dispatch-phase policy recheck, got {err:?}"
        );
        assert_eq!(srv.count(), 0);
        assert_eq!(w.snapshot().await, (1, 0, 0));
        assert_eq!(
            w.call_state(&call.call_id).await,
            (
                "released".into(),
                Some("development_pre_dispatch_v1.configuration_mismatch".into())
            )
        );
    }

    #[tokio::test]
    async fn preconditions_enforce_serve_actor_policy_before_reservation_and_before_receipt_reuse()
    {
        use crate::dispatch::ServeActorPolicy;

        let srv = UnitLoopback::spawn("ANSWER: unit-ok".into());
        let w = UnitWorld::open(&srv.endpoint).await;
        let grader = Context::new("n", "dev-grader", Role::Evaluator).unwrap();
        let invalid_policy = ServeActorPolicy {
            dev_bootstrap_enabled: false,
            proposer_actor: "revoked-formal-worker".into(),
            executor_actor: "rsia-engine-dev-executor".into(),
            grader_actor: "rsia-engine-dev-grader".into(),
        };
        let dev_reg = make_service_registration(
            "svc-dev",
            &srv.endpoint,
            "unit-dev-model",
            "temperature_zero_v1",
        );
        let transport = Arc::new(
            RoutedServiceTransport::new(
                "n",
                &dev_reg,
                SamplingProfile::TemperatureZeroV1,
                "unit-price-v1",
            )
            .unwrap(),
        );

        // 1. PreconditionMode::Reserve: before any budget reservation exists, invalid
        //    serve_actor_policy must refuse inside verify_live_execution_preconditions
        //    with zero budget rows written and zero HTTP requests sent.
        let guarded_runner = ModelProjectionDevelopmentRunner::with_result_clock(
            w.store.clone(),
            w.executor.clone(),
            grader.clone(),
            "unit-control",
            60,
            Arc::clone(&transport),
            Arc::new(|| Ok(100)),
        )
        .unwrap()
        .with_serve_actor_policy(invalid_policy.clone());
        let reserve_err = guarded_runner
            .run(w.request.clone())
            .await
            .expect_err("reserve-side preconditions must reject invalid serve_actor_policy");
        assert!(
            matches!(reserve_err, Error::Conflict(ref code) if code == "configuration_mismatch"),
            "expected configuration_mismatch before reservation, got {reserve_err:?}"
        );
        assert_eq!(
            srv.count(),
            0,
            "pre-reservation refusal must send 0 requests"
        );
        assert_eq!(
            w.snapshot().await,
            (0, 0, 0),
            "pre-reservation refusal must write 0 budget rows"
        );

        // 2. PreconditionMode::Reuse (adopt_side): run once without policy to commit real
        //    parent/candidate execution receipts, then verify adopt_side refuses receipt
        //    reuse when serve_actor_policy fails inside verify_live_execution_preconditions.
        let open_runner = ModelProjectionDevelopmentRunner::with_result_clock(
            w.store.clone(),
            w.executor.clone(),
            grader,
            "unit-control",
            60,
            transport,
            Arc::new(|| Ok(100)),
        )
        .unwrap();
        open_runner
            .run(w.request.clone())
            .await
            .expect("baseline run must commit execution receipts");
        let snap_after_commit = w.snapshot().await;
        let srv_after_commit = srv.count();
        assert_eq!(snap_after_commit.0, 2);
        assert_eq!(srv_after_commit, 2);

        let reuse_err = adopt_side(
            &w.store,
            &w.executor,
            &w.control,
            &w.request,
            (
                &w.control.record.tasks[0],
                &w.control.cases[0],
                DevelopmentSide::Parent,
            ),
            &w.transport,
            DispatchAuthority {
                claim: None,
                clock: None,
                serve_actor_policy: Some(&invalid_policy),
            },
        )
        .await
        .expect_err("reuse-side preconditions must reject invalid serve_actor_policy");
        assert!(
            matches!(reuse_err, Error::Conflict(ref code) if code == "configuration_mismatch"),
            "expected configuration_mismatch before receipt reuse, got {reuse_err:?}"
        );
        assert_eq!(srv.count(), srv_after_commit);
        assert_eq!(w.snapshot().await, snap_after_commit);
    }
}
