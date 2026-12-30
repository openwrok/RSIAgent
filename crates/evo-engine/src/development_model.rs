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
    budget_call_ref_id, claim_refused, cost_state_from_call, digest, execution_budget_call_id,
    execution_output_id, get_record, grader_receipt_id, need_record, pair_source_changed,
    put_record, require_live_sources, run_receipt_id, side_bundle_digest, storage_id,
    typed_receipt_closure, valid_time, validate_output_artifact,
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
use async_trait::async_trait;
use evo_core::contract::RunProjection;
use evo_core::evaluation::DataUse;
use evo_core::evaluation::config_precedence_generator::{
    ClosedCaseSelector, GeneratedConfigCase, generate_case, parse_case_selector,
};
use evo_core::evaluation::config_precedence_oracle::oracle_answer;
use evo_core::evidence::Purpose;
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
use std::collections::BTreeSet;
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
Follow the provided skill projection when applicable and end your response with a final line of \
the exact form `ANSWER: <answer>`.";

pub(crate) const MODEL_EXECUTION_RECEIPT_PREFIX: &str = "devmexec-";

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
         End your response with a final line of the exact form:\n\
         ANSWER: <compact six-field JSON answer>"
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

/// Receipt id keyed by `(scope_id, task_id, bundle_digest)` so receipts are
/// reused within one step/control scope and never across distinct jobs or
/// worlds (plan2:D-97, plan2:D-123).
pub fn model_projection_execution_receipt_id(
    scope_id: &str,
    task_id: &str,
    bundle_digest: &str,
) -> Result<String> {
    identifier(scope_id)?;
    identifier(task_id)?;
    digest(bundle_digest, "bundle_digest")?;
    Ok(format!(
        "{MODEL_EXECUTION_RECEIPT_PREFIX}{}",
        fingerprint(&(
            MODEL_PROJECTION_CONTROL_SCHEMA,
            scope_id,
            task_id,
            bundle_digest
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
        || call.call_id
            != execution_budget_call_id(&request.request_id, &task.task_id, original.side)?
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
    if receipt.schema_version != DEVELOPMENT_EXECUTION_RECEIPT_SCHEMA_V2
        || receipt.receipt_id != receipt_id
        || receipt.control_id != c.record.id
        || receipt.namespace != ctx.namespace()
        || (same_request_required
            && (receipt.episode_id != request.episode_id
                || receipt.step != request.step
                || receipt.attempt != request.attempt
                || receipt.request_id != request.request_id))
        || receipt.task_id != task.task_id
        || receipt.input_digest != task.input_digest
        || receipt.bundle_digest != bundle_digest
        || receipt.environment_digest != request.environment_digest
        || receipt.budget_call_id
            != execution_budget_call_id(&receipt.request_id, &task.task_id, receipt.side)?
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
        })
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
        crate::boxed(|| adopt_side(store, ctx, c, request, side_case, authority)).await?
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
            if !decision.new_dispatch {
                extract_settled_output(store, ctx, &decision.call, now).await?
            } else {
                send_and_settle(
                    store,
                    ctx,
                    request,
                    task,
                    side,
                    &decision,
                    &dispatch_fence,
                    &wire,
                    transport,
                    authority,
                )
                .await?
            }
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
        let verified =
            crate::boxed(|| verify_side(&mut s, ctx, c, request, &current, (task, case), side))
                .await?;
        if let Some(claim) = authority.claim {
            let id = &verified.receipt.budget_call_id;
            let call = crate::boxed(|| s.budget_call(ctx, &c.record.billing_scope, id))
                .await?
                .ok_or(Error::NotFound)?;
            let artifact = call.request_artifact.as_ref().ok_or(Error::NotFound)?;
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
    let call_id = execution_budget_call_id(&request.request_id, &task.task_id, side)?;
    let current = crate::boxed(|| load_bundles(&mut s, ctx, c, request)).await?;
    let (recomputed, _) = freeze_request(c, request, &current, task, case, side, transport)?;
    if fingerprint(&recomputed)? != request_digest {
        return Err(projection_mismatch());
    }
    let existing = crate::boxed(|| s.budget_call(ctx, &c.record.billing_scope, &call_id)).await?;
    let new_call = existing.is_none();
    if new_call {
        match s.service_state(ctx, transport.service_id()).await? {
            ServiceState::Active => {}
            ServiceState::Retired => return Err(Error::Conflict("routing_service_retired".into())),
            ServiceState::Unregistered => {
                return Err(Error::Conflict("configuration_mismatch".into()));
            }
        }
    }
    let max_cost_micros = if let Some(existing_call) = &existing {
        existing_call.reserved_micros
    } else {
        let live_root = s
            .root_budget(ctx, &c.record.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        let live = live_root.per_call_cap_micros;
        match s
            .root_stage_per_call_limit(
                ctx,
                &c.record.billing_scope,
                BudgetStage::DevelopmentExecution,
            )
            .await?
        {
            StagePerCallLimit::Allocated(limit) if limit > 0 => limit.min(live),
            _ => live,
        }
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
    // Refuse before commit if the live cap cannot cover worst-case cost.
    if new_call
        && transport
            .worst_case_micros_for_wire(&wire.wire_utf8)
            .is_ok_and(|bound| bound > max_cost_micros)
        || (new_call
            && transport
                .worst_case_micros_for_wire(&wire.wire_utf8)
                .is_err())
    {
        return Err(Error::Conflict("configuration_mismatch".into()));
    }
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
        let live_root = s
            .root_budget(ctx, &c.record.billing_scope)
            .await?
            .ok_or(Error::Budget)?;
        let service_refusal = match s.service_state(ctx, transport.service_id()).await? {
            ServiceState::Active => None,
            ServiceState::Retired => Some("routing_service_retired"),
            ServiceState::Unregistered => Some("configuration_mismatch"),
        };
        let cap_refusal = (live_root.currency != transport.currency()
            || live_root.pricing_version != transport.pricing_version()
            || call.reserved_micros > live_root.per_call_cap_micros
            || transport
                .worst_case_micros_for_wire(&wire.wire_utf8)
                .map_or(true, |bound| bound > call.reserved_micros))
        .then_some("configuration_mismatch");
        if let Some(code) = service_refusal.or(cap_refusal) {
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
    let call_id = execution_budget_call_id(&request.request_id, &task.task_id, side)?;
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
