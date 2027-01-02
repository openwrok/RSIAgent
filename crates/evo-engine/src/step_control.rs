//! The per-step control record, persistence, unified control resolution,
//! source-set bounds, and observation gate (plan2:D-123, plan2:AM-49,
//! plan2:LC-06a).

use std::collections::BTreeSet;

use evo_core::optimization::{
    MAX_TRACES_PER_BATCH, SkillFailureKind, TraceOutcome, reflection_slots,
};
use evo_core::{Context, Error, Result, Role, canonical_fingerprint, fingerprint, identifier};
use evo_storage::{Session, Store};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::development::model_projection::{
    MODEL_PROJECTION_CONTROL_SCHEMA, ModelProjectionControlV1,
};
use crate::development::projection::{CONFIG_PROJECTION_CONTROL_SCHEMA, ConfigProjectionControlV1};
use crate::development::{
    CONTROL_KIND, DEVELOPMENT_CONTROL_SCHEMA, DevelopmentControlV1, storage_id,
};
use crate::packages::validate_digest;

pub const STEP_CONTROL_SCHEMA: &str = "rsia.development_step_control.v1";
pub const SOURCE_REVOKED_CODE: &str = "source_revoked";
pub const TRACE_CONTENT_IN_USE_CODE: &str = "trace_content_in_use";
/// Compile-time policy for source runs whose linked service run applied
/// non-empty content (an active release or dev candidate) (plan2:D-123).
/// Under `true`, admission refuses with `409 trace_content_in_use` and zero writes.
pub const REJECT_TRACE_CONTENT_IN_USE: bool = true;
const ENVELOPE_SCHEMA: &str = "rsia.typed_artifact_envelope.v1";
const REDACTED_SCHEMA: &str = "rsia.redacted.v1";
const FORMAL_PARENT_SCHEMA: &str = "rsia.formal_parent_selection.v1";
const SERVICE_RUN_KIND: &str = "artifact";

pub const MAX_LINEAGE_DEPTH: u64 = 16;
pub const MAX_STEP_CONTROL_SOURCES: usize = 256;
/// Runs one step may select, excluded traces included.
pub const MAX_STEP_SOURCES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepOwnerKind {
    Job,
    World,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepControlOwner {
    pub kind: StepOwnerKind,
    pub id: String,
}

/// The four parts whose union is a step's source set.
#[derive(Debug, Clone, Default)]
pub struct StepSourceParts {
    pub run_ids: Vec<String>,
    pub closure_sources: Vec<String>,
    /// In-use content sources of the two parts above.
    pub in_use_sources: Vec<String>,
    /// The source set of the step's parent bundle.
    pub parent_sources: Vec<String>,
}

impl StepSourceParts {
    fn union(&self) -> Result<Vec<String>> {
        sorted_identifiers(
            [
                &self.run_ids,
                &self.closure_sources,
                &self.in_use_sources,
                &self.parent_sources,
            ]
            .into_iter()
            .flatten(),
        )
    }
}

fn sorted_identifiers<'a>(values: impl Iterator<Item = &'a String>) -> Result<Vec<String>> {
    let mut sorted = BTreeSet::new();
    for value in values {
        identifier(value)?;
        sorted.insert(value.clone());
    }
    Ok(sorted.into_iter().collect())
}

/// Field order is the stored byte order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevelopmentStepControlV1 {
    pub schema_version: String,
    pub id: String,
    pub namespace: String,
    pub base_control_id: String,
    pub base_control_digest: String,
    pub owner: StepControlOwner,
    pub source_ids: Vec<String>,
    pub in_use_source_ids: Vec<String>,
}

/// One record per base control and owner, shared by every step of a world.
pub fn step_control_id(
    namespace: &str,
    base_control_id: &str,
    owner: &StepControlOwner,
) -> Result<String> {
    identifier(namespace)?;
    identifier(base_control_id)?;
    identifier(&owner.id)?;
    let digest = canonical_fingerprint(&json!({
        "schema": "rsia.development_step_control_id.v1",
        "namespace": namespace,
        "base_control_id": base_control_id,
        "owner_kind": owner.kind,
        "owner_id": owner.id,
    }))?;
    Ok(format!("devstepctl-{}", &digest[..32]))
}

impl DevelopmentStepControlV1 {
    pub fn build(
        namespace: &str,
        base_control_id: &str,
        base_control_digest: &str,
        owner: StepControlOwner,
        parts: &StepSourceParts,
    ) -> Result<Self> {
        let record = Self {
            schema_version: STEP_CONTROL_SCHEMA.into(),
            id: step_control_id(namespace, base_control_id, &owner)?,
            namespace: namespace.into(),
            base_control_id: base_control_id.into(),
            base_control_digest: base_control_digest.into(),
            owner,
            source_ids: parts.union()?,
            in_use_source_ids: sorted_identifiers(parts.in_use_sources.iter())?,
        };
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != STEP_CONTROL_SCHEMA {
            return Err(Error::Invalid("step control schema is unknown".into()));
        }
        // Also checks the three identifiers the id is derived from.
        if self.id != step_control_id(&self.namespace, &self.base_control_id, &self.owner)? {
            return Err(Error::Invalid("step control id does not match".into()));
        }
        validate_digest(&self.base_control_digest, "base control digest")?;
        for ids in [&self.source_ids, &self.in_use_source_ids] {
            for id in ids {
                identifier(id)?;
            }
            if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(Error::Invalid(
                    "step control sources must be sorted and unique".into(),
                ));
            }
        }
        if self
            .in_use_source_ids
            .iter()
            .any(|id| self.source_ids.binary_search(id).is_err())
        {
            return Err(Error::Invalid(
                "in-use sources must be among the step sources".into(),
            ));
        }
        Ok(())
    }

    /// Whether this stored record may admit another step, or give the sources
    /// of the candidate under evaluation. Only there: a record over the bound
    /// still parses and validates, so that it can be read and cleaned up.
    pub fn judge_admission(&self) -> std::result::Result<(), StepLimitExceeded> {
        judge_source_count(self.source_ids.len())
    }

    /// A record that already exists under this id must be, byte for byte,
    /// what would be written now.
    pub fn require_stored_bytes(&self, stored: &str) -> Result<()> {
        if serde_json::to_string(self).map_err(|_| Error::Internal)? != stored {
            return Err(Error::Conflict("step control differs".into()));
        }
        Ok(())
    }

    /// The observation gate: the recomputed union must be exactly the stored
    /// source set.
    pub fn require_same_sources(&self, parts: &StepSourceParts) -> Result<()> {
        if parts.union()? != self.source_ids {
            return Err(Error::Conflict("step control sources differ".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepLimit {
    LineageDepth,
    LineageSources,
    StepSources,
    ReflectionBatchTraces,
}

impl StepLimit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LineageDepth => "lineage_depth",
            Self::LineageSources => "lineage_sources",
            Self::StepSources => "step_sources",
            Self::ReflectionBatchTraces => "reflection_batch_traces",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepLimitExceeded {
    pub limit_name: StepLimit,
    pub limit: u64,
    pub actual: u64,
}

fn exceeded(limit_name: StepLimit, limit: usize, actual: usize) -> StepLimitExceeded {
    StepLimitExceeded {
        limit_name,
        limit: limit as u64,
        actual: actual as u64,
    }
}

/// Judges the candidate a step would produce and returns its generation.
/// Depth is judged first.
pub fn judge_lineage(
    parent_generation: u64,
    source_count: usize,
) -> std::result::Result<u64, StepLimitExceeded> {
    let generation = parent_generation.saturating_add(1);
    if generation > MAX_LINEAGE_DEPTH {
        return Err(StepLimitExceeded {
            limit_name: StepLimit::LineageDepth,
            limit: MAX_LINEAGE_DEPTH,
            actual: generation,
        });
    }
    judge_source_count(source_count)?;
    Ok(generation)
}

fn judge_source_count(source_count: usize) -> std::result::Result<(), StepLimitExceeded> {
    if source_count > MAX_STEP_CONTROL_SOURCES {
        return Err(exceeded(
            StepLimit::LineageSources,
            MAX_STEP_CONTROL_SOURCES,
            source_count,
        ));
    }
    Ok(())
}

/// Judges a step's source selection, one entry per selected run. The run count
/// is judged before the batches.
pub fn judge_step_sources(
    runs: &[(TraceOutcome, Option<SkillFailureKind>)],
) -> std::result::Result<(), StepLimitExceeded> {
    if runs.is_empty() || runs.len() > MAX_STEP_SOURCES {
        return Err(exceeded(
            StepLimit::StepSources,
            MAX_STEP_SOURCES,
            runs.len(),
        ));
    }
    reflection_slots(runs.iter().copied()).map_err(|overflow| {
        exceeded(
            StepLimit::ReflectionBatchTraces,
            MAX_TRACES_PER_BATCH,
            overflow.actual,
        )
    })?;
    Ok(())
}

/// Validates a `DevelopmentStepControlV1` envelope stored under `CONTROL_KIND`.
pub(crate) fn validate_step_control_envelope(
    id: &str,
    kind: &str,
    payload: serde_json::Value,
) -> Result<()> {
    let step: DevelopmentStepControlV1 =
        serde_json::from_value(payload).map_err(|_| Error::Forbidden)?;
    step.validate().map_err(|_| Error::Forbidden)?;
    if storage_id(kind, &step.id)? != id {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// How [`resolve_development_control_in_session`] treats source revocation on
/// the resolved control (plan2:D-123).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlReadMode {
    /// Admission, reservation, dispatch, and observation: fails with
    /// `Error::Conflict("source_revoked")` when the control body is redacted or
    /// any listed source is revoked.
    RequireLiveSources,
    /// Settlement, reconciliation, and read-only accounting: succeeds even
    /// after a listed source has been revoked; corrupt records still fail with
    /// `Error::Conflict` (never `source_revoked`).
    AccountingReadOnly,
}

/// Base control resolved by [`resolve_development_control_in_session`].
#[derive(Debug, Clone)]
pub enum ResolvedBaseControl {
    ConfigProjection(Box<ConfigProjectionControlV1>),
    ModelProjection(Box<ModelProjectionControlV1>),
    IdentityOnly(Box<DevelopmentControlV1>),
    OtherType(String),
}

impl ResolvedBaseControl {
    pub(crate) fn billing_and_actors(&self) -> Option<(&str, &str, &str, &str, &[String])> {
        match self {
            Self::ConfigProjection(c) => Some((
                c.executor_actor.as_str(),
                c.grader_actor.as_str(),
                c.billing_scope.as_str(),
                c.root_budget_id.as_str(),
                c.source_ids.as_slice(),
            )),
            Self::ModelProjection(c) => Some((
                c.executor_actor.as_str(),
                c.grader_actor.as_str(),
                c.billing_scope.as_str(),
                c.root_budget_id.as_str(),
                c.source_ids.as_slice(),
            )),
            Self::IdentityOnly(c) => Some((
                c.executor_actor.as_str(),
                c.grader_actor.as_str(),
                c.billing_scope.as_str(),
                c.root_budget_id.as_str(),
                c.source_ids.as_slice(),
            )),
            Self::OtherType(_) => None,
        }
    }

    fn base_source_ids(&self) -> &[String] {
        match self {
            Self::ConfigProjection(c) => c.source_ids.as_slice(),
            Self::ModelProjection(c) => c.source_ids.as_slice(),
            Self::IdentityOnly(c) => c.source_ids.as_slice(),
            Self::OtherType(_) => &[],
        }
    }
}

/// Unified resolution result for both base controls and per-step controls
/// (`rsia.development_step_control.v1`, plan2:D-123).
#[derive(Debug, Clone)]
pub struct ResolvedDevelopmentControl {
    /// Step control id when resolved from a step control; base control id otherwise.
    pub control_id: String,
    /// Underlying base control id.
    pub base_control_id: String,
    /// Digest of the base control record (`fingerprint(&base)`).
    pub base_control_digest: String,
    /// Effective control digest (`fingerprint(&step)` for a step control,
    /// `base_control_digest` for a base control).
    pub effective_digest: String,
    /// Effective source ids (`step.source_ids` for a step control; base
    /// `source_ids` for a legacy base control).
    pub source_ids: Vec<String>,
    /// Present iff `control_id` named a persisted `DevelopmentStepControlV1`.
    pub step_control: Option<DevelopmentStepControlV1>,
    /// The underlying base control record.
    pub base: ResolvedBaseControl,
}

#[derive(Serialize)]
struct StepControlEnvelope<'a> {
    schema_version: &'static str,
    id: &'a str,
    record_kind: &'static str,
    payload: &'a DevelopmentStepControlV1,
}

/// Verifies every run id in `source_ids` is live (no tombstone and no revoked
/// upstream dependency). Fails with `Error::Conflict("source_revoked")`.
pub async fn require_step_sources_live_in_session(
    session: &mut Session,
    ctx: &Context,
    source_ids: &[String],
) -> Result<()> {
    for id in source_ids {
        identifier(id)?;
        if session
            .get::<serde_json::Value>(ctx, "tombstone", id)
            .await?
            .is_some()
        {
            return Err(Error::Conflict(SOURCE_REVOKED_CODE.into()));
        }
        if crate::revocation_gate::judge_dependency(ctx, session, "run", id)
            .await?
            .is_some()
        {
            return Err(Error::Conflict(SOURCE_REVOKED_CODE.into()));
        }
    }
    if !source_ids.is_empty() {
        let roots: Vec<(String, String)> = source_ids
            .iter()
            .map(|id| ("run".to_owned(), id.clone()))
            .collect();
        if crate::revocation_gate::judge_upstream(ctx, session, &roots)
            .await?
            .is_some()
        {
            return Err(Error::Conflict(SOURCE_REVOKED_CODE.into()));
        }
        if !session.revocation_sources_live(ctx, &roots).await? {
            return Err(Error::Conflict(SOURCE_REVOKED_CODE.into()));
        }
    }
    Ok(())
}

async fn read_control_envelope_in_session(
    session: &mut Session,
    ctx: &Context,
    id: &str,
) -> Result<Option<(String, serde_json::Value)>> {
    identifier(id)?;
    let sid = storage_id(CONTROL_KIND, id)?;
    let Some(row) = session.object_row(ctx, "artifact", &sid).await? else {
        return Ok(None);
    };
    let value = evo_storage::lifecycle::parse_strict_json(&row.body)
        .map_err(|_| Error::Conflict("development control record is corrupt".into()))?;
    if value
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        == Some(REDACTED_SCHEMA)
    {
        return Err(Error::Conflict(SOURCE_REVOKED_CODE.into()));
    }
    let Some(map) = value.as_object() else {
        return Err(Error::Conflict(
            "development control envelope is corrupt".into(),
        ));
    };
    if map.len() != 4
        || map
            .get("schema_version")
            .and_then(serde_json::Value::as_str)
            != Some(ENVELOPE_SCHEMA)
        || map.get("id").and_then(serde_json::Value::as_str) != Some(sid.as_str())
        || map.get("record_kind").and_then(serde_json::Value::as_str) != Some(CONTROL_KIND)
    {
        return Err(Error::Conflict(
            "development control envelope is corrupt".into(),
        ));
    }
    let Some(payload) = map.get("payload") else {
        return Err(Error::Conflict(
            "development control envelope payload is missing".into(),
        ));
    };
    if !payload.is_object() {
        return Err(Error::Conflict(
            "development control envelope payload is corrupt".into(),
        ));
    }
    Ok(Some((row.body, payload.clone())))
}

fn decode_base_control(
    ctx: &Context,
    id: &str,
    payload: serde_json::Value,
) -> Result<(ResolvedBaseControl, String)> {
    match payload
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
    {
        Some(STEP_CONTROL_SCHEMA) => Err(Error::Conflict(
            "step control base cannot be another step control".into(),
        )),
        Some(CONFIG_PROJECTION_CONTROL_SCHEMA) => {
            let record: ConfigProjectionControlV1 =
                serde_json::from_value(payload).map_err(|_| Error::Forbidden)?;
            let digest = crate::development::projection::validate_config_control_record(&record)?;
            if record.id != id || record.namespace != ctx.namespace() {
                return Err(Error::Forbidden);
            }
            Ok((
                ResolvedBaseControl::ConfigProjection(Box::new(record)),
                digest,
            ))
        }
        Some(MODEL_PROJECTION_CONTROL_SCHEMA) => {
            let record: ModelProjectionControlV1 =
                serde_json::from_value(payload).map_err(|_| Error::Forbidden)?;
            let digest =
                crate::development::model_projection::validate_model_control_record(&record)?;
            if record.id != id || record.namespace != ctx.namespace() {
                return Err(Error::Forbidden);
            }
            Ok((
                ResolvedBaseControl::ModelProjection(Box::new(record)),
                digest,
            ))
        }
        Some(DEVELOPMENT_CONTROL_SCHEMA) => {
            let record: DevelopmentControlV1 = serde_json::from_value(payload).map_err(|_| {
                Error::Conflict("development artifact envelope mismatch or redacted".into())
            })?;
            record.validate()?;
            if record.id != id || record.namespace != ctx.namespace() {
                return Err(Error::Forbidden);
            }
            let digest = record.digest()?;
            Ok((ResolvedBaseControl::IdentityOnly(Box::new(record)), digest))
        }
        Some(other) => {
            let digest = fingerprint(&payload)?;
            Ok((ResolvedBaseControl::OtherType(other.to_owned()), digest))
        }
        None => Err(Error::Conflict(
            "development control schema_version is missing".into(),
        )),
    }
}

/// Unified control reader shared across evaluator selection, runners, broker
/// reservation, and observation verification (plan2:D-123).
///
/// - Redacted body (`rsia.redacted.v1`), or any revoked listed source under
///   `ControlReadMode::RequireLiveSources`: returns `Error::Conflict("source_revoked")`.
/// - Missing base control, unparseable body, id mismatch, nested step control,
///   or `base_control_digest` mismatch: returns `Error::Conflict(...)` (never
///   `source_revoked`, never falls back to the base control's `source_ids`).
/// - Under `ControlReadMode::AccountingReadOnly`: succeeds after source
///   revocation so settlement, reconciliation, and read-only accounting continue
///   to read retained step controls.
pub async fn resolve_development_control_in_session(
    session: &mut Session,
    ctx: &Context,
    control_id: &str,
    mode: ControlReadMode,
) -> Result<ResolvedDevelopmentControl> {
    let Some((_raw_body, payload)) =
        read_control_envelope_in_session(session, ctx, control_id).await?
    else {
        return Err(Error::NotFound);
    };
    if payload
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        == Some(STEP_CONTROL_SCHEMA)
    {
        let step: DevelopmentStepControlV1 = serde_json::from_value(payload)
            .map_err(|_| Error::Conflict("step control record is corrupt".into()))?;
        step.validate()
            .map_err(|_| Error::Conflict("step control record is corrupt".into()))?;
        if step.id != control_id || step.namespace != ctx.namespace() {
            return Err(Error::Conflict("step control identity mismatch".into()));
        }
        let Some((_, base_payload)) =
            read_control_envelope_in_session(session, ctx, &step.base_control_id).await?
        else {
            return Err(Error::Conflict(
                "step control base record is missing".into(),
            ));
        };
        let (base, actual_base_digest) =
            match decode_base_control(ctx, &step.base_control_id, base_payload) {
                Ok(decoded) => decoded,
                Err(Error::Internal) => return Err(Error::Internal),
                Err(_) => {
                    return Err(Error::Conflict(
                        "step control base record is corrupt".into(),
                    ));
                }
            };
        if actual_base_digest != step.base_control_digest {
            return Err(Error::Conflict(
                "step control base_control_digest mismatch".into(),
            ));
        }
        if mode == ControlReadMode::RequireLiveSources {
            require_step_sources_live_in_session(session, ctx, &step.source_ids).await?;
        }
        let effective_digest = fingerprint(&step)?;
        return Ok(ResolvedDevelopmentControl {
            control_id: step.id.clone(),
            base_control_id: step.base_control_id.clone(),
            base_control_digest: step.base_control_digest.clone(),
            effective_digest,
            source_ids: step.source_ids.clone(),
            step_control: Some(step),
            base,
        });
    }
    let (base, digest) = decode_base_control(ctx, control_id, payload)?;
    let source_ids = base.base_source_ids().to_vec();
    if mode == ControlReadMode::RequireLiveSources && !source_ids.is_empty() {
        require_step_sources_live_in_session(session, ctx, &source_ids).await?;
    }
    Ok(ResolvedDevelopmentControl {
        control_id: control_id.to_owned(),
        base_control_id: control_id.to_owned(),
        base_control_digest: digest.clone(),
        effective_digest: digest,
        source_ids,
        step_control: None,
        base,
    })
}

/// Loads a required persisted `DevelopmentStepControlV1` and its base control.
/// Missing, non-step, or corrupt records always return `Error::Conflict(...)`
/// (never `NotFound`, never `source_revoked`).
pub async fn load_required_step_control_in_session(
    session: &mut Session,
    ctx: &Context,
    step_control_id: &str,
    mode: ControlReadMode,
) -> Result<ResolvedDevelopmentControl> {
    let resolved =
        match resolve_development_control_in_session(session, ctx, step_control_id, mode).await {
            Ok(resolved) => resolved,
            Err(Error::NotFound) => {
                return Err(Error::Conflict(
                    "required development step control is missing".into(),
                ));
            }
            Err(error) => return Err(error),
        };
    if resolved.step_control.is_none() {
        return Err(Error::Conflict(
            "required development step control is not a step control".into(),
        ));
    }
    Ok(resolved)
}

/// Persists a `DevelopmentStepControlV1` in the caller's write transaction
/// (plan2:D-123). Enforces Admin-only non-executor/non-grader authority, empty
/// `source_ids` on the base control, matching `base_control_digest`, active
/// root stage-plan version parity (recording the step control on that same
/// version), source liveness, >256 admission limit, and byte-equal idempotency.
pub async fn register_step_control_in_session(
    session: &mut Session,
    ctx: &Context,
    step: &DevelopmentStepControlV1,
) -> Result<String> {
    ctx.require(&[Role::Admin])?;
    step.validate()?;
    if step.namespace != ctx.namespace() {
        return Err(Error::Forbidden);
    }
    step.judge_admission()
        .map_err(|_| Error::Conflict("lineage_limit_exceeded".into()))?;
    let base_resolved = match resolve_development_control_in_session(
        session,
        ctx,
        &step.base_control_id,
        ControlReadMode::AccountingReadOnly,
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(Error::NotFound) => {
            return Err(Error::Conflict(
                "step control base record is missing".into(),
            ));
        }
        Err(error) => return Err(error),
    };
    if base_resolved.step_control.is_some() {
        return Err(Error::Conflict(
            "step control base cannot be another step control".into(),
        ));
    }
    let (executor_actor, grader_actor, billing_scope, _root_budget_id, base_sources) =
        match base_resolved.base.billing_and_actors() {
            Some(tuple) => (
                Some(tuple.0),
                Some(tuple.1),
                Some(tuple.2),
                Some(tuple.3),
                tuple.4,
            ),
            None => (None, None, None, None, &[][..]),
        };
    if executor_actor == Some(ctx.actor()) || grader_actor == Some(ctx.actor()) {
        return Err(Error::Forbidden);
    }
    if !base_sources.is_empty() {
        return Err(Error::Conflict(
            "step_inputs_mismatch:control_sources".into(),
        ));
    }
    if base_resolved.base_control_digest != step.base_control_digest {
        return Err(Error::Conflict(
            "step control base_control_digest mismatch".into(),
        ));
    }
    let active_plan = match billing_scope {
        Some(scope) => {
            let active_plan = session.active_root_stage_plan(ctx, scope).await?;
            let base_plan_ref = session
                .root_stage_plan_control_ref(ctx, CONTROL_KIND, &step.base_control_id)
                .await?;
            match (&active_plan, &base_plan_ref) {
                (Some(active), Some(rel))
                    if rel.billing_scope == scope
                        && rel.binding_seq == active.seq
                        && rel.plan_digest == active.plan_digest
                        && rel.control_digest == step.base_control_digest => {}
                (None, None) => {}
                _ => {
                    return Err(Error::Conflict(
                        "step_inputs_mismatch:control_stage_plan".into(),
                    ));
                }
            }
            active_plan.map(|_| scope)
        }
        None => None,
    };
    require_step_sources_live_in_session(session, ctx, &step.source_ids).await?;

    let step_sid = storage_id(CONTROL_KIND, &step.id)?;
    let step_digest = fingerprint(step)?;
    let expected_envelope = StepControlEnvelope {
        schema_version: ENVELOPE_SCHEMA,
        id: &step_sid,
        record_kind: CONTROL_KIND,
        payload: step,
    };
    let expected_body = serde_json::to_string(&expected_envelope).map_err(|_| Error::Internal)?;
    if let Some(existing_row) = session.object_row(ctx, "artifact", &step_sid).await? {
        if let Ok(value) = evo_storage::lifecycle::parse_strict_json(&existing_row.body)
            && value
                .get("schema_version")
                .and_then(serde_json::Value::as_str)
                == Some(REDACTED_SCHEMA)
        {
            return Err(Error::Conflict(SOURCE_REVOKED_CODE.into()));
        }
        if existing_row.body != expected_body {
            return Err(Error::Conflict("step control differs".into()));
        }
        let existing_payload = serde_json::to_string(step).map_err(|_| Error::Internal)?;
        step.require_stored_bytes(&existing_payload)?;
        if let Some(scope) = active_plan {
            session
                .record_root_stage_plan_control(ctx, scope, CONTROL_KIND, &step.id, &step_digest)
                .await?;
        }
        return Ok(step_digest);
    }

    session
        .put(ctx, "artifact", &step_sid, ctx.actor(), &expected_envelope)
        .await?;
    session
        .put_edge(
            ctx,
            "artifact",
            &step_sid,
            "artifact",
            &storage_id(CONTROL_KIND, &step.base_control_id)?,
        )
        .await?;
    for source_id in &step.source_ids {
        session
            .put_edge(ctx, "artifact", &step_sid, "run", source_id)
            .await?;
    }
    if let Some(scope) = active_plan {
        session
            .record_root_stage_plan_control(ctx, scope, CONTROL_KIND, &step.id, &step_digest)
            .await?;
    }
    session
        .audit(ctx, "development.step_control.register", &step.id)
        .await?;
    Ok(step_digest)
}

/// Checks whether the base control behind `control_id` (either a base control
/// or a persisted `DevelopmentStepControlV1`) matches the current build's
/// evaluator contracts and catalog. Returns `Error::Conflict("development_control_code_changed")`
/// when a self-consistent stored control belongs to another build,
/// `Error::Conflict("source_revoked")` when redacted, `Error::NotFound` when
/// absent, and `Error::Conflict(...)` when corrupt (plan2:D-97, plan2:D-123).
pub(crate) async fn check_control_current_build_in_session(
    session: &mut Session,
    ctx: &Context,
    control_id: &str,
) -> Result<()> {
    let Some((_, payload)) = read_control_envelope_in_session(session, ctx, control_id).await?
    else {
        return Err(Error::NotFound);
    };
    let (base_id, base_payload) = if payload
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        == Some(STEP_CONTROL_SCHEMA)
    {
        let step: DevelopmentStepControlV1 = serde_json::from_value(payload)
            .map_err(|_| Error::Conflict("step control record is corrupt".into()))?;
        step.validate()
            .map_err(|_| Error::Conflict("step control record is corrupt".into()))?;
        if step.id != control_id || step.namespace != ctx.namespace() {
            return Err(Error::Conflict("step control identity mismatch".into()));
        }
        let Some((_, base_payload)) =
            read_control_envelope_in_session(session, ctx, &step.base_control_id).await?
        else {
            return Err(Error::Conflict(
                "step control base record is missing".into(),
            ));
        };
        if base_payload
            .get("schema_version")
            .and_then(serde_json::Value::as_str)
            == Some(STEP_CONTROL_SCHEMA)
        {
            return Err(Error::Conflict(
                "step control base cannot be another step control".into(),
            ));
        }
        (step.base_control_id, base_payload)
    } else {
        (control_id.to_owned(), payload)
    };
    match base_payload
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
    {
        Some(CONFIG_PROJECTION_CONTROL_SCHEMA) => {
            let record: ConfigProjectionControlV1 = serde_json::from_value(base_payload)
                .map_err(|_| Error::Conflict("config development control is corrupt".into()))?;
            crate::development::projection::check_config_control_matches_current_build(
                ctx, &base_id, &record,
            )
        }
        Some(MODEL_PROJECTION_CONTROL_SCHEMA) => {
            let record: ModelProjectionControlV1 = serde_json::from_value(base_payload)
                .map_err(|_| Error::Conflict("model development control is corrupt".into()))?;
            crate::development::model_projection::check_model_control_matches_current_build(
                ctx, &base_id, &record,
            )
        }
        _ => Ok(()),
    }
}

/// Convenience wrapper opening a single transaction to persist a
/// `DevelopmentStepControlV1` (plan2:D-123).
pub async fn register_step_control(
    store: &Store,
    ctx: &Context,
    step: &DevelopmentStepControlV1,
) -> Result<String> {
    let mut session = store.session().await?;
    let digest = register_step_control_in_session(&mut session, ctx, step).await?;
    session.commit().await?;
    Ok(digest)
}

/// Verifies pre-reservation source containment inside a step control:
/// `request_source_closure`, `binding_closure_runs`, and `parent_source_set_l`
/// must all be subsets of `step.source_ids` (plan2:D-123).
pub fn check_step_source_containment(
    step: &DevelopmentStepControlV1,
    request_source_closure: &[String],
    binding_closure_runs: &[String],
    parent_source_set_l: &[String],
) -> Result<()> {
    for source_id in request_source_closure
        .iter()
        .chain(binding_closure_runs.iter())
        .chain(parent_source_set_l.iter())
    {
        identifier(source_id)?;
        if step.source_ids.binary_search(source_id).is_err() {
            return Err(Error::Conflict(
                "step_control_source_containment_mismatch".into(),
            ));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
enum ParentLineageAuthority {
    EmptyRoot {
        #[allow(dead_code)]
        id: String,
    },
    ApprovedRelease {
        release_id: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParentLineageSelection {
    id: String,
    schema_version: String,
    authority: ParentLineageAuthority,
}

/// Iteratively computes a parent authorization's lineage source set `L`
/// (plan2:D-123): empty root -> `[]`; approved release -> union of its
/// candidate's `sources`, its persisted compiler binding closure `run` nodes,
/// and its parent's `L` (non-recursive loop). Missing or inconsistent records
/// return `Error::Conflict` and are never treated as empty.
pub async fn parent_source_set_l_in_session(
    session: &mut Session,
    ctx: &Context,
    parent_authorization_id: &str,
) -> Result<Vec<String>> {
    identifier(parent_authorization_id)?;
    let mut visited = BTreeSet::new();
    let mut sources = BTreeSet::new();
    let mut current_parent = parent_authorization_id.to_owned();
    loop {
        if !visited.insert(current_parent.clone()) {
            return Err(Error::Conflict("parent lineage cycle detected".into()));
        }
        let Some(selection_val) = session
            .get::<serde_json::Value>(ctx, "formal_parent", &current_parent)
            .await?
        else {
            return Err(Error::Conflict(
                "parent lineage authorization is missing".into(),
            ));
        };
        let selection: ParentLineageSelection = serde_json::from_value(selection_val)
            .map_err(|_| Error::Conflict("parent lineage authorization is corrupt".into()))?;
        if selection.id != current_parent || selection.schema_version != FORMAL_PARENT_SCHEMA {
            return Err(Error::Conflict(
                "parent lineage authorization is inconsistent".into(),
            ));
        }
        match selection.authority {
            ParentLineageAuthority::EmptyRoot { .. } => break,
            ParentLineageAuthority::ApprovedRelease { release_id } => {
                identifier(&release_id)?;
                let Some(release_val) = session
                    .get::<serde_json::Value>(ctx, "release", &release_id)
                    .await?
                else {
                    return Err(Error::Conflict(
                        "parent lineage release record is missing".into(),
                    ));
                };
                let release: crate::release_store::PersistentRelease =
                    serde_json::from_value(release_val).map_err(|_| {
                        Error::Conflict("parent lineage release record is corrupt".into())
                    })?;
                if release.id != release_id {
                    return Err(Error::Conflict("parent lineage release id mismatch".into()));
                }
                let Some(cand_val) = session
                    .get::<serde_json::Value>(ctx, "artifact", &release.candidate_id)
                    .await?
                else {
                    return Err(Error::Conflict(
                        "parent lineage candidate record is missing".into(),
                    ));
                };
                let candidate: crate::release_store::CurrentReleaseCandidateRecord =
                    serde_json::from_value(cand_val).map_err(|_| {
                        Error::Conflict("parent lineage candidate record is corrupt".into())
                    })?;
                if candidate.id != release.candidate_id
                    || candidate.bundle_digest != release.bundle_digest
                {
                    return Err(Error::Conflict("parent lineage candidate mismatch".into()));
                }
                for source in &candidate.sources {
                    if source.kind == "run" {
                        identifier(&source.id)?;
                        sources.insert(source.id.clone());
                    }
                }
                let binding_id = format!(
                    "compiler-binding-{}",
                    fingerprint(&(&candidate.id, &candidate.bundle_digest))?
                );
                let Some(binding_val) = session
                    .get::<serde_json::Value>(ctx, "artifact", &binding_id)
                    .await?
                else {
                    return Err(Error::Conflict(
                        "parent lineage compiler binding is missing".into(),
                    ));
                };
                let persisted_binding: crate::release_store::CurrentPersistedCompilerBinding =
                    serde_json::from_value(binding_val).map_err(|_| {
                        Error::Conflict("parent lineage compiler binding is corrupt".into())
                    })?;
                if persisted_binding.id != binding_id
                    || persisted_binding.schema_version
                        != crate::release_store::STORED_BINDING_SCHEMA_V2
                    || persisted_binding.candidate_id != candidate.id
                    || persisted_binding.binding.parent_digest != candidate.parent_digest
                {
                    return Err(Error::Conflict(
                        "parent lineage compiler binding mismatch".into(),
                    ));
                }
                for node in &persisted_binding.binding.closure.nodes {
                    if node.kind == "run" {
                        identifier(&node.id)?;
                        sources.insert(node.id.clone());
                    }
                }
                current_parent = candidate.parent_digest;
            }
        }
    }
    Ok(sources.into_iter().collect())
}

/// Observation gate for a persisted `DevelopmentStepControlV1` (plan2:D-123).
///
/// Re-reads the step control with `ControlReadMode::RequireLiveSources` and
/// checks exact equality between `step.source_ids` and the four-part union of:
/// 1) `observed_run_ids`,
/// 2) `candidate_closure_run_ids`,
/// 3) stored `step.in_use_source_ids` (never re-walked from `run -> service_run`
///    edges after payment),
/// 4) `parent_source_set_l`.
pub async fn verify_step_observation_gate_in_session(
    session: &mut Session,
    ctx: &Context,
    step_control_id: &str,
    observed_run_ids: &[String],
    candidate_closure_run_ids: &[String],
    parent_source_set_l: &[String],
) -> Result<DevelopmentStepControlV1> {
    let resolved = load_required_step_control_in_session(
        session,
        ctx,
        step_control_id,
        ControlReadMode::RequireLiveSources,
    )
    .await?;
    let step = resolved.step_control.ok_or(Error::Internal)?;
    let parts = StepSourceParts {
        run_ids: observed_run_ids.to_vec(),
        closure_sources: candidate_closure_run_ids.to_vec(),
        in_use_sources: step.in_use_source_ids.clone(),
        parent_sources: parent_source_set_l.to_vec(),
    };
    step.require_same_sources(&parts)?;
    Ok(step)
}

/// Typed refusal from [`check_step_in_use_content_typed`] so callers match
/// `trace_content_in_use` structurally without comparing error message strings
/// (`plan2:D-123`, `plan2:A1-17`).
#[derive(Debug)]
pub enum StepInUseContentError {
    TraceContentInUse,
    Other(Error),
}

impl StepInUseContentError {
    pub fn into_error(self) -> Error {
        match self {
            Self::TraceContentInUse => Error::Conflict(TRACE_CONTENT_IN_USE_CODE.into()),
            Self::Other(err) => err,
        }
    }
}

impl From<Error> for StepInUseContentError {
    fn from(err: Error) -> Self {
        Self::Other(err)
    }
}

/// Checks stored `run -> service_run -> application_snapshot -> release/candidate`
/// edges for every run entering a step (`selection.run_ids ∪ binding_closure_runs`)
/// without expanding sessions (plan2:D-123).
///
/// - A run with no outgoing `run -> service_run` edge contributes an empty set.
/// - Any missing, unreadable, corrupt, redacted, or inconsistent service run,
///   snapshot, witness, edge, or referenced release fails closed with `Error::Conflict`.
/// - A valid zero-skill baseline snapshot (`release_id == None && bundle_digest == None`
///   and no release/candidate edges) contributes an empty set.
/// - Non-empty in-use content returns `Error::Conflict("trace_content_in_use")`
///   under `REJECT_TRACE_CONTENT_IN_USE == true`.
pub async fn check_step_in_use_content_in_session(
    session: &mut Session,
    ctx: &Context,
    run_ids: &[String],
) -> Result<Vec<String>> {
    check_step_in_use_content_typed(session, ctx, run_ids)
        .await
        .map_err(StepInUseContentError::into_error)
}

/// Typed variant of [`check_step_in_use_content_in_session`] recognizing both
/// live [`evo_core::Run`] and archived `rsia.service_run_archive.v1` service
/// run records (`plan2:D-123`, `plan2:AM-50`, `plan2:A1-17`).
pub(crate) async fn check_step_in_use_content_typed(
    session: &mut Session,
    ctx: &Context,
    run_ids: &[String],
) -> std::result::Result<Vec<String>, StepInUseContentError> {
    let unique_runs = sorted_identifiers(run_ids.iter())?;
    let mut visited_service_runs = BTreeSet::new();
    for run_id in &unique_runs {
        let outgoing = session.dependency_edges(ctx, "run", run_id).await?;
        for (dep_kind, service_run_id) in outgoing {
            if dep_kind != SERVICE_RUN_KIND {
                return Err(Error::Conflict(
                    "source run outgoing dependency is not a service run".into(),
                )
                .into());
            }
            if !visited_service_runs.insert(service_run_id.clone()) {
                continue;
            }
            identifier(&service_run_id)?;
            let Some(run_row) = session
                .object_row(ctx, SERVICE_RUN_KIND, &service_run_id)
                .await?
            else {
                return Err(Error::Conflict("linked service run record is missing".into()).into());
            };
            let run_val = evo_storage::lifecycle::parse_strict_json(&run_row.body)
                .map_err(|_| Error::Conflict("linked service run record is corrupt".into()))?;
            if run_val
                .get("schema_version")
                .and_then(serde_json::Value::as_str)
                == Some(REDACTED_SCHEMA)
            {
                return Err(
                    Error::Conflict("linked service run record is unreadable".into()).into(),
                );
            }
            let (parsed_run_id, parsed_snapshot_id) = if let Some(archived) =
                evo_storage::memory::run_archive::service_run_archive_body(&run_val)
            {
                (archived.id, archived.snapshot_id)
            } else {
                let service_run: evo_core::Run = serde_json::from_value(run_val)
                    .map_err(|_| Error::Conflict("linked service run record is corrupt".into()))?;
                (service_run.id, service_run.snapshot_id)
            };
            if parsed_run_id != service_run_id || parsed_snapshot_id.is_empty() {
                return Err(Error::Conflict("linked service run binding differs".into()).into());
            }
            let service_edges = session
                .dependency_edges(ctx, SERVICE_RUN_KIND, &service_run_id)
                .await?;
            if !service_edges
                .iter()
                .any(|(kind, id)| kind == "artifact" && id == &parsed_snapshot_id)
            {
                return Err(
                    Error::Conflict("linked service run snapshot edge is missing".into()).into(),
                );
            }
            let Some(snapshot_row) = session
                .object_row(ctx, "artifact", &parsed_snapshot_id)
                .await?
            else {
                return Err(Error::Conflict(
                    "linked service run application snapshot is missing".into(),
                )
                .into());
            };
            let snapshot_val = evo_storage::lifecycle::parse_strict_json(&snapshot_row.body)
                .map_err(|_| {
                    Error::Conflict("linked service run application snapshot is corrupt".into())
                })?;
            if snapshot_val
                .get("schema_version")
                .and_then(serde_json::Value::as_str)
                == Some(REDACTED_SCHEMA)
            {
                return Err(Error::Conflict(
                    "linked service run application snapshot is unreadable".into(),
                )
                .into());
            }
            let snapshot: crate::release_store::LoadedRunApplicationSnapshot =
                serde_json::from_value(snapshot_val.clone()).map_err(|_| {
                    Error::Conflict("linked service run application snapshot is corrupt".into())
                })?;
            let expected_snapshot_id = crate::release_store::run_snapshot_storage_id(
                &service_run_id,
                snapshot.current_v3().is_some(),
            );
            let computed_request_digest = snapshot
                .applied_request_digest(&snapshot.request_material)
                .map_err(|err| match err {
                    Error::Internal | Error::ClockRegressed => err,
                    _ => Error::Conflict(
                        "linked service run application snapshot digest invalid".into(),
                    ),
                })?;
            if snapshot.id != parsed_snapshot_id
                || snapshot.id != expected_snapshot_id
                || snapshot.run_id != service_run_id
                || snapshot.system_snapshot.profile_id != snapshot.profile_id
                || snapshot.request_digest != computed_request_digest
                || snapshot.request_material.instructions != snapshot.projection.instructions
                || snapshot.request_material.tools != snapshot.projection.tools
                || snapshot.request_material.mandatory_context_digest
                    != snapshot.system_snapshot.mandatory_context_digest
            {
                return Err(Error::Conflict(
                    "linked service run application snapshot binding differs".into(),
                )
                .into());
            }
            if let Err(err) = crate::formal_authority::require_content_witness(
                session,
                ctx,
                "artifact",
                &snapshot.id,
                &snapshot_val,
                Role::Host,
            )
            .await
            {
                return match err {
                    Error::Internal | Error::ClockRegressed => Err(err.into()),
                    _ => Err(Error::Conflict(
                        "linked service run application snapshot witness is invalid".into(),
                    )
                    .into()),
                };
            }
            let snapshot_edges = session
                .dependency_edges(ctx, "artifact", &snapshot.id)
                .await?;
            let release_edges: Vec<&str> = snapshot_edges
                .iter()
                .filter(|(kind, _)| kind == "release")
                .map(|(_, id)| id.as_str())
                .collect();
            let non_surface_artifact_edges: Vec<&str> = snapshot_edges
                .iter()
                .filter(|(kind, id)| kind == "artifact" && id != &snapshot.host_surface_id)
                .map(|(_, id)| id.as_str())
                .collect();
            match (&snapshot.release_id, &snapshot.bundle_digest) {
                (Some(release_id), Some(bundle_digest)) => {
                    if !release_edges.contains(&release_id.as_str()) {
                        return Err(Error::Conflict(
                            "linked service run snapshot release edge is missing".into(),
                        )
                        .into());
                    }
                    let Some(release_row) = session.object_row(ctx, "release", release_id).await?
                    else {
                        return Err(Error::Conflict(
                            "linked service run release record is missing".into(),
                        )
                        .into());
                    };
                    let release_val = evo_storage::lifecycle::parse_strict_json(&release_row.body)
                        .map_err(|_| {
                            Error::Conflict("linked service run release record is corrupt".into())
                        })?;
                    let release: crate::release_store::PersistentRelease =
                        serde_json::from_value(release_val).map_err(|_| {
                            Error::Conflict("linked service run release record is corrupt".into())
                        })?;
                    if release.id != *release_id || release.bundle_digest != *bundle_digest {
                        return Err(Error::Conflict(
                            "linked service run release binding differs".into(),
                        )
                        .into());
                    }
                    if REJECT_TRACE_CONTENT_IN_USE {
                        return Err(StepInUseContentError::TraceContentInUse);
                    }
                }
                (None, None) => {
                    if !release_edges.is_empty() {
                        return Err(Error::Conflict(
                            "zero-skill service run snapshot has unexpected release edge".into(),
                        )
                        .into());
                    }
                    if !non_surface_artifact_edges.is_empty() {
                        if REJECT_TRACE_CONTENT_IN_USE {
                            return Err(StepInUseContentError::TraceContentInUse);
                        }
                        return Err(Error::Conflict(
                            "service run snapshot has unsupported in-use artifact dependency"
                                .into(),
                        )
                        .into());
                    }
                }
                _ => {
                    return Err(Error::Conflict(
                        "linked service run application snapshot release/bundle fields disagree"
                            .into(),
                    )
                    .into());
                }
            }
        }
    }
    Ok(Vec::new())
}
